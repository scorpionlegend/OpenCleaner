//! Engine core functionality for `OpenCleaner`.

use crate::cleaning::{CleaningPlan, ExecutionOptions};
use crate::config::{CleaningConfig, OpenCleanerConfig, ScanConfig};
use crate::detection::Detector;
use crate::diagnostics::{Diagnostics, Level};
use crate::error::Error;
use crate::model::{CleaningReport, ScanResult};
use crate::platform::{Platform, current_platform, platform_name};
use crate::plugins::PluginRegistry;
use crate::rules::RuleSet;
use crate::scanner::{CancellationToken, ProgressHandle, Scanner};
use std::path::Path;

/// The main `OpenCleaner` engine.
///
/// The engine owns the configuration, the detected platform, the active rule
/// set, the plugin registry and the diagnostics handle. It orchestrates
/// scanning and cleaning.
#[derive(Debug)]
pub struct Engine {
    config: OpenCleanerConfig,
    platform: Platform,
    detector: Detector,
    plugins: PluginRegistry,
    diagnostics: Diagnostics,
}

impl Engine {
    /// Create and initialize a new engine with the given configuration.
    ///
    /// Initialization validates the configuration, detects the current
    /// platform, loads the default rule set and prepares an empty plugin
    /// registry.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] if the configuration is invalid, or
    /// [`Error::Platform`] if the current platform is unsupported.
    pub fn new(config: OpenCleanerConfig) -> Result<Self, Error> {
        Self::build(config, Diagnostics::disabled())
    }

    /// Create an engine with an explicit diagnostics handle.
    ///
    /// # Errors
    ///
    /// See [`Engine::new`].
    pub fn with_diagnostics(
        config: OpenCleanerConfig,
        diagnostics: Diagnostics,
    ) -> Result<Self, Error> {
        Self::build(config, diagnostics)
    }

    fn build(config: OpenCleanerConfig, diagnostics: Diagnostics) -> Result<Self, Error> {
        let mut config = config;
        config.validate()?;
        let platform = current_platform()?;

        crate::diag!(diagnostics, Level::Debug, "engine", "initializing engine");

        // Populate platform directories with discovered defaults when unset.
        if config.platform.is_empty() {
            config.platform = crate::config::PlatformConfig::discover();
            crate::diag!(
                diagnostics,
                Level::Debug,
                "engine",
                "discovered {} temp, {} cache and {} log directories",
                config.platform.temp_dirs.len(),
                config.platform.cache_dirs.len(),
                config.platform.log_dirs.len()
            );
        }

        crate::diag!(
            diagnostics,
            Level::Info,
            "engine",
            "platform detected: {}",
            platform_name()
        );

        if !config.cleaning.dry_run {
            crate::diag!(
                diagnostics,
                Level::Warn,
                "engine",
                "dry-run disabled: cleaning will delete approved files"
            );
        }
        if !config.cleaning.require_approval {
            crate::diag!(
                diagnostics,
                Level::Warn,
                "engine",
                "approval disabled: cleaning may delete files without review"
            );
        }

        // Built-in rules plus the configured custom rules.
        let mut rule_set = RuleSet::default();
        for line in &config.cleaning.custom_rules {
            rule_set.add_rule(
                crate::rules::JunkRule::parse(line)
                    .map_err(|error| Error::Config(format!("custom rule `{line}`: {error}")))?,
            );
        }
        if !config.cleaning.custom_rules.is_empty() {
            crate::diag!(
                diagnostics,
                Level::Debug,
                "engine",
                "loaded {} custom detection rules",
                config.cleaning.custom_rules.len()
            );
        }

        Ok(Engine {
            config,
            platform,
            detector: Detector::new(rule_set),
            plugins: PluginRegistry::default(),
            diagnostics,
        })
    }

    /// Create an engine using the default configuration.
    ///
    /// # Errors
    ///
    /// See [`Engine::new`].
    pub fn with_defaults() -> Result<Self, Error> {
        Self::new(OpenCleanerConfig::default())
    }

    /// Start building an engine with a fluent builder.
    pub fn builder() -> EngineBuilder {
        EngineBuilder::new()
    }

    /// Scan a directory tree for potential junk.
    ///
    /// Uses the engine's detector and scanning configuration. Exclusion
    /// patterns from the cleaning configuration are honored as well.
    ///
    /// # Errors
    ///
    /// Returns an error only when the root path cannot be read. Errors below
    /// the root are collected in the returned [`ScanResult`].
    pub fn scan_dir(&self, path: impl AsRef<Path>) -> Result<ScanResult, Error> {
        self.scan_internal(
            path.as_ref(),
            ProgressHandle::disabled(),
            CancellationToken::new(),
        )
    }

    /// Scan a directory tree and report progress to `reporter`.
    ///
    /// The reporter is called periodically during the scan and once when it
    /// finishes.
    ///
    /// # Errors
    ///
    /// See [`Engine::scan_dir`].
    pub fn scan_dir_with_progress(
        &self,
        path: impl AsRef<Path>,
        reporter: impl crate::scanner::ProgressReporter + 'static,
    ) -> Result<ScanResult, Error> {
        self.scan_internal(
            path.as_ref(),
            ProgressHandle::new(reporter),
            CancellationToken::new(),
        )
    }

    /// Scan a directory tree that stops when `token` is cancelled.
    ///
    /// The returned [`ScanResult`] keeps the partial findings and reports
    /// `is_cancelled() == true`.
    ///
    /// # Errors
    ///
    /// See [`Engine::scan_dir`].
    pub fn scan_dir_with_cancellation(
        &self,
        path: impl AsRef<Path>,
        token: CancellationToken,
    ) -> Result<ScanResult, Error> {
        self.scan_internal(path.as_ref(), ProgressHandle::disabled(), token)
    }

    /// Execute a reviewed cleaning plan restricted to `boundary`.
    ///
    /// Like [`Engine::clean_plan`], but every removal is re-checked against
    /// the boundary with symlinked ancestors resolved.
    pub fn clean_plan_within(
        &self,
        plan: &CleaningPlan,
        boundary: impl AsRef<Path>,
    ) -> CleaningReport {
        let options = ExecutionOptions {
            dry_run: self.is_dry_run(),
            boundary: Some(boundary.as_ref().to_path_buf()),
            ..ExecutionOptions::default()
        };
        plan.execute_with(&options)
    }

    /// Scan a directory tree using multiple threads.
    ///
    /// See [`Scanner::scan_parallel`] for the semantics (`workers` of 0 uses
    /// the available parallelism).
    ///
    /// # Errors
    ///
    /// See [`Engine::scan_dir`].
    pub fn scan_dir_parallel(
        &self,
        path: impl AsRef<Path>,
        workers: usize,
    ) -> Result<ScanResult, Error> {
        crate::diag!(
            self.diagnostics,
            Level::Debug,
            "engine",
            "parallel scan of {} (workers: {})",
            path.as_ref().display(),
            workers
        );

        let scanner = Scanner::new(self.detector.clone(), self.config.scanning.clone())
            .with_exclusions(self.config.cleaning.exclusions.iter().cloned());

        scanner.scan_parallel(path, workers)
    }

    fn scan_internal(
        &self,
        path: &Path,
        progress: ProgressHandle,
        cancellation: CancellationToken,
    ) -> Result<ScanResult, Error> {
        crate::diag!(
            self.diagnostics,
            Level::Debug,
            "engine",
            "scanning {}",
            path.display()
        );

        let scanner = Scanner::new(self.detector.clone(), self.config.scanning.clone())
            .with_exclusions(self.config.cleaning.exclusions.iter().cloned())
            .with_progress_handle(progress)
            .with_cancellation(cancellation);
        let result = scanner.scan(path)?;

        crate::diag!(
            self.diagnostics,
            Level::Info,
            "engine",
            "scan finished: {} junk items, {} entries, {} errors",
            result.junk_count(),
            result.scanned_entries(),
            result.errors().len()
        );

        Ok(result)
    }

    /// Perform approved cleaning operations.
    ///
    /// This is a stub implementation. Use [`Engine::clean_plan`] with a
    /// reviewed [`CleaningPlan`] for real cleaning.
    ///
    /// # Errors
    ///
    /// Currently never fails.
    pub fn clean_approved(&self) -> Result<CleaningReport, Error> {
        // Stub: cleaning implementation will be added in Phase 6
        crate::diag!(
            self.diagnostics,
            Level::Debug,
            "engine",
            "cleaning requested (not implemented yet)"
        );
        Ok(CleaningReport::new(self.is_dry_run()))
    }

    /// Execute a reviewed cleaning plan according to the engine's settings.
    ///
    /// Honors the engine's dry-run mode: in a dry run (the default) every
    /// target is validated but nothing is deleted.
    pub fn clean_plan(&self, plan: &CleaningPlan) -> CleaningReport {
        crate::diag!(
            self.diagnostics,
            Level::Debug,
            "engine",
            "executing cleaning plan (dry-run: {})",
            self.is_dry_run()
        );

        let options = ExecutionOptions {
            dry_run: self.is_dry_run(),
            ..ExecutionOptions::default()
        };
        plan.execute_with(&options)
    }

    /// Get the active configuration.
    pub fn config(&self) -> &OpenCleanerConfig {
        &self.config
    }

    /// Replace the configuration after validating it.
    ///
    /// The engine keeps its previous configuration when validation fails.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] if the new configuration is invalid.
    pub fn set_config(&mut self, config: OpenCleanerConfig) -> Result<(), Error> {
        config.validate()?;
        self.config = config;
        crate::diag!(
            self.diagnostics,
            Level::Debug,
            "engine",
            "configuration replaced"
        );
        Ok(())
    }

    /// Modify the configuration through a closure, validating the result.
    ///
    /// The engine keeps its previous configuration when validation fails.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] if the resulting configuration is invalid.
    pub fn update_config(
        &mut self,
        update: impl FnOnce(&mut OpenCleanerConfig),
    ) -> Result<(), Error> {
        let mut candidate = self.config.clone();
        update(&mut candidate);
        candidate.validate()?;
        self.config = candidate;
        Ok(())
    }

    /// Merge overrides into the configuration, validating the result.
    ///
    /// Scalar options are taken from `overrides`; lists are combined without
    /// duplicates. See [`OpenCleanerConfig::merge`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] if the merged configuration is invalid.
    pub fn apply_config(&mut self, overrides: OpenCleanerConfig) -> Result<(), Error> {
        let mut candidate = self.config.clone();
        candidate.merge(overrides);
        candidate.validate()?;
        self.config = candidate;
        Ok(())
    }

    /// Add an exclusion pattern.
    ///
    /// Empty patterns are rejected and duplicates are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] if the pattern is empty.
    pub fn add_exclusion(&mut self, pattern: impl Into<String>) -> Result<(), Error> {
        let pattern = pattern.into();
        if pattern.trim().is_empty() {
            return Err(Error::Config(
                "exclusion patterns must not be empty".to_string(),
            ));
        }
        if !self.config.cleaning.exclusions.contains(&pattern) {
            self.config.cleaning.exclusions.push(pattern);
        }
        Ok(())
    }

    /// Enable or disable dry-run mode.
    ///
    /// Disabling dry-run allows the cleaning engine to delete approved files.
    pub fn set_dry_run(&mut self, dry_run: bool) {
        self.config.cleaning.dry_run = dry_run;
        if dry_run {
            crate::diag!(self.diagnostics, Level::Debug, "engine", "dry-run enabled");
        } else {
            crate::diag!(
                self.diagnostics,
                Level::Warn,
                "engine",
                "dry-run disabled: cleaning will delete approved files"
            );
        }
    }

    /// Require or waive explicit approval before deletion.
    ///
    /// Waiving approval weakens a core safety guarantee; prefer keeping it on.
    pub fn set_require_approval(&mut self, require_approval: bool) {
        self.config.cleaning.require_approval = require_approval;
        if require_approval {
            crate::diag!(
                self.diagnostics,
                Level::Debug,
                "engine",
                "approval required"
            );
        } else {
            crate::diag!(
                self.diagnostics,
                Level::Warn,
                "engine",
                "approval disabled: cleaning may delete files without review"
            );
        }
    }

    /// Get the diagnostics handle.
    pub fn diagnostics(&self) -> &Diagnostics {
        &self.diagnostics
    }

    /// Get the detected platform.
    pub fn platform(&self) -> &Platform {
        &self.platform
    }

    /// Get the detected platform name (`"windows"`, `"linux"` or `"macos"`).
    pub fn platform_name(&self) -> &'static str {
        platform_name()
    }

    /// Get the host CPU architecture.
    pub fn architecture(&self) -> &'static str {
        crate::platform::architecture()
    }

    /// Permission requirements reported by the platform implementation.
    pub fn permission_requirements(&self) -> Vec<&'static str> {
        crate::platform::operations().permission_requirements()
    }

    /// Whether `path` is a protected system directory on this platform.
    ///
    /// Cleaning APIs must refuse to operate on such paths.
    pub fn is_system_dir(&self, path: impl AsRef<Path>) -> bool {
        crate::platform::operations().is_system_dir(path.as_ref())
    }

    /// Inspect read and write access for `path`.
    pub fn path_access(&self, path: impl AsRef<Path>) -> crate::platform::PathAccess {
        crate::platform::path_access(path.as_ref())
    }

    /// Get the active junk detection rule set.
    pub fn rules(&self) -> &RuleSet {
        self.detector.rules()
    }

    /// Get a mutable reference to the rule set (for registering custom rules).
    pub fn rules_mut(&mut self) -> &mut RuleSet {
        self.detector.rules_mut()
    }

    /// Get the plugin registry.
    pub fn plugins(&self) -> &PluginRegistry {
        &self.plugins
    }

    /// Get a mutable reference to the plugin registry.
    pub fn plugins_mut(&mut self) -> &mut PluginRegistry {
        &mut self.plugins
    }

    /// Whether the engine is in dry-run mode (no files will be deleted).
    pub fn is_dry_run(&self) -> bool {
        self.config.cleaning.dry_run
    }

    /// Whether the engine requires explicit approval before deletion.
    pub fn requires_approval(&self) -> bool {
        self.config.cleaning.require_approval
    }
}

/// Builder for configuring and initializing an [`Engine`].
///
/// # Examples
///
/// ```no_run
/// use opencleaner::engine::EngineBuilder;
/// use opencleaner::config::CleaningConfig;
///
/// let engine = EngineBuilder::new()
///     .cleaning_config(CleaningConfig {
///         dry_run: false,
///         require_approval: true,
///         ..CleaningConfig::default()
///     })
///     .build()
///     .expect("engine initialization failed");
/// # let _ = engine;
/// ```
#[derive(Debug, Default)]
pub struct EngineBuilder {
    config: OpenCleanerConfig,
    diagnostics: Diagnostics,
}

impl EngineBuilder {
    /// Create a builder with the default configuration.
    pub fn new() -> Self {
        EngineBuilder::default()
    }

    /// Install a diagnostics handle for the engine.
    #[must_use]
    pub fn diagnostics(mut self, diagnostics: Diagnostics) -> Self {
        self.diagnostics = diagnostics;
        self
    }

    /// Replace the full configuration.
    #[must_use]
    pub fn config(mut self, config: OpenCleanerConfig) -> Self {
        self.config = config;
        self
    }

    /// Replace the cleaning configuration.
    #[must_use]
    pub fn cleaning_config(mut self, cleaning: CleaningConfig) -> Self {
        self.config.cleaning = cleaning;
        self
    }

    /// Replace the scanning configuration.
    #[must_use]
    pub fn scan_config(mut self, scanning: ScanConfig) -> Self {
        self.config.scanning = scanning;
        self
    }

    /// Replace the platform configuration.
    #[must_use]
    pub fn platform_config(mut self, platform: crate::config::PlatformConfig) -> Self {
        self.config.platform = platform;
        self
    }

    /// Build and initialize the engine.
    ///
    /// # Errors
    ///
    /// See [`Engine::new`].
    pub fn build(self) -> Result<Engine, Error> {
        Engine::build(self.config, self.diagnostics)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_initializes_with_defaults() {
        let engine = Engine::with_defaults().expect("default initialization should succeed");

        assert!(engine.is_dry_run(), "dry-run must be the default");
        assert!(engine.requires_approval(), "approval must be the default");
        assert!(
            !engine.rules().rules().is_empty(),
            "default rule set should be loaded"
        );
        assert!(
            engine.plugins().list_ids().is_empty(),
            "no plugins are loaded at initialization"
        );
        assert_eq!(engine.platform_name(), platform_name());
    }

    #[test]
    fn engine_rejects_empty_exclusion_pattern() {
        let mut config = OpenCleanerConfig::default();
        config.cleaning.exclusions.push("   ".to_string());

        assert!(matches!(Engine::new(config), Err(Error::Config(_))));
    }

    #[test]
    fn engine_rejects_empty_extension_pattern() {
        let mut config = OpenCleanerConfig::default();
        config.scanning.extension_blacklist.push(String::new());

        assert!(matches!(Engine::new(config), Err(Error::Config(_))));
    }

    #[test]
    fn builder_overrides_cleaning_config() {
        let engine = EngineBuilder::new()
            .cleaning_config(CleaningConfig {
                dry_run: false,
                require_approval: true,
                ..CleaningConfig::default()
            })
            .build()
            .expect("builder should initialize the engine");

        assert!(!engine.is_dry_run());
        assert!(engine.requires_approval());
    }

    #[test]
    fn engine_discovers_platform_dirs_on_init() {
        let engine = Engine::with_defaults().expect("default initialization should succeed");

        #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
        assert!(
            !engine.config().platform.temp_dirs.is_empty(),
            "platform temp directories should be discovered"
        );
        assert!(!engine.config().platform.is_empty());
    }

    #[test]
    fn set_config_rejects_invalid_and_keeps_previous() {
        let mut engine = Engine::with_defaults().expect("engine should initialize");
        engine.add_exclusion("*.bak").expect("valid pattern");

        let invalid = OpenCleanerConfig {
            cleaning: CleaningConfig {
                exclusions: vec![String::new()],
                ..CleaningConfig::default()
            },
            ..OpenCleanerConfig::default()
        };

        assert!(matches!(engine.set_config(invalid), Err(Error::Config(_))));
        assert_eq!(engine.config().cleaning.exclusions, vec!["*.bak"]);
    }

    #[test]
    fn update_config_applies_valid_changes() {
        let mut engine = Engine::with_defaults().expect("engine should initialize");

        engine
            .update_config(|config| config.cleaning.include_logs = false)
            .expect("valid update");

        assert!(!engine.config().cleaning.include_logs);
    }

    #[test]
    fn add_exclusion_rejects_empty_and_dedupes() {
        let mut engine = Engine::with_defaults().expect("engine should initialize");

        assert!(engine.add_exclusion("   ").is_err());
        engine.add_exclusion("*.bak").expect("valid pattern");
        engine.add_exclusion("*.bak").expect("duplicate is ignored");

        let count = engine
            .config()
            .cleaning
            .exclusions
            .iter()
            .filter(|pattern| pattern.as_str() == "*.bak")
            .count();
        assert_eq!(count, 1);
    }

    #[test]
    fn apply_config_merges_overrides() {
        let mut engine = Engine::with_defaults().expect("engine should initialize");
        engine.add_exclusion("*.bak").expect("valid pattern");

        let overrides = OpenCleanerConfig {
            cleaning: CleaningConfig {
                dry_run: false,
                exclusions: vec!["*.bak".to_string(), "*.old".to_string()],
                ..CleaningConfig::default()
            },
            ..OpenCleanerConfig::default()
        };

        engine.apply_config(overrides).expect("valid overrides");

        let exclusions = &engine.config().cleaning.exclusions;
        assert!(exclusions.iter().any(|pattern| pattern == "*.bak"));
        assert!(exclusions.iter().any(|pattern| pattern == "*.old"));
        assert_eq!(
            exclusions
                .iter()
                .filter(|pattern| pattern.as_str() == "*.bak")
                .count(),
            1,
            "merged lists must not contain duplicates"
        );
        assert!(!engine.is_dry_run());
    }

    type Captured = std::sync::Arc<std::sync::Mutex<Vec<(Level, String)>>>;

    fn collecting_diagnostics() -> (Diagnostics, Captured) {
        let records = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let buffer = std::sync::Arc::clone(&records);
        let diagnostics = Diagnostics::with_sink(
            move |record: &crate::diagnostics::Record<'_>| {
                buffer
                    .lock()
                    .expect("lock")
                    .push((record.level, record.message()));
            },
            Level::Trace,
        );
        (diagnostics, records)
    }

    #[test]
    fn initialization_reports_platform() {
        let (diagnostics, records) = collecting_diagnostics();

        let engine = EngineBuilder::new()
            .diagnostics(diagnostics)
            .build()
            .expect("engine initializes");

        assert!(engine.diagnostics().enabled(Level::Info));
        let records = records.lock().expect("lock");
        assert!(
            records.iter().any(|(level, message)| *level == Level::Info
                && message.starts_with("platform detected"))
        );
    }

    #[test]
    fn disabling_safety_guards_emits_warnings() {
        let (diagnostics, records) = collecting_diagnostics();
        let mut engine = EngineBuilder::new()
            .diagnostics(diagnostics)
            .build()
            .expect("engine initializes");

        engine.set_dry_run(false);
        engine.set_require_approval(false);

        let warnings = records
            .lock()
            .expect("lock")
            .iter()
            .filter(|(level, _)| *level == Level::Warn)
            .count();
        assert_eq!(warnings, 2, "each disabled guard must warn");
    }

    #[test]
    fn default_engine_has_no_output() {
        let engine = Engine::with_defaults().expect("engine initializes");
        assert!(!engine.diagnostics().enabled(Level::Error));
    }

    #[test]
    fn engine_exposes_platform_capabilities() {
        let engine = Engine::with_defaults().expect("engine initializes");

        let requirements = engine.permission_requirements();
        assert_ne!(requirements.len(), 0);
        assert!(!engine.is_system_dir("opencleaner-test-relative-path"));
    }

    #[test]
    fn scan_finds_junk_in_a_directory_tree() {
        let base = std::env::temp_dir().join(format!("opencleaner-engine-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("nested")).expect("create dirs");
        std::fs::write(base.join("nested").join("session.tmp"), b"x").expect("write");
        std::fs::write(base.join("readme.txt"), b"x").expect("write");

        let engine = Engine::with_defaults().expect("engine initializes");
        let scan = engine.scan_dir(&base).expect("scan succeeds");

        assert!(
            scan.items()
                .iter()
                .any(|item| item.path().ends_with("session.tmp"))
        );
        assert!(scan.scanned_entries() >= 4);

        let report = engine.clean_approved().expect("stub cleaning never fails");
        assert!(report.is_dry_run(), "report must reflect dry-run default");
        assert_eq!(report.items_removed(), 0);
        assert_eq!(report.space_freed(), 0);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn clean_plan_respects_dry_run_configuration() {
        use crate::cleaning::{Approvals, CleaningPlan};
        use crate::model::{DetectionConfidence, JunkCategory, JunkItem};

        let base = std::env::temp_dir().join(format!("opencleaner-plan-{}", std::process::id()));
        std::fs::create_dir_all(&base).expect("create dir");
        let file = base.join("session.tmp");
        std::fs::write(&file, b"12345").expect("write");

        let items = [JunkItem::new(
            &file,
            JunkCategory::Temporary,
            DetectionConfidence::High,
            "test",
        )];
        let mut approvals = Approvals::new();
        approvals.approve(&file);
        let plan = CleaningPlan::plan(&items, &approvals).expect("plan");

        // Dry-run is the default: nothing is deleted.
        let engine = Engine::with_defaults().expect("engine initializes");
        let report = engine.clean_plan(&plan);
        assert!(report.is_dry_run());
        assert!(file.exists());
        assert_eq!(report.items_removed(), 1, "would remove");

        // Opting out of dry-run performs the removal - but only inside the
        // approved boundary.
        let mut engine = Engine::with_defaults().expect("engine initializes");
        engine.set_dry_run(false);

        let blocked = engine.clean_plan_within(&plan, std::env::temp_dir().join("elsewhere"));
        assert!(file.exists(), "outside the boundary nothing is removed");
        assert_eq!(blocked.failures().len(), 1);

        let report = engine.clean_plan_within(&plan, &base);
        assert!(!report.is_dry_run());
        assert!(!file.exists());
        assert_eq!(report.items_removed(), 1);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn custom_rules_from_config_are_active() {
        let config = OpenCleanerConfig {
            cleaning: CleaningConfig {
                custom_rules: vec!["contains crash".to_string()],
                ..CleaningConfig::default()
            },
            ..OpenCleanerConfig::default()
        };
        let engine = Engine::new(config).expect("engine initializes");

        assert!(
            engine
                .rules()
                .evaluate(std::path::Path::new("app-crash-report.txt"), 10)
                .is_some()
        );
        assert!(
            engine
                .rules()
                .evaluate(std::path::Path::new("main.rs"), 10)
                .is_none()
        );
    }

    #[test]
    fn invalid_custom_rules_are_rejected_at_initialization() {
        let config = OpenCleanerConfig {
            cleaning: CleaningConfig {
                custom_rules: vec!["bogus value".to_string()],
                ..CleaningConfig::default()
            },
            ..OpenCleanerConfig::default()
        };

        assert!(matches!(Engine::new(config), Err(Error::Config(_))));
    }

    #[test]
    fn scan_dir_with_progress_reports_the_final_state() {
        use std::sync::{Arc, Mutex};

        let base =
            std::env::temp_dir().join(format!("opencleaner-progress-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create dir");
        std::fs::write(base.join("session.tmp"), b"x").expect("write");

        let engine = Engine::with_defaults().expect("engine initializes");
        let reports = Arc::new(Mutex::new(Vec::new()));
        let buffer = Arc::clone(&reports);

        let scanned = engine
            .scan_dir_with_progress(&base, move |progress: &crate::model::ScanProgress| {
                buffer.lock().expect("lock").push(*progress);
            })
            .expect("scan");

        let reports = reports.lock().expect("lock");
        let final_report = reports.last().expect("final report");
        assert_eq!(final_report.scanned, scanned.scanned_entries());
        assert_eq!(final_report.matched, scanned.junk_count() as u64);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn parallel_engine_scan_matches_sequential() {
        let base =
            std::env::temp_dir().join(format!("opencleaner-parallel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for index in 0..5 {
            let directory = base.join(format!("dir-{index}")).join("nested");
            std::fs::create_dir_all(&directory).expect("create dir");
            std::fs::write(directory.join("session.tmp"), b"x").expect("write");
        }

        let engine = Engine::with_defaults().expect("engine initializes");
        let sequential = engine.scan_dir(&base).expect("sequential");
        let parallel = engine.scan_dir_parallel(&base, 4).expect("parallel");

        let mut sequential_paths: Vec<_> = sequential
            .items()
            .iter()
            .map(|item| item.path().to_path_buf())
            .collect();
        let mut parallel_paths: Vec<_> = parallel
            .items()
            .iter()
            .map(|item| item.path().to_path_buf())
            .collect();
        sequential_paths.sort();
        parallel_paths.sort();

        assert_eq!(sequential_paths, parallel_paths);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }
}
