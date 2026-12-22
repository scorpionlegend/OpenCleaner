//! Engine core functionality for `OpenCleaner`.

use crate::config::{CleaningConfig, OpenCleanerConfig, ScanConfig};
use crate::error::Error;
use crate::platform::{Platform, current_platform, platform_name};
use crate::plugins::PluginRegistry;
use crate::rules::RuleSet;
use std::path::Path;

/// The main `OpenCleaner` engine.
///
/// The engine owns the configuration, the detected platform, the active rule
/// set and the plugin registry. It orchestrates scanning and cleaning.
#[derive(Debug)]
pub struct Engine {
    config: OpenCleanerConfig,
    platform: Platform,
    rules: RuleSet,
    plugins: PluginRegistry,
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
        let mut config = config;
        config.validate()?;
        let platform = current_platform()?;

        // Populate platform directories with discovered defaults when unset.
        if config.platform.is_empty() {
            config.platform = crate::config::PlatformConfig::discover();
        }

        Ok(Engine {
            config,
            platform,
            rules: RuleSet::default(),
            plugins: PluginRegistry::default(),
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

    /// Scan a directory for potential junk.
    ///
    /// This is a stub implementation. Full scanning functionality
    /// will be implemented in Phase 5 - Scanning Engine.
    ///
    /// # Errors
    ///
    /// Currently never fails; will report I/O errors once implemented.
    pub fn scan_dir(&self, _path: impl AsRef<Path>) -> Result<(), Error> {
        // Stub: scan implementation will be added in Phase 5
        Ok(())
    }

    /// Perform approved cleaning operations.
    ///
    /// This is a stub implementation. Full cleaning functionality
    /// will be implemented in Phase 6 - Cleaning Engine.
    ///
    /// # Errors
    ///
    /// Currently never fails; will report permission and I/O errors once implemented.
    pub fn clean_approved(&self) -> Result<(), Error> {
        // Stub: cleaning implementation will be added in Phase 6
        Ok(())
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
    }

    /// Require or waive explicit approval before deletion.
    ///
    /// Waiving approval weakens a core safety guarantee; prefer keeping it on.
    pub fn set_require_approval(&mut self, require_approval: bool) {
        self.config.cleaning.require_approval = require_approval;
    }

    /// Get the detected platform.
    pub fn platform(&self) -> &Platform {
        &self.platform
    }

    /// Get the detected platform name (`"windows"`, `"linux"` or `"macos"`).
    pub fn platform_name(&self) -> &'static str {
        platform_name()
    }

    /// Get the active junk detection rule set.
    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    /// Get a mutable reference to the rule set (for registering custom rules).
    pub fn rules_mut(&mut self) -> &mut RuleSet {
        &mut self.rules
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
}

impl EngineBuilder {
    /// Create a builder with the default configuration.
    pub fn new() -> Self {
        EngineBuilder::default()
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
        Engine::new(self.config)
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
}
