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
        config.validate()?;
        let platform = current_platform()?;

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
}
