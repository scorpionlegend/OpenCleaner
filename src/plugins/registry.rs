//! Registry and lifecycle of loaded native plugins.

use crate::error::Error;
use crate::plugins::{NativePlugin, PluginMetadata};
use std::collections::BTreeMap;
use std::fmt;

/// Lifecycle state of a registered plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PluginState {
    /// Registered but not initialized.
    Registered,
    /// Initialized and usable.
    Initialized,
    /// Initialization failed.
    Failed,
}

impl PluginState {
    /// Short lowercase label.
    pub fn label(self) -> &'static str {
        match self {
            PluginState::Registered => "registered",
            PluginState::Initialized => "initialized",
            PluginState::Failed => "failed",
        }
    }
}

/// Public description of a registered plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginInfo {
    /// Plugin ID.
    pub id: String,
    /// Plugin name.
    pub name: String,
    /// Plugin version.
    pub version: String,
    /// Major API version.
    pub api_version: u32,
    /// Lifecycle state.
    pub state: PluginState,
    /// Whether the plugin participates in lifecycle passes.
    pub enabled: bool,
}

/// A plugin held by the registry.
struct RegisteredPlugin {
    plugin: Box<dyn NativePlugin>,
    state: PluginState,
    enabled: bool,
}

/// Manages the set of loaded plugins, indexed by plugin ID.
///
/// Ordering is deterministic: plugins are kept in ID order (`BTreeMap`), and
/// cleanup runs in reverse order.
#[derive(Default)]
pub struct PluginRegistry {
    plugins: BTreeMap<String, RegisteredPlugin>,
}

impl PluginRegistry {
    /// Register a plugin.
    ///
    /// The plugin starts in [`PluginState::Registered`]; it is enabled
    /// according to its metadata (`enabled_by_default`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Plugin`] if a plugin with the same ID is registered.
    pub fn register(&mut self, plugin: Box<dyn NativePlugin>) -> Result<(), Error> {
        let metadata = plugin.metadata().clone();
        let id = metadata.id.clone();

        if self.plugins.contains_key(&id) {
            return Err(Error::Plugin(format!("plugin already registered: {id}")));
        }

        self.plugins.insert(
            id,
            RegisteredPlugin {
                plugin,
                state: PluginState::Registered,
                enabled: metadata.enabled_by_default,
            },
        );

        Ok(())
    }

    /// Initialize every enabled plugin that is not initialized yet, in ID order.
    ///
    /// Returns one `(id, result)` pair per attempted plugin. A failure marks
    /// the plugin as [`PluginState::Failed`] and does not stop the others.
    /// Panics from a misbehaving plugin are caught and reported as errors.
    pub fn initialize_all(&mut self) -> Vec<(String, Result<(), Error>)> {
        let mut results = Vec::new();

        for (id, registered) in &mut self.plugins {
            if !registered.enabled || registered.state == PluginState::Initialized {
                continue;
            }

            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                registered.plugin.initialize()
            }))
            .unwrap_or_else(|_| {
                Err(Error::Plugin(format!(
                    "plugin `{id}` panicked during initialization"
                )))
            });

            registered.state = if result.is_ok() {
                PluginState::Initialized
            } else {
                PluginState::Failed
            };
            results.push((id.clone(), result));
        }

        results
    }

    /// Clean up every initialized plugin, in reverse ID order.
    ///
    /// Returns one `(id, result)` pair per attempted plugin. Cleaned plugins
    /// return to [`PluginState::Registered`]. Panics from a misbehaving plugin
    /// are caught and reported as errors.
    pub fn cleanup_all(&mut self) -> Vec<(String, Result<(), Error>)> {
        let mut results = Vec::new();

        for (id, registered) in self.plugins.iter_mut().rev() {
            if registered.state != PluginState::Initialized {
                continue;
            }

            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                registered.plugin.cleanup()
            }))
            .unwrap_or_else(|_| {
                Err(Error::Plugin(format!(
                    "plugin `{id}` panicked during cleanup"
                )))
            });

            registered.state = PluginState::Registered;
            results.push((id.clone(), result));
        }

        results
    }

    /// Enable or disable a plugin.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Plugin`] if the plugin is not registered.
    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> Result<(), Error> {
        self.plugins
            .get_mut(id)
            .ok_or_else(|| Error::Plugin(format!("plugin not registered: {id}")))
            .map(|registered| registered.enabled = enabled)
    }

    /// Whether a plugin is enabled.
    pub fn is_enabled(&self, id: &str) -> Option<bool> {
        self.plugins.get(id).map(|registered| registered.enabled)
    }

    /// Lifecycle state of a plugin.
    pub fn state(&self, id: &str) -> Option<PluginState> {
        self.plugins.get(id).map(|registered| registered.state)
    }

    /// Public information about one plugin.
    pub fn info(&self, id: &str) -> Option<PluginInfo> {
        self.plugins.get(id).map(|registered| PluginInfo {
            id: id.to_string(),
            name: registered.plugin.metadata().name.clone(),
            version: registered.plugin.metadata().version.clone(),
            api_version: registered.plugin.metadata().api_version,
            state: registered.state,
            enabled: registered.enabled,
        })
    }

    /// Public information about all plugins, in ID order.
    pub fn list(&self) -> Vec<PluginInfo> {
        self.plugins.keys().filter_map(|id| self.info(id)).collect()
    }

    /// Get a registered plugin by ID.
    pub fn get(&self, id: &str) -> Option<&dyn NativePlugin> {
        self.plugins
            .get(id)
            .map(|registered| registered.plugin.as_ref())
    }

    /// Get a plugin's metadata by ID.
    pub fn get_metadata(&self, id: &str) -> Option<&PluginMetadata> {
        self.plugins
            .get(id)
            .map(|registered| registered.plugin.metadata())
    }

    /// List all registered plugin IDs, in order.
    pub fn list_ids(&self) -> Vec<String> {
        self.plugins.keys().cloned().collect()
    }

    /// Unregister a plugin, dropping it (which releases its resources).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Plugin`] if no plugin with that ID is registered.
    pub fn unregister(&mut self, id: &str) -> Result<(), Error> {
        if self.plugins.remove(id).is_none() {
            return Err(Error::Plugin(format!("plugin not registered: {id}")));
        }
        Ok(())
    }

    /// Check whether a plugin is registered.
    pub fn contains(&self, id: &str) -> bool {
        self.plugins.contains_key(id)
    }

    /// Number of registered plugins.
    pub fn len(&self) -> usize {
        self.plugins.len()
    }

    /// Whether no plugins are registered.
    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }
}

impl fmt::Debug for PluginRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginRegistry")
            .field("plugins_count", &self.plugins.len())
            .field(
                "initialized",
                &self
                    .plugins
                    .values()
                    .filter(|registered| registered.state == PluginState::Initialized)
                    .count(),
            )
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::PluginOperation;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Per-test call counters (tests run in parallel, so no shared statics).
    #[derive(Clone, Default)]
    struct Counters {
        initialized: std::sync::Arc<AtomicUsize>,
        cleaned: std::sync::Arc<AtomicUsize>,
    }

    impl Counters {
        fn initialized(&self) -> usize {
            self.initialized.load(Ordering::SeqCst)
        }

        fn cleaned(&self) -> usize {
            self.cleaned.load(Ordering::SeqCst)
        }
    }

    struct TestPlugin {
        metadata: PluginMetadata,
        fail_init: bool,
        counters: Counters,
    }

    impl TestPlugin {
        fn new(id: &str) -> Self {
            TestPlugin::counted(id, Counters::default())
        }

        fn counted(id: &str, counters: Counters) -> Self {
            TestPlugin {
                metadata: PluginMetadata {
                    id: id.to_string(),
                    name: format!("Plugin {id}"),
                    version: "0.1.0".to_string(),
                    description: "test plugin".to_string(),
                    api_version: 1,
                    author: "Test".to_string(),
                    entry_point: "init".to_string(),
                    enabled_by_default: true,
                },
                fail_init: false,
                counters,
            }
        }

        fn failing(id: &str) -> Self {
            TestPlugin {
                fail_init: true,
                ..TestPlugin::new(id)
            }
        }
    }

    impl NativePlugin for TestPlugin {
        fn metadata(&self) -> &PluginMetadata {
            &self.metadata
        }

        fn initialize(&mut self) -> Result<(), Error> {
            if self.fail_init {
                return Err(Error::Plugin("init failed".to_string()));
            }
            self.counters.initialized.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn cleanup(&mut self) -> Result<(), Error> {
            self.counters.cleaned.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn handle_operation(&self, _operation: PluginOperation) -> Result<(), Error> {
            Ok(())
        }
    }

    fn registry_with(plugins: Vec<Box<dyn NativePlugin>>) -> PluginRegistry {
        let mut registry = PluginRegistry::default();
        for plugin in plugins {
            registry.register(plugin).expect("register");
        }
        registry
    }

    #[test]
    fn registration_sets_initial_state() {
        let registry = registry_with(vec![Box::new(TestPlugin::new("a"))]);

        assert_eq!(registry.state("a"), Some(PluginState::Registered));
        assert_eq!(registry.is_enabled("a"), Some(true));
        assert_eq!(registry.info("a").expect("info").name, "Plugin a");
    }

    #[test]
    fn duplicate_registration_fails() {
        let mut registry = registry_with(vec![Box::new(TestPlugin::new("a"))]);

        assert!(matches!(
            registry.register(Box::new(TestPlugin::new("a"))),
            Err(Error::Plugin(_))
        ));
    }

    #[test]
    fn initialize_all_updates_state_and_is_idempotent() {
        let counters = Counters::default();
        let mut registry = registry_with(vec![
            Box::new(TestPlugin::counted("b", counters.clone())),
            Box::new(TestPlugin::counted("a", counters.clone())),
        ]);

        let results = registry.initialize_all();

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, "a", "deterministic ID order");
        assert_eq!(results[1].0, "b");
        assert!(results.iter().all(|(_, result)| result.is_ok()));
        assert_eq!(registry.state("a"), Some(PluginState::Initialized));
        assert_eq!(counters.initialized(), 2);

        // Already initialized plugins are skipped.
        assert!(registry.initialize_all().is_empty());
        assert_eq!(counters.initialized(), 2);
    }

    #[test]
    fn disabled_plugins_are_skipped() {
        let counters = Counters::default();
        let mut registry =
            registry_with(vec![Box::new(TestPlugin::counted("a", counters.clone()))]);
        registry.set_enabled("a", false).expect("disable");

        assert!(registry.initialize_all().is_empty());
        assert_eq!(counters.initialized(), 0);
        assert_eq!(registry.state("a"), Some(PluginState::Registered));
    }

    #[test]
    fn initialization_failure_is_recorded_and_others_continue() {
        let mut registry = registry_with(vec![
            Box::new(TestPlugin::failing("a")),
            Box::new(TestPlugin::new("b")),
        ]);

        let results = registry.initialize_all();

        assert_eq!(results.len(), 2);
        assert!(results[0].1.is_err());
        assert!(results[1].1.is_ok());
        assert_eq!(registry.state("a"), Some(PluginState::Failed));
        assert_eq!(registry.state("b"), Some(PluginState::Initialized));
    }

    #[test]
    fn cleanup_all_runs_in_reverse_order() {
        let counters = Counters::default();
        let mut registry = registry_with(vec![
            Box::new(TestPlugin::counted("a", counters.clone())),
            Box::new(TestPlugin::counted("b", counters.clone())),
        ]);
        registry.initialize_all();

        let results = registry.cleanup_all();

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, "b", "cleanup runs in reverse ID order");
        assert_eq!(results[1].0, "a");
        assert_eq!(counters.cleaned(), 2);
        assert_eq!(registry.state("a"), Some(PluginState::Registered));

        // Nothing to clean up afterwards.
        assert!(registry.cleanup_all().is_empty());
    }

    #[test]
    fn enable_toggle_requires_registration() {
        let mut registry = registry_with(vec![Box::new(TestPlugin::new("a"))]);

        registry.set_enabled("a", false).expect("toggle");
        assert_eq!(registry.is_enabled("a"), Some(false));

        assert!(registry.set_enabled("missing", true).is_err());
        assert_eq!(registry.is_enabled("missing"), None);
    }

    #[test]
    fn unregister_removes_the_plugin() {
        let mut registry = registry_with(vec![Box::new(TestPlugin::new("a"))]);

        registry.unregister("a").expect("unregister");

        assert!(registry.is_empty());
        assert!(!registry.contains("a"));
        assert!(registry.unregister("a").is_err());
    }

    #[test]
    fn list_is_sorted_by_id() {
        let registry = registry_with(vec![
            Box::new(TestPlugin::new("zeta")),
            Box::new(TestPlugin::new("alpha")),
        ]);

        let ids: Vec<String> = registry.list().into_iter().map(|info| info.id).collect();
        assert_eq!(ids, vec!["alpha", "zeta"]);
        assert_eq!(registry.list_ids(), vec!["alpha", "zeta"]);
    }

    #[test]
    fn state_labels_are_stable() {
        assert_eq!(PluginState::Registered.label(), "registered");
        assert_eq!(PluginState::Initialized.label(), "initialized");
        assert_eq!(PluginState::Failed.label(), "failed");
    }

    /// A plugin that panics in every lifecycle callback.
    struct PanickingPlugin {
        metadata: PluginMetadata,
    }

    impl NativePlugin for PanickingPlugin {
        fn metadata(&self) -> &PluginMetadata {
            &self.metadata
        }

        fn initialize(&mut self) -> Result<(), Error> {
            panic!("plugin bug during init")
        }

        fn cleanup(&mut self) -> Result<(), Error> {
            panic!("plugin bug during cleanup")
        }

        fn handle_operation(&self, _operation: PluginOperation) -> Result<(), Error> {
            Ok(())
        }
    }

    #[test]
    fn panicking_plugins_are_isolated() {
        let metadata = TestPlugin::new("boom").metadata;
        let mut registry = registry_with(vec![
            Box::new(PanickingPlugin { metadata }),
            Box::new(TestPlugin::new("ok")),
        ]);

        let results = registry.initialize_all();

        assert_eq!(results.len(), 2);
        assert!(results[0].1.is_err());
        assert!(
            matches!(&results[0].1, Err(Error::Plugin(message)) if message.contains("panicked"))
        );
        assert!(results[1].1.is_ok());
        assert_eq!(registry.state("boom"), Some(PluginState::Failed));
        assert_eq!(registry.state("ok"), Some(PluginState::Initialized));
    }

    #[test]
    fn debug_shows_counts() {
        let registry = registry_with(vec![Box::new(TestPlugin::new("a"))]);
        let rendered = format!("{registry:?}");

        assert!(rendered.contains("plugins_count"));
        assert!(rendered.contains("initialized"));
    }
}
