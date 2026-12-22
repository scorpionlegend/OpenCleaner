//! Registry of loaded native plugins.

use crate::error::Error;
use crate::plugins::{NativePlugin, PluginMetadata};
use std::collections::HashMap;
use std::fmt;

/// Manages the set of loaded plugins, indexed by plugin ID.
#[derive(Default)]
pub struct PluginRegistry {
    plugins: HashMap<String, Box<dyn NativePlugin>>,
    metadata: HashMap<String, PluginMetadata>,
}

impl PluginRegistry {
    /// Register a plugin.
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

        self.plugins.insert(id.clone(), plugin);
        self.metadata.insert(id, metadata);

        Ok(())
    }

    /// Get a registered plugin by ID.
    pub fn get(&self, id: &str) -> Option<&dyn NativePlugin> {
        self.plugins.get(id).map(AsRef::as_ref)
    }

    /// Get a plugin's metadata by ID.
    pub fn get_metadata(&self, id: &str) -> Option<&PluginMetadata> {
        self.metadata.get(id)
    }

    /// List all registered plugin IDs.
    pub fn list_ids(&self) -> Vec<String> {
        self.plugins.keys().cloned().collect()
    }

    /// Unregister a plugin.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Plugin`] if no plugin with that ID is registered.
    pub fn unregister(&mut self, id: &str) -> Result<(), Error> {
        if !self.plugins.contains_key(id) {
            return Err(Error::Plugin(format!("plugin not registered: {id}")));
        }

        self.plugins.remove(id);
        self.metadata.remove(id);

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
            .field("metadata_count", &self.metadata.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_registry_has_no_plugins() {
        let registry = PluginRegistry::default();

        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);
        assert_eq!(registry.list_ids().len(), 0);
        assert!(registry.get("missing").is_none());
        assert!(registry.get_metadata("missing").is_none());
        assert!(!registry.contains("missing"));
    }

    #[test]
    fn unregistering_unknown_plugin_fails() {
        let mut registry = PluginRegistry::default();

        assert!(matches!(
            registry.unregister("missing"),
            Err(Error::Plugin(_))
        ));
    }

    #[test]
    fn debug_shows_counts() {
        let registry = PluginRegistry::default();
        assert!(format!("{registry:?}").contains("plugins_count"));
    }
}
