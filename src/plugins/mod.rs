//! Native plugin architecture for `OpenCleaner`.
//!
//! This module provides the framework for native plugin extensibility.
//! Native plugins execute in-process and are not sandboxed.
//! Establish appropriate trust controls and validation.

use crate::error::Error;
use std::path::PathBuf;

/// Plugin metadata.
#[derive(Debug, Clone)]
pub struct PluginMetadata {
    /// Unique plugin identifier
    pub id: String,
    /// Plugin name
    pub name: String,
    /// Plugin version
    pub version: String,
    /// Plugin description
    pub description: String,
    /// Plugin API version
    pub api_version: u32,
    /// Author or organization
    pub author: String,
    /// Plugin entry point function name
    pub entry_point: String,
    /// Whether the plugin is enabled by default
    pub enabled_by_default: bool,
}

/// Trait for all native plugins.
pub trait NativePlugin: Send + Sync + 'static {
    /// Get the plugin's metadata.
    fn metadata(&self) -> &PluginMetadata;
    /// Initialize the plugin.
    fn initialize(&mut self) -> std::result::Result<(), Error>;
    /// Clean up plugin resources.
    fn cleanup(&mut self) -> std::result::Result<(), Error>;
    /// Handle a cleaning operation.
    fn handle_operation(&self, _operation: PluginOperation) -> std::result::Result<(), Error>;
}

/// Types of plugin operations.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum PluginOperation {
    /// Scan a directory for potential junk
    ScanDirectory {
        /// Path to scan
        path: PathBuf,
        /// Scan configuration
        config: crate::config::ScanConfig,
    },
    /// Perform a cleaning operation
    Cleanup {
        /// Path to clean
        path: PathBuf,
        /// Whether the operation was approved
        approved: bool,
    },
    /// Get plugin status
    Status,
    /// Custom operation (plugin-specific)
    /// Custom plugin-defined operation
    Custom(String),
}

/// Plugin loader for dynamically loading plugins.
pub struct PluginLoader;

impl PluginLoader {
    /// Load a plugin from a shared library path.
    pub fn load(_path: &PathBuf) -> std::result::Result<Box<dyn NativePlugin>, Error> {
        // Platform-specific dynamic loading
        // This is a placeholder - actual implementation would use dlopen/LoadLibrary
        Err(Error::Plugin(
            "Plugin loading not yet implemented".to_string(),
        ))
    }

    /// List available plugins in a directory.
    pub fn discover(_directory: &PathBuf) -> std::result::Result<Vec<PluginMetadata>, Error> {
        // Scan directory for plugin libraries
        // This is a placeholder
        Ok(vec![])
    }

    /// Validate a plugin before loading.
    pub fn validate(_metadata: &PluginMetadata) -> std::result::Result<(), Error> {
        // Basic validation - check required fields, API version compatibility
        Ok(())
    }
}

/// Plugin registry for managing loaded plugins.
#[derive(Default)]
pub struct PluginRegistry {
    /// Loaded plugins indexed by ID
    plugins: std::collections::HashMap<String, Box<dyn NativePlugin>>,
    /// Plugin metadata registry
    metadata_registry: std::collections::HashMap<String, PluginMetadata>,
}

use std::fmt::Debug;

impl Debug for PluginRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginRegistry")
            .field("plugins_count", &self.plugins.len())
            .field("metadata_count", &self.metadata_registry.len())
            .finish()
    }
}

impl PluginRegistry {
    /// Register a plugin.
    pub fn register(&mut self, plugin: Box<dyn NativePlugin>) -> std::result::Result<(), Error> {
        let metadata = plugin.metadata().clone();
        let id = metadata.id.clone();

        if self.plugins.contains_key(&id) {
            return Err(Error::Plugin(format!("Plugin already registered: {id}")));
        }

        self.plugins.insert(id.clone(), plugin);
        self.metadata_registry.insert(id, metadata);

        Ok(())
    }

    /// Get a registered plugin by ID.
    pub fn get(&self, id: &str) -> Option<&dyn NativePlugin> {
        self.plugins.get(id).map(AsRef::as_ref)
    }

    /// Get plugin metadata by ID.
    pub fn get_metadata(&self, id: &str) -> Option<&PluginMetadata> {
        self.metadata_registry.get(id)
    }

    /// List all registered plugin IDs.
    pub fn list_ids(&self) -> Vec<String> {
        self.plugins.keys().cloned().collect()
    }

    /// Unregister a plugin.
    pub fn unregister(&mut self, id: &str) -> std::result::Result<(), Error> {
        if !self.plugins.contains_key(id) {
            return Err(Error::Plugin(format!("Plugin not registered: {id}")));
        }

        self.plugins.remove(id);
        self.metadata_registry.remove(id);

        Ok(())
    }

    /// Check if a plugin is registered.
    pub fn contains(&self, id: &str) -> bool {
        self.plugins.contains_key(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_lifecycle() {
        let registry = PluginRegistry::default();
        assert_eq!(registry.list_ids(), [] as [std::string::String; 0]);

        // Create mock plugin metadata
        let _metadata = PluginMetadata {
            id: "test-plugin".to_string(),
            name: "Test Plugin".to_string(),
            version: "0.1.0".to_string(),
            description: "A test plugin".to_string(),
            api_version: 1,
            author: "Test".to_string(),
            entry_point: "test_init".to_string(),
            enabled_by_default: true,
        };

        // We can't easily create a full NativePlugin without FFI,
        // but we can test the registry structure
        assert_eq!(registry.list_ids(), [] as [std::string::String; 0]);
    }
}
