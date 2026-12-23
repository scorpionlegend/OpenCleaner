//! Native plugin architecture for `OpenCleaner`.
//!
//! This module provides the framework for native plugin extensibility:
//!
//! - [`api`] - API versioning, discovery and factory traits
//! - [`loader`] - loading and discovery of plugin libraries
//! - [`registry`] - the set of loaded plugins
//!
//! Native plugins execute in-process and are **not sandboxed**, so
//! appropriate trust controls and validation are required.

pub mod abi;
pub mod api;
pub mod loader;
pub mod registry;

use crate::error::Error;
use std::path::PathBuf;

pub use api::{CompatibilityReport, PluginApiVersion, PluginFactory};
pub use loader::{
    LoadedPlugin, PluginLoader, PluginProvider, StaticPlugins, is_plugin_library, library_extension,
};
pub use registry::{PluginInfo, PluginRegistry, PluginState};

/// Metadata describing a native plugin.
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
    /// Major plugin API version the plugin targets
    pub api_version: u32,
    /// Author or organization
    pub author: String,
    /// Plugin entry point function name
    pub entry_point: String,
    /// Whether the plugin is enabled by default
    pub enabled_by_default: bool,
}

/// Trait implemented by every native plugin.
pub trait NativePlugin: Send + Sync + 'static {
    /// Get the plugin's metadata.
    fn metadata(&self) -> &PluginMetadata;
    /// Initialize the plugin.
    fn initialize(&mut self) -> Result<(), Error>;
    /// Clean up plugin resources.
    fn cleanup(&mut self) -> Result<(), Error>;
    /// Handle a plugin operation.
    fn handle_operation(&self, _operation: PluginOperation) -> Result<(), Error>;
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
    /// Custom plugin-defined operation
    Custom(String),
}
