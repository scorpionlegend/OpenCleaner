//! Plugin API types and traits for OpenCleaner.

use crate::error::Error;
use std::path::PathBuf;

/// Version of the plugin API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginApiVersion {
    /// Major version
    pub major: u32,
    /// Minor version
    pub minor: u32,
}

impl PluginApiVersion {
    /// Current stable API version.
    pub const CURRENT: PluginApiVersion = PluginApiVersion { major: 1, minor: 0 };

    /// Check if this version is compatible with the current API.
    pub fn is_compatible(&self, other: PluginApiVersion) -> bool {
        self.major == other.major // Same major version = compatible
    }
}

/// Trait for plugin factories - allows creating plugin instances.
pub trait PluginFactory: Send + Sync {
    /// Create a new plugin instance.
    fn create(&self) -> Result<Box<dyn crate::plugins::NativePlugin>>;

    /// Get the plugin's metadata.
    fn metadata(&self) -> &PluginMetadata;

    /// Check if the plugin is compatible with the current API version.
    fn is_compatible(&self, api_version: PluginApiVersion) -> bool {
        self.metadata().api_version == api_version
    }
}

/// Metadata about a plugin, as seen by the API.
#[derive(Debug, Clone)]
pub struct PluginApiInfo {
    /// Plugin identifier
    pub id: String,
    /// Plugin name
    pub name: String,
    /// Plugin version
    pub version: String,
    /// API version the plugin targets
    pub api_version: PluginApiVersion,
    /// Whether the plugin is loaded and active
    pub active: bool,
    /// Plugin description
    pub description: String,
}

/// Result of a plugin initialization check.
#[derive(Debug, Clone)]
pub struct PluginInitResult {
    /// Whether initialization succeeded
    pub success: bool,
    /// Plugin metadata (if successful)
    pub metadata: Option<PluginApiInfo>,
    /// Error message (if unsuccessful)
    pub error: Option<String>,
}

/// Trait for plugin discovery strategies.
pub trait PluginDiscovery: Send + Sync {
    /// Discover plugins in a directory.
    fn discover(directory: &PathBuf) -> Result<Vec<PluginApiInfo>>;
    /// Check if a specific plugin file is valid.
    fn is_valid_plugin_file(path: &PathBuf) -> bool;
    /// Get the standard plugin directory for the platform.
    fn standard_plugin_dir() -> PathBuf;
}

impl PluginDiscovery for () {
    fn discover(_directory: &PathBuf) -> Result<Vec<PluginApiInfo>> {
        Ok(vec![])
    }

    fn is_valid_plugin_file(_path: &PathBuf) -> bool {
        false
    }

    fn standard_plugin_dir() -> PathBuf {
        // Platform-specific default
        #[cfg(target_os = "windows")]
        {
            use std::env;
            let mut dir = env::var("APPDATA").unwrap_or_default();
            dir.push_opencleaner_plugin_dir();
            PathBuf::from(dir)
        }
        #[cfg(target_os = "linux")]
        {
            std::env::temp_dir().join("opencleaner").join("plugins")
        }
        #[cfg(target_os = "macos")]
        {
            std::env::home_dir()
                .unwrap_or_default()
                .join(".local")
                .join("share")
                .join("opencleaner")
                .join("plugins")
        }
    }
}

/// Extension trait for PathBuf to add OpenCleaner plugin directory operations.
trait PathBufExt {
    fn push_opencleaner_plugin_dir(&mut self);
}

impl PathBufExt for PathBuf {
    fn push_opencleaner_plugin_dir(&mut self) {
        // Add platform-specific plugin subdirectory
        #[cfg(target_os = "windows")]
        {
            self.push("OpenCleaner");
        }
        #[cfg(target_os = "linux")]
        {
            self.push("opencleaner");
        }
        #[cfg(target_os = "macos")]
        {
            self.push("OpenCleaner");
        }
    }
}