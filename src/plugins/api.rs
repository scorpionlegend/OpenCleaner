//! Plugin API types and traits.
//!
//! The API surface is versioned through [`PluginApiVersion`]; plugins are
//! accepted only when their major version matches the host's.

use super::PluginMetadata;
use crate::error::Result;
use std::path::{Path, PathBuf};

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

    /// Check compatibility: versions are compatible when the major versions
    /// match. Minor versions are backward compatible.
    pub fn is_compatible(&self, other: PluginApiVersion) -> bool {
        self.major == other.major
    }
}

impl Default for PluginApiVersion {
    fn default() -> Self {
        PluginApiVersion::CURRENT
    }
}

/// Trait for plugin factories, which create plugin instances.
pub trait PluginFactory: Send + Sync {
    /// Create a new plugin instance.
    fn create(&self) -> Result<Box<dyn crate::plugins::NativePlugin>>;

    /// Get the plugin's metadata.
    fn metadata(&self) -> &PluginMetadata;

    /// Check whether the plugin is compatible with the given API version.
    fn is_compatible(&self, api_version: PluginApiVersion) -> bool {
        // `PluginMetadata::api_version` holds the plugin's major API version.
        self.metadata().api_version == api_version.major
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
    fn discover(directory: &Path) -> Result<Vec<PluginApiInfo>>;
    /// Check whether a file is a valid plugin library.
    fn is_valid_plugin_file(path: &Path) -> bool;
    /// The standard plugin directory for the platform.
    fn standard_plugin_dir() -> PathBuf;
}

/// Default discovery strategy using the platform's standard plugin directory.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultDiscovery;

impl PluginDiscovery for DefaultDiscovery {
    fn discover(_directory: &Path) -> Result<Vec<PluginApiInfo>> {
        // Discovery is implemented in Phase 7 - Native Plugin Architecture.
        Ok(Vec::new())
    }

    fn is_valid_plugin_file(_path: &Path) -> bool {
        false
    }

    fn standard_plugin_dir() -> PathBuf {
        #[cfg(target_os = "windows")]
        {
            std::env::var_os("APPDATA")
                .map(PathBuf::from)
                .unwrap_or_default()
                .join("OpenCleaner")
                .join("plugins")
        }
        #[cfg(target_os = "linux")]
        {
            std::env::temp_dir().join("opencleaner").join("plugins")
        }
        #[cfg(target_os = "macos")]
        {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_default()
                .join("Library")
                .join("Application Support")
                .join("OpenCleaner")
                .join("plugins")
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
        {
            std::env::temp_dir().join("opencleaner").join("plugins")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_versions_with_same_major_are_compatible() {
        let current = PluginApiVersion::CURRENT;

        assert!(current.is_compatible(PluginApiVersion { major: 1, minor: 4 }));
        assert!(!current.is_compatible(PluginApiVersion { major: 2, minor: 0 }));
    }

    #[test]
    fn default_api_version_is_current() {
        assert_eq!(PluginApiVersion::default(), PluginApiVersion::CURRENT);
    }

    #[test]
    fn standard_plugin_dir_is_not_empty() {
        assert!(
            !DefaultDiscovery::standard_plugin_dir()
                .as_os_str()
                .is_empty()
        );
    }

    #[test]
    fn discovery_finds_nothing_until_implemented() {
        let discovered =
            DefaultDiscovery::discover(Path::new(".")).expect("discovery stub never fails");
        assert_eq!(discovered.len(), 0);
        assert!(!DefaultDiscovery::is_valid_plugin_file(Path::new(
            "plugin.dll"
        )));
    }
}
