//! Plugin API types and traits.
//!
//! # Versioning policy
//!
//! Three versions are tracked independently:
//!
//! - **Crate version** (`opencleaner` on crates.io): Semantic Versioning for
//!   the Rust API. `0.x` may break between minor releases; `1.0.0` onward
//!   guarantees SemVer.
//! - **Plugin API version** ([`PluginApiVersion`]): capabilities offered to
//!   plugins. Additions bump the minor; breaking changes bump the major.
//!   A plugin runs when its major matches the host's and its minor is not
//!   newer than the host's (see [`PluginApiVersion::check`]).
//! - **Plugin ABI version** ([`crate::plugins::abi::ABI_VERSION`]): the binary
//!   layout of the C descriptor. Any layout change bumps it, and libraries
//!   with a different ABI version are rejected at load time.
//!
//! Deprecations stay usable for at least one minor release before removal.

use super::PluginMetadata;
use crate::error::Result;
use std::path::{Path, PathBuf};

/// Version of the plugin API.
///
/// Ordered by major, then minor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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

    /// Check whether a plugin targeting this version can run on `host`.
    ///
    /// Rules:
    /// - the major versions must match (breaking changes bump the major);
    /// - the plugin's minor version must not exceed the host's, since a
    ///   plugin may rely on APIs added in a newer minor release.
    pub fn check(&self, host: PluginApiVersion) -> CompatibilityReport {
        let compatible = self.major == host.major && self.minor <= host.minor;

        let reason = if self.major != host.major {
            format!(
                "major API version mismatch: plugin targets {}, host provides {}",
                self.major, host.major
            )
        } else if self.minor > host.minor {
            format!(
                "plugin requires API {}.{}, host provides only {}.{}",
                self.major, self.minor, host.major, host.minor
            )
        } else {
            format!(
                "plugin targets API {}.{}, host provides {}.{}",
                self.major, self.minor, host.major, host.minor
            )
        };

        CompatibilityReport {
            compatible,
            plugin_api: *self,
            host_api: host,
            reason,
        }
    }
}

impl Default for PluginApiVersion {
    fn default() -> Self {
        PluginApiVersion::CURRENT
    }
}

impl std::fmt::Display for PluginApiVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Result of checking a plugin's API version against the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatibilityReport {
    /// Whether the plugin can run on this host.
    pub compatible: bool,
    /// API version the plugin targets.
    pub plugin_api: PluginApiVersion,
    /// API version the host provides.
    pub host_api: PluginApiVersion,
    /// Explanation of the result.
    pub reason: String,
}

impl CompatibilityReport {
    /// Check a plugin targeting `plugin_api` against the current host.
    pub fn against_current(plugin_api: PluginApiVersion) -> Self {
        plugin_api.check(PluginApiVersion::CURRENT)
    }

    /// Turn the report into a result: the reason becomes the error.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::Error::Plugin`] when the plugin is incompatible.
    pub fn into_result(self) -> Result<Self> {
        if self.compatible {
            Ok(self)
        } else {
            Err(crate::error::Error::Plugin(self.reason))
        }
    }
}

/// Trait for plugin factories, which create plugin instances.
pub trait PluginFactory: Send + Sync {
    /// Create a new plugin instance.
    fn create(&self) -> Result<Box<dyn crate::plugins::NativePlugin>>;

    /// Get the plugin's metadata.
    fn metadata(&self) -> &PluginMetadata;

    /// Check whether the plugin is compatible with the given API version.
    ///
    /// `PluginMetadata::api_version` holds the plugin's major API version.
    fn is_compatible(&self, api_version: PluginApiVersion) -> bool {
        PluginApiVersion {
            major: self.metadata().api_version,
            minor: 0,
        }
        .check(api_version)
        .compatible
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
    fn compatibility_rules() {
        let host = PluginApiVersion { major: 1, minor: 2 };

        assert!(
            PluginApiVersion { major: 1, minor: 0 }
                .check(host)
                .compatible
        );
        assert!(
            PluginApiVersion { major: 1, minor: 2 }
                .check(host)
                .compatible
        );
        assert!(
            !PluginApiVersion { major: 1, minor: 3 }
                .check(host)
                .compatible,
            "a plugin may require a newer minor API than the host provides"
        );
        assert!(
            !PluginApiVersion { major: 2, minor: 0 }
                .check(host)
                .compatible
        );
    }

    #[test]
    fn compatibility_report_explains_the_result() {
        let minor = PluginApiVersion { major: 1, minor: 5 }.check(PluginApiVersion::CURRENT);
        assert!(!minor.compatible);
        assert!(minor.reason.contains("requires API"));
        assert_eq!(minor.host_api, PluginApiVersion::CURRENT);

        let major = PluginApiVersion { major: 9, minor: 0 }.check(PluginApiVersion::CURRENT);
        assert!(major.reason.contains("major API version mismatch"));

        assert!(
            PluginApiVersion::CURRENT
                .check(PluginApiVersion::CURRENT)
                .into_result()
                .is_ok()
        );
        assert!(minor.into_result().is_err());
    }

    #[test]
    fn against_current_uses_host_version() {
        let report = CompatibilityReport::against_current(PluginApiVersion::CURRENT);

        assert!(report.compatible);
        assert_eq!(report.host_api, PluginApiVersion::CURRENT);
    }

    #[test]
    fn versions_display_and_order() {
        let older = PluginApiVersion { major: 1, minor: 2 };
        let newer = PluginApiVersion { major: 1, minor: 3 };
        let next_major = PluginApiVersion { major: 2, minor: 0 };

        assert_eq!(older.to_string(), "1.2");
        assert!(older < newer);
        assert!(newer < next_major);
        assert_eq!(
            [next_major, older, newer].iter().min(),
            Some(&older),
            "ordering is by major, then minor"
        );
    }

    #[test]
    fn crate_version_constants_are_single_sourced() {
        assert_eq!(crate::plugin_version::CURRENT, PluginApiVersion::CURRENT);
        assert_eq!(
            crate::plugin_version::MAX_SUPPORTED_MAJOR,
            PluginApiVersion::CURRENT.major
        );
        assert_eq!(
            crate::plugins::abi::ABI_VERSION,
            PluginApiVersion::CURRENT.major,
            "ABI v1 pairs with API major 1"
        );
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
