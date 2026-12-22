//! Plugin loading and discovery.
//!
//! Loading is not implemented yet (see Phase 7 in the development roadmap);
//! the functions here define the intended surface.

use crate::error::Error;
use crate::plugins::{NativePlugin, PluginMetadata};
use std::path::Path;

/// Loads native plugins from shared libraries.
pub struct PluginLoader;

impl PluginLoader {
    /// Load a plugin from a shared library path.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Plugin`] until dynamic loading is implemented.
    pub fn load(_path: &Path) -> Result<Box<dyn NativePlugin>, Error> {
        // Platform-specific dynamic loading (LoadLibrary / dlopen) is
        // planned for Phase 7 - Native Plugin Architecture.
        Err(Error::Plugin(
            "plugin loading not yet implemented".to_string(),
        ))
    }

    /// List available plugins in a directory.
    ///
    /// # Errors
    ///
    /// Currently never fails; will report I/O errors once implemented.
    pub fn discover(_directory: &Path) -> Result<Vec<PluginMetadata>, Error> {
        // Scan the directory for plugin libraries (Phase 7).
        Ok(Vec::new())
    }

    /// Validate a plugin's metadata before loading.
    ///
    /// # Errors
    ///
    /// Will return [`Error::Plugin`] for missing fields or incompatible API
    /// versions once validation is implemented.
    pub fn validate(_metadata: &PluginMetadata) -> Result<(), Error> {
        // Check required fields and API version compatibility (Phase 7).
        Ok(())
    }
}
