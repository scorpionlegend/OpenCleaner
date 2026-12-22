//! Engine core functionality for `OpenCleaner`.

use crate::config::OpenCleanerConfig;
use crate::error::Error;
use std::path::Path;

/// The main `OpenCleaner` engine.
///
/// orchestrates scanning and cleaning operations.
pub struct Engine {
    config: OpenCleanerConfig,
}

impl Engine {
    /// Create a new Engine with the given configuration.
    pub fn new(config: OpenCleanerConfig) -> Result<Self, Error> {
        Ok(Engine { config })
    }

    /// Scan a directory for potential junk.
    ///
    /// This is a stub implementation. Full scanning functionality
    /// will be implemented in Phase 5 - Scanning Engine.
    pub fn scan_dir(&self, _path: impl AsRef<Path>) -> Result<(), Error> {
        // Stub: scan implementation will be added in Phase 5
        Ok(())
    }

    /// Perform approved cleaning operations.
    ///
    /// This is a stub implementation. Full cleaning functionality
    /// will be implemented in Phase 6 - Cleaning Engine.
    pub fn clean_approved(&self) -> Result<(), Error> {
        // Stub: cleaning implementation will be added in Phase 6
        Ok(())
    }

    /// Get the current configuration.
    pub fn config(&self) -> &OpenCleanerConfig {
        &self.config
    }
}
