//! Plugin loading and discovery.
//!
//! # Status
//!
//! Plugins are loaded from a [`PluginProvider`]: the host application supplies
//! plugin factories (statically linked plugins, or instances it created with
//! its own loader). The loader also discovers plugin *library files* on disk.
//!
//! Loading a plugin from a shared library (`LoadLibrary` / `dlopen`) requires
//! the carefully versioned C-compatible ABI boundary described in the
//! development roadmap. That boundary needs `unsafe` FFI access, so it is not
//! implemented yet - [`PluginLoader::load`] reports this explicitly.

use crate::error::{Error, IoResultExt};
use crate::plugins::{
    NativePlugin, PluginApiVersion, PluginFactory, PluginMetadata, PluginRegistry,
};
use std::path::{Path, PathBuf};

/// File extension of plugin shared libraries on this platform.
pub fn library_extension() -> &'static str {
    if cfg!(windows) {
        "dll"
    } else if cfg!(target_os = "macos") {
        "dylib"
    } else {
        "so"
    }
}

/// Whether a path looks like a plugin shared library for this platform.
pub fn is_plugin_library(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case(library_extension()))
}

/// Supplies plugin instances to the loader.
///
/// Implementations are provided by the host application, which decides where
/// plugins come from (static linking, its own dynamic loader, tests, ...).
pub trait PluginProvider {
    /// Metadata of every available plugin.
    fn list(&self) -> Vec<PluginMetadata>;

    /// Create a plugin instance by ID.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Plugin`] when no plugin with that ID exists or the
    /// plugin cannot be created.
    fn create(&self, id: &str) -> Result<Box<dyn NativePlugin>, Error>;
}

/// A [`PluginProvider`] backed by in-memory factories.
#[derive(Default)]
pub struct StaticPlugins {
    factories: Vec<Box<dyn PluginFactory>>,
}

impl StaticPlugins {
    /// An empty provider.
    pub fn new() -> Self {
        StaticPlugins::default()
    }

    /// Add a plugin factory.
    pub fn add(&mut self, factory: Box<dyn PluginFactory>) {
        self.factories.push(factory);
    }

    /// Add a plugin factory, chainable.
    #[must_use]
    pub fn with_factory(mut self, factory: Box<dyn PluginFactory>) -> Self {
        self.add(factory);
        self
    }

    /// Number of available plugins.
    pub fn len(&self) -> usize {
        self.factories.len()
    }

    /// Whether no plugin is available.
    pub fn is_empty(&self) -> bool {
        self.factories.is_empty()
    }
}

impl PluginProvider for StaticPlugins {
    fn list(&self) -> Vec<PluginMetadata> {
        self.factories
            .iter()
            .map(|factory| factory.metadata().clone())
            .collect()
    }

    fn create(&self, id: &str) -> Result<Box<dyn NativePlugin>, Error> {
        self.factories
            .iter()
            .find(|factory| factory.metadata().id == id)
            .ok_or_else(|| Error::Plugin(format!("plugin not found: {id}")))?
            .create()
    }
}

/// Loads native plugins.
pub struct PluginLoader;

impl PluginLoader {
    /// Discover plugin library files in `directory` (sorted by path).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] when the directory cannot be read.
    pub fn discover_libraries(directory: &Path) -> Result<Vec<PathBuf>, Error> {
        let entries =
            std::fs::read_dir(directory).with_fs_context("read plugin directory", directory)?;

        let mut libraries: Vec<PathBuf> = entries
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.is_file() && is_plugin_library(path))
            .collect();
        libraries.sort();

        Ok(libraries)
    }

    /// Validate plugin metadata before loading.
    ///
    /// Requires a non-empty ID, name and version, and a matching major API
    /// version.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Plugin`] when a required field is empty or the API
    /// version is incompatible.
    pub fn validate(metadata: &PluginMetadata) -> Result<(), Error> {
        for (field, value) in [
            ("id", &metadata.id),
            ("name", &metadata.name),
            ("version", &metadata.version),
        ] {
            if value.trim().is_empty() {
                return Err(Error::Plugin(format!("plugin {field} must not be empty")));
            }
        }

        if metadata.api_version != PluginApiVersion::CURRENT.major {
            return Err(Error::Plugin(format!(
                "incompatible plugin API version {} (expected {})",
                metadata.api_version,
                PluginApiVersion::CURRENT.major
            )));
        }

        Ok(())
    }

    /// Load every plugin of `provider` into `registry`.
    ///
    /// Each plugin is validated and created independently; failures do not
    /// stop the rest. The results are returned in provider order.
    pub fn load_all(
        provider: &dyn PluginProvider,
        registry: &mut PluginRegistry,
    ) -> Vec<Result<(), Error>> {
        provider
            .list()
            .iter()
            .map(|metadata| {
                Self::validate(metadata)
                    .and_then(|()| provider.create(&metadata.id))
                    .and_then(|plugin| registry.register(plugin))
            })
            .collect()
    }

    /// Load a plugin from a shared library path.
    ///
    /// # Errors
    ///
    /// Always returns [`Error::Unsupported`] for now: dynamic loading needs
    /// the C-compatible ABI boundary, which is not implemented yet.
    pub fn load(_path: &Path) -> Result<Box<dyn NativePlugin>, Error> {
        Err(Error::Unsupported(
            "dynamic plugin loading requires the C ABI boundary, not implemented yet".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::PluginOperation;

    struct TestPlugin {
        metadata: PluginMetadata,
    }

    impl NativePlugin for TestPlugin {
        fn metadata(&self) -> &PluginMetadata {
            &self.metadata
        }

        fn initialize(&mut self) -> Result<(), Error> {
            Ok(())
        }

        fn cleanup(&mut self) -> Result<(), Error> {
            Ok(())
        }

        fn handle_operation(&self, _operation: PluginOperation) -> Result<(), Error> {
            Ok(())
        }
    }

    struct TestFactory {
        metadata: PluginMetadata,
    }

    impl TestFactory {
        fn new(id: &str) -> Self {
            TestFactory {
                metadata: PluginMetadata {
                    id: id.to_string(),
                    name: "Test Plugin".to_string(),
                    version: "0.1.0".to_string(),
                    description: "test".to_string(),
                    api_version: PluginApiVersion::CURRENT.major,
                    author: "Test".to_string(),
                    entry_point: "test_init".to_string(),
                    enabled_by_default: true,
                },
            }
        }

        fn with_api_version(mut self, api_version: u32) -> Self {
            self.metadata.api_version = api_version;
            self
        }
    }

    impl PluginFactory for TestFactory {
        fn create(&self) -> Result<Box<dyn NativePlugin>, Error> {
            Ok(Box::new(TestPlugin {
                metadata: self.metadata.clone(),
            }))
        }

        fn metadata(&self) -> &PluginMetadata {
            &self.metadata
        }
    }

    fn workspace(name: &str) -> PathBuf {
        let base =
            std::env::temp_dir().join(format!("opencleaner-plugin-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create workspace");
        base
    }

    #[test]
    fn library_extension_matches_the_host() {
        if cfg!(windows) {
            assert_eq!(library_extension(), "dll");
        } else if cfg!(target_os = "macos") {
            assert_eq!(library_extension(), "dylib");
        } else {
            assert_eq!(library_extension(), "so");
        }
    }

    #[test]
    fn plugin_libraries_are_recognized_by_extension() {
        let extension = library_extension();

        assert!(is_plugin_library(Path::new(&format!("plugin.{extension}"))));
        assert!(is_plugin_library(Path::new(&format!(
            "plugin.{}",
            extension.to_uppercase()
        ))));
        assert!(!is_plugin_library(Path::new("plugin.txt")));
        assert!(!is_plugin_library(Path::new("plugin")));
    }

    #[test]
    fn discover_libraries_finds_only_plugin_libraries_sorted() {
        let base = workspace("discover");
        let extension = library_extension();
        std::fs::write(base.join(format!("zeta.{extension}")), b"x").expect("write");
        std::fs::write(base.join(format!("alpha.{extension}")), b"x").expect("write");
        std::fs::write(base.join("notes.txt"), b"x").expect("write");
        std::fs::create_dir_all(base.join(format!("subdir.{extension}"))).expect("create dir");

        let found = PluginLoader::discover_libraries(&base).expect("discovery");

        assert_eq!(found.len(), 2, "only plugin library files");
        assert!(found[0].ends_with(format!("alpha.{extension}")));
        assert!(found[1].ends_with(format!("zeta.{extension}")));

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn discover_libraries_reports_missing_directory() {
        let missing = std::env::temp_dir().join("opencleaner-missing-plugin-dir");

        let error = PluginLoader::discover_libraries(&missing).expect_err("must fail");

        assert!(error.is_io());
        assert_eq!(error.path(), Some(missing.as_path()));
    }

    #[test]
    fn validate_accepts_complete_metadata() {
        assert!(PluginLoader::validate(TestFactory::new("demo").metadata()).is_ok());
    }

    #[test]
    fn validate_rejects_incomplete_metadata() {
        let mut factory = TestFactory::new("demo");
        factory.metadata.id = "   ".to_string();
        assert!(PluginLoader::validate(&factory.metadata).is_err());

        let empty_version = TestFactory::new("demo");
        let mut metadata = empty_version.metadata.clone();
        metadata.version = String::new();
        assert!(PluginLoader::validate(&metadata).is_err());
    }

    #[test]
    fn validate_rejects_incompatible_api_version() {
        let metadata = TestFactory::new("demo").with_api_version(99).metadata;

        let error = PluginLoader::validate(&metadata).expect_err("must fail");
        assert!(matches!(error, Error::Plugin(message) if message.contains("API version")));
    }

    #[test]
    fn load_all_registers_every_plugin() {
        let provider = StaticPlugins::new()
            .with_factory(Box::new(TestFactory::new("one")))
            .with_factory(Box::new(TestFactory::new("two")));
        let mut registry = PluginRegistry::default();

        let results = PluginLoader::load_all(&provider, &mut registry);

        assert_eq!(results.len(), 2);
        assert!(results.iter().all(std::result::Result::is_ok));
        assert_eq!(registry.len(), 2);
        assert!(registry.contains("one"));
        assert!(registry.contains("two"));
    }

    #[test]
    fn load_all_continues_after_failures() {
        let provider = StaticPlugins::new()
            .with_factory(Box::new(TestFactory::new("good")))
            .with_factory(Box::new(TestFactory::new("bad").with_api_version(99)));
        let mut registry = PluginRegistry::default();

        let results = PluginLoader::load_all(&provider, &mut registry);

        assert!(results[0].is_ok());
        assert!(results[1].is_err());
        assert_eq!(registry.len(), 1);
        assert!(registry.contains("good"));
        assert!(!registry.contains("bad"));
    }

    #[test]
    fn provider_reports_unknown_plugin() {
        let provider = StaticPlugins::new();

        assert!(matches!(provider.create("missing"), Err(Error::Plugin(_))));
        assert!(provider.is_empty());
    }

    #[test]
    fn dynamic_loading_is_explicitly_unsupported() {
        match PluginLoader::load(Path::new("plugin.dll")) {
            Err(Error::Unsupported(message)) => assert!(message.contains("ABI")),
            Err(other) => panic!("unexpected error: {other}"),
            Ok(_) => panic!("dynamic loading must not succeed yet"),
        }
    }
}
