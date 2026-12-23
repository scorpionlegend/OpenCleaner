//! Plugin loading and discovery.
//!
//! Two loading paths exist:
//!
//! - [`PluginLoader::load`] loads a native plugin from a shared library
//!   through the C ABI described in [`crate::plugins::abi`].
//! - [`PluginLoader::load_all`] loads plugin instances supplied by a
//!   [`PluginProvider`], for plugins linked into the host binary.
//!
//! Both paths validate metadata and register into a [`PluginRegistry`].
//!
//! # Security
//!
//! Native plugins run in-process and are **not sandboxed**. Only load
//! libraries you trust.
#![allow(unsafe_code)] // Loading native libraries crosses an FFI boundary.

use crate::error::{Error, IoResultExt};
use crate::plugins::abi::{ABI_VERSION, INIT_SYMBOL, PluginDescriptorV1, PluginInitFn};
use crate::plugins::{
    NativePlugin, PluginApiVersion, PluginFactory, PluginMetadata, PluginOperation, PluginRegistry,
};
use libloading::{Library, Symbol};
use std::ffi::{CStr, CString, c_char};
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

/// A native plugin loaded from a shared library.
///
/// The library stays loaded while this value is alive. Dropping it calls the
/// plugin's `cleanup` (unless already called) and `release` callbacks, then
/// unloads the library.
pub struct LoadedPlugin {
    plugin: DescriptorPlugin,
    // Declared after `plugin`: the plugin is released before the library unloads.
    _library: Library,
    path: PathBuf,
}

impl LoadedPlugin {
    /// Path of the loaded library.
    pub fn library_path(&self) -> &Path {
        &self.path
    }
}

impl NativePlugin for LoadedPlugin {
    fn metadata(&self) -> &PluginMetadata {
        self.plugin.metadata()
    }

    fn initialize(&mut self) -> Result<(), Error> {
        self.plugin.initialize()
    }

    fn cleanup(&mut self) -> Result<(), Error> {
        self.plugin.cleanup()
    }

    fn handle_operation(&self, operation: PluginOperation) -> Result<(), Error> {
        self.plugin.handle_operation(operation)
    }
}

impl std::fmt::Debug for LoadedPlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedPlugin")
            .field("path", &self.path)
            .field("metadata", self.plugin.metadata())
            .finish_non_exhaustive()
    }
}

/// Adapts a C descriptor to the Rust plugin interface.
struct DescriptorPlugin {
    metadata: PluginMetadata,
    descriptor: *const PluginDescriptorV1,
    cleaned: bool,
}

// SAFETY: the ABI contract requires plugin callbacks to be thread-safe, so
// the descriptor may be used from any thread.
unsafe impl Send for DescriptorPlugin {}
// SAFETY: as above.
unsafe impl Sync for DescriptorPlugin {}

impl DescriptorPlugin {
    /// Validate and adapt a descriptor.
    ///
    /// # Safety
    ///
    /// `descriptor` must be null or point to a valid [`PluginDescriptorV1`]
    /// that stays valid until its `release` callback is called.
    unsafe fn from_descriptor(descriptor: *const PluginDescriptorV1) -> Result<Self, Error> {
        if descriptor.is_null() {
            return Err(Error::Plugin(
                "plugin entry point returned a null descriptor".to_string(),
            ));
        }

        // SAFETY: non-null and valid for the duration of the plugin.
        let raw = unsafe { &*descriptor };

        if raw.api_version != ABI_VERSION {
            return Err(Error::Plugin(format!(
                "incompatible plugin ABI version {} (expected {ABI_VERSION})",
                raw.api_version
            )));
        }

        let metadata = PluginMetadata {
            // SAFETY: string pointers are validated by `read_c_string`.
            id: unsafe { read_c_string(raw.id, "id") }?,
            name: unsafe { read_c_string(raw.name, "name") }?,
            version: unsafe { read_c_string(raw.version, "version") }?,
            description: unsafe { read_c_string(raw.description, "description") }?,
            api_version: raw.api_version,
            author: String::new(),
            entry_point: "opencleaner_plugin_init".to_string(),
            enabled_by_default: true,
        };
        PluginLoader::validate(&metadata)?;

        Ok(DescriptorPlugin {
            metadata,
            descriptor,
            cleaned: false,
        })
    }

    /// The validated descriptor.
    fn descriptor(&self) -> &PluginDescriptorV1 {
        // SAFETY: validated as non-null and kept valid until release.
        unsafe { &*self.descriptor }
    }
}

impl NativePlugin for DescriptorPlugin {
    fn metadata(&self) -> &PluginMetadata {
        &self.metadata
    }

    fn initialize(&mut self) -> Result<(), Error> {
        let Some(initialize) = self.descriptor().initialize else {
            return Ok(());
        };

        // SAFETY: callback and state come from a validated descriptor.
        let code = unsafe { initialize(self.descriptor().state) };
        if code == 0 {
            Ok(())
        } else {
            Err(Error::Plugin(format!(
                "plugin `{}` initialization failed with code {code}",
                self.metadata.id
            )))
        }
    }

    fn cleanup(&mut self) -> Result<(), Error> {
        self.cleaned = true;
        let Some(cleanup) = self.descriptor().cleanup else {
            return Ok(());
        };

        // SAFETY: callback and state come from a validated descriptor.
        let code = unsafe { cleanup(self.descriptor().state) };
        if code == 0 {
            Ok(())
        } else {
            Err(Error::Plugin(format!(
                "plugin `{}` cleanup failed with code {code}",
                self.metadata.id
            )))
        }
    }

    fn handle_operation(&self, operation: PluginOperation) -> Result<(), Error> {
        let Some(handle) = self.descriptor().handle else {
            return Ok(());
        };

        let label = operation_label(&operation);
        let label = CString::new(label)
            .map_err(|_| Error::Plugin("operation label contains a NUL byte".to_string()))?;

        // SAFETY: callback and state come from a validated descriptor and the
        // label is a valid NUL-terminated string for the duration of the call.
        let code = unsafe { handle(self.descriptor().state, label.as_ptr()) };
        if code == 0 {
            Ok(())
        } else {
            Err(Error::Plugin(format!(
                "plugin `{}` failed to handle the operation (code {code})",
                self.metadata.id
            )))
        }
    }
}

impl Drop for DescriptorPlugin {
    fn drop(&mut self) {
        let descriptor = self.descriptor();

        if !self.cleaned {
            if let Some(cleanup) = descriptor.cleanup {
                // SAFETY: callback and state come from a validated descriptor.
                let _ = unsafe { cleanup(descriptor.state) };
            }
        }

        if let Some(release) = descriptor.release {
            // SAFETY: `drop` runs exactly once, so release is called exactly once.
            unsafe { release(descriptor.state) };
        }
    }
}

/// Stable ABI label for an operation.
fn operation_label(operation: &PluginOperation) -> String {
    match operation {
        PluginOperation::Status => "status".to_string(),
        PluginOperation::ScanDirectory { path, .. } => format!("scan:{}", path.display()),
        PluginOperation::Cleanup { path, approved } => {
            format!("cleanup:{}:{approved}", path.display())
        }
        PluginOperation::Custom(name) => format!("custom:{name}"),
    }
}

/// Read a NUL-terminated UTF-8 string from a descriptor field.
///
/// # Safety
///
/// `pointer` must be null or point to a valid NUL-terminated string.
unsafe fn read_c_string(pointer: *const c_char, field: &str) -> Result<String, Error> {
    if pointer.is_null() {
        return Err(Error::Plugin(format!(
            "plugin descriptor has a null {field}"
        )));
    }

    // SAFETY: guaranteed by the caller.
    let value = unsafe { CStr::from_ptr(pointer) };
    value
        .to_str()
        .map(str::to_string)
        .map_err(|_| Error::Plugin(format!("plugin {field} is not valid UTF-8")))
}

/// A plugin found on disk.
#[derive(Debug, Clone)]
pub struct DiscoveredPlugin {
    /// Path of the plugin library.
    pub path: PathBuf,
    /// Metadata reported by the plugin.
    pub metadata: PluginMetadata,
}

/// Outcome of a discovery pass.
///
/// Invalid libraries do not abort discovery: they are reported in
/// [`DiscoveryOutcome::errors`].
#[derive(Debug, Default)]
pub struct DiscoveryOutcome {
    plugins: Vec<DiscoveredPlugin>,
    errors: Vec<(PathBuf, Error)>,
}

impl DiscoveryOutcome {
    /// The discovered plugins, in path order.
    pub fn plugins(&self) -> &[DiscoveredPlugin] {
        &self.plugins
    }

    /// Libraries that could not be inspected, with their errors.
    pub fn errors(&self) -> &[(PathBuf, Error)] {
        &self.errors
    }

    /// Number of discovered plugins.
    pub fn len(&self) -> usize {
        self.plugins.len()
    }

    /// Whether no plugin was discovered.
    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }
}

/// Loads native plugins.
pub struct PluginLoader;

impl PluginLoader {
    /// Load a native plugin from a shared library.
    ///
    /// Resolves the ABI entry point, validates the descriptor and returns an
    /// adapter whose callbacks invoke the plugin.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Plugin`] when the library cannot be loaded, the entry
    /// point is missing, or the descriptor is invalid or incompatible.
    pub fn load(path: &Path) -> Result<LoadedPlugin, Error> {
        let library = Self::open_library(path)?;

        let plugin = {
            // The symbol borrows the library, so it is dropped before the
            // library is moved into the result.
            let init: Symbol<'_, PluginInitFn> =
                unsafe { library.get(INIT_SYMBOL) }.map_err(|error| {
                    Error::Plugin(format!(
                        "missing plugin entry point in {}: {error}",
                        path.display()
                    ))
                })?;

            // SAFETY: the entry point follows the ABI contract, which is
            // validated by `from_descriptor`.
            let descriptor = unsafe { init() };
            // SAFETY: validated by `from_descriptor` before use.
            unsafe { DescriptorPlugin::from_descriptor(descriptor) }?
        };

        Ok(LoadedPlugin {
            plugin,
            _library: library,
            path: path.to_path_buf(),
        })
    }

    /// Open a shared library.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Plugin`] when the library cannot be loaded.
    fn open_library(path: &Path) -> Result<Library, Error> {
        // SAFETY: loading a shared library runs its code; callers are trusted
        // to pass a plugin they are willing to execute.
        unsafe { Library::new(path) }.map_err(|error| {
            Error::Plugin(format!(
                "failed to load plugin library {}: {error}",
                path.display()
            ))
        })
    }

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

    /// Inspect a plugin library and return its metadata.
    ///
    /// The library is loaded, inspected and unloaded again: its `cleanup` and
    /// `release` callbacks run when it is dropped.
    ///
    /// # Errors
    ///
    /// See [`PluginLoader::load`].
    pub fn inspect(path: &Path) -> Result<PluginMetadata, Error> {
        let plugin = Self::load(path)?;
        Ok(plugin.metadata().clone())
    }

    /// Discover plugins in `directory`.
    ///
    /// Every plugin library is inspected; failures are collected instead of
    /// aborting the pass.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] when the directory cannot be read.
    pub fn discover(directory: &Path) -> Result<DiscoveryOutcome, Error> {
        let mut outcome = DiscoveryOutcome::default();

        for library in Self::discover_libraries(directory)? {
            match Self::inspect(&library) {
                Ok(metadata) => outcome.plugins.push(DiscoveredPlugin {
                    path: library,
                    metadata,
                }),
                Err(error) => outcome.errors.push((library, error)),
            }
        }

        Ok(outcome)
    }

    /// The standard plugin directory for this platform.
    pub fn default_plugin_dir() -> PathBuf {
        use crate::plugins::api::{DefaultDiscovery, PluginDiscovery};
        DefaultDiscovery::standard_plugin_dir()
    }

    /// Discover plugins in the standard plugin directory.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] when the directory cannot be read.
    pub fn discover_default() -> Result<DiscoveryOutcome, Error> {
        Self::discover(&Self::default_plugin_dir())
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

        let report = PluginApiVersion {
            major: metadata.api_version,
            minor: 0,
        }
        .check(PluginApiVersion::CURRENT);
        if !report.compatible {
            return Err(Error::Plugin(report.reason));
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::PluginOperation;
    use std::ffi::{c_int, c_void};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // ---- Provider pipeline -------------------------------------------------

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

        let mut metadata = TestFactory::new("demo").metadata;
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

    // ---- C ABI descriptor adapter ------------------------------------------

    static INIT_CALLS: AtomicUsize = AtomicUsize::new(0);
    static CLEANUP_CALLS: AtomicUsize = AtomicUsize::new(0);
    static RELEASE_CALLS: AtomicUsize = AtomicUsize::new(0);
    static HANDLE_CALLS: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn test_initialize(_state: *mut c_void) -> c_int {
        INIT_CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }

    unsafe extern "C" fn failing_initialize(_state: *mut c_void) -> c_int {
        7
    }

    unsafe extern "C" fn test_cleanup(_state: *mut c_void) -> c_int {
        CLEANUP_CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }

    unsafe extern "C" fn test_release(_state: *mut c_void) {
        RELEASE_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "C" fn test_handle(_state: *mut c_void, _operation: *const c_char) -> c_int {
        HANDLE_CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }

    /// Wrapper making a static descriptor with raw pointers shareable.
    struct DescriptorWrapper(PluginDescriptorV1);
    // SAFETY: the descriptor points to static data and thread-safe callbacks.
    unsafe impl Sync for DescriptorWrapper {}

    static DESCRIPTOR: DescriptorWrapper = DescriptorWrapper(PluginDescriptorV1 {
        api_version: ABI_VERSION,
        id: c"test-plugin".as_ptr(),
        name: c"Test Plugin".as_ptr(),
        version: c"0.1.0".as_ptr(),
        description: c"a test plugin".as_ptr(),
        state: std::ptr::null_mut(),
        initialize: Some(test_initialize),
        cleanup: Some(test_cleanup),
        handle: Some(test_handle),
        release: Some(test_release),
    });

    #[test]
    fn descriptors_are_adapted_and_callbacks_invoked() {
        INIT_CALLS.store(0, Ordering::SeqCst);
        CLEANUP_CALLS.store(0, Ordering::SeqCst);
        RELEASE_CALLS.store(0, Ordering::SeqCst);
        HANDLE_CALLS.store(0, Ordering::SeqCst);

        // SAFETY: the static descriptor follows the ABI contract.
        let mut plugin =
            unsafe { DescriptorPlugin::from_descriptor(std::ptr::from_ref(&DESCRIPTOR.0)) }
                .expect("valid descriptor");

        assert_eq!(plugin.metadata().id, "test-plugin");
        assert_eq!(plugin.metadata().name, "Test Plugin");
        assert_eq!(plugin.metadata().api_version, ABI_VERSION);

        plugin.initialize().expect("initialize");
        plugin
            .handle_operation(PluginOperation::Status)
            .expect("handle");
        plugin.cleanup().expect("cleanup");

        assert_eq!(INIT_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(HANDLE_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(CLEANUP_CALLS.load(Ordering::SeqCst), 1);

        drop(plugin);

        assert_eq!(RELEASE_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(
            CLEANUP_CALLS.load(Ordering::SeqCst),
            1,
            "drop must not repeat an explicit cleanup"
        );
    }

    fn descriptor_with(api_version: u32, id: *const c_char) -> PluginDescriptorV1 {
        PluginDescriptorV1 {
            api_version,
            id,
            name: c"name".as_ptr(),
            version: c"0.1.0".as_ptr(),
            description: c"desc".as_ptr(),
            state: std::ptr::null_mut(),
            initialize: None,
            cleanup: None,
            handle: None,
            release: None,
        }
    }

    #[test]
    fn incompatible_abi_versions_are_rejected() {
        let descriptor = descriptor_with(ABI_VERSION + 1, c"x".as_ptr());

        // SAFETY: the descriptor is valid for the duration of the call.
        let result = unsafe { DescriptorPlugin::from_descriptor(std::ptr::from_ref(&descriptor)) };

        assert!(matches!(result, Err(Error::Plugin(message)) if message.contains("ABI version")));
    }

    #[test]
    fn null_descriptors_and_strings_are_rejected() {
        // SAFETY: a null descriptor is explicitly handled.
        assert!(unsafe { DescriptorPlugin::from_descriptor(std::ptr::null()) }.is_err());

        let descriptor = descriptor_with(ABI_VERSION, std::ptr::null());
        // SAFETY: the descriptor is valid for the duration of the call.
        let result = unsafe { DescriptorPlugin::from_descriptor(std::ptr::from_ref(&descriptor)) };
        assert!(matches!(result, Err(Error::Plugin(message)) if message.contains("null id")));
    }

    #[test]
    fn failed_initialization_is_reported() {
        let descriptor = PluginDescriptorV1 {
            initialize: Some(failing_initialize),
            ..descriptor_with(ABI_VERSION, c"x".as_ptr())
        };
        // SAFETY: the descriptor is valid for the duration of the call.
        let mut plugin =
            unsafe { DescriptorPlugin::from_descriptor(std::ptr::from_ref(&descriptor)) }
                .expect("valid descriptor");

        let error = plugin.initialize().expect_err("initialization fails");
        assert!(matches!(error, Error::Plugin(message) if message.contains("code 7")));
    }

    // ---- Real library loading ----------------------------------------------

    #[test]
    fn real_shared_libraries_can_be_opened_and_resolved() {
        #[cfg(target_os = "windows")]
        let (name, symbol) = ("kernel32.dll", b"GetCurrentProcessId\0".as_slice());
        #[cfg(target_os = "macos")]
        let (name, symbol) = ("/usr/lib/libSystem.B.dylib", b"getpid\0".as_slice());
        #[cfg(target_os = "linux")]
        let (name, symbol) = ("libc.so.6", b"getpid\0".as_slice());

        let library = PluginLoader::open_library(Path::new(name)).expect("system library loads");

        #[cfg(target_os = "windows")]
        {
            // SAFETY: the symbol has this signature in kernel32.
            let function: Symbol<unsafe extern "C" fn() -> u32> =
                unsafe { library.get(symbol) }.expect("symbol resolves");
            // SAFETY: calling a resolved system function.
            assert_ne!(unsafe { function() }, 0);
        }
        #[cfg(not(target_os = "windows"))]
        {
            // SAFETY: `getpid` has this signature in libc.
            let function: Symbol<unsafe extern "C" fn() -> i32> =
                unsafe { library.get(symbol) }.expect("symbol resolves");
            // SAFETY: calling a resolved system function.
            assert_ne!(unsafe { function() }, 0);
        }
    }

    #[test]
    fn loading_a_missing_library_fails() {
        let missing = std::env::temp_dir().join(format!(
            "opencleaner-missing-plugin.{}",
            library_extension()
        ));

        assert!(matches!(
            PluginLoader::load(&missing),
            Err(Error::Plugin(_))
        ));
    }

    #[test]
    fn loading_a_non_library_file_fails() {
        let base = workspace("not-a-library");
        let fake = base.join(format!("fake.{}", library_extension()));
        std::fs::write(&fake, b"this is not a shared library").expect("write");

        assert!(matches!(PluginLoader::load(&fake), Err(Error::Plugin(_))));

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    // ---- Discovery ---------------------------------------------------------

    #[test]
    fn discovery_reports_invalid_libraries_without_aborting() {
        let base = workspace("discovery");
        let extension = library_extension();
        std::fs::write(base.join(format!("broken.{extension}")), b"not a library").expect("write");

        let outcome = PluginLoader::discover(&base).expect("discovery runs");

        assert!(outcome.is_empty());
        assert_eq!(outcome.len(), 0);
        assert_eq!(outcome.errors().len(), 1);
        assert!(
            outcome.errors()[0]
                .0
                .ends_with(format!("broken.{extension}"))
        );

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn discovery_requires_a_readable_directory() {
        let missing = std::env::temp_dir().join("opencleaner-missing-discovery-dir");

        assert!(PluginLoader::discover(&missing).is_err());
    }

    #[test]
    fn inspect_rejects_invalid_libraries() {
        let base = workspace("inspect");
        let fake = base.join(format!("fake.{}", library_extension()));
        std::fs::write(&fake, b"not a library").expect("write");

        assert!(PluginLoader::inspect(&fake).is_err());

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn default_plugin_directory_is_platform_specific() {
        let dir = PluginLoader::default_plugin_dir();

        assert!(!dir.as_os_str().is_empty());
        assert!(dir.ends_with("plugins"));
    }
}
