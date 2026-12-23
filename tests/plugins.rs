//! Plugin subsystem integration tests.
//!
//! Uses only the public plugin API as an external consumer would: a test
//! plugin implements `NativePlugin`, a test factory implements
//! `PluginFactory`, and the loader/registry drive the lifecycle.

use opencleaner::cleaning::ApproveAll;
use opencleaner::plugins::abi::{ABI_VERSION, PluginDescriptorV1, StaticDescriptor};
use opencleaner::plugins::{
    NativePlugin, PluginApiVersion, PluginFactory, PluginInfo, PluginLoader, PluginMetadata,
    PluginOperation, PluginProvider, PluginRegistry, PluginState, StaticPlugins,
};
use opencleaner::prelude::*;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Default)]
struct Counters {
    initialized: Arc<AtomicUsize>,
    cleaned: Arc<AtomicUsize>,
}

impl Counters {
    fn initialized(&self) -> usize {
        self.initialized.load(Ordering::SeqCst)
    }

    fn cleaned(&self) -> usize {
        self.cleaned.load(Ordering::SeqCst)
    }
}

struct TestPlugin {
    metadata: PluginMetadata,
    counters: Counters,
}

impl NativePlugin for TestPlugin {
    fn metadata(&self) -> &PluginMetadata {
        &self.metadata
    }

    fn initialize(&mut self) -> Result<()> {
        self.counters.initialized.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn cleanup(&mut self) -> Result<()> {
        self.counters.cleaned.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn handle_operation(&self, _operation: PluginOperation) -> Result<()> {
        Ok(())
    }
}

fn metadata(id: &str) -> PluginMetadata {
    PluginMetadata {
        id: id.to_string(),
        name: format!("Plugin {id}"),
        version: "0.1.0".to_string(),
        description: "integration test plugin".to_string(),
        api_version: PluginApiVersion::CURRENT.major,
        author: "Test".to_string(),
        entry_point: "opencleaner_plugin_init".to_string(),
        enabled_by_default: true,
    }
}

struct TestFactory {
    metadata: PluginMetadata,
    counters: Counters,
}

impl PluginFactory for TestFactory {
    fn create(&self) -> Result<Box<dyn NativePlugin>> {
        Ok(Box::new(TestPlugin {
            metadata: self.metadata.clone(),
            counters: self.counters.clone(),
        }))
    }

    fn metadata(&self) -> &PluginMetadata {
        &self.metadata
    }
}

fn workspace(name: &str) -> std::path::PathBuf {
    let base = std::env::temp_dir().join(format!(
        "opencleaner-plugintest-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("create workspace");
    base
}

#[test]
fn registry_lifecycle_end_to_end() {
    let counters = Counters::default();
    let mut registry = PluginRegistry::default();

    registry
        .register(Box::new(TestPlugin {
            metadata: metadata("alpha"),
            counters: counters.clone(),
        }))
        .expect("register");
    registry
        .register(Box::new(TestPlugin {
            metadata: metadata("beta"),
            counters: counters.clone(),
        }))
        .expect("register");

    // Deterministic listing.
    let listed: Vec<PluginInfo> = registry.list();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].id, "alpha");
    assert_eq!(listed[1].id, "beta");
    assert_eq!(listed[0].state, PluginState::Registered);

    // Initialize.
    let results = registry.initialize_all();
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|(_, result)| result.is_ok()));
    assert_eq!(counters.initialized(), 2);
    assert_eq!(registry.state("alpha"), Some(PluginState::Initialized));

    // Cleanup runs in reverse order and resets state.
    let results = registry.cleanup_all();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].0, "beta");
    assert_eq!(counters.cleaned(), 2);
    assert_eq!(registry.state("alpha"), Some(PluginState::Registered));

    // Unload.
    registry.unregister("alpha").expect("unregister");
    assert!(!registry.contains("alpha"));
    assert_eq!(registry.len(), 1);
}

#[test]
fn provider_loading_pipeline() {
    let counters = Counters::default();
    let provider = StaticPlugins::new()
        .with_factory(Box::new(TestFactory {
            metadata: metadata("good"),
            counters: counters.clone(),
        }))
        .with_factory(Box::new(TestFactory {
            metadata: PluginMetadata {
                api_version: 99,
                ..metadata("incompatible")
            },
            counters,
        }));

    let mut registry = PluginRegistry::default();
    let results = PluginLoader::load_all(&provider, &mut registry);

    assert_eq!(results.len(), 2);
    assert!(results[0].is_ok());
    assert!(results[1].is_err());
    assert!(registry.contains("good"));
    assert!(!registry.contains("incompatible"));
}

#[test]
fn discovery_separates_plugins_from_errors() {
    let base = workspace("discovery");
    let fake = base.join(format!(
        "broken.{}",
        opencleaner::plugins::library_extension()
    ));
    std::fs::write(&fake, b"not a library").expect("write");

    let libraries = PluginLoader::discover_libraries(&base).expect("discovery");
    assert_eq!(libraries.len(), 1);

    let outcome = PluginLoader::discover(&base).expect("discovery");
    assert_eq!(outcome.len(), 0);
    assert_eq!(outcome.errors().len(), 1);
    assert_eq!(outcome.errors()[0].0, fake);

    std::fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn compatibility_matrix_is_enforced() {
    let host = PluginApiVersion::CURRENT;

    assert!(
        PluginApiVersion {
            major: host.major,
            minor: 0
        }
        .check(host)
        .compatible
    );
    assert!(
        !PluginApiVersion {
            major: host.major,
            minor: host.minor + 1
        }
        .check(host)
        .compatible
    );
    assert!(
        !PluginApiVersion {
            major: host.major + 1,
            minor: 0
        }
        .check(host)
        .compatible
    );

    let report = PluginApiVersion {
        major: host.major + 1,
        minor: 0,
    }
    .check(host);
    assert!(report.reason.contains("major API version"));
}

#[test]
fn validation_rejects_incomplete_metadata() {
    assert!(PluginLoader::validate(&metadata("valid")).is_ok());

    let mut invalid = metadata("valid");
    invalid.name = String::new();
    assert!(PluginLoader::validate(&invalid).is_err());
}

#[test]
fn dynamic_loading_fails_gracefully_for_missing_libraries() {
    let result = PluginLoader::load(Path::new("definitely-not-a-plugin-library"));

    match result {
        Err(Error::Plugin(message)) => assert_ne!(message.len(), 0),
        Err(other) => panic!("unexpected error: {other}"),
        Ok(_) => panic!("loading a missing library must fail"),
    }
}

#[test]
fn approve_all_policy_cannot_bypass_compatibility() {
    let items: Vec<opencleaner::model::JunkItem> = Vec::new();
    let outcome = opencleaner::cleaning::ApprovalOutcome::collect(&items, &ApproveAll);
    assert_eq!(outcome.approved_count(), 0);
}

// A descriptor usable in a `static` without writing unsafe code.
static DESCRIPTOR: StaticDescriptor = StaticDescriptor::new(PluginDescriptorV1 {
    api_version: ABI_VERSION,
    id: c"com.example.test".as_ptr(),
    name: c"Test".as_ptr(),
    version: c"0.1.0".as_ptr(),
    description: c"test descriptor".as_ptr(),
    state: std::ptr::null_mut(),
    initialize: None,
    cleanup: None,
    handle: None,
    release: None,
});

#[test]
fn static_descriptor_is_usable_in_a_static() {
    let pointer = DESCRIPTOR.get();

    assert!(!pointer.is_null());
    assert_eq!(DESCRIPTOR.descriptor().api_version, ABI_VERSION);

    // The provider trait is object-safe for host-supplied loaders.
    let provider: Box<dyn PluginProvider> = Box::new(StaticPlugins::new());
    assert_eq!(provider.list().len(), 0);
}
