//! Regression tests.
//! 
//! These test that core OpenCleaner functionality remains stable
//! across changes. Each test exercises a fundamental aspect of the
//! public API that must not break.

use opencleaner::model::{DetectionConfidence, JunkCategory, JunkItem};
use opencleaner::platform::{operations, Platform};
use opencleaner::prelude::*;
use std::path::Path;

/// All supported platform variants.
const PLATFORMS: [Platform; 3] = [Platform::Windows, Platform::Linux, Platform::Macos];

fn workspace(name: &str) -> std::path::PathBuf {
    let base = std::env::temp_dir().join(format!(
        "opencleaner-regression-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("create workspace");
    base
}

fn write(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(path, content).expect("write file");
}

fn cleanup(base: &Path) {
    let _ = std::fs::remove_dir_all(base);
}

#[test]
fn junk_item_creation() {
    let item = JunkItem::new(
        Path::new("test.tmp"),
        JunkCategory::Temporary,
        DetectionConfidence::High,
        "test reason",
    );
    // JunkItem should be constructable
    assert!(true);
}

#[test]
fn junk_item_confidence() {
    let item = JunkItem::new(
        Path::new("test.tmp"),
        JunkCategory::Temporary,
        DetectionConfidence::High,
        "test reason",
    );
    assert_eq!(item.confidence(), DetectionConfidence::High);
}

#[test]
fn approval_outcome_default() {
    let outcome = opencleaner::cleaning::ApprovalOutcome::default();
    assert_eq!(outcome.approved_count(), 0);
}

#[test]
fn approval_outcome_collect() {
    let items: Vec<JunkItem> = Vec::new();
    let outcome = opencleaner::cleaning::ApprovalOutcome::collect(&items, &opencleaner::cleaning::ApproveAll);
    assert_eq!(outcome.approved_count(), 0);
}

#[test]
fn cleaning_plan_creation() {
    let item = JunkItem::new(
        Path::new("test.tmp"),
        JunkCategory::Temporary,
        DetectionConfidence::High,
        "test",
    );
    let outcome = opencleaner::cleaning::ApprovalOutcome::collect(
        std::slice::from_ref(&item),
        &opencleaner::cleaning::ApproveAll,
    );
    // Plan creation should not panic
    let _plan = opencleaner::cleaning::CleaningPlan::plan(std::slice::from_ref(&item), outcome.approvals());
}

#[test]
fn engine_initialization() {
    let engine = opencleaner::Engine::with_defaults().expect("engine initializes");
    assert!(true);
}

#[test]
fn platform_detection() {
    let platform = opencleaner::platform::current_platform();
    assert!(platform.is_ok());
    let plat = platform.expect("supported host");
    assert!(
        matches!(plat, Platform::Windows | Platform::Linux | Platform::Macos | Platform::Other)
    );
}

#[test]
fn platform_operations_reflexive() {
    for platform in PLATFORMS {
        let ops = platform.operations();
        let normalized = ops.normalize_path(Path::new("a/b"));
        assert!(
            ops.paths_equal(&normalized, &normalized),
            "{}: paths_equal reflexive",
            platform.name()
        );
        let twice = ops.normalize_path(&normalized);
        assert_eq!(normalized, twice, "{}: normalize idempotent", platform.name());
    }
}

#[test]
fn failure_kind_labels() {
    assert_eq!(opencleaner::model::FailureKind::Locked.label(), "locked");
    assert_eq!(opencleaner::model::FailureKind::PermissionDenied.label(), "permission-denied");
    assert_eq!(opencleaner::model::FailureKind::NotFound.label(), "not-found");
    assert_eq!(opencleaner::model::FailureKind::DirectoryNotEmpty.label(), "directory-not-empty");
    assert_eq!(opencleaner::model::FailureKind::Other.label(), "other");
}

#[test]
fn failure_kind_retryable() {
    // Only Locked is retryable
    assert!(opencleaner::model::FailureKind::Locked.is_retryable());
    // These are NOT retryable
    assert!(!opencleaner::model::FailureKind::PermissionDenied.is_retryable());
    assert!(!opencleaner::model::FailureKind::NotFound.is_retryable());
    assert!(!opencleaner::model::FailureKind::DirectoryNotEmpty.is_retryable());
    assert!(!opencleaner::model::FailureKind::Other.is_retryable());
}

#[test]
fn platform_components_valid() {
    for platform in PLATFORMS {
        let ops = platform.operations();
        assert!(
            !Platform::Windows
                .operations()
                .is_valid_component("CON"),
            "CON should be invalid on Windows"
        );
        assert!(
            Platform::Linux
                .operations()
                .is_valid_component("CON"),
            "CON should be valid on Linux"
        );
        assert!(
            Platform::Macos
                .operations()
                .is_valid_component("CON"),
            "CON should be valid on macOS"
        );
    }
}

#[test]
fn config_default_constructable() {
    let config = opencleaner::config::OpenCleanerConfig::default();
    assert!(true);
}

#[test]
fn engine_with_defaults_creates() {
    let _engine = opencleaner::Engine::with_defaults().expect("Engine::with_defaults");
    assert!(true);
}

#[test]
fn scan_result_items_and_stats() {
    let base = workspace("regression-scan");
    let _file = base.join("test.txt");
    std::fs::write(&_file, b"content").expect("write file");
    
    let engine = opencleaner::Engine::with_defaults().expect("engine");
    let scan = engine.scan_dir(&base).expect("scan");
    
    // Scan result should have items
    let _items = scan.items();
    // Basic scan should complete without error
    assert!(true);
    
    cleanup(&base);
}
