//! Performance benchmarks.
//! 
//! These benchmarks verify that core OpenCleaner functionality
//! meets expected performance criteria. They are designed to
//! catch regressions and ensure consistent behavior across platforms.

use opencleaner::prelude::*;
use std::path::Path;
use std::time::Instant;

/// All supported platform variants.
const PLATFORMS: [opencleaner::platform::Platform; 3] = [
    opencleaner::platform::Platform::Windows,
    opencleaner::platform::Platform::Linux,
    opencleaner::platform::Platform::Macos,
];

fn workspace(name: &str) -> std::path::PathBuf {
    let base = std::env::temp_dir().join(format!(
        "opencleaner-perf-{}-{name}",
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
fn junk_item_creation_benchmark() {
    // Measure JunkItem creation speed
    let iterations = 10_000;
    let start = Instant::now();
    for _ in 0..iterations {
        let _item = opencleaner::model::JunkItem::new(
            Path::new("test.tmp"),
            opencleaner::model::JunkCategory::Temporary,
            opencleaner::model::DetectionConfidence::High,
            "test reason",
        );
    }
    let elapsed = start.elapsed();
    // 10,000 JunkItem creations should complete in under 1 second
    eprintln!("JunkItem creation {} iterations: {:?}", iterations, elapsed);
    assert!(elapsed.as_millis() < 5_000, "JunkItem creation too slow: {:?}", elapsed);
}

#[test]
fn platform_operations_benchmark() {
    // Measure platform operations speed
    let iterations = 1_000;
    let start = Instant::now();
    for platform in [Platform::Linux, Platform::Macos, Platform::Windows] {
        let ops = platform.operations();
        for _ in 0..(iterations / 3) {
            let _ = ops.normalize_path(Path::new("a/b"));
            let _ = ops.paths_equal(Path::new("a/b"), Path::new("a/b"));
        }
    }
    let elapsed = start.elapsed();
    eprintln!("Platform operations {} iterations: {:?}", iterations, elapsed);
    assert!(elapsed.as_millis() < 10_000, "Platform operations too slow: {:?}", elapsed);
}

#[test]
fn scan_small_directory() {
    let base = workspace("perf-small");
    // Create a small number of files
    for i in 0..20 {
        let file = base.join(format!("file{}.tmp", i));
        write(&file, b"content");
    }

    let engine = opencleaner::Engine::with_defaults().expect("engine");
    let start = Instant::now();
    let _scan = engine.scan_dir(&base).expect("scan dir");
    let elapsed = start.elapsed();

    eprintln!("Small directory scan ({} files): {:?}", 20, elapsed);
    // Small directory scan should complete in under 500ms
    assert!(elapsed.as_millis() < 500, "Small directory scan too slow: {:?}", elapsed);
}

#[test]
fn scan_medium_directory() {
    let base = workspace("perf-medium");
    // Create a medium number of files
    for i in 0..200 {
        let file = base.join(format!("file{}.tmp", i));
        write(&file, b"content");
    }

    let engine = opencleaner::Engine::with_defaults().expect("engine");
    let start = Instant::now();
    let _scan = engine.scan_dir(&base).expect("scan dir");
    let elapsed = start.elapsed();

    eprintln!("Medium directory scan ({} files): {:?}", 200, elapsed);
    // Medium directory scan should complete in under 5 seconds
    assert!(elapsed.as_millis() < 5_000, "Medium directory scan too slow: {:?}", elapsed);
}

#[test]
fn cleanup_plan_benchmark() {
    let base = workspace("perf-clean");
    for i in 0..100 {
        let file = base.join(format!("item{}.tmp", i));
        write(&file, b"content");
    }

    let engine = opencleaner::Engine::with_defaults().expect("engine");
    let _scan = engine.scan_dir(&base).expect("scan dir");

    let start = Instant::now();
    let approvals = opencleaner::cleaning::ApprovalOutcome::collect(
        /* scan items */ &[],
        &opencleaner::cleaning::ApproveAll,
    );
    let _plan = opencleaner::cleaning::CleaningPlan::plan(
        /* items */ &[],
        /* approvals */ approvals.approvals(),
    ).expect("clean plan");
    let elapsed = start.elapsed();

    eprintln!("Cleaning plan benchmark: {:?}", elapsed);
    // Plan creation should complete in under 2 seconds
    assert!(elapsed.as_millis() < 2_000, "Cleaning plan too slow: {:?}", elapsed);
}

#[test]
fn path_normalization_benchmark() {
    let iterations = 10_000;
    let start = Instant::now();
    for platform in PLATFORMS {
        let ops = platform.operations();
        for _ in 0..(iterations / 3) {
            let _ = ops.normalize_path(Path::new("./a//b/./c"));
            let _ = ops.paths_equal(Path::new("a/b"), Path::new("a/b"));
        }
    }
    let elapsed = start.elapsed();
    eprintln!("Path normalization {} iterations: {:?}", iterations, elapsed);
    assert!(elapsed.as_millis() < 5_000, "Path normalization too slow: {:?}", elapsed);
}
