//! End-to-end integration tests across the public API.
//!
//! Every test uses an isolated workspace below the OS temp directory and
//! cleans up after itself - never the real system directories.

use opencleaner::cleaning::{ApprovalDecision, ApprovalOutcome, Approvals, CleaningPlan};
use opencleaner::config::{CleaningConfig, OpenCleanerConfig};
use opencleaner::prelude::*;
use opencleaner::scanner::CancellationToken;
use std::path::{Path, PathBuf};

/// Unique workspace below the OS temp directory.
fn workspace(name: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("opencleaner-e2e-{}-{name}", std::process::id()));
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
fn full_scan_plan_preview_clean_pipeline() -> Result<()> {
    let base = workspace("pipeline");
    let junk = base.join("nested").join("session.tmp");
    write(&junk, b"12345");

    let engine = Engine::with_defaults()?;
    let scan = engine.scan_dir(&base)?;

    // Keep regular files only: the workspace directory itself may be flagged
    // because it lives inside the OS temp directory.
    let items: Vec<_> = scan
        .items()
        .iter()
        .filter(|item| item.metadata().is_ok_and(|metadata| !metadata.is_dir))
        .cloned()
        .collect();
    assert!(
        items.iter().any(|item| item.path() == junk),
        "the junk file is detected: {items:?}"
    );

    let outcome = ApprovalOutcome::collect(&items, &|_item: &opencleaner::model::JunkItem| {
        ApprovalDecision::Approve
    });
    let plan = CleaningPlan::plan(&items, outcome.approvals())?;

    // Preview validates without deleting.
    let preview = plan.preview();
    assert!(preview.is_dry_run());
    assert!(junk.exists());

    // Real execution removes the file.
    let report = plan.execute();
    assert!(!junk.exists(), "the approved file is removed");
    assert_eq!(report.items_removed(), preview.items_removed());
    assert!(report.is_success());
    assert_eq!(report.space_freed(), 5);

    cleanup(&base);
    Ok(())
}

#[test]
fn custom_rules_from_config_apply_during_scan() -> Result<()> {
    let base = workspace("custom-rule");
    let report_file = base.join("app-crash-report.txt");
    write(&report_file, b"x");

    let config = OpenCleanerConfig {
        cleaning: CleaningConfig {
            // High confidence avoids the recency grace period.
            custom_rules: vec!["contains crash confidence=high".to_string()],
            ..CleaningConfig::default()
        },
        ..OpenCleanerConfig::default()
    };
    let engine = Engine::new(config)?;

    let scan = engine.scan_dir(&base)?;

    assert!(
        scan.items().iter().any(|item| item.path() == report_file),
        "the custom rule flags the file"
    );

    cleanup(&base);
    Ok(())
}

#[test]
fn exclusions_apply_during_engine_scans() -> Result<()> {
    let base = workspace("exclusions");
    write(&base.join("skipme").join("session.tmp"), b"x");
    write(&base.join("other").join("session.tmp"), b"x");

    let mut engine = Engine::with_defaults()?;
    engine.add_exclusion("skipme")?;

    let scan = engine.scan_dir(&base)?;

    assert!(
        !scan
            .items()
            .iter()
            .any(|item| item.path().to_string_lossy().contains("skipme"))
    );
    assert!(
        scan.items()
            .iter()
            .any(|item| item.path().to_string_lossy().contains("other"))
    );

    cleanup(&base);
    Ok(())
}

#[test]
fn cancelled_engine_scan_returns_partial_state() -> Result<()> {
    let base = workspace("cancellation");
    write(&base.join("session.tmp"), b"x");

    let token = CancellationToken::new();
    token.cancel();

    let engine = Engine::with_defaults()?;
    let scan = engine.scan_dir_with_cancellation(&base, token)?;

    assert!(scan.is_cancelled());
    assert_eq!(scan.junk_count(), 0);

    cleanup(&base);
    Ok(())
}

#[test]
fn cache_discovery_only_yields_existing_cache_directories() {
    for cache in opencleaner::browser::discover_browser_caches() {
        assert!(cache.path.is_dir(), "{} exists", cache.path.display());
        assert!(
            cache
                .path
                .to_string_lossy()
                .to_lowercase()
                .contains("cache")
        );
    }

    for cache in opencleaner::app_cache::discover_app_caches() {
        assert!(cache.path.is_dir(), "{} exists", cache.path.display());
    }
}

#[test]
fn storage_and_duplicate_analysis_work_together() {
    let base = workspace("analysis");
    let content = vec![1u8; 2048];
    write(&base.join("one.bin"), &content);
    write(&base.join("nested").join("two.bin"), &content);
    write(&base.join("different.bin"), &vec![2u8; 512]);

    let analysis = opencleaner::storage::analyze_storage(&base);
    assert_eq!(analysis.files, 3);
    assert_eq!(analysis.total_bytes, 2048 + 2048 + 512);

    let groups =
        opencleaner::duplicates::find_duplicates_in(std::slice::from_ref(&base), 0, 8, 1_000);
    assert_eq!(groups.len(), 1, "only the identical pair is grouped");
    assert_eq!(groups[0].files.len(), 2);
    assert_eq!(groups[0].reclaimable(), 2048);

    cleanup(&base);
}

#[test]
fn empty_directory_detection_finds_created_chain() {
    let base = workspace("empty-dirs");
    std::fs::create_dir_all(base.join("a").join("b")).expect("create chain");

    let found =
        opencleaner::empty_dirs::find_empty_directories_in(std::slice::from_ref(&base), 8, 1_000);

    assert!(found.iter().any(|entry| entry.path.ends_with("b")));
    assert!(found.iter().any(|entry| entry.path.ends_with("a")));

    cleanup(&base);
}

#[test]
fn approvals_are_required_before_planning() -> Result<()> {
    let base = workspace("approvals");
    let file = base.join("session.tmp");
    write(&file, b"x");

    let engine = Engine::with_defaults()?;
    let scan = engine.scan_dir(&base)?;
    let items: Vec<_> = scan
        .items()
        .iter()
        .filter(|item| item.path() == file)
        .cloned()
        .collect();
    assert_eq!(items.len(), 1);

    // No approvals: nothing is planned.
    let plan = CleaningPlan::plan(&items, &Approvals::new())?;
    assert!(plan.is_empty());
    assert_eq!(plan.skipped().len(), 1);

    let report = plan.execute();
    assert!(file.exists(), "unapproved files are never removed");
    assert_eq!(report.items_removed(), 0);

    cleanup(&base);
    Ok(())
}
