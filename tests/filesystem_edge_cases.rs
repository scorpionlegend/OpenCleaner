//! Filesystem edge-case tests.
//!
//! Everything runs in isolated workspaces below the OS temp directory - never
//! against real system directories.

use opencleaner::cleaning::{Approvals, CleaningPlan};
use opencleaner::config::{OpenCleanerConfig, ScanConfig};
use opencleaner::model::{DetectionConfidence, JunkCategory, JunkItem};
use opencleaner::prelude::*;
use std::path::{Path, PathBuf};

fn workspace(name: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("opencleaner-edge-{}-{name}", std::process::id()));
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
fn zero_byte_files_are_detected_and_removed() -> Result<()> {
    let base = workspace("zero-byte");
    let empty = base.join("empty.tmp");
    write(&empty, b"");

    let engine = Engine::with_defaults()?;
    let scan = engine.scan_dir(&base)?;
    let item = scan
        .items()
        .iter()
        .find(|item| item.path() == empty)
        .expect("zero-byte file is detected");
    assert_eq!(item.size(), 0);

    let mut approvals = Approvals::new();
    approvals.approve(&empty);
    let plan = CleaningPlan::plan(std::slice::from_ref(item), &approvals)?;
    let report = plan.execute();

    assert!(!empty.exists());
    assert_eq!(report.items_removed(), 1);

    cleanup(&base);
    Ok(())
}

#[test]
fn deep_trees_do_not_overflow() -> Result<()> {
    let base = workspace("deep");
    let mut path = base.clone();
    for _ in 0..40 {
        path.push("d");
    }
    std::fs::create_dir_all(&path).expect("create deep tree");
    let file = path.join("deep.tmp");
    write(&file, b"x");

    let engine = Engine::with_defaults()?;
    let scan = engine.scan_dir(&base)?;

    assert!(scan.items().iter().any(|item| item.path() == file));

    cleanup(&base);
    Ok(())
}

#[test]
fn unicode_and_space_file_names_are_handled() -> Result<()> {
    let base = workspace("unicode");
    let unicode = base.join("日本語 ファイル.tmp");
    let spaced = base.join("my backup file.tmp");
    write(&unicode, b"x");
    write(&spaced, b"x");

    let engine = Engine::with_defaults()?;
    let scan = engine.scan_dir(&base)?;

    for path in [&unicode, &spaced] {
        let item = scan
            .items()
            .iter()
            .find(|item| item.path() == *path)
            .unwrap_or_else(|| panic!("{} is detected", path.display()));

        let mut approvals = Approvals::new();
        approvals.approve(path);
        let plan = CleaningPlan::plan(std::slice::from_ref(item), &approvals)?;
        assert_eq!(plan.execute().items_removed(), 1);
        assert!(!path.exists());
    }

    cleanup(&base);
    Ok(())
}

#[test]
fn long_but_valid_file_names_are_handled() -> Result<()> {
    let base = workspace("long-names");
    let name = format!("{}.tmp", "x".repeat(120));
    let file = base.join(&name);
    write(&file, b"x");

    assert!(opencleaner::platform::path_fits(&file));

    let engine = Engine::with_defaults()?;
    let scan = engine.scan_dir(&base)?;

    assert!(scan.items().iter().any(|item| item.path() == file));

    cleanup(&base);
    Ok(())
}

#[test]
fn hidden_entries_are_skipped_when_disabled() -> Result<()> {
    let base = workspace("hidden");
    write(&base.join(".hidden").join("session.tmp"), b"x");
    write(&base.join("visible").join("session.tmp"), b"x");

    let engine = Engine::new(OpenCleanerConfig {
        scanning: ScanConfig {
            include_hidden: false,
            ..ScanConfig::default()
        },
        ..OpenCleanerConfig::default()
    })?;
    let scan = engine.scan_dir(&base)?;

    assert!(
        !scan
            .items()
            .iter()
            .any(|item| item.path().to_string_lossy().contains(".hidden"))
    );
    assert!(
        scan.items()
            .iter()
            .any(|item| item.path().to_string_lossy().contains("visible"))
    );

    cleanup(&base);
    Ok(())
}

#[test]
fn empty_directories_are_removed_when_planned() -> Result<()> {
    let base = workspace("empty-dir");
    let dir = base.join("empty-target");
    std::fs::create_dir_all(&dir).expect("create dir");

    let mut approvals = Approvals::new();
    approvals.approve(&dir);
    let item = JunkItem::new(
        &dir,
        JunkCategory::Other,
        DetectionConfidence::Low,
        "empty directory",
    );
    let plan = CleaningPlan::plan(&[item], &approvals)?;
    assert_eq!(plan.len(), 1);

    let report = plan.execute();

    assert!(!dir.exists());
    assert_eq!(report.items_removed(), 1);

    cleanup(&base);
    Ok(())
}

#[test]
fn missing_roots_are_reported() {
    let missing = std::env::temp_dir().join("opencleaner-edge-missing-root");
    let engine = Engine::with_defaults().expect("engine initializes");

    let error = engine.scan_dir(&missing).expect_err("must fail");

    assert!(error.is_io());
    assert_eq!(error.path(), Some(missing.as_path()));
}

#[test]
fn roots_with_trailing_separators_work() -> Result<()> {
    let base = workspace("trailing");
    let file = base.join("a.tmp");
    write(&file, b"x");
    let with_separator = PathBuf::from(format!("{}{}", base.display(), std::path::MAIN_SEPARATOR));

    let engine = Engine::with_defaults()?;
    let scan = engine.scan_dir(&with_separator)?;

    assert!(scan.items().iter().any(|item| item.path() == file));

    cleanup(&base);
    Ok(())
}

#[test]
fn duplicate_analysis_groups_empty_files() {
    let base = workspace("dupes-empty");
    write(&base.join("a.empty"), b"");
    write(&base.join("b.empty"), b"");

    let groups =
        opencleaner::duplicates::find_duplicates_in(std::slice::from_ref(&base), 0, 4, 100);

    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].size, 0);
    assert_eq!(groups[0].files.len(), 2);
    assert_eq!(groups[0].reclaimable(), 0);

    cleanup(&base);
}

#[cfg(unix)]
#[test]
fn broken_symlinks_do_not_abort_scans() -> Result<()> {
    let base = workspace("broken-link");
    let real = base.join("real.tmp");
    write(&real, b"x");
    std::os::unix::fs::symlink(base.join("missing-target"), base.join("broken"))
        .expect("create symlink");

    let engine = Engine::with_defaults()?;
    let scan = engine.scan_dir(&base)?;

    assert!(scan.items().iter().any(|item| item.path() == real));
    assert_eq!(scan.errors().len(), 0);

    cleanup(&base);
    Ok(())
}

#[cfg(unix)]
#[test]
fn cleaning_removes_links_not_targets() -> Result<()> {
    let base = workspace("link-clean");
    let target = base.join("target.txt");
    write(&target, b"keep");
    let link = base.join("link.tmp");
    std::os::unix::fs::symlink(&target, &link).expect("create symlink");

    let mut approvals = Approvals::new();
    approvals.approve(&link);
    let item = JunkItem::new(
        &link,
        JunkCategory::Temporary,
        DetectionConfidence::High,
        "symlink",
    );
    let plan = CleaningPlan::plan(&[item], &approvals)?;
    let report = plan.execute();

    assert!(!link.exists(), "the link is removed");
    assert!(target.exists(), "the target is never removed");
    assert_eq!(report.items_removed(), 1);

    cleanup(&base);
    Ok(())
}
