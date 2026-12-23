//! Cleaning operation planning.
//!
//! Planning is deliberately separate from execution: a [`CleaningPlan`] is a
//! reviewed list of operations that *could* run. Only explicitly approved,
//! safe, existing paths are planned; everything else is recorded in
//! [`CleaningPlan::skipped`] with a reason.
//!
//! Nothing in this module deletes anything.

use crate::error::Error;
use crate::model::{CleanedItem, CleaningFailure, CleaningReport, JunkItem};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Explicit approvals for cleaning.
///
/// Only paths added here may be planned for removal.
#[derive(Debug, Default, Clone)]
pub struct Approvals {
    approved: HashSet<PathBuf>,
}

impl Approvals {
    /// No approvals.
    pub fn new() -> Self {
        Approvals::default()
    }

    /// Approve a single path.
    pub fn approve(&mut self, path: impl Into<PathBuf>) {
        self.approved.insert(path.into());
    }

    /// Approve every path of the given items.
    pub fn approve_items(&mut self, items: &[JunkItem]) {
        for item in items {
            self.approved.insert(item.path().to_path_buf());
        }
    }

    /// Whether `path` is approved.
    pub fn is_approved(&self, path: &Path) -> bool {
        self.approved.contains(path)
    }

    /// Number of approved paths.
    pub fn len(&self) -> usize {
        self.approved.len()
    }

    /// Whether nothing is approved.
    pub fn is_empty(&self) -> bool {
        self.approved.is_empty()
    }
}

/// A single planned removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedOperation {
    /// Path to remove.
    pub path: PathBuf,
    /// Size in bytes (0 for directories).
    pub size: u64,
    /// Whether the target is a directory.
    pub is_directory: bool,
    /// Why the item was selected.
    pub reason: String,
}

/// A candidate that was not planned for removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedItem {
    /// The candidate path.
    pub path: PathBuf,
    /// Why it was skipped.
    pub reason: String,
}

/// A decision about one candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApprovalDecision {
    /// The item may be cleaned.
    Approve,
    /// The item must not be cleaned.
    Reject,
}

/// Decides whether a candidate may be cleaned.
///
/// Any `Fn(&JunkItem) -> ApprovalDecision` closure is a policy.
///
/// A policy only grants approval; it cannot bypass the safety checks in
/// [`CleaningPlan`] (protected paths, boundaries, existence).
pub trait ApprovalPolicy: Send + Sync {
    /// Decide about one candidate.
    fn decide(&self, item: &JunkItem) -> ApprovalDecision;
}

impl<F> ApprovalPolicy for F
where
    F: Fn(&JunkItem) -> ApprovalDecision + Send + Sync,
{
    fn decide(&self, item: &JunkItem) -> ApprovalDecision {
        self(item)
    }
}

/// Approves every candidate.
///
/// This bypasses human review; use it only with candidates you already trust.
#[derive(Debug, Default, Clone, Copy)]
pub struct ApproveAll;

impl ApprovalPolicy for ApproveAll {
    fn decide(&self, _item: &JunkItem) -> ApprovalDecision {
        ApprovalDecision::Approve
    }
}

/// Rejects every candidate.
#[derive(Debug, Default, Clone, Copy)]
pub struct RejectAll;

impl ApprovalPolicy for RejectAll {
    fn decide(&self, _item: &JunkItem) -> ApprovalDecision {
        ApprovalDecision::Reject
    }
}

/// Approves items whose size does not exceed a limit.
#[derive(Debug, Clone, Copy)]
pub struct ApproveUpToSize {
    /// Maximum approved size in bytes.
    pub max_size: u64,
}

impl ApprovalPolicy for ApproveUpToSize {
    fn decide(&self, item: &JunkItem) -> ApprovalDecision {
        if item.size() <= self.max_size {
            ApprovalDecision::Approve
        } else {
            ApprovalDecision::Reject
        }
    }
}

/// One recorded approval decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRecord {
    /// The candidate path.
    pub path: PathBuf,
    /// The decision taken.
    pub decision: ApprovalDecision,
}

/// The result of applying an approval policy to a batch of candidates.
#[derive(Debug, Default, Clone)]
pub struct ApprovalOutcome {
    approvals: Approvals,
    records: Vec<ApprovalRecord>,
}

impl ApprovalOutcome {
    /// Apply `policy` to every candidate.
    pub fn collect(items: &[JunkItem], policy: &dyn ApprovalPolicy) -> Self {
        let mut approvals = Approvals::new();
        let mut records = Vec::with_capacity(items.len());

        for item in items {
            let decision = policy.decide(item);
            if decision == ApprovalDecision::Approve {
                approvals.approve(item.path());
            }
            records.push(ApprovalRecord {
                path: item.path().to_path_buf(),
                decision,
            });
        }

        ApprovalOutcome { approvals, records }
    }

    /// The approvals to pass to [`CleaningPlan`].
    pub fn approvals(&self) -> &Approvals {
        &self.approvals
    }

    /// Every recorded decision, in candidate order.
    pub fn records(&self) -> &[ApprovalRecord] {
        &self.records
    }

    /// Number of approved candidates.
    pub fn approved_count(&self) -> usize {
        self.records
            .iter()
            .filter(|record| record.decision == ApprovalDecision::Approve)
            .count()
    }

    /// Number of rejected candidates.
    pub fn rejected_count(&self) -> usize {
        self.records.len() - self.approved_count()
    }
}

/// A reviewed set of cleaning operations.
///
/// Operations are ordered deepest-first, and files before directories at the
/// same depth, so directories are removed after their contents.
#[derive(Debug, Default, Clone)]
pub struct CleaningPlan {
    operations: Vec<PlannedOperation>,
    skipped: Vec<SkippedItem>,
}

impl CleaningPlan {
    /// Plan removals for `items`.
    ///
    /// Only approved, unprotected, existing paths are planned.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPath`] for an empty candidate path.
    pub fn plan(items: &[JunkItem], approvals: &Approvals) -> Result<Self, Error> {
        Self::plan_within(items, approvals, None)
    }

    /// Like [`CleaningPlan::plan`], additionally restricting removals to
    /// `boundary` (the target must be equal to or inside it).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPath`] for an empty candidate path.
    pub fn plan_within(
        items: &[JunkItem],
        approvals: &Approvals,
        boundary: Option<&Path>,
    ) -> Result<Self, Error> {
        let mut plan = CleaningPlan::default();
        let mut seen: HashSet<PathBuf> = HashSet::new();

        for item in items {
            let path = item.path();

            if path.as_os_str().is_empty() {
                return Err(Error::InvalidPath("empty candidate path".to_string()));
            }

            if !seen.insert(path.to_path_buf()) {
                plan.skip(path, "duplicate candidate");
                continue;
            }

            if !approvals.is_approved(path) {
                plan.skip(path, "not approved");
                continue;
            }

            if crate::platform::is_protected_path(path) {
                plan.skip(path, "protected path");
                continue;
            }

            if let Some(boundary) = boundary {
                if !crate::platform::is_within(boundary, path) {
                    plan.skip(path, "outside the approved boundary");
                    continue;
                }
            }

            let Ok(metadata) = path.symlink_metadata() else {
                plan.skip(path, "does not exist");
                continue;
            };

            let is_directory = metadata.is_dir();
            plan.operations.push(PlannedOperation {
                path: path.to_path_buf(),
                size: if is_directory { 0 } else { metadata.len() },
                is_directory,
                reason: item.reason().to_string(),
            });
        }

        // Deepest first; at equal depth files before directories.
        plan.operations.sort_by(|a, b| {
            path_depth(&b.path)
                .cmp(&path_depth(&a.path))
                .then_with(|| a.is_directory.cmp(&b.is_directory))
        });

        Ok(plan)
    }

    /// Plan removals for `items`, expanding approved directories into their
    /// contents.
    ///
    /// A plain plan leaves a non-empty directory in place (its contents were
    /// never planned). With tree planning, every entry below an approved
    /// directory is added as a candidate as well, so the directory can be
    /// removed after its contents. Each expanded entry still goes through the
    /// same safety checks (protection, boundary, approval is inherited).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPath`] for an empty candidate path.
    pub fn plan_tree(items: &[JunkItem], approvals: &Approvals) -> Result<Self, Error> {
        Self::plan_tree_within(items, approvals, None)
    }

    /// Like [`CleaningPlan::plan_tree`], additionally restricting removals to
    /// `boundary`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPath`] for an empty candidate path.
    pub fn plan_tree_within(
        items: &[JunkItem],
        approvals: &Approvals,
        boundary: Option<&Path>,
    ) -> Result<Self, Error> {
        let mut expanded: Vec<JunkItem> = Vec::with_capacity(items.len());
        let mut inherited: Vec<JunkItem> = Vec::new();

        for item in items {
            expanded.push(item.clone());

            let is_approved_dir = approvals.is_approved(item.path())
                && item
                    .path()
                    .symlink_metadata()
                    .is_ok_and(|metadata| metadata.is_dir());

            if is_approved_dir {
                expand_directory(item, boundary, &mut inherited);
            }
        }
        expanded.extend(inherited.iter().cloned());

        // Expanded contents inherit the approval of their directory; the
        // original candidates do not.
        let mut effective = approvals.clone();
        effective.approve_items(&inherited);

        Self::plan_within(&expanded, &effective, boundary)
    }

    /// Record a skipped candidate.
    fn skip(&mut self, path: &Path, reason: &str) {
        self.skipped.push(SkippedItem {
            path: path.to_path_buf(),
            reason: reason.to_string(),
        });
    }

    /// The planned operations.
    pub fn operations(&self) -> &[PlannedOperation] {
        &self.operations
    }

    /// The skipped candidates.
    pub fn skipped(&self) -> &[SkippedItem] {
        &self.skipped
    }

    /// Number of planned operations.
    pub fn len(&self) -> usize {
        self.operations.len()
    }

    /// Whether nothing is planned.
    pub fn is_empty(&self) -> bool {
        self.operations.is_empty()
    }

    /// Total size of planned files in bytes.
    pub fn total_size(&self) -> u64 {
        self.operations.iter().map(|operation| operation.size).sum()
    }

    /// Execute the plan for real.
    ///
    /// Every target is re-validated immediately before removal. Directories
    /// are removed only when empty: unplanned contents are never deleted
    /// recursively. Symbolic links are removed themselves, never their
    /// targets.
    pub fn execute(&self) -> CleaningReport {
        self.run(false)
    }

    /// Simulate execution: the report describes what would be removed.
    ///
    /// The filesystem is not touched.
    pub fn preview(&self) -> CleaningReport {
        self.run(true)
    }

    fn run(&self, dry_run: bool) -> CleaningReport {
        let mut report = CleaningReport::new(dry_run);
        report.record_skipped(u64::try_from(self.skipped.len()).unwrap_or(u64::MAX));

        for operation in &self.operations {
            if dry_run {
                report.push_removed(CleanedItem {
                    path: operation.path.clone(),
                    size: operation.size,
                });
                continue;
            }

            // Re-validate just before touching the filesystem.
            if crate::platform::is_protected_path(&operation.path) {
                report.push_failure(CleaningFailure {
                    path: operation.path.clone(),
                    reason: "protected path".to_string(),
                });
                continue;
            }

            let Ok(metadata) = operation.path.symlink_metadata() else {
                report.push_failure(CleaningFailure {
                    path: operation.path.clone(),
                    reason: "no longer accessible".to_string(),
                });
                continue;
            };

            // Permission validation: removing an entry modifies its parent,
            // and read-only targets are never removed.
            if metadata.permissions().readonly() {
                report.push_failure(CleaningFailure {
                    path: operation.path.clone(),
                    reason: "target is read-only".to_string(),
                });
                continue;
            }
            let parent = operation
                .path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if !crate::platform::can_write(parent) {
                report.push_failure(CleaningFailure {
                    path: operation.path.clone(),
                    reason: "no write permission on the parent directory".to_string(),
                });
                continue;
            }

            // `symlink_metadata` describes the link itself, so removing a
            // symlink is safe: only the link is deleted.
            let result = if metadata.is_dir() {
                std::fs::remove_dir(&operation.path)
            } else {
                std::fs::remove_file(&operation.path)
            };

            match result {
                Ok(()) => report.push_removed(CleanedItem {
                    path: operation.path.clone(),
                    size: operation.size,
                }),
                Err(error) => report.push_failure(CleaningFailure {
                    path: operation.path.clone(),
                    reason: error.to_string(),
                }),
            }
        }

        report
    }
}

/// Number of components in a path.
fn path_depth(path: &Path) -> usize {
    path.components().count()
}

/// Add every entry below `root` as a candidate, inheriting `root`'s
/// category, confidence and reason.
///
/// Symbolic links are never followed: a link is added as an entry but its
/// target is not traversed. Entries outside `boundary` are not added.
fn expand_directory(item: &JunkItem, boundary: Option<&Path>, out: &mut Vec<JunkItem>) {
    let mut stack = vec![item.path().to_path_buf()];

    while let Some(current) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };

        for entry in entries.flatten() {
            let child = entry.path();

            if let Some(boundary) = boundary {
                if !crate::platform::is_within(boundary, &child) {
                    continue;
                }
            }

            let is_dir = entry.file_type().is_ok_and(|file_type| file_type.is_dir());
            out.push(
                JunkItem::new(
                    &child,
                    item.category(),
                    item.confidence(),
                    format!(
                        "contained in approved directory `{}`",
                        item.path().display()
                    ),
                )
                .with_size(entry.metadata().map_or(0, |metadata| metadata.len())),
            );

            if is_dir {
                stack.push(child);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DetectionConfidence, JunkCategory};

    fn item(path: impl Into<PathBuf>) -> JunkItem {
        JunkItem::new(
            path,
            JunkCategory::Temporary,
            DetectionConfidence::High,
            "test item",
        )
    }

    /// Unique workspace below the OS temp directory.
    fn workspace(name: &str) -> PathBuf {
        let base =
            std::env::temp_dir().join(format!("opencleaner-clean-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create workspace");
        base
    }

    #[test]
    fn unapproved_items_are_skipped() {
        let base = workspace("unapproved");
        let file = base.join("a.tmp");
        std::fs::write(&file, b"x").expect("write");

        let plan = CleaningPlan::plan(&[item(&file)], &Approvals::new()).expect("plan");

        assert!(plan.is_empty());
        assert_eq!(plan.skipped().len(), 1);
        assert_eq!(plan.skipped()[0].reason, "not approved");

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn approved_existing_items_are_planned() {
        let base = workspace("approved");
        let file = base.join("a.tmp");
        std::fs::write(&file, b"12345").expect("write");

        let mut approvals = Approvals::new();
        approvals.approve(&file);

        let plan = CleaningPlan::plan(&[item(&file)], &approvals).expect("plan");

        assert_eq!(plan.len(), 1);
        assert_eq!(plan.total_size(), 5);
        assert_eq!(plan.operations()[0].path, file);
        assert!(!plan.operations()[0].is_directory);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn approve_items_approves_every_path() {
        let mut approvals = Approvals::new();
        approvals.approve_items(&[item("/tmp/a"), item("/tmp/b")]);

        assert_eq!(approvals.len(), 2);
        assert!(approvals.is_approved(Path::new("/tmp/a")));
        assert!(!approvals.is_empty());
    }

    #[test]
    fn missing_paths_are_skipped() {
        let missing = std::env::temp_dir().join("opencleaner-missing-plan-target");
        let mut approvals = Approvals::new();
        approvals.approve(&missing);

        let plan = CleaningPlan::plan(&[item(&missing)], &approvals).expect("plan");

        assert!(plan.is_empty());
        assert_eq!(plan.skipped()[0].reason, "does not exist");
    }

    #[test]
    fn duplicates_are_planned_once() {
        let base = workspace("duplicates");
        let file = base.join("a.tmp");
        std::fs::write(&file, b"x").expect("write");

        let mut approvals = Approvals::new();
        approvals.approve(&file);

        let plan = CleaningPlan::plan(&[item(&file), item(&file)], &approvals).expect("plan");

        assert_eq!(plan.len(), 1);
        assert_eq!(plan.skipped().len(), 1);
        assert_eq!(plan.skipped()[0].reason, "duplicate candidate");

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn protected_paths_are_skipped() {
        #[cfg(target_os = "windows")]
        let protected = PathBuf::from("C:\\Windows\\System32");
        #[cfg(target_os = "linux")]
        let protected = PathBuf::from("/usr");
        #[cfg(target_os = "macos")]
        let protected = PathBuf::from("/System");

        let mut approvals = Approvals::new();
        approvals.approve(&protected);

        let plan = CleaningPlan::plan(&[item(&protected)], &approvals).expect("plan");

        assert!(plan.is_empty());
        assert_eq!(plan.skipped()[0].reason, "protected path");
    }

    #[test]
    fn paths_outside_the_boundary_are_skipped() {
        let base = workspace("boundary");
        let inside = base.join("inside.tmp");
        let outside = std::env::temp_dir().join("opencleaner-outside.tmp");
        std::fs::write(&inside, b"x").expect("write inside");
        std::fs::write(&outside, b"x").expect("write outside");

        let mut approvals = Approvals::new();
        approvals.approve(&inside);
        approvals.approve(&outside);

        let plan =
            CleaningPlan::plan_within(&[item(&inside), item(&outside)], &approvals, Some(&base))
                .expect("plan");

        assert_eq!(plan.len(), 1);
        assert_eq!(plan.operations()[0].path, inside);
        assert!(
            plan.skipped()
                .iter()
                .any(|skipped| skipped.reason == "outside the approved boundary")
        );

        std::fs::remove_dir_all(&base).expect("cleanup");
        std::fs::remove_file(&outside).expect("cleanup");
    }

    #[test]
    fn operations_are_ordered_deepest_first() {
        let base = workspace("ordering");
        let directory = base.join("cache-dir");
        let file = directory.join("nested.tmp");
        std::fs::create_dir_all(&directory).expect("create dir");
        std::fs::write(&file, b"x").expect("write");

        let mut approvals = Approvals::new();
        approvals.approve(&directory);
        approvals.approve(&file);

        let plan = CleaningPlan::plan(&[item(&directory), item(&file)], &approvals).expect("plan");

        assert_eq!(plan.len(), 2);
        assert_eq!(
            plan.operations()[0].path,
            file,
            "contents are removed first"
        );
        assert_eq!(plan.operations()[1].path, directory);
        assert!(plan.operations()[1].is_directory);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn empty_candidate_path_is_an_error() {
        let approvals = Approvals::new();

        let result = CleaningPlan::plan(&[item("")], &approvals);

        assert!(matches!(result, Err(Error::InvalidPath(_))));
    }

    fn sized_item(path: impl Into<PathBuf>, size: u64) -> JunkItem {
        item(path).with_size(size)
    }

    #[test]
    fn approve_all_policy_approves_every_candidate() {
        let items = [sized_item("/tmp/a", 10), sized_item("/tmp/b", 20)];

        let outcome = ApprovalOutcome::collect(&items, &ApproveAll);

        assert_eq!(outcome.approved_count(), 2);
        assert_eq!(outcome.rejected_count(), 0);
        assert_eq!(outcome.records().len(), 2);
        assert!(outcome.approvals().is_approved(Path::new("/tmp/a")));
    }

    #[test]
    fn reject_all_policy_approves_nothing() {
        let items = [sized_item("/tmp/a", 10)];

        let outcome = ApprovalOutcome::collect(&items, &RejectAll);

        assert_eq!(outcome.approved_count(), 0);
        assert_eq!(outcome.rejected_count(), 1);
        assert!(outcome.approvals().is_empty());
    }

    #[test]
    fn size_limit_policy_selects_by_size() {
        let items = [sized_item("/tmp/small", 10), sized_item("/tmp/large", 100)];

        let outcome = ApprovalOutcome::collect(&items, &ApproveUpToSize { max_size: 50 });

        assert!(outcome.approvals().is_approved(Path::new("/tmp/small")));
        assert!(!outcome.approvals().is_approved(Path::new("/tmp/large")));
        assert_eq!(outcome.approved_count(), 1);
    }

    #[test]
    fn closures_are_policies() {
        let items = [sized_item("/tmp/a", 10)];

        let outcome = ApprovalOutcome::collect(&items, &|item: &JunkItem| {
            if item.size() > 0 {
                ApprovalDecision::Approve
            } else {
                ApprovalDecision::Reject
            }
        });

        assert_eq!(outcome.approved_count(), 1);
    }

    #[test]
    fn workflow_feeds_the_cleaning_plan() {
        let base = workspace("workflow");
        let approved_file = base.join("keep-me-out-of-plan.tmp");
        let rejected_file = base.join("rejected.tmp");
        std::fs::write(&approved_file, b"x").expect("write");
        std::fs::write(&rejected_file, b"x").expect("write");

        let items = [item(&approved_file), item(&rejected_file)];
        let outcome = ApprovalOutcome::collect(&items, &|item: &JunkItem| {
            if item.path() == approved_file {
                ApprovalDecision::Approve
            } else {
                ApprovalDecision::Reject
            }
        });

        let plan = CleaningPlan::plan(&items, outcome.approvals()).expect("plan");

        assert_eq!(plan.len(), 1);
        assert_eq!(plan.operations()[0].path, approved_file);
        assert!(
            plan.skipped()
                .iter()
                .any(|skipped| skipped.path == rejected_file && skipped.reason == "not approved")
        );

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn approve_all_cannot_bypass_plan_safety() {
        #[cfg(target_os = "windows")]
        let protected = PathBuf::from("C:\\Windows\\System32");
        #[cfg(target_os = "linux")]
        let protected = PathBuf::from("/usr");
        #[cfg(target_os = "macos")]
        let protected = PathBuf::from("/System");

        let items = [item(&protected)];
        let outcome = ApprovalOutcome::collect(&items, &ApproveAll);
        let plan = CleaningPlan::plan(&items, outcome.approvals()).expect("plan");

        assert!(plan.is_empty(), "approval never bypasses safety checks");
        assert_eq!(plan.skipped()[0].reason, "protected path");
    }

    fn approved_plan(paths: &[&PathBuf]) -> CleaningPlan {
        let items: Vec<JunkItem> = paths.iter().map(|path| item(*path)).collect();
        let mut approvals = Approvals::new();
        approvals.approve_items(&items);
        CleaningPlan::plan(&items, &approvals).expect("plan")
    }

    #[test]
    fn execution_removes_planned_files() {
        let base = workspace("execute");
        let file = base.join("a.tmp");
        std::fs::write(&file, b"12345").expect("write");

        let report = approved_plan(&[&file]).execute();

        assert!(!file.exists());
        assert!(!report.is_dry_run());
        assert_eq!(report.items_removed(), 1);
        assert_eq!(report.space_freed(), 5);
        assert_eq!(report.failures().len(), 0);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn preview_does_not_touch_the_filesystem() {
        let base = workspace("preview");
        let file = base.join("a.tmp");
        std::fs::write(&file, b"12345").expect("write");

        let report = approved_plan(&[&file]).preview();

        assert!(file.exists(), "preview must not delete anything");
        assert!(report.is_dry_run());
        assert_eq!(report.items_removed(), 1);
        assert_eq!(report.space_freed(), 5);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn empty_directories_are_removed() {
        let base = workspace("execute-dir");
        let dir = base.join("empty-cache");
        std::fs::create_dir_all(&dir).expect("create dir");

        let report = approved_plan(&[&dir]).execute();

        assert!(!dir.exists());
        assert_eq!(report.items_removed(), 1);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn non_empty_directories_are_preserved() {
        let base = workspace("execute-nonempty");
        let dir = base.join("cache-dir");
        std::fs::create_dir_all(&dir).expect("create dir");
        let unplanned = dir.join("unplanned.txt");
        std::fs::write(&unplanned, b"keep").expect("write");

        let report = approved_plan(&[&dir]).execute();

        assert!(dir.exists(), "the directory is not empty");
        assert!(unplanned.exists(), "unplanned contents are never deleted");
        assert_eq!(report.items_removed(), 0);
        assert_eq!(report.failures().len(), 1);
        assert_eq!(report.failures()[0].path, dir);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn nested_contents_are_removed_before_their_directory() {
        let base = workspace("nested-exec");
        let dir = base.join("cache-dir");
        let file = dir.join("nested.tmp");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(&file, b"x").expect("write");

        let report = approved_plan(&[&dir, &file]).execute();

        assert!(!file.exists());
        assert!(!dir.exists(), "contents are removed before the directory");
        assert_eq!(report.items_removed(), 2);
        assert_eq!(report.failures().len(), 0);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn vanished_targets_are_reported_as_failures() {
        let base = workspace("vanish");
        let file = base.join("gone.tmp");
        std::fs::write(&file, b"x").expect("write");
        let plan = approved_plan(&[&file]);

        std::fs::remove_file(&file).expect("remove before execution");
        let report = plan.execute();

        assert_eq!(report.items_removed(), 0);
        assert_eq!(report.failures().len(), 1);
        assert_eq!(report.failures()[0].path, file);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn skipped_candidates_are_counted_in_the_report() {
        let base = workspace("skipped-count");
        let file = base.join("a.tmp");
        std::fs::write(&file, b"x").expect("write");

        let plan = CleaningPlan::plan(&[item(&file)], &Approvals::new()).expect("plan");
        let report = plan.execute();

        assert_eq!(report.skipped(), 1);
        assert!(file.exists());

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn tree_planning_expands_approved_directories() {
        let base = workspace("tree-expand");
        let dir = base.join("junk-dir");
        let nested = dir.join("nested");
        let file = nested.join("data.tmp");
        std::fs::create_dir_all(&nested).expect("create dirs");
        std::fs::write(&file, b"12345").expect("write");

        let mut approvals = Approvals::new();
        approvals.approve(&dir);

        // A plain plan cannot remove the non-empty directory.
        let plain = CleaningPlan::plan(&[item(&dir)], &approvals).expect("plan");
        assert_eq!(plain.len(), 1);
        let report = plain.execute();
        assert!(dir.exists());
        assert_eq!(report.failures().len(), 1);

        // Tree planning includes the contents, so the directory is removed.
        let tree =
            CleaningPlan::plan_tree_within(&[item(&dir)], &approvals, Some(&base)).expect("plan");
        assert_eq!(tree.len(), 3, "dir + nested dir + file");

        let report = tree.execute();
        assert!(!dir.exists(), "the whole approved tree is removed");
        assert_eq!(report.items_removed(), 3);
        assert_eq!(report.failures().len(), 0);
        assert_eq!(report.space_freed(), 5);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn tree_planning_only_expands_approved_directories() {
        let base = workspace("tree-approval");
        let dir = base.join("junk-dir");
        let file = dir.join("data.tmp");
        std::fs::create_dir_all(&dir).expect("create dirs");
        std::fs::write(&file, b"x").expect("write");

        // Without approval nothing is planned or expanded.
        let unapproved = CleaningPlan::plan_tree(&[item(&dir)], &Approvals::new()).expect("plan");
        assert!(unapproved.is_empty());

        // With approval, every operation stays inside the approved directory.
        let mut approvals = Approvals::new();
        approvals.approve(&dir);
        let tree = CleaningPlan::plan_tree(&[item(&dir)], &approvals).expect("plan");
        assert_eq!(tree.len(), 2);
        assert!(
            tree.operations()
                .iter()
                .all(|operation| operation.path.starts_with(&dir))
        );

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn tree_planning_does_not_follow_symlinks() {
        let base = workspace("tree-symlink");
        let outside = base.join("outside");
        let outside_file = outside.join("precious.txt");
        std::fs::create_dir_all(&outside).expect("create outside");
        std::fs::write(&outside_file, b"keep").expect("write");

        let dir = base.join("junk-dir");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::os::unix::fs::symlink(&outside, dir.join("link")).expect("create symlink");

        let mut approvals = Approvals::new();
        approvals.approve(&dir);

        let tree = CleaningPlan::plan_tree(&[item(&dir)], &approvals).expect("plan");
        assert!(
            !tree
                .operations()
                .iter()
                .any(|operation| operation.path == outside_file),
            "the symlink target must not be planned"
        );

        let report = tree.execute();
        assert!(outside_file.exists(), "the linked file is never deleted");
        assert!(
            !dir.exists(),
            "the link is removed and the directory becomes empty"
        );
        assert_eq!(report.failures().len(), 0);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    #[allow(clippy::permissions_set_readonly_false)]
    fn read_only_files_are_reported_and_preserved() {
        let base = workspace("readonly-file");
        let file = base.join("locked.tmp");
        std::fs::write(&file, b"x").expect("write");

        let mut permissions = std::fs::metadata(&file).expect("metadata").permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&file, permissions).expect("set readonly");

        let report = approved_plan(&[&file]).execute();

        assert!(file.exists(), "read-only targets are never removed");
        assert_eq!(report.items_removed(), 0);
        assert_eq!(report.failures().len(), 1);
        assert!(report.failures()[0].reason.contains("read-only"));

        let mut permissions = std::fs::metadata(&file).expect("metadata").permissions();
        permissions.set_readonly(false);
        std::fs::set_permissions(&file, permissions).expect("restore");
        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    #[allow(clippy::permissions_set_readonly_false)]
    fn read_only_parent_directory_blocks_removal() {
        let base = workspace("readonly-parent");
        let dir = base.join("sealed");
        let file = dir.join("a.tmp");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(&file, b"x").expect("write");

        let mut permissions = std::fs::metadata(&dir).expect("metadata").permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&dir, permissions).expect("set readonly");

        let report = approved_plan(&[&file]).execute();

        assert!(file.exists());
        assert_eq!(report.items_removed(), 0);
        assert_eq!(report.failures().len(), 1);
        assert!(report.failures()[0].reason.contains("parent directory"));

        let mut permissions = std::fs::metadata(&dir).expect("metadata").permissions();
        permissions.set_readonly(false);
        std::fs::set_permissions(&dir, permissions).expect("restore");
        std::fs::remove_dir_all(&base).expect("cleanup");
    }
}
