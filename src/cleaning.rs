//! Cleaning operation planning.
//!
//! Planning is deliberately separate from execution: a [`CleaningPlan`] is a
//! reviewed list of operations that *could* run. Only explicitly approved,
//! safe, existing paths are planned; everything else is recorded in
//! [`CleaningPlan::skipped`] with a reason.
//!
//! Nothing in this module deletes anything.

use crate::error::Error;
use crate::model::JunkItem;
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
}

/// Number of components in a path.
fn path_depth(path: &Path) -> usize {
    path.components().count()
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
}
