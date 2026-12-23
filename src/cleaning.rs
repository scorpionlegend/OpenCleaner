//! Cleaning operation planning.
//!
//! Planning is deliberately separate from execution: a [`CleaningPlan`] is a
//! reviewed list of operations that *could* run. Only explicitly approved,
//! safe, existing paths are planned; everything else is recorded in
//! [`CleaningPlan::skipped`] with a reason.
//!
//! Nothing in this module deletes anything.

use crate::error::Error;
use crate::model::{CleanedItem, CleaningFailure, CleaningReport, FailureKind, JunkItem};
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

/// Options controlling plan execution.
#[derive(Debug, Clone)]
pub struct ExecutionOptions {
    /// Simulate without deleting.
    pub dry_run: bool,
    /// Additional attempts after a locked/busy failure.
    pub retries: u32,
    /// Delay between retries.
    pub retry_delay: std::time::Duration,
    /// Stop at the first failure instead of continuing.
    pub stop_on_failure: bool,
    /// Restrict removals to this directory (re-checked before each removal,
    /// with symlinked ancestors resolved).
    pub boundary: Option<PathBuf>,
}

impl Default for ExecutionOptions {
    fn default() -> Self {
        ExecutionOptions {
            dry_run: false,
            retries: 0,
            retry_delay: std::time::Duration::from_millis(100),
            stop_on_failure: false,
            boundary: None,
        }
    }
}

impl ExecutionOptions {
    /// Options for a simulated run.
    pub fn dry_run() -> Self {
        ExecutionOptions {
            dry_run: true,
            ..ExecutionOptions::default()
        }
    }

    /// Set the number of retries for locked files.
    #[must_use]
    pub fn with_retries(mut self, retries: u32) -> Self {
        self.retries = retries;
        self
    }

    /// Set the delay between retries.
    #[must_use]
    pub fn with_retry_delay(mut self, delay: std::time::Duration) -> Self {
        self.retry_delay = delay;
        self
    }

    /// Stop at the first failure instead of continuing with the rest.
    #[must_use]
    pub fn with_stop_on_failure(mut self, stop: bool) -> Self {
        self.stop_on_failure = stop;
        self
    }

    /// Restrict removals to `boundary`.
    #[must_use]
    pub fn with_boundary(mut self, boundary: impl Into<PathBuf>) -> Self {
        self.boundary = Some(boundary.into());
        self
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
        self.execute_with(&ExecutionOptions::default())
    }

    /// Execute the plan with explicit options.
    ///
    /// Locked or busy targets are retried up to [`ExecutionOptions::retries`]
    /// times with [`ExecutionOptions::retry_delay`] between attempts. With
    /// `dry_run` the filesystem is not touched.
    pub fn execute_with(&self, options: &ExecutionOptions) -> CleaningReport {
        self.run(options)
    }

    /// Simulate execution: the report describes what would be removed.
    ///
    /// The filesystem is not touched.
    pub fn preview(&self) -> CleaningReport {
        self.run(&ExecutionOptions::dry_run())
    }

    fn run(&self, options: &ExecutionOptions) -> CleaningReport {
        let mut report = CleaningReport::new(options.dry_run);
        report.record_skipped(u64::try_from(self.skipped.len()).unwrap_or(u64::MAX));

        for (index, operation) in self.operations.iter().enumerate() {
            match Self::attempt_removal(operation, options) {
                Ok(()) => report.push_removed(CleanedItem {
                    path: operation.path.clone(),
                    size: operation.size,
                }),
                Err(failure) => {
                    report.push_failure(failure);

                    // Fail-fast recovery: stop and account for the remainder.
                    if options.stop_on_failure {
                        let remaining = self.operations.len() - index - 1;
                        report.record_skipped(u64::try_from(remaining).unwrap_or(u64::MAX));
                        break;
                    }
                }
            }
        }

        report
    }

    /// Validate and remove one planned operation.
    fn attempt_removal(
        operation: &PlannedOperation,
        options: &ExecutionOptions,
    ) -> std::result::Result<(), CleaningFailure> {
        let path = &operation.path;
        let failure = |kind: FailureKind, reason: &str| CleaningFailure {
            path: path.clone(),
            kind,
            reason: reason.to_string(),
        };

        // Re-validate just before touching the filesystem.
        if crate::platform::is_protected_path(path) {
            return Err(failure(FailureKind::PermissionDenied, "protected path"));
        }

        // Defense in depth: re-check the boundary with symlinked ancestors
        // resolved, so a link cannot redirect a removal outside it.
        if let Some(boundary) = &options.boundary {
            if !boundary_contains(boundary, path) {
                return Err(failure(
                    FailureKind::PermissionDenied,
                    "outside the approved boundary",
                ));
            }
        }

        let Ok(metadata) = path.symlink_metadata() else {
            return Err(failure(FailureKind::NotFound, "no longer accessible"));
        };

        // Permission validation: removing an entry modifies its parent,
        // and read-only targets are never removed.
        if metadata.permissions().readonly() {
            return Err(failure(
                FailureKind::PermissionDenied,
                "target is read-only",
            ));
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !crate::platform::can_write(parent) {
            return Err(failure(
                FailureKind::PermissionDenied,
                "no write permission on the parent directory",
            ));
        }

        // Dry run: everything above is validated, but nothing is removed.
        if options.dry_run {
            return Ok(());
        }

        // `symlink_metadata` describes the link itself, so removing a
        // symlink is safe: only the link is deleted.
        let result = if metadata.is_dir() {
            remove_with_retries(
                || std::fs::remove_dir(path),
                options.retries,
                options.retry_delay,
            )
        } else {
            remove_with_retries(
                || std::fs::remove_file(path),
                options.retries,
                options.retry_delay,
            )
        };

        result.map_err(|error| CleaningFailure {
            path: path.clone(),
            kind: classify_failure(path, metadata.is_dir(), &error),
            reason: removal_failure_reason(&error),
        })
    }
}

/// Whether `path` is inside `boundary`, resolving symlinked ancestors.
///
/// The boundary itself is never considered removable. Returns `false` when
/// either path cannot be resolved.
fn boundary_contains(boundary: &Path, path: &Path) -> bool {
    let Ok(boundary) = boundary.canonicalize() else {
        return false;
    };
    let parent = path.parent().unwrap_or(path);
    let Ok(parent) = parent.canonicalize() else {
        return false;
    };

    parent.starts_with(&boundary)
}

/// Number of components in a path.
fn path_depth(path: &Path) -> usize {
    path.components().count()
}

/// Whether an I/O error indicates a locked or in-use file.
///
/// - Windows: sharing violation (32), lock violation (33), access denied (5)
/// - Unix: resource busy (`EBUSY`, 16), text file busy (`ETXTBSY`, 26)
pub fn is_busy(error: &std::io::Error) -> bool {
    match error.raw_os_error() {
        Some(32 | 33 | 5) if cfg!(windows) => true,
        Some(16 | 26) if cfg!(unix) => true,
        _ => false,
    }
}

/// Classify a removal failure.
fn classify_failure(path: &Path, was_directory: bool, error: &std::io::Error) -> FailureKind {
    if is_busy(error) {
        return FailureKind::Locked;
    }

    match error.kind() {
        std::io::ErrorKind::PermissionDenied => FailureKind::PermissionDenied,
        std::io::ErrorKind::NotFound => FailureKind::NotFound,
        _ if was_directory && directory_has_entries(path) => FailureKind::DirectoryNotEmpty,
        _ => FailureKind::Other,
    }
}

/// Whether a directory exists and has entries.
fn directory_has_entries(path: &Path) -> bool {
    std::fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_some())
}

/// Human-readable reason for a failed removal.
fn removal_failure_reason(error: &std::io::Error) -> String {
    if is_busy(error) {
        format!("file is locked or in use: {error}")
    } else {
        error.to_string()
    }
}

/// Run `attempt`, retrying while the error indicates a locked file.
///
/// Gives up after `retries` extra attempts and returns the last error.
fn remove_with_retries(
    mut attempt: impl FnMut() -> std::io::Result<()>,
    retries: u32,
    delay: std::time::Duration,
) -> std::io::Result<()> {
    let mut remaining = retries;

    loop {
        match attempt() {
            Ok(()) => return Ok(()),
            Err(error) if is_busy(&error) && remaining > 0 => {
                remaining -= 1;
                std::thread::sleep(delay);
            }
            Err(error) => return Err(error),
        }
    }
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
    fn preview_validates_targets_like_a_real_run() {
        let base = workspace("preview-validate");
        let file = base.join("a.tmp");
        std::fs::write(&file, b"x").expect("write");
        let plan = approved_plan(&[&file]);

        std::fs::remove_file(&file).expect("remove before preview");
        let report = plan.preview();

        assert_eq!(
            report.items_removed(),
            0,
            "nothing is reported as removable"
        );
        assert_eq!(report.failures().len(), 1);
        assert_eq!(report.failures()[0].kind, FailureKind::NotFound);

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
        assert_eq!(report.failures()[0].kind, FailureKind::DirectoryNotEmpty);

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
        assert_eq!(report.failures()[0].kind, FailureKind::NotFound);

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
        assert_eq!(report.failures()[0].kind, FailureKind::PermissionDenied);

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

    /// An OS error that represents a locked file on this host.
    fn busy_error() -> std::io::Error {
        #[cfg(windows)]
        {
            std::io::Error::from_raw_os_error(32)
        }
        #[cfg(unix)]
        {
            std::io::Error::from_raw_os_error(16)
        }
        #[cfg(not(any(windows, unix)))]
        {
            std::io::Error::other("busy")
        }
    }

    #[test]
    fn busy_errors_are_classified_per_platform() {
        assert!(is_busy(&busy_error()));

        #[cfg(windows)]
        {
            assert!(is_busy(&std::io::Error::from_raw_os_error(33)));
            assert!(is_busy(&std::io::Error::from_raw_os_error(5)));
        }
        #[cfg(unix)]
        {
            assert!(is_busy(&std::io::Error::from_raw_os_error(26)));
        }

        assert!(!is_busy(&std::io::Error::from_raw_os_error(1)));
    }

    #[test]
    fn busy_failures_are_labelled() {
        let reason = removal_failure_reason(&busy_error());
        assert!(reason.contains("locked or in use"));

        let other = removal_failure_reason(&std::io::Error::from_raw_os_error(1));
        assert!(!other.contains("locked"));
        assert_ne!(other.len(), 0);
    }

    #[test]
    fn locked_files_are_retried_then_removed() {
        let attempts = std::cell::Cell::new(0);

        let result = remove_with_retries(
            || {
                attempts.set(attempts.get() + 1);
                if attempts.get() < 3 {
                    Err(busy_error())
                } else {
                    Ok(())
                }
            },
            2,
            std::time::Duration::ZERO,
        );

        assert!(result.is_ok());
        assert_eq!(attempts.get(), 3, "two retries after the first attempt");
    }

    #[test]
    fn exhausted_retries_return_the_last_error() {
        let attempts = std::cell::Cell::new(0);

        let result = remove_with_retries(
            || {
                attempts.set(attempts.get() + 1);
                Err(busy_error())
            },
            2,
            std::time::Duration::ZERO,
        );

        assert!(result.is_err());
        assert_eq!(attempts.get(), 3);
    }

    #[test]
    fn non_busy_errors_are_not_retried() {
        let attempts = std::cell::Cell::new(0);

        let result = remove_with_retries(
            || {
                attempts.set(attempts.get() + 1);
                Err(std::io::Error::from_raw_os_error(1))
            },
            5,
            std::time::Duration::ZERO,
        );

        assert!(result.is_err());
        assert_eq!(attempts.get(), 1);
    }

    #[test]
    fn execution_options_default_to_a_real_run_without_retries() {
        let options = ExecutionOptions::default();

        assert!(!options.dry_run);
        assert_eq!(options.retries, 0);
        assert!(!options.stop_on_failure);
        assert!(options.boundary.is_none());

        let configured = ExecutionOptions::dry_run()
            .with_retries(3)
            .with_retry_delay(std::time::Duration::from_millis(1));
        assert!(configured.dry_run);
        assert_eq!(configured.retries, 3);
    }

    #[test]
    fn execution_enforces_the_boundary() {
        let base = workspace("exec-boundary");
        let file = base.join("a.tmp");
        std::fs::write(&file, b"x").expect("write");
        let plan = approved_plan(&[&file]);

        let other = workspace("exec-boundary-other");
        let blocked = plan.execute_with(&ExecutionOptions::default().with_boundary(&other));
        assert!(file.exists(), "outside the boundary nothing is removed");
        assert_eq!(blocked.failures().len(), 1);
        assert!(blocked.failures()[0].reason.contains("boundary"));

        let allowed = plan.execute_with(&ExecutionOptions::default().with_boundary(&base));
        assert!(!file.exists());
        assert_eq!(allowed.items_removed(), 1);

        std::fs::remove_dir_all(&base).expect("cleanup");
        std::fs::remove_dir_all(&other).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_ancestors_cannot_escape_the_boundary() {
        let base = workspace("exec-symlink-boundary");
        let outside = workspace("exec-symlink-outside");
        let victim = outside.join("victim.tmp");
        std::fs::write(&victim, b"x").expect("write");
        std::os::unix::fs::symlink(&outside, base.join("escape")).expect("create symlink");

        // Lexically inside the boundary, but resolves outside it.
        let sneaky = base.join("escape").join("victim.tmp");
        let plan = approved_plan(&[&sneaky]);

        let report = plan.execute_with(&ExecutionOptions::default().with_boundary(&base));

        assert!(
            victim.exists(),
            "the file outside the boundary is untouched"
        );
        assert_eq!(report.items_removed(), 0);
        assert_eq!(report.failures().len(), 1);
        assert!(report.failures()[0].reason.contains("boundary"));

        std::fs::remove_dir_all(&base).expect("cleanup");
        std::fs::remove_dir_all(&outside).expect("cleanup");
    }

    #[test]
    fn locked_errors_are_classified() {
        assert_eq!(
            classify_failure(Path::new("locked.tmp"), false, &busy_error()),
            FailureKind::Locked
        );
        assert!(FailureKind::Locked.is_retryable());
        assert!(!FailureKind::PermissionDenied.is_retryable());
        assert_eq!(FailureKind::Locked.label(), "locked");
    }

    #[test]
    fn report_summarizes_failure_kinds() {
        let mut report = CleaningReport::new(false);
        report.push_failure(CleaningFailure {
            path: PathBuf::from("a"),
            kind: FailureKind::Locked,
            reason: "locked".to_string(),
        });
        report.push_failure(CleaningFailure {
            path: PathBuf::from("b"),
            kind: FailureKind::Locked,
            reason: "locked".to_string(),
        });
        report.push_failure(CleaningFailure {
            path: PathBuf::from("c"),
            kind: FailureKind::PermissionDenied,
            reason: "denied".to_string(),
        });

        assert!(report.has_failures());
        assert_eq!(report.retryable_failures(), 2);
        assert_eq!(
            report.failure_kinds(),
            vec![(FailureKind::Locked, 2), (FailureKind::PermissionDenied, 1)]
        );
    }

    #[test]
    #[allow(clippy::permissions_set_readonly_false)]
    fn stop_on_failure_halts_execution() {
        let base = workspace("fail-fast");
        let first = base.join("a.tmp");
        let second = base.join("b.tmp");
        std::fs::write(&first, b"x").expect("write");
        std::fs::write(&second, b"x").expect("write");

        for file in [&first, &second] {
            let mut permissions = std::fs::metadata(file).expect("metadata").permissions();
            permissions.set_readonly(true);
            std::fs::set_permissions(file, permissions).expect("readonly");
        }

        let plan = approved_plan(&[&first, &second]);

        let all = plan.execute();
        assert_eq!(all.failures().len(), 2, "the default continues");

        let stopped = plan.execute_with(&ExecutionOptions::default().with_stop_on_failure(true));
        assert_eq!(stopped.failures().len(), 1);
        assert_eq!(stopped.skipped(), 1, "the remainder is accounted for");

        for file in [&first, &second] {
            let mut permissions = std::fs::metadata(file).expect("metadata").permissions();
            permissions.set_readonly(false);
            std::fs::set_permissions(file, permissions).expect("restore");
        }
        std::fs::remove_dir_all(&base).expect("cleanup");
    }
}
