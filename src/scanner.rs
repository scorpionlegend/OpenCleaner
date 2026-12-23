//! Recursive filesystem scanning.
//!
//! [`Scanner`] walks a directory tree iteratively (no recursion, so deep trees
//! cannot overflow the stack), applies the [`ScanConfig`] filters and asks the
//! [`Detector`] about every entry. Findings are collected in a
//! [`ScanResult`]; per-entry errors are recorded there instead of aborting the
//! scan.
//!
//! Scanning never deletes anything and never enters protected system
//! directories.

use crate::config::ScanConfig;
use crate::detection::Detector;
use crate::error::{Error, IoResultExt};
use crate::exclusion::ExclusionSet;
use crate::model::{ScanProgress, ScanResult};
use crate::rules::FileMetadata;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// A cooperative cancellation handle.
///
/// Clones share the same flag, so any holder can cancel a running scan.
/// A fresh token is not cancelled.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    /// Create a token that is not cancelled.
    pub fn new() -> Self {
        CancellationToken::default()
    }

    /// Request cancellation. All clones observe it.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Whether cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Clear the flag so the token can be reused.
    pub fn reset(&self) {
        self.cancelled.store(false, Ordering::SeqCst);
    }
}

/// Receives scan progress updates.
///
/// Any `Fn(&ScanProgress)` closure is a reporter.
pub trait ProgressReporter: Send + Sync {
    /// Called periodically during a scan, and once when it finishes.
    fn report(&self, progress: &ScanProgress);
}

impl<F> ProgressReporter for F
where
    F: Fn(&ScanProgress) + Send + Sync,
{
    fn report(&self, progress: &ScanProgress) {
        self(progress);
    }
}

/// Handle to an optional progress reporter.
#[derive(Clone, Default)]
pub struct ProgressHandle {
    reporter: Option<Arc<dyn ProgressReporter>>,
}

impl ProgressHandle {
    /// A handle that discards reports.
    pub fn disabled() -> Self {
        ProgressHandle::default()
    }

    /// A handle forwarding to `reporter`.
    pub fn new(reporter: impl ProgressReporter + 'static) -> Self {
        ProgressHandle {
            reporter: Some(Arc::new(reporter)),
        }
    }

    /// Whether reports are forwarded.
    pub fn is_enabled(&self) -> bool {
        self.reporter.is_some()
    }

    /// Forward a report, if a reporter is installed.
    pub fn report(&self, progress: &ScanProgress) {
        if let Some(reporter) = &self.reporter {
            reporter.report(progress);
        }
    }
}

impl std::fmt::Debug for ProgressHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProgressHandle")
            .field("enabled", &self.is_enabled())
            .finish()
    }
}

/// An open directory reader on the traversal stack.
struct DirectoryReader {
    reader: std::fs::ReadDir,
    path: PathBuf,
    depth: usize,
}

/// An entry waiting to be processed.
struct QueuedEntry {
    path: PathBuf,
    depth: usize,
    file_type: Option<std::fs::FileType>,
    /// Metadata already obtained from the directory entry, if any.
    metadata: Option<std::fs::Metadata>,
}

/// Scans directory trees for potential junk.
///
/// Traversal is iterative and streams directory entries - one open reader per
/// depth level - so memory stays `O(depth)` even for directories with millions
/// of entries. Entries are visited in filesystem order, not sorted.
#[derive(Debug, Clone)]
pub struct Scanner {
    detector: Detector,
    config: ScanConfig,
    exclusions: ExclusionSet,
    progress: ProgressHandle,
    cancellation: CancellationToken,
    /// Report every N visited entries (0 = only the final report).
    progress_interval: u64,
}

impl Scanner {
    /// Default progress reporting interval (in entries).
    pub const DEFAULT_PROGRESS_INTERVAL: u64 = 256;

    /// Create a scanner.
    pub fn new(detector: Detector, config: ScanConfig) -> Self {
        Scanner {
            exclusions: ExclusionSet::from_patterns(config.exclusion_rules.clone()),
            detector,
            config,
            progress: ProgressHandle::disabled(),
            progress_interval: Scanner::DEFAULT_PROGRESS_INTERVAL,
            cancellation: CancellationToken::new(),
        }
    }

    /// Install a cancellation token.
    #[must_use]
    pub fn with_cancellation(mut self, token: CancellationToken) -> Self {
        self.cancellation = token;
        self
    }

    /// Install a progress reporter.
    #[must_use]
    pub fn with_progress(mut self, reporter: impl ProgressReporter + 'static) -> Self {
        self.progress = ProgressHandle::new(reporter);
        self
    }

    /// Install a prepared progress handle.
    #[must_use]
    pub fn with_progress_handle(mut self, progress: ProgressHandle) -> Self {
        self.progress = progress;
        self
    }

    /// Set how often progress is reported, in visited entries
    /// (0 = only the final report).
    #[must_use]
    pub fn with_progress_interval(mut self, interval: u64) -> Self {
        self.progress_interval = interval;
        self
    }

    /// Add path exclusion patterns (case-insensitive substrings).
    #[must_use]
    pub fn with_exclusions(mut self, exclusions: impl IntoIterator<Item = String>) -> Self {
        for pattern in exclusions {
            self.exclusions.add_pattern(&pattern);
        }
        self
    }

    /// The scanner configuration.
    pub fn config(&self) -> &ScanConfig {
        &self.config
    }

    /// The detector used by this scanner.
    pub fn detector(&self) -> &Detector {
        &self.detector
    }

    /// Recursively scan `root`.
    ///
    /// # Errors
    ///
    /// Returns an error only when the root itself cannot be read. Errors below
    /// the root are collected in [`ScanResult::errors`].
    pub fn scan(&self, root: impl AsRef<Path>) -> Result<ScanResult, Error> {
        let root = root.as_ref();
        let root_metadata = root
            .symlink_metadata()
            .with_fs_context("read metadata", root)?;

        let mut result = ScanResult::new();

        // A file root is processed directly - reusing the metadata we
        // already read instead of touching the filesystem again.
        if !root_metadata.is_dir() {
            let metadata = FileMetadata::from_metadata(root, &root_metadata);
            self.visit_file(root, &metadata, &mut result);
            self.progress.report(&progress_of(&result));
            return Ok(result);
        }

        let mut visited: HashSet<PathBuf> = HashSet::new();
        let mut pending: Vec<QueuedEntry> = vec![QueuedEntry {
            path: root.to_path_buf(),
            depth: 0,
            file_type: Some(root_metadata.file_type()),
            // The root metadata was obtained with `symlink_metadata`.
            metadata: None,
        }];
        // Open directory readers, one per depth level: memory stays O(depth)
        // even for directories with millions of entries.
        let mut readers: Vec<DirectoryReader> = Vec::new();
        let mut reported_scanned = 0u64;

        loop {
            // Cooperative cancellation keeps partial results.
            if self.cancellation.is_cancelled() {
                result.mark_cancelled();
                break;
            }

            // Progress reporting (before processing the next entry).
            let scanned = result.scanned_entries();
            if scanned != reported_scanned
                && self.progress_interval > 0
                && scanned % self.progress_interval == 0
            {
                reported_scanned = scanned;
                self.progress.report(&progress_of(&result));
            }

            // Entry budget.
            if self.config.max_entries > 0 && result.scanned_entries() >= self.config.max_entries {
                break;
            }

            // Next entry: pending first, then stream from the current reader.
            let next = match pending.pop() {
                Some(entry) => Some(entry),
                None => self.next_entry(&mut readers, &mut result),
            };
            let Some(QueuedEntry {
                path,
                depth,
                file_type,
                metadata: cached_metadata,
            }) = next
            else {
                break;
            };

            // Safety: never enter protected system directories.
            if crate::platform::operations().is_system_dir(&path) {
                continue;
            }

            // Excluded paths are dropped before any metadata lookup, so an
            // excluded subtree costs no filesystem calls at all.
            if self.is_excluded(&path) {
                continue;
            }

            // Symlinks are cheap to reject with the directory entry's type.
            if let Some(file_type) = file_type {
                if file_type.is_symlink() && !self.config.follow_symlinks {
                    result.record_scanned(1);
                    continue;
                }
            }

            // Reuse the directory entry's metadata when available: on many
            // platforms it comes free with the directory listing.
            let Some(metadata) = Self::entry_metadata(&path, cached_metadata, &mut result) else {
                continue;
            };

            // Do not follow symbolic links unless configured to.
            if metadata.is_symlink && !self.config.follow_symlinks {
                result.record_scanned(1);
                continue;
            }

            if !metadata.is_dir {
                self.visit_file(&path, &metadata, &mut result);
                continue;
            }

            result.record_directory();

            // Directories can be junk too (e.g. a stale `Temp` folder).
            if let Some(detection) = self.detector.detect_metadata(&metadata) {
                result.push(
                    detection
                        .to_junk_item(&path, metadata.size)
                        // The directory branch owns its metadata: move it.
                        .with_metadata(metadata),
                );
            }

            self.descend(&path, depth, &mut result, &mut visited, &mut readers);
        }

        // Final report.
        self.progress.report(&progress_of(&result));

        Ok(result)
    }

    /// Scan `root` using up to `workers` threads.
    ///
    /// The root's direct children are distributed over worker threads, each
    /// scanning its subtree sequentially. Results are merged, so item order is
    /// not preserved. Progress is reported once at the end.
    ///
    /// `workers` of 0 uses the available parallelism; 1 (or a non-directory
    /// root) falls back to [`Scanner::scan`].
    ///
    /// `max_entries` applies per worker in parallel mode, so the combined scan
    /// may visit up to `workers * max_entries` entries.
    ///
    /// # Errors
    ///
    /// Returns an error only when the root itself cannot be read.
    pub fn scan_parallel(
        &self,
        root: impl AsRef<Path>,
        workers: usize,
    ) -> Result<ScanResult, Error> {
        let root = root.as_ref();
        let root_metadata = root
            .symlink_metadata()
            .with_fs_context("read metadata", root)?;

        let workers = if workers == 0 {
            std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
        } else {
            workers
        };

        // Non-recursive scans and plain files do not benefit from splitting.
        if workers <= 1 || !root_metadata.is_dir() || !self.config.recursive {
            return self.scan(root);
        }

        let mut merged = ScanResult::new();

        // Visit the root itself exactly like a sequential scan would.
        if !crate::platform::operations().is_system_dir(root) && !self.is_excluded(root) {
            let metadata = FileMetadata::from_metadata(root, &root_metadata);
            merged.record_directory();
            if let Some(detection) = self.detector.detect_metadata(&metadata) {
                merged.push(
                    detection
                        .to_junk_item(root, metadata.size)
                        .with_metadata(metadata),
                );
            }
        }

        // Collect the root's children as work items.
        let mut work: Vec<PathBuf> = Vec::new();
        match std::fs::read_dir(root) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    if !self.config.include_hidden
                        && entry.file_name().to_string_lossy().starts_with('.')
                    {
                        continue;
                    }
                    let path = entry.path();
                    if self.is_excluded(&path) {
                        continue;
                    }
                    work.push(path);
                }
            }
            Err(error) => merged.record_error(root, error.to_string()),
        }

        // One sequential scanner per worker: depth is reduced by one level,
        // progress is disabled (workers would report partial counts) and the
        // cancellation token is shared.
        let worker_config = ScanConfig {
            max_depth: self.config.max_depth.saturating_sub(1),
            ..self.config.clone()
        };
        let worker_scanner = Scanner {
            detector: self.detector.clone(),
            config: worker_config,
            exclusions: self.exclusions.clone(),
            progress: ProgressHandle::disabled(),
            progress_interval: 0,
            cancellation: self.cancellation.clone(),
        };

        let chunk_size = work.len().div_ceil(workers).max(1);

        std::thread::scope(|scope| {
            let handles: Vec<_> = work
                .chunks(chunk_size)
                .map(|chunk| {
                    let worker_scanner = &worker_scanner;
                    scope.spawn(move || {
                        let mut local = ScanResult::new();
                        for path in chunk {
                            match worker_scanner.scan(path) {
                                Ok(result) => local.merge(result),
                                Err(error) => local.record_error(path, error.to_string()),
                            }
                        }
                        local
                    })
                })
                .collect();

            for handle in handles {
                match handle.join() {
                    Ok(local) => merged.merge(local),
                    Err(_) => merged.record_error(root, "scan worker panicked"),
                }
            }
        });

        self.progress.report(&progress_of(&merged));

        Ok(merged)
    }

    /// Open a directory for streaming, respecting cycle and depth limits.
    fn descend(
        &self,
        path: &Path,
        depth: usize,
        result: &mut ScanResult,
        visited: &mut HashSet<PathBuf>,
        readers: &mut Vec<DirectoryReader>,
    ) {
        // Cycle protection when following links.
        if self.config.follow_symlinks {
            match path.canonicalize() {
                Ok(canonical) => {
                    if !visited.insert(canonical) {
                        return;
                    }
                }
                Err(error) => {
                    result.record_error(path, error.to_string());
                    return;
                }
            }
        }

        // Depth limits: `max_depth` counts levels below the root.
        if depth >= self.config.max_depth {
            return;
        }
        // Non-recursive scans only inspect the root's direct children.
        if !self.config.recursive && depth > 0 {
            return;
        }

        // Open lazily: entries stream in one at a time.
        match std::fs::read_dir(path) {
            Ok(reader) => readers.push(DirectoryReader {
                reader,
                path: path.to_path_buf(),
                depth,
            }),
            Err(error) => result.record_error(path, error.to_string()),
        }
    }

    /// Take the next entry from the innermost open directory reader.
    ///
    /// Applies the hidden and exclusion filters before any metadata lookup,
    /// and pops exhausted readers.
    fn next_entry(
        &self,
        readers: &mut Vec<DirectoryReader>,
        result: &mut ScanResult,
    ) -> Option<QueuedEntry> {
        while let Some(DirectoryReader {
            reader,
            path,
            depth,
        }) = readers.last_mut()
        {
            let depth = *depth;

            match reader.next() {
                Some(Ok(entry)) => {
                    if !self.config.include_hidden
                        && entry.file_name().to_string_lossy().starts_with('.')
                    {
                        continue;
                    }

                    let path = entry.path();
                    // Excluded entries are never queued, so no metadata
                    // lookup happens for them.
                    if self.is_excluded(&path) {
                        continue;
                    }

                    let file_type = entry.file_type().ok();
                    // Do not stat symlinks that will be skipped.
                    let metadata = if file_type.is_some_and(|file_type| file_type.is_symlink())
                        && !self.config.follow_symlinks
                    {
                        None
                    } else {
                        entry.metadata().ok()
                    };

                    return Some(QueuedEntry {
                        path,
                        depth: depth + 1,
                        file_type,
                        metadata,
                    });
                }
                Some(Err(error)) => {
                    let directory = path.clone();
                    result.record_error(directory, error.to_string());
                }
                None => {
                    readers.pop();
                }
            }
        }

        None
    }

    /// Metadata for a queued entry, reusing directory-entry metadata when
    /// available (it comes free with the directory listing on many platforms).
    ///
    /// Records a scan error and returns `None` when metadata cannot be read.
    fn entry_metadata(
        path: &Path,
        cached: Option<std::fs::Metadata>,
        result: &mut ScanResult,
    ) -> Option<FileMetadata> {
        match cached {
            Some(cached) => Some(FileMetadata::from_metadata(path, &cached)),
            None => match FileMetadata::from_path(path) {
                Ok(metadata) => Some(metadata),
                Err(error) => {
                    result.record_error(path, error.to_string());
                    None
                }
            },
        }
    }

    /// Process a single file entry.
    fn visit_file(&self, path: &Path, metadata: &FileMetadata, result: &mut ScanResult) {
        result.record_file(metadata.size);

        // Never cross filesystem boundaries for links.
        if metadata.is_symlink && !self.config.follow_symlinks {
            return;
        }

        // Size limit.
        if self.config.max_file_size > 0 && metadata.size > self.config.max_file_size {
            return;
        }

        if !self.extension_allowed(path) || self.is_excluded(path) {
            return;
        }

        if let Some(detection) = self.detector.detect_metadata(metadata) {
            result.push(
                detection
                    .to_junk_item(path, metadata.size)
                    .with_metadata(metadata.clone()),
            );
        }
    }

    /// Whether the path's extension passes the configured whitelist/blacklist.
    fn extension_allowed(&self, path: &Path) -> bool {
        let extension = path
            .extension()
            .map(|extension| extension.to_string_lossy().to_lowercase());

        if let Some(extension) = &extension {
            let blocked = self
                .config
                .extension_blacklist
                .iter()
                .any(|blocked| normalize_extension(blocked) == *extension);
            if blocked {
                return false;
            }
        }

        if self.config.extension_whitelist.is_empty() {
            return true;
        }

        match &extension {
            Some(extension) => self
                .config
                .extension_whitelist
                .iter()
                .any(|allowed| normalize_extension(allowed) == *extension),
            None => false,
        }
    }

    /// Whether the path matches an exclusion rule.
    fn is_excluded(&self, path: &Path) -> bool {
        self.exclusions.is_excluded(path)
    }
}

/// Extension without a leading dot, lowercased.
fn normalize_extension(extension: &str) -> String {
    extension.trim_start_matches('.').to_lowercase()
}

/// Progress snapshot for a partial scan result.
fn progress_of(result: &ScanResult) -> ScanProgress {
    ScanProgress {
        scanned: result.scanned_entries(),
        matched: result.junk_count() as u64,
        bytes: result.total_size(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RuleSet;
    use std::fs;

    /// Fresh workspace directory below the OS temp directory.
    fn workspace(name: &str) -> PathBuf {
        let base =
            std::env::temp_dir().join(format!("opencleaner-scan-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create workspace");
        base
    }

    fn write(path: &Path, content: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, content).expect("write file");
    }

    fn scanner(config: ScanConfig) -> Scanner {
        // Disable the recency grace: tests create files just now, and the
        // grace period itself is covered by the detection tests.
        Scanner::new(Detector::default().with_recent_grace(None), config)
    }

    fn contains(scanned: &ScanResult, suffix: &str) -> bool {
        scanned
            .items()
            .iter()
            .any(|item| item.path().to_string_lossy().ends_with(suffix))
    }

    #[test]
    fn finds_files_recursively() {
        let base = workspace("recursive");
        write(&base.join("a").join("b").join("session.tmp"), b"x");
        write(&base.join("notes.txt"), b"x");

        let scanned = scanner(ScanConfig::default()).scan(&base).expect("scan");

        assert_eq!(scanned.errors().len(), 0);
        assert!(scanned.scanned_entries() >= 4);
        assert!(contains(&scanned, "session.tmp"));

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn non_recursive_scan_only_inspects_direct_children() {
        let base = workspace("nonrecursive");
        write(&base.join("root.tmp"), b"x");
        write(&base.join("deep").join("nested.tmp"), b"x");

        let config = ScanConfig {
            recursive: false,
            ..ScanConfig::default()
        };
        let scanned = scanner(config).scan(&base).expect("scan");

        assert!(contains(&scanned, "root.tmp"));
        assert!(!contains(&scanned, "nested.tmp"));

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn max_depth_limits_traversal() {
        let base = workspace("depth");
        write(&base.join("one").join("two").join("deep.tmp"), b"x");

        let config = ScanConfig {
            max_depth: 1,
            ..ScanConfig::default()
        };
        let scanned = scanner(config).scan(&base).expect("scan");

        assert!(!contains(&scanned, "deep.tmp"));

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn extension_blacklist_skips_files() {
        let base = workspace("blacklist");
        write(&base.join("session.tmp"), b"x");
        write(&base.join("data.cache"), b"x");

        let config = ScanConfig {
            extension_blacklist: vec!["tmp".to_string()],
            ..ScanConfig::default()
        };
        let scanned = scanner(config).scan(&base).expect("scan");

        assert!(!contains(&scanned, "session.tmp"));
        assert!(contains(&scanned, "data.cache"));

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn extension_whitelist_restricts_files() {
        let base = workspace("whitelist");
        write(&base.join("session.tmp"), b"x");
        write(&base.join("app.log"), b"x");

        let config = ScanConfig {
            extension_whitelist: vec![".LOG".to_string()],
            ..ScanConfig::default()
        };
        let scanned = scanner(config).scan(&base).expect("scan");

        assert!(!contains(&scanned, "session.tmp"));
        assert!(contains(&scanned, "app.log"));

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn exclusion_rules_and_patterns_skip_paths() {
        let base = workspace("exclusions");
        write(&base.join("keep").join("session.tmp"), b"x");
        write(&base.join("other").join("session.tmp"), b"x");

        let config = ScanConfig {
            exclusion_rules: vec!["keep".to_string()],
            ..ScanConfig::default()
        };
        let scanned = scanner(config).scan(&base).expect("scan");

        assert!(
            !scanned
                .items()
                .iter()
                .any(|item| item.path().to_string_lossy().contains("keep"))
        );
        assert!(
            scanned
                .items()
                .iter()
                .any(|item| item.path().to_string_lossy().contains("other"))
        );

        let extra = scanner(ScanConfig::default())
            .with_exclusions(vec!["other".to_string()])
            .scan(&base)
            .expect("scan");
        assert!(
            !extra
                .items()
                .iter()
                .any(|item| item.path().to_string_lossy().contains("other"))
        );

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn excluded_directories_are_not_traversed() {
        let base = workspace("excluded-dir");
        write(
            &base.join("skipme").join("nested").join("session.tmp"),
            b"x",
        );
        write(&base.join("other").join("session.tmp"), b"x");

        let config = ScanConfig {
            exclusion_rules: vec!["skipme".to_string()],
            ..ScanConfig::default()
        };
        let scanned = scanner(config).scan(&base).expect("scan");

        assert!(
            !scanned
                .items()
                .iter()
                .any(|item| item.path().to_string_lossy().contains("skipme")),
            "excluded directories must not be traversed"
        );
        assert!(
            scanned
                .items()
                .iter()
                .any(|item| item.path().to_string_lossy().contains("other"))
        );

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed_by_default() {
        let base = workspace("symlink-default");
        write(&base.join("real").join("target.tmp"), b"x");
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).expect("create symlink");

        let scanned = scanner(ScanConfig::default()).scan(&base).expect("scan");

        // The real file is found exactly once: the link is not traversed.
        let matches = scanned
            .items()
            .iter()
            .filter(|item| item.path().to_string_lossy().ends_with("target.tmp"))
            .count();
        assert_eq!(matches, 1);
        assert_eq!(scanned.errors().len(), 0);

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn glob_exclusion_rules_are_supported() {
        let base = workspace("glob-exclusion");
        write(&base.join("session.tmp"), b"x");
        write(&base.join("app.log"), b"x");

        let config = ScanConfig {
            exclusion_rules: vec!["*.tmp".to_string()],
            ..ScanConfig::default()
        };
        let scanned = scanner(config).scan(&base).expect("scan");

        assert!(!contains(&scanned, "session.tmp"));
        assert!(contains(&scanned, "app.log"));

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn single_file_root_is_scanned() {
        let base = workspace("single");
        let file = base.join("solo.tmp");
        write(&file, b"x");

        let scanned = scanner(ScanConfig::default()).scan(&file).expect("scan");

        assert_eq!(scanned.scanned_entries(), 1);
        assert!(contains(&scanned, "solo.tmp"));

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn missing_root_returns_error_with_path() {
        let missing = std::env::temp_dir().join("opencleaner-does-not-exist");

        let error = scanner(ScanConfig::default())
            .scan(&missing)
            .expect_err("missing root must fail");

        assert!(error.is_io());
        assert_eq!(error.path(), Some(missing.as_path()));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_cycles_terminate_when_following_links() {
        let base = workspace("cycle");
        write(&base.join("loop").join("data.tmp"), b"x");
        std::os::unix::fs::symlink(base.join("loop"), base.join("loop").join("self"))
            .expect("create symlink");

        let config = ScanConfig {
            follow_symlinks: true,
            ..ScanConfig::default()
        };
        let scanned = scanner(config).scan(&base).expect("scan terminates");

        assert!(contains(&scanned, "data.tmp"));

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn wide_directories_are_scanned_completely() {
        let base = workspace("wide");
        for index in 0..200 {
            write(&base.join(format!("file-{index}.tmp")), b"x");
        }

        let scanned = scanner(ScanConfig::default()).scan(&base).expect("scan");

        // The root plus every file.
        assert_eq!(scanned.scanned_entries(), 201);
        // Every file is flagged; the workspace directory itself may be too,
        // since it lives inside the OS temp directory.
        assert!(scanned.junk_count() >= 200);
        assert_eq!(scanned.errors().len(), 0);

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn excluded_entries_are_not_inspected() {
        let base = workspace("excluded-count");
        write(
            &base.join("skipme").join("nested").join("session.tmp"),
            b"x",
        );
        write(&base.join("kept").join("session.tmp"), b"x");

        let config = ScanConfig {
            exclusion_rules: vec!["skipme".to_string()],
            ..ScanConfig::default()
        };
        let scanned = scanner(config).scan(&base).expect("scan");

        // Only the root, the kept directory and the kept file were visited.
        assert_eq!(scanned.scanned_entries(), 3);
        assert_eq!(scanned.errors().len(), 0);

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn scanner_exposes_configuration() {
        let config = ScanConfig {
            recursive: false,
            ..ScanConfig::default()
        };
        let scanner = Scanner::new(Detector::new(RuleSet::new()), config.clone());

        assert_eq!(scanner.config(), &config);
        assert_eq!(scanner.detector().rules().rules().len(), 0);
    }

    #[test]
    fn hidden_entries_can_be_skipped() {
        let base = workspace("hidden");
        write(&base.join(".hidden").join("inside.tmp"), b"x");
        write(&base.join("visible").join("inside.tmp"), b"x");

        let all = scanner(ScanConfig::default()).scan(&base).expect("scan");
        assert!(
            all.items()
                .iter()
                .any(|item| item.path().to_string_lossy().contains(".hidden"))
        );

        let config = ScanConfig {
            include_hidden: false,
            ..ScanConfig::default()
        };
        let visible_only = scanner(config).scan(&base).expect("scan");
        assert!(
            !visible_only
                .items()
                .iter()
                .any(|item| item.path().to_string_lossy().contains(".hidden"))
        );
        assert!(
            visible_only
                .items()
                .iter()
                .any(|item| item.path().to_string_lossy().contains("visible"))
        );

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn max_entries_limits_the_scan() {
        let base = workspace("entries");
        for index in 0..10 {
            write(&base.join(format!("file-{index}.tmp")), b"x");
        }

        let config = ScanConfig {
            max_entries: 3,
            ..ScanConfig::default()
        };
        let scanned = scanner(config).scan(&base).expect("scan");

        assert!(scanned.scanned_entries() <= 3);
        assert!(scanned.junk_count() <= 3);

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn max_file_size_skips_large_files() {
        let base = workspace("sizes");
        write(&base.join("small.tmp"), b"1234");
        write(&base.join("large.tmp"), &[0u8; 64]);

        let config = ScanConfig {
            max_file_size: 16,
            ..ScanConfig::default()
        };
        let scanned = scanner(config).scan(&base).expect("scan");

        assert!(contains(&scanned, "small.tmp"));
        assert!(!contains(&scanned, "large.tmp"));

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn progress_is_reported_during_and_after_the_scan() {
        let base = workspace("progress");
        for index in 0..3 {
            write(&base.join(format!("file-{index}.tmp")), b"x");
        }

        let reports = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let buffer = std::sync::Arc::clone(&reports);
        let scanner = scanner(ScanConfig::default())
            .with_progress(move |progress: &crate::model::ScanProgress| {
                buffer.lock().expect("lock").push(*progress);
            })
            .with_progress_interval(1);

        let result = scanner.scan(&base).expect("scan");

        let reports = reports.lock().expect("lock");
        assert!(reports.len() >= 2, "periodic and final reports expected");

        // Monotonic progress.
        let mut last = 0;
        for report in reports.iter() {
            assert!(report.scanned >= last);
            last = report.scanned;
        }

        // The final report reflects the finished scan.
        let final_report = reports.last().expect("final report");
        assert_eq!(final_report.scanned, result.scanned_entries());
        assert_eq!(final_report.matched, result.junk_count() as u64);
        assert_eq!(final_report.bytes, result.total_size());

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn disabled_progress_handle_reports_nothing() {
        let handle = ProgressHandle::disabled();
        assert!(!handle.is_enabled());
        // Must not panic.
        handle.report(&crate::model::ScanProgress::default());

        let handle = ProgressHandle::new(|_progress: &crate::model::ScanProgress| {});
        assert!(handle.is_enabled());
    }

    #[test]
    fn cancellation_before_scan_stops_immediately() {
        let base = workspace("cancel-early");
        write(&base.join("a.tmp"), b"x");

        let token = CancellationToken::new();
        token.cancel();

        let scanned = scanner(ScanConfig::default())
            .with_cancellation(token)
            .scan(&base)
            .expect("scan");

        assert!(scanned.is_cancelled());
        assert_eq!(scanned.junk_count(), 0);

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn cancellation_from_progress_callback_stops_the_scan() {
        let base = workspace("cancel-during");
        for index in 0..20 {
            write(&base.join(format!("file-{index}.tmp")), b"x");
        }

        let token = CancellationToken::new();
        let cancelling = token.clone();
        let scanned = scanner(ScanConfig::default())
            .with_cancellation(token)
            .with_progress(move |_progress: &crate::model::ScanProgress| cancelling.cancel())
            .with_progress_interval(1)
            .scan(&base)
            .expect("scan");

        assert!(scanned.is_cancelled());
        assert!(
            scanned.scanned_entries() < 21,
            "scan stopped early (visited {})",
            scanned.scanned_entries()
        );

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn token_clones_share_state() {
        let token = CancellationToken::new();
        let clone = token.clone();

        assert!(!token.is_cancelled());
        clone.cancel();
        assert!(token.is_cancelled());

        token.reset();
        assert!(!clone.is_cancelled());
    }

    #[test]
    fn default_token_is_not_cancelled() {
        assert!(!CancellationToken::default().is_cancelled());
    }

    #[test]
    fn scanned_items_carry_metadata() {
        let base = workspace("metadata");
        write(&base.join("session.tmp"), b"12345");

        let scanned = scanner(ScanConfig::default()).scan(&base).expect("scan");
        let item = scanned
            .items()
            .iter()
            .find(|item| item.path().ends_with("session.tmp"))
            .expect("item");

        assert!(item.has_metadata(), "scanner attaches what it already read");
        let metadata = item.metadata().expect("metadata");
        assert_eq!(metadata.size, 5);

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn storage_is_calculated_during_scans() {
        let base = workspace("storage");
        write(&base.join("a.tmp"), b"1234");
        write(&base.join("b.txt"), b"12");

        let scanned = scanner(ScanConfig::default()).scan(&base).expect("scan");
        let stats = scanned.storage();

        assert!(stats.files >= 2);
        assert!(stats.directories >= 1, "the root directory is visited");
        assert_eq!(stats.entries, scanned.scanned_entries());
        assert!(stats.scanned_bytes >= 6);
        assert_eq!(stats.matched_bytes, scanned.total_size());
        assert!(stats.reclaimable_ratio() > 0.0);

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn parallel_scan_matches_sequential_results() {
        let base = workspace("parallel");
        for index in 0..10 {
            write(
                &base
                    .join(format!("dir-{index}"))
                    .join("nested")
                    .join("session.tmp"),
                b"x",
            );
            write(&base.join(format!("dir-{index}")).join("notes.txt"), b"x");
        }

        let scanner = scanner(ScanConfig::default());
        let sequential = scanner.scan(&base).expect("sequential");
        let parallel = scanner.scan_parallel(&base, 4).expect("parallel");

        let mut sequential_paths: Vec<_> = sequential
            .items()
            .iter()
            .map(|item| item.path().to_path_buf())
            .collect();
        let mut parallel_paths: Vec<_> = parallel
            .items()
            .iter()
            .map(|item| item.path().to_path_buf())
            .collect();
        sequential_paths.sort();
        parallel_paths.sort();

        assert_eq!(sequential_paths, parallel_paths);
        assert_eq!(parallel.errors().len(), 0);
        assert!(!parallel.is_cancelled());

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn parallel_scan_with_one_worker_falls_back() {
        let base = workspace("parallel-one");
        write(&base.join("a").join("session.tmp"), b"x");

        let scanner = scanner(ScanConfig::default());
        let sequential = scanner.scan(&base).expect("sequential");
        let parallel = scanner.scan_parallel(&base, 1).expect("parallel");

        assert_eq!(parallel.junk_count(), sequential.junk_count());

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn parallel_scan_respects_max_depth() {
        let base = workspace("parallel-depth");
        write(&base.join("a").join("b").join("c").join("deep.tmp"), b"x");

        let config = ScanConfig {
            max_depth: 1,
            ..ScanConfig::default()
        };
        let scanned = scanner(config).scan_parallel(&base, 4).expect("parallel");

        assert!(
            !scanned
                .items()
                .iter()
                .any(|item| item.path().ends_with("deep.tmp")),
            "depth limits apply to worker scans"
        );

        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn zero_progress_interval_reports_only_the_final_state() {
        let base = workspace("progress-final");
        for index in 0..3 {
            write(&base.join(format!("file-{index}.tmp")), b"x");
        }

        let reports = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let buffer = std::sync::Arc::clone(&reports);
        let scanned = scanner(ScanConfig::default())
            .with_progress(move |progress: &crate::model::ScanProgress| {
                buffer.lock().expect("lock").push(*progress);
            })
            .with_progress_interval(0)
            .scan(&base)
            .expect("scan");

        let reports = reports.lock().expect("lock");
        assert_eq!(reports.len(), 1, "only the final report");
        assert_eq!(reports[0].scanned, scanned.scanned_entries());

        fs::remove_dir_all(&base).expect("cleanup");
    }
}
