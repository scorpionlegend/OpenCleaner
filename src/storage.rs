//! Advanced storage analysis.
//!
//! Aggregates a directory tree into totals, per-extension usage, the largest
//! files and age buckets. Traversal is bounded and symlink-safe (it reuses
//! the shared walker), and nothing is deleted.

use crate::temp_files::walk_files;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Default traversal depth.
pub const DEFAULT_ANALYSIS_MAX_DEPTH: usize = 16;

/// Default maximum number of visited entries.
pub const DEFAULT_ANALYSIS_MAX_ENTRIES: u64 = 1_000_000;

/// Default number of entries kept in the "top" lists.
pub const DEFAULT_ANALYSIS_TOP: usize = 10;

/// Files younger than this are "recent".
const RECENT_MAX_AGE: Duration = Duration::from_secs(30 * 86_400);

/// Files younger than this (but not recent) are "stale".
const STALE_MAX_AGE: Duration = Duration::from_secs(365 * 86_400);

/// Usage of one file extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionUsage {
    /// Lowercased extension, or `"(none)"`.
    pub extension: String,
    /// Number of files.
    pub files: u64,
    /// Total bytes.
    pub bytes: u64,
}

/// A single large file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileUsage {
    /// File path.
    pub path: PathBuf,
    /// Size in bytes.
    pub bytes: u64,
}

/// Usage of one age bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgeBucket {
    /// Bucket label: `recent` (< 30 days), `stale` (< 1 year) or `old`.
    pub label: &'static str,
    /// Number of files.
    pub files: u64,
    /// Total bytes.
    pub bytes: u64,
}

/// Aggregate storage usage of a directory tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StorageAnalysis {
    /// Total bytes across all files.
    pub total_bytes: u64,
    /// Number of files.
    pub files: u64,
    /// Per-extension usage, largest first.
    pub by_extension: Vec<ExtensionUsage>,
    /// Largest files, largest first.
    pub largest_files: Vec<FileUsage>,
    /// Usage per age bucket, in `recent`, `stale`, `old` order.
    pub by_age: Vec<AgeBucket>,
}

impl StorageAnalysis {
    /// Whether no file was found.
    pub fn is_empty(&self) -> bool {
        self.files == 0
    }

    /// Average file size in bytes (0 when empty).
    pub fn average_file_size(&self) -> u64 {
        self.total_bytes.checked_div(self.files).unwrap_or(0)
    }
}

/// Analyze storage below `root` with default limits.
pub fn analyze_storage(root: impl AsRef<Path>) -> StorageAnalysis {
    analyze_storage_with(
        root,
        DEFAULT_ANALYSIS_MAX_DEPTH,
        DEFAULT_ANALYSIS_MAX_ENTRIES,
        DEFAULT_ANALYSIS_TOP,
    )
}

/// Analyze storage below `root`.
///
/// Traversal is bounded by `max_depth` and `max_entries`; `top` limits the
/// extension and largest-file lists. Symbolic links are never followed.
pub fn analyze_storage_with(
    root: impl AsRef<Path>,
    max_depth: usize,
    max_entries: u64,
    top: usize,
) -> StorageAnalysis {
    let root = root.as_ref().to_path_buf();
    let now = SystemTime::now();

    let mut analysis = StorageAnalysis::default();
    let mut by_extension: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut largest: Vec<FileUsage> = Vec::new();
    let mut age_counts: [(u64, u64); 3] = [(0, 0); 3];

    walk_files(
        std::slice::from_ref(&root),
        max_depth,
        max_entries,
        |path, metadata, _| {
            let size = metadata.len();
            analysis.total_bytes += size;
            analysis.files += 1;

            let extension = path.extension().map_or_else(
                || "(none)".to_string(),
                |extension| extension.to_string_lossy().to_lowercase(),
            );
            let entry = by_extension.entry(extension).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += size;

            largest.push(FileUsage {
                path: path.to_path_buf(),
                bytes: size,
            });

            // Keep the buffer bounded: sort and trim once it grows well past
            // the requested top-N, so memory stays O(top) instead of O(files).
            if largest.len() >= bounded_capacity(top) {
                largest.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
                largest.truncate(top);
            }

            let age_index = match metadata
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
            {
                Some(age) if age < RECENT_MAX_AGE => 0,
                Some(age) if age < STALE_MAX_AGE => 1,
                Some(_) => 2,
                None => return,
            };
            age_counts[age_index].0 += 1;
            age_counts[age_index].1 += size;
        },
    );

    analysis.by_extension = by_extension
        .into_iter()
        .map(|(extension, (files, bytes))| ExtensionUsage {
            extension,
            files,
            bytes,
        })
        .collect();
    analysis.by_extension.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| a.extension.cmp(&b.extension))
    });
    analysis.by_extension.truncate(top);

    largest.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    largest.truncate(top);
    analysis.largest_files = largest;

    analysis.by_age = ["recent", "stale", "old"]
        .into_iter()
        .zip(age_counts)
        .map(|(label, (files, bytes))| AgeBucket {
            label,
            files,
            bytes,
        })
        .collect();

    analysis
}

/// Capacity at which the bounded top-N buffer is trimmed.
///
/// Keeping a small multiple of `top` avoids sorting on every insertion while
/// bounding memory.
fn bounded_capacity(top: usize) -> usize {
    top.saturating_mul(4).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace(name: &str) -> PathBuf {
        let base =
            std::env::temp_dir().join(format!("opencleaner-storage-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create workspace");
        base
    }

    fn write_aged(path: &Path, size: usize, age: Duration) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(path, vec![5u8; size]).expect("write");
        let file = std::fs::File::options()
            .write(true)
            .open(path)
            .expect("open");
        let modified = SystemTime::now() - age;
        file.set_times(std::fs::FileTimes::new().set_modified(modified))
            .expect("set times");
    }

    fn populated(name: &str) -> PathBuf {
        let base = workspace(name);
        write_aged(&base.join("recent.txt"), 1024, Duration::from_secs(86_400));
        write_aged(
            &base.join("old").join("stale.log"),
            2048,
            Duration::from_secs(180 * 86_400),
        );
        write_aged(
            &base.join("archive").join("ancient.tmp"),
            3072,
            Duration::from_secs(3 * 365 * 86_400),
        );
        base
    }

    #[test]
    fn totals_are_aggregated() {
        let base = populated("totals");

        let analysis = analyze_storage(&base);

        assert_eq!(analysis.files, 3);
        assert_eq!(analysis.total_bytes, 6144);
        assert_eq!(analysis.average_file_size(), 2048);
        assert!(!analysis.is_empty());

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn extensions_are_sorted_by_size() {
        let base = populated("extensions");

        let analysis = analyze_storage(&base);

        let extensions: Vec<&str> = analysis
            .by_extension
            .iter()
            .map(|usage| usage.extension.as_str())
            .collect();
        assert_eq!(extensions, vec!["tmp", "log", "txt"]);
        assert_eq!(analysis.by_extension[0].bytes, 3072);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn largest_files_are_sorted_and_truncated() {
        let base = populated("largest");

        let analysis = analyze_storage_with(&base, 8, 1_000, 2);

        assert_eq!(analysis.largest_files.len(), 2);
        assert!(analysis.largest_files[0].path.ends_with("ancient.tmp"));
        assert!(analysis.largest_files[1].path.ends_with("stale.log"));

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn age_buckets_are_classified() {
        let base = populated("ages");

        let analysis = analyze_storage(&base);

        let buckets: Vec<(&str, u64, u64)> = analysis
            .by_age
            .iter()
            .map(|bucket| (bucket.label, bucket.files, bucket.bytes))
            .collect();
        assert_eq!(
            buckets,
            vec![("recent", 1, 1024), ("stale", 1, 2048), ("old", 1, 3072)]
        );

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn missing_root_produces_an_empty_analysis() {
        let missing = std::env::temp_dir().join("opencleaner-missing-storage-root");

        let analysis = analyze_storage(&missing);

        assert!(analysis.is_empty());
        assert_eq!(analysis.total_bytes, 0);
        assert_eq!(analysis.average_file_size(), 0);
        assert_eq!(analysis.by_age.len(), 3);
    }

    #[test]
    fn largest_file_buffer_stays_bounded() {
        // Many more files than `top`: the analysis must still be correct.
        let base = workspace("bounded");
        for index in 0..64 {
            write_aged(
                &base.join(format!("file-{index}.bin")),
                16 + index,
                Duration::from_secs(60),
            );
        }

        let analysis = analyze_storage_with(&base, 4, 10_000, 3);

        assert_eq!(analysis.largest_files.len(), 3);
        assert_eq!(analysis.largest_files[0].bytes, 79);
        assert_eq!(analysis.largest_files[1].bytes, 78);
        assert_eq!(analysis.largest_files[2].bytes, 77);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }
}
