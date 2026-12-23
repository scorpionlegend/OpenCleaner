//! Duplicate file analysis.
//!
//! Groups files by size first, then verifies identical content by streaming
//! byte comparison. No hashing dependency is needed, and comparisons never
//! load whole files into memory.
//!
//! Files smaller than the minimum size and symbolic links are ignored.
//! Hard links may be reported as duplicates: they share content but occupy
//! storage once.
//!
//! Nothing is deleted here: results flow through the normal
//! scan -> detect -> approve -> clean pipeline.

use crate::temp_files::walk_files;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

/// Default minimum file size considered for duplicate analysis (1 KiB).
pub const DEFAULT_DUPLICATE_MIN_SIZE: u64 = 1024;

/// Default traversal depth below each root.
pub const DEFAULT_DUPLICATE_MAX_DEPTH: usize = 8;

/// Default maximum number of visited entries.
pub const DEFAULT_DUPLICATE_MAX_ENTRIES: u64 = 100_000;

/// Size of the comparison buffer (8 KiB).
const COMPARE_BUFFER_SIZE: usize = 8 * 1024;

/// A group of files with identical content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateGroup {
    /// Size of each file in the group in bytes.
    pub size: u64,
    /// Paths of the identical files (always at least two).
    pub files: Vec<PathBuf>,
}

impl DuplicateGroup {
    /// Storage used by all copies.
    pub fn total_size(&self) -> u64 {
        self.size
            .saturating_mul(u64::try_from(self.files.len()).unwrap_or(u64::MAX))
    }

    /// Storage reclaimable by keeping one copy.
    pub fn reclaimable(&self) -> u64 {
        let extra_copies = u64::try_from(self.files.len().saturating_sub(1)).unwrap_or(0);
        self.size.saturating_mul(extra_copies)
    }
}

/// Find duplicate files below `roots` with default limits.
///
/// Uses [`DEFAULT_DUPLICATE_MIN_SIZE`], [`DEFAULT_DUPLICATE_MAX_DEPTH`] and
/// [`DEFAULT_DUPLICATE_MAX_ENTRIES`].
pub fn find_duplicates(roots: &[PathBuf]) -> Vec<DuplicateGroup> {
    find_duplicates_in(
        roots,
        DEFAULT_DUPLICATE_MIN_SIZE,
        DEFAULT_DUPLICATE_MAX_DEPTH,
        DEFAULT_DUPLICATE_MAX_ENTRIES,
    )
}

/// Find duplicate files below `roots`.
///
/// Only files of at least `min_size` bytes are considered. Traversal is
/// bounded by `max_depth` and `max_entries`. Groups are sorted by size,
/// largest first.
pub fn find_duplicates_in(
    roots: &[PathBuf],
    min_size: u64,
    max_depth: usize,
    max_entries: u64,
) -> Vec<DuplicateGroup> {
    let mut by_size: BTreeMap<u64, Vec<PathBuf>> = BTreeMap::new();

    walk_files(roots, max_depth, max_entries, |path, metadata, _| {
        if metadata.len() >= min_size {
            by_size
                .entry(metadata.len())
                .or_default()
                .push(path.to_path_buf());
        }
    });

    let mut groups = Vec::new();

    for (size, files) in by_size {
        if files.len() < 2 {
            continue;
        }

        // Group by content, comparing each file with a group representative.
        let mut content_groups: Vec<Vec<PathBuf>> = Vec::new();
        for file in files {
            let mut placed = false;
            for group in &mut content_groups {
                if files_equal(&group[0], &file) {
                    group.push(file.clone());
                    placed = true;
                    break;
                }
            }
            if !placed {
                content_groups.push(vec![file]);
            }
        }

        for group in content_groups {
            if group.len() >= 2 {
                groups.push(DuplicateGroup { size, files: group });
            }
        }
    }

    groups.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.files.cmp(&b.files)));
    groups
}

/// Whether two files have identical content, compared in chunks.
fn files_equal(a: &std::path::Path, b: &std::path::Path) -> bool {
    let (Ok(file_a), Ok(file_b)) = (std::fs::File::open(a), std::fs::File::open(b)) else {
        return false;
    };
    let (mut reader_a, mut reader_b) = (file_a, file_b);
    let (mut buffer_a, mut buffer_b) = ([0u8; COMPARE_BUFFER_SIZE], [0u8; COMPARE_BUFFER_SIZE]);

    loop {
        let (Ok(count_a), Ok(count_b)) = (
            read_chunk(&mut reader_a, &mut buffer_a),
            read_chunk(&mut reader_b, &mut buffer_b),
        ) else {
            return false;
        };

        if count_a != count_b {
            return false;
        }
        if count_a == 0 {
            return true;
        }
        if buffer_a[..count_a] != buffer_b[..count_b] {
            return false;
        }
    }
}

/// Fill `buffer` (or read until end of input) and return the byte count.
fn read_chunk(reader: &mut impl Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn workspace(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "opencleaner-duplicates-{}-{name}",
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
        std::fs::write(path, content).expect("write");
    }

    #[test]
    fn identical_files_are_grouped() {
        let base = workspace("grouped");
        let content = vec![1u8; 2048];
        write(&base.join("a.bin"), &content);
        write(&base.join("nested").join("b.bin"), &content);
        write(&base.join("different.bin"), &vec![2u8; 2048]);

        let groups = find_duplicates_in(std::slice::from_ref(&base), 0, 4, 1_000);

        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].files.len(), 2);
        assert_eq!(groups[0].size, 2048);
        assert_eq!(groups[0].reclaimable(), 2048);
        assert_eq!(groups[0].total_size(), 4096);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn three_copies_form_one_group() {
        let base = workspace("three");
        let content = vec![9u8; 1500];
        for name in ["one", "two", "three"] {
            write(&base.join(name), &content);
        }

        let groups = find_duplicates_in(std::slice::from_ref(&base), 0, 2, 100);

        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].files.len(), 3);
        assert_eq!(groups[0].reclaimable(), 3000);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn different_sizes_are_never_compared() {
        let base = workspace("sizes");
        write(&base.join("short"), b"abc");
        write(&base.join("long"), b"abcd");

        let groups = find_duplicates_in(std::slice::from_ref(&base), 0, 2, 100);

        assert_eq!(groups.len(), 0);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn min_size_filters_small_files() {
        let base = workspace("min-size");
        write(&base.join("a"), b"same");
        write(&base.join("b"), b"same");

        assert_eq!(
            find_duplicates_in(std::slice::from_ref(&base), 0, 2, 100).len(),
            1
        );
        assert_eq!(
            find_duplicates_in(std::slice::from_ref(&base), 5, 2, 100).len(),
            0
        );

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn large_files_are_compared_in_chunks() {
        let base = workspace("large");
        // Larger than the comparison buffer, differing only at the end.
        let mut content_a = vec![3u8; COMPARE_BUFFER_SIZE * 2 + 10];
        let mut content_b = content_a.clone();
        content_a.push(1);
        content_b.push(2);

        write(&base.join("a"), &content_a);
        write(&base.join("b"), &content_b);
        write(&base.join("a-copy"), &content_a);

        let groups = find_duplicates_in(std::slice::from_ref(&base), 0, 2, 100);

        assert_eq!(groups.len(), 1);
        assert!(groups[0].files.iter().any(|f| f.ends_with("a")));
        assert!(groups[0].files.iter().any(|f| f.ends_with("a-copy")));

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn groups_are_sorted_by_size() {
        let base = workspace("sorted");
        write(&base.join("small-a"), &[1u8; 10]);
        write(&base.join("small-b"), &[1u8; 10]);
        write(&base.join("big-a"), &[2u8; 100]);
        write(&base.join("big-b"), &[2u8; 100]);

        let groups = find_duplicates_in(std::slice::from_ref(&base), 0, 2, 100);

        assert_eq!(groups[0].size, 100);
        assert_eq!(groups[1].size, 10);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn missing_roots_produce_no_groups() {
        let missing = std::env::temp_dir().join("opencleaner-missing-duplicates-root");

        assert_eq!(find_duplicates_in(&[missing], 0, 2, 100).len(), 0);
    }
}
