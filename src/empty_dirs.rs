//! Empty directory detection.
//!
//! A directory is *empty* when it has no entries, or when all of its entries
//! are directories that are themselves empty. Results are reported deepest
//! first, so they can be removed bottom-up.
//!
//! Symbolic links count as content and are never followed. The scan roots
//! themselves are not reported. Nothing is deleted here: results flow through
//! the normal scan -> detect -> approve -> clean pipeline.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Default traversal depth below each root.
pub const DEFAULT_EMPTY_MAX_DEPTH: usize = 8;

/// Default maximum number of visited entries.
pub const DEFAULT_EMPTY_MAX_ENTRIES: u64 = 100_000;

/// An empty directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmptyDirectory {
    /// Directory path.
    pub path: PathBuf,
    /// Depth below the scan root (1 = direct child of a root).
    pub depth: usize,
}

/// Find empty directories below `roots` with default limits.
pub fn find_empty_directories(roots: &[PathBuf]) -> Vec<EmptyDirectory> {
    find_empty_directories_in(roots, DEFAULT_EMPTY_MAX_DEPTH, DEFAULT_EMPTY_MAX_ENTRIES)
}

/// Find empty directories below `roots`, deepest first.
///
/// Traversal is bounded by `max_depth` and `max_entries` and never follows
/// symbolic links. Directories whose contents extend beyond `max_depth`
/// cannot be proven empty and are never reported.
pub fn find_empty_directories_in(
    roots: &[PathBuf],
    max_depth: usize,
    max_entries: u64,
) -> Vec<EmptyDirectory> {
    // 1. Collect every directory below the roots (bounded, symlink-safe).
    let mut directories: Vec<(PathBuf, usize)> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut entries = 0u64;

    'roots: for root in roots {
        let mut stack = vec![(root.clone(), 0usize)];

        while let Some((directory, depth)) = stack.pop() {
            let Ok(read_dir) = std::fs::read_dir(&directory) else {
                continue;
            };

            for entry in read_dir.flatten() {
                entries += 1;
                if entries > max_entries {
                    break 'roots;
                }

                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                if file_type.is_symlink() || !file_type.is_dir() {
                    continue;
                }

                let path = entry.path();
                if seen.insert(path.clone()) {
                    directories.push((path.clone(), depth + 1));
                }
                if depth < max_depth {
                    stack.push((path, depth + 1));
                }
            }
        }
    }

    // 2. Evaluate deepest first so children are known before their parents.
    directories.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut empty: HashSet<PathBuf> = HashSet::new();
    let mut found = Vec::new();

    for (path, depth) in directories {
        if is_empty_or_contains_only_empty(&path, &empty) {
            empty.insert(path.clone());
            found.push(EmptyDirectory { path, depth });
        }
    }

    found
}

/// Whether a directory is empty or contains only directories already known to
/// be empty.
fn is_empty_or_contains_only_empty(path: &Path, empty: &HashSet<PathBuf>) -> bool {
    let Ok(entries) = std::fs::read_dir(path) else {
        return false;
    };

    entries.flatten().all(|entry| {
        entry
            .file_type()
            .is_ok_and(|file_type| file_type.is_dir() && !file_type.is_symlink())
            && empty.contains(&entry.path())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "opencleaner-emptydirs-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create workspace");
        base
    }

    #[test]
    fn empty_directories_are_detected() {
        let base = workspace("simple");
        std::fs::create_dir_all(base.join("empty")).expect("dir");

        let found = find_empty_directories_in(std::slice::from_ref(&base), 4, 1_000);

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, base.join("empty"));
        assert_eq!(found[0].depth, 1);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn directories_with_files_are_not_empty() {
        let base = workspace("with-file");
        let dir = base.join("not-empty");
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("data.bin"), b"x").expect("write");

        let found = find_empty_directories_in(std::slice::from_ref(&base), 4, 1_000);

        assert_eq!(found.len(), 0);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn nested_empty_chains_are_reported_deepest_first() {
        let base = workspace("nested");
        let chain = base.join("a").join("b").join("c");
        std::fs::create_dir_all(&chain).expect("dirs");

        let found = find_empty_directories_in(std::slice::from_ref(&base), 10, 1_000);

        let paths: Vec<&PathBuf> = found.iter().map(|d| &d.path).collect();
        assert_eq!(
            paths,
            vec![
                &chain,
                &chain.parent().unwrap().to_path_buf(),
                &chain.parent().unwrap().parent().unwrap().to_path_buf()
            ],
            "children are reported before their parents"
        );

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn non_empty_child_makes_the_parent_non_empty() {
        let base = workspace("mixed");
        let parent = base.join("parent");
        std::fs::create_dir_all(parent.join("empty-child")).expect("dirs");
        std::fs::write(parent.join("file.bin"), b"x").expect("write");

        let found = find_empty_directories_in(std::slice::from_ref(&base), 10, 1_000);

        assert_eq!(found.len(), 1);
        assert!(found[0].path.ends_with("empty-child"));

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_count_as_content() {
        let base = workspace("symlink");
        let dir = base.join("with-link");
        std::fs::create_dir_all(&dir).expect("dir");
        std::os::unix::fs::symlink(base.join("elsewhere"), dir.join("link")).expect("symlink");

        let found = find_empty_directories_in(std::slice::from_ref(&base), 10, 1_000);

        assert_eq!(found.len(), 0, "a directory with a symlink is not empty");

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn depth_limits_traversal() {
        let base = workspace("depth");
        std::fs::create_dir_all(base.join("a").join("b").join("c")).expect("dirs");

        // `a` contains `b`, which is beyond the limit and unknown: `a` cannot
        // be proven empty.
        let shallow = find_empty_directories_in(std::slice::from_ref(&base), 1, 1_000);
        assert_eq!(shallow.len(), 0);

        let deep = find_empty_directories_in(std::slice::from_ref(&base), 10, 1_000);
        assert_eq!(deep.len(), 3, "c, b and a are all empty");

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn overlapping_roots_do_not_duplicate_results() {
        let base = workspace("overlap");
        let sub = base.join("sub");
        std::fs::create_dir_all(sub.join("empty")).expect("dirs");

        let roots = vec![base.clone(), sub.clone()];
        let found = find_empty_directories_in(&roots, 4, 1_000);

        let mut paths: Vec<&PathBuf> = found.iter().map(|d| &d.path).collect();
        paths.sort();
        let before = paths.len();
        paths.dedup();
        assert_eq!(before, paths.len());

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn missing_roots_are_ignored() {
        let missing = std::env::temp_dir().join("opencleaner-missing-empty-root");

        assert_eq!(find_empty_directories_in(&[missing], 2, 100).len(), 0);
    }
}
