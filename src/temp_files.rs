//! Operating-system temporary file discovery.
//!
//! Finds **stale** files in the platform temporary directories: files that
//! have not been modified for a configurable age and are therefore likely
//! unused. Fresh files (possibly in use by running processes) are never
//! reported.
//!
//! Traversal is bounded, symbolic links are never followed, and unreadable
//! entries are skipped. Nothing is deleted here: results flow through the
//! normal scan -> detect -> approve -> clean pipeline.

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

/// Default age before a temporary file is considered stale (7 days).
pub const DEFAULT_STALE_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Default traversal depth below each temp root.
pub const DEFAULT_MAX_DEPTH: usize = 4;

/// Default maximum number of visited entries.
pub const DEFAULT_MAX_ENTRIES: u64 = 100_000;

/// A stale temporary file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleTempFile {
    /// File path.
    pub path: PathBuf,
    /// Size in bytes.
    pub size: u64,
    /// Time since the last modification.
    pub age: Duration,
}

/// Find stale files in the platform temp directories with default limits.
pub fn find_stale_temp_files() -> Vec<StaleTempFile> {
    let roots = crate::platform::existing_temp_dirs();
    find_stale_temp_files_in(
        &roots,
        DEFAULT_STALE_AGE,
        DEFAULT_MAX_DEPTH,
        DEFAULT_MAX_ENTRIES,
    )
}

/// Find files below `roots` that were not modified for at least `min_age`.
///
/// Visits at most `max_entries` entries and descends at most `max_depth`
/// levels below each root. Symbolic links are skipped, never followed.
pub fn find_stale_temp_files_in(
    roots: &[PathBuf],
    min_age: Duration,
    max_depth: usize,
    max_entries: u64,
) -> Vec<StaleTempFile> {
    let mut found = Vec::new();

    walk_files(roots, max_depth, max_entries, |path, metadata, age| {
        if age >= min_age {
            found.push(StaleTempFile {
                path: path.to_path_buf(),
                size: metadata.len(),
                age,
            });
        }
    });

    found
}

/// Walk regular files below `roots`, calling `visit` with the path, metadata
/// and age of each file.
///
/// Visits at most `max_entries` entries and descends at most `max_depth`
/// levels below each root. Symbolic links are skipped, never followed.
pub(crate) fn walk_files(
    roots: &[PathBuf],
    max_depth: usize,
    max_entries: u64,
    mut visit: impl FnMut(&std::path::Path, &std::fs::Metadata, Duration),
) {
    let mut entries = 0u64;

    for root in roots {
        let mut stack = vec![(root.clone(), 0usize)];

        while let Some((directory, depth)) = stack.pop() {
            if entries >= max_entries {
                return;
            }

            let Ok(read_dir) = std::fs::read_dir(&directory) else {
                continue;
            };

            for entry in read_dir.flatten() {
                entries += 1;
                if entries > max_entries {
                    return;
                }

                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                // Never follow symbolic links.
                if file_type.is_symlink() {
                    continue;
                }

                let path = entry.path();
                if file_type.is_dir() {
                    if depth < max_depth {
                        stack.push((path, depth + 1));
                    }
                    continue;
                }

                let Ok(metadata) = entry.metadata() else {
                    continue;
                };
                let Ok(modified) = metadata.modified() else {
                    continue;
                };
                let Ok(age) = SystemTime::now().duration_since(modified) else {
                    continue;
                };

                visit(&path, &metadata, age);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn workspace(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "opencleaner-tempfiles-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create workspace");
        base
    }

    fn write_aged(path: &Path, age: Duration) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        let file = std::fs::File::create(path).expect("create file");
        let modified = SystemTime::now() - age;
        file.set_times(std::fs::FileTimes::new().set_modified(modified))
            .expect("set times");
    }

    #[test]
    fn only_stale_files_are_reported() {
        let base = workspace("stale");
        let old = base.join("old.tmp");
        let fresh = base.join("fresh.tmp");
        write_aged(&old, Duration::from_secs(30 * 86_400));
        write_aged(&fresh, Duration::from_secs(60));

        let found = find_stale_temp_files_in(
            std::slice::from_ref(&base),
            Duration::from_secs(7 * 86_400),
            2,
            1_000,
        );

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, old);
        assert!(found[0].age >= Duration::from_secs(29 * 86_400));

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn depth_limits_traversal() {
        let base = workspace("depth");
        let deep = base.join("a").join("b").join("c").join("old.tmp");
        write_aged(&deep, Duration::from_secs(30 * 86_400));

        let shallow = find_stale_temp_files_in(
            std::slice::from_ref(&base),
            Duration::from_secs(86_400),
            1,
            1_000,
        );
        assert_eq!(shallow.len(), 0, "file is deeper than max_depth");

        let deep_enough = find_stale_temp_files_in(
            std::slice::from_ref(&base),
            Duration::from_secs(86_400),
            10,
            1_000,
        );
        assert_eq!(deep_enough.len(), 1);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn entry_budget_is_respected() {
        let base = workspace("entries");
        for index in 0..10 {
            write_aged(
                &base.join(format!("f{index}.tmp")),
                Duration::from_secs(30 * 86_400),
            );
        }

        let found = find_stale_temp_files_in(
            std::slice::from_ref(&base),
            Duration::from_secs(86_400),
            2,
            3,
        );

        assert!(found.len() <= 3);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn missing_roots_are_ignored() {
        let missing = std::env::temp_dir().join("opencleaner-missing-temp-root");

        let found = find_stale_temp_files_in(&[missing], Duration::ZERO, 2, 100);

        assert_eq!(found.len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed() {
        let base = workspace("symlink");
        // The target lives outside the scanned root.
        let outside = std::env::temp_dir().join(format!(
            "opencleaner-tempfiles-outside-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&outside);
        let target = outside.join("old-target.tmp");
        write_aged(&target, Duration::from_secs(30 * 86_400));
        std::os::unix::fs::symlink(&outside, base.join("link")).expect("create symlink");

        let found = find_stale_temp_files_in(
            std::slice::from_ref(&base),
            Duration::from_secs(86_400),
            5,
            1_000,
        );

        assert!(
            !found.iter().any(|file| file.path == target),
            "the symlinked directory must not be traversed"
        );
        assert!(
            !found.iter().any(|file| file.path == base.join("link")),
            "the symlink itself is skipped"
        );

        std::fs::remove_dir_all(&base).expect("cleanup");
        std::fs::remove_dir_all(&outside).expect("cleanup outside");
    }

    #[test]
    fn default_limits_are_sane() {
        assert_eq!(DEFAULT_STALE_AGE, Duration::from_secs(7 * 86_400));

        let (max_depth, max_entries) = (DEFAULT_MAX_DEPTH, DEFAULT_MAX_ENTRIES);
        assert!(max_depth >= 1);
        assert!(max_entries >= 1_000);
    }
}
