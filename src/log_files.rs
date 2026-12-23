//! Old log file discovery.
//!
//! Finds log files in the platform log directories that have not been
//! modified for a configurable age. Files are only reported when they look
//! like logs (see [`crate::rules::identify_log`]); symbolic links are never
//! followed and unreadable entries are skipped.
//!
//! Nothing is deleted here: results flow through the normal
//! scan -> detect -> approve -> clean pipeline.

use crate::rules::identify_log;
use crate::temp_files::walk_files;
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

/// Default age before a log file is considered old (30 days).
pub const DEFAULT_STALE_LOG_AGE: Duration = Duration::from_secs(30 * 86_400);

/// Default traversal depth below each log root.
pub const DEFAULT_LOG_MAX_DEPTH: usize = 4;

/// Default maximum number of visited entries.
pub const DEFAULT_LOG_MAX_ENTRIES: u64 = 100_000;

/// An old log file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleLogFile {
    /// File path.
    pub path: PathBuf,
    /// Size in bytes.
    pub size: u64,
    /// Time since the last modification.
    pub age: Duration,
}

/// Find old log files in the platform log directories.
///
/// Non-existent log roots are ignored.
pub fn find_stale_log_files() -> Vec<StaleLogFile> {
    let roots: Vec<PathBuf> = crate::platform::log_dirs()
        .into_iter()
        .filter(|directory| directory.is_dir())
        .collect();

    find_stale_log_files_in(
        &roots,
        DEFAULT_STALE_LOG_AGE,
        DEFAULT_LOG_MAX_DEPTH,
        DEFAULT_LOG_MAX_ENTRIES,
    )
}

/// Find log files below `roots` that were not modified for at least `min_age`.
///
/// Overlapping roots are handled: every file is reported once. Visits at most
/// `max_entries` entries and descends at most `max_depth` levels below each
/// root. Symbolic links are skipped, never followed.
pub fn find_stale_log_files_in(
    roots: &[PathBuf],
    min_age: Duration,
    max_depth: usize,
    max_entries: u64,
) -> Vec<StaleLogFile> {
    let mut found = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    walk_files(roots, max_depth, max_entries, |path, metadata, age| {
        if age < min_age || identify_log(path).is_none() {
            return;
        }
        if seen.insert(path.to_path_buf()) {
            found.push(StaleLogFile {
                path: path.to_path_buf(),
                size: metadata.len(),
                age,
            });
        }
    });

    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn workspace(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "opencleaner-logfiles-{}-{name}",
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
        let modified = std::time::SystemTime::now() - age;
        file.set_times(std::fs::FileTimes::new().set_modified(modified))
            .expect("set times");
    }

    #[test]
    fn only_old_log_files_are_reported() {
        let base = workspace("stale");
        let old_log = base.join("app.log");
        let fresh_log = base.join("fresh.log");
        let old_text = base.join("notes.txt");
        write_aged(&old_log, Duration::from_secs(60 * 86_400));
        write_aged(&fresh_log, Duration::from_secs(60));
        write_aged(&old_text, Duration::from_secs(60 * 86_400));

        let found = find_stale_log_files_in(
            std::slice::from_ref(&base),
            Duration::from_secs(30 * 86_400),
            2,
            1_000,
        );

        assert_eq!(found.len(), 1, "only old logs are reported");
        assert_eq!(found[0].path, old_log);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn overlapping_roots_report_each_file_once() {
        let base = workspace("overlap");
        let sub = base.join("sub");
        let file = sub.join("app.log");
        write_aged(&file, Duration::from_secs(60 * 86_400));

        let roots = vec![base.clone(), sub.clone()];
        let found = find_stale_log_files_in(&roots, Duration::from_secs(86_400), 3, 1_000);

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, file);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn files_in_log_directories_are_identified_by_location() {
        let base = workspace("location");
        // `syslog` has no extension; the `Logs` directory identifies it.
        let file = base.join("Logs").join("syslog");
        write_aged(&file, Duration::from_secs(60 * 86_400));

        let found = find_stale_log_files_in(
            std::slice::from_ref(&base),
            Duration::from_secs(86_400),
            3,
            1_000,
        );

        assert_eq!(found.len(), 1);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn missing_roots_are_ignored() {
        let missing = std::env::temp_dir().join("opencleaner-missing-log-root");

        let found = find_stale_log_files_in(&[missing], Duration::ZERO, 2, 100);

        assert_eq!(found.len(), 0);
    }

    #[test]
    fn default_limits_are_sane() {
        assert_eq!(DEFAULT_STALE_LOG_AGE, Duration::from_secs(30 * 86_400));
    }
}
