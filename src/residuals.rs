//! Residual application file discovery.
//!
//! Groups the entries of the platform's application data directories and
//! reports the ones that look abandoned:
//!
//! - **empty** application directories (high confidence), and
//! - directories with no file activity for a long idle period
//!   (medium confidence).
//!
//! Activity is measured from the newest file modification time below the
//! directory, so an application that is still used is never reported.
//! Nothing is deleted here: results flow through the normal
//! scan -> detect -> approve -> clean pipeline.

use crate::model::DetectionConfidence;
use crate::rules::LeftoverKind;
use crate::temp_files::walk_files;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

/// Default idle period before an application directory is considered
/// residual (180 days).
pub const DEFAULT_RESIDUAL_IDLE_AGE: Duration = Duration::from_secs(180 * 86_400);

/// Default maximum number of application directories inspected per root.
pub const DEFAULT_RESIDUAL_MAX_APPS: u64 = 1_000;

/// Maximum depth below an application directory when measuring its size.
const APP_SCAN_MAX_DEPTH: usize = 3;

/// Maximum entries inspected per application directory.
const APP_SCAN_MAX_ENTRIES: u64 = 10_000;

/// A candidate residual application directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidualCandidate {
    /// Application name (the directory name below the data root).
    pub application: String,
    /// Directory path.
    pub path: PathBuf,
    /// Kind of application data.
    pub kind: LeftoverKind,
    /// Total size in bytes.
    pub size: u64,
    /// Newest file modification time below the directory, if any.
    pub last_activity: Option<SystemTime>,
    /// How likely the directory is abandoned.
    pub confidence: DetectionConfidence,
    /// Explanation of the classification.
    pub reason: String,
}

/// Find residual application directories using the default idle period.
pub fn find_residual_candidates() -> Vec<ResidualCandidate> {
    find_residual_candidates_in(
        &crate::rules::application_data_roots(),
        DEFAULT_RESIDUAL_IDLE_AGE,
        DEFAULT_RESIDUAL_MAX_APPS,
    )
}

/// Find residual application directories below the given roots.
///
/// A directory is reported when it is empty or when its newest file is older
/// than `min_idle`. Inspects at most `max_apps` directories per root.
pub fn find_residual_candidates_in(
    roots: &[(PathBuf, LeftoverKind)],
    min_idle: Duration,
    max_apps: u64,
) -> Vec<ResidualCandidate> {
    let mut candidates = Vec::new();
    let now = SystemTime::now();

    for (root, kind) in roots {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };

        for (index, entry) in entries.flatten().enumerate() {
            if index as u64 >= max_apps {
                break;
            }

            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() || file_type.is_symlink() {
                continue;
            }

            let path = entry.path();
            let application = entry.file_name().to_string_lossy().into_owned();

            // Measure size and newest activity below the directory.
            let mut size = 0u64;
            let mut files = 0u64;
            let mut newest: Option<SystemTime> = None;
            walk_files(
                std::slice::from_ref(&path),
                APP_SCAN_MAX_DEPTH,
                APP_SCAN_MAX_ENTRIES,
                |_, metadata, _| {
                    size += metadata.len();
                    files += 1;
                    if let Ok(modified) = metadata.modified() {
                        newest = Some(newest.map_or(modified, |current| current.max(modified)));
                    }
                },
            );

            let last_activity = newest;
            let idle = last_activity.and_then(|modified| now.duration_since(modified).ok());

            let (confidence, reason) = if files == 0 {
                (
                    DetectionConfidence::High,
                    "empty application data directory".to_string(),
                )
            } else if let Some(idle) = idle.filter(|idle| *idle >= min_idle) {
                (
                    DetectionConfidence::Medium,
                    format!("no file activity for {} days", idle.as_secs() / 86_400),
                )
            } else {
                continue;
            };

            candidates.push(ResidualCandidate {
                application,
                path,
                kind: *kind,
                size,
                last_activity,
                confidence,
                reason,
            });
        }
    }

    candidates.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.path.cmp(&b.path)));
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn workspace(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "opencleaner-residuals-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create workspace");
        base
    }

    fn write_aged(path: &Path, age: Duration, size: usize) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(path, vec![7u8; size]).expect("write");
        let file = std::fs::File::options()
            .write(true)
            .open(path)
            .expect("open");
        let modified = SystemTime::now() - age;
        file.set_times(std::fs::FileTimes::new().set_modified(modified))
            .expect("set times");
    }

    fn roots(base: &Path) -> Vec<(PathBuf, LeftoverKind)> {
        vec![(base.to_path_buf(), LeftoverKind::Data)]
    }

    #[test]
    fn empty_application_directories_are_high_confidence() {
        let base = workspace("empty");
        std::fs::create_dir_all(base.join("AbandonedApp").join("nested")).expect("dirs");

        let found =
            find_residual_candidates_in(&roots(&base), Duration::from_secs(30 * 86_400), 100);

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].application, "AbandonedApp");
        assert_eq!(found[0].confidence, DetectionConfidence::High);
        assert_eq!(found[0].size, 0);
        assert!(found[0].reason.contains("empty"));

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn idle_directories_are_medium_confidence() {
        let base = workspace("idle");
        write_aged(
            &base.join("OldApp").join("data.bin"),
            Duration::from_secs(200 * 86_400),
            128,
        );

        let found =
            find_residual_candidates_in(&roots(&base), Duration::from_secs(180 * 86_400), 100);

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].size, 128);
        assert_eq!(found[0].confidence, DetectionConfidence::Medium);
        assert!(found[0].reason.contains("no file activity"));

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn recently_used_directories_are_not_reported() {
        let base = workspace("active");
        write_aged(
            &base.join("CurrentApp").join("data.bin"),
            Duration::from_secs(60),
            64,
        );

        let found =
            find_residual_candidates_in(&roots(&base), Duration::from_secs(180 * 86_400), 100);

        assert_eq!(found.len(), 0);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn files_in_the_root_are_ignored() {
        let base = workspace("plain-file");
        std::fs::write(base.join("settings.ini"), b"x").expect("write");

        let found = find_residual_candidates_in(&roots(&base), Duration::from_secs(86_400), 100);

        assert_eq!(found.len(), 0);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn candidates_are_sorted_by_size() {
        let base = workspace("sorted");
        write_aged(
            &base.join("SmallApp").join("f"),
            Duration::from_secs(200 * 86_400),
            8,
        );
        write_aged(
            &base.join("BigApp").join("f"),
            Duration::from_secs(200 * 86_400),
            1024,
        );

        let found =
            find_residual_candidates_in(&roots(&base), Duration::from_secs(180 * 86_400), 100);

        let names: Vec<&str> = found.iter().map(|c| c.application.as_str()).collect();
        assert_eq!(names, vec!["BigApp", "SmallApp"]);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn missing_roots_are_ignored() {
        let missing = std::env::temp_dir().join("opencleaner-missing-residual-root");

        let found = find_residual_candidates_in(&roots(&missing), Duration::ZERO, 10);

        assert_eq!(found.len(), 0);
    }

    #[test]
    fn default_idle_age_is_six_months() {
        assert_eq!(DEFAULT_RESIDUAL_IDLE_AGE, Duration::from_secs(180 * 86_400));
    }
}
