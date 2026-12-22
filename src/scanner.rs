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
use crate::model::ScanResult;
use crate::rules::FileMetadata;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Scans directory trees for potential junk.
#[derive(Debug, Clone)]
pub struct Scanner {
    detector: Detector,
    config: ScanConfig,
    exclusions: Vec<String>,
}

impl Scanner {
    /// Create a scanner.
    pub fn new(detector: Detector, config: ScanConfig) -> Self {
        Scanner {
            detector,
            config,
            exclusions: Vec::new(),
        }
    }

    /// Add path exclusion patterns (case-insensitive substrings).
    #[must_use]
    pub fn with_exclusions(mut self, exclusions: impl IntoIterator<Item = String>) -> Self {
        self.exclusions.extend(exclusions);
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

        // A file root is processed directly.
        if !root_metadata.is_dir() {
            match FileMetadata::from_path(root) {
                Ok(metadata) => self.visit_file(root, &metadata, &mut result),
                Err(error) => result.record_error(root, error.to_string()),
            }
            return Ok(result);
        }

        let mut visited: HashSet<PathBuf> = HashSet::new();
        let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

        while let Some((path, depth)) = stack.pop() {
            // Safety: never enter protected system directories.
            if crate::platform::operations().is_system_dir(&path) {
                continue;
            }

            let metadata = match FileMetadata::from_path(&path) {
                Ok(metadata) => metadata,
                Err(error) => {
                    result.record_error(&path, error.to_string());
                    continue;
                }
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

            // Directories can be junk too (e.g. a stale `Temp` folder).
            result.record_scanned(1);
            if !self.is_excluded(&path) {
                if let Some(detection) = self.detector.detect_metadata(&metadata) {
                    result.push(detection.to_junk_item(&path, metadata.size));
                }
            }

            // Cycle protection when following links.
            if self.config.follow_symlinks {
                match path.canonicalize() {
                    Ok(canonical) => {
                        if !visited.insert(canonical) {
                            continue;
                        }
                    }
                    Err(error) => {
                        result.record_error(&path, error.to_string());
                        continue;
                    }
                }
            }

            // Depth limits: `max_depth` counts levels below the root.
            if depth >= self.config.max_depth {
                continue;
            }
            // Non-recursive scans only inspect the root's direct children.
            if !self.config.recursive && depth > 0 {
                continue;
            }

            match std::fs::read_dir(&path) {
                Ok(entries) => {
                    let mut children: Vec<PathBuf> = entries
                        .filter_map(std::result::Result::ok)
                        .map(|entry| entry.path())
                        .collect();
                    // Sort for deterministic order (the stack reverses it).
                    children.sort();
                    for child in children.into_iter().rev() {
                        stack.push((child, depth + 1));
                    }
                }
                Err(error) => result.record_error(&path, error.to_string()),
            }
        }

        Ok(result)
    }

    /// Process a single file entry.
    fn visit_file(&self, path: &Path, metadata: &FileMetadata, result: &mut ScanResult) {
        result.record_scanned(1);

        // Never cross filesystem boundaries for links.
        if metadata.is_symlink && !self.config.follow_symlinks {
            return;
        }

        if !self.extension_allowed(path) || self.is_excluded(path) {
            return;
        }

        if let Some(detection) = self.detector.detect_metadata(metadata) {
            result.push(detection.to_junk_item(path, metadata.size));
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

    /// Whether the path matches an exclusion pattern.
    fn is_excluded(&self, path: &Path) -> bool {
        let path = path.to_string_lossy().to_lowercase();

        self.exclusions
            .iter()
            .chain(self.config.exclusion_rules.iter())
            .any(|pattern| path.contains(&pattern.to_lowercase()))
    }
}

/// Extension without a leading dot, lowercased.
fn normalize_extension(extension: &str) -> String {
    extension.trim_start_matches('.').to_lowercase()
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
        std::os::unix::fs::symlink(&base.join("loop"), base.join("loop").join("self"))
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
    fn scanner_exposes_configuration() {
        let config = ScanConfig {
            recursive: false,
            ..ScanConfig::default()
        };
        let scanner = Scanner::new(Detector::new(RuleSet::new()), config.clone());

        assert_eq!(scanner.config(), &config);
        assert_eq!(scanner.detector().rules().rules().len(), 0);
    }
}
