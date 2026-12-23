//! Browser cache discovery.
//!
//! Only well-known **cache** directories are reported - never profiles,
//! bookmarks, cookies, history or saved passwords.
//!
//! Paths are candidates derived from environment variables, then filtered by
//! existence. Nothing is deleted here: discovered directories can be scanned
//! and cleaned through the normal [`crate::cleaning`] pipeline.

use std::path::PathBuf;

/// A supported browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Browser {
    /// Google Chrome.
    Chrome,
    /// Chromium.
    Chromium,
    /// Microsoft Edge.
    Edge,
    /// Mozilla Firefox.
    Firefox,
    /// Brave.
    Brave,
    /// Opera.
    Opera,
    /// Apple Safari (macOS).
    Safari,
}

impl Browser {
    /// Short lowercase name.
    pub fn name(self) -> &'static str {
        match self {
            Browser::Chrome => "chrome",
            Browser::Chromium => "chromium",
            Browser::Edge => "edge",
            Browser::Firefox => "firefox",
            Browser::Brave => "brave",
            Browser::Opera => "opera",
            Browser::Safari => "safari",
        }
    }
}

/// A discovered browser cache directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserCache {
    /// Browser the cache belongs to.
    pub browser: Browser,
    /// Cache directory.
    pub path: PathBuf,
}

/// Candidate cache directories for this platform and user.
///
/// Paths that do not exist on the machine may be included; use
/// [`discover_browser_caches`] for existing ones only.
pub fn browser_cache_candidates() -> Vec<BrowserCache> {
    let mut candidates: Vec<BrowserCache> = Vec::new();

    // Windows: caches live below %LOCALAPPDATA%.
    if let Some(local) = env_path("LOCALAPPDATA") {
        for (browser, relative) in [
            (Browser::Chrome, "Google/Chrome/User Data/Default/Cache"),
            (
                Browser::Chrome,
                "Google/Chrome/User Data/Default/Code Cache",
            ),
            (Browser::Chrome, "Google/Chrome/User Data/Default/GPUCache"),
            (Browser::Edge, "Microsoft/Edge/User Data/Default/Cache"),
            (
                Browser::Brave,
                "BraveSoftware/Brave-Browser/User Data/Default/Cache",
            ),
            (Browser::Opera, "Opera Software/Opera Stable/Cache"),
        ] {
            push_unique(&mut candidates, browser, local.join(relative));
        }
    }

    // Linux: caches live below $XDG_CACHE_HOME (default ~/.cache).
    if let Some(cache) =
        env_path("XDG_CACHE_HOME").or_else(|| home_dir().map(|home| home.join(".cache")))
    {
        for (browser, relative) in [
            (Browser::Chrome, "google-chrome"),
            (Browser::Chromium, "chromium"),
            (Browser::Edge, "microsoft-edge"),
            (Browser::Brave, "BraveSoftware/Brave-Browser"),
            (Browser::Opera, "opera"),
            (Browser::Firefox, "mozilla/firefox"),
        ] {
            push_unique(&mut candidates, browser, cache.join(relative));
        }
    }

    if let Some(home) = home_dir() {
        // macOS: caches live below ~/Library/Caches.
        let library_caches = home.join("Library").join("Caches");
        for (browser, relative) in [
            (Browser::Chrome, "Google/Chrome"),
            (Browser::Edge, "Microsoft Edge"),
            (Browser::Brave, "BraveSoftware"),
            (Browser::Opera, "com.operasoftware.Opera"),
            (Browser::Firefox, "Firefox"),
            (Browser::Safari, "com.apple.Safari"),
        ] {
            push_unique(&mut candidates, browser, library_caches.join(relative));
        }

        // Linux Chrome profile cache (outside the XDG cache root).
        push_unique(
            &mut candidates,
            Browser::Chrome,
            home.join(".config/google-chrome/Default/Cache"),
        );
    }

    candidates
}

/// Existing browser cache directories.
pub fn discover_browser_caches() -> Vec<BrowserCache> {
    browser_cache_candidates()
        .into_iter()
        .filter(|cache| cache.path.is_dir())
        .collect()
}

/// Read an environment variable as a path.
fn env_path(variable: &str) -> Option<PathBuf> {
    std::env::var_os(variable).map(PathBuf::from)
}

/// The user's home directory (`$HOME` or `%USERPROFILE%`).
fn home_dir() -> Option<PathBuf> {
    env_path("HOME").or_else(|| env_path("USERPROFILE"))
}

/// Append a candidate if the path is new.
fn push_unique(candidates: &mut Vec<BrowserCache>, browser: Browser, path: PathBuf) {
    if !candidates.iter().any(|candidate| candidate.path == path) {
        candidates.push(BrowserCache { browser, path });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_names_are_stable() {
        assert_eq!(Browser::Chrome.name(), "chrome");
        assert_eq!(Browser::Firefox.name(), "firefox");
        assert_eq!(Browser::Safari.name(), "safari");
    }

    #[test]
    fn candidates_are_absolute_and_unique() {
        let candidates = browser_cache_candidates();

        for candidate in &candidates {
            assert!(
                candidate.path.is_absolute(),
                "{} must be absolute",
                candidate.path.display()
            );
        }

        let mut paths: Vec<&PathBuf> = candidates.iter().map(|c| &c.path).collect();
        paths.sort();
        let before = paths.len();
        paths.dedup();
        assert_eq!(before, paths.len(), "no duplicate candidates");
    }

    #[test]
    fn candidates_only_contain_cache_locations() {
        for candidate in browser_cache_candidates() {
            let lowered = candidate.path.to_string_lossy().to_lowercase();
            assert!(
                lowered.contains("cache"),
                "{} is not a cache location",
                candidate.path.display()
            );

            for forbidden in [
                "bookmarks",
                "cookies",
                "login data",
                "history",
                "passwords",
                "web data",
            ] {
                assert!(
                    !lowered.contains(forbidden),
                    "{} must never be a target (contains `{forbidden}`)",
                    candidate.path.display()
                );
            }
        }
    }

    #[test]
    fn candidates_exist_for_the_host() {
        let candidates = browser_cache_candidates();

        assert_ne!(candidates.len(), 0, "the host has at least one base cache");
    }

    #[test]
    fn discovery_only_returns_existing_directories() {
        for cache in discover_browser_caches() {
            assert!(cache.path.is_dir(), "{} must exist", cache.path.display());
        }
    }
}
