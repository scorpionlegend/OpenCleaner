//! Application cache discovery.
//!
//! Reports well-known **cache** directories of common applications and
//! developer tools - never configuration, credentials, cookies, keychains or
//! user data.
//!
//! Candidates are derived from environment variables and filtered by
//! existence. Nothing is deleted here: the paths flow through the normal
//! scan -> detect -> approve -> clean pipeline.

use std::path::PathBuf;

/// Kind of application the cache belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AppCacheKind {
    /// Package or dependency manager (npm, pip, Cargo, Gradle, ...).
    PackageManager,
    /// Code editor or IDE.
    Editor,
    /// Desktop or chat application.
    Application,
    /// Build tool.
    BuildTool,
}

impl AppCacheKind {
    /// Short lowercase label.
    pub fn label(self) -> &'static str {
        match self {
            AppCacheKind::PackageManager => "package-manager",
            AppCacheKind::Editor => "editor",
            AppCacheKind::Application => "application",
            AppCacheKind::BuildTool => "build-tool",
        }
    }
}

/// A discovered application cache directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppCache {
    /// Application name, e.g. `npm`.
    pub application: &'static str,
    /// Kind of application.
    pub kind: AppCacheKind,
    /// Cache directory.
    pub path: PathBuf,
}

/// Candidate cache directories for this platform and user.
///
/// Paths that do not exist may be included; use [`discover_app_caches`] for
/// existing ones only.
pub fn app_cache_candidates() -> Vec<AppCache> {
    let mut candidates: Vec<AppCache> = Vec::new();

    // Windows: %LOCALAPPDATA% and %APPDATA%.
    if let Some(local) = env_path("LOCALAPPDATA") {
        for (application, kind, relative) in [
            ("npm", AppCacheKind::PackageManager, "npm-cache"),
            ("yarn", AppCacheKind::PackageManager, "Yarn/Cache"),
            ("pnpm", AppCacheKind::PackageManager, "pnpm-cache"),
            ("pip", AppCacheKind::PackageManager, "pip/Cache"),
        ] {
            push_unique(&mut candidates, application, kind, local.join(relative));
        }
    }
    if let Some(roaming) = env_path("APPDATA") {
        for (application, kind, relative) in [
            ("Code", AppCacheKind::Editor, "Code/Cache"),
            ("Code", AppCacheKind::Editor, "Code/CachedData"),
            ("Slack", AppCacheKind::Application, "Slack/Cache"),
            ("discord", AppCacheKind::Application, "discord/Cache"),
        ] {
            push_unique(&mut candidates, application, kind, roaming.join(relative));
        }
    }

    // Unix: $XDG_CACHE_HOME or ~/.cache.
    if let Some(cache) =
        env_path("XDG_CACHE_HOME").or_else(|| home_dir().map(|home| home.join(".cache")))
    {
        for (application, kind, relative) in [
            ("yarn", AppCacheKind::PackageManager, "yarn"),
            ("pnpm", AppCacheKind::PackageManager, "pnpm"),
            ("pip", AppCacheKind::PackageManager, "pip"),
            ("Spotify", AppCacheKind::Application, "spotify"),
            ("JetBrains", AppCacheKind::Editor, "JetBrains"),
        ] {
            push_unique(&mut candidates, application, kind, cache.join(relative));
        }
    }

    if let Some(home) = home_dir() {
        for (application, kind, relative) in [
            ("npm", AppCacheKind::PackageManager, ".npm/_cacache"),
            (
                "Cargo",
                AppCacheKind::PackageManager,
                ".cargo/registry/cache",
            ),
            ("Gradle", AppCacheKind::BuildTool, ".gradle/caches"),
        ] {
            push_unique(&mut candidates, application, kind, home.join(relative));
        }

        // macOS: ~/Library/Caches and ~/Library/Application Support.
        let library = home.join("Library");
        for (application, kind, relative) in [
            ("yarn", AppCacheKind::PackageManager, "Caches/Yarn"),
            ("pip", AppCacheKind::PackageManager, "Caches/pip"),
            (
                "Spotify",
                AppCacheKind::Application,
                "Caches/com.spotify.client",
            ),
            ("JetBrains", AppCacheKind::Editor, "Caches/JetBrains"),
            (
                "Code",
                AppCacheKind::Editor,
                "Application Support/Code/Cache",
            ),
            (
                "Slack",
                AppCacheKind::Application,
                "Application Support/Slack/Cache",
            ),
            (
                "discord",
                AppCacheKind::Application,
                "Application Support/discord/Cache",
            ),
        ] {
            push_unique(&mut candidates, application, kind, library.join(relative));
        }

        // Linux: editor and chat caches below ~/.config.
        for (application, kind, relative) in [
            ("Code", AppCacheKind::Editor, ".config/Code/Cache"),
            ("Slack", AppCacheKind::Application, ".config/Slack/Cache"),
            (
                "discord",
                AppCacheKind::Application,
                ".config/discord/Cache",
            ),
        ] {
            push_unique(&mut candidates, application, kind, home.join(relative));
        }
    }

    candidates
}

/// Existing application cache directories.
pub fn discover_app_caches() -> Vec<AppCache> {
    app_cache_candidates()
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
fn push_unique(
    candidates: &mut Vec<AppCache>,
    application: &'static str,
    kind: AppCacheKind,
    path: PathBuf,
) {
    if !candidates.iter().any(|candidate| candidate.path == path) {
        candidates.push(AppCache {
            application,
            kind,
            path,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_labels_are_stable() {
        assert_eq!(AppCacheKind::PackageManager.label(), "package-manager");
        assert_eq!(AppCacheKind::Editor.label(), "editor");
        assert_eq!(AppCacheKind::Application.label(), "application");
        assert_eq!(AppCacheKind::BuildTool.label(), "build-tool");
    }

    #[test]
    fn candidates_are_absolute_and_unique() {
        let candidates = app_cache_candidates();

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
        for candidate in app_cache_candidates() {
            let lowered = candidate.path.to_string_lossy().to_lowercase();
            assert!(
                lowered.contains("cache"),
                "{} is not a cache location",
                candidate.path.display()
            );

            for forbidden in [
                "bookmarks",
                "cookies",
                "credentials",
                "keychain",
                "login data",
                "passwords",
                "tokens",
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
        assert_ne!(app_cache_candidates().len(), 0);
    }

    #[test]
    fn discovery_only_returns_existing_directories() {
        for cache in discover_app_caches() {
            assert!(cache.path.is_dir(), "{} must exist", cache.path.display());
        }
    }
}
