//! Cross-platform consistency tests.
//!
//! These run on Windows, Linux and macOS in CI. Host-specific expectations are
//! `cfg`-gated; everything else is asserted for all three platform
//! implementations regardless of the host, since the abstraction dispatches by
//! `Platform` variant.

use opencleaner::platform::{
    Platform, canonicalize, existing_temp_dirs, is_symlink, operations, same_filesystem,
};
use opencleaner::prelude::*;
use std::path::Path;

/// All supported platform variants.
const PLATFORMS: [Platform; 3] = [Platform::Windows, Platform::Linux, Platform::Macos];

#[test]
fn detected_platform_matches_compile_target() {
    let platform = current_platform().expect("supported host");

    #[cfg(target_os = "windows")]
    assert_eq!(platform, Platform::Windows);
    #[cfg(target_os = "linux")]
    assert_eq!(platform, Platform::Linux);
    #[cfg(target_os = "macos")]
    assert_eq!(platform, Platform::Macos);

    assert_eq!(platform_name(), platform.name());
    assert_eq!(operations().platform(), platform);
    assert!(platform.is_supported());
}

#[test]
fn every_platform_implementation_is_consistent() {
    for platform in PLATFORMS {
        let ops = platform.operations();

        assert_eq!(ops.platform(), platform);
        assert_ne!(ops.permission_requirements().len(), 0);
        assert!(ops.max_path_length().is_some());

        let normalized = ops.normalize_path(Path::new("./a//b/./c"));
        assert_eq!(
            normalized,
            ops.normalize_path(&normalized),
            "{platform:?}: normalization is idempotent"
        );
        assert!(
            ops.paths_equal(&normalized, &normalized),
            "{platform:?}: path equality is reflexive"
        );
        assert!(
            ops.is_within(&normalized, &normalized),
            "{platform:?}: a path contains itself"
        );
    }
}

#[test]
fn separators_and_trailing_slashes_are_equivalent() {
    for platform in PLATFORMS {
        let ops = platform.operations();

        assert!(
            ops.paths_equal(Path::new("a/b/"), Path::new("a/b")),
            "{platform:?}: trailing separators are ignored"
        );
        assert!(
            !ops.paths_equal(Path::new("a/b"), Path::new("a/bc")),
            "{platform:?}: component boundaries are respected"
        );
    }

    // Only Windows treats `\` and `/` as equivalent separators; on Unix a
    // backslash is an ordinary file-name character.
    assert!(
        Platform::Windows
            .operations()
            .paths_equal(Path::new("a\\b"), Path::new("a/b"))
    );
}

#[test]
fn system_directory_guards_are_boundary_aware() {
    let windows = Platform::Windows.operations();
    assert!(windows.is_system_dir(Path::new("C:\\Windows\\System32")));
    assert!(!windows.is_system_dir(Path::new("C:\\WindowsApps\\data")));

    let linux = Platform::Linux.operations();
    assert!(linux.is_system_dir(Path::new("/usr/lib")));
    assert!(!linux.is_system_dir(Path::new("/usr-local")));

    let macos = Platform::Macos.operations();
    assert!(macos.is_system_dir(Path::new("/System/Library")));
    assert!(!macos.is_system_dir(Path::new("/Systematic")));
}

#[test]
fn path_validity_differs_by_platform_as_documented() {
    assert!(!Platform::Windows.operations().is_valid_component("CON"));
    assert!(Platform::Linux.operations().is_valid_component("CON"));
    assert!(Platform::Macos.operations().is_valid_component("CON"));

    assert!(
        !Platform::Windows
            .operations()
            .is_valid_component("bad<name")
    );
    assert!(Platform::Linux.operations().is_valid_component("bad<name"));
}

#[test]
fn temp_directories_exist_and_are_unique() {
    let existing = existing_temp_dir_list();

    assert_ne!(existing.len(), 0, "the host has an existing temp directory");

    let mut sorted = existing.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(existing.len(), sorted.len(), "no duplicates");
}

#[test]
fn filesystem_helpers_agree_on_real_paths() {
    let temp = std::env::temp_dir();

    assert!(same_filesystem(&temp, &temp));

    let canonical = canonicalize(&temp).expect("the temp directory exists");
    assert!(canonical.is_absolute());
    assert!(!is_symlink(&canonical) || is_symlink(&temp));
}

#[cfg(target_os = "windows")]
#[test]
fn windows_host_invariants() {
    assert_eq!(platform_name(), "windows");
    assert!(operations().is_system_dir(Path::new("C:\\Windows")));
    assert!(!operations().is_within(Path::new("C:\\Windows"), Path::new("C:\\WindowsApps")));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_host_invariants() {
    assert_eq!(platform_name(), "linux");
    assert!(operations().is_system_dir(Path::new("/usr")));
    assert!(!operations().is_within(Path::new("/usr"), Path::new("/usr-local")));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_host_invariants() {
    assert_eq!(platform_name(), "macos");
    assert!(operations().is_system_dir(Path::new("/System")));
    assert!(!operations().is_within(Path::new("/System"), Path::new("/Systematic")));
}

/// Existing temp directories as an owned list (for len/dedup checks).
fn existing_temp_dir_list() -> Vec<std::path::PathBuf> {
    existing_temp_dirs()
}
