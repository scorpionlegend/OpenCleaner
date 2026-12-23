# OpenCleaner

**Cross-platform, headless junk-cleaning engine written in Rust.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Rust](https://img.shields.io/badge/rust-1.72+-orange.svg)](https://www.rust-lang.org/)
[![Platforms: Windows Linux macOS](https://img.shields.io/badge/platforms-Windows%20Linux%20macOS-lightgrey.svg)](https://github.com/scorpionlegend/OpenCleaner)

## Overview

OpenCleaner is a reusable Rust library crate that provides system cleaning, junk detection,
storage analysis, and safe file removal capabilities. It is designed as a headless library
that other Rust applications can integrate to provide cleaning functionality without a
graphical interface.

## Features

- **Pure Rust implementation** - No external C dependencies
- **Cross-platform support** - Windows, Linux, macOS
- **Hybrid junk detection** - Combines rule-based detection with file metadata analysis
- **Extensible plugin architecture** - Support for native plugins via C-compatible ABI
- **Safe file handling** - Explicit approval workflow, dry-run mode, permission validation
- **No graphical interface** - Headless, command-line, or library use only

## Quick Start

Add OpenCleaner to your `Cargo.toml`:

```toml
[dependencies]
opencleaner = "0.1.0"
```

Basic usage:

```rust
use opencleaner::{Engine, config::CleaningConfig, platform::current_platform};

fn main() -> Result<(), opencleaner::Error> {
    // Check current platform
    let platform = current_platform()?;
    println!("Running on: {}", platform_name::<<decltype>(platform)>);

    // Create cleaning configuration
    let config = CleaningConfig::default();

    // Initialize the engine
    let engine = Engine::new(config)?;

    // Scan a directory for potential junk
    let scan_result = engine.scan_dir("/path/to/scan")?;

    println!("Scan found {} potential junk items", scan_result.junk_count());

    // Print scan summary
    for item in &scan_result.items() {
        println!("  - {} ({})", item.path().display(), item.reason());
    }

    Ok(())
}
```

## Roadmap

Development is organized into phases:

1. **Project Foundation** - Initial crate setup, documentation, coding conventions
2. **Core Engine Architecture** - Engine foundation, configuration, error handling
3. **Cross-Platform Foundation** - Platform-specific functionality discovery
4. **Junk Detection System** - Rule-based and file analysis detection
5. **Scanning Engine** - Recursive scanning with progress reporting
6. **Cleaning Engine** - Safe cleaning with approval workflow
7. **Native Plugin Architecture** - Extensibility via native plugins
8. **Advanced Cleaning Capabilities** - Browser cache, application cache, etc.
9. **Performance & Optimization** - Benchmarks and resource optimization
10. **Testing & Quality Assurance** - Comprehensive test suite
11. **Documentation & Developer Experience** - Complete API docs and examples
12. **Release Preparation** - crates.io publication and stable release

## Minimum Supported Rust Version (MSRV)

OpenCleaner's MSRV is **Rust 1.85** (required by the 2024 edition).

Policy:

- The MSRV is the oldest Rust version guaranteed to build the crate, and it is
  verified in CI on every push and pull request.
- The MSRV is only raised in a **minor** release (never in a patch release) and
  the change is recorded in the release notes.
- The MSRV value is kept in sync in `Cargo.toml` (`rust-version`),
  `clippy.toml` (`msrv`), `src/lib.rs` (`MSRV` constant), and the CI workflow.
- Dependencies must not require a Rust version newer than the MSRV.

## License

Licensed under MIT License. See [LICENSE](LICENSE) for details.

## Community

- **GitHub**: https://github.com/scorpionlegend/OpenCleaner
- **Issues**: https://github.com/scorpionlegend/OpenCleaner/issues
- **Documentation**: https://github.com/scorpionlegend/OpenCleaner/wiki
- **Plugin author guide**: [docs/plugin-development.md](docs/plugin-development.md)