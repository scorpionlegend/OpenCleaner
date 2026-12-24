# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- No changes yet.

## [0.1.0] - 2026-12-23

### Added

- Pure-Rust, cross-platform junk-cleaning library for Windows, Linux and macOS.
- Builder-based `Engine` API with validated configuration and diagnostics.
- Recursive scanning with exclusions, hidden-file controls, progress reporting,
  cancellation and bounded traversal options.
- Rule-based and metadata-based junk detection with categories and confidence levels.
- Conservative cleaning plans, explicit approval workflow and dry-run previews.
- Permission validation, filesystem-boundary checks, symlink safety and cleaning reports.
- Native plugin support using a versioned C ABI and dynamic library loading.
- Browser cache, application cache, OS temporary-file, log and residual discovery.
- Duplicate-file analysis and empty-directory detection.
- Storage analysis, custom cleaning rules and configurable engine behavior.
- Cross-platform temporary, cache and log directory discovery.
- Unit, integration, cross-platform, plugin, permission, safety, regression and
  performance benchmark test suites.
- Rust API reference, plugin-development guide, benchmark documentation and
  concurrency evaluation documentation.

### Safety

- Destructive operations require explicit approval.
- System directories, filesystem boundaries and symlink targets are protected.
- Cleanups are validated before execution and report failures instead of continuing blindly.

### Compatibility

- Rust edition 2024.
- Minimum Supported Rust Version: 1.85.
- Public enums are marked `#[non_exhaustive]` where future variants may be added.
