# OpenCleaner Rust API Reference

## Crate Overview

**`opencleaner`** - A pure Rust cross-platform junk-cleaning library crate
distributed through crates.io, hosted on GitHub. Single-crate architecture
with modular internal organization.

- **MSRV**: Rust 1.85 (edition 2024)
- **License**: MIT
- **Platforms**: Windows, Linux, macOS
- **No GUI**: Pure library crate, no GUI dependencies

## Table of Contents

- [Configuration](#configuration)
- [Engine](#engine)
- [Detection](#detection)
- [Cleaning](#cleaning)
- [Platform Abstractions](#platform-abstractions)
- [Plugin Architecture](#plugin-architecture)
- [Error Handling](#error-handling)
- [Prelude](#prelude)

## Configuration

### `OpenCleanerConfig`

Top-level configuration struct.

```rust
use opencleaner::config::OpenCleanerConfig;

let config = OpenCleanerConfig::default();
```

#### Nested Configs

- **`CleaningConfig`** - Controls cleaning behavior
  - `custom_rules` - Declarative junk detection rules
  - `exclusions` - Paths to skip during scanning
  - `scan` - Scanning configuration

- **`ScanConfig`** - Controls scanning behavior
  - `recursive` - Enable recursive directory traversal
  - `include_hidden` - Include hidden files/directories
  - `max_depth` - Maximum directory depth
  - `max_file_size` - Maximum file size to scan
  - `max_entries` - Maximum number of entries to process

- **`PlatformConfig`** - Platform-specific paths
  - `temp_dirs` - Platform temporary directories
  - `cache_dirs` - Platform cache directories
  - `log_dirs` - Platform log directories

### `OpenCleanerConfig::default()`

Returns default configuration with sensible defaults for all fields.

### `OpenCleanerConfig::new(config: ...)`

Builds config with explicit settings.

## Engine

### `Engine` - Main entry point

The core engine that orchestrates scanning and cleaning.

#### Construction

```rust
use opencleaner::Engine;

// Default configuration
let engine = Engine::with_defaults()?;

// Explicit configuration
let config = opencleaner::config::OpenCleanerConfig::default();
let engine = Engine::new(config)?;
```

#### Key Methods

- **`engine.scan_dir(path) -> Result<ScanResult, Error>`**
  - Scan a directory for potential junk
  - Returns scan results with detected items and errors

- **`engine.scan_dir_with_cancellation(path, token) -> Result<ScanResult, Error>`**
  - Scan with cancellation support

- **`engine.clean_plan(items, approvals) -> Result<CleaningPlan, Error>`**
  - Create a cleaning plan from approved items

- **`engine.clean_plan_with_opts(items, approvals, options) -> Result<CleaningPlan, Error>`**
  - Create a cleaning plan with execution options

- **`engine.permission_requirements() -> Vec<&'static str>`**
  - Get platform-specific permission requirements

### `EngineBuilder` - Fluent Engine Construction

```rust
use opencleaner::Engine;

let engine = Engine::builder()
    .with_config(config)
    .build()?;
```

## Detection

### Junk Detection System

- **`RuleSet`** - Collection of `JunkRule` patterns
- **`JunkRule`** - Individual detection rule with pattern and confidence
- **`FileMetadata`** - File metadata analysis
- **`DetectionConfidence`** - Confidence levels: `Low`, `Medium`, `High`
- **`JunkCategory`** - Categories: `Temporary`, `Cache`, `Log`, `Other`, etc.

### `JunkItem`

```rust
use opencleaner::model::JunkItem;

let item = JunkItem::new(
    path: &Path,
    category: JunkCategory,
    confidence: DetectionConfidence,
    reason: &str,
);
```

Fields:
- `path: PathBuf` - The file path
- `category: JunkCategory` - Detection category
- `confidence: DetectionConfidence` - Confidence level
- `reason: String` - Human-readable reason
- `size: u64` - File size in bytes
- `metadata: Option<Box<FileMetadata>>` - Optional metadata

### `ScanResult`

```rust
let scan = engine.scan_dir(path)?;
let items = scan.items();       // Iterator over detected JunkItem
let stats = scan.stats();       // StorageStats
let errors = scan.errors();     // Vec<Error>
```

### `StorageStats`

```rust
struct StorageStats {
    files: usize,
    total_bytes: u64,
    // ... other stats
}
```

## Cleaning

### `CleaningPlan`

The plan represents approved cleaning operations.

```rust
use opencleaner::cleaning::{CleaningPlan, ApprovalOutcome, Approvals};

let approvals = ApprovalOutcome::collect(items, &ApproveAll);
let plan = CleaningPlan::plan(items, approvals.approvals())?;
```

#### Plan Methods

- `plan.is_dry_run()` - Whether this is a dry run
- `plan.is_empty()` - Whether no items are approved
- `plan.len()` - Number of approved items
- `plan.execute() -> CleaningReport` - Execute the plan
- `plan.preview() -> CleaningReport` - Preview without deletion

### `CleaningReport`

```rust
let report = plan.execute();
report.items_removed();    // Number of items actually removed
report.space_freed();      // Bytes freed
report.failures();         // Vec<CleaningFailure>
```

### `CleaningFailure`

```rust
struct CleaningFailure {
    path: PathBuf,
    kind: FailureKind,
}
```

#### `FailureKind`

- `Locked` - Target is locked/in use
- `PermissionDenied` - Insufficient permissions
- `NotFound` - Target no longer exists
- `DirectoryNotEmpty` - Directory not empty
- `Other` - Any other error

### `ApprovalOutcome`

```rust
use opencleaner::cleaning::ApprovalOutcome;
use opencleaner::cleaning::ApproveAll;

let items: Vec<JunkItem> = ...;
let outcome = ApprovalOutcome::collect(&items, &ApproveAll);
let approved = outcome.approved_count();
let skipped = outcome.skipped_count();
```

## Platform Abstractions

### `Platform` Enum

```rust
use opencleaner::platform::Platform;

match current_platform() {
    Ok(Platform::Windows) => { /* Windows-specific */ }
    Ok(Platform::Linux) => { /* Linux-specific */ }
    Ok(Platform::Macos) => { /* macOS-specific */ }
    Ok(Platform::Other) => { /* Unknown platform */ }
    Err(e) => { /* Unsupported platform */ }
}
```

#### Platform Variants

- `Platform::Windows`
- `Platform::Linux`
- `Platform::Macos`
- `Platform::Other`

### `PlatformOperations` Trait

Provides platform-specific operations:

- `platform.platform()` - Returns the platform name
- `platform.temp_dirs() -> Vec<PathBuf>` - Temporary directories
- `platform.cache_dirs() -> Vec<PathBuf>` - Cache directories
- `platform.log_dirs() -> Vec<PathBuf>` - Log directories
- `platform.normalize_path(path: &Path) -> PathBuf` - Normalize path
- `platform.paths_equal(a: &Path, b: &Path) -> bool` - Compare paths
- `platform.is_within(base: &Path, candidate: &Path) -> bool` - Check if candidate is within base
- `platform.is_system_dir(path: &Path) -> bool` - Check if path is a system directory
- `platform.is_valid_component(name: &str) -> bool` - Check if path component is valid
- `platform.max_path_length() -> Option<usize>` - Maximum path length
- `platform.permission_requirements() -> Vec<&'static str>` - Permission requirements

### Utility Functions

- `opencleaner::platform::current_platform() -> Result<Platform, ...>` - Detect current platform
- `opencleaner::platform::platform_name() -> &'static str` - Human-readable platform name
- `opencleaner::platform::existing_temp_dirs() -> Vec<PathBuf>` - Existing temp directories

## Plugin Architecture

### `NativePlugin` Trait

```rust
use opencleaner::plugins::NativePlugin;

pub trait NativePlugin: Send + Sync + 'static {
    fn metadata(&self) -> &PluginMetadata;
    fn initialize(&mut self) -> Result<()>;
    fn cleanup(&mut self) -> Result<()>;
    fn handle_operation(&self, operation: PluginOperation) -> Result<()>;
}
```

### `PluginMetadata`

```rust
struct PluginMetadata {
    id: String,
    name: String,
    version: String,
    description: String,
    api_version: PluginApiVersion,
    author: String,
    entry_point: String,
    enabled_by_default: bool,
}
```

### `PluginApiVersion`

```rust
use opencleaner::plugins::PluginApiVersion;

 // Check compatibility
let report = PluginApiVersion { major: 1, minor: 0 }.check(PluginApiVersion::CURRENT);
```

## Error Handling

### `Error` Enum

```rust
use opencleaner::error::Error;

enum Error {
    IoError(String),
    PermissionDenied(String),
    NotFound(String),
    Plugin(String),
    // ... other variants
}
```

#### `Error Methods`

- `error.is_io() -> bool` - Is this an I/O error?
- `error.is_plugin() -> bool` - Is this a plugin error?
- `error.path() -> Option<&Path>` - Get the path associated with the error
- `error.update_path(new_path: PathBuf) -> Self` - Update the error path

### `Result Types`

```rust
use opencleaner::Result; // Type alias: Result<Op, Error>

// Common patterns
engine.scan_dir(path)?;  // Propagate error
engine.scan_dir(path).expect("Scan failed");  // Panic on error
```

## Prelude

### `opencleaner::prelude::*`

Re-exports the most commonly used types for convenience:

```rust
use opencleaner::prelude::*;

// Includes:
// - Engine, EngineBuilder
// - OpenCleanerConfig, CleaningConfig, ScanConfig
// - Platform, PlatformOperations
// - JunkItem, JunkCategory, DetectionConfidence
// - CleaningPlan, CleaningReport, ApprovalOutcome
// - Error, IoResultExt
// - And more...
```

## Module Organization

```
opencleaner/
├── lib.rs          - Crate root, module declarations, re-exports
├── error.rs        - Error type with IoResultExt
├── model.rs        - Data structures (JunkItem, ScanResult, etc.)
├── rules.rs        - Rule-based detection system
├── scanner.rs      - Recursive directory scanning
├── engine.rs       - Engine struct with scan_dir, clean_plan, diagnostics
├── cleaning.rs     - Cleaning plan, approvals, execution
├── platform/       - Cross-platform abstractions
│   ├── windows.rs
│   ├── linux.rs
│   └── macos.rs
├── detection.rs    - Consolidated detector with category/confidence/reasons
├── temp_files.rs   - Stale temporary file discovery
├── log_files.rs    - Old log file discovery
├── residuals.rs    - Residual application file discovery
├── duplicates.rs   - Duplicate file analysis
├── empty_dirs.rs   - Empty directory detection
├── browser.rs      - Browser cache discovery
├── app_cache.rs    - Application cache discovery
├── plugins/        - Native plugin architecture (C ABI v1, libloading)
│   ├── abi.rs      - ABI v1 descriptor definitions
│   ├── loader.rs   - Plugin library loading and lifecycle
│   ├── mod.rs      - Plugin API (NativePlugin, PluginFactory, etc.)
│   └── provider.rs - StaticPlugins and provider trait
└── config.rs       - Configuration structs and defaults
```

## Quick Start Example

```rust
use opencleaner::{Engine, config::OpenCleanerConfig};

fn main() -> Result<(), opencleaner::Error> {
    let config = OpenCleanerConfig::default();
    let engine = Engine::new(config)?;
    
    let scan = engine.scan_dir("/path/to/clean")?;
    
    let outcome = opencleaner::cleaning::ApprovalOutcome::collect(
        scan.items(),
        &opencleaner::cleaning::ApproveAll,
    );
    
    let plan = opencleaner::cleaning::CleaningPlan::plan(scan.items(), outcome.approvals())?;
    
    let report = plan.execute();
    
    println!("Removed {} items, freed {} bytes", 
        report.items_removed(), report.space_freed());
    
    Ok(())
}
```

## Additional Documentation

For more detailed information, see:

- **`docs/plugin-development.md`** - Plugin development guide
- **`docs/concurrency-evaluation.md`** - Concurrency evaluation and benchmarks
- **`examples/`** - Code examples for common use cases

## Stability

- All public enums are `#[non_exhaustive]`
- Semantic versioning compliance
- MSRV: Rust 1.85 (edition 2024)
- No unsafe public API
- Thread-safe by design (Send + Sync where appropriate)
