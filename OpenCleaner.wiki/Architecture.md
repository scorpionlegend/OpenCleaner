# Architecture

## Overall Design

OpenCleaner follows a modular, single-crate architecture with clear separation of concerns:

### Core Modules

- **`engine`** - Core engine functionality, initialization, and configuration
- **`rules`** - Junk detection rules and file metadata analysis
- **`platform`** - Cross-platform abstractions for Windows, Linux, and macOS
- **`config`** - Configuration management for cleaning and scanning operations
- **`error`** - Centralized error handling and error types
- **`plugins`** - Native plugin architecture for extensibility

### Plugin Architecture

OpenCleaner supports native plugins via a carefully versioned C-compatible ABI boundary.
Native plugins execute in-process and are not sandboxed, so appropriate trust controls and
validation are established.

### Data Flow

1. **Configuration** → Engine initialization
2. **Scan** → Filesystem traversal + Rule-based detection
3. **Detection** → File metadata analysis + Rule matching
4. **Approval** → User/explicit approval through cleaning API
5. **Cleaning** → Safe file/directory removal with permission validation

### Key Design Principles

- Separation of detection from deletion
- Platform-specific functionality isolated in the `platform` module
- Stable, documented public API
- Memory-safe and filesystem-safe operations
- Dry-run mode for simulation without actual deletion