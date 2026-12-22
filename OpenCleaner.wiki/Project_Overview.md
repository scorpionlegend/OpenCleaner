# Project Overview

## OpenCleaner

**Cross-platform, headless junk-cleaning engine written entirely in Rust.**

### Description

OpenCleaner is a reusable library crate that other Rust applications can integrate to provide system cleaning, junk detection, storage analysis, and safe file removal. It is designed as a headless library with no graphical interface, prioritizing memory safety and filesystem safety.

### Core Requirements

- **Pure Rust implementation** - No external C dependencies, no GUI toolkits
- **Headless library crate** - No graphical interface, no UI dependencies
- **Cross-platform support**:
  - Windows
  - Linux
  - macOS
- **Distributed through crates.io**
- **Source code hosted on GitHub**
- **Single-crate architecture**
- **Modular internal code organization**
- **Hybrid junk detection** - Combining predefined rules and file analysis
- **Extensible architecture** - Supporting future native Rust plugins
- **MIT License exclusively**

### Goals

Provide a safe, extensible, and cross-platform foundation for system cleaning operations without introducing unnecessary dependencies or graphical elements.