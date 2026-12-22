//! Basic usage example.
//!
//! Demonstrates initializing the engine, inspecting configuration and
//! scanning a directory in dry-run mode (the default, which never deletes).
//!
//! Run with:
//!
//! ```text
//! cargo run --example basic_usage
//! ```

use opencleaner::prelude::*;

fn main() -> Result<()> {
    // Use the safe defaults: dry-run enabled, approval required.
    let mut engine = Engine::builder().build()?;

    println!("OpenCleaner {}", opencleaner::VERSION);
    println!("Platform: {}", engine.platform_name());
    println!("Dry run: {}", engine.is_dry_run());
    println!("Requires approval: {}", engine.requires_approval());

    // Skip backup files during cleaning.
    engine.add_exclusion("*.bak")?;

    // Scan a directory for potential junk (dry-run: nothing is deleted).
    let scan_dir = std::env::temp_dir();
    println!("Scanning {} ...", scan_dir.display());
    engine.scan_dir(&scan_dir)?;

    // Cleaning in dry-run mode only simulates the removals.
    engine.clean_approved()?;

    println!("Done (no files were removed).");
    Ok(())
}
