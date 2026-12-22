//! Basic usage example.
//!
//! Demonstrates initializing the engine, inspecting configuration and
//! scanning a small demo directory in dry-run mode (the default, which never
//! deletes).
//!
//! Run with:
//!
//! ```text
//! cargo run --example basic_usage
//! ```

use opencleaner::prelude::*;

fn main() -> Result<()> {
    // Use the safe defaults: dry-run enabled, approval required.
    let engine = Engine::builder().build()?;

    println!("OpenCleaner {}", opencleaner::VERSION);
    println!("Platform: {}", engine.platform_name());
    println!("Architecture: {}", engine.architecture());
    println!("Dry run: {}", engine.is_dry_run());
    println!("Requires approval: {}", engine.requires_approval());

    // Prepare a small demo directory with junk and a normal file.
    let workspace = std::env::temp_dir().join("opencleaner-example");
    std::fs::create_dir_all(workspace.join("nested"))?;
    std::fs::write(workspace.join("session.tmp"), b"demo")?;
    std::fs::write(workspace.join("nested").join("data.cache"), b"demo")?;
    std::fs::write(workspace.join("notes.txt"), b"demo")?;

    // Scan the directory for potential junk.
    println!("Scanning {} ...", workspace.display());
    let scan = engine.scan_dir(&workspace)?;

    println!(
        "Found {} potential junk items ({} bytes) in {} entries",
        scan.junk_count(),
        scan.total_size(),
        scan.scanned_entries()
    );
    for item in scan.items() {
        println!(
            "  - {} [{}] ({})",
            item.path().display(),
            item.category().label(),
            item.reason()
        );
    }

    // Cleaning in dry-run mode only simulates the removals.
    let report = engine.clean_approved()?;
    println!("{}", report.summary());
    println!("Done (no files were removed).");

    std::fs::remove_dir_all(&workspace)?;
    Ok(())
}
