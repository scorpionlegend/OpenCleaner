//! Manual cleaning benchmark.
//!
//! Generates a synthetic tree, plans its removal (all items approved), then
//! times planning, the dry-run preview and real execution. This is a
//! developer tool, not a CI gate - timings vary with the machine and storage.
//!
//! Run with:
//!
//! ```text
//! cargo run --release --example clean_benchmark
//! ```

use opencleaner::cleaning::{Approvals, CleaningPlan};
use opencleaner::model::{DetectionConfidence, JunkCategory, JunkItem, format_bytes};
use opencleaner::prelude::*;
use std::time::{Duration, Instant};

/// Number of files to create and clean.
const FILES: usize = 500;
/// Content size of each file.
const FILE_SIZE: usize = 1024;

fn main() -> Result<()> {
    let workspace = std::env::temp_dir().join("opencleaner-clean-benchmark");
    let _ = std::fs::remove_dir_all(&workspace);
    std::fs::create_dir_all(&workspace)?;

    let mut items = Vec::with_capacity(FILES);
    for index in 0..FILES {
        let path = workspace.join(format!("file-{index}.tmp"));
        std::fs::write(&path, vec![0u8; FILE_SIZE])?;
        items.push(JunkItem::new(
            path,
            JunkCategory::Temporary,
            DetectionConfidence::High,
            "benchmark",
        ));
    }

    let mut approvals = Approvals::new();
    approvals.approve_items(&items);

    let start = Instant::now();
    let plan = CleaningPlan::plan(&items, &approvals)?;
    let planning = start.elapsed();

    let start = Instant::now();
    let preview = plan.preview();
    let dry_run = start.elapsed();

    let start = Instant::now();
    let executed = plan.execute();
    let execution = start.elapsed();

    println!("items:      {}", plan.len());
    println!("planning:   {planning:?}");
    println!(
        "preview:    {dry_run:?} ({} simulated)",
        preview.items_removed()
    );
    println!(
        "execute:    {execution:?} ({} removed, {})",
        executed.items_removed(),
        format_bytes(executed.space_freed())
    );
    println!(
        "throughput: {:>8.0} removals/s",
        rate(plan.len(), execution)
    );
    println!("failures:   {}", executed.failures().len());

    let _ = std::fs::remove_dir_all(&workspace);
    Ok(())
}

/// Operations per second.
// Counts are small enough that f64 precision is not a concern.
#[allow(clippy::cast_precision_loss)]
fn rate(operations: usize, elapsed: Duration) -> f64 {
    if elapsed.is_zero() {
        0.0
    } else {
        operations as f64 / elapsed.as_secs_f64()
    }
}
