//! Manual scanning benchmark.
//!
//! Generates a synthetic tree in the OS temp directory, then measures the
//! sequential and parallel scans. This is a developer tool, not a CI gate -
//! timings vary with the machine, storage and load.
//!
//! Run with:
//!
//! ```text
//! cargo run --release --example scan_benchmark
//! ```

use opencleaner::model::ScanResult;
use opencleaner::prelude::*;
use std::time::{Duration, Instant};

/// Number of top-level directories.
const DIRECTORIES: usize = 20;
/// Files per directory.
const FILES_PER_DIRECTORY: usize = 50;

fn main() -> Result<()> {
    let workspace = std::env::temp_dir().join("opencleaner-benchmark");
    let _ = std::fs::remove_dir_all(&workspace);
    std::fs::create_dir_all(&workspace)?;

    for directory in 0..DIRECTORIES {
        let directory = workspace.join(format!("dir-{directory}"));
        std::fs::create_dir_all(directory.join("nested"))?;
        for file in 0..FILES_PER_DIRECTORY {
            std::fs::write(
                directory.join("nested").join(format!("file-{file}.tmp")),
                b"data",
            )?;
        }
    }

    let entries =
        u64::try_from(DIRECTORIES * FILES_PER_DIRECTORY + DIRECTORIES + 1).unwrap_or(u64::MAX);
    let workers = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let engine = Engine::builder().build()?;

    // Warm-up: page cache and lazily initialized state.
    let _ = engine.scan_dir(&workspace)?;

    let sequential = measure(|| engine.scan_dir(&workspace))?;
    let parallel = measure(|| engine.scan_dir_parallel(&workspace, workers))?;

    println!("entries: {entries}");
    println!(
        "sequential:  {:>10?} ({:>8.0} entries/s)",
        sequential,
        rate(entries, sequential)
    );
    println!(
        "parallel ({workers} workers): {:>10?} ({:>8.0} entries/s)",
        parallel,
        rate(entries, parallel)
    );

    let _ = std::fs::remove_dir_all(&workspace);
    Ok(())
}

/// Time one scan.
fn measure(scan: impl Fn() -> Result<ScanResult>) -> Result<Duration> {
    let start = Instant::now();
    let _ = scan()?;
    Ok(start.elapsed())
}

/// Entries per second.
// Counts are small enough that f64 precision is not a concern.
#[allow(clippy::cast_precision_loss)]
fn rate(entries: u64, elapsed: Duration) -> f64 {
    if elapsed.is_zero() {
        0.0
    } else {
        entries as f64 / elapsed.as_secs_f64()
    }
}
