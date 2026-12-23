# Benchmarks

Manual benchmarks, measured with the examples in `examples/`. They are
developer tools, not CI gates: timings vary with machine, storage and load.

## Scanning

See [concurrency-evaluation.md](concurrency-evaluation.md#initial-measurements)
for the sequential-vs-parallel scan numbers.

## Cleaning

From `cargo run --release --example clean_benchmark` (500 files of 1 KiB,
all approved, Windows 11 development machine):

| Stage | Time |
|-------|------|
| Planning (`CleaningPlan::plan`) | 234 ms |
| Dry-run preview | 372 ms |
| Execution (500 removed, 500 KiB) | 466 ms |

Throughput: ~1,070 removals/s, 0 failures.

Interpretation:

- These numbers are dominated by per-entry filesystem work (metadata reads,
  permission checks, unlinks) and by the machine's filesystem/antivirus
  filter - not by engine logic.
- The preview costs almost as much as execution because it performs the same
  validation per item (existence, protection, permissions) without unlinking.
- Re-measure on each supported platform before drawing conclusions; small
  synthetic trees are sensitive to cache state and background load.
