# Concurrency evaluation

This document records the evaluation of concurrency for the scanning engine
(roadmap Phase 9, "Evaluate concurrency") and what was implemented as a result.

## What was evaluated

Scanning is dominated by filesystem work (`readdir` and metadata lookups) rather
than CPU work, so concurrency can only help by overlapping I/O waits - and only
when the tree is wide enough to keep several workers busy.

| Area | Can be parallelized? | Notes |
|------|----------------------|-------|
| Directory traversal | Yes, by subtree | Natural split at the root's children |
| Metadata reads | Yes, implicitly | Follows traversal |
| Junk detection | Yes | `Detector` is pure and `Send + Sync` |
| Result aggregation | Needs merging | Counters, items and errors must be combined |
| Progress reporting | Partially | Per-worker counts are not aggregate counts |
| Cancellation | Yes | `CancellationToken` is `Arc<AtomicBool>` |
| Cleaning | **No** | Deletion must stay ordered and serial |

## Decision

Implemented an **opt-in** parallel scan instead of always-on concurrency:

- `Scanner::scan_parallel(root, workers)` distributes the root's direct
  children over worker threads (`std::thread::scope`, no `unsafe`, no new
  dependencies).
- Each worker runs a sequential scan of its subtrees with:
  - `max_depth` reduced by one (so depth semantics match a sequential scan),
  - progress disabled (workers would report partial counts),
  - the same exclusion set and the shared cancellation token.
- Results are merged (`ScanResult::merge`): counters summed, items and
  recorded errors combined (errors keep their cap), cancelled flag OR-ed.
- `workers == 0` uses `std::thread::available_parallelism()`; `workers <= 1`,
  non-recursive scans and file roots fall back to the sequential scan.
- `Engine::scan_dir_parallel(path, workers)` exposes it.

## Trade-offs

- **Ordering** is not preserved; item order differs from a sequential scan.
- **`max_entries` applies per worker** in parallel mode, so the combined scan
  may visit up to `workers * max_entries` entries.
- **Progress** is reported once at the end, with aggregate counts.
- **Overhead**: thread spawn and result merging cost time on small trees, so
  parallelism only pays off for large, wide trees.
- **Storage media matters**: on spinning disks parallel seeks can be slower
  than sequential traversal; on SSDs/NVMe it usually helps.

## Initial measurements

From `cargo run --release --example scan_benchmark` (synthetic tree: 20
directories × 50 files, 1021 entries) on a Windows 11 development machine
with 4 workers:

| Mode | Time | Throughput |
|------|------|-----------|
| Sequential | 126 ms | ~8,100 entries/s |
| Parallel (4 workers) | 71 ms | ~14,500 entries/s |

That is roughly a 1.8× speedup for this tree. These are single-run numbers
from one machine: treat them as a sanity check, not as a benchmark gate.
Re-measure on each supported platform and storage type before changing any
defaults.

## Recommendation

Keep the parallel scan opt-in until the roadmap's benchmarking task
("Benchmark scanning performance") measures it on each platform. Defaults
should only change with benchmark evidence.
