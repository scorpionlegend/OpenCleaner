//! Logging and diagnostics for `OpenCleaner`.
//!
//! The library emits structured [`Record`]s through a [`Diagnostics`] handle.
//! Consumers choose what to do with them by installing a [`Sink`]:
//!
//! - [`Diagnostics::disabled`] (the default) discards everything;
//! - [`Diagnostics::stderr`] writes human-readable lines to standard error;
//! - [`Diagnostics::with_sink`] accepts any [`Sink`], including closures.
//!
//! Emit records with the [`diag!`](crate::diag) macro.
//!
//! # Examples
//!
//! ```
//! use opencleaner::diagnostics::{Diagnostics, Level};
//! use std::sync::{Arc, Mutex};
//!
//! let captured = Arc::new(Mutex::new(Vec::new()));
//! let buffer = Arc::clone(&captured);
//! let diagnostics = Diagnostics::with_sink(
//!     move |record: &opencleaner::diagnostics::Record<'_>| {
//!         buffer
//!             .lock()
//!             .expect("lock")
//!             .push(format!("{}: {}", record.level, record.message()));
//!     },
//!     Level::Info,
//! );
//!
//! opencleaner::diag!(diagnostics, Level::Info, "example", "hello {}", "world");
//! opencleaner::diag!(diagnostics, Level::Debug, "example", "filtered out");
//!
//! let records = captured.lock().expect("lock");
//! assert_eq!(records.len(), 1);
//! assert_eq!(records[0], "INFO: hello world");
//! ```

use std::fmt;
use std::sync::Arc;

/// Severity of a diagnostic record.
///
/// Ordered from most to least severe, so `Error < Warn < Info < Debug < Trace`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// A failure that prevented an operation.
    Error,
    /// Something unexpected or a weakened safety guarantee.
    Warn,
    /// High-level progress information.
    Info,
    /// Detail useful when developing.
    Debug,
    /// Very verbose detail.
    Trace,
}

impl Level {
    /// Short uppercase label, e.g. `"WARN"`.
    pub fn label(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A single diagnostic record.
#[derive(Debug, Clone, Copy)]
pub struct Record<'a> {
    /// Severity of the record.
    pub level: Level,
    /// Component that emitted the record, e.g. `"engine"`.
    pub target: &'a str,
    /// Lazily formatted message.
    pub message: fmt::Arguments<'a>,
}

impl Record<'_> {
    /// Render the message into a string.
    pub fn message(&self) -> String {
        self.message.to_string()
    }
}

/// Destination for diagnostic records.
///
/// Implementations must be thread-safe. Any `Fn(&Record)` closure is a sink.
pub trait Sink: Send + Sync {
    /// Handle a single record.
    fn record(&self, record: &Record<'_>);
}

impl<F> Sink for F
where
    F: Fn(&Record<'_>) + Send + Sync,
{
    fn record(&self, record: &Record<'_>) {
        self(record);
    }
}

/// Sink that discards every record.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSink;

impl Sink for NoopSink {
    fn record(&self, _record: &Record<'_>) {}
}

/// Sink that writes records to standard error.
#[derive(Debug, Default, Clone, Copy)]
pub struct StderrSink;

impl Sink for StderrSink {
    fn record(&self, record: &Record<'_>) {
        eprintln!("[{}] {}: {}", record.level, record.target, record.message);
    }
}

/// Shared diagnostics handle.
///
/// Cloning is cheap; all clones share the same sink and level filter.
#[derive(Clone)]
pub struct Diagnostics {
    sink: Arc<dyn Sink>,
    max_level: Option<Level>,
}

impl Diagnostics {
    /// A handle that discards all records.
    pub fn disabled() -> Self {
        Diagnostics {
            sink: Arc::new(NoopSink),
            max_level: None,
        }
    }

    /// A handle that writes records up to `max_level` to standard error.
    pub fn stderr(max_level: Level) -> Self {
        Diagnostics::with_sink(StderrSink, max_level)
    }

    /// A handle that forwards records up to `max_level` to `sink`.
    pub fn with_sink(sink: impl Sink + 'static, max_level: Level) -> Self {
        Diagnostics {
            sink: Arc::new(sink),
            max_level: Some(max_level),
        }
    }

    /// Whether a record with this level would be delivered.
    pub fn enabled(&self, level: Level) -> bool {
        self.max_level.is_some_and(|max| level <= max)
    }

    /// Emit a record. Prefer the [`diag!`](crate::diag) macro.
    pub fn log(&self, level: Level, target: &str, message: fmt::Arguments<'_>) {
        if self.enabled(level) {
            self.sink.record(&Record {
                level,
                target,
                message,
            });
        }
    }
}

impl Default for Diagnostics {
    fn default() -> Self {
        Diagnostics::disabled()
    }
}

impl fmt::Debug for Diagnostics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Diagnostics")
            .field("max_level", &self.max_level)
            .finish_non_exhaustive()
    }
}

/// Emit a diagnostic record.
///
/// Records below the handle's level filter are dropped.
///
/// ```
/// use opencleaner::diagnostics::{Diagnostics, Level};
///
/// let diagnostics = Diagnostics::stderr(Level::Info);
/// opencleaner::diag!(diagnostics, Level::Info, "example", "value: {}", 42);
/// ```
#[macro_export]
macro_rules! diag {
    ($diagnostics:expr, $level:expr, $target:expr, $($arg:tt)*) => {
        $diagnostics.log($level, $target, format_args!($($arg)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    type Captured = Arc<Mutex<Vec<(Level, String, String)>>>;

    fn collecting(max_level: Level) -> (Diagnostics, Captured) {
        let records = Arc::new(Mutex::new(Vec::new()));
        let buffer = Arc::clone(&records);
        let diagnostics = Diagnostics::with_sink(
            move |record: &Record<'_>| {
                buffer.lock().expect("lock").push((
                    record.level,
                    record.target.to_string(),
                    record.message(),
                ));
            },
            max_level,
        );
        (diagnostics, records)
    }

    #[test]
    fn levels_are_ordered_by_severity() {
        assert!(Level::Error < Level::Warn);
        assert!(Level::Warn < Level::Info);
        assert!(Level::Info < Level::Debug);
        assert!(Level::Debug < Level::Trace);
    }

    #[test]
    fn disabled_diagnostics_drop_records() {
        let diagnostics = Diagnostics::disabled();
        assert!(!diagnostics.enabled(Level::Error));

        let (diagnostics, records) = collecting(Level::Info);
        let _ = diagnostics;
        assert!(records.lock().expect("lock").is_empty());
    }

    #[test]
    fn records_are_filtered_by_level() {
        let (diagnostics, records) = collecting(Level::Info);

        diag!(diagnostics, Level::Error, "test", "error {}", 1);
        diag!(diagnostics, Level::Warn, "test", "warn");
        diag!(diagnostics, Level::Info, "test", "info");
        diag!(diagnostics, Level::Debug, "test", "debug");
        diag!(diagnostics, Level::Trace, "test", "trace");

        let records = records.lock().expect("lock");
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].0, Level::Error);
        assert_eq!(records[0].1, "test");
        assert_eq!(records[0].2, "error 1");
        assert_eq!(records[2].0, Level::Info);
    }

    #[test]
    fn stderr_handle_respects_level() {
        let diagnostics = Diagnostics::stderr(Level::Warn);
        assert!(diagnostics.enabled(Level::Error));
        assert!(diagnostics.enabled(Level::Warn));
        assert!(!diagnostics.enabled(Level::Info));
    }

    #[test]
    fn level_labels_and_display() {
        assert_eq!(Level::Warn.label(), "WARN");
        assert_eq!(Level::Debug.to_string(), "DEBUG");
    }
}
