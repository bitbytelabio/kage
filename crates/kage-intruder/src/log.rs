//! Where a run's diagnostics and script `print` output go.

use std::sync::Arc;

/// Receives one line of output: engine diagnostics and script `print`/`debug`.
pub type LogSink = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Clone, Default)]
pub(crate) struct Log(pub(crate) Option<LogSink>);

impl Log {
    /// Diagnostics; stderr without a sink.
    pub(crate) fn line(&self, msg: &str) {
        match &self.0 {
            Some(f) => f(msg),
            None => eprintln!("{msg}"),
        }
    }

    /// Script `print`; stdout without a sink.
    pub(crate) fn out(&self, msg: &str) {
        match &self.0 {
            Some(f) => f(msg),
            None => println!("{msg}"),
        }
    }
}
