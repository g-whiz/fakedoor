//! The log of the process, written by a thread of its own, so that a reader
//! that falls behind never holds up the server.

use std::io::{self, Write};
use std::thread;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

pub(crate) const PENDING_LINES: usize = 1024;
/// The time that the last lines get when the server stops.
const FINISH_LIMIT: Duration = Duration::from_secs(1);

enum Item {
    Line(String),
    End,
}

/// The end of the log that the server writes to.
#[derive(Clone)]
pub(crate) struct ProcessLog(mpsc::Sender<Item>);

/// The lines that wait for the thread, which starts when the server runs.
pub(crate) struct PendingLines(mpsc::Receiver<Item>);

pub(crate) fn process_log() -> (ProcessLog, PendingLines) {
    let (sender, receiver) = mpsc::channel(PENDING_LINES);
    (ProcessLog(sender), PendingLines(receiver))
}

impl ProcessLog {
    /// Adds a line, or loses it if too many lines wait already.
    pub(crate) fn add(&self, line: &str) {
        drop(self.0.try_send(Item::Line(line.to_owned())));
    }

    /// Waits until the thread that signals `written` has written every line,
    /// or gives up after a limit.
    pub(crate) async fn finish(self, written: oneshot::Receiver<()>) {
        let finish = async {
            if self.0.send(Item::End).await.is_ok() {
                drop(written.await);
            }
        };
        drop(timeout(FINISH_LIMIT, finish).await);
    }
}

impl PendingLines {
    /// Starts the thread that writes the lines to `writer`. The result
    /// completes when the thread ends.
    pub(crate) fn write_to(
        mut self,
        mut writer: impl Write + Send + 'static,
    ) -> io::Result<oneshot::Receiver<()>> {
        let (done, written) = oneshot::channel();
        thread::Builder::new()
            .name("process-log".to_owned())
            .spawn(move || {
                while let Some(Item::Line(line)) = self.0.blocking_recv() {
                    drop(writeln!(writer, "{line}").and_then(|()| writer.flush()));
                }
                drop(writer);
                drop(done);
            })?;
        Ok(written)
    }
}

#[cfg(test)]
impl PendingLines {
    /// The lines that wait, without the thread that writes them.
    pub(crate) fn into_text(mut self) -> String {
        let mut lines = Vec::new();
        while let Ok(Item::Line(line)) = self.0.try_recv() {
            lines.push(line);
        }
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::{PENDING_LINES, process_log};

    #[test]
    fn line_that_finds_no_space_is_lost_without_a_wait() {
        let (log, lines) = process_log();
        for number in 0..=PENDING_LINES {
            log.add(&number.to_string());
        }
        let text = lines.into_text();
        assert_eq!(text.lines().count(), PENDING_LINES);
        assert!(text.starts_with("0\n"));
    }
}
