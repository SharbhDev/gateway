//! Single coalescing background writer for the billing snapshot file.
//!
//! Request handlers and SSE bodies only bump a generation counter. One blocking-pool job
//! at a time writes the snapshot, so `fsync` never runs on a Tokio worker and writes
//! never reach the disk out of order. A burst of requests during one write is coalesced
//! into one follow-up write of the latest ledger state.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, Default)]
struct WriterState {
    /// Generation of the latest write request.
    requested: u64,
    /// Highest generation covered by a finished write attempt.
    written: u64,
    /// `true` while a writer job is scheduled or running.
    running: bool,
}

/// Billing snapshot target path plus its single background writer.
#[derive(Debug)]
pub struct BillingStateFile {
    path: PathBuf,
    state: Arc<watch::Sender<WriterState>>,
}

impl BillingStateFile {
    /// Creates the writer for the snapshot file at `path`.
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            state: Arc::new(watch::Sender::new(WriterState::default())),
        }
    }

    /// Returns the snapshot file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Requests a write and returns at once with the request generation.
    ///
    /// `write` must export the current ledger state and persist it. It runs on the Tokio
    /// blocking pool (or inline when called outside a runtime). If a writer job is
    /// already active, `write` is dropped and the active job writes again after its
    /// current attempt, so the final write always sees this request's ledger changes.
    pub fn request_write<F>(&self, write: F) -> u64
    where
        F: FnMut() + Send + 'static,
    {
        let mut generation = 0;
        let mut start = false;
        self.state.send_if_modified(|s| {
            s.requested = s.requested.saturating_add(1);
            generation = s.requested;
            start = !s.running;
            s.running = true;
            false
        });
        if start {
            let job = WriterJob {
                state: Arc::clone(&self.state),
                write,
                finished: false,
            };
            match tokio::runtime::Handle::try_current() {
                Ok(handle) => drop(handle.spawn_blocking(move || job.run())),
                Err(_) => job.run(),
            }
        }
        generation
    }

    /// Requests a write and waits until a write attempt that started after this call ends.
    ///
    /// Also returns if the writer job stopped without finishing (panic, or the runtime
    /// dropped the job during shutdown).
    pub async fn flush<F>(&self, write: F)
    where
        F: FnMut() + Send + 'static,
    {
        let mut rx = self.state.subscribe();
        let target = self.request_write(write);
        let _ = rx.wait_for(|s| s.written >= target || !s.running).await;
    }
}

struct WriterJob<F> {
    state: Arc<watch::Sender<WriterState>>,
    write: F,
    finished: bool,
}

impl<F: FnMut()> WriterJob<F> {
    fn run(mut self) {
        loop {
            let mut target = None;
            self.state.send_if_modified(|s| {
                if s.written >= s.requested {
                    s.running = false;
                    true
                } else {
                    target = Some(s.requested);
                    false
                }
            });
            let Some(target) = target else {
                self.finished = true;
                return;
            };
            (self.write)();
            self.state.send_modify(|s| s.written = target);
        }
    }
}

impl<F> Drop for WriterJob<F> {
    fn drop(&mut self) {
        if !self.finished {
            // Panic or never scheduled: let the next request start a new job.
            self.state.send_modify(|s| s.running = false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn request_write_returns_while_slow_writer_is_blocked() {
        let file = BillingStateFile::new(PathBuf::from("unused"));
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let writes = Arc::new(AtomicU64::new(0));

        let w = Arc::clone(&writes);
        let rx = Arc::clone(&release_rx);
        file.request_write(move || {
            let _ = entered_tx.send(());
            if let Ok(rx) = rx.lock() {
                let _ = rx.recv();
            }
            w.fetch_add(1, Ordering::SeqCst);
        });
        // The slow writer is now inside its write and cannot finish until released.
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("writer never started: {e}"));

        // Further requests from the "request path" must not wait for the blocked write.
        for _ in 0..100 {
            file.request_write(|| panic!("second job must not start while one is active"));
        }
        assert_eq!(writes.load(Ordering::SeqCst), 0);

        let _ = release_tx.send(());
        let _ = release_tx.send(());
        let mut rx = file.state.subscribe();
        tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|s| s.written >= 101))
            .await
            .unwrap_or_else(|e| panic!("writer never caught up: {e}"))
            .unwrap_or_else(|e| panic!("watch closed: {e}"));
        // 100 requests made during the blocked write coalesce into one follow-up write.
        assert_eq!(writes.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_requests_final_write_sees_final_state() {
        let file = Arc::new(BillingStateFile::new(PathBuf::from("unused")));
        let ledger = Arc::new(AtomicU64::new(0));
        let disk = Arc::new(Mutex::new(Vec::<u64>::new()));

        let mut tasks = Vec::new();
        for _ in 0..64 {
            let file = Arc::clone(&file);
            let ledger = Arc::clone(&ledger);
            let disk = Arc::clone(&disk);
            tasks.push(tokio::spawn(async move {
                for _ in 0..20 {
                    ledger.fetch_add(1, Ordering::SeqCst);
                    let (l, d) = (Arc::clone(&ledger), Arc::clone(&disk));
                    file.request_write(move || {
                        let v = l.load(Ordering::SeqCst);
                        std::thread::sleep(Duration::from_micros(200));
                        if let Ok(mut d) = d.lock() {
                            d.push(v);
                        }
                    });
                    tokio::task::yield_now().await;
                }
            }));
        }
        for t in tasks {
            t.await.unwrap_or_else(|e| panic!("task: {e}"));
        }
        let mut rx = file.state.subscribe();
        let target = file.state.borrow().requested;
        let _ = rx.wait_for(|s| s.written >= target).await;

        let written = disk.lock().map(|d| d.clone()).unwrap_or_default();
        assert_eq!(written.last().copied(), Some(64 * 20));
        assert!(
            written.windows(2).all(|w| w[0] <= w[1]),
            "writes must never go back in time: {written:?}"
        );
    }

    #[test]
    fn outside_runtime_writes_inline() {
        let file = BillingStateFile::new(PathBuf::from("unused"));
        let writes = Arc::new(AtomicU64::new(0));
        let w = Arc::clone(&writes);
        file.request_write(move || {
            w.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(writes.load(Ordering::SeqCst), 1);
        assert!(!file.state.borrow().running);
    }

    #[tokio::test]
    async fn panicking_writer_does_not_wedge_later_writes() {
        let file = BillingStateFile::new(PathBuf::from("unused"));
        file.flush(|| panic!("simulated writer panic")).await;
        let writes = Arc::new(AtomicU64::new(0));
        let w = Arc::clone(&writes);
        file.flush(move || {
            w.fetch_add(1, Ordering::SeqCst);
        })
        .await;
        assert_eq!(writes.load(Ordering::SeqCst), 1);
    }
}
