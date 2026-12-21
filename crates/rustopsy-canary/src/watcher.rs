//! Real-time file system watcher (`notify` + `tokio`) for deployed canary files.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::mpsc;

use crate::decoy::{DecoyFile, DecoyManager};
use crate::CanaryError;

/// Classification of a file system event observed on a canary file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryEventKind {
    Created,
    Modified,
    Renamed,
    Deleted,
}

/// Immediate alert emitted when a deployed canary file is touched.
#[derive(Debug, Clone)]
pub struct CanaryAlert {
    pub path: PathBuf,
    pub kind: CanaryEventKind,
    pub decoy: DecoyFile,
    pub timestamp: SystemTime,
}

/// Real-time file system watcher that monitors directories containing canary
/// files and dispatches [`CanaryAlert`]s over a `tokio` channel.
pub struct CanaryWatcher {
    _watcher: RecommendedWatcher,
    rx: mpsc::UnboundedReceiver<CanaryAlert>,
}

impl CanaryWatcher {
    /// Starts watching `watch_dirs` recursively and dispatches alerts for any
    /// write, modify, rename, or delete event targeting a decoy in `decoys`.
    pub fn start(
        watch_dirs: &[PathBuf],
        decoys: Arc<RwLock<DecoyManager>>,
    ) -> Result<Self, CanaryError> {
        let (tx, rx) = mpsc::unbounded_channel();

        let mut watcher = RecommendedWatcher::new(
            move |res: notify::Result<Event>| {
                let Ok(event) = res else {
                    return;
                };
                let Some(kind) = map_event_kind(&event.kind) else {
                    return;
                };

                let Ok(guard) = decoys.read() else {
                    return;
                };

                for path in &event.paths {
                    if let Some(decoy) = guard.lookup(path) {
                        let alert = CanaryAlert {
                            path: path.clone(),
                            kind,
                            decoy: decoy.clone(),
                            timestamp: SystemTime::now(),
                        };
                        let _ = tx.send(alert);
                    }
                }
            },
            Config::default(),
        )?;

        for dir in watch_dirs {
            if dir.exists() {
                watcher.watch(Path::new(dir), RecursiveMode::Recursive)?;
            }
        }

        Ok(Self {
            _watcher: watcher,
            rx,
        })
    }

    /// Receives the next [`CanaryAlert`] asynchronously.
    pub async fn next_alert(&mut self) -> Option<CanaryAlert> {
        self.rx.recv().await
    }

    /// Attempts to receive a pending [`CanaryAlert`] without waiting.
    pub fn try_next_alert(&mut self) -> Option<CanaryAlert> {
        self.rx.try_recv().ok()
    }
}

fn map_event_kind(kind: &EventKind) -> Option<CanaryEventKind> {
    match kind {
        EventKind::Create(_) => Some(CanaryEventKind::Created),
        EventKind::Modify(notify::event::ModifyKind::Name(_)) => Some(CanaryEventKind::Renamed),
        EventKind::Modify(_) => Some(CanaryEventKind::Modified),
        EventKind::Remove(_) => Some(CanaryEventKind::Deleted),
        EventKind::Any => Some(CanaryEventKind::Modified),
        EventKind::Access(_) | EventKind::Other => None,
    }
}
