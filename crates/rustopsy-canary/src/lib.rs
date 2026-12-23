//! Rustopsy - Canary Shield: Real-time ransomware tripwire module.
//!
//! Deploys invisible decoy files, monitors them in real time with `notify` + `tokio`,
//! analyzes Shannon entropy and magic-byte integrity, and terminates untrusted
//! processes attempting to encrypt user data.

pub mod behavior;
pub mod decoy;
pub mod defense;
pub mod network;
pub mod watcher;

use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use thiserror::Error;
use tokio::sync::watch;

use decoy::{DecoyFile, DecoyManager, HideStrategy};
use defense::{DefenseConfig, DefenseEngine, IncidentRecord};
use watcher::CanaryWatcher;

/// Errors returned by the Canary Shield module.
#[derive(Debug, Error)]
pub enum CanaryError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("File watcher error: {0}")]
    Watch(#[from] notify::Error),

    #[error("Internal lock poisoned")]
    LockPoisoned,

    #[error("Background monitor thread panicked")]
    WorkerPanicked,
}

/// High-level orchestrator for deploying decoys, watching directories, and
/// defending against ransomware activity.
pub struct CanaryShield {
    decoys: Arc<RwLock<DecoyManager>>,
    watch_dirs: Vec<PathBuf>,
    defense: DefenseEngine,
}

impl CanaryShield {
    /// Creates a new [`CanaryShield`] configured with `defense_config`.
    pub fn new(defense_config: DefenseConfig) -> Self {
        Self {
            decoys: Arc::new(RwLock::new(DecoyManager::new())),
            watch_dirs: Vec::new(),
            defense: DefenseEngine::new(defense_config),
        }
    }

    /// Deploys decoy files into `dirs` using `strategy` and registers `dirs` for watching.
    pub fn deploy_in_dirs(
        &mut self,
        dirs: &[PathBuf],
        strategy: &HideStrategy,
    ) -> Result<Vec<DecoyFile>, CanaryError> {
        let mut guard = self.decoys.write().map_err(|_| CanaryError::LockPoisoned)?;
        let mut all = Vec::new();
        for dir in dirs {
            let mut deployed = guard.deploy_in_dir(dir, strategy)?;
            all.append(&mut deployed);
            if !self.watch_dirs.contains(dir) {
                self.watch_dirs.push(dir.clone());
            }
        }
        Ok(all)
    }

    /// Deploys decoys into standard user directories (`Documents`, `Desktop`).
    pub fn deploy_default_user_dirs(
        &mut self,
        strategy: &HideStrategy,
    ) -> Result<Vec<DecoyFile>, CanaryError> {
        let dirs = decoy::default_high_value_dirs();
        self.deploy_in_dirs(&dirs, strategy)
    }

    /// Starts the real-time watcher and processes alerts until `shutdown` signals `true`.
    pub async fn run(
        &mut self,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Vec<IncidentRecord>, CanaryError> {
        let watcher = CanaryWatcher::start(&self.watch_dirs, Arc::clone(&self.decoys))?;
        self.process_alerts(watcher, shutdown, |_| {}).await;
        Ok(self.defense.incidents().to_vec())
    }

    async fn process_alerts(
        &mut self,
        mut watcher: CanaryWatcher,
        mut shutdown: watch::Receiver<bool>,
        mut on_incident: impl FnMut(&IncidentRecord),
    ) {
        if *shutdown.borrow() {
            return;
        }
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    // A dropped sender (Err) also means shut down.
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                maybe_alert = watcher.next_alert() => {
                    let Some(alert) = maybe_alert else {
                        break;
                    };
                    let record = self.defense.handle_alert(&alert);
                    on_incident(&record);
                }
            }
        }
    }

    /// Starts monitoring on a dedicated background thread (with its own Tokio
    /// runtime) so synchronous callers such as a GUI can use the shield.
    ///
    /// The watcher is started before this returns, so watch errors surface
    /// immediately. Incidents are streamed through the returned handle. When
    /// the handle is stopped or dropped, all deployed decoys are removed.
    pub fn spawn_background(mut self) -> Result<CanaryHandle, CanaryError> {
        let watcher = match CanaryWatcher::start(&self.watch_dirs, Arc::clone(&self.decoys)) {
            Ok(w) => w,
            Err(e) => {
                // `self` is consumed here, so remove the decoys before giving up.
                let _ = self.cleanup();
                return Err(e);
            }
        };
        let (stop_tx, stop_rx) = watch::channel(false);
        let (incident_tx, incident_rx) = std::sync::mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("canary-shield".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                if let Ok(runtime) = runtime {
                    runtime.block_on(self.process_alerts(watcher, stop_rx, |r| {
                        let _ = incident_tx.send(r.clone());
                    }));
                }
                self.cleanup()
            })?;
        Ok(CanaryHandle {
            stop_tx,
            incidents: incident_rx,
            thread: Some(thread),
        })
    }

    /// Cleans up all deployed decoy files from disk.
    pub fn cleanup(&mut self) -> Result<(), CanaryError> {
        let mut guard = self.decoys.write().map_err(|_| CanaryError::LockPoisoned)?;
        guard.cleanup()
    }
}

/// Handle to a [`CanaryShield`] running on a background thread.
pub struct CanaryHandle {
    stop_tx: watch::Sender<bool>,
    incidents: std::sync::mpsc::Receiver<IncidentRecord>,
    thread: Option<std::thread::JoinHandle<Result<(), CanaryError>>>,
}

impl CanaryHandle {
    /// Returns all incidents recorded since the previous call, without blocking.
    pub fn drain_incidents(&self) -> Vec<IncidentRecord> {
        self.incidents.try_iter().collect()
    }

    /// Returns `true` while the background monitor is still running.
    pub fn is_running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// Stops monitoring, waits for the thread, and removes deployed decoys.
    pub fn stop(&mut self) -> Result<(), CanaryError> {
        let _ = self.stop_tx.send(true);
        match self.thread.take() {
            Some(thread) => thread
                .join()
                .map_err(|_| CanaryError::WorkerPanicked)?,
            None => Ok(()),
        }
    }
}

impl Drop for CanaryHandle {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;
    use std::time::Duration;
    use tempfile::tempdir;

    use decoy::CanaryFileType;
    #[cfg(windows)]
    use decoy::is_hidden_system;
    use defense::{
        analyze_canary_alert, shannon_entropy, IncidentAction, ThreatReason,
        DEFAULT_ENTROPY_THRESHOLD,
    };
    use watcher::{CanaryAlert, CanaryEventKind};

    fn pseudo_random_bytes(len: usize) -> Vec<u8> {
        // xorshift64* PRNG producing near-8.0 Shannon entropy
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            out.push((val >> 56) as u8);
        }
        out
    }

    #[test]
    fn shannon_entropy_bounds_and_encryption_detection() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0xAA; 1024]), 0.0);

        // Uniform distribution of all 256 byte values => exact 8.0 bits/byte
        let uniform: Vec<u8> = (0..=255).cycle().take(4096).collect();
        let h_uniform = shannon_entropy(&uniform);
        assert!((h_uniform - 8.0).abs() < 1e-9);

        let encrypted = pseudo_random_bytes(4096);
        assert!(shannon_entropy(&encrypted) > DEFAULT_ENTROPY_THRESHOLD);
    }

    #[test]
    fn decoy_deployment_magic_bytes_and_hiding() {
        let dir = tempdir().unwrap();
        let mut mgr = DecoyManager::new();
        let decoys = mgr
            .deploy_in_dir(dir.path(), &HideStrategy::HiddenSystem)
            .unwrap();

        assert_eq!(decoys.len(), CanaryFileType::ALL.len());

        for decoy in &decoys {
            let name = decoy.path.file_name().unwrap().to_string_lossy();
            assert!(
                name.starts_with('!') || name.starts_with('_'),
                "Decoy name {name} should sort at top"
            );
            assert!(
                decoy.baseline_entropy < 6.0,
                "Baseline entropy {} too high for {:?}",
                decoy.baseline_entropy,
                decoy.file_type
            );
            let data = fs::read(&decoy.path).unwrap();
            assert!(decoy.file_type.has_valid_magic(&data));

            #[cfg(windows)]
            assert!(
                is_hidden_system(&decoy.path).unwrap(),
                "Expected Hidden+System attributes on {}",
                decoy.path.display()
            );
        }

        mgr.cleanup().unwrap();
        for decoy in &decoys {
            assert!(!decoy.path.exists());
        }
    }

    #[test]
    fn decoy_subdirectory_deployment() {
        let dir = tempdir().unwrap();
        let mut mgr = DecoyManager::new();
        let decoys = mgr
            .deploy_in_dir(dir.path(), &HideStrategy::HiddenSubdirectory(".config".into()))
            .unwrap();

        assert_eq!(decoys.len(), 4);
        assert!(dir.path().join(".config").is_dir());
        #[cfg(windows)]
        assert!(is_hidden_system(&dir.path().join(".config")).unwrap());
    }

    #[test]
    fn content_analysis_flags_entropy_spike_and_magic_overwrite() {
        let dir = tempdir().unwrap();
        let mut mgr = DecoyManager::new();
        let decoys = mgr
            .deploy_in_dir(dir.path(), &HideStrategy::HiddenSystem)
            .unwrap();
        let target = decoys[0].clone();

        // Overwrite with encrypted-looking high-entropy bytes
        decoy::clear_hidden_system_attributes(&target.path).unwrap();
        fs::write(&target.path, pseudo_random_bytes(4096)).unwrap();

        let alert = CanaryAlert {
            path: target.path.clone(),
            kind: CanaryEventKind::Modified,
            decoy: target.clone(),
            timestamp: std::time::SystemTime::now(),
        };

        let analysis = analyze_canary_alert(&alert, DEFAULT_ENTROPY_THRESHOLD);
        assert!(analysis.is_suspicious);
        assert_eq!(analysis.reason, ThreatReason::EntropyAndMagicCorrupted);
        assert!(analysis.entropy.unwrap() > DEFAULT_ENTROPY_THRESHOLD);
        assert_eq!(analysis.magic_valid, Some(false));
    }

    #[test]
    fn zero_trust_terminates_untrusted_process_and_warns_trusted() {
        let dir = tempdir().unwrap();
        let mut mgr = DecoyManager::new();
        let decoys = mgr
            .deploy_in_dir(dir.path(), &HideStrategy::HiddenSystem)
            .unwrap();
        let target = decoys[0].clone();

        // Simulate ransomware overwriting the canary with high-entropy bytes
        decoy::clear_hidden_system_attributes(&target.path).unwrap();
        fs::write(&target.path, pseudo_random_bytes(4096)).unwrap();

        let alert = CanaryAlert {
            path: target.path.clone(),
            kind: CanaryEventKind::Modified,
            decoy: target.clone(),
            timestamp: std::time::SystemTime::now(),
        };

        // 1. Spawn a harmless dummy child process to test actual termination
        #[cfg(windows)]
        let mut child = Command::new("ping")
            .args(["127.0.0.1", "-n", "30"])
            .spawn()
            .unwrap();
        #[cfg(not(windows))]
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();

        let child_pid = child.id();

        let mut engine = DefenseEngine::new(DefenseConfig::default());
        let record = engine.handle_alert_with_pids(&alert, &[child_pid]);

        match record.action {
            IncidentAction::TerminatedMaliciousProcess {
                pid,
                killed,
                process_name,
            } => {
                assert_eq!(pid, child_pid);
                assert!(killed, "Expected untrusted process {process_name} to be killed");
            }
            other => panic!("Expected TerminatedMaliciousProcess, got {other:?}"),
        }

        let _ = child.wait();

        // 2. Verify Human vs. Machine filter: trusted process gets warned, NOT killed
        #[cfg(windows)]
        let mut trusted_child = Command::new("ping")
            .args(["127.0.0.1", "-n", "10"])
            .spawn()
            .unwrap();
        #[cfg(not(windows))]
        let mut trusted_child = Command::new("sleep").arg("10").spawn().unwrap();

        let trusted_pid = trusted_child.id();
        let mut sys = sysinfo::System::new();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let proc_name = sys
            .process(sysinfo::Pid::from_u32(trusted_pid))
            .unwrap()
            .name()
            .to_string_lossy()
            .into_owned();

        let mut cfg = DefenseConfig::default();
        cfg.trusted_processes.push(proc_name);
        let mut trusted_engine = DefenseEngine::new(cfg);

        let trusted_record = trusted_engine.handle_alert_with_pids(&alert, &[trusted_pid]);
        assert!(matches!(
            trusted_record.action,
            IncidentAction::WarnedTrustedProcess { pid, .. } if pid == trusted_pid
        ));

        // Clean up the trusted dummy child
        let _ = trusted_child.kill();
        let _ = trusted_child.wait();
    }

    #[tokio::test]
    async fn realtime_watcher_dispatches_alert_on_canary_modification() {
        let dir = tempdir().unwrap();
        let mgr = Arc::new(RwLock::new(DecoyManager::new()));
        let target = {
            let mut guard = mgr.write().unwrap();
            let decoys = guard
                .deploy_in_dir(dir.path(), &HideStrategy::HiddenSystem)
                .unwrap();
            decoys[0].clone()
        };

        let mut watcher =
            CanaryWatcher::start(&[dir.path().to_path_buf()], Arc::clone(&mgr)).unwrap();

        // Give the OS file watcher a brief moment to register
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Simulate encryption of the decoy file
        decoy::clear_hidden_system_attributes(&target.path).unwrap();
        fs::write(&target.path, pseudo_random_bytes(4096)).unwrap();

        let alert = tokio::time::timeout(Duration::from_secs(5), watcher.next_alert())
            .await
            .expect("Timed out waiting for canary alert")
            .expect("Watcher channel closed unexpectedly");

        assert_eq!(alert.decoy.file_type, target.file_type);

        let analysis = analyze_canary_alert(&alert, DEFAULT_ENTROPY_THRESHOLD);
        assert!(analysis.is_suspicious);
        assert!(analysis.entropy.unwrap() > DEFAULT_ENTROPY_THRESHOLD);
    }

    #[test]
    fn background_shield_streams_incidents_and_cleans_up() {
        let dir = tempdir().unwrap();
        let mut shield = CanaryShield::new(DefenseConfig {
            enforce_termination: false,
            ..DefenseConfig::default()
        });
        let decoys = shield
            .deploy_in_dirs(&[dir.path().to_path_buf()], &HideStrategy::HiddenSystem)
            .unwrap();
        let mut handle = shield.spawn_background().unwrap();
        assert!(handle.is_running());
        std::thread::sleep(Duration::from_millis(150));

        let target = &decoys[0];
        decoy::clear_hidden_system_attributes(&target.path).unwrap();
        fs::write(&target.path, pseudo_random_bytes(4096)).unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut suspicious = None;
        while suspicious.is_none() && std::time::Instant::now() < deadline {
            suspicious = handle
                .drain_incidents()
                .into_iter()
                .find(|r| r.analysis.is_suspicious);
            std::thread::sleep(Duration::from_millis(50));
        }
        let record = suspicious.expect("expected a suspicious incident");
        assert_eq!(
            decoy::normalize_path(&record.path),
            decoy::normalize_path(&target.path)
        );

        handle.stop().unwrap();
        assert!(!handle.is_running());
        for d in &decoys {
            assert!(!d.path.exists(), "decoy {} not cleaned up", d.path.display());
        }
    }
}
