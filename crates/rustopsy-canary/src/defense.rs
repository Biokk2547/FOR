//! Entropy analysis, magic-byte verification, process attribution, and zero-trust termination.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use sysinfo::{Pid, ProcessesToUpdate, System};
use tracing::{error, info, warn};

use crate::watcher::{CanaryAlert, CanaryEventKind};

/// Default Shannon entropy threshold (bits per byte) above which a file
/// modification is flagged as likely encrypted.
pub const DEFAULT_ENTROPY_THRESHOLD: f64 = 7.5;

/// Default list of trusted Windows system shells / OS processes that trigger
/// a graceful warning instead of termination.
pub const DEFAULT_TRUSTED_PROCESSES: &[&str] = &[
    "explorer.exe",
    "svchost.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "msmpeng.exe",
    "system",
    "dwm.exe",
    "csrss.exe",
    "lsass.exe",
    "services.exe",
    "wininit.exe",
    "smss.exe",
    "rustopsy-core.exe",
];

/// Configuration for the Canary Shield defense engine.
#[derive(Debug, Clone)]
pub struct DefenseConfig {
    /// Shannon entropy threshold (default: `7.5`).
    pub entropy_threshold: f64,
    /// Case-insensitive process names considered trusted (Human / OS shell filter).
    pub trusted_processes: Vec<String>,
    /// When `false`, logs termination decisions without actually calling `kill()` (dry-run mode).
    pub enforce_termination: bool,
}

impl Default for DefenseConfig {
    fn default() -> Self {
        Self {
            entropy_threshold: DEFAULT_ENTROPY_THRESHOLD,
            trusted_processes: DEFAULT_TRUSTED_PROCESSES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            enforce_termination: true,
        }
    }
}

/// Reason a canary alert was classified as suspicious or benign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreatReason {
    EntropySpike,
    MagicBytesOverwritten,
    EntropyAndMagicCorrupted,
    CanaryDeletedOrRenamed,
    BenignModification,
}

/// Result of analyzing a modified canary file's content.
#[derive(Debug, Clone)]
pub struct ContentAnalysis {
    pub entropy: Option<f64>,
    pub magic_valid: Option<bool>,
    pub is_suspicious: bool,
    pub reason: ThreatReason,
}

/// Action taken by the defense engine in response to a canary alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncidentAction {
    IgnoredBenign,
    WarnedTrustedProcess {
        pid: u32,
        process_name: String,
    },
    TerminatedMaliciousProcess {
        pid: u32,
        process_name: String,
        killed: bool,
    },
    AlertOnlyNoPid,
}

/// Recorded security incident for auditability and UI/CLI reporting.
#[derive(Debug, Clone)]
pub struct IncidentRecord {
    pub timestamp: SystemTime,
    pub path: PathBuf,
    pub event_kind: CanaryEventKind,
    pub analysis: ContentAnalysis,
    pub action: IncidentAction,
    /// Remote TCP connections of the attributed process at detection time.
    pub network: Vec<crate::network::Connection>,
}

/// Calculates the Shannon entropy of `data` in bits per byte (`0.0..=8.0`).
///
/// Encrypted or compressed data typically approaches `7.5..=8.0`, whereas
/// structured documents (DOCX/XLSX/PDF/plain text) are noticeably lower.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }

    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Analyzes the canary file referenced by `alert` for entropy spikes and
/// magic-byte corruption.
pub fn analyze_canary_alert(alert: &CanaryAlert, entropy_threshold: f64) -> ContentAnalysis {
    if matches!(
        alert.kind,
        CanaryEventKind::Deleted | CanaryEventKind::Renamed
    ) && !alert.path.exists()
    {
        return ContentAnalysis {
            entropy: None,
            magic_valid: None,
            is_suspicious: true,
            reason: ThreatReason::CanaryDeletedOrRenamed,
        };
    }

    let Ok(bytes) = fs::read(&alert.path) else {
        return ContentAnalysis {
            entropy: None,
            magic_valid: None,
            is_suspicious: true,
            reason: ThreatReason::CanaryDeletedOrRenamed,
        };
    };

    let entropy = shannon_entropy(&bytes);
    let magic_valid = alert.decoy.file_type.has_valid_magic(&bytes);
    let entropy_spiked = entropy > entropy_threshold;

    let reason = match (entropy_spiked, magic_valid) {
        (true, false) => ThreatReason::EntropyAndMagicCorrupted,
        (true, true) => ThreatReason::EntropySpike,
        (false, false) => ThreatReason::MagicBytesOverwritten,
        (false, true) => ThreatReason::BenignModification,
    };

    ContentAnalysis {
        entropy: Some(entropy),
        magic_valid: Some(magic_valid),
        is_suspicious: entropy_spiked || !magic_valid,
        reason,
    }
}

/// Evaluates canary alerts, attributes modifying processes, applies the
/// Human vs. Machine filter, and terminates untrusted malicious processes.
pub struct DefenseEngine {
    config: DefenseConfig,
    system: System,
    incidents: Vec<IncidentRecord>,
}

impl DefenseEngine {
    pub fn new(config: DefenseConfig) -> Self {
        let mut system = System::new();
        system.refresh_processes(ProcessesToUpdate::All, true);
        Self {
            config,
            system,
            incidents: Vec::new(),
        }
    }

    /// Returns all recorded incidents.
    pub fn incidents(&self) -> &[IncidentRecord] {
        &self.incidents
    }

    /// Returns the active defense configuration.
    pub fn config(&self) -> &DefenseConfig {
        &self.config
    }

    /// Checks whether `process_name` matches the trusted Human/OS allowlist.
    pub fn is_trusted_process(&self, process_name: &str) -> bool {
        let lower = process_name.to_ascii_lowercase();
        self.config
            .trusted_processes
            .iter()
            .any(|trusted| trusted.eq_ignore_ascii_case(&lower))
    }

    /// Processes a [`CanaryAlert`] using OS-level handle attribution to locate
    /// the responsible PID(s).
    pub fn handle_alert(&mut self, alert: &CanaryAlert) -> IncidentRecord {
        let pids = identify_pids_holding_file(&alert.path);
        self.handle_alert_with_pids(alert, &pids)
    }

    /// Processes a [`CanaryAlert`] with an explicit list of candidate PIDs
    /// (useful both for external attribution sources and deterministic testing).
    pub fn handle_alert_with_pids(
        &mut self,
        alert: &CanaryAlert,
        candidate_pids: &[u32],
    ) -> IncidentRecord {
        let analysis = analyze_canary_alert(alert, self.config.entropy_threshold);

        if !analysis.is_suspicious {
            let record = IncidentRecord {
                timestamp: SystemTime::now(),
                path: alert.path.clone(),
                event_kind: alert.kind,
                analysis,
                action: IncidentAction::IgnoredBenign,
                network: Vec::new(),
            };
            self.incidents.push(record.clone());
            return record;
        }

        self.system.refresh_processes(ProcessesToUpdate::All, true);
        let self_pid = std::process::id();

        let mut chosen_action = IncidentAction::AlertOnlyNoPid;
        let mut network = Vec::new();

        for &pid_u32 in candidate_pids {
            // Never target idle (0), Windows System (4), or ourselves.
            if pid_u32 == 0 || pid_u32 == 4 || pid_u32 == self_pid {
                continue;
            }

            let pid = Pid::from_u32(pid_u32);
            let Some(process) = self.system.process(pid) else {
                continue;
            };

            let process_name = process.name().to_string_lossy().into_owned();

            if self.is_trusted_process(&process_name) {
                warn!(
                    pid = pid_u32,
                    process = %process_name,
                    path = %alert.path.display(),
                    reason = ?analysis.reason,
                    "Canary touched by trusted process; issuing graceful warning instead of termination"
                );
                chosen_action = IncidentAction::WarnedTrustedProcess {
                    pid: pid_u32,
                    process_name,
                };
                break;
            }

            // Record where the process was talking to *before* killing it:
            // this is where a ransomware sample would send its key.
            network = crate::network::connections_of(pid_u32);

            let killed = if self.config.enforce_termination {
                process.kill()
            } else {
                false
            };

            error!(
                pid = pid_u32,
                process = %process_name,
                path = %alert.path.display(),
                entropy = ?analysis.entropy,
                reason = ?analysis.reason,
                killed = killed,
                "RANSOMWARE TRIPWIRE TRIGGERED: Untrusted process terminated"
            );

            chosen_action = IncidentAction::TerminatedMaliciousProcess {
                pid: pid_u32,
                process_name,
                killed,
            };
            break;
        }

        if matches!(chosen_action, IncidentAction::AlertOnlyNoPid) {
            info!(
                path = %alert.path.display(),
                entropy = ?analysis.entropy,
                reason = ?analysis.reason,
                "Suspicious canary modification detected, but no active process handle was attributed"
            );
        }

        let record = IncidentRecord {
            timestamp: SystemTime::now(),
            path: alert.path.clone(),
            event_kind: alert.kind,
            analysis,
            action: chosen_action,
            network,
        };
        self.incidents.push(record.clone());
        record
    }
}

/// Identifies PIDs currently holding an open handle to `path` using the Windows
/// Restart Manager API (`rstrtmgr.dll`). Returns an empty vector on non-Windows
/// platforms or if no process currently holds the file open.
#[cfg(windows)]
pub fn identify_pids_holding_file(path: &Path) -> Vec<u32> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
    use windows_sys::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
        RM_PROCESS_INFO,
    };

    struct SessionGuard(u32);
    impl Drop for SessionGuard {
        fn drop(&mut self) {
            unsafe {
                RmEndSession(self.0);
            }
        }
    }

    let mut session_handle: u32 = 0;
    let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];

    let start_res = unsafe { RmStartSession(&mut session_handle, 0, session_key.as_mut_ptr()) };
    if start_res != 0 {
        return Vec::new();
    }
    let _guard = SessionGuard(session_handle);

    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let resources = [wide_path.as_ptr()];

    let reg_res = unsafe {
        RmRegisterResources(
            session_handle,
            1,
            resources.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        )
    };
    if reg_res != 0 {
        return Vec::new();
    }

    let mut needed: u32 = 0;
    let mut count: u32 = 0;
    let mut reboot_reasons: u32 = 0;

    let first_res = unsafe {
        RmGetList(
            session_handle,
            &mut needed,
            &mut count,
            std::ptr::null_mut(),
            &mut reboot_reasons,
        )
    };

    if first_res != ERROR_MORE_DATA || needed == 0 {
        return Vec::new();
    }

    let mut infos: Vec<RM_PROCESS_INFO> = vec![unsafe { std::mem::zeroed() }; needed as usize];
    count = needed;

    let second_res = unsafe {
        RmGetList(
            session_handle,
            &mut needed,
            &mut count,
            infos.as_mut_ptr(),
            &mut reboot_reasons,
        )
    };

    if second_res != 0 {
        return Vec::new();
    }

    infos
        .into_iter()
        .take(count as usize)
        .map(|info| info.Process.dwProcessId)
        .collect()
}

#[cfg(not(windows))]
pub fn identify_pids_holding_file(_path: &Path) -> Vec<u32> {
    Vec::new()
}
