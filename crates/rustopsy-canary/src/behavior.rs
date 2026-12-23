//! Behaviour-based detection over whole folders (not just decoys):
//! mass file modification, extension changes, and ransom-note drops.
//!
//! The engine is pure (time is passed in) so it can be tested
//! deterministically; [`BehaviorWatcher`] feeds it from `notify`.
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use notify::event::{ModifyKind, RenameMode};
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};

use crate::defense::{identify_pids_holding_file, shannon_entropy};
use crate::CanaryError;

/// Extensions of user data ransomware typically targets.
pub const USER_DATA_EXTENSIONS: &[&str] = &[
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "txt", "rtf", "odt", "ods", "csv",
    "jpg", "jpeg", "png", "gif", "bmp", "psd", "mp4", "mov", "zip", "rar", "7z",
    "sql", "mdb", "accdb", "db", "bak", "pst", "dwg", "vmdk", "vhdx",
];
const NOTE_WORDS: &[&str] = &["readme", "read_me", "decrypt", "restore", "recover", "how_to", "how-to", "howto", "instruction", "ransom", "unlock", "_help_", "help_"];
const NOTE_EXTENSIONS: &[&str] = &["txt", "html", "htm", "hta", "rtf", "url"];

#[derive(Debug, Clone)]
pub struct BehaviorConfig {
    pub window: Duration,
    /// Distinct files changed within `window` that count as a burst.
    pub mass_modify_threshold: usize,
    /// Extension changes within `window`.
    pub extension_change_threshold: usize,
    /// Distinct folders receiving a ransom-note-like file within `window`.
    pub note_folder_threshold: usize,
    /// High-entropy writes (likely encrypted content) within `window`.
    pub high_entropy_threshold: usize,
    pub entropy_threshold: f64,
    /// Minimum time between two alerts of the same kind.
    pub cooldown: Duration,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(10),
            mass_modify_threshold: 50,
            extension_change_threshold: 10,
            note_folder_threshold: 3,
            high_entropy_threshold: 10,
            entropy_threshold: 7.5,
            cooldown: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum FsActivity {
    Modified { path: PathBuf, entropy: Option<f64> },
    Created { path: PathBuf, entropy: Option<f64> },
    Renamed { from: PathBuf, to: PathBuf },
    Removed { path: PathBuf },
}

#[derive(Debug, Clone, PartialEq)]
pub enum BehaviorKind {
    MassModification { files: usize },
    ExtensionChanges { count: usize, examples: Vec<String> },
    RansomNotes { folders: usize, examples: Vec<String> },
    HighEntropyWrites { count: usize },
}

impl BehaviorKind {
    pub fn describe(&self) -> String {
        match self {
            Self::MassModification { files } => format!("แก้ไขไฟล์จำนวนมากผิดปกติ: {files} ไฟล์ในช่วงเวลาสั้นๆ"),
            Self::ExtensionChanges { count, examples } => format!("เปลี่ยนนามสกุลไฟล์ {count} ไฟล์ เช่น {}", examples.join(", ")),
            Self::RansomNotes { folders, examples } => format!("พบไฟล์คล้ายจดหมายเรียกค่าไถ่ใน {folders} โฟลเดอร์: {}", examples.join(", ")),
            Self::HighEntropyWrites { count } => format!("เขียนข้อมูลที่ดูเหมือนถูกเข้ารหัส {count} ไฟล์"),
        }
    }
    fn slot(&self) -> usize {
        match self { Self::MassModification { .. } => 0, Self::ExtensionChanges { .. } => 1, Self::RansomNotes { .. } => 2, Self::HighEntropyWrites { .. } => 3 }
    }
}

#[derive(Debug, Clone)]
pub struct BehaviorAlert {
    pub timestamp: SystemTime,
    pub kind: BehaviorKind,
    /// Recently touched paths (used for process attribution).
    pub sample_paths: Vec<PathBuf>,
    /// `(pid, process name)` of processes holding one of the sample files open.
    pub suspected_processes: Vec<(u32, String)>,
}

pub struct BehaviorEngine {
    cfg: BehaviorConfig,
    touched: VecDeque<(Instant, PathBuf)>,
    ext_changes: VecDeque<(Instant, String)>,
    notes: VecDeque<(Instant, PathBuf)>,
    high_entropy: VecDeque<(Instant, PathBuf)>,
    last_alert: [Option<Instant>; 4],
}

impl BehaviorEngine {
    pub fn new(cfg: BehaviorConfig) -> Self {
        Self { cfg, touched: VecDeque::new(), ext_changes: VecDeque::new(), notes: VecDeque::new(), high_entropy: VecDeque::new(), last_alert: [None; 4] }
    }

    pub fn config(&self) -> &BehaviorConfig { &self.cfg }

    pub fn observe(&mut self, act: FsActivity, now: Instant) -> Vec<BehaviorAlert> {
        match &act {
            FsActivity::Modified { path, entropy } | FsActivity::Created { path, entropy } => {
                self.touched.push_back((now, path.clone()));
                if entropy.is_some_and(|e| e >= self.cfg.entropy_threshold) { self.high_entropy.push_back((now, path.clone())); }
                if matches!(act, FsActivity::Created { .. }) {
                    if is_ransom_note(path) { self.notes.push_back((now, path.clone())); }
                    if let Some(ex) = appended_extension(path) { self.ext_changes.push_back((now, ex)); }
                }
            }
            FsActivity::Renamed { from, to } => {
                self.touched.push_back((now, to.clone()));
                if let Some(ex) = extension_change(from, to) { self.ext_changes.push_back((now, ex)); }
                if is_ransom_note(to) { self.notes.push_back((now, to.clone())); }
            }
            FsActivity::Removed { .. } => {}
        }
        self.expire(now);
        self.evaluate(now)
    }

    fn expire(&mut self, now: Instant) {
        let w = self.cfg.window;
        let old = |t: &Instant| now.duration_since(*t) > w;
        while self.touched.front().is_some_and(|x| old(&x.0)) { self.touched.pop_front(); }
        while self.ext_changes.front().is_some_and(|x| old(&x.0)) { self.ext_changes.pop_front(); }
        while self.notes.front().is_some_and(|x| old(&x.0)) { self.notes.pop_front(); }
        while self.high_entropy.front().is_some_and(|x| old(&x.0)) { self.high_entropy.pop_front(); }
    }

    fn evaluate(&mut self, now: Instant) -> Vec<BehaviorAlert> {
        let mut found = vec![];
        let distinct: HashSet<&PathBuf> = self.touched.iter().map(|x| &x.1).collect();
        if distinct.len() >= self.cfg.mass_modify_threshold {
            found.push(BehaviorKind::MassModification { files: distinct.len() });
        }
        if self.ext_changes.len() >= self.cfg.extension_change_threshold {
            let mut ex: Vec<String> = self.ext_changes.iter().map(|x| x.1.clone()).collect();
            ex.dedup();
            ex.truncate(3);
            found.push(BehaviorKind::ExtensionChanges { count: self.ext_changes.len(), examples: ex });
        }
        let folders: HashSet<&Path> = self.notes.iter().filter_map(|x| x.1.parent()).collect();
        if folders.len() >= self.cfg.note_folder_threshold {
            let mut names: Vec<String> = self.notes.iter().filter_map(|x| x.1.file_name().map(|n| n.to_string_lossy().into_owned())).collect();
            names.sort();
            names.dedup();
            names.truncate(3);
            found.push(BehaviorKind::RansomNotes { folders: folders.len(), examples: names });
        }
        let he: HashSet<&PathBuf> = self.high_entropy.iter().map(|x| &x.1).collect();
        if he.len() >= self.cfg.high_entropy_threshold {
            found.push(BehaviorKind::HighEntropyWrites { count: he.len() });
        }
        let sample: Vec<PathBuf> = self.touched.iter().rev().take(5).map(|x| x.1.clone()).collect();
        found
            .into_iter()
            .filter(|k| {
                let slot = k.slot();
                let ok = self.last_alert[slot].is_none_or(|t| now.duration_since(t) >= self.cfg.cooldown);
                if ok { self.last_alert[slot] = Some(now); }
                ok
            })
            .map(|kind| BehaviorAlert { timestamp: SystemTime::now(), kind, sample_paths: sample.clone(), suspected_processes: vec![] })
            .collect()
    }
}

fn ext_of(p: &Path) -> Option<String> { p.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()) }
fn is_user_ext(e: &str) -> bool { USER_DATA_EXTENSIONS.contains(&e) }

/// `report.docx` -> `report.docx.locked` or `report.locked`.
fn extension_change(from: &Path, to: &Path) -> Option<String> {
    let (f, t) = (ext_of(from)?, ext_of(to).unwrap_or_default());
    (is_user_ext(&f) && f != t && !is_user_ext(&t)).then(|| format!(".{f} → .{t}"))
}

/// A created file named like `photo.jpg.enc` (encrypted copy written beside the original).
fn appended_extension(p: &Path) -> Option<String> {
    let outer = ext_of(p)?;
    let inner = ext_of(Path::new(p.file_stem()?))?;
    (is_user_ext(&inner) && !is_user_ext(&outer) && !matches!(outer.as_str(), "tmp" | "part" | "crdownload" | "download" | "lnk" | "bak~"))
        .then(|| format!(".{inner} → .{inner}.{outer}"))
}

pub fn is_ransom_note(p: &Path) -> bool {
    let Some(name) = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()) else { return false };
    ext_of(p).is_some_and(|e| NOTE_EXTENSIONS.contains(&e.as_str())) && NOTE_WORDS.iter().any(|w| name.contains(w))
}

/// Watches folders with `notify` and feeds a [`BehaviorEngine`]; alerts are
/// delivered over a channel. Dropping the watcher stops monitoring.
pub struct BehaviorWatcher {
    _watcher: RecommendedWatcher,
    rx: mpsc::Receiver<BehaviorAlert>,
}

impl BehaviorWatcher {
    pub fn start(dirs: &[PathBuf], cfg: BehaviorConfig, ignore: Vec<PathBuf>) -> Result<Self, CanaryError> {
        let (tx, rx) = mpsc::channel();
        let mut engine = BehaviorEngine::new(cfg);
        let mut pending_from: Option<PathBuf> = None;
        let ignore: Vec<PathBuf> = ignore.iter().map(|p| crate::decoy::normalize_path(p)).collect();
        let mut watcher = RecommendedWatcher::new(
            move |res: notify::Result<Event>| {
                let Ok(ev) = res else { return };
                let now = Instant::now();
                let skip = |p: &Path| { let n = crate::decoy::normalize_path(p); ignore.iter().any(|i| n.starts_with(i)) };
                let acts: Vec<FsActivity> = match ev.kind {
                    EventKind::Modify(ModifyKind::Name(RenameMode::Both)) if ev.paths.len() == 2 => {
                        vec![FsActivity::Renamed { from: ev.paths[0].clone(), to: ev.paths[1].clone() }]
                    }
                    EventKind::Modify(ModifyKind::Name(RenameMode::From)) => { pending_from = ev.paths.first().cloned(); vec![] }
                    EventKind::Modify(ModifyKind::Name(RenameMode::To)) => match (pending_from.take(), ev.paths.first()) {
                        (Some(from), Some(to)) => vec![FsActivity::Renamed { from, to: to.clone() }],
                        _ => vec![],
                    },
                    EventKind::Create(_) => ev.paths.iter().map(|p| FsActivity::Created { path: p.clone(), entropy: sample_entropy(p) }).collect(),
                    EventKind::Modify(_) => ev.paths.iter().map(|p| FsActivity::Modified { path: p.clone(), entropy: sample_entropy(p) }).collect(),
                    EventKind::Remove(_) => ev.paths.iter().map(|p| FsActivity::Removed { path: p.clone() }).collect(),
                    _ => vec![],
                };
                for act in acts {
                    let p = match &act { FsActivity::Renamed { to, .. } => to, FsActivity::Modified { path, .. } | FsActivity::Created { path, .. } | FsActivity::Removed { path } => path };
                    if skip(p) { continue; }
                    for mut alert in engine.observe(act, now) {
                        alert.suspected_processes = attribute(&alert.sample_paths);
                        let _ = tx.send(alert);
                    }
                }
            },
            Config::default(),
        )?;
        for d in dirs {
            if d.is_dir() { watcher.watch(d, RecursiveMode::Recursive)?; }
        }
        Ok(Self { _watcher: watcher, rx })
    }

    pub fn drain(&self) -> Vec<BehaviorAlert> { self.rx.try_iter().collect() }
}

/// Entropy of the first 64 KiB of a regular file (cheap enough for event bursts).
fn sample_entropy(p: &Path) -> Option<f64> {
    use std::io::Read;
    let mut f = std::fs::File::open(p).ok()?;
    if !f.metadata().ok()?.is_file() { return None; }
    let mut buf = vec![0u8; 64 * 1024];
    let n = f.read(&mut buf).ok()?;
    (n >= 512).then(|| shannon_entropy(&buf[..n]))
}

fn attribute(paths: &[PathBuf]) -> Vec<(u32, String)> {
    let me = std::process::id();
    let mut pids: Vec<u32> = paths.iter().flat_map(|p| identify_pids_holding_file(p)).filter(|&p| p != me && p > 4).collect();
    pids.sort_unstable();
    pids.dedup();
    if pids.is_empty() { return vec![]; }
    let mut sys = sysinfo::System::new();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    pids.into_iter().map(|pid| {
        let name = sys.process(sysinfo::Pid::from_u32(pid)).map(|p| p.name().to_string_lossy().into_owned()).unwrap_or_else(|| "?".into());
        (pid, name)
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> BehaviorConfig {
        BehaviorConfig { mass_modify_threshold: 20, extension_change_threshold: 5, note_folder_threshold: 3, high_entropy_threshold: 5, ..Default::default() }
    }

    #[test]
    fn mass_modification_and_high_entropy() {
        let mut e = BehaviorEngine::new(cfg());
        let t0 = Instant::now();
        let mut alerts = vec![];
        for i in 0..25 {
            alerts.extend(e.observe(FsActivity::Modified { path: format!("C:/d/f{i}.docx").into(), entropy: Some(7.9) }, t0 + Duration::from_millis(i * 50)));
        }
        let kinds: Vec<_> = alerts.iter().map(|a| a.kind.slot()).collect();
        assert_eq!(kinds, vec![3, 0], "{alerts:?}"); // high-entropy fires first (5), then mass (20); each only once (cooldown)
        assert!(matches!(alerts[1].kind, BehaviorKind::MassModification { files: 20 }));
    }

    #[test]
    fn slow_activity_does_not_alert() {
        let mut e = BehaviorEngine::new(cfg());
        let t0 = Instant::now();
        for i in 0..100 {
            let a = e.observe(FsActivity::Modified { path: format!("C:/d/f{i}.docx").into(), entropy: None }, t0 + Duration::from_secs(i));
            assert!(a.is_empty());
        }
    }

    #[test]
    fn extension_changes_via_rename_and_appended_copies() {
        let mut e = BehaviorEngine::new(cfg());
        let t0 = Instant::now();
        let mut alerts = vec![];
        for i in 0..3 {
            alerts.extend(e.observe(FsActivity::Renamed { from: format!("C:/d/a{i}.xlsx").into(), to: format!("C:/d/a{i}.xlsx.locked").into() }, t0));
        }
        for i in 0..2 {
            alerts.extend(e.observe(FsActivity::Created { path: format!("C:/d/p{i}.jpg.enc").into(), entropy: None }, t0));
        }
        assert_eq!(alerts.len(), 1);
        match &alerts[0].kind {
            BehaviorKind::ExtensionChanges { count, examples } => { assert_eq!(*count, 5); assert!(examples[0].contains(".xlsx")); }
            k => panic!("{k:?}"),
        }
        // Normal renames don't count.
        assert!(extension_change(Path::new("a.docx"), Path::new("b.docx")).is_none());
        assert!(extension_change(Path::new("a.docx"), Path::new("a.pdf")).is_none());
        assert!(appended_extension(Path::new("setup.zip.part")).is_none());
    }

    #[test]
    fn ransom_notes_in_multiple_folders() {
        assert!(is_ransom_note(Path::new("C:/x/README_TO_DECRYPT.txt")));
        assert!(is_ransom_note(Path::new("C:/x/HOW-TO-RESTORE-FILES.html")));
        assert!(!is_ransom_note(Path::new("C:/x/readme.md")));
        assert!(!is_ransom_note(Path::new("C:/x/notes.txt")));
        let mut e = BehaviorEngine::new(cfg());
        let t0 = Instant::now();
        let mut alerts = vec![];
        for d in ["a", "b", "a", "c"] {
            alerts.extend(e.observe(FsActivity::Created { path: format!("C:/{d}/README_DECRYPT.txt").into(), entropy: None }, t0));
        }
        assert_eq!(alerts.len(), 1);
        assert!(matches!(&alerts[0].kind, BehaviorKind::RansomNotes { folders: 3, .. }));
    }

    #[test]
    fn watcher_detects_real_extension_change_burst() {
        let dir = tempfile::tempdir().unwrap();
        let w = BehaviorWatcher::start(&[dir.path().to_path_buf()], cfg(), vec![]).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        for i in 0..8 {
            let p = dir.path().join(format!("doc{i}.docx"));
            std::fs::write(&p, b"hello world").unwrap();
            std::fs::rename(&p, dir.path().join(format!("doc{i}.docx.locked"))).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut got = vec![];
        while Instant::now() < deadline && !got.iter().any(|a: &BehaviorAlert| matches!(a.kind, BehaviorKind::ExtensionChanges { .. })) {
            got.extend(w.drain());
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(got.iter().any(|a| matches!(a.kind, BehaviorKind::ExtensionChanges { .. })), "{got:?}");
    }
}
