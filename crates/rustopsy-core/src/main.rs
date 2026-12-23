// Release builds are a GUI app: don't open a console window.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod idr;
mod report;
mod tabs;

use eframe::egui;
use report::{fmt_action, human_size, render_html, stamp, CarvedEntry, CaseInfo, HashRecord, Integrity, ReportData};
use rustopsy_canary::decoy::{default_high_value_dirs, DecoyFile, HideStrategy};
use rustopsy_canary::behavior::{BehaviorAlert, BehaviorConfig, BehaviorWatcher};
use rustopsy_canary::defense::{DefenseConfig, IncidentAction, IncidentRecord, DEFAULT_ENTROPY_THRESHOLD};
use rustopsy_canary::{CanaryHandle, CanaryShield};
use rustopsy_io::{carve_unallocated, hash_file, parse_partitions, scan_memory_iocs, sha256_hex, CarveConfig, DiskImage, EvidenceHashes, MemoryFinding, Partition, PartitionTable, YaraMatch};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::{fs, io, path::{Path, PathBuf}, time::{Duration, SystemTime, UNIX_EPOCH}};

#[derive(PartialEq)]
enum Tab { Overview, Carving, Memory, Threat, Identify, Network, Report, Canary }

/// Evidence image kept memory-mapped (read-only) so multi-GB images are not
/// copied into RAM on every action.
struct OpenImage { path: PathBuf, image: DiskImage }

#[derive(Clone, Copy, PartialEq)]
enum HashPurpose { Acquire, Verify }

/// Background hashing job with progress and cancellation.
struct HashJob {
    path: PathBuf,
    purpose: HashPurpose,
    total: u64,
    done: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    rx: mpsc::Receiver<io::Result<EvidenceHashes>>,
}

impl HashJob {
    fn start(path: PathBuf, total: u64, purpose: HashPurpose) -> Self {
        let done = Arc::new(AtomicU64::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let (p, d, c) = (path.clone(), Arc::clone(&done), Arc::clone(&cancel));
        std::thread::spawn(move || {
            let r = hash_file(&p, |n| { d.store(n, Ordering::Relaxed); !c.load(Ordering::Relaxed) });
            let _ = tx.send(r);
        });
        Self { path, purpose, total, done, cancel, rx }
    }
    fn fraction(&self) -> f32 {
        if self.total == 0 { 1.0 } else { self.done.load(Ordering::Relaxed) as f32 / self.total as f32 }
    }
}

struct CanaryUi {
    dirs: String,
    use_subdir: bool,
    enforce: bool,
    threshold: f64,
    handle: Option<CanaryHandle>,
    decoys: Vec<DecoyFile>,
    incidents: Vec<IncidentRecord>,
    behavior_enabled: bool,
    behavior: Option<BehaviorWatcher>,
    behavior_alerts: Vec<BehaviorAlert>,
}

impl Default for CanaryUi {
    fn default() -> Self {
        Self { dirs: String::new(), use_subdir: false, enforce: false, threshold: DEFAULT_ENTROPY_THRESHOLD, handle: None, decoys: vec![], incidents: vec![], behavior_enabled: true, behavior: None, behavior_alerts: vec![] }
    }
}

impl CanaryUi {
    /// PIDs implicated by decoy incidents or behaviour alerts (highlighted in the network monitor).
    fn suspect_pids(&self) -> Vec<u32> {
        let from_incidents = self.incidents.iter().filter_map(|r| match &r.action {
            IncidentAction::TerminatedMaliciousProcess { pid, .. } | IncidentAction::WarnedTrustedProcess { pid, .. } => Some(*pid),
            _ => None,
        });
        let from_behavior = self.behavior_alerts.iter().flat_map(|a| a.suspected_processes.iter().map(|(p, _)| *p));
        from_incidents.chain(from_behavior).collect()
    }
}

/// Everything derived from one evidence file. Reset whenever a different file
/// is opened so a report never mixes results from two pieces of evidence.
#[derive(Default)]
struct EvidenceResults {
    acquisition: Option<HashRecord>,
    verification: Option<HashRecord>,
    partitions: Option<(PartitionTable, Vec<Partition>)>,
    carved: Vec<CarvedEntry>,
    carve_range: Option<(u64, u64)>,
    findings: Vec<MemoryFinding>,
    memory_scanned: bool,
    yara: Option<Vec<YaraMatch>>,
}

struct RustopsyApp {
    path: String,
    status: String,
    tab: Tab,
    offset: String,
    length: String,
    custom_terms: String,
    image: Option<OpenImage>,
    results: EvidenceResults,
    hash_job: Option<HashJob>,
    case: CaseInfo,
    last_report: Option<PathBuf>,
    canary: CanaryUi,
    threat: tabs::ThreatUi,
    network: tabs::NetworkUi,
    idr: idr::IdrUi,
}

impl Default for RustopsyApp {
    fn default() -> Self {
        Self {
            path: String::new(),
            status: "พร้อมวิเคราะห์หลักฐานแบบอ่านอย่างเดียว".into(),
            tab: Tab::Overview,
            offset: "0".into(),
            length: String::new(),
            custom_terms: String::new(),
            image: None,
            results: EvidenceResults::default(),
            hash_job: None,
            case: CaseInfo::default(),
            last_report: None,
            canary: CanaryUi::default(),
            threat: tabs::ThreatUi::default(),
            network: tabs::NetworkUi::default(),
            idr: idr::IdrUi::default(),
        }
    }
}

impl RustopsyApp {
    /// Opens (or reuses) the memory-mapped image for the path in the text box.
    fn ensure_image(&mut self) -> Option<&DiskImage> {
        let p = PathBuf::from(self.path.trim());
        if self.image.as_ref().map(|i| &i.path) != Some(&p) {
            self.image = None;
            self.results = EvidenceResults::default();
            if let Some(job) = self.hash_job.take() { job.cancel.store(true, Ordering::Relaxed); }
            match DiskImage::open(&p) {
                Ok(image) => {
                    self.status = format!("เปิด {} ({}, อ่านอย่างเดียว) — แนะนำให้คำนวณ hash ก่อนวิเคราะห์", p.display(), human_size(image.len()));
                    self.length = image.len().to_string();
                    self.image = Some(OpenImage { path: p, image });
                }
                Err(e) => { self.status = format!("เปิดไฟล์ไม่ได้: {e}"); return None; }
            }
        }
        self.image.as_ref().map(|i| &i.image)
    }

    fn start_hash(&mut self, purpose: HashPurpose) {
        if self.hash_job.is_some() { return; }
        let Some(img) = self.ensure_image() else { return };
        let total = img.len();
        let path = self.image.as_ref().map(|i| i.path.clone()).unwrap_or_default();
        self.hash_job = Some(HashJob::start(path, total, purpose));
        self.status = "กำลังคำนวณ hash...".into();
    }

    fn poll_hash_job(&mut self) {
        let Some(job) = &self.hash_job else { return };
        let Ok(result) = job.rx.try_recv() else { return };
        let job = self.hash_job.take().expect("job present");
        // Ignore results for a file that is no longer the open evidence.
        if self.image.as_ref().map(|i| &i.path) != Some(&job.path) { return; }
        match result {
            Ok(hashes) => {
                let rec = HashRecord { hashes, at: SystemTime::now() };
                match job.purpose {
                    HashPurpose::Acquire => {
                        self.status = format!("SHA-256: {}", rec.hashes.sha256);
                        self.results.acquisition = Some(rec);
                        self.results.verification = None;
                    }
                    HashPurpose::Verify => {
                        let same = self.results.acquisition.as_ref().is_some_and(|a| a.hashes == rec.hashes);
                        self.status = if same { "✔ ตรวจซ้ำแล้ว hash ตรงกัน — หลักฐานไม่ถูกเปลี่ยนแปลง".into() } else { "✘ hash ไม่ตรงกับครั้งแรก — หลักฐานอาจถูกเปลี่ยนแปลง!".into() };
                        self.results.verification = Some(rec);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => self.status = "ยกเลิกการคำนวณ hash".into(),
            Err(e) => self.status = format!("คำนวณ hash ไม่สำเร็จ: {e}"),
        }
    }

    fn analyze_partitions(&mut self) {
        let Some(img) = self.ensure_image() else { return };
        match parse_partitions(img.as_slice(), 512) {
            Ok(r) => { self.status = format!("พบ {} partitions", r.1.len()); self.results.partitions = Some(r); }
            Err(e) => self.status = format!("วิเคราะห์ตารางพาร์ทิชันไม่ได้: {e}"),
        }
    }

    fn carve(&mut self) {
        let (Ok(start), Ok(len)) = (self.offset.trim().parse::<u64>(), self.length.trim().parse::<u64>()) else {
            self.status = "ระบุ offset และ length เป็นตัวเลข byte".into();
            return;
        };
        let Some(img) = self.ensure_image() else { return };
        match carve_unallocated(img.as_slice(), &[(start, len)], &CarveConfig::default()) {
            Ok(v) => {
                let entries: Vec<CarvedEntry> = v.into_iter().map(|file| {
                    let sha256 = img.read_at(file.offset, file.length).map(sha256_hex).unwrap_or_default();
                    CarvedEntry { file, sha256, saved_as: None }
                }).collect();
                self.status = format!("พบไฟล์ที่อาจกู้คืนได้ {} รายการ", entries.len());
                self.results.carved = entries;
                self.results.carve_range = Some((start, len));
            }
            Err(e) => self.status = format!("Carve ไม่สำเร็จ: {e}"),
        }
    }

    fn scan_memory(&mut self) {
        let terms: Vec<String> = self.custom_terms.lines().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
        let Some(img) = self.ensure_image() else { return };
        self.results.findings = scan_memory_iocs(img.as_slice(), &terms);
        self.results.memory_scanned = true;
        self.status = format!("พบ IOC ที่ควรตรวจสอบ {} รายการ", self.results.findings.len());
    }

    fn export_carved(&mut self) {
        let Some(OpenImage { image: img, .. }) = &self.image else { return };
        let dir = PathBuf::from("rustopsy-recovered");
        if let Err(e) = fs::create_dir_all(&dir) { self.status = format!("สร้างโฟลเดอร์ไม่ได้: {e}"); return; }
        let mut saved = 0;
        for (i, c) in self.results.carved.iter_mut().enumerate() {
            let Ok(data) = img.read_at(c.file.offset, c.file.length) else { continue };
            let name = dir.join(format!("recovered_{:04}_off{}.{}", i + 1, c.file.offset, c.file.extension));
            if let Err(e) = fs::write(&name, data) { self.status = format!("บันทึกไฟล์ไม่ได้: {e}"); return; }
            c.saved_as = Some(name);
            saved += 1;
        }
        self.status = format!("บันทึก {saved} รายการใน {}", dir.display());
    }

    fn export_report(&mut self) {
        let now = SystemTime::now();
        let evidence_path = self.image.as_ref().map(|i| i.path.display().to_string());
        let r = &self.results;
        let data = ReportData {
            case: &self.case,
            generated: now,
            evidence_path: evidence_path.as_deref(),
            evidence_size: self.image.as_ref().map(|i| i.image.len()),
            acquisition_hash: r.acquisition.as_ref(),
            verification_hash: r.verification.as_ref(),
            partitions: r.partitions.as_ref(),
            carved: &r.carved,
            carve_range: r.carve_range,
            memory: &r.findings,
            memory_scanned: r.memory_scanned,
            evidence_yara: r.yara.as_deref(),
            file_scan: self.threat.folder.as_ref(),
            incidents: &self.canary.incidents,
            behavior: &self.canary.behavior_alerts,
            connections: &self.network.connections,
            pcap: self.network.pcap.as_ref(),
            idr_package: self.idr.package.as_ref(),
            idr_result: Some(&self.idr.result),
        };
        let integrity = data.integrity();
        let html = render_html(&data);
        match write_report(Path::new("rustopsy-reports"), &stamp(now), &html) {
            Ok(path) => {
                let note = match integrity { Integrity::NotHashed => " (⚠ ยังไม่มี hash ของหลักฐาน)", Integrity::Mismatch => " (✘ hash ไม่ตรงกัน)", _ => "" };
                self.status = format!("บันทึกรายงาน {}{note}", path.display());
                self.last_report = Some(path);
            }
            Err(e) => self.status = format!("บันทึกรายงานไม่สำเร็จ: {e}"),
        }
    }

    fn hash_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("ความถูกต้องของหลักฐาน (Hash)");
        ui.label("คำนวณ hash ก่อนวิเคราะห์ แล้วตรวจซ้ำหลังวิเคราะห์ เพื่อยืนยันว่าหลักฐานไม่ถูกเปลี่ยนแปลง");
        if let Some(job) = &self.hash_job {
            let label = if job.purpose == HashPurpose::Acquire { "กำลังคำนวณ hash" } else { "กำลังตรวจซ้ำ" };
            ui.add(egui::ProgressBar::new(job.fraction()).show_percentage().text(format!("{label} {:.0}%", job.fraction() * 100.0)));
            if ui.button("ยกเลิก").clicked() { job.cancel.store(true, Ordering::Relaxed); }
        } else {
            ui.horizontal(|ui| {
                if ui.button("คำนวณ hash (MD5 / SHA-1 / SHA-256)").clicked() { self.start_hash(HashPurpose::Acquire); }
                if self.results.acquisition.is_some() && ui.button("ตรวจซ้ำ (verify)").clicked() { self.start_hash(HashPurpose::Verify); }
            });
        }
        for (label, rec) in [("ครั้งแรก", &self.results.acquisition), ("ตรวจซ้ำ", &self.results.verification)] {
            let Some(r) = rec else { continue };
            ui.label(format!("{label} — {}", report::fmt_utc(r.at)));
            egui::Grid::new(label).num_columns(2).show(ui, |ui| {
                for (k, v) in [("MD5", &r.hashes.md5), ("SHA-1", &r.hashes.sha1), ("SHA-256", &r.hashes.sha256)] {
                    ui.strong(k);
                    ui.horizontal(|ui| { ui.monospace(v); if ui.small_button("คัดลอก").clicked() { ui.ctx().copy_text(v.clone()); } });
                    ui.end_row();
                }
            });
        }
        if let (Some(a), Some(v)) = (&self.results.acquisition, &self.results.verification) {
            if a.hashes == v.hashes { ui.colored_label(egui::Color32::LIGHT_GREEN, "✔ hash ตรงกัน"); } else { ui.colored_label(egui::Color32::LIGHT_RED, "✘ hash ไม่ตรงกัน"); }
        }
    }

    fn report_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("รายงานคดี");
        ui.label("กรอกข้อมูลคดี แล้วส่งออกเป็น HTML (เปิดในเบราว์เซอร์แล้วสั่งพิมพ์เป็น PDF ได้)");
        egui::Grid::new("case").num_columns(2).show(ui, |ui| {
            ui.label("เลขคดี"); ui.text_edit_singleline(&mut self.case.case_number); ui.end_row();
            ui.label("ผู้ตรวจพิสูจน์"); ui.text_edit_singleline(&mut self.case.examiner); ui.end_row();
            ui.label("รหัสวัตถุพยาน"); ui.text_edit_singleline(&mut self.case.evidence_id); ui.end_row();
            ui.label("หมายเหตุ"); ui.text_edit_multiline(&mut self.case.notes); ui.end_row();
        });
        ui.separator();
        let r = &self.results;
        let check = |ok: bool| if ok { "✔" } else { "—" };
        ui.label("สิ่งที่จะอยู่ในรายงาน:");
        ui.label(format!("{} ไฟล์หลักฐาน: {}", check(self.image.is_some()), self.image.as_ref().map_or("ยังไม่ได้เปิด".into(), |i| i.path.display().to_string())));
        ui.label(format!("{} Hash ครั้งแรก   {} ตรวจซ้ำ", check(r.acquisition.is_some()), check(r.verification.is_some())));
        ui.label(format!("{} ตารางพาร์ทิชัน", check(r.partitions.is_some())));
        ui.label(format!("{} Carving ({} ไฟล์)", check(r.carve_range.is_some()), r.carved.len()));
        ui.label(format!("{} สแกน RAM ({} รายการ)", check(r.memory_scanned), r.findings.len()));
        ui.label(format!("{} YARA บนหลักฐาน   {} สแกนโฟลเดอร์ ({} น่าสงสัย)", check(r.yara.is_some()), check(self.threat.folder.is_some()), self.threat.folder.as_ref().map_or(0, |f| f.1.threats.len())));
        ui.label(format!("{} เหตุการณ์ Canary Shield ({}) / พฤติกรรม ({})", check(!self.canary.incidents.is_empty() || !self.canary.behavior_alerts.is_empty()), self.canary.incidents.len(), self.canary.behavior_alerts.len()));
        ui.label(format!("{} การเชื่อมต่อขาออก ({})   {} วิเคราะห์ pcap", check(!self.network.connections.is_empty()), self.network.connections.len(), check(self.network.pcap.is_some())));
        if self.image.is_some() && r.acquisition.is_none() {
            ui.colored_label(egui::Color32::YELLOW, "⚠ ยังไม่ได้คำนวณ hash — รายงานจะยืนยันความถูกต้องของหลักฐานไม่ได้");
        }
        ui.horizontal(|ui| {
            if ui.add_enabled(self.hash_job.is_none(), egui::Button::new("ส่งออกรายงาน HTML")).clicked() { self.export_report(); }
            if let Some(p) = self.last_report.clone() {
                if ui.button("เปิดรายงานล่าสุด").clicked() { open_in_browser(&p); }
            }
        });
        if let Some(p) = &self.last_report { ui.small(format!("ล่าสุด: {} (+ ไฟล์ .sha256)", p.display())); }
    }

    // ---------------- Canary Shield ----------------

    fn canary_dirs(&self) -> Vec<PathBuf> {
        self.canary.dirs.lines().map(str::trim).filter(|s| !s.is_empty()).map(PathBuf::from).collect()
    }

    fn start_canary(&mut self) {
        let dirs = self.canary_dirs();
        if dirs.is_empty() { self.status = "ระบุโฟลเดอร์ที่จะวางไฟล์ล่ออย่างน้อยหนึ่งโฟลเดอร์".into(); return; }
        if let Some(missing) = dirs.iter().find(|d| !d.is_dir()) { self.status = format!("ไม่พบโฟลเดอร์: {}", missing.display()); return; }
        let config = DefenseConfig { entropy_threshold: self.canary.threshold, enforce_termination: self.canary.enforce, ..DefenseConfig::default() };
        let strategy = if self.canary.use_subdir { HideStrategy::HiddenSubdirectory(".config".into()) } else { HideStrategy::HiddenSystem };
        let mut shield = CanaryShield::new(config);
        let decoys = match shield.deploy_in_dirs(&dirs, &strategy) {
            Ok(d) => d,
            Err(e) => { let _ = shield.cleanup(); self.status = format!("วางไฟล์ล่อไม่สำเร็จ: {e}"); return; }
        };
        match shield.spawn_background() {
            Ok(h) => {
                self.status = format!("Canary Shield ทำงาน: วางไฟล์ล่อ {} ไฟล์ใน {} โฟลเดอร์{}", decoys.len(), dirs.len(), if self.canary.enforce { "" } else { " (โหมดจำลอง ไม่ kill process)" });
                self.canary.decoys = decoys;
                self.canary.handle = Some(h);
            }
            Err(e) => { self.status = format!("เริ่มเฝ้าระวังไม่สำเร็จ: {e}"); return; }
        }
        if self.canary.behavior_enabled {
            // Don't count our own report/recovery output as suspicious activity.
            let ignore = ["rustopsy-reports", "rustopsy-recovered"].iter().filter_map(|d| std::path::absolute(d).ok()).collect();
            match BehaviorWatcher::start(&dirs, BehaviorConfig { entropy_threshold: self.canary.threshold, ..BehaviorConfig::default() }, ignore) {
                Ok(w) => self.canary.behavior = Some(w),
                Err(e) => self.status = format!("{} — แต่เฝ้าดูพฤติกรรมไม่สำเร็จ: {e}", self.status),
            }
        }
    }

    fn stop_canary(&mut self) {
        if let Some(mut h) = self.canary.handle.take() {
            self.canary.incidents.extend(h.drain_incidents());
            self.status = match h.stop() {
                Ok(()) => "หยุด Canary Shield และลบไฟล์ล่อแล้ว".into(),
                Err(e) => format!("หยุดแล้ว แต่ลบไฟล์ล่อไม่ครบ: {e}"),
            };
        }
        if let Some(w) = self.canary.behavior.take() { self.canary.behavior_alerts.extend(w.drain()); }
        self.canary.decoys.clear();
    }

    /// Overwrites one decoy with pseudo-random bytes to exercise detection.
    /// Our own process is never terminated by the defense engine.
    fn simulate_attack(&mut self) {
        let Some(d) = self.canary.decoys.first() else { return };
        let mut state = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(1) | 1;
        let bytes: Vec<u8> = (0..8192).map(|_| { state ^= state << 13; state ^= state >> 7; state ^= state << 17; (state >> 24) as u8 }).collect();
        let _ = rustopsy_canary::decoy::clear_hidden_system_attributes(&d.path);
        self.status = match fs::write(&d.path, bytes) {
            Ok(()) => format!("จำลองการเข้ารหัสไฟล์ {}", d.path.display()),
            Err(e) => format!("จำลองไม่สำเร็จ: {e}"),
        };
    }

    fn canary_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Canary Shield — ดักจับ Ransomware แบบ real-time");
        ui.label("วางไฟล์ล่อที่ซ่อนอยู่ (.docx .xlsx .pdf .jpg) แล้วเฝ้าดู ถ้าถูกเขียนทับด้วยข้อมูล entropy สูงหรือ magic bytes เสีย จะถือว่าถูกเข้ารหัส");
        let running = self.canary.handle.as_ref().is_some_and(CanaryHandle::is_running);
        ui.add_enabled_ui(!running, |ui| {
            ui.label("โฟลเดอร์ที่จะวางไฟล์ล่อ (หนึ่งโฟลเดอร์ต่อบรรทัด)");
            ui.add(egui::TextEdit::multiline(&mut self.canary.dirs).desired_rows(3).desired_width(f32::INFINITY));
            if ui.button("ใช้ Documents / Desktop ของผู้ใช้").clicked() {
                self.canary.dirs = default_high_value_dirs().iter().filter(|d| d.is_dir()).map(|d| d.display().to_string()).collect::<Vec<_>>().join("\n");
            }
            ui.checkbox(&mut self.canary.use_subdir, "ซ่อนไฟล์ล่อในโฟลเดอร์ย่อย .config");
            ui.add(egui::Slider::new(&mut self.canary.threshold, 6.0..=8.0).text("Entropy threshold (bits/byte)"));
            ui.checkbox(&mut self.canary.enforce, "สั่ง kill process ที่ไม่น่าเชื่อถือจริง (ปิด = โหมดจำลอง บันทึกอย่างเดียว)");
            ui.checkbox(&mut self.canary.behavior_enabled, "เฝ้าดูพฤติกรรมทั้งโฟลเดอร์: แก้ไขไฟล์จำนวนมาก, เปลี่ยนนามสกุล, จดหมายเรียกค่าไถ่ (แจ้งเตือนอย่างเดียว)");
        });
        ui.horizontal(|ui| {
            if !running {
                if ui.button("▶ เริ่มเฝ้าระวัง").clicked() { self.start_canary(); }
            } else {
                if ui.button("■ หยุดและลบไฟล์ล่อ").clicked() { self.stop_canary(); }
                if ui.button("จำลองการโจมตี").on_hover_text("เขียนข้อมูลสุ่มทับไฟล์ล่อไฟล์แรก").clicked() { self.simulate_attack(); }
                if ui.button("จำลองพฤติกรรม ransomware").on_hover_text("ส่งเหตุการณ์จำลอง (เขียนไฟล์ถี่, เปลี่ยนนามสกุลเป็น .locked, จดหมายเรียกค่าไถ่ 3 โฟลเดอร์) เข้า engine ตรวจจับ โดยไม่เขียนไฟล์จริง").clicked() { self.simulate_behavior(); }
            }
            if (!self.canary.incidents.is_empty() || !self.canary.behavior_alerts.is_empty()) && ui.button("ล้างประวัติ").clicked() { self.canary.incidents.clear(); self.canary.behavior_alerts.clear(); }
        });
        if running { ui.colored_label(egui::Color32::LIGHT_GREEN, format!("● กำลังเฝ้าระวังไฟล์ล่อ {} ไฟล์{}", self.canary.decoys.len(), if self.canary.behavior.is_some() { " + พฤติกรรมทั้งโฟลเดอร์" } else { "" })); }
        if !self.canary.behavior_alerts.is_empty() {
            ui.separator();
            ui.label(format!("พฤติกรรมที่น่าสงสัย ({})", self.canary.behavior_alerts.len()));
            for a in self.canary.behavior_alerts.iter().rev().take(20) {
                let procs = if a.suspected_processes.is_empty() { "ระบุ process ไม่ได้".into() } else { a.suspected_processes.iter().map(|(p, n)| format!("{n} ({p})")).collect::<Vec<_>>().join(", ") };
                ui.colored_label(egui::Color32::LIGHT_RED, format!("{}  {} — {procs}", fmt_time(a.timestamp), a.kind.describe()))
                    .on_hover_text(a.sample_paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join("\n"));
            }
        }
        ui.separator();
        ui.label(format!("เหตุการณ์ไฟล์ล่อ ({})", self.canary.incidents.len()));
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("incidents").striped(true).num_columns(7).show(ui, |ui| {
                for h in ["เวลา (UTC)", "เหตุการณ์", "Entropy", "สาเหตุ", "การตอบสนอง", "เชื่อมต่อออก", "ไฟล์"] { ui.strong(h); }
                ui.end_row();
                for r in self.canary.incidents.iter().rev() {
                    ui.monospace(fmt_time(r.timestamp));
                    ui.label(format!("{:?}", r.event_kind));
                    ui.label(r.analysis.entropy.map_or("-".into(), |e| format!("{e:.2}")));
                    let reason = format!("{:?}", r.analysis.reason);
                    if r.analysis.is_suspicious { ui.colored_label(egui::Color32::LIGHT_RED, reason); } else { ui.label(reason); }
                    ui.label(fmt_action(&r.action));
                    if r.network.is_empty() { ui.label("-"); } else { ui.colored_label(egui::Color32::YELLOW, format!("{} ปลายทาง", r.network.len())).on_hover_text(r.network.iter().map(|c| c.remote.to_string()).collect::<Vec<_>>().join("\n")); }
                    ui.label(r.path.file_name().map_or_else(|| r.path.display().to_string(), |n| n.to_string_lossy().into_owned())).on_hover_text(r.path.display().to_string());
                    ui.end_row();
                }
            });
        });
    }
}

/// Writes `report_<stamp>.html` plus a `sha256sum`-compatible sidecar file.
fn write_report(dir: &Path, stamp: &str, html: &str) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let name = format!("report_{stamp}.html");
    let path = dir.join(&name);
    fs::write(&path, html)?;
    fs::write(dir.join(format!("{name}.sha256")), format!("{}  {name}\n", sha256_hex(html.as_bytes())))?;
    Ok(std::path::absolute(&path).unwrap_or(path))
}

fn open_in_browser(path: &Path) {
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer").arg(path).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(path).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(path).spawn();
}

fn fmt_time(t: SystemTime) -> String {
    let s = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() % 86_400;
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

impl eframe::App for RustopsyApp {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.poll_hash_job();
        self.poll_jobs();
        if self.hash_job.is_some() { ctx.request_repaint_after(Duration::from_millis(100)); }
        if self.jobs_running() { ctx.request_repaint_after(Duration::from_millis(300)); }
        if let Some(w) = &self.canary.behavior {
            let new = w.drain();
            if !new.is_empty() { self.status = format!("⚠ {}", new[0].kind.describe()); }
            self.canary.behavior_alerts.extend(new);
        }
        if let Some(h) = &self.canary.handle {
            let new = h.drain_incidents();
            if new.iter().any(|r| r.analysis.is_suspicious) { self.status = "⚠ ตรวจพบการแก้ไขไฟล์ล่อที่น่าสงสัย — ดูแท็บ Canary Shield".into(); }
            self.canary.incidents.extend(new);
            ctx.request_repaint_after(Duration::from_millis(300));
        }

        egui::TopBottomPanel::top("header").show(ctx, |ui| { ui.horizontal(|ui| { ui.heading("Rustopsy"); ui.label("Digital Forensics Workbench"); }); });
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| { ui.label(&self.status); });
        egui::SidePanel::left("navigation").resizable(false).show(ctx, |ui| {
            ui.heading("หลักฐาน");
            ui.label("Disk image / RAM dump");
            ui.text_edit_singleline(&mut self.path);
            if ui.button("เปิด/ตรวจไฟล์").clicked() { let _ = self.ensure_image(); }
            ui.separator();
            ui.selectable_value(&mut self.tab, Tab::Overview, "ภาพรวม / Hash");
            ui.selectable_value(&mut self.tab, Tab::Carving, "กู้ไฟล์ (Carving)");
            ui.selectable_value(&mut self.tab, Tab::Memory, "RAM Forensics");
            ui.selectable_value(&mut self.tab, Tab::Threat, "สแกนภัยคุกคาม (YARA)");
            ui.selectable_value(&mut self.tab, Tab::Identify, "ระบุตระกูล ransomware");
            ui.selectable_value(&mut self.tab, Tab::Report, "รายงาน");
            ui.separator();
            ui.label("เฝ้าระวังเครื่องนี้");
            ui.selectable_value(&mut self.tab, Tab::Canary, "Canary Shield");
            ui.selectable_value(&mut self.tab, Tab::Network, "Network");
            ui.separator();
            ui.small("หลักฐานเปิดแบบอ่านอย่างเดียว (memory-mapped)");
        });
        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Overview => {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    self.hash_ui(ui);
                    ui.separator();
                    ui.heading("ตารางพาร์ทิชัน");
                    if ui.button("วิเคราะห์พาร์ทิชัน MBR/GPT (sector 512)").clicked() { self.analyze_partitions(); }
                    if let Some((t, ps)) = &self.results.partitions {
                        ui.monospace(format!("Partition table: {t:?}"));
                        for p in ps { ui.monospace(format!("#{} {} — offset {} — {}", p.index, p.type_id, p.byte_offset, human_size(p.byte_length))); }
                    }
                });
            }
            Tab::Carving => {
                ui.heading("Unallocated Space Carving");
                ui.label("ระบุช่วง unallocated ด้วย byte offset และ length");
                ui.horizontal(|ui| { ui.label("Offset"); ui.text_edit_singleline(&mut self.offset); ui.label("Length"); ui.text_edit_singleline(&mut self.length); });
                if ui.button("สแกน signature").clicked() { self.carve(); }
                ui.separator();
                if !self.results.carved.is_empty() && ui.button("บันทึกไฟล์ที่พบลง rustopsy-recovered").clicked() { self.export_carved(); }
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for (i, c) in self.results.carved.iter().enumerate() {
                        ui.label(format!("{} — offset {} — {} bytes — .{}", i + 1, c.file.offset, c.file.length, c.file.extension)).on_hover_text(format!("SHA-256: {}", c.sha256));
                    }
                });
            }
            Tab::Memory => {
                ui.heading("Memory / RAM Forensics");
                ui.label("สแกน dump หา IOC strings ทั้ง ASCII และ UTF-16LE (heuristic; ไม่ยืนยันการติดเชื้อ)");
                ui.label("คำค้นเพิ่มเติม (หนึ่งคำต่อบรรทัด, ASCII)");
                ui.text_edit_multiline(&mut self.custom_terms);
                if ui.button("สแกน RAM dump").clicked() { self.scan_memory(); }
                ui.separator();
                egui::ScrollArea::vertical().show(ui, |ui| { for f in &self.results.findings { ui.monospace(format!("0x{:010X}  [{}/{}]  {}", f.offset, f.rule, f.encoding, f.evidence)); } });
            }
            Tab::Threat => self.threat_ui(ui),
            Tab::Identify => egui::ScrollArea::vertical().show(ui, |ui| self.idr_ui(ui)).inner,
            Tab::Network => self.network_ui(ui),
            Tab::Report => self.report_ui(ui),
            Tab::Canary => self.canary_ui(ui),
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(job) = &self.hash_job { job.cancel.store(true, Ordering::Relaxed); }
        self.cancel_jobs();
        // Never leave hidden decoy files behind when the app closes.
        self.stop_canary();
    }
}

/// egui's bundled fonts have no Thai glyphs; add a system Thai font as fallback.
fn install_thai_font(ctx: &egui::Context) {
    const CANDIDATES: &[&str] = &[
        "C:/Windows/Fonts/LeelawUI.ttf",
        "C:/Windows/Fonts/tahoma.ttf",
        // Debian / Ubuntu
        "/usr/share/fonts/truetype/noto/NotoSansThai-Regular.ttf",
        "/usr/share/fonts/truetype/tlwg/Loma.ttf",
        "/usr/share/fonts/truetype/tlwg/Garuda.ttf",
        // Fedora
        "/usr/share/fonts/google-noto/NotoSansThai-Regular.ttf",
        "/usr/share/fonts/google-noto-vf/NotoSansThai[wght].ttf",
        // Arch
        "/usr/share/fonts/noto/NotoSansThai-Regular.ttf",
        "/usr/share/fonts/TTF/Loma.ttf",
        // macOS
        "/System/Library/Fonts/Supplemental/Ayuthaya.ttf",
    ];
    let bytes = CANDIDATES.iter().find_map(|p| fs::read(p).ok()).or_else(find_thai_font_unix);
    let Some(bytes) = bytes else {
        eprintln!("rustopsy: no Thai font found — install fonts-noto-core / fonts-thai-tlwg (Debian/Ubuntu) or google-noto-sans-thai-fonts (Fedora)");
        return;
    };
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert("thai".into(), Arc::new(egui::FontData::from_owned(bytes)));
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        fonts.families.entry(family).or_default().push("thai".into());
    }
    ctx.set_fonts(fonts);
}

/// Fallback for distros with other layouts: look for a Thai TTF/OTF under the system font dirs.
fn find_thai_font_unix() -> Option<Vec<u8>> {
    let mut stack: Vec<(std::path::PathBuf, usize)> = ["/usr/share/fonts", "/usr/local/share/fonts"].iter().map(|d| (d.into(), 0)).collect();
    if let Some(home) = std::env::var_os("HOME") { stack.push((std::path::Path::new(&home).join(".local/share/fonts"), 0)); }
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() { if depth < 4 { stack.push((p, depth + 1)); } continue; }
            let name = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            let is_font = name.ends_with(".ttf") || name.ends_with(".otf");
            let thai = name.contains("thai") || ["loma", "garuda", "kinnari", "norasi", "sawasdee", "umpush"].iter().any(|n| name.starts_with(n));
            if is_font && thai && !name.contains("bold") && !name.contains("oblique") {
                if let Ok(b) = fs::read(&p) { return Some(b); }
            }
        }
    }
    None
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1100.0, 720.0]),
        ..Default::default()
    };
    eframe::run_native("Rustopsy", options, Box::new(|cc| {
        install_thai_font(&cc.egui_ctx);
        Ok(Box::<RustopsyApp>::default())
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_file_and_sidecar_hash_match() {
        let dir = std::env::temp_dir().join(format!("rustopsy-report-test-{}", std::process::id()));
        let path = write_report(&dir, "20240101_000000", "<html>x</html>").unwrap();
        let html = fs::read(&path).unwrap();
        let sidecar = fs::read_to_string(dir.join("report_20240101_000000.html.sha256")).unwrap();
        assert_eq!(sidecar, format!("{}  report_20240101_000000.html\n", sha256_hex(&html)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hash_job_runs_in_background() {
        let dir = std::env::temp_dir().join(format!("rustopsy-hash-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("e.bin");
        fs::write(&f, b"abc").unwrap();
        let job = HashJob::start(f, 3, HashPurpose::Acquire);
        let h = job.rx.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
        assert_eq!(h.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(job.fraction(), 1.0);
        let _ = fs::remove_dir_all(&dir);
    }
}
