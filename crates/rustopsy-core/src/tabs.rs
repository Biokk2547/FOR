//! Threat-scan (YARA / PE) and Network tabs, plus behaviour simulation.
use crate::report::{fmt_utc, fmt_utc_f, human_size, PcapReport};
use crate::RustopsyApp;
use eframe::egui;
use rustopsy_canary::behavior::{BehaviorConfig, BehaviorEngine, FsActivity};
use rustopsy_canary::network::{NetworkMonitor, ObservedConnection};
use rustopsy_io::{analyze_pcap, scan_path, sha256_hex, DiskImage, FolderScan, Severity, YaraEngine, YaraMatch};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

/// Generic background job with a progress counter and cancellation flag.
pub struct BgJob<T> {
    pub done: Arc<AtomicU64>,
    pub cancel: Arc<AtomicBool>,
    rx: mpsc::Receiver<T>,
}

impl<T: Send + 'static> BgJob<T> {
    pub fn spawn(f: impl FnOnce(Arc<AtomicU64>, Arc<AtomicBool>) -> T + Send + 'static) -> Self {
        let done = Arc::new(AtomicU64::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let (d, c) = (Arc::clone(&done), Arc::clone(&cancel));
        std::thread::spawn(move || { let _ = tx.send(f(d, c)); });
        Self { done, cancel, rx }
    }
    pub fn try_take(&self) -> Option<T> { self.rx.try_recv().ok() }
    pub fn stop(&self) { self.cancel.store(true, Ordering::Relaxed); }
}

pub type FolderResult = Result<(PathBuf, FolderScan), String>;

#[derive(Default)]
pub struct ThreatUi {
    pub rules_path: String,
    pub scan_target: String,
    pub evidence_job: Option<(PathBuf, BgJob<Result<Vec<YaraMatch>, String>>)>,
    pub folder_job: Option<BgJob<FolderResult>>,
    pub folder: Option<(PathBuf, FolderScan)>,
}

#[derive(Default)]
pub struct NetworkUi {
    pub monitor: Option<NetworkMonitor>,
    pub last_poll: Option<Instant>,
    pub connections: Vec<ObservedConnection>,
    pub only_flagged: bool,
    pub pcap_path: String,
    pub pcap_job: Option<BgJob<Result<PcapReport, String>>>,
    pub pcap: Option<PcapReport>,
}

fn rules_path(s: &str) -> Option<PathBuf> {
    let t = s.trim();
    (!t.is_empty()).then(|| PathBuf::from(t))
}

impl RustopsyApp {
    pub(crate) fn poll_jobs(&mut self) {
        if let Some((path, job)) = &self.threat.evidence_job {
            if let Some(r) = job.try_take() {
                let same = self.image.as_ref().is_some_and(|i| &i.path == path);
                match r {
                    Ok(ms) if same => { self.status = format!("YARA บนไฟล์หลักฐาน: พบ {} กฎ", ms.len()); self.results.yara = Some(ms); }
                    Ok(_) => {}
                    Err(e) => self.status = format!("YARA ไม่สำเร็จ: {e}"),
                }
                self.threat.evidence_job = None;
            }
        }
        if let Some(job) = &self.threat.folder_job {
            if let Some(r) = job.try_take() {
                match r {
                    Ok(scan) => { self.status = format!("สแกน {} ไฟล์ — น่าสงสัย {} ไฟล์", scan.1.files_scanned, scan.1.threats.len()); self.threat.folder = Some(scan); }
                    Err(e) => self.status = format!("สแกนไม่สำเร็จ: {e}"),
                }
                self.threat.folder_job = None;
            }
        }
        if let Some(job) = &self.network.pcap_job {
            if let Some(r) = job.try_take() {
                match r {
                    Ok(p) => {
                        let high = p.analysis.alerts.iter().filter(|a| a.severity == Severity::High).count();
                        self.status = format!("วิเคราะห์ {} packets — แจ้งเตือน {} (ระดับสูง {high})", p.analysis.packets, p.analysis.alerts.len());
                        self.network.pcap = Some(p);
                    }
                    Err(e) => self.status = format!("วิเคราะห์ pcap ไม่สำเร็จ: {e}"),
                }
                self.network.pcap_job = None;
            }
        }
        // Live connection monitor: poll once per second and mark suspect PIDs.
        if let Some(mon) = &mut self.network.monitor {
            if self.network.last_poll.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
                self.network.last_poll = Some(Instant::now());
                mon.suspects.extend(self.canary.suspect_pids());
                let new = mon.poll();
                if new.iter().any(|c| !c.flags.is_empty()) { self.status = "⚠ พบการเชื่อมต่อออกที่น่าสงสัย — ดูแท็บ Network".into(); }
                self.network.connections.extend(new);
            }
        }
    }

    pub(crate) fn jobs_running(&self) -> bool {
        self.threat.evidence_job.is_some() || self.threat.folder_job.is_some() || self.network.pcap_job.is_some() || self.network.monitor.is_some()
    }

    pub(crate) fn cancel_jobs(&mut self) {
        if let Some((_, j)) = &self.threat.evidence_job { j.stop(); }
        if let Some(j) = &self.threat.folder_job { j.stop(); }
    }

    pub(crate) fn start_evidence_yara(&mut self) {
        if self.ensure_image().is_none() { return; }
        let path = self.image.as_ref().map(|i| i.path.clone()).unwrap_or_default();
        let rules = rules_path(&self.threat.rules_path);
        let p = path.clone();
        self.threat.evidence_job = Some((path, BgJob::spawn(move |_, _| {
            let engine = YaraEngine::with_rules_from(rules.as_deref())?;
            let img = DiskImage::open(&p).map_err(|e| e.to_string())?;
            engine.scan(img.as_slice())
        })));
        self.status = "กำลังสแกนไฟล์หลักฐานด้วย YARA...".into();
    }

    pub(crate) fn start_folder_scan(&mut self) {
        let target = PathBuf::from(self.threat.scan_target.trim());
        if !target.exists() { self.status = format!("ไม่พบ: {}", target.display()); return; }
        let rules = rules_path(&self.threat.rules_path);
        self.threat.folder_job = Some(BgJob::spawn(move |done, cancel| {
            let engine = YaraEngine::with_rules_from(rules.as_deref())?;
            let scan = scan_path(&target, &engine, 256 * 1024 * 1024, |n| { done.store(n as u64, Ordering::Relaxed); !cancel.load(Ordering::Relaxed) });
            Ok((target, scan))
        }));
        self.status = "กำลังสแกน...".into();
    }

    pub(crate) fn threat_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("สแกนภัยคุกคาม — YARA และ PE imports");
        ui.label("กฎ YARA ในตัว: จดหมายเรียกค่าไถ่, คำสั่งลบ shadow copy/backup, API เข้ารหัส+ไล่ไฟล์, รายการนามสกุลเป้าหมาย, การหยุด service");
        ui.horizontal(|ui| {
            ui.label("กฎเพิ่มเติม (.yar ไฟล์หรือโฟลเดอร์, ไม่บังคับ)");
            ui.text_edit_singleline(&mut self.threat.rules_path);
        });
        ui.separator();
        ui.strong("1. สแกนไฟล์หลักฐานที่เปิดอยู่ (disk image / RAM dump)");
        if self.threat.evidence_job.is_some() {
            ui.horizontal(|ui| { ui.spinner(); ui.label("กำลังสแกน..."); });
        } else if ui.button("สแกนหลักฐานด้วย YARA").clicked() {
            self.start_evidence_yara();
        }
        if let Some(ms) = &self.results.yara {
            if ms.is_empty() { ui.label("ไม่พบกฎที่ตรง"); }
            for m in ms {
                let hits = m.hits.iter().take(5).map(|(id, o)| format!("{id}@0x{o:X}")).collect::<Vec<_>>().join(" ");
                ui.colored_label(egui::Color32::LIGHT_RED, format!("[{}] {} — {}", m.severity, m.rule, m.description)).on_hover_text(hits);
            }
        }
        ui.separator();
        ui.strong("2. สแกนไฟล์หรือโฟลเดอร์บนเครื่อง (ตรวจ YARA + import ของไฟล์ .exe/.dll)");
        ui.horizontal(|ui| {
            ui.label("ไฟล์/โฟลเดอร์");
            ui.text_edit_singleline(&mut self.threat.scan_target);
            if let Some(job) = &self.threat.folder_job {
                ui.spinner();
                ui.label(format!("{} ไฟล์", job.done.load(Ordering::Relaxed)));
                if ui.button("ยกเลิก").clicked() { job.stop(); }
            } else if ui.button("สแกน").clicked() {
                self.start_folder_scan();
            }
        });
        if let Some((root, scan)) = &self.threat.folder {
            ui.label(format!("{}: สแกน {} ไฟล์ ข้าม {} — น่าสงสัย {}", root.display(), scan.files_scanned, scan.skipped, scan.threats.len()));
            egui::ScrollArea::vertical().id_salt("threats").show(ui, |ui| {
                for t in &scan.threats {
                    ui.group(|ui| {
                        ui.monospace(t.path.display().to_string()).on_hover_text(format!("SHA-256: {}", t.sha256));
                        for m in &t.yara { ui.colored_label(egui::Color32::LIGHT_RED, format!("YARA [{}] {} — {}", m.severity, m.rule, m.description)); }
                        if let Some(pe) = &t.pe {
                            if pe.ransomware_like { ui.colored_label(egui::Color32::LIGHT_RED, "PE: มีทั้ง API เข้ารหัสและไล่ค้นไฟล์ — ความสามารถแบบ ransomware"); }
                            if pe.likely_packed { ui.colored_label(egui::Color32::YELLOW, "PE: import น้อยผิดปกติ อาจถูก pack/ซ่อน API"); }
                            for i in &pe.indicators { ui.label(format!("• {}: {}", i.description, i.apis.join(", "))); }
                        }
                    });
                }
            });
        }
    }

    pub(crate) fn start_pcap(&mut self) {
        let path = PathBuf::from(self.network.pcap_path.trim());
        self.network.pcap_job = Some(BgJob::spawn(move |_, _| {
            let data = std::fs::read(&path).map_err(|e| e.to_string())?;
            let analysis = analyze_pcap(&data).map_err(|e| e.to_string())?;
            Ok(PcapReport { path: path.display().to_string(), sha256: sha256_hex(&data), analysis })
        }));
        self.status = "กำลังวิเคราะห์ packet...".into();
    }

    pub(crate) fn network_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Network — การเชื่อมต่อขาออก");
        ui.label("ransomware มักส่ง ID เหยื่อหรือกุญแจกลับไปเครื่องคนร้ายก่อน/ระหว่างเข้ารหัส และอาจขโมยข้อมูลออกไปก่อน");
        ui.separator();
        ui.strong("1. เฝ้าดูแบบ real-time (process ไหนเชื่อมต่อไปที่ใด)");
        ui.horizontal(|ui| {
            if self.network.monitor.is_none() {
                if ui.button("▶ เริ่มเฝ้าดูการเชื่อมต่อ").clicked() {
                    self.network.monitor = Some(NetworkMonitor::new());
                    self.status = "เริ่มเฝ้าดูการเชื่อมต่อขาออกใหม่".into();
                }
            } else {
                ui.colored_label(egui::Color32::LIGHT_GREEN, "● กำลังเฝ้าดู");
                if ui.button("■ หยุด").clicked() { self.network.monitor = None; }
            }
            ui.checkbox(&mut self.network.only_flagged, "แสดงเฉพาะที่น่าสงสัย");
            if !self.network.connections.is_empty() && ui.button("ล้าง").clicked() { self.network.connections.clear(); }
        });
        ui.small("ไม่ต้องใช้ driver หรือสิทธิ์ admin — ดูได้แค่ปลายทาง/process ไม่เห็นเนื้อหา packet. process ที่ Canary Shield จับได้จะถูกไฮไลต์อัตโนมัติ");
        egui::ScrollArea::vertical().id_salt("conns").max_height(200.0).show(ui, |ui| {
            egui::Grid::new("conns_grid").striped(true).num_columns(4).show(ui, |ui| {
                for h in ["เวลา (UTC)", "Process", "ปลายทาง", "ข้อสังเกต"] { ui.strong(h); }
                ui.end_row();
                for c in self.network.connections.iter().rev().filter(|c| !self.network.only_flagged || !c.flags.is_empty()) {
                    ui.monospace(fmt_utc(c.first_seen).replace(" UTC", ""));
                    ui.label(format!("{} ({})", c.process_name, c.conn.pid)).on_hover_text(&c.exe_path);
                    ui.monospace(c.conn.remote.to_string());
                    if c.flags.is_empty() { ui.label("-"); } else { ui.colored_label(egui::Color32::LIGHT_RED, c.flags.join(" / ")); }
                    ui.end_row();
                }
            });
        });
        ui.separator();
        ui.strong("2. วิเคราะห์ packet จากไฟล์ capture (.pcap / .pcapng จาก Wireshark)");
        ui.horizontal(|ui| {
            ui.label("ไฟล์");
            ui.text_edit_singleline(&mut self.network.pcap_path);
            if self.network.pcap_job.is_some() { ui.spinner(); } else if ui.button("วิเคราะห์").clicked() { self.start_pcap(); }
        });
        ui.small("ตรวจ: Tor, DNS .onion, DNS tunneling, POST/PUT ข้อมูลคล้ายกุญแจผ่าน HTTP, PEM key, ข้อมูลสุ่มผ่านพอร์ตแปลก, TLS ไป IP ตรงๆ, ส่งข้อมูลออกปริมาณมาก");
        if let Some(p) = &self.network.pcap {
            let a = &p.analysis;
            ui.label(format!("{} packets, {} flows, {} DNS queries", a.packets, a.flows.len(), a.dns.len()));
            egui::ScrollArea::vertical().id_salt("pcap").show(ui, |ui| {
                if a.alerts.is_empty() { ui.colored_label(egui::Color32::LIGHT_GREEN, "ไม่พบรูปแบบการส่งกุญแจ/ข้อมูลออกที่น่าสงสัย"); }
                for x in &a.alerts {
                    let color = match x.severity { Severity::High => egui::Color32::LIGHT_RED, Severity::Medium => egui::Color32::YELLOW, Severity::Info => egui::Color32::GRAY };
                    let flow = x.flow.map_or_else(String::new, |(c, s)| format!("  [{c} → {s}]"));
                    ui.colored_label(color, format!("{}  {}: {}{flow}", fmt_utc_f(x.ts).replace(" UTC", ""), x.rule, x.detail));
                }
                ui.separator();
                ui.label("Flow ที่ส่งข้อมูลออกมากที่สุด");
                let mut top: Vec<_> = a.flows.iter().collect();
                top.sort_by(|x, y| y.bytes_out.cmp(&x.bytes_out));
                for f in top.iter().take(10) {
                    let app = f.sni.clone().or_else(|| f.http.clone()).unwrap_or_default();
                    ui.monospace(format!("{} {} → {}  out {} / in {}  {}", f.proto, f.client, f.server, human_size(f.bytes_out), human_size(f.bytes_in), app));
                }
            });
        }
    }

    /// Feeds a synthetic ransomware-like event sequence (mass high-entropy
    /// writes, extension changes, ransom notes in several folders) through
    /// the same detection engine the folder watcher uses. Nothing is written
    /// to disk: a real file-writing simulation is indistinguishable from
    /// ransomware and gets this program quarantined by antivirus software.
    pub(crate) fn simulate_behavior(&mut self) {
        let base = self.canary_dirs().into_iter().next().unwrap_or_else(|| PathBuf::from("C:\\demo"));
        let mut engine = BehaviorEngine::new(BehaviorConfig { entropy_threshold: self.canary.threshold, ..BehaviorConfig::default() });
        let t0 = Instant::now();
        let mut alerts = vec![];
        let mut step = 0u64;
        for sub in ["a", "b", "c"] {
            let dir = base.join("simulated").join(sub);
            for i in 0..25 {
                let t = t0 + Duration::from_millis(step * 20);
                step += 1;
                let p = dir.join(format!("document_{i}.docx"));
                alerts.extend(engine.observe(FsActivity::Modified { path: p.clone(), entropy: Some(7.95) }, t));
                alerts.extend(engine.observe(FsActivity::Renamed { from: p, to: dir.join(format!("document_{i}.docx.locked")) }, t));
            }
            alerts.extend(engine.observe(FsActivity::Created { path: dir.join("README_RESTORE_FILES.txt"), entropy: None }, t0 + Duration::from_millis(step * 20)));
        }
        self.status = format!("จำลองพฤติกรรม (ไม่ได้เขียนไฟล์จริง): ตรวจพบ {} รูปแบบ", alerts.len());
        self.canary.behavior_alerts.extend(alerts);
    }
}
