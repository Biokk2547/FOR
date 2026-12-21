use eframe::egui;
use rustopsy_canary::decoy::{default_high_value_dirs, DecoyFile, HideStrategy};
use rustopsy_canary::defense::{DefenseConfig, IncidentAction, IncidentRecord, DEFAULT_ENTROPY_THRESHOLD};
use rustopsy_canary::{CanaryHandle, CanaryShield};
use rustopsy_io::{carve_unallocated, parse_partitions, scan_memory_iocs, CarveConfig, CarvedFile, DiskImage, MemoryFinding};
use std::{fs, path::PathBuf, time::{Duration, SystemTime, UNIX_EPOCH}};

#[derive(PartialEq)]
enum Tab { Overview, Carving, Memory, Canary }

/// Evidence image kept memory-mapped (read-only) so multi-GB images are not
/// copied into RAM on every action.
struct OpenImage { path: PathBuf, image: DiskImage }

struct CanaryUi {
    dirs: String,
    use_subdir: bool,
    enforce: bool,
    threshold: f64,
    handle: Option<CanaryHandle>,
    decoys: Vec<DecoyFile>,
    incidents: Vec<IncidentRecord>,
}

impl Default for CanaryUi {
    fn default() -> Self {
        Self { dirs: String::new(), use_subdir: false, enforce: false, threshold: DEFAULT_ENTROPY_THRESHOLD, handle: None, decoys: vec![], incidents: vec![] }
    }
}

struct RustopsyApp {
    path: String,
    status: String,
    tab: Tab,
    offset: String,
    length: String,
    custom_terms: String,
    report: String,
    image: Option<OpenImage>,
    carved: Vec<CarvedFile>,
    carved_source: Option<PathBuf>,
    findings: Vec<MemoryFinding>,
    canary: CanaryUi,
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
            report: String::new(),
            image: None,
            carved: vec![],
            carved_source: None,
            findings: vec![],
            canary: CanaryUi::default(),
        }
    }
}

impl RustopsyApp {
    /// Opens (or reuses) the memory-mapped image for the path in the text box.
    fn ensure_image(&mut self) -> Option<&DiskImage> {
        let p = PathBuf::from(self.path.trim());
        if self.image.as_ref().map(|i| &i.path) != Some(&p) {
            self.image = None;
            match DiskImage::open(&p) {
                Ok(image) => {
                    self.status = format!("เปิด {} ({} bytes, อ่านอย่างเดียว)", p.display(), image.len());
                    if self.length.trim().is_empty() { self.length = image.len().to_string(); }
                    self.image = Some(OpenImage { path: p, image });
                }
                Err(e) => { self.status = format!("เปิดไฟล์ไม่ได้: {e}"); return None; }
            }
        }
        self.image.as_ref().map(|i| &i.image)
    }

    fn analyze_partitions(&mut self) {
        let Some(img) = self.ensure_image() else { return };
        match parse_partitions(img.as_slice(), 512) {
            Ok((t, ps)) => {
                let lines: Vec<String> = ps.iter().map(|p| format!("#{} {} — offset {} length {} bytes", p.index, p.type_id, p.byte_offset, p.byte_length)).collect();
                self.report = format!("Partition table: {t:?}\n{}", lines.join("\n"));
                self.status = format!("พบ {} partitions", ps.len());
            }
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
                self.carved = v;
                self.carved_source = self.image.as_ref().map(|i| i.path.clone());
                self.status = format!("พบไฟล์ที่อาจกู้คืนได้ {} รายการ", self.carved.len());
            }
            Err(e) => self.status = format!("Carve ไม่สำเร็จ: {e}"),
        }
    }

    fn scan_memory(&mut self) {
        let terms: Vec<String> = self.custom_terms.lines().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
        let Some(img) = self.ensure_image() else { return };
        self.findings = scan_memory_iocs(img.as_slice(), &terms);
        self.status = format!("พบ IOC ที่ควรตรวจสอบ {} รายการ", self.findings.len());
    }

    fn export_carved(&mut self) {
        // Export from the same file the results were carved from.
        if let Some(src) = &self.carved_source { self.path = src.display().to_string(); }
        if self.ensure_image().is_none() { return; }
        let Some(OpenImage { image: img, .. }) = &self.image else { return };
        let dir = PathBuf::from("rustopsy-recovered");
        if let Err(e) = fs::create_dir_all(&dir) { self.status = format!("สร้างโฟลเดอร์ไม่ได้: {e}"); return; }
        let mut saved = 0;
        for (i, f) in self.carved.iter().enumerate() {
            let Ok(data) = img.read_at(f.offset, f.length) else { continue };
            let name = dir.join(format!("recovered_{:04}_off{}.{}", i + 1, f.offset, f.extension));
            if let Err(e) = fs::write(&name, data) { self.status = format!("บันทึกไฟล์ไม่ได้: {e}"); return; }
            saved += 1;
        }
        self.status = format!("บันทึก {saved} รายการใน {}", dir.display());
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
            Err(e) => self.status = format!("เริ่มเฝ้าระวังไม่สำเร็จ: {e}"),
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
        });
        ui.horizontal(|ui| {
            if !running {
                if ui.button("▶ เริ่มเฝ้าระวัง").clicked() { self.start_canary(); }
            } else {
                if ui.button("■ หยุดและลบไฟล์ล่อ").clicked() { self.stop_canary(); }
                if ui.button("จำลองการโจมตี").on_hover_text("เขียนข้อมูลสุ่มทับไฟล์ล่อไฟล์แรก").clicked() { self.simulate_attack(); }
            }
            if !self.canary.incidents.is_empty() && ui.button("ล้างประวัติ").clicked() { self.canary.incidents.clear(); }
        });
        if running { ui.colored_label(egui::Color32::LIGHT_GREEN, format!("● กำลังเฝ้าระวังไฟล์ล่อ {} ไฟล์", self.canary.decoys.len())); }
        ui.separator();
        ui.label(format!("เหตุการณ์ ({})", self.canary.incidents.len()));
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("incidents").striped(true).num_columns(6).show(ui, |ui| {
                for h in ["เวลา (UTC)", "เหตุการณ์", "Entropy", "สาเหตุ", "การตอบสนอง", "ไฟล์"] { ui.strong(h); }
                ui.end_row();
                for r in self.canary.incidents.iter().rev() {
                    ui.monospace(fmt_time(r.timestamp));
                    ui.label(format!("{:?}", r.event_kind));
                    ui.label(r.analysis.entropy.map_or("-".into(), |e| format!("{e:.2}")));
                    let reason = format!("{:?}", r.analysis.reason);
                    if r.analysis.is_suspicious { ui.colored_label(egui::Color32::LIGHT_RED, reason); } else { ui.label(reason); }
                    ui.label(fmt_action(&r.action));
                    ui.label(r.path.file_name().map_or_else(|| r.path.display().to_string(), |n| n.to_string_lossy().into_owned())).on_hover_text(r.path.display().to_string());
                    ui.end_row();
                }
            });
        });
    }
}

fn fmt_time(t: SystemTime) -> String {
    let s = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() % 86_400;
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

fn fmt_action(a: &IncidentAction) -> String {
    match a {
        IncidentAction::IgnoredBenign => "ไม่เป็นอันตราย".into(),
        IncidentAction::AlertOnlyNoPid => "แจ้งเตือน (ระบุ process ไม่ได้)".into(),
        IncidentAction::WarnedTrustedProcess { pid, process_name } => format!("เตือน: {process_name} (PID {pid}) อยู่ใน allowlist"),
        IncidentAction::TerminatedMaliciousProcess { pid, process_name, killed: true } => format!("KILL {process_name} (PID {pid})"),
        IncidentAction::TerminatedMaliciousProcess { pid, process_name, killed: false } => format!("ควร kill {process_name} (PID {pid}) — ไม่ได้ kill"),
    }
}

impl eframe::App for RustopsyApp {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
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
            ui.selectable_value(&mut self.tab, Tab::Overview, "ภาพรวม");
            ui.selectable_value(&mut self.tab, Tab::Carving, "กู้ไฟล์ (Carving)");
            ui.selectable_value(&mut self.tab, Tab::Memory, "RAM Forensics");
            ui.separator();
            ui.selectable_value(&mut self.tab, Tab::Canary, "Canary Shield");
            ui.separator();
            ui.small("หลักฐานเปิดแบบอ่านอย่างเดียว (memory-mapped)");
        });
        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Overview => {
                ui.heading("ภาพรวมหลักฐาน");
                ui.label("เลือกไฟล์ .dd, .raw หรือ RAM dump จากช่องด้านซ้าย");
                if ui.button("วิเคราะห์พาร์ทิชัน MBR/GPT (sector 512)").clicked() { self.analyze_partitions(); }
                ui.separator();
                ui.label("รายงาน");
                egui::ScrollArea::vertical().show(ui, |ui| { ui.monospace(&self.report); });
            }
            Tab::Carving => {
                ui.heading("Unallocated Space Carving");
                ui.label("ระบุช่วง unallocated ด้วย byte offset และ length");
                ui.horizontal(|ui| { ui.label("Offset"); ui.text_edit_singleline(&mut self.offset); ui.label("Length"); ui.text_edit_singleline(&mut self.length); });
                if ui.button("สแกน signature").clicked() { self.carve(); }
                ui.separator();
                if !self.carved.is_empty() && ui.button("บันทึกไฟล์ที่พบลง rustopsy-recovered").clicked() { self.export_carved(); }
                egui::ScrollArea::vertical().show(ui, |ui| { for (i, f) in self.carved.iter().enumerate() { ui.label(format!("{} — offset {} — {} bytes — .{}", i + 1, f.offset, f.length, f.extension)); } });
            }
            Tab::Memory => {
                ui.heading("Memory / RAM Forensics");
                ui.label("สแกน dump หา IOC strings ทั้ง ASCII และ UTF-16LE (heuristic; ไม่ยืนยันการติดเชื้อ)");
                ui.label("คำค้นเพิ่มเติม (หนึ่งคำต่อบรรทัด, ASCII)");
                ui.text_edit_multiline(&mut self.custom_terms);
                if ui.button("สแกน RAM dump").clicked() { self.scan_memory(); }
                ui.separator();
                egui::ScrollArea::vertical().show(ui, |ui| { for f in &self.findings { ui.monospace(format!("0x{:010X}  [{}/{}]  {}", f.offset, f.rule, f.encoding, f.evidence)); } });
            }
            Tab::Canary => self.canary_ui(ui),
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Never leave hidden decoy files behind when the app closes.
        self.stop_canary();
    }
}

/// egui's bundled fonts have no Thai glyphs; add a system Thai font as fallback.
fn install_thai_font(ctx: &egui::Context) {
    const CANDIDATES: &[&str] = &[
        "C:/Windows/Fonts/LeelawUI.ttf",
        "C:/Windows/Fonts/tahoma.ttf",
        "/usr/share/fonts/truetype/tlwg/Garuda.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansThai-Regular.ttf",
        "/System/Library/Fonts/Supplemental/Ayuthaya.ttf",
    ];
    let Some(bytes) = CANDIDATES.iter().find_map(|p| fs::read(p).ok()) else { return };
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert("thai".into(), std::sync::Arc::new(egui::FontData::from_owned(bytes)));
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        fonts.families.entry(family).or_default().push("thai".into());
    }
    ctx.set_fonts(fonts);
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
