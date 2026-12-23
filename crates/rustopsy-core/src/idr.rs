//! Hand-off to ransomware identification services (ID Ransomware, No More Ransom).
//!
//! These services have no public API, and uploading case material to a third
//! party is the examiner's decision, so Rustopsy only *prepares* the upload:
//! it finds the ransom note and a small encrypted sample, copies them (the
//! originals are never touched) into a package folder with hashes and the
//! attacker contacts found in the note, opens that folder and the website,
//! and records the examiner's result for the case report.
use crate::report::{fmt_utc, stamp};
use crate::RustopsyApp;
use eframe::egui;
use rustopsy_canary::behavior::{is_ransom_note, USER_DATA_EXTENSIONS};
use rustopsy_canary::defense::shannon_entropy;
use rustopsy_io::{decode_note, extract_contacts, sha256_hex, RansomContacts};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub const ID_RANSOMWARE_URL: &str = "https://id-ransomware.malwarehunterteam.com/";
pub const NO_MORE_RANSOM_URL: &str = "https://www.nomoreransom.org/crypto-sheriff.php";
/// Keep the uploaded sample small; identification only needs the file header/trailer.
const MAX_SAMPLE_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct PackagedFile { pub original: PathBuf, pub copy: PathBuf, pub sha256: String, pub size: u64 }

#[derive(Debug, Clone)]
pub struct IdrPackage {
    pub dir: PathBuf,
    pub created: SystemTime,
    pub note: Option<PackagedFile>,
    pub sample: Option<PackagedFile>,
    pub contacts: RansomContacts,
}

/// What the examiner reports back after using the website.
#[derive(Debug, Clone, Default)]
pub struct IdrResult {
    pub service: String,
    pub family: String,
    pub decryptable: String,
    pub notes: String,
    pub opened_at: Option<SystemTime>,
}

#[derive(Default)]
pub struct IdrUi {
    pub search_dir: String,
    pub note_path: String,
    pub sample_path: String,
    pub note_candidates: Vec<PathBuf>,
    pub sample_candidates: Vec<PathBuf>,
    pub preview_contacts: Option<RansomContacts>,
    pub package: Option<IdrPackage>,
    pub result: IdrResult,
}

/// A file that looks encrypted by ransomware: unusual or appended extension
/// and near-random content. Returns its entropy.
fn looks_encrypted(p: &Path, size: u64) -> Option<f64> {
    if size < 512 || size > MAX_SAMPLE_BYTES { return None; }
    let ext = p.extension()?.to_string_lossy().to_ascii_lowercase();
    let stem_ext = Path::new(p.file_stem()?).extension().map(|e| e.to_string_lossy().to_ascii_lowercase());
    let appended = stem_ext.is_some_and(|e| USER_DATA_EXTENSIONS.contains(&e.as_str()));
    // Compressed formats are naturally high-entropy; only consider them when an extension was appended.
    if USER_DATA_EXTENSIONS.contains(&ext.as_str()) && !appended { return None; }
    if ["exe", "dll", "sys", "msi", "cab", "lnk", "tmp", "log", "ini", "dat"].contains(&ext.as_str()) { return None; }
    let mut buf = vec![0u8; 64 * 1024];
    let n = std::fs::File::open(p).ok()?.read(&mut buf).ok()?;
    let h = shannon_entropy(&buf[..n]);
    (h >= 7.5).then_some(h)
}

/// Walks `root` (bounded) looking for ransom notes and encrypted-looking files.
/// Samples are sorted smallest first (best for upload).
pub fn find_candidates(root: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut notes = vec![];
    let mut samples: Vec<(u64, PathBuf)> = vec![];
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            visited += 1;
            if visited > 50_000 { break; }
            let p = e.path();
            let Ok(md) = e.metadata() else { continue };
            if md.is_dir() {
                if depth < 6 { stack.push((p, depth + 1)); }
            } else if is_ransom_note(&p) {
                if notes.len() < 50 { notes.push(p); }
            } else if samples.len() < 200 && looks_encrypted(&p, md.len()).is_some() {
                samples.push((md.len(), p));
            }
        }
    }
    samples.sort();
    (notes, samples.into_iter().map(|s| s.1).take(20).collect())
}

fn copy_into(src: &Path, dir: &Path, prefix: &str) -> std::io::Result<PackagedFile> {
    let data = std::fs::read(src)?;
    let name = format!("{prefix}_{}", src.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into()));
    let copy = dir.join(name);
    std::fs::write(&copy, &data)?;
    Ok(PackagedFile { original: src.to_path_buf(), copy, sha256: sha256_hex(&data), size: data.len() as u64 })
}

/// Copies the note and sample into `base/<stamp>/` and writes a manifest.
pub fn build_package(base: &Path, note: Option<&Path>, sample: Option<&Path>) -> Result<IdrPackage, String> {
    if note.is_none() && sample.is_none() { return Err("เลือกจดหมายเรียกค่าไถ่หรือไฟล์ที่ถูกเข้ารหัสอย่างน้อยหนึ่งไฟล์".into()); }
    if let Some(s) = sample {
        let size = std::fs::metadata(s).map_err(|e| format!("{}: {e}", s.display()))?.len();
        if size > MAX_SAMPLE_BYTES { return Err(format!("ไฟล์ตัวอย่างใหญ่เกิน {} MiB — เลือกไฟล์ที่เล็กกว่า", MAX_SAMPLE_BYTES / 1024 / 1024)); }
    }
    let created = SystemTime::now();
    let dir = base.join(stamp(created));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let note_pf = note.map(|n| copy_into(n, &dir, "ransom_note")).transpose().map_err(|e| format!("คัดลอกจดหมายไม่ได้: {e}"))?;
    let sample_pf = sample.map(|s| copy_into(s, &dir, "encrypted_sample")).transpose().map_err(|e| format!("คัดลอกไฟล์ตัวอย่างไม่ได้: {e}"))?;
    let contacts = note_pf.as_ref().and_then(|n| std::fs::read(&n.copy).ok()).map(|b| extract_contacts(&decode_note(&b))).unwrap_or_default();

    let mut m = format!("Rustopsy — ransomware identification package\nCreated: {}\n\n", fmt_utc(created));
    for (label, f) in [("Ransom note", &note_pf), ("Encrypted sample", &sample_pf)] {
        if let Some(f) = f {
            m += &format!("{label}:\n  original: {}\n  copy:     {}\n  size:     {} bytes\n  sha256:   {}\n\n", f.original.display(), f.copy.display(), f.size, f.sha256);
        }
    }
    m += "Attacker contacts found in the note:\n";
    if contacts.is_empty() { m += "  (none)\n"; }
    for (label, vals) in contacts.groups() {
        for v in vals { m += &format!("  {label}: {v}\n"); }
    }
    m += &format!("\nUpload the files above at:\n  {ID_RANSOMWARE_URL}\n  {NO_MORE_RANSOM_URL}\n\
                   Note: uploading sends these files to a third party. Check your case/organisation policy first.\n");
    std::fs::write(dir.join("MANIFEST.txt"), m).map_err(|e| e.to_string())?;
    Ok(IdrPackage { dir: std::path::absolute(&dir).unwrap_or(dir), created, note: note_pf, sample: sample_pf, contacts })
}

pub fn open_target(target: &str) {
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer").arg(target).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(target).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(target).spawn();
}

fn opt_path(s: &str) -> Option<PathBuf> {
    let t = s.trim().trim_matches('"');
    (!t.is_empty()).then(|| PathBuf::from(t))
}

impl RustopsyApp {
    fn idr_find(&mut self) {
        let root = opt_path(&self.idr.search_dir).or_else(|| self.canary_dirs().into_iter().next());
        let Some(root) = root else { self.status = "ระบุโฟลเดอร์ที่จะค้นหา".into(); return };
        let (notes, samples) = find_candidates(&root);
        if self.idr.note_path.trim().is_empty() { if let Some(n) = notes.first() { self.idr.note_path = n.display().to_string(); } }
        if self.idr.sample_path.trim().is_empty() { if let Some(s) = samples.first() { self.idr.sample_path = s.display().to_string(); } }
        self.status = format!("พบจดหมายเรียกค่าไถ่ {} ไฟล์ และไฟล์ที่น่าจะถูกเข้ารหัส {} ไฟล์ใน {}", notes.len(), samples.len(), root.display());
        self.idr.note_candidates = notes;
        self.idr.sample_candidates = samples;
        self.idr_preview();
    }

    fn idr_preview(&mut self) {
        self.idr.preview_contacts = opt_path(&self.idr.note_path).and_then(|p| std::fs::read(p).ok()).map(|b| extract_contacts(&decode_note(&b)));
    }

    /// Prepare the package, then open the folder and the website.
    fn idr_go(&mut self, url: &str, service: &str) {
        let note = opt_path(&self.idr.note_path);
        let sample = opt_path(&self.idr.sample_path);
        match build_package(Path::new("rustopsy-idr"), note.as_deref(), sample.as_deref()) {
            Ok(pkg) => {
                open_target(&pkg.dir.display().to_string());
                open_target(url);
                self.status = format!("เตรียมไฟล์ไว้ที่ {} แล้วเปิด {service} — ลากไฟล์จากโฟลเดอร์ไปวางในหน้าเว็บ", pkg.dir.display());
                self.idr.result.service = service.into();
                self.idr.result.opened_at = Some(SystemTime::now());
                self.idr.package = Some(pkg);
            }
            Err(e) => self.status = e,
        }
    }

    pub(crate) fn idr_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("ระบุตระกูล ransomware (ID Ransomware / No More Ransom)");
        ui.label("เตรียมจดหมายเรียกค่าไถ่และไฟล์ที่ถูกเข้ารหัส 1 ไฟล์ แล้วเปิดเว็บให้คุณอัปโหลดเอง — เว็บจะบอกตระกูลและว่ามีเครื่องมือถอดรหัสฟรีหรือไม่");
        ui.colored_label(egui::Color32::YELLOW, "⚠ การอัปโหลดคือการส่งไฟล์ให้บุคคลที่สาม ตรวจสอบนโยบายของคดี/องค์กรก่อน ไฟล์ต้นฉบับจะไม่ถูกแก้ไข (โปรแกรมคัดลอกไปไว้ในโฟลเดอร์แยก)");
        ui.separator();
        ui.strong("1. หาไฟล์");
        ui.horizontal(|ui| {
            ui.label("ค้นในโฟลเดอร์");
            ui.text_edit_singleline(&mut self.idr.search_dir);
            if ui.button("ค้นหาอัตโนมัติ").on_hover_text("ว่างไว้ = ใช้โฟลเดอร์แรกของ Canary Shield").clicked() { self.idr_find(); }
        });
        egui::Grid::new("idr_paths").num_columns(2).show(ui, |ui| {
            ui.label("จดหมายเรียกค่าไถ่");
            if ui.add(egui::TextEdit::singleline(&mut self.idr.note_path).desired_width(600.0)).changed() { self.idr_preview(); }
            ui.end_row();
            ui.label("ไฟล์ที่ถูกเข้ารหัส");
            ui.add(egui::TextEdit::singleline(&mut self.idr.sample_path).desired_width(600.0));
            ui.end_row();
        });
        let mut pick_note = None;
        let mut pick_sample = None;
        if !self.idr.note_candidates.is_empty() || !self.idr.sample_candidates.is_empty() {
            ui.collapsing(format!("ไฟล์ที่พบ (จดหมาย {}, ไฟล์เข้ารหัส {})", self.idr.note_candidates.len(), self.idr.sample_candidates.len()), |ui| {
                for n in &self.idr.note_candidates { if ui.small_button(format!("📄 {}", n.display())).clicked() { pick_note = Some(n.clone()); } }
                for s in &self.idr.sample_candidates {
                    let size = std::fs::metadata(s).map(|m| m.len()).unwrap_or(0);
                    if ui.small_button(format!("🔒 {} ({} bytes)", s.display(), size)).clicked() { pick_sample = Some(s.clone()); }
                }
            });
        }
        if let Some(n) = pick_note { self.idr.note_path = n.display().to_string(); self.idr_preview(); }
        if let Some(s) = pick_sample { self.idr.sample_path = s.display().to_string(); }

        if let Some(c) = &self.idr.preview_contacts {
            ui.label("ข้อมูลติดต่อคนร้ายในจดหมาย (ใช้กรอกในช่องค้นหาของเว็บได้):");
            if c.is_empty() { ui.small("ไม่พบอีเมล / ที่อยู่ bitcoin / onion / Tox"); }
            for (label, vals) in c.groups() {
                for v in vals {
                    ui.horizontal(|ui| { ui.strong(label); ui.monospace(v); if ui.small_button("คัดลอก").clicked() { ui.ctx().copy_text(v.clone()); } });
                }
            }
        }
        ui.separator();
        ui.strong("2. เตรียมไฟล์และเปิดเว็บ");
        ui.horizontal(|ui| {
            if ui.button("🌐 เตรียมไฟล์และเปิด ID Ransomware").clicked() { self.idr_go(ID_RANSOMWARE_URL, "ID Ransomware"); }
            if ui.button("เปิด No More Ransom (Crypto Sheriff)").clicked() { self.idr_go(NO_MORE_RANSOM_URL, "No More Ransom"); }
        });
        if let Some(p) = &self.idr.package {
            ui.label(format!("โฟลเดอร์: {}", p.dir.display()));
            for f in [&p.note, &p.sample].into_iter().flatten() {
                ui.monospace(format!("{}  SHA-256 {}", f.copy.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), f.sha256));
            }
            if ui.small_button("เปิดโฟลเดอร์อีกครั้ง").clicked() { open_target(&p.dir.display().to_string()); }
        }
        ui.separator();
        ui.strong("3. บันทึกผลจากเว็บ (จะอยู่ในรายงานคดี)");
        egui::Grid::new("idr_result").num_columns(2).show(ui, |ui| {
            ui.label("ตระกูล ransomware"); ui.text_edit_singleline(&mut self.idr.result.family); ui.end_row();
            ui.label("ถอดรหัสได้หรือไม่");
            egui::ComboBox::from_id_salt("decryptable").selected_text(if self.idr.result.decryptable.is_empty() { "ยังไม่ทราบ" } else { &self.idr.result.decryptable }).show_ui(ui, |ui| {
                for v in ["ยังไม่ทราบ", "มีเครื่องมือถอดรหัสฟรี", "ถอดรหัสไม่ได้ (ณ ตอนนี้)", "ระบุตระกูลไม่ได้"] {
                    ui.selectable_value(&mut self.idr.result.decryptable, v.to_string(), v);
                }
            });
            ui.end_row();
            ui.label("หมายเหตุ / ลิงก์ผลลัพธ์"); ui.text_edit_multiline(&mut self.idr.result.notes); ui.end_row();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(n: usize) -> Vec<u8> {
        let mut s: u64 = 0x2545_f491_4f6c_dd1d;
        (0..n).map(|_| { s ^= s << 13; s ^= s >> 7; s ^= s << 17; (s >> 24) as u8 }).collect()
    }

    #[test]
    fn finds_notes_and_samples_and_builds_package() {
        let root = std::env::temp_dir().join(format!("rustopsy-idr-test-{}", std::process::id()));
        let docs = root.join("docs");
        std::fs::create_dir_all(&docs).unwrap();
        std::fs::write(docs.join("README_RESTORE.txt"), "Write to helpdesk@example.org\nBTC 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").unwrap();
        std::fs::write(docs.join("big.xlsx.crypt"), random(20_000)).unwrap();
        std::fs::write(docs.join("small.docx.crypt"), random(4_000)).unwrap();
        std::fs::write(docs.join("photo.jpg"), random(4_000)).unwrap(); // normal compressed file: ignored
        std::fs::write(docs.join("notes.txt"), b"hello").unwrap();

        let (notes, samples) = find_candidates(&root);
        assert_eq!(notes, vec![docs.join("README_RESTORE.txt")]);
        assert_eq!(samples, vec![docs.join("small.docx.crypt"), docs.join("big.xlsx.crypt")]);

        let pkg = build_package(&root.join("out"), Some(&notes[0]), Some(&samples[0])).unwrap();
        assert_eq!(pkg.contacts.emails, vec!["helpdesk@example.org"]);
        assert_eq!(pkg.contacts.bitcoin.len(), 1);
        let s = pkg.sample.as_ref().unwrap();
        assert_eq!(s.sha256, sha256_hex(&std::fs::read(&samples[0]).unwrap()));
        assert!(s.copy.exists() && samples[0].exists(), "original must stay in place");
        let manifest = std::fs::read_to_string(pkg.dir.join("MANIFEST.txt")).unwrap();
        assert!(manifest.contains(&s.sha256) && manifest.contains("helpdesk@example.org") && manifest.contains(ID_RANSOMWARE_URL));

        assert!(build_package(&root.join("out"), None, None).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
