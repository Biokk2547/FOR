//! Self-contained HTML case report (prints cleanly to PDF from any browser).
use rustopsy_canary::behavior::BehaviorAlert;
use rustopsy_canary::defense::{IncidentAction, IncidentRecord};
use rustopsy_canary::network::ObservedConnection;
use rustopsy_io::{CarvedFile, EvidenceHashes, FolderScan, MemoryFinding, Partition, PartitionTable, PcapAnalysis, Severity, YaraMatch};
use std::{fmt::Write as _, path::PathBuf, time::{Duration, SystemTime, UNIX_EPOCH}};

/// A capture file analysed for outbound ransomware traffic.
pub struct PcapReport {
    pub path: String,
    pub sha256: String,
    pub analysis: PcapAnalysis,
}

#[derive(Default, Clone)]
pub struct CaseInfo {
    pub case_number: String,
    pub examiner: String,
    pub evidence_id: String,
    pub notes: String,
}

#[derive(Clone)]
pub struct HashRecord {
    pub hashes: EvidenceHashes,
    pub at: SystemTime,
}

#[derive(Clone)]
pub struct CarvedEntry {
    pub file: CarvedFile,
    pub sha256: String,
    pub saved_as: Option<PathBuf>,
}

pub struct ReportData<'a> {
    pub case: &'a CaseInfo,
    pub generated: SystemTime,
    pub evidence_path: Option<&'a str>,
    pub evidence_size: Option<u64>,
    pub acquisition_hash: Option<&'a HashRecord>,
    pub verification_hash: Option<&'a HashRecord>,
    pub partitions: Option<&'a (PartitionTable, Vec<Partition>)>,
    pub carved: &'a [CarvedEntry],
    pub carve_range: Option<(u64, u64)>,
    pub memory: &'a [MemoryFinding],
    pub memory_scanned: bool,
    pub evidence_yara: Option<&'a [YaraMatch]>,
    pub file_scan: Option<&'a (PathBuf, FolderScan)>,
    pub incidents: &'a [IncidentRecord],
    pub behavior: &'a [BehaviorAlert],
    pub connections: &'a [ObservedConnection],
    pub pcap: Option<&'a PcapReport>,
    pub idr_package: Option<&'a crate::idr::IdrPackage>,
    pub idr_result: Option<&'a crate::idr::IdrResult>,
}

/// Outcome of comparing the acquisition hash against a later re-hash.
#[derive(Debug, PartialEq, Eq)]
pub enum Integrity { NotHashed, NotVerified, Match, Mismatch }

impl ReportData<'_> {
    pub fn integrity(&self) -> Integrity {
        match (self.acquisition_hash, self.verification_hash) {
            (None, _) => Integrity::NotHashed,
            (Some(_), None) => Integrity::NotVerified,
            (Some(a), Some(v)) if a.hashes == v.hashes => Integrity::Match,
            _ => Integrity::Mismatch,
        }
    }
}

pub fn render_html(d: &ReportData) -> String {
    let mut h = String::new();
    let title = if d.case.case_number.trim().is_empty() { "Rustopsy Forensic Report".to_string() } else { format!("Rustopsy Forensic Report — {}", d.case.case_number.trim()) };
    let _ = write!(h, r#"<!DOCTYPE html><html lang="th"><head><meta charset="utf-8"><title>{}</title><style>
body{{font-family:"Leelawadee UI",Tahoma,"Noto Sans Thai",sans-serif;max-width:1000px;margin:24px auto;padding:0 16px;color:#1b1b1b;font-size:14px}}
h1{{font-size:22px;border-bottom:2px solid #333;padding-bottom:6px}}h2{{font-size:17px;margin-top:28px;border-bottom:1px solid #ccc;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%;margin:8px 0}}th,td{{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top}}th{{background:#f2f2f2}}
td.k{{width:200px;background:#fafafa;font-weight:600}}.mono{{font-family:Consolas,"Courier New",monospace;word-break:break-all}}
.ok{{color:#0a6b2d;font-weight:700}}.bad{{color:#b00020;font-weight:700}}.warn{{color:#8a5a00;font-weight:700}}.muted{{color:#666}}
@media print{{body{{margin:0}}h2{{page-break-after:avoid}}tr{{page-break-inside:avoid}}}}
</style></head><body><h1>{}</h1>"#, esc(&title), esc(&title));

    // --- Case information ---
    h.push_str("<h2>1. ข้อมูลคดี</h2><table>");
    row(&mut h, "เลขคดี", &esc_or_dash(&d.case.case_number));
    row(&mut h, "ผู้ตรวจพิสูจน์", &esc_or_dash(&d.case.examiner));
    row(&mut h, "รหัสวัตถุพยาน", &esc_or_dash(&d.case.evidence_id));
    row(&mut h, "วันเวลาที่สร้างรายงาน", &esc(&fmt_utc(d.generated)));
    row(&mut h, "เครื่องมือ", &format!("Rustopsy v{}", env!("CARGO_PKG_VERSION")));
    if !d.case.notes.trim().is_empty() { row(&mut h, "หมายเหตุ", &esc(d.case.notes.trim()).replace('\n', "<br>")); }
    h.push_str("</table>");

    // --- Evidence & integrity ---
    h.push_str("<h2>2. วัตถุพยานและความถูกต้องของข้อมูล</h2>");
    match d.evidence_path {
        None => h.push_str("<p class=\"muted\">ไม่ได้เปิดไฟล์หลักฐาน</p>"),
        Some(p) => {
            h.push_str("<table>");
            row(&mut h, "ไฟล์", &format!("<span class=\"mono\">{}</span>", esc(p)));
            if let Some(sz) = d.evidence_size { row(&mut h, "ขนาด", &format!("{} bytes ({})", sz, human_size(sz))); }
            h.push_str("</table>");
            let status = match d.integrity() {
                Integrity::NotHashed => "<p class=\"warn\">⚠ ยังไม่ได้คำนวณ hash ของหลักฐาน — ไม่สามารถยืนยันความถูกต้องของข้อมูลได้</p>",
                Integrity::NotVerified => "<p class=\"warn\">คำนวณ hash แล้ว แต่ยังไม่ได้ตรวจซ้ำหลังการวิเคราะห์</p>",
                Integrity::Match => "<p class=\"ok\">✔ hash ก่อนและหลังการวิเคราะห์ตรงกัน — หลักฐานไม่ถูกเปลี่ยนแปลง</p>",
                Integrity::Mismatch => "<p class=\"bad\">✘ hash ไม่ตรงกัน — หลักฐานอาจถูกเปลี่ยนแปลงระหว่างการวิเคราะห์</p>",
            };
            h.push_str(status);
            for (label, rec) in [("Hash ครั้งแรก (ก่อนวิเคราะห์)", d.acquisition_hash), ("Hash ตรวจซ้ำ", d.verification_hash)] {
                let Some(r) = rec else { continue };
                let _ = write!(h, "<table><tr><th colspan=\"2\">{} — {} ({} bytes)</th></tr>", label, esc(&fmt_utc(r.at)), r.hashes.bytes);
                row(&mut h, "MD5", &mono(&r.hashes.md5));
                row(&mut h, "SHA-1", &mono(&r.hashes.sha1));
                row(&mut h, "SHA-256", &mono(&r.hashes.sha256));
                h.push_str("</table>");
            }
        }
    }

    // --- Partitions ---
    h.push_str("<h2>3. ตารางพาร์ทิชัน</h2>");
    match d.partitions {
        None => h.push_str("<p class=\"muted\">ไม่ได้วิเคราะห์</p>"),
        Some((t, ps)) => {
            let _ = write!(h, "<p>ชนิดตาราง: <b>{t:?}</b> — พบ {} พาร์ทิชัน (sector 512 bytes)</p>", ps.len());
            if !ps.is_empty() {
                h.push_str("<table><tr><th>#</th><th>ชนิด</th><th>LBA เริ่ม</th><th>จำนวน sector</th><th>Byte offset</th><th>ขนาด</th></tr>");
                for p in ps {
                    let _ = write!(h, "<tr><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>", p.index, esc(&p.type_id), p.start_lba, p.sectors, p.byte_offset, human_size(p.byte_length));
                }
                h.push_str("</table>");
            }
        }
    }

    // --- Carving ---
    h.push_str("<h2>4. ไฟล์ที่กู้คืนได้ (Carving)</h2>");
    match d.carve_range {
        None => h.push_str("<p class=\"muted\">ไม่ได้ทำ carving</p>"),
        Some((start, len)) => {
            let _ = write!(h, "<p>ช่วงที่สแกน: offset {start} ความยาว {len} bytes — พบ {} รายการ</p>", d.carved.len());
            if !d.carved.is_empty() {
                h.push_str("<table><tr><th>#</th><th>ชนิด</th><th>Offset</th><th>ขนาด</th><th>SHA-256</th><th>บันทึกเป็น</th></tr>");
                for (i, c) in d.carved.iter().enumerate() {
                    let saved = c.saved_as.as_ref().map_or_else(|| "<span class=\"muted\">ยังไม่บันทึก</span>".into(), |p| mono(&p.display().to_string()));
                    let _ = write!(h, "<tr><td>{}</td><td>.{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>", i + 1, c.file.extension, c.file.offset, c.file.length, mono(&c.sha256), saved);
                }
                h.push_str("</table>");
            }
        }
    }

    // --- Memory ---
    h.push_str("<h2>5. ร่องรอยในหน่วยความจำ (IOC)</h2>");
    if !d.memory_scanned {
        h.push_str("<p class=\"muted\">ไม่ได้สแกน</p>");
    } else {
        let _ = write!(h, "<p>พบ {} รายการ <span class=\"muted\">(การค้นหาข้อความแบบ heuristic — ต้องให้ผู้เชี่ยวชาญตรวจสอบ ไม่ใช่การยืนยันการติดเชื้อ)</span></p>", d.memory.len());
        if !d.memory.is_empty() {
            h.push_str("<table><tr><th>Offset</th><th>กฎ</th><th>Encoding</th><th>ข้อความที่พบ</th></tr>");
            for f in d.memory {
                let _ = write!(h, "<tr><td class=\"mono\">0x{:X}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>", f.offset, esc(f.rule), f.encoding, esc(&f.evidence));
            }
            h.push_str("</table>");
        }
    }

    // --- YARA / PE threat scan ---
    h.push_str("<h2>6. สแกนภัยคุกคาม (YARA / PE imports)</h2>");
    match d.evidence_yara {
        None => h.push_str("<p class=\"muted\">ไม่ได้สแกนไฟล์หลักฐานด้วย YARA</p>"),
        Some(ms) => {
            let _ = write!(h, "<p>YARA บนไฟล์หลักฐาน: พบ {} กฎ</p>", ms.len());
            yara_table(&mut h, ms);
        }
    }
    if let Some((root, scan)) = d.file_scan {
        let _ = write!(h, "<p>สแกนโฟลเดอร์ <span class=\"mono\">{}</span>: {} ไฟล์ (ข้าม {}) — น่าสงสัย {} ไฟล์</p>", esc(&root.display().to_string()), scan.files_scanned, scan.skipped, scan.threats.len());
        if !scan.threats.is_empty() {
            h.push_str("<table><tr><th>ไฟล์</th><th>SHA-256</th><th>YARA</th><th>PE imports</th></tr>");
            for t in &scan.threats {
                let yara = t.yara.iter().map(|m| esc(&m.rule)).collect::<Vec<_>>().join("<br>");
                let pe = t.pe.as_ref().map_or_else(String::new, |p| {
                    let mut s = if p.ransomware_like { "<span class=\"bad\">มีความสามารถแบบ ransomware</span><br>".to_string() } else { String::new() };
                    if p.likely_packed { s.push_str("<span class=\"warn\">import น้อยผิดปกติ (อาจถูก pack)</span><br>"); }
                    for i in &p.indicators { let _ = write!(s, "{} ({})<br>", esc(i.description), i.apis.len()); }
                    s
                });
                let _ = write!(h, "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td></tr>", esc(&t.path.display().to_string()), esc(&t.sha256), yara, pe);
            }
            h.push_str("</table>");
        }
    }

    // --- Live-system monitoring (not the evidence image) ---
    if !d.incidents.is_empty() || !d.behavior.is_empty() {
        h.push_str("<h2>7. เหตุการณ์จาก Canary Shield / พฤติกรรม</h2><p class=\"muted\">บันทึกจากการเฝ้าระวังเครื่องที่รันโปรแกรม ไม่ได้มาจากไฟล์หลักฐาน</p>");
        if !d.incidents.is_empty() {
            h.push_str("<table><tr><th>เวลา (UTC)</th><th>เหตุการณ์</th><th>Entropy</th><th>สาเหตุ</th><th>การตอบสนอง</th><th>เชื่อมต่อออกขณะนั้น</th><th>ไฟล์</th></tr>");
            for r in d.incidents {
                let entropy = r.analysis.entropy.map_or("-".into(), |e| format!("{e:.2}"));
                let reason = format!("{:?}", r.analysis.reason);
                let reason = if r.analysis.is_suspicious { format!("<span class=\"bad\">{reason}</span>") } else { reason };
                let net = r.network.iter().map(|c| c.remote.to_string()).collect::<Vec<_>>().join("<br>");
                let _ = write!(h, "<tr><td>{}</td><td>{:?}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>", esc(&fmt_utc(r.timestamp)), r.event_kind, entropy, reason, esc(&fmt_action(&r.action)), net, esc(&r.path.display().to_string()));
            }
            h.push_str("</table>");
        }
        if !d.behavior.is_empty() {
            h.push_str("<table><tr><th>เวลา (UTC)</th><th>พฤติกรรม</th><th>Process ที่สงสัย</th><th>ตัวอย่างไฟล์</th></tr>");
            for b in d.behavior {
                let procs = b.suspected_processes.iter().map(|(pid, n)| format!("{} (PID {pid})", esc(n))).collect::<Vec<_>>().join("<br>");
                let files = b.sample_paths.iter().take(3).map(|p| esc(&p.display().to_string())).collect::<Vec<_>>().join("<br>");
                let _ = write!(h, "<tr><td>{}</td><td class=\"bad\">{}</td><td>{}</td><td class=\"mono\">{}</td></tr>", esc(&fmt_utc(b.timestamp)), esc(&b.kind.describe()), procs, files);
            }
            h.push_str("</table>");
        }
    }

    // --- Network ---
    if !d.connections.is_empty() || d.pcap.is_some() {
        h.push_str("<h2>8. เครือข่าย (การเชื่อมต่อขาออก)</h2>");
        if !d.connections.is_empty() {
            let flagged = d.connections.iter().filter(|c| !c.flags.is_empty()).count();
            let _ = write!(h, "<p>การเชื่อมต่อออกอินเทอร์เน็ตที่พบระหว่างเฝ้าระวัง: {} รายการ (น่าสงสัย {flagged})</p>", d.connections.len());
            h.push_str("<table><tr><th>เวลา (UTC)</th><th>Process</th><th>ปลายทาง</th><th>ข้อสังเกต</th></tr>");
            for c in d.connections {
                let flags = if c.flags.is_empty() { "-".into() } else { format!("<span class=\"bad\">{}</span>", c.flags.iter().map(|f| esc(f)).collect::<Vec<_>>().join("<br>")) };
                let _ = write!(h, "<tr><td>{}</td><td>{} (PID {})<br><span class=\"mono muted\">{}</span></td><td class=\"mono\">{}</td><td>{}</td></tr>", esc(&fmt_utc(c.first_seen)), esc(&c.process_name), c.conn.pid, esc(&c.exe_path), c.conn.remote, flags);
            }
            h.push_str("</table>");
        }
        if let Some(p) = d.pcap {
            let a = &p.analysis;
            h.push_str("<table>");
            row(&mut h, "ไฟล์ capture", &mono(&p.path));
            row(&mut h, "SHA-256", &mono(&p.sha256));
            row(&mut h, "Packet / Flow / DNS", &format!("{} / {} / {}", a.packets, a.flows.len(), a.dns.len()));
            h.push_str("</table><p class=\"muted\">ทราฟฟิกที่เข้ารหัส (TLS) อ่านเนื้อหาไม่ได้ — วิเคราะห์จากปลายทาง SNI เวลา และปริมาณข้อมูล</p>");
            if a.alerts.is_empty() {
                h.push_str("<p class=\"ok\">ไม่พบรูปแบบการส่งกุญแจ/ข้อมูลออกที่น่าสงสัย</p>");
            } else {
                h.push_str("<table><tr><th>เวลา (UTC)</th><th>ระดับ</th><th>กฎ</th><th>รายละเอียด</th><th>Flow</th></tr>");
                for x in &a.alerts {
                    let sev = match x.severity { Severity::High => "<span class=\"bad\">สูง</span>", Severity::Medium => "<span class=\"warn\">กลาง</span>", Severity::Info => "ข้อมูล" };
                    let flow = x.flow.map_or_else(String::new, |(c, s)| format!("{c} → {s}"));
                    let _ = write!(h, "<tr><td>{}</td><td>{sev}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td></tr>", esc(&fmt_utc_f(x.ts)), x.rule, esc(&x.detail), flow);
                }
                h.push_str("</table>");
            }
            let mut top: Vec<_> = a.flows.iter().collect();
            top.sort_by(|x, y| y.bytes_out.cmp(&x.bytes_out));
            if !top.is_empty() {
                h.push_str("<p>Flow ที่ส่งข้อมูลออกมากที่สุด</p><table><tr><th>Client → Server</th><th>โปรโตคอล</th><th>ส่งออก</th><th>รับเข้า</th><th>SNI / HTTP</th></tr>");
                for f in top.iter().take(15) {
                    let app = f.sni.clone().or_else(|| f.http.clone()).unwrap_or_default();
                    let _ = write!(h, "<tr><td class=\"mono\">{} → {}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>", f.client, f.server, f.proto, human_size(f.bytes_out), human_size(f.bytes_in), esc(&app));
                }
                h.push_str("</table>");
            }
        }
    }

    // --- Ransomware family identification (third-party service) ---
    let has_result = d.idr_result.is_some_and(|r| !r.family.trim().is_empty() || !r.notes.trim().is_empty() || r.opened_at.is_some());
    if d.idr_package.is_some() || has_result {
        h.push_str("<h2>9. การระบุตระกูล ransomware</h2>");
        if let Some(r) = d.idr_result {
            h.push_str("<table>");
            row(&mut h, "บริการที่ใช้", &esc_or_dash(&r.service));
            if let Some(t) = r.opened_at { row(&mut h, "เปิดเว็บเมื่อ", &esc(&fmt_utc(t))); }
            row(&mut h, "ตระกูล", &if r.family.trim().is_empty() { "<span class=\"muted\">ยังไม่ได้บันทึก</span>".into() } else { format!("<b>{}</b>", esc(r.family.trim())) });
            row(&mut h, "ถอดรหัสได้หรือไม่", &esc_or_dash(&r.decryptable));
            if !r.notes.trim().is_empty() { row(&mut h, "หมายเหตุ", &esc(r.notes.trim()).replace('\n', "<br>")); }
            h.push_str("</table>");
        }
        if let Some(p) = d.idr_package {
            let _ = write!(h, "<p>ไฟล์ที่เตรียมส่งให้บริการภายนอกเมื่อ {} (สำเนา ไฟล์ต้นฉบับไม่ถูกแก้ไข):</p>", esc(&fmt_utc(p.created)));
            h.push_str("<table><tr><th>ประเภท</th><th>ไฟล์ต้นฉบับ</th><th>ขนาด</th><th>SHA-256</th></tr>");
            for (label, f) in [("จดหมายเรียกค่าไถ่", &p.note), ("ไฟล์ที่ถูกเข้ารหัส", &p.sample)] {
                if let Some(f) = f {
                    let _ = write!(h, "<tr><td>{label}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td></tr>", esc(&f.original.display().to_string()), human_size(f.size), esc(&f.sha256));
                }
            }
            h.push_str("</table>");
            if !p.contacts.is_empty() {
                h.push_str("<p>ข้อมูลติดต่อคนร้ายที่พบในจดหมาย:</p><table>");
                for (label, vals) in p.contacts.groups() {
                    if !vals.is_empty() { row(&mut h, label, &vals.iter().map(|v| mono(v)).collect::<Vec<_>>().join("<br>")); }
                }
                h.push_str("</table>");
            }
        }
    }

    h.push_str("<p class=\"muted\" style=\"margin-top:32px\">ไฟล์หลักฐานถูกเปิดแบบอ่านอย่างเดียวตลอดการวิเคราะห์ ค่า SHA-256 ของไฟล์รายงานนี้บันทึกไว้ในไฟล์ .sha256 ที่อยู่ข้างกัน</p></body></html>");
    h
}

pub fn fmt_action(a: &IncidentAction) -> String {
    match a {
        IncidentAction::IgnoredBenign => "ไม่เป็นอันตราย".into(),
        IncidentAction::AlertOnlyNoPid => "แจ้งเตือน (ระบุ process ไม่ได้)".into(),
        IncidentAction::WarnedTrustedProcess { pid, process_name } => format!("เตือน: {process_name} (PID {pid}) อยู่ใน allowlist"),
        IncidentAction::TerminatedMaliciousProcess { pid, process_name, killed: true } => format!("KILL {process_name} (PID {pid})"),
        IncidentAction::TerminatedMaliciousProcess { pid, process_name, killed: false } => format!("ควร kill {process_name} (PID {pid}) — ไม่ได้ kill"),
    }
}

fn yara_table(h: &mut String, ms: &[YaraMatch]) {
    if ms.is_empty() { return; }
    h.push_str("<table><tr><th>กฎ</th><th>ระดับ</th><th>คำอธิบาย</th><th>ตำแหน่งที่พบ (offset)</th></tr>");
    for m in ms {
        let hits = m.hits.iter().map(|(id, off)| format!("{}@0x{off:X}", esc(id))).collect::<Vec<_>>().join(" ");
        let _ = write!(h, "<tr><td class=\"mono\">{}:{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>", esc(&m.namespace), esc(&m.rule), esc(&m.severity), esc(&m.description), hits);
    }
    h.push_str("</table>");
}

/// Formats a fractional Unix timestamp (pcap) as UTC.
pub fn fmt_utc_f(ts: f64) -> String {
    if !ts.is_finite() || ts <= 0.0 { return "-".into(); }
    fmt_utc(UNIX_EPOCH + Duration::from_secs_f64(ts))
}

fn row(h: &mut String, k: &str, v_html: &str) {
    let _ = write!(h, "<tr><td class=\"k\">{}</td><td>{}</td></tr>", esc(k), v_html);
}

fn mono(s: &str) -> String { format!("<span class=\"mono\">{}</span>", esc(s)) }

fn esc_or_dash(s: &str) -> String {
    if s.trim().is_empty() { "<span class=\"muted\">-</span>".into() } else { esc(s.trim()) }
}

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c if c.is_control() && c != '\n' && c != '\t' => o.push('\u{FFFD}'),
            c => o.push(c),
        }
    }
    o
}

pub fn human_size(b: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 { v /= 1024.0; i += 1; }
    if i == 0 { format!("{b} B") } else { format!("{v:.2} {}", U[i]) }
}

/// `YYYY-MM-DD HH:MM:SS UTC` without pulling in a date library.
pub fn fmt_utc(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let (y, m, d) = civil_from_days((secs / 86_400) as i64);
    let s = secs % 86_400;
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", s / 3600, s / 60 % 60, s % 60)
}

/// Compact `YYYYMMDD_HHMMSS` for file names.
pub fn stamp(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let (y, m, d) = civil_from_days((secs / 86_400) as i64);
    let s = secs % 86_400;
    format!("{y:04}{m:02}{d:02}_{:02}{:02}{:02}", s / 3600, s / 60 % 60, s % 60)
}

// Howard Hinnant's days-from-civil inverse.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustopsy_io::FileKind;
    use std::time::Duration;

    fn hashes(tag: &str) -> EvidenceHashes {
        EvidenceHashes { md5: format!("md5{tag}"), sha1: format!("sha1{tag}"), sha256: format!("sha256{tag}"), bytes: 10 }
    }

    #[test]
    fn date_formatting() {
        assert_eq!(fmt_utc(UNIX_EPOCH), "1970-01-01 00:00:00 UTC");
        // 2024-02-29 12:34:56 UTC (leap day)
        let t = UNIX_EPOCH + Duration::from_secs(1_709_210_096);
        assert_eq!(fmt_utc(t), "2024-02-29 12:34:56 UTC");
        assert_eq!(stamp(t), "20240229_123456");
    }

    #[test]
    fn escapes_html() {
        assert_eq!(esc("<a href=\"x\">&'</a>"), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;");
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1536), "1.50 KiB");
    }

    #[test]
    fn report_contains_hashes_and_escapes_user_input() {
        let case = CaseInfo { case_number: "CASE-<1>".into(), examiner: "ผู้ตรวจ".into(), ..Default::default() };
        let a = HashRecord { hashes: hashes("A"), at: UNIX_EPOCH };
        let v = HashRecord { hashes: hashes("A"), at: UNIX_EPOCH };
        let carved = [CarvedEntry { file: CarvedFile { kind: FileKind::Pdf, offset: 100, length: 20, extension: "pdf" }, sha256: "abc123".into(), saved_as: None }];
        let parts = (PartitionTable::Mbr, vec![]);
        let mem = [MemoryFinding { offset: 0x10, rule: "custom-term", encoding: "ascii", evidence: "<script>".into() }];
        let d = ReportData {
            case: &case, generated: UNIX_EPOCH, evidence_path: Some("C:\\e.dd"), evidence_size: Some(10),
            acquisition_hash: Some(&a), verification_hash: Some(&v), partitions: Some(&parts),
            carved: &carved, carve_range: Some((0, 10)), memory: &mem, memory_scanned: true, incidents: &[],
            evidence_yara: None, file_scan: None, behavior: &[], connections: &[], pcap: None, idr_package: None, idr_result: None,
        };
        assert_eq!(d.integrity(), Integrity::Match);
        let html = render_html(&d);
        assert!(html.contains("sha256A") && html.contains("md5A") && html.contains("abc123"));
        assert!(html.contains("CASE-&lt;1&gt;") && !html.contains("CASE-<1>"));
        assert!(html.contains("&lt;script&gt;") && !html.contains("<script>"));
        assert!(html.contains("ตรงกัน"));
    }

    #[test]
    fn integrity_states() {
        let case = CaseInfo::default();
        let a = HashRecord { hashes: hashes("A"), at: UNIX_EPOCH };
        let b = HashRecord { hashes: hashes("B"), at: UNIX_EPOCH };
        let base = |acq, ver| ReportData {
            case: &case, generated: UNIX_EPOCH, evidence_path: Some("x"), evidence_size: None,
            acquisition_hash: acq, verification_hash: ver, partitions: None, carved: &[], carve_range: None,
            memory: &[], memory_scanned: false, incidents: &[],
            evidence_yara: None, file_scan: None, behavior: &[], connections: &[], pcap: None, idr_package: None, idr_result: None,
        };
        assert_eq!(base(None, None).integrity(), Integrity::NotHashed);
        assert_eq!(base(Some(&a), None).integrity(), Integrity::NotVerified);
        assert_eq!(base(Some(&a), Some(&b)).integrity(), Integrity::Mismatch);
        assert!(render_html(&base(Some(&a), Some(&b))).contains("ไม่ตรงกัน"));
    }
}
