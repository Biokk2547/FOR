//! Threat scanning: YARA rules (via `yara-x`) plus PE import analysis, over
//! an in-memory buffer (e.g. an evidence image) or a folder of files.
use crate::hash::sha256_hex;
use crate::pe::{assess_imports, parse_imports, PeAssessment};
use std::path::{Path, PathBuf};
use std::time::Duration;

// Built-in generic ransomware rules, XOR-encoded at compile time so the plain
// rule text (shadow-copy commands, ransom-note phrases) is not embedded in the
// binary and the tool is not flagged as malware by antivirus engines.
const RULES_RAW: &[u8] = include_bytes!("../rules/ransomware_generic.yar");
const RULES_ENC: [u8; RULES_RAW.len()] = crate::obf::enc::<{ RULES_RAW.len() }>(RULES_RAW);

/// Source of the built-in rules (decoded at runtime).
pub fn builtin_rules() -> String { crate::obf::dec(&RULES_ENC) }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraMatch {
    pub rule: String,
    pub namespace: String,
    pub description: String,
    pub severity: String,
    /// Offsets of the first few matched patterns (`$id@offset`).
    pub hits: Vec<(String, u64)>,
}

pub struct YaraEngine { rules: yara_x::Rules, sources: Vec<String> }

impl YaraEngine {
    /// Compiles the built-in rules plus any extra `(name, source)` rule files.
    pub fn new(extra: &[(String, String)]) -> Result<Self, String> {
        let mut c = yara_x::Compiler::new();
        c.new_namespace("rustopsy");
        let builtin = builtin_rules();
        c.add_source(builtin.as_str()).map_err(|e| format!("built-in rules: {e}"))?;
        let mut sources = vec!["built-in".to_string()];
        for (i, (name, src)) in extra.iter().enumerate() {
            c.new_namespace(&format!("user{i}"));
            c.add_source(src.as_str()).map_err(|e| format!("{name}: {e}"))?;
            sources.push(name.clone());
        }
        Ok(Self { rules: c.build(), sources })
    }

    /// Loads every `.yar` / `.yara` file directly inside `dir` (or a single file).
    pub fn with_rules_from(path: Option<&Path>) -> Result<Self, String> {
        let mut extra = vec![];
        if let Some(p) = path {
            let files: Vec<PathBuf> = if p.is_dir() {
                std::fs::read_dir(p).map_err(|e| e.to_string())?
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|f| f.extension().is_some_and(|x| x.eq_ignore_ascii_case("yar") || x.eq_ignore_ascii_case("yara")))
                    .collect()
            } else {
                vec![p.to_path_buf()]
            };
            for f in files {
                let src = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
                extra.push((f.display().to_string(), src));
            }
        }
        Self::new(&extra)
    }

    pub fn rule_sources(&self) -> &[String] { &self.sources }

    pub fn scan(&self, data: &[u8]) -> Result<Vec<YaraMatch>, String> {
        let mut s = yara_x::Scanner::new(&self.rules);
        s.set_timeout(Duration::from_secs(300));
        s.max_matches_per_pattern(100);
        let res = s.scan(data).map_err(|e| e.to_string())?;
        Ok(res.matching_rules().map(|r| {
            let mut description = String::new();
            let mut severity = String::new();
            for (k, v) in r.metadata() {
                if let yara_x::MetaValue::String(s) = v {
                    match k { "description" => description = s.to_string(), "severity" => severity = s.to_string(), _ => {} }
                }
            }
            let mut hits = vec![];
            'outer: for p in r.patterns() {
                for m in p.matches() {
                    hits.push((p.identifier().to_string(), m.range().start as u64));
                    if hits.len() >= 10 { break 'outer; }
                }
            }
            YaraMatch { rule: r.identifier().to_string(), namespace: r.namespace().to_string(), description, severity, hits }
        }).collect())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileThreat {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub yara: Vec<YaraMatch>,
    pub pe: Option<PeAssessment>,
}

impl FileThreat {
    /// Worth reporting: any YARA hit or a ransomware-like import profile.
    pub fn is_suspicious(&self) -> bool {
        !self.yara.is_empty() || self.pe.as_ref().is_some_and(|p| p.ransomware_like)
    }
}

#[derive(Debug, Default, Clone)]
pub struct FolderScan {
    pub files_scanned: usize,
    pub skipped: usize,
    pub threats: Vec<FileThreat>,
}

/// Recursively scans `root` (a file or folder). Files larger than `max_size`
/// are skipped. `progress(files_done)` returning `false` cancels the scan.
pub fn scan_path(root: &Path, engine: &YaraEngine, max_size: u64, mut progress: impl FnMut(usize) -> bool) -> FolderScan {
    let mut out = FolderScan::default();
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&p) else { out.skipped += 1; continue };
        if meta.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) { stack.extend(rd.filter_map(|e| e.ok().map(|e| e.path()))); }
            continue;
        }
        if !meta.is_file() || meta.len() > max_size { out.skipped += 1; continue; }
        let Ok(data) = std::fs::read(&p) else { out.skipped += 1; continue };
        let t = scan_buffer(&p, &data, engine);
        out.files_scanned += 1;
        if t.is_suspicious() { out.threats.push(t); }
        if !progress(out.files_scanned) { break; }
    }
    out.threats.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

pub fn scan_buffer(path: &Path, data: &[u8], engine: &YaraEngine) -> FileThreat {
    FileThreat {
        path: path.to_path_buf(),
        size: data.len() as u64,
        sha256: sha256_hex(data),
        yara: engine.scan(data).unwrap_or_default(),
        pe: parse_imports(data).ok().map(|i| assess_imports(&i)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::tests::build_pe;

    #[test]
    fn builtin_rules_compile_and_match_note_and_commands() {
        let e = YaraEngine::new(&[]).unwrap();
        let note = b"!!! ALL YOUR FILES ARE ENCRYPTED !!! To get the decryption key install Tor Browser and pay in bitcoin";
        let m = e.scan(note).unwrap();
        assert!(m.iter().any(|x| x.rule == "Ransom_Note_Text" && x.severity == "high"), "{m:?}");

        let wide: Vec<u8> = "cmd /c vssadmin delete shadows /all /quiet".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let m = e.scan(&wide).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule, "Recovery_Inhibition_Commands");
        assert_eq!(m[0].hits[0].1, 14); // "vssadmin" starts at char 7 => byte 14

        assert!(e.scan(b"just a normal document about files").unwrap().is_empty());
    }

    #[test]
    fn user_rules_and_bad_rules() {
        let e = YaraEngine::new(&[("mine.yar".into(), "rule Mine { strings: $a = \"LOCKBIT\" condition: $a }".into())]).unwrap();
        assert_eq!(e.rule_sources().len(), 2);
        assert_eq!(e.scan(b"xx LOCKBIT xx").unwrap()[0].namespace, "user0");
        assert!(YaraEngine::new(&[("bad.yar".into(), "rule {".into())]).err().unwrap().contains("bad.yar"));
    }

    #[test]
    fn folder_scan_finds_ransomware_like_pe() {
        let dir = std::env::temp_dir().join(format!("rustopsy-threat-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let pe = build_pe(&[("ADVAPI32.dll", &["CryptEncrypt", "CryptImportKey"]), ("KERNEL32.dll", &["FindFirstFileW", "FindNextFileW", "GetLogicalDrives"])]);
        std::fs::write(dir.join("sub").join("evil.exe"), &pe).unwrap();
        std::fs::write(dir.join("clean.txt"), b"hello").unwrap();
        let e = YaraEngine::new(&[]).unwrap();
        let r = scan_path(&dir, &e, 1 << 20, |_| true);
        assert_eq!(r.files_scanned, 2);
        assert_eq!(r.threats.len(), 1);
        let t = &r.threats[0];
        assert!(t.pe.as_ref().unwrap().ransomware_like);
        assert!(t.yara.iter().any(|m| m.rule == "Crypto_With_File_Enumeration"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
