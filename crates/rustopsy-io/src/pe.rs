//! Static Windows PE import-table analysis.
//!
//! Real-time API-call monitoring needs kernel callbacks or ETW (admin). As a
//! user-mode substitute this reads which APIs an executable *declares* it will
//! call and flags ransomware-typical capability combinations. Packed or
//! obfuscated malware resolves APIs at runtime and will show few imports,
//! which is itself reported as an indicator.
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PeError {
    #[error("not a PE file (missing MZ/PE signature)")]
    NotPe,
    #[error("PE structure is truncated or malformed")]
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DllImports { pub dll: String, pub functions: Vec<String> }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeImports { pub is_64: bool, pub dlls: Vec<DllImports> }

impl PeImports {
    pub fn function_count(&self) -> usize { self.dlls.iter().map(|d| d.functions.len()).sum() }
    fn has_any(&self, names: &[&str]) -> Vec<String> {
        let mut hits = vec![];
        for d in &self.dlls {
            for f in &d.functions {
                if names.iter().any(|n| f.eq_ignore_ascii_case(n)) { hits.push(format!("{}!{}", d.dll, f)); }
            }
        }
        hits
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeIndicator { pub category: &'static str, pub description: &'static str, pub apis: Vec<String> }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeAssessment {
    pub indicators: Vec<PeIndicator>,
    /// `true` when encryption + file enumeration capabilities are both present.
    pub ransomware_like: bool,
    /// Very few imports usually means a packed/obfuscated binary.
    pub likely_packed: bool,
}

const CRYPTO: &[&str] = &[
    "CryptEncrypt", "CryptGenKey", "CryptImportKey", "CryptExportKey", "CryptDeriveKey", "CryptGenRandom",
    "CryptAcquireContextA", "CryptAcquireContextW", "BCryptEncrypt", "BCryptGenerateSymmetricKey",
    "BCryptImportKeyPair", "BCryptExportKey", "BCryptGenRandom", "BCryptOpenAlgorithmProvider",
];
const FILE_ENUM: &[&str] = &["FindFirstFileA", "FindFirstFileW", "FindFirstFileExA", "FindFirstFileExW", "FindNextFileA", "FindNextFileW"];
const DRIVE_ENUM: &[&str] = &["GetLogicalDrives", "GetLogicalDriveStringsA", "GetLogicalDriveStringsW", "GetDriveTypeA", "GetDriveTypeW"];
const SHARE_ENUM: &[&str] = &["NetShareEnum", "WNetOpenEnumA", "WNetOpenEnumW", "WNetEnumResourceA", "WNetEnumResourceW"];
const FILE_RENAME: &[&str] = &["MoveFileA", "MoveFileW", "MoveFileExA", "MoveFileExW", "SetFileInformationByHandle"];
const PROC_KILL: &[&str] = &["TerminateProcess", "CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW"];
const SERVICE_STOP: &[&str] = &["ControlService", "OpenSCManagerA", "OpenSCManagerW", "ChangeServiceConfigW"];
const NETWORK: &[&str] = &[
    "InternetOpenA", "InternetOpenW", "InternetConnectA", "InternetConnectW", "HttpSendRequestA", "HttpSendRequestW",
    "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest", "connect", "send", "WSAConnect", "WSASend", "URLDownloadToFileW",
];

pub fn assess_imports(imp: &PeImports) -> PeAssessment {
    let groups: [(&str, &str, &[&str]); 8] = [
        ("crypto", "เรียกใช้ API เข้ารหัส/สร้างกุญแจ", CRYPTO),
        ("file-enumeration", "ไล่ค้นไฟล์ในโฟลเดอร์", FILE_ENUM),
        ("drive-enumeration", "ไล่ค้นไดรฟ์ทั้งหมด", DRIVE_ENUM),
        ("share-enumeration", "ไล่ค้นโฟลเดอร์แชร์ในเครือข่าย", SHARE_ENUM),
        ("file-rename", "เปลี่ยนชื่อ/ย้ายไฟล์", FILE_RENAME),
        ("process-kill", "ไล่ดูและปิด process อื่น", PROC_KILL),
        ("service-control", "หยุด/แก้ไข service (เช่น backup, database)", SERVICE_STOP),
        ("network", "ติดต่อเครือข่าย (อาจส่ง key ออก)", NETWORK),
    ];
    let indicators: Vec<PeIndicator> = groups
        .iter()
        .filter_map(|&(category, description, names)| {
            let apis = imp.has_any(names);
            (!apis.is_empty()).then_some(PeIndicator { category, description, apis })
        })
        .collect();
    let has = |c: &str| indicators.iter().any(|i| i.category == c);
    PeAssessment {
        ransomware_like: has("crypto") && has("file-enumeration"),
        likely_packed: imp.function_count() < 10,
        indicators,
    }
}

fn u16_at(d: &[u8], o: usize) -> Result<u16, PeError> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or(PeError::Malformed)
}
fn u32_at(d: &[u8], o: usize) -> Result<u32, PeError> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok_or(PeError::Malformed)
}
fn u64_at(d: &[u8], o: usize) -> Result<u64, PeError> {
    d.get(o..o + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap())).ok_or(PeError::Malformed)
}

struct Section { va: u32, vsize: u32, raw_ptr: u32, raw_size: u32 }

fn rva_to_off(sections: &[Section], rva: u32) -> Option<usize> {
    sections.iter().find_map(|s| {
        let span = s.vsize.max(s.raw_size);
        (rva >= s.va && rva - s.va < span && rva - s.va < s.raw_size).then(|| (s.raw_ptr + (rva - s.va)) as usize)
    })
}

fn cstr(d: &[u8], off: usize) -> Result<String, PeError> {
    let tail = d.get(off..).ok_or(PeError::Malformed)?;
    let end = tail.iter().take(512).position(|&b| b == 0).ok_or(PeError::Malformed)?;
    Ok(String::from_utf8_lossy(&tail[..end]).into_owned())
}

/// Parses the import directory of a PE32 / PE32+ image (file layout, not mapped).
pub fn parse_imports(d: &[u8]) -> Result<PeImports, PeError> {
    if d.get(..2) != Some(b"MZ") { return Err(PeError::NotPe); }
    let pe = u32_at(d, 0x3c)? as usize;
    if d.get(pe..pe + 4) != Some(b"PE\0\0") { return Err(PeError::NotPe); }
    let coff = pe + 4;
    let nsec = u16_at(d, coff + 2)? as usize;
    let opt_size = u16_at(d, coff + 16)? as usize;
    let opt = coff + 20;
    let is_64 = match u16_at(d, opt)? { 0x10b => false, 0x20b => true, _ => return Err(PeError::Malformed) };
    let (nrva_off, dirs_off) = if is_64 { (opt + 108, opt + 112) } else { (opt + 92, opt + 96) };
    if u32_at(d, nrva_off)? < 2 { return Ok(PeImports { is_64, dlls: vec![] }); }
    let import_rva = u32_at(d, dirs_off + 8)?;

    let sec_base = opt + opt_size;
    let sections = (0..nsec.min(96))
        .map(|i| {
            let s = sec_base + i * 40;
            Ok(Section { vsize: u32_at(d, s + 8)?, va: u32_at(d, s + 12)?, raw_size: u32_at(d, s + 16)?, raw_ptr: u32_at(d, s + 20)? })
        })
        .collect::<Result<Vec<_>, PeError>>()?;
    if import_rva == 0 { return Ok(PeImports { is_64, dlls: vec![] }); }
    let mut desc = rva_to_off(&sections, import_rva).ok_or(PeError::Malformed)?;

    let mut dlls = vec![];
    let mut total_funcs = 0usize;
    for _ in 0..4096 {
        let oft = u32_at(d, desc)?;
        let name_rva = u32_at(d, desc + 12)?;
        let ft = u32_at(d, desc + 16)?;
        if oft == 0 && name_rva == 0 && ft == 0 { break; }
        let dll = rva_to_off(&sections, name_rva).map(|o| cstr(d, o)).transpose()?.unwrap_or_default();
        let thunk_rva = if oft != 0 { oft } else { ft };
        let mut functions = vec![];
        if let Some(mut t) = rva_to_off(&sections, thunk_rva) {
            let step = if is_64 { 8 } else { 4 };
            while total_funcs < 65_536 {
                let (val, by_ordinal) = if is_64 {
                    let v = u64_at(d, t)?;
                    (v, v & (1 << 63) != 0)
                } else {
                    let v = u64::from(u32_at(d, t)?);
                    (v, v & (1 << 31) != 0)
                };
                if val == 0 { break; }
                if by_ordinal {
                    functions.push(format!("#{}", val & 0xffff));
                } else if let Some(o) = rva_to_off(&sections, val as u32) {
                    functions.push(cstr(d, o + 2)?);
                }
                total_funcs += 1;
                t += step;
            }
        }
        dlls.push(DllImports { dll, functions });
        desc += 20;
    }
    Ok(PeImports { is_64, dlls })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a minimal PE32+ file with one section holding an import table.
    pub(crate) fn build_pe(imports: &[(&str, &[&str])]) -> Vec<u8> {
        const SEC_VA: u32 = 0x1000;
        const SEC_RAW: u32 = 0x200;
        let mut sec = vec![0u8; 20 * (imports.len() + 1)]; // descriptors + terminator
        let mut descs = vec![];
        for (dll, funcs) in imports {
            let name_rva = SEC_VA + sec.len() as u32;
            sec.extend_from_slice(dll.as_bytes());
            sec.push(0);
            let mut name_rvas = vec![];
            for f in *funcs {
                name_rvas.push(SEC_VA + sec.len() as u32);
                sec.extend_from_slice(&[0, 0]); // hint
                sec.extend_from_slice(f.as_bytes());
                sec.push(0);
            }
            while sec.len() % 8 != 0 { sec.push(0); }
            let thunk_rva = SEC_VA + sec.len() as u32;
            for r in name_rvas { sec.extend_from_slice(&u64::from(r).to_le_bytes()); }
            sec.extend_from_slice(&0u64.to_le_bytes());
            descs.push((thunk_rva, name_rva));
        }
        for (i, (thunk, name)) in descs.iter().enumerate() {
            let o = i * 20;
            sec[o..o + 4].copy_from_slice(&thunk.to_le_bytes());
            sec[o + 12..o + 16].copy_from_slice(&name.to_le_bytes());
            sec[o + 16..o + 20].copy_from_slice(&thunk.to_le_bytes());
        }
        let mut d = vec![0u8; SEC_RAW as usize];
        d[0..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        d[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        d[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        d[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        d[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        let opt = coff + 20;
        d[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        d[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        d[opt + 120..opt + 124].copy_from_slice(&SEC_VA.to_le_bytes()); // import dir RVA
        d[opt + 124..opt + 128].copy_from_slice(&(20u32 * imports.len() as u32).to_le_bytes());
        let s = opt + 240;
        d[s..s + 5].copy_from_slice(b".idat");
        d[s + 8..s + 12].copy_from_slice(&(sec.len() as u32).to_le_bytes());
        d[s + 12..s + 16].copy_from_slice(&SEC_VA.to_le_bytes());
        d[s + 16..s + 20].copy_from_slice(&(sec.len() as u32).to_le_bytes());
        d[s + 20..s + 24].copy_from_slice(&SEC_RAW.to_le_bytes());
        d.extend_from_slice(&sec);
        d
    }

    #[test]
    fn parses_synthetic_imports_and_flags_ransomware_combo() {
        let pe = build_pe(&[
            ("ADVAPI32.dll", &["CryptAcquireContextW", "CryptEncrypt", "CryptGenKey"]),
            ("KERNEL32.dll", &["FindFirstFileW", "FindNextFileW", "MoveFileExW", "GetLogicalDrives", "CloseHandle"]),
            ("WININET.dll", &["InternetOpenW", "HttpSendRequestW"]),
        ]);
        let imp = parse_imports(&pe).unwrap();
        assert!(imp.is_64);
        assert_eq!(imp.dlls.len(), 3);
        assert_eq!(imp.dlls[0].functions, vec!["CryptAcquireContextW", "CryptEncrypt", "CryptGenKey"]);
        let a = assess_imports(&imp);
        assert!(a.ransomware_like);
        assert!(!a.likely_packed);
        let cats: Vec<_> = a.indicators.iter().map(|i| i.category).collect();
        assert_eq!(cats, vec!["crypto", "file-enumeration", "drive-enumeration", "file-rename", "network"]);
    }

    #[test]
    fn benign_and_packed() {
        let imp = parse_imports(&build_pe(&[("KERNEL32.dll", &["ExitProcess"])])).unwrap();
        let a = assess_imports(&imp);
        assert!(!a.ransomware_like);
        assert!(a.likely_packed);
    }

    #[test]
    fn rejects_non_pe_and_truncated() {
        assert_eq!(parse_imports(b"hello"), Err(PeError::NotPe));
        let mut pe = build_pe(&[("KERNEL32.dll", &["ExitProcess"])]);
        pe.truncate(0x100);
        assert!(parse_imports(&pe).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn parses_real_system_binary() {
        let data = std::fs::read(r"C:\Windows\System32\cmd.exe").unwrap();
        let imp = parse_imports(&data).unwrap();
        assert!(imp.function_count() > 50, "cmd.exe should import many functions");
        assert!(imp.dlls.iter().any(|d| d.dll.to_ascii_lowercase().ends_with(".dll")));
    }
}
