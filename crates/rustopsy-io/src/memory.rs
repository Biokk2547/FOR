//! Read-only heuristic IOC scanning for raw RAM captures; findings require analyst review.
use rayon::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryFinding {
    pub offset: u64,
    pub rule: &'static str,
    /// Text encoding the match was found in (`"ascii"` or `"utf-16le"`).
    pub encoding: &'static str,
    pub evidence: String,
}

/// Built-in IOC strings, stored XOR-encoded (see [`crate::obf`]) so the
/// scanner binary itself is not flagged by antivirus engines.
fn builtin_rules() -> Vec<(&'static str, String)> {
    vec![
        ("ransomware-note", crate::obf!(".onion")),
        ("shadow-copy-deletion", crate::obf!("vssadmin delete shadows")),
        ("backup-catalog-deletion", crate::obf!("wbadmin delete catalog")),
        ("recovery-disabled", crate::obf!("bcdedit /set")),
        ("crypto-api", crate::obf!("CryptEncrypt")),
    ]
}

/// Finds selected ransomware-related strings in a raw dump, in both ASCII and
/// UTF-16LE (the native string encoding on Windows), case-insensitively.
/// This is triage only: it does not identify processes, prove execution, or detect all malware.
pub fn scan_memory_iocs(data: &[u8], extra_terms: &[String]) -> Vec<MemoryFinding> {
    let builtin = builtin_rules();
    let rules: Vec<(&'static str, &str)> = builtin
        .iter()
        .map(|(r, t)| (*r, t.as_str()))
        .chain(extra_terms.iter().map(|t| ("custom-term", t.as_str())))
        .filter(|(_, t)| !t.is_empty() && t.is_ascii())
        .collect();

    let mut findings: Vec<MemoryFinding> = rules
        .par_iter()
        .flat_map_iter(|&(rule, term)| {
            let ascii = term.as_bytes().to_vec();
            let wide: Vec<u8> = ascii.iter().flat_map(|&b| [b, 0]).collect();
            [("ascii", ascii), ("utf-16le", wide)]
                .into_iter()
                .flat_map(move |(encoding, needle)| {
                    occurrences(data, &needle).into_iter().map(move |offset| MemoryFinding {
                        offset: offset as u64,
                        rule,
                        encoding,
                        evidence: decode(&data[offset..offset + needle.len()], encoding),
                    })
                })
                .collect::<Vec<_>>()
        })
        .collect();
    findings.sort_by(|a, b| (a.offset, a.rule).cmp(&(b.offset, b.rule)));
    findings
}

fn decode(bytes: &[u8], encoding: &str) -> String {
    if encoding == "utf-16le" {
        let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn occurrences(data: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > data.len() {
        return vec![];
    }
    data.windows(needle.len())
        .enumerate()
        .filter_map(|(i, w)| w.eq_ignore_ascii_case(needle).then_some(i))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn finds_builtin_ascii_case_insensitive() {
        let mut dump = vec![0u8; 64];
        dump.extend_from_slice(b"cmd /c VSSADMIN Delete Shadows /all");
        let f = scan_memory_iocs(&dump, &[]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].offset, 71);
        assert_eq!(f[0].rule, "shadow-copy-deletion");
        assert_eq!(f[0].encoding, "ascii");
        assert_eq!(f[0].evidence, "VSSADMIN Delete Shadows");
    }

    #[test]
    fn finds_utf16le_strings() {
        let mut dump = vec![0xAAu8; 10];
        dump.extend(utf16("visit abc.onion now"));
        let f = scan_memory_iocs(&dump, &[]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].encoding, "utf-16le");
        assert_eq!(f[0].evidence, ".onion");
    }

    #[test]
    fn custom_terms_report_matched_text() {
        let dump = b"...LockBit 3.0 ... lockbit".to_vec();
        let f = scan_memory_iocs(&dump, &["LOCKBIT".into(), String::new()]);
        assert_eq!(f.iter().filter(|x| x.rule == "custom-term").count(), 2);
        assert_eq!(f[0].evidence, "LockBit");
    }

    #[test]
    fn empty_and_short_input() {
        assert!(scan_memory_iocs(&[], &[]).is_empty());
        assert!(scan_memory_iocs(b".on", &[]).is_empty());
    }
}
