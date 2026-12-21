//! Decoy (Canary) file generation, deployment, and OS-level hiding.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::defense::shannon_entropy;
use crate::CanaryError;

/// Supported decoy file formats with realistic headers and magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanaryFileType {
    Docx,
    Xlsx,
    Pdf,
    Jpg,
}

impl CanaryFileType {
    /// Returns all supported canary file types.
    pub const ALL: [CanaryFileType; 4] = [
        CanaryFileType::Docx,
        CanaryFileType::Xlsx,
        CanaryFileType::Pdf,
        CanaryFileType::Jpg,
    ];

    /// File extension without leading dot.
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pdf => "pdf",
            Self::Jpg => "jpg",
        }
    }

    /// Expected leading magic bytes for format verification.
    pub const fn expected_magic(self) -> &'static [u8] {
        match self {
            Self::Docx | Self::Xlsx => b"PK\x03\x04",
            Self::Pdf => b"%PDF-",
            Self::Jpg => &[0xFF, 0xD8, 0xFF, 0xE0],
        }
    }

    /// Checks whether `data` starts with the expected magic bytes for this format.
    pub fn has_valid_magic(self, data: &[u8]) -> bool {
        let magic = self.expected_magic();
        data.len() >= magic.len() && &data[..magic.len()] == magic
    }

    /// Default decoy filename prefixed with `!` or `_` so it sorts at the top
    /// of directory listings and is encountered early by ransomware crawlers.
    pub const fn default_filename(self) -> &'static str {
        match self {
            Self::Docx => "!_confidential_q4_report.docx",
            Self::Xlsx => "!_financial_ledger_2026.xlsx",
            Self::Pdf => "_tax_assessment_summary.pdf",
            Self::Jpg => "!_passport_scan_backup.jpg",
        }
    }

    /// Infer canary file type from a path's extension.
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "docx" => Some(Self::Docx),
            "xlsx" => Some(Self::Xlsx),
            "pdf" => Some(Self::Pdf),
            "jpg" | "jpeg" => Some(Self::Jpg),
            _ => None,
        }
    }

    /// Generates a realistic decoy payload with valid magic bytes and structured,
    /// low-to-moderate entropy content (well below the 7.5 encryption threshold).
    pub fn realistic_payload(self) -> Vec<u8> {
        match self {
            Self::Docx => {
                let mut buf = Vec::with_capacity(4096);
                // Minimal OOXML ZIP local file header + XML structure
                buf.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
                buf.extend_from_slice(b"[Content_Types].xml");
                buf.extend_from_slice(
                    br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>
"#,
                );
                let body = b"<w:document><w:body><w:p><w:r><w:t>Confidential Q4 Financial Summary and Internal Audit Notes. Do not distribute externally.</w:t></w:r></w:p></w:body></w:document>\n";
                for _ in 0..20 {
                    buf.extend_from_slice(body);
                }
                buf
            }
            Self::Xlsx => {
                let mut buf = Vec::with_capacity(4096);
                buf.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
                buf.extend_from_slice(b"xl/workbook.xml");
                buf.extend_from_slice(
                    br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheets><sheet name="Ledger_2026" sheetId="1" r:id="rId1"/></sheets>
</workbook>
"#,
                );
                let row = b"<row><c t=\"s\"><v>Account_Receivable_2026_Q1</v></c><c><v>124500.00</v></c></row>\n";
                for _ in 0..32 {
                    buf.extend_from_slice(row);
                }
                buf
            }
            Self::Pdf => {
                let mut buf = Vec::with_capacity(4096);
                buf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
                buf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
                buf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
                buf.extend_from_slice(b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n");
                let stream_line = b"(Annual Tax Assessment Summary - Internal Record Only) Tj T*\n";
                buf.extend_from_slice(b"4 0 obj\n<< /Length 2048 >>\nstream\nBT /F1 12 Tf 72 720 Td\n");
                for _ in 0..36 {
                    buf.extend_from_slice(stream_line);
                }
                buf.extend_from_slice(b"ET\nendstream\nendobj\n%%EOF\n");
                buf
            }
            Self::Jpg => {
                let mut buf = Vec::with_capacity(4096);
                // JPEG SOI + APP0 (JFIF)
                buf.extend_from_slice(&[
                    0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01,
                    0x00, 0x00, 0x48, 0x00, 0x48, 0x00, 0x00,
                ]);
                // Structured low-entropy scanline padding
                for i in 0..4000usize {
                    buf.push(((i % 16) as u8).wrapping_mul(4));
                }
                // JPEG EOI
                buf.extend_from_slice(&[0xFF, 0xD9]);
                buf
            }
        }
    }
}

/// Strategy used to hide deployed decoy files from normal users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HideStrategy {
    /// Set OS-level `Hidden + System` attributes on Windows.
    HiddenSystem,
    /// Place decoys inside a hidden subdirectory (e.g., `.config` or `.git`)
    /// and apply `Hidden + System` attributes on Windows.
    HiddenSubdirectory(String),
}

impl Default for HideStrategy {
    fn default() -> Self {
        Self::HiddenSystem
    }
}

/// Metadata for a deployed decoy canary file.
#[derive(Debug, Clone)]
pub struct DecoyFile {
    pub path: PathBuf,
    pub normalized_path: PathBuf,
    pub file_type: CanaryFileType,
    pub baseline_entropy: f64,
    pub baseline_len: usize,
}

/// Manages deployment, lookup, and cleanup of canary decoy files.
#[derive(Debug, Default)]
pub struct DecoyManager {
    decoys: Vec<DecoyFile>,
    index: HashMap<PathBuf, usize>,
}

impl DecoyManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns all currently deployed decoy files.
    pub fn decoys(&self) -> &[DecoyFile] {
        &self.decoys
    }

    /// Deploys the full set of decoy files (`docx`, `xlsx`, `pdf`, `jpg`) into `dir`.
    pub fn deploy_in_dir(
        &mut self,
        dir: &Path,
        strategy: &HideStrategy,
    ) -> Result<Vec<DecoyFile>, CanaryError> {
        let target_dir = match strategy {
            HideStrategy::HiddenSystem => dir.to_path_buf(),
            HideStrategy::HiddenSubdirectory(sub) => {
                let sub_path = dir.join(sub);
                if !sub_path.exists() {
                    fs::create_dir_all(&sub_path)?;
                }
                set_hidden_system_attributes(&sub_path)?;
                sub_path
            }
        };

        if !target_dir.exists() {
            fs::create_dir_all(&target_dir)?;
        }

        let mut deployed = Vec::with_capacity(CanaryFileType::ALL.len());
        for file_type in CanaryFileType::ALL {
            let file_path = target_dir.join(file_type.default_filename());
            // Clear attributes if an older decoy already exists at this path
            if file_path.exists() {
                clear_hidden_system_attributes(&file_path)?;
            }

            let payload = file_type.realistic_payload();
            let baseline_entropy = shannon_entropy(&payload);
            let baseline_len = payload.len();

            {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&file_path)?;
                file.write_all(&payload)?;
                file.sync_all()?;
            }

            set_hidden_system_attributes(&file_path)?;

            let normalized_path = normalize_path(&file_path);
            let decoy = DecoyFile {
                path: file_path,
                normalized_path: normalized_path.clone(),
                file_type,
                baseline_entropy,
                baseline_len,
            };

            let idx = self.decoys.len();
            self.decoys.push(decoy.clone());
            self.index.insert(normalized_path, idx);
            deployed.push(decoy);
        }

        Ok(deployed)
    }

    /// Discovers standard high-value user directories (`Documents`, `Desktop`)
    /// and deploys canary files into each existing directory.
    pub fn deploy_default_user_dirs(
        &mut self,
        strategy: &HideStrategy,
    ) -> Result<Vec<DecoyFile>, CanaryError> {
        let dirs = default_high_value_dirs();
        let mut all = Vec::new();
        for dir in dirs {
            if dir.is_dir() {
                let mut deployed = self.deploy_in_dir(&dir, strategy)?;
                all.append(&mut deployed);
            }
        }
        Ok(all)
    }

    /// Looks up a deployed decoy file by path (handling Windows case-insensitivity and `\\?\` prefixes).
    pub fn lookup(&self, path: &Path) -> Option<&DecoyFile> {
        let norm = normalize_path(path);
        self.index.get(&norm).map(|&idx| &self.decoys[idx])
    }

    /// Removes all deployed decoy files from disk, clearing Hidden/System attributes first.
    pub fn cleanup(&mut self) -> Result<(), CanaryError> {
        for decoy in self.decoys.drain(..) {
            if decoy.path.exists() {
                let _ = clear_hidden_system_attributes(&decoy.path);
                fs::remove_file(&decoy.path)?;
            }
        }
        self.index.clear();
        Ok(())
    }
}

/// Returns standard high-value user directories (`Documents`, `Desktop`) for the current user.
pub fn default_high_value_dirs() -> Vec<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);

    let Some(home) = home else {
        return Vec::new();
    };

    ["Documents", "Desktop"]
        .into_iter()
        .map(|name| home.join(name))
        .filter(|p| p.is_dir())
        .collect()
}

/// Normalizes a path for consistent map lookup across `notify` events and deployed paths.
pub fn normalize_path(path: &Path) -> PathBuf {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = canonical.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    #[cfg(windows)]
    {
        PathBuf::from(stripped.to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(stripped)
    }
}

/// Sets `FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM` on Windows.
#[cfg(windows)]
pub fn set_hidden_system_attributes(path: &Path) -> Result<(), CanaryError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM,
        INVALID_FILE_ATTRIBUTES,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let current = GetFileAttributesW(wide.as_ptr());
        if current == INVALID_FILE_ATTRIBUTES {
            return Err(CanaryError::Io(std::io::Error::last_os_error()));
        }
        let updated = current | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
        if SetFileAttributesW(wide.as_ptr(), updated) == 0 {
            return Err(CanaryError::Io(std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn set_hidden_system_attributes(_path: &Path) -> Result<(), CanaryError> {
    Ok(())
}

/// Clears `FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY` on Windows.
#[cfg(windows)]
pub fn clear_hidden_system_attributes(path: &Path) -> Result<(), CanaryError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM, INVALID_FILE_ATTRIBUTES,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let current = GetFileAttributesW(wide.as_ptr());
        if current == INVALID_FILE_ATTRIBUTES {
            return Err(CanaryError::Io(std::io::Error::last_os_error()));
        }
        let mask = !(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY);
        let mut updated = current & mask;
        if updated == 0 {
            updated = FILE_ATTRIBUTE_NORMAL;
        }
        if SetFileAttributesW(wide.as_ptr(), updated) == 0 {
            return Err(CanaryError::Io(std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn clear_hidden_system_attributes(_path: &Path) -> Result<(), CanaryError> {
    Ok(())
}

/// Returns `true` if `path` has both `FILE_ATTRIBUTE_HIDDEN` and `FILE_ATTRIBUTE_SYSTEM` set on Windows.
#[cfg(windows)]
pub fn is_hidden_system(path: &Path) -> Result<bool, CanaryError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM, INVALID_FILE_ATTRIBUTES,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let attrs = GetFileAttributesW(wide.as_ptr());
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Err(CanaryError::Io(std::io::Error::last_os_error()));
        }
        let required = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
        Ok((attrs & required) == required)
    }
}

#[cfg(not(windows))]
pub fn is_hidden_system(_path: &Path) -> Result<bool, CanaryError> {
    Ok(false)
}
