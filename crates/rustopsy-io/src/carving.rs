//! Signature carving for caller-supplied unallocated ranges. Does not modify evidence.
use rayon::prelude::*;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind { Jpeg, Png, Pdf, Zip }
impl FileKind {
    fn header(self) -> &'static [u8] { match self { Self::Jpeg => &[0xff,0xd8,0xff], Self::Png => b"\x89PNG\r\n\x1a\n", Self::Pdf => b"%PDF-", Self::Zip => b"PK\x03\x04" } }
    fn footer(self) -> &'static [u8] { match self { Self::Jpeg => &[0xff,0xd9], Self::Png => b"IEND\xaeB`\x82", Self::Pdf => b"%%EOF", Self::Zip => b"PK\x05\x06" } }
    fn extension(self) -> &'static str { match self { Self::Jpeg => "jpg", Self::Png => "png", Self::Pdf => "pdf", Self::Zip => "zip" } }
}

#[derive(Debug, Clone)]
pub struct CarveConfig { pub kinds: Vec<FileKind>, pub max_file_size: usize, pub overlap: usize }
impl Default for CarveConfig { fn default() -> Self { Self { kinds: vec![FileKind::Jpeg, FileKind::Png, FileKind::Pdf, FileKind::Zip], max_file_size: 64 * 1024 * 1024, overlap: 4096 } } }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarvedFile { pub kind: FileKind, pub offset: u64, pub length: usize, pub extension: &'static str }
#[derive(Debug, Error)]
pub enum CarveError { #[error("unallocated range is outside the image") ] OutOfBounds, #[error("maximum file size must be greater than zero") ] InvalidLimit }

/// Scan a byte range explicitly identified as unallocated. Results are relative to image start.
pub fn carve_unallocated(image: &[u8], ranges: &[(u64,u64)], cfg: &CarveConfig) -> Result<Vec<CarvedFile>, CarveError> {
    if cfg.max_file_size == 0 { return Err(CarveError::InvalidLimit); }
    let mut out = Vec::new();
    for &(start,len) in ranges {
        let a = usize::try_from(start).map_err(|_| CarveError::OutOfBounds)?;
        let b = a.checked_add(usize::try_from(len).map_err(|_| CarveError::OutOfBounds)?).ok_or(CarveError::OutOfBounds)?;
        let region = image.get(a..b).ok_or(CarveError::OutOfBounds)?;
        // Parallelize independent candidate signatures; deterministic sort follows.
        let mut found: Vec<_> = cfg.kinds.par_iter().flat_map_iter(|&kind| {
            let h = kind.header(); let f = kind.footer(); let mut hits = Vec::new(); let mut pos = 0;
            while pos + h.len() <= region.len() {
                let Some(rel) = region[pos..].windows(h.len()).position(|w| w == h) else { break };
                let s = pos + rel; let limit = (s + cfg.max_file_size).min(region.len());
                if let Some(end) = region[s + h.len()..limit].windows(f.len()).position(|w| w == f) {
                    let n = h.len() + end + f.len();
                    hits.push(CarvedFile { kind, offset: start + s as u64, length: n, extension: kind.extension() });
                }
                pos = s + h.len();
            }
            hits
        }).collect();
        out.append(&mut found);
    }
    out.sort_by_key(|f| (f.offset, f.length)); out.dedup_by_key(|f| (f.offset, f.length)); Ok(out)
}
