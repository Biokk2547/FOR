use memmap2::{Mmap, MmapOptions};
use std::{fs::File, io, path::Path};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DiskImageError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("requested range is outside the image")]
    OutOfBounds,
}

/// Read-only memory-mapped view of a raw image. The backing file must not be
/// modified or truncated while this mapping is alive.
pub struct DiskImage {
    map: Mmap,
}

impl DiskImage {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DiskImageError> {
        let file = File::open(path)?;
        // SAFETY: mapping is read-only. Callers must keep the file contents stable
        // for the lifetime of the mapping (documented above).
        let map = unsafe { MmapOptions::new().map(&file)? };
        Ok(Self { map })
    }

    pub fn len(&self) -> u64 { self.map.len() as u64 }
    pub fn is_empty(&self) -> bool { self.map.is_empty() }
    pub fn as_slice(&self) -> &[u8] { &self.map }

    pub fn read_at(&self, offset: u64, length: usize) -> Result<&[u8], DiskImageError> {
        let start = usize::try_from(offset).map_err(|_| DiskImageError::OutOfBounds)?;
        let end = start.checked_add(length).ok_or(DiskImageError::OutOfBounds)?;
        self.map.get(start..end).ok_or(DiskImageError::OutOfBounds)
    }
}
