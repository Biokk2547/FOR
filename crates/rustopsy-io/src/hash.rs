//! Evidence integrity hashing (MD5, SHA-1, SHA-256) computed in a single read pass.
//!
//! MD5 and SHA-1 are included because many forensic tools and legal templates
//! still expect them; SHA-256 is the hash to rely on for integrity.
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{fs::File, io::{self, Read}, path::Path};

const CHUNK: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceHashes {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    /// Number of bytes that were hashed.
    pub bytes: u64,
}

/// Hashes everything readable from `reader`. `progress` is called with the
/// running byte count after each chunk; return `false` from it to cancel,
/// which yields an [`io::ErrorKind::Interrupted`] error.
pub fn hash_reader<R: Read>(mut reader: R, mut progress: impl FnMut(u64) -> bool) -> io::Result<EvidenceHashes> {
    let (mut md5, mut sha1, mut sha256) = (Md5::new(), Sha1::new(), Sha256::new());
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        let n = read_full(&mut reader, &mut buf)?;
        if n == 0 { break; }
        let data = &buf[..n];
        // The three digests are independent, so update them in parallel.
        rayon::join(|| md5.update(data), || rayon::join(|| sha1.update(data), || sha256.update(data)));
        total += n as u64;
        if !progress(total) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "hashing cancelled"));
        }
    }
    Ok(EvidenceHashes { md5: hex(&md5.finalize()), sha1: hex(&sha1.finalize()), sha256: hex(&sha256.finalize()), bytes: total })
}

/// Opens `path` read-only and hashes the whole file.
pub fn hash_file(path: impl AsRef<Path>, progress: impl FnMut(u64) -> bool) -> io::Result<EvidenceHashes> {
    hash_reader(File::open(path)?, progress)
}

/// SHA-256 of an in-memory buffer as lowercase hex (used for carved files).
pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Fills `buf` as far as possible so chunk boundaries don't depend on how the OS splits reads.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        let h = hash_reader(&b"abc"[..], |_| true).unwrap();
        assert_eq!(h.md5, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(h.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(h.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(h.bytes, 3);

        let empty = hash_reader(&b""[..], |_| true).unwrap();
        assert_eq!(empty.sha256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_hex(b"abc"), h.sha256);
    }

    #[test]
    fn multi_chunk_matches_one_shot_and_reports_progress() {
        let data: Vec<u8> = (0..(CHUNK * 2 + 123)).map(|i| (i * 31 % 251) as u8).collect();
        let mut calls = vec![];
        let h = hash_reader(&data[..], |n| { calls.push(n); true }).unwrap();
        assert_eq!(h.sha256, sha256_hex(&data));
        assert_eq!(calls, vec![CHUNK as u64, 2 * CHUNK as u64, data.len() as u64]);
    }

    #[test]
    fn cancel_stops_hashing() {
        let data = vec![0u8; CHUNK * 2];
        let err = hash_reader(&data[..], |_| false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }
}
