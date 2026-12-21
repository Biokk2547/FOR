use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    pub index: u32,
    pub type_id: String,
    pub start_lba: u64,
    pub sectors: u64,
    pub byte_offset: u64,
    pub byte_length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionTable { Mbr, Gpt }

#[derive(Debug, Error)]
pub enum PartitionError {
    #[error("image is too small to contain a partition table")]
    TooSmall,
    #[error("invalid MBR signature")]
    InvalidMbr,
    #[error("invalid GPT signature or header")]
    InvalidGpt,
    #[error("partition data is truncated or out of bounds")]
    Truncated,
    #[error("unsupported logical sector size: {0}")]
    SectorSize(u32),
}

pub fn parse_partitions(data: &[u8], sector_size: u32) -> Result<(PartitionTable, Vec<Partition>), PartitionError> {
    if !(512..=65536).contains(&sector_size) || !sector_size.is_power_of_two() { return Err(PartitionError::SectorSize(sector_size)); }
    if data.len() < 512 { return Err(PartitionError::TooSmall); }
    if &data[510..512] != b"\x55\xaa" { return Err(PartitionError::InvalidMbr); }
    let protective = data[446 + 4] == 0xee;
    if protective { parse_gpt(data, sector_size) } else { parse_mbr(data, sector_size) }
}

fn parse_mbr(data: &[u8], ss: u32) -> Result<(PartitionTable, Vec<Partition>), PartitionError> {
    let mut out = Vec::new();
    for i in 0..4 {
        let o = 446 + i * 16;
        let typ = data[o + 4];
        let start = u32::from_le_bytes(data[o + 8..o + 12].try_into().unwrap()) as u64;
        let count = u32::from_le_bytes(data[o + 12..o + 16].try_into().unwrap()) as u64;
        if typ == 0 || count == 0 { continue; }
        out.push(Partition { index: i as u32 + 1, type_id: format!("MBR:{typ:02x}"), start_lba: start, sectors: count,
            byte_offset: start.checked_mul(ss as u64).ok_or(PartitionError::Truncated)?, byte_length: count.checked_mul(ss as u64).ok_or(PartitionError::Truncated)? });
    }
    Ok((PartitionTable::Mbr, out))
}

fn parse_gpt(data: &[u8], ss: u32) -> Result<(PartitionTable, Vec<Partition>), PartitionError> {
    let h = ss as usize;
    if data.len() < h + 92 || &data[h..h + 8] != b"EFI PART" { return Err(PartitionError::InvalidGpt); }
    let count = u32::from_le_bytes(data[h + 80..h + 84].try_into().unwrap()) as usize;
    let size = u32::from_le_bytes(data[h + 84..h + 88].try_into().unwrap()) as usize;
    let entries_lba = u64::from_le_bytes(data[h + 72..h + 80].try_into().unwrap());
    if size < 128 || size > 4096 || count > 16384 { return Err(PartitionError::InvalidGpt); }
    let base = usize::try_from(entries_lba.checked_mul(ss as u64).ok_or(PartitionError::Truncated)?).map_err(|_| PartitionError::Truncated)?;
    let total = count.checked_mul(size).ok_or(PartitionError::Truncated)?;
    let entries = data.get(base..base.checked_add(total).ok_or(PartitionError::Truncated)?).ok_or(PartitionError::Truncated)?;
    let mut out = Vec::new();
    for i in 0..count {
        let e = &entries[i * size..(i + 1) * size];
        if e[..16].iter().all(|b| *b == 0) { continue; }
        let first = u64::from_le_bytes(e[32..40].try_into().unwrap());
        let last = u64::from_le_bytes(e[40..48].try_into().unwrap());
        if last < first { return Err(PartitionError::InvalidGpt); }
        let sectors = last - first + 1;
        out.push(Partition { index: i as u32 + 1, type_id: format!("GPT:{}", e[..16].iter().map(|b| format!("{b:02x}")).collect::<String>()), start_lba: first, sectors,
            byte_offset: first.checked_mul(ss as u64).ok_or(PartitionError::Truncated)?, byte_length: sectors.checked_mul(ss as u64).ok_or(PartitionError::Truncated)? });
    }
    Ok((PartitionTable::Gpt, out))
}
