use rustopsy_io::{carve_unallocated, parse_partitions, CarveConfig, FileKind, PartitionTable};

fn mbr_with(entries: &[(u8, u32, u32)]) -> Vec<u8> {
    let mut d = vec![0u8; 1024];
    for (i, &(typ, start, count)) in entries.iter().enumerate() {
        let o = 446 + i * 16;
        d[o + 4] = typ;
        d[o + 8..o + 12].copy_from_slice(&start.to_le_bytes());
        d[o + 12..o + 16].copy_from_slice(&count.to_le_bytes());
    }
    d[510] = 0x55;
    d[511] = 0xaa;
    d
}

#[test]
fn parses_mbr_partitions() {
    let img = mbr_with(&[(0x07, 2048, 4096), (0, 0, 0), (0x83, 8192, 100)]);
    let (t, ps) = parse_partitions(&img, 512).unwrap();
    assert_eq!(t, PartitionTable::Mbr);
    assert_eq!(ps.len(), 2);
    assert_eq!(ps[0].type_id, "MBR:07");
    assert_eq!(ps[0].byte_offset, 2048 * 512);
    assert_eq!(ps[1].index, 3);
    assert_eq!(ps[1].byte_length, 100 * 512);
}

#[test]
fn parses_gpt_partition() {
    let mut img = mbr_with(&[(0xee, 1, 100)]);
    img.resize(512 * 3, 0);
    let h = 512;
    img[h..h + 8].copy_from_slice(b"EFI PART");
    img[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes()); // entries at LBA 2
    img[h + 80..h + 84].copy_from_slice(&4u32.to_le_bytes()); // 4 entries
    img[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
    let e = 1024;
    img[e..e + 16].fill(0x11);
    img[e + 32..e + 40].copy_from_slice(&34u64.to_le_bytes());
    img[e + 40..e + 48].copy_from_slice(&133u64.to_le_bytes());
    let (t, ps) = parse_partitions(&img, 512).unwrap();
    assert_eq!(t, PartitionTable::Gpt);
    assert_eq!(ps.len(), 1);
    assert_eq!(ps[0].sectors, 100);
    assert_eq!(ps[0].byte_offset, 34 * 512);
}

#[test]
fn rejects_bad_input() {
    assert!(parse_partitions(&[0u8; 100], 512).is_err());
    assert!(parse_partitions(&[0u8; 1024], 512).is_err()); // no 0x55AA
    assert!(parse_partitions(&mbr_with(&[]), 500).is_err()); // bad sector size
    let mut gpt = mbr_with(&[(0xee, 1, 1)]);
    gpt.resize(2048, 0);
    assert!(parse_partitions(&gpt, 512).is_err()); // missing "EFI PART"
}

#[test]
fn carves_files_inside_range_only() {
    let mut img = vec![0u8; 100];
    img.extend_from_slice(b"%PDF-1.7 hello %%EOF");
    img.extend_from_slice(&[0u8; 20]);
    img.extend_from_slice(&[0xff, 0xd8, 0xff, 1, 2, 3, 0xff, 0xd9]);
    let out = carve_unallocated(&img, &[(50, img.len() as u64 - 50)], &CarveConfig::default()).unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].kind, FileKind::Pdf);
    assert_eq!(out[0].offset, 100);
    assert_eq!(out[0].length, 20);
    assert_eq!(out[1].kind, FileKind::Jpeg);
    assert_eq!(out[1].length, 8);

    // Range that excludes the files finds nothing; out-of-bounds is an error.
    assert!(carve_unallocated(&img, &[(0, 50)], &CarveConfig::default()).unwrap().is_empty());
    assert!(carve_unallocated(&img, &[(0, 10_000)], &CarveConfig::default()).is_err());
}

#[test]
fn carving_respects_max_file_size() {
    let mut img = b"%PDF-".to_vec();
    img.extend(vec![b'x'; 100]);
    img.extend_from_slice(b"%%EOF");
    let cfg = CarveConfig { max_file_size: 50, ..CarveConfig::default() };
    assert!(carve_unallocated(&img, &[(0, img.len() as u64)], &cfg).unwrap().is_empty());
}
