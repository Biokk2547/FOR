//! Safe, bounded access to raw disk images and partition tables, plus
//! offline analysis (hashing, carving, memory IOCs, PE imports, YARA, pcap).
#[macro_use]
pub mod obf;
pub mod disk;
pub mod partition;
pub mod carving;
pub mod memory;
pub mod hash;
pub mod pe;
pub mod pcap;
pub mod threat;
pub mod ransom;

pub use disk::DiskImage;
pub use partition::{parse_partitions, Partition, PartitionError, PartitionTable};
pub use carving::{carve_unallocated, CarveConfig, CarvedFile, FileKind};
pub use memory::{scan_memory_iocs, MemoryFinding};
pub use hash::{hash_file, hash_reader, sha256_hex, EvidenceHashes};
pub use pe::{assess_imports, parse_imports, PeAssessment, PeImports};
pub use pcap::{analyze_pcap, NetAlert, PcapAnalysis, Severity};
pub use threat::{scan_buffer, scan_path, FileThreat, FolderScan, YaraEngine, YaraMatch, builtin_rules};
pub use ransom::{decode_note, extract_contacts, RansomContacts};
