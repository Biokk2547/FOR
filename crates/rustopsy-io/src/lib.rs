//! Safe, bounded access to raw disk images and partition tables.
pub mod disk;
pub mod partition;
pub mod carving;
pub mod memory;

pub use disk::DiskImage;
pub use partition::{parse_partitions, Partition, PartitionError, PartitionTable};
pub use carving::{carve_unallocated, CarveConfig, CarvedFile, FileKind};
pub use memory::{scan_memory_iocs, MemoryFinding};
