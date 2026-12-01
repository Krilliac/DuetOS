// DuetFS v5 on-disk format.
//
//   block 0          Superblock (struct Superblock, padded to BLOCK_SIZE)
//   block 1          Free-block bitmap (1 bit per block; bit set = in use)
//   block 2          CRC table (1024 × u32, one per FS block; v3 caps
//                    images at 1024 blocks = 4 MiB)
//   block 3..=6      Node table (NODES_PER_BLOCK × Node per block, 4 blocks = 64 nodes)
//   block 7..=14     Journal (1 descriptor + 7 payload slots, v5)
//   block 15..       Data blocks (file extents, dir-children blocks)
//
// All multi-byte integers are little-endian.
//
// v5 changes vs v3 (v3 → v4 was a fix-only bump that didn't ship a
// public format; v5 is the first format-extending bump):
//   - Journal at JOURNAL_LBA covers atomic metadata writes (every
//     write_node + bitmap-flush + crc-table-flush path). On mount
//     Fs::open replays any committed-but-unfinished txn, so a
//     torn write of a multi-block metadata mutation either fully
//     persists or fully reverts. See src/journal.rs.
//   - Superblock gains journal_lba + journal_blocks (consume the
//     two pre-existing reserved u32 fields).
//   - DATA_LBA shifts from 7 to 15.
//
// v3 changes vs v2:
//   - Per-block CRCs stored in a CRC table at LBA 2.
//   - Node carries `link_count`; NODE_KIND_SYMLINK is a new kind.

pub const BLOCK_SIZE: usize = 4096;
pub const NODE_SIZE: usize = 256;
pub const NODES_PER_BLOCK: usize = BLOCK_SIZE / NODE_SIZE; // 16
pub const NAME_MAX: usize = 64;
pub const MAX_INLINE_EXTENTS: usize = 8;

// Layout constants (v3). Fixed; parameterized in a later slice.
pub const SUPERBLOCK_LBA: u32 = 0;
pub const BITMAP_LBA: u32 = 1;
pub const CRC_TABLE_LBA: u32 = 2;
pub const CRC_TABLE_BLOCKS: u32 = 1;
pub const NODE_TABLE_LBA: u32 = CRC_TABLE_LBA + CRC_TABLE_BLOCKS; // 3
pub const NODE_TABLE_BLOCKS: u32 = 4;
pub const NODE_COUNT: u32 = NODE_TABLE_BLOCKS * (NODES_PER_BLOCK as u32); // 64

// Journal — v5. 1 descriptor block + 7 payload slots. Sized so an
// internal mutation that touches at most one metadata block (the
// dominant case: write_node updates a single node-table block) plus
// up to six co-affected blocks (bitmap, crc-table, dir-child block,
// truncate's freed-extent zeros, …) commits in a single txn. Larger
// batches must split into multiple txns and accept loss of cross-txn
// atomicity — a follow-up grows the journal once a real workload
// shows the contention.
pub const JOURNAL_LBA: u32 = NODE_TABLE_LBA + NODE_TABLE_BLOCKS; // 7
pub const JOURNAL_BLOCKS: u32 = 8;
pub const MAX_JOURNAL_OPS: usize = (JOURNAL_BLOCKS - 1) as usize; // 7

pub const JOURNAL_DESCRIPTOR_MAGIC: u32 = u32::from_le_bytes(*b"DJRN");
pub const JOURNAL_STATE_EMPTY: u32 = 0;
pub const JOURNAL_STATE_COMMITTED: u32 = 1;

// Snapshot region — v7. One slot stores a frozen copy of the FS's
// metadata blocks: SB, bitmap, CRC table, node table. While a
// snapshot is present (`SB.snapshot_present == 1`), every block that
// the snapshot's bitmap records as in-use is pinned — the live
// allocator refuses to reuse it. Restoration copies the slot back on
// top of the live metadata, recovering the FS to its snapshotted
// state. v7 ships ONE snapshot slot; multi-snapshot timeline lands
// in a follow-up once the single-slot path is proven.
pub const SNAPSHOT_LBA: u32 = JOURNAL_LBA + JOURNAL_BLOCKS; // 15
pub const SNAPSHOT_SB_OFFSET: u32 = 0;
pub const SNAPSHOT_BITMAP_OFFSET: u32 = 1;
pub const SNAPSHOT_CRC_OFFSET: u32 = 2;
pub const SNAPSHOT_NODE_TABLE_OFFSET: u32 = 3;
pub const SNAPSHOT_BLOCKS: u32 = 3 + NODE_TABLE_BLOCKS; // 7

pub const SNAPSHOT_PRESENT_NO: u32 = 0;
pub const SNAPSHOT_PRESENT_YES: u32 = 1;

pub const DATA_LBA: u32 = SNAPSHOT_LBA + SNAPSHOT_BLOCKS; // 22
pub const MIN_TOTAL_BLOCKS: u32 = DATA_LBA + 1; // 23

// CRC table: one block = 1024 × u32 entries. v3 cap = 1024 blocks.
pub const CRC_TABLE_ENTRIES: u32 = (BLOCK_SIZE / 4) as u32;
pub const MAX_TOTAL_BLOCKS: u32 = CRC_TABLE_ENTRIES;

// Bitmap unchanged from v2 (still single block, more capacity than CRC table).
pub const BITMAP_BITS: u32 = (BLOCK_SIZE as u32) * 8;

pub const MAGIC: u64 = u64::from_le_bytes(*b"DuetFS01");
pub const VERSION: u32 = 9;

// DuetOS-owner GUID — v9. Stamped into every DuetFS superblock by
// mkfs and verified on every Fs::open / duetfs_probe so DuetFS matches
// FAT32's (`kDuetOsVolumeId` + `kDuetOsVolumeLabel`) and exFAT's
// (`kDuetOsVolumeSerial`) positive-ownership probe contract.
// Byte-identical to `gpt::kDuetFsTypeGuid` in `kernel/fs/gpt.h`
// (UEFI mixed-endian encoding of ASCII "DUETOSDuETOSDUET").
pub const OWNER_GUID_BYTES: usize = 16;
pub const DUETOS_OWNER_GUID: [u8; OWNER_GUID_BYTES] = [
    0x54, 0x45, 0x55, 0x44, // u32 LE: 0x44554554 ("DUET")
    0x53, 0x4F, // u16 LE: 0x4F53 ("OS")
    0x75, 0x44, // u16 LE: 0x4475 ("Du")
    0x45, 0x54, // u8[2] BE: ("ET")
    0x4F, 0x53, 0x44, 0x55, 0x45, 0x54, // u8[6] BE: ("OSDUET")
];

// xattr — v8. Each node gets at most one xattr block (4 KiB) of
// total xattr storage. The block holds a stream of
// (name_len: u16, value_len: u16, name_bytes, value_bytes) records,
// terminated by a name_len of 0. Empty names are forbidden by
// the FFI so the terminator never collides with a real entry.
pub const XATTR_NAME_MAX: usize = 255;
pub const XATTR_VALUE_MAX: usize = 1024;

// Encryption — v6. The volume is either fully encrypted or fully
// unencrypted; per-file encryption isn't on the roadmap. Block 0
// (SB) stays plaintext so a mounter can read these fields before
// it has the key. Every other block is AES-256-XTS-encrypted with
// sector index = LBA.
pub const ENCRYPTED_NO: u32 = 0;
pub const ENCRYPTED_AES_XTS_256: u32 = 1;
pub const SALT_BYTES: usize = 16;

pub const NODE_KIND_UNUSED: u32 = 0;
pub const NODE_KIND_FILE: u32 = 1;
pub const NODE_KIND_DIR: u32 = 2;
pub const NODE_KIND_SYMLINK: u32 = 3;

pub const ROOT_NODE_ID: u32 = 0;
pub const INVALID_NODE_ID: u32 = 0xFFFFFFFFu32;
pub const DIR_MAX_CHILDREN: u32 = (BLOCK_SIZE / core::mem::size_of::<u32>()) as u32;

/// Maximum symlink target length. Stored inline in the symlink
/// node's first extent's first block; bounded so a target fits
/// without ever needing a multi-block read on resolve.
pub const SYMLINK_TARGET_MAX: u32 = 1024;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Extent {
    pub block: u32,
    pub blocks: u32,
}

const _: () = assert!(core::mem::size_of::<Extent>() == 8);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Superblock {
    pub magic: u64,
    pub version: u32,
    pub block_size: u32,
    pub total_blocks: u32,
    pub node_count: u32,
    pub root_node: u32,
    pub bitmap_lba: u32,
    pub crc_table_lba: u32,
    pub crc_table_blocks: u32,
    pub node_table_lba: u32,
    pub node_table_blocks: u32,
    pub data_lba: u32,
    pub free_blocks: u32,
    pub sb_crc32: u32, // CRC32 of SB with this field zeroed
    // v5 — journal pinning. Cross-validated against the compile-time
    // JOURNAL_LBA / JOURNAL_BLOCKS constants by Fs::open.
    pub journal_lba: u32,
    pub journal_blocks: u32,
    // v6 — encryption metadata. `encrypted` is one of the
    // ENCRYPTED_* constants above; ENCRYPTED_NO leaves every block
    // plaintext and the rest of these fields are zero. For an
    // ENCRYPTED_AES_XTS_256 volume the salt + KDF costs let a
    // mounter reconstruct the key from a password without storing
    // anything secret in plain on disk.
    pub encrypted: u32,
    pub kdf_m_cost_kib: u32,
    pub kdf_t_cost: u32,
    pub kdf_p_cost: u32,
    pub kdf_salt: [u8; SALT_BYTES],
    // v7 — snapshot slot. `snapshot_present` is SNAPSHOT_PRESENT_*;
    // when YES, the slot at SNAPSHOT_LBA holds a frozen metadata
    // copy and the live allocator pins every block referenced by
    // the slot's bitmap (no reuse → restoration is consistent).
    pub snapshot_lba: u32,
    pub snapshot_blocks: u32,
    pub snapshot_present: u32,
    pub snapshot_reserved: u32, // alignment + future timestamp
    pub snapshot_timestamp_ns: u64,
    // v9 — DuetOS-ownership marker (must equal DUETOS_OWNER_GUID).
    pub owner_guid: [u8; OWNER_GUID_BYTES],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Node {
    pub kind: u32,
    pub size_bytes: u32,
    pub extent_count: u32, // 0..=MAX_INLINE_EXTENTS
    pub child_count: u32,
    pub name_len: u32,
    pub parent_id: u32,
    pub link_count: u32, // hard-link refcount (1 at create; 0 unlinked)
    pub reserved: u32,
    pub name: [u8; NAME_MAX],
    pub extents: [Extent; MAX_INLINE_EXTENTS],
    /// v8 — single xattr block for this node. `xattr_extent.blocks ==
    /// 0` means no xattrs. The block holds a stream of
    /// (name_len: u16, value_len: u16, name_bytes, value_bytes)
    /// records terminated by name_len == 0.
    pub xattr_extent: Extent,
    pub pad: [u8; NODE_SIZE - 32 - NAME_MAX - 8 * MAX_INLINE_EXTENTS - 8],
}

const _: () = assert!(core::mem::size_of::<Node>() == NODE_SIZE);
const _: () = assert!(core::mem::size_of::<Superblock>() <= BLOCK_SIZE);

impl Node {
    pub const fn unused() -> Self {
        Self {
            kind: NODE_KIND_UNUSED,
            size_bytes: 0,
            extent_count: 0,
            child_count: 0,
            name_len: 0,
            parent_id: INVALID_NODE_ID,
            link_count: 0,
            reserved: 0,
            name: [0u8; NAME_MAX],
            extents: [Extent { block: 0, blocks: 0 }; MAX_INLINE_EXTENTS],
            xattr_extent: Extent { block: 0, blocks: 0 },
            pad: [0u8; NODE_SIZE - 32 - NAME_MAX - 8 * MAX_INLINE_EXTENTS - 8],
        }
    }

    pub fn name_bytes(&self) -> &[u8] {
        let n = (self.name_len as usize).min(NAME_MAX);
        &self.name[..n]
    }

    pub fn set_name(&mut self, name: &[u8]) -> bool {
        if name.len() > NAME_MAX {
            return false;
        }
        self.name = [0u8; NAME_MAX];
        self.name[..name.len()].copy_from_slice(name);
        self.name_len = name.len() as u32;
        true
    }

    pub fn total_blocks(&self) -> u32 {
        let mut t: u32 = 0;
        for i in 0..(self.extent_count as usize).min(MAX_INLINE_EXTENTS) {
            t = t.saturating_add(self.extents[i].blocks);
        }
        t
    }
}

pub const fn blocks_for_bytes(bytes: u32) -> u32 {
    (bytes as usize).div_ceil(BLOCK_SIZE) as u32
}
