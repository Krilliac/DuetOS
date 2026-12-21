// DuetFS v9 on-disk format.
//
//   block 0          Superblock (struct Superblock, padded to BLOCK_SIZE)
//   block 1          Free-block bitmap (1 bit per block; bit set = in use)
//   block 2..        CRC table (1024 × u32 per block, one entry per FS
//                    block; ceil(total_blocks / 1024) blocks, 1..=32)
//   then 4 blocks    Node table (NODES_PER_BLOCK × Node per block = 64 nodes)
//   then 8 blocks    Journal (1 descriptor + 7 payload slots, v5)
//   then 6+C blocks  Snapshot slot (SB, bitmap, C CRC blocks, node table)
//   data_lba..       Data blocks (file extents, dir-children blocks)
//
// Images of <= 1024 blocks (4 MiB) have C == 1, which gives the
// historical fixed offsets (node table 3, journal 7, snapshot 15,
// data 22) bit for bit. Larger images (up to the 128 MiB bitmap cap)
// shift every region after the CRC table; see `DiskLayout`.
//
// All multi-byte integers are little-endian.
//
// 2026-12-13, still v9: `Node::mode_word` (the node's formerly reserved,
// always-zero u32 at offset 28) stores POSIX permission bits. Zero reads
// as the kind's default, so older v9 images need no conversion and an
// older reader simply ignores the word. See `NODE_MODE_STORED`.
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
pub const INDIRECT_EXTENT_MAGIC: u32 = u32::from_le_bytes(*b"DEXT");
pub const INDIRECT_EXTENT_HEADER_BYTES: usize = 16;
pub const MAX_INDIRECT_EXTENTS: usize = (BLOCK_SIZE - INDIRECT_EXTENT_HEADER_BYTES) / core::mem::size_of::<Extent>(); // 510
pub const MAX_TOTAL_EXTENTS: usize = MAX_INLINE_EXTENTS + MAX_INDIRECT_EXTENTS; // 518

// Fixed-position metadata. Everything after the CRC table moves with
// the CRC table's length, which scales with the image size — see
// `DiskLayout` below. Never hardcode a post-CRC-table LBA; always
// derive it from the validated `DiskLayout` of the mounted superblock.
pub const SUPERBLOCK_LBA: u32 = 0;
pub const BITMAP_LBA: u32 = 1;
pub const CRC_TABLE_LBA: u32 = 2;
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
//
// Slot layout (relative to `DiskLayout::snapshot_lba`):
//   +0                          SB copy
//   +1                          bitmap copy (the pin set)
//   +2 .. +2+crc_table_blocks   CRC-table copy
//   then NODE_TABLE_BLOCKS      node-table copy
// (`DiskLayout::snapshot_node_table_offset()` gives the last start.)
pub const SNAPSHOT_SB_OFFSET: u32 = 0;
pub const SNAPSHOT_BITMAP_OFFSET: u32 = 1;
pub const SNAPSHOT_CRC_OFFSET: u32 = 2;

pub const SNAPSHOT_PRESENT_NO: u32 = 0;
pub const SNAPSHOT_PRESENT_YES: u32 = 1;
/// Durable restore-in-progress marker written to live SB before snapshot
/// restore overwrites journal/bitmap/CRC-table/node-table blocks. Read-only
/// opens refuse this state; read-write opens finish the restore first.
pub const SNAPSHOT_RESTORING: u32 = 2;

// Bitmap unchanged from v2: a single block, 32768 bits.
pub const BITMAP_BITS: u32 = (BLOCK_SIZE as u32) * 8;

// CRC table: one block = 1024 × u32 entries, one entry per FS block.
// The table spans `ceil(total_blocks / 1024)` blocks, so the single-
// block bitmap (32768 bits) is now the only image-size ceiling:
// 32768 blocks = 128 MiB, i.e. at most 32 CRC-table blocks.
pub const CRC_ENTRIES_PER_BLOCK: u32 = (BLOCK_SIZE / 4) as u32; // 1024
pub const MAX_CRC_TABLE_BLOCKS: u32 = BITMAP_BITS / CRC_ENTRIES_PER_BLOCK; // 32
pub const MAX_TOTAL_BLOCKS: u32 = BITMAP_BITS; // 32768 = 128 MiB

const _: () = assert!(MAX_CRC_TABLE_BLOCKS <= u32::BITS); // CrcTable dirty mask is a u32

// Compatibility layout — every image of <= CRC_ENTRIES_PER_BLOCK
// blocks (<= 4 MiB) keeps a single CRC-table block and therefore the
// exact pre-multi-block v9 offsets below, bit for bit. These are also
// the values mirrored by kJournalLba / kSnapshotLba / kSnapshotBlocks /
// kDataLba in include/duetfs.h (the boot self-test image is 4 MiB).
pub const COMPAT_NODE_TABLE_LBA: u32 = 3;
pub const COMPAT_JOURNAL_LBA: u32 = 7;
pub const COMPAT_SNAPSHOT_LBA: u32 = 15;
pub const COMPAT_SNAPSHOT_BLOCKS: u32 = 7;
pub const COMPAT_DATA_LBA: u32 = 22;
pub const MIN_TOTAL_BLOCKS: u32 = COMPAT_DATA_LBA + 1; // 23

/// On-disk region layout derived purely from `total_blocks`.
///
/// Every superblock layout field must equal the value computed here;
/// `Fs::open`, `snapshot::restore`, and the journal FFI helpers all
/// cross-validate through `matches_superblock`, so a hostile or
/// corrupted superblock can never alias metadata regions or move the
/// journal / snapshot exclusion ranges.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct DiskLayout {
    pub total_blocks: u32,
    pub crc_table_lba: u32,
    pub crc_table_blocks: u32,
    pub node_table_lba: u32,
    pub node_table_blocks: u32,
    pub journal_lba: u32,
    pub journal_blocks: u32,
    pub snapshot_lba: u32,
    pub snapshot_blocks: u32,
    pub data_lba: u32,
}

impl DiskLayout {
    /// Compute the layout for an image of `total_blocks` blocks.
    /// Returns `None` for images too small to hold every metadata
    /// region plus one data block, or larger than `MAX_TOTAL_BLOCKS`.
    pub const fn for_total_blocks(total_blocks: u32) -> Option<Self> {
        if total_blocks > MAX_TOTAL_BLOCKS {
            return None;
        }
        let crc_table_blocks = total_blocks.div_ceil(CRC_ENTRIES_PER_BLOCK);
        if crc_table_blocks == 0 || crc_table_blocks > MAX_CRC_TABLE_BLOCKS {
            return None;
        }
        let Some(node_table_lba) = CRC_TABLE_LBA.checked_add(crc_table_blocks) else {
            return None;
        };
        let Some(journal_lba) = node_table_lba.checked_add(NODE_TABLE_BLOCKS) else {
            return None;
        };
        let Some(snapshot_lba) = journal_lba.checked_add(JOURNAL_BLOCKS) else {
            return None;
        };
        let Some(snapshot_blocks) = SNAPSHOT_CRC_OFFSET.checked_add(crc_table_blocks) else {
            return None;
        };
        let Some(snapshot_blocks) = snapshot_blocks.checked_add(NODE_TABLE_BLOCKS) else {
            return None;
        };
        let Some(data_lba) = snapshot_lba.checked_add(snapshot_blocks) else {
            return None;
        };
        let Some(min_total) = data_lba.checked_add(1) else {
            return None;
        };
        if total_blocks < min_total {
            return None;
        }
        Some(Self {
            total_blocks,
            crc_table_lba: CRC_TABLE_LBA,
            crc_table_blocks,
            node_table_lba,
            node_table_blocks: NODE_TABLE_BLOCKS,
            journal_lba,
            journal_blocks: JOURNAL_BLOCKS,
            snapshot_lba,
            snapshot_blocks,
            data_lba,
        })
    }

    /// Recompute the layout from `sb.total_blocks` and require every
    /// layout field in `sb` to match it exactly.
    ///
    /// One exactly-specified legacy shape is also accepted: before the
    /// multi-block CRC table, mkfs stamped `total_blocks` = the whole
    /// device even past 1024 blocks while still writing the single-
    /// CRC-block compat layout, and the allocator never used a block
    /// past 1024 (it was capped at the CRC table's reach). Such an
    /// image is described by the compat layout with an EFFECTIVE span
    /// of `CRC_ENTRIES_PER_BLOCK` blocks — the returned
    /// `layout.total_blocks` is that span, and every other field must
    /// still equal the compat value, so no region can alias another.
    pub fn from_superblock(sb: &Superblock) -> Option<Self> {
        if let Some(layout) = Self::for_total_blocks(sb.total_blocks) {
            if layout.matches_superblock(sb) {
                return Some(layout);
            }
        }
        Self::legacy_single_crc_block(sb)
    }

    fn legacy_single_crc_block(sb: &Superblock) -> Option<Self> {
        if sb.total_blocks <= CRC_ENTRIES_PER_BLOCK || sb.crc_table_blocks != 1 {
            return None;
        }
        let layout = Self::for_total_blocks(CRC_ENTRIES_PER_BLOCK)?;
        let mut probe = *sb;
        probe.total_blocks = layout.total_blocks;
        if layout.matches_superblock(&probe) {
            Some(layout)
        } else {
            None
        }
    }

    pub fn matches_superblock(&self, sb: &Superblock) -> bool {
        sb.total_blocks == self.total_blocks
            && sb.bitmap_lba == BITMAP_LBA
            && sb.crc_table_lba == self.crc_table_lba
            && sb.crc_table_blocks == self.crc_table_blocks
            && sb.node_table_lba == self.node_table_lba
            && sb.node_table_blocks == self.node_table_blocks
            && sb.node_count == NODE_COUNT
            && sb.journal_lba == self.journal_lba
            && sb.journal_blocks == self.journal_blocks
            && sb.snapshot_lba == self.snapshot_lba
            && sb.snapshot_blocks == self.snapshot_blocks
            && sb.data_lba == self.data_lba
    }

    pub const fn crc_table_end(&self) -> u32 {
        self.crc_table_lba + self.crc_table_blocks
    }

    pub const fn journal_end(&self) -> u32 {
        self.journal_lba + self.journal_blocks
    }

    pub const fn snapshot_end(&self) -> u32 {
        self.snapshot_lba + self.snapshot_blocks
    }

    pub const fn is_crc_table_lba(&self, lba: u32) -> bool {
        lba >= self.crc_table_lba && lba < self.crc_table_end()
    }

    pub const fn is_journal_lba(&self, lba: u32) -> bool {
        lba >= self.journal_lba && lba < self.journal_end()
    }

    pub const fn is_snapshot_lba(&self, lba: u32) -> bool {
        lba >= self.snapshot_lba && lba < self.snapshot_end()
    }

    /// Offset (relative to `snapshot_lba`) of the node-table copy.
    pub const fn snapshot_node_table_offset(&self) -> u32 {
        SNAPSHOT_CRC_OFFSET + self.crc_table_blocks
    }
}

const fn layout_is_compat(total_blocks: u32) -> bool {
    match DiskLayout::for_total_blocks(total_blocks) {
        Some(l) => {
            l.crc_table_blocks == 1
                && l.node_table_lba == COMPAT_NODE_TABLE_LBA
                && l.journal_lba == COMPAT_JOURNAL_LBA
                && l.snapshot_lba == COMPAT_SNAPSHOT_LBA
                && l.snapshot_blocks == COMPAT_SNAPSHOT_BLOCKS
                && l.data_lba == COMPAT_DATA_LBA
        }
        None => false,
    }
}

// Bit-for-bit backward compatibility with single-CRC-block v9 images.
const _: () = assert!(layout_is_compat(MIN_TOTAL_BLOCKS));
const _: () = assert!(layout_is_compat(CRC_ENTRIES_PER_BLOCK));
const _: () = assert!(DiskLayout::for_total_blocks(MIN_TOTAL_BLOCKS - 1).is_none());
const _: () = assert!(DiskLayout::for_total_blocks(MAX_TOTAL_BLOCKS + 1).is_none());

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

// POSIX permission bits (owner decision 2026-12-13). `Node::mode_word`
// (offset 28, the node's formerly reserved u32, which every writer left 0)
// holds `NODE_MODE_STORED | (mode & NODE_MODE_PERM_MASK)` once a mode has
// been set; 0 means "never set" and reads as the kind's default, so every
// pre-existing v9 image keeps reporting 0644 / 0755 / 0777 with no version
// bump. Bits outside STORED | PERM_MASK are invalid; symlinks never store
// a mode (Linux has no symlink modes). The bits are metadata only: DuetOS
// authority stays capability-based and nothing enforces them.
pub const NODE_MODE_STORED: u32 = 0x8000_0000;
pub const NODE_MODE_PERM_MASK: u32 = 0o7777;
pub const NODE_MODE_DEFAULT_FILE: u32 = 0o644;
pub const NODE_MODE_DEFAULT_DIR: u32 = 0o755;
pub const NODE_MODE_DEFAULT_SYMLINK: u32 = 0o777;

// Legacy v1..v9 single-block directory format: flat `[u32; 1024]` child node
// IDs, with names taken from each child's `Node::name`. Read-only compatible;
// transparently migrated to `DDIR` on first mutation.
pub const LEGACY_DIR_MAX_CHILDREN: u32 = (BLOCK_SIZE / core::mem::size_of::<u32>()) as u32; // 1024

// Separate dirent table (`DDIR`) multi-block directory format.
// Each 4 KiB directory block carries a 16-byte header followed by 56 fixed
// 72-byte `DirentSlot` entries (`16 + 56 * 72 = 4048 <= 4096`). Across
// `MAX_TOTAL_EXTENTS = 518` extents (8 inline + 510 indirect), a directory
// holds up to `518 * 56 = 29,008` named dirents.
pub const DIRENT_BLOCK_MAGIC: u32 = u32::from_le_bytes(*b"DDIR");
pub const DIRENT_BLOCK_HEADER_BYTES: usize = 16;
pub const DIRENT_SLOT_BYTES: usize = 72;
pub const DIRENT_SLOTS_PER_BLOCK: usize = (BLOCK_SIZE - DIRENT_BLOCK_HEADER_BYTES) / DIRENT_SLOT_BYTES; // 56
pub const DIR_MAX_CHILDREN: u32 = (MAX_TOTAL_EXTENTS as u32) * (DIRENT_SLOTS_PER_BLOCK as u32); // 29008

/// Maximum symlink target length. Stored inline in the symlink
/// node's first extent's first block; bounded so a target fits
/// without ever needing a multi-block read on resolve.
pub const SYMLINK_TARGET_MAX: u32 = 1024;

/// Validate a directory entry component name (`1..=NAME_MAX`, no NUL, `/`,
/// `:`, `.`, or `..`). Shared across create/link/rename, `DDIR` parsing,
/// and `fsck`.
pub fn is_valid_dirent_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > NAME_MAX || name == b"." || name == b".." {
        return false;
    }
    !name.iter().any(|&b| b == 0 || b == b'/' || b == b':')
}

/// Fixed 72-byte on-disk directory entry slot inside a `DDIR` block.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct DirentSlot {
    pub node_id: u32,
    pub name_len: u16,
    pub flags: u16, // must be 0
    pub name: [u8; NAME_MAX],
}

impl DirentSlot {
    pub fn name_bytes(&self) -> &[u8] {
        let n = (self.name_len as usize).min(NAME_MAX);
        &self.name[..n]
    }

    pub fn is_valid(&self, node_count: u32) -> bool {
        let n = self.name_len as usize;
        if self.flags != 0 || self.node_id >= node_count || n == 0 || n > NAME_MAX {
            return false;
        }
        is_valid_dirent_name(&self.name[..n])
    }
}

/// 16-byte header at offset 0 of every `DDIR` directory block.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct DirentBlockHeader {
    pub magic: u32,
    pub entry_count: u32, // 0..=DIRENT_SLOTS_PER_BLOCK
    pub reserved: [u32; 2],
}

const _: () = assert!(core::mem::size_of::<DirentBlockHeader>() == DIRENT_BLOCK_HEADER_BYTES);
const _: () = assert!(core::mem::size_of::<DirentSlot>() == DIRENT_SLOT_BYTES);
const _: () = assert!(DIRENT_SLOTS_PER_BLOCK == 56);
const _: () = assert!(DIRENT_BLOCK_HEADER_BYTES + DIRENT_SLOTS_PER_BLOCK * DIRENT_SLOT_BYTES == 4048);
const _: () = assert!(DIRENT_BLOCK_HEADER_BYTES + DIRENT_SLOTS_PER_BLOCK * DIRENT_SLOT_BYTES <= BLOCK_SIZE);
const _: () = assert!(DIR_MAX_CHILDREN == 29_008);
// `DDIR` magic (0x52494444) can never collide with a valid legacy child ID (< NODE_COUNT).
const _: () = assert!(DIRENT_BLOCK_MAGIC >= NODE_COUNT);

/// Canonical LE encode/decode helpers for a 4 KiB `DDIR` directory block.
pub struct DirentBlock;

impl DirentBlock {
    /// Zero `dst` and stamp a valid empty `DDIR` header (`entry_count = 0`).
    pub fn init_empty(dst: &mut [u8; BLOCK_SIZE]) {
        dst.fill(0);
        dst[0..4].copy_from_slice(&DIRENT_BLOCK_MAGIC.to_le_bytes());
    }

    /// True iff offset 0..4 equals `DIRENT_BLOCK_MAGIC` (`"DDIR"` LE).
    pub fn has_magic(block: &[u8; BLOCK_SIZE]) -> bool {
        u32::from_le_bytes([block[0], block[1], block[2], block[3]]) == DIRENT_BLOCK_MAGIC
    }

    /// Validate header bytes (`"DDIR"` magic, `reserved == [0, 0]`,
    /// `entry_count <= DIRENT_SLOTS_PER_BLOCK`) and return `entry_count`.
    pub fn parse_header(block: &[u8; BLOCK_SIZE]) -> Option<u32> {
        let magic = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
        let entry_count = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
        let res0 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]);
        let res1 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);
        if magic != DIRENT_BLOCK_MAGIC || res0 != 0 || res1 != 0 || (entry_count as usize) > DIRENT_SLOTS_PER_BLOCK {
            return None;
        }
        Some(entry_count)
    }

    /// Write `entry_count` (`0..=DIRENT_SLOTS_PER_BLOCK`) into header offset 4..8.
    pub fn set_entry_count(block: &mut [u8; BLOCK_SIZE], count: u32) {
        debug_assert!((count as usize) <= DIRENT_SLOTS_PER_BLOCK);
        block[4..8].copy_from_slice(&count.to_le_bytes());
    }

    /// Decode slot `idx` (`idx < DIRENT_SLOTS_PER_BLOCK`) from a raw block.
    pub fn read_slot(block: &[u8; BLOCK_SIZE], idx: usize) -> DirentSlot {
        debug_assert!(idx < DIRENT_SLOTS_PER_BLOCK);
        let off = DIRENT_BLOCK_HEADER_BYTES + idx * DIRENT_SLOT_BYTES;
        let node_id = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        let name_len = u16::from_le_bytes([block[off + 4], block[off + 5]]);
        let flags = u16::from_le_bytes([block[off + 6], block[off + 7]]);
        let mut name = [0u8; NAME_MAX];
        name.copy_from_slice(&block[off + 8..off + 8 + NAME_MAX]);
        DirentSlot {
            node_id,
            name_len,
            flags,
            name,
        }
    }

    /// Encode `(node_id, name)` into slot `idx`, zeroing trailing name padding.
    pub fn write_slot(block: &mut [u8; BLOCK_SIZE], idx: usize, node_id: u32, name: &[u8]) -> bool {
        if idx >= DIRENT_SLOTS_PER_BLOCK || !is_valid_dirent_name(name) {
            return false;
        }
        let off = DIRENT_BLOCK_HEADER_BYTES + idx * DIRENT_SLOT_BYTES;
        block[off..off + DIRENT_SLOT_BYTES].fill(0);
        block[off..off + 4].copy_from_slice(&node_id.to_le_bytes());
        block[off + 4..off + 6].copy_from_slice(&(name.len() as u16).to_le_bytes());
        // flags at off + 6..8 stay 0
        block[off + 8..off + 8 + name.len()].copy_from_slice(name);
        true
    }

    /// Zero out slot `idx`.
    pub fn clear_slot(block: &mut [u8; BLOCK_SIZE], idx: usize) {
        debug_assert!(idx < DIRENT_SLOTS_PER_BLOCK);
        let off = DIRENT_BLOCK_HEADER_BYTES + idx * DIRENT_SLOT_BYTES;
        block[off..off + DIRENT_SLOT_BYTES].fill(0);
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct Extent {
    pub block: u32,
    pub blocks: u32,
}

const _: () = assert!(core::mem::size_of::<Extent>() == 8);

/// 4 KiB single-level indirect extent block pointed to by
/// `Node::indirect_extent_block` when a file requires more than
/// `MAX_INLINE_EXTENTS` (8) extents. Raises per-file extent capacity to
/// `MAX_TOTAL_EXTENTS` (8 inline + 510 indirect = 518 extents).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IndirectExtentBlock {
    pub magic: u32,
    pub count: u32, // 0..=MAX_INDIRECT_EXTENTS
    pub reserved: [u32; 2],
    pub extents: [Extent; MAX_INDIRECT_EXTENTS],
}

const _: () = assert!(core::mem::size_of::<IndirectExtentBlock>() == BLOCK_SIZE);
const _: () = assert!(MAX_INDIRECT_EXTENTS == 510);
const _: () = assert!(MAX_TOTAL_EXTENTS == 518);

impl IndirectExtentBlock {
    /// Validate header bytes (LE magic `"DEXT"`, zeroed reserved words, and
    /// `count <= MAX_INDIRECT_EXTENTS`) and return `count`.
    pub fn parse_header(block: &[u8; BLOCK_SIZE]) -> Option<u32> {
        let magic = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
        let count = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
        let res0 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]);
        let res1 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);
        if magic != INDIRECT_EXTENT_MAGIC || res0 != 0 || res1 != 0 || count as usize > MAX_INDIRECT_EXTENTS {
            return None;
        }
        Some(count)
    }

    /// Decode extent entry `idx` (`idx < MAX_INDIRECT_EXTENTS`) from a raw block.
    pub fn read_extent(block: &[u8; BLOCK_SIZE], idx: usize) -> Extent {
        debug_assert!(idx < MAX_INDIRECT_EXTENTS);
        let off = INDIRECT_EXTENT_HEADER_BYTES + idx * core::mem::size_of::<Extent>();
        let blk = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        let blocks = u32::from_le_bytes([block[off + 4], block[off + 5], block[off + 6], block[off + 7]]);
        Extent { block: blk, blocks }
    }

    /// Encode `extents` into a zeroed 4 KiB block buffer in canonical LE format.
    /// Returns `false` if `extents.len() > MAX_INDIRECT_EXTENTS`.
    pub fn encode_into(extents: &[Extent], dst: &mut [u8; BLOCK_SIZE]) -> bool {
        if extents.len() > MAX_INDIRECT_EXTENTS {
            return false;
        }
        dst.fill(0);
        dst[0..4].copy_from_slice(&INDIRECT_EXTENT_MAGIC.to_le_bytes());
        dst[4..8].copy_from_slice(&(extents.len() as u32).to_le_bytes());
        for (i, ext) in extents.iter().enumerate() {
            let off = INDIRECT_EXTENT_HEADER_BYTES + i * core::mem::size_of::<Extent>();
            dst[off..off + 4].copy_from_slice(&ext.block.to_le_bytes());
            dst[off + 4..off + 8].copy_from_slice(&ext.blocks.to_le_bytes());
        }
        true
    }
}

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
    // v5 — journal pinning. Cross-validated against
    // DiskLayout::for_total_blocks(total_blocks) by Fs::open.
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
    /// Stored permission bits, see `NODE_MODE_STORED` (0 = never set,
    /// the kind's default applies). Read through `mode()`.
    pub mode_word: u32,
    pub name: [u8; NAME_MAX],
    pub extents: [Extent; MAX_INLINE_EXTENTS],
    /// v8 — single xattr block for this node. `xattr_extent.blocks ==
    /// 0` means no xattrs. The block holds a stream of
    /// (name_len: u16, value_len: u16, name_bytes, value_bytes)
    /// records terminated by name_len == 0.
    pub xattr_extent: Extent,
    /// Optional single-level indirect extent block LBA (`0` = inline extents
    /// only). Carved from the start of the zeroed `pad` tail so existing
    /// v3..v9 images remain bit-for-bit compatible. Canonical packing:
    /// non-zero only on `NODE_KIND_FILE` or `NODE_KIND_DIR` when
    /// `extent_count == MAX_INLINE_EXTENTS` and the indirect block holds
    /// `1..=MAX_INDIRECT_EXTENTS` overflow extents.
    pub indirect_extent_block: u32,
    pub pad: [u8; NODE_SIZE - 32 - NAME_MAX - 8 * MAX_INLINE_EXTENTS - 8 - 4],
}

const _: () = assert!(core::mem::size_of::<Node>() == NODE_SIZE);
const _: () = assert!(core::mem::offset_of!(Node, mode_word) == 28);
const _: () = assert!(core::mem::offset_of!(Node, xattr_extent) == 160);
const _: () = assert!(core::mem::offset_of!(Node, indirect_extent_block) == 168);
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
            mode_word: 0,
            name: [0u8; NAME_MAX],
            extents: [Extent { block: 0, blocks: 0 }; MAX_INLINE_EXTENTS],
            xattr_extent: Extent { block: 0, blocks: 0 },
            indirect_extent_block: 0,
            pad: [0u8; NODE_SIZE - 32 - NAME_MAX - 8 * MAX_INLINE_EXTENTS - 8 - 4],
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

    /// Permission bits a node of `kind` reports before any mode is stored.
    pub const fn default_mode(kind: u32) -> u32 {
        match kind {
            NODE_KIND_DIR => NODE_MODE_DEFAULT_DIR,
            NODE_KIND_SYMLINK => NODE_MODE_DEFAULT_SYMLINK,
            _ => NODE_MODE_DEFAULT_FILE,
        }
    }

    /// The node's permission bits (`0..=0o7777`): the stored mode, or the
    /// kind's default when none was ever stored (pre-2026-12-13 nodes).
    pub const fn mode(&self) -> u32 {
        if self.mode_word & NODE_MODE_STORED != 0 {
            self.mode_word & NODE_MODE_PERM_MASK
        } else {
            Self::default_mode(self.kind)
        }
    }

    /// Store `mode & NODE_MODE_PERM_MASK` (file-type bits are not part of
    /// the word; the kind field owns them).
    pub fn set_mode(&mut self, mode: u32) {
        self.mode_word = NODE_MODE_STORED | (mode & NODE_MODE_PERM_MASK);
    }

    /// True when `mode_word` is well formed for this node: 0, or
    /// STORED | perm bits on a file / directory.
    pub const fn mode_word_is_valid(&self) -> bool {
        if self.mode_word == 0 {
            return true;
        }
        self.mode_word & !(NODE_MODE_STORED | NODE_MODE_PERM_MASK) == 0
            && self.mode_word & NODE_MODE_STORED != 0
            && (self.kind == NODE_KIND_FILE || self.kind == NODE_KIND_DIR)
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
