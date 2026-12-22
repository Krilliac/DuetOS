// DuetFS C FFI — narrow surface, hand-mirrored in include/duetfs.h.
//
// One descriptor (`DuetFsDevice`) covers both memory- and kernel-
// block-handle backends; the C++ side fills in the read/write
// callbacks and DuetFS doesn't have to know which is which.
//
// Every call builds an `Fs` for the descriptor (a full mount, or the
// state an earlier call left for the same medium: mount_cache.rs),
// performs the op, and lets the `Fs` drop. The bitmap auto-flushes
// inside each mutation, so a successful return leaves the device
// consistent. A panic inside the crate routes through
// `duetos_rust_panic` (panic.rs) — never UB on the C++ side.

// Pointer/length pairs cross one checked-slice funnel. Pure byte
// outputs are initialized with raw writes before Rust constructs a
// mutable slice; initialized in/out buffers use a separate helper.
// Writable regions are validated as disjoint from descriptors and
// inputs.

use core::cell::{Cell, RefCell};
use core::ffi::{c_uchar, c_uint, c_void};
use core::mem::{align_of, size_of, ManuallyDrop};
use core::ops::Deref;

use crate::block_dev::{BlockBuf, BlockDevice, BlockError, BlockResult, ExternBlockDevice, ExternBlockDeviceOps};
use crate::compress;
use crate::crc32::crc32;
use crate::crypto;
use crate::format::{
    BLOCK_SIZE, CRC_ENTRIES_PER_BLOCK, ENCRYPTED_AES_XTS_256, ENCRYPTED_NO, MAX_TOTAL_BLOCKS, MIN_TOTAL_BLOCKS,
    NAME_MAX, NODE_KIND_DIR, NODE_KIND_FILE, NODE_KIND_UNUSED, NODE_MODE_PERM_MASK, ROOT_NODE_ID, SALT_BYTES,
    SUPERBLOCK_LBA, SYMLINK_TARGET_MAX, XATTR_NAME_MAX, XATTR_VALUE_MAX,
};
use crate::fs::{read_validated_superblock, Fs, FsError, FsResult};
use crate::journal::{self, ReplayView};
use crate::meta_lock::MetaLockGuard;
use crate::mkfs;
use crate::mount_cache::{self, BlockCache, Kept, MediumKey, Mount};
use crate::path::split_parent_and_name;
use crate::snapshot;

// Status codes returned by FFI fns. 0 = success, anything else = an
// FsError variant. Kept in lockstep with kKindMiss / kStatus* in
// include/duetfs.h.
const STATUS_OK: u32 = 0;
const STATUS_INVALID: u32 = 1;
const STATUS_NOT_FOUND: u32 = 2;
const STATUS_NOT_A_DIR: u32 = 3;
const STATUS_NOT_A_FILE: u32 = 4;
const STATUS_NAME_TOO_LONG: u32 = 5;
const STATUS_NAME_EXISTS: u32 = 6;
const STATUS_DIR_NOT_EMPTY: u32 = 7;
const STATUS_NO_SPACE_DATA: u32 = 8;
const STATUS_NO_SPACE_NODES: u32 = 9;
const STATUS_IO: u32 = 10;
const STATUS_READ_ONLY: u32 = 11;
const STATUS_NO_SPACE_EXTENTS: u32 = 12;
const STATUS_CORRUPT: u32 = 13;
const STATUS_NOT_A_SYMLINK: u32 = 14;
const STATUS_XDEV_LINK: u32 = 15;
const STATUS_SYMLINK_LOOP: u32 = 16;
const STATUS_HOLE_TOO_LARGE: u32 = 17;
// duetfs_probe: 1 valid, 0 not DuetFS, PROBE_REFUSED could not look
// (metadata lock refused inside a critical section). Mirrors kProbeRefused.
const PROBE_REFUSED: c_uint = 2;

// Keep native lengths from expanding into unbounded slice validity or
// work requirements. Path resolution has a matching 4-KiB scratch cap.
// FFI_MAX_IO_BYTES bounds the bytes ONE read/write call moves at 4 MiB —
// deliberately NOT the 128 MiB MAX_TOTAL_BLOCKS image span — so one hostile
// call cannot pin a huge slice. Mirrored by kMaxIoBytes = 1024 * kBlockSize
// in include/duetfs.h. It is a per-call work cap, not a file-size cap: a
// file ends at the format limit FFI_MAX_FILE_BYTES (the u32
// Node::size_bytes; kMaxFileBytes in duetfs.h), the same for a write's end
// offset and a truncate's size (a u32 parameter, so always within it).
// Before 2026-12-12 a write could not END past 4 MiB, so no DuetFS file
// written through the FFI could exceed 4 MiB.
const FFI_PATH_CSTRING_MAX: usize = 4096 + 1;
const FFI_MAX_IO_BYTES: usize = (CRC_ENTRIES_PER_BLOCK as usize) * BLOCK_SIZE;
const FFI_MAX_FILE_BYTES: usize = u32::MAX as usize;
// The largest zero-filled hole duetfs_write_at will create (the gap between the
// live EOF and the write offset). The extent format has no unallocated-extent
// form, so a hole costs real CoW blocks written under the metadata lock; a
// larger one is refused (STATUS_HOLE_TOO_LARGE, Linux EFBIG) instead of filling
// up to the whole volume in one hold. Mirrored by kMaxHoleFillBytes in duetfs.h.
const FFI_MAX_HOLE_FILL_BYTES: usize = FFI_MAX_IO_BYTES;
const _: () = assert!(FFI_MAX_IO_BYTES == 4 * 1024 * 1024);
const _: () = assert!(FFI_MAX_IO_BYTES <= (MAX_TOTAL_BLOCKS as usize) * BLOCK_SIZE);

#[repr(C)]
pub struct DuetFsDevice {
    pub cookie: *mut c_void,
    pub block_count: u32,
    pub read_only: u32,
    pub read: Option<unsafe extern "C" fn(cookie: *mut c_void, lba: u32, dst: *mut u8) -> i32>,
    pub write: Option<unsafe extern "C" fn(cookie: *mut c_void, lba: u32, src: *const u8) -> i32>,
    pub flush: Option<unsafe extern "C" fn(cookie: *mut c_void) -> i32>,
    /// Identity of the medium behind `cookie` (block handle + generation), or
    /// 0 when it has none: only a device with an identity may be cached
    /// between calls (mount_cache.rs).
    pub cache_id: u64,
    /// Optional: `count` (1..=MAX_RUN_BLOCKS) consecutive blocks in one call.
    /// None, or a refusal, makes the crate move them one by one.
    pub read_many: Option<unsafe extern "C" fn(cookie: *mut c_void, lba: u32, count: u32, dst: *mut u8) -> i32>,
    pub write_many: Option<unsafe extern "C" fn(cookie: *mut c_void, lba: u32, count: u32, src: *const u8) -> i32>,
}

#[cfg(test)]
impl DuetFsDevice {
    /// No device: hosted tests fill in the callbacks they need.
    pub(crate) const NONE: Self = Self {
        cookie: core::ptr::null_mut(),
        block_count: 0,
        read_only: 1,
        read: None,
        write: None,
        flush: None,
        cache_id: 0,
        read_many: None,
        write_many: None,
    };
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DuetFsLookupResult {
    pub kind: u32,
    pub node_id: u32,
    pub size_bytes: u32,
    pub child_count: u32,
    /// Permission bits (`Node::mode`): the stored mode, else the kind's
    /// default. Carried here so a stat resolves path and mode in one
    /// `Fs::open` (0 on a miss).
    pub mode: u32,
}

const KIND_MISS: u32 = u32::MAX;

fn err_to_status(e: FsError) -> u32 {
    match e {
        FsError::Invalid => STATUS_INVALID,
        FsError::NotFound => STATUS_NOT_FOUND,
        FsError::NotADir => STATUS_NOT_A_DIR,
        FsError::NotAFile => STATUS_NOT_A_FILE,
        FsError::NameTooLong => STATUS_NAME_TOO_LONG,
        FsError::NameExists => STATUS_NAME_EXISTS,
        FsError::DirNotEmpty => STATUS_DIR_NOT_EMPTY,
        FsError::NoSpaceData => STATUS_NO_SPACE_DATA,
        FsError::NoSpaceNodes => STATUS_NO_SPACE_NODES,
        FsError::Io => STATUS_IO,
        FsError::ReadOnly => STATUS_READ_ONLY,
        FsError::NoSpaceExtents => STATUS_NO_SPACE_EXTENTS,
        FsError::Corrupt => STATUS_CORRUPT,
        FsError::NotASymlink => STATUS_NOT_A_SYMLINK,
        FsError::XdevLink => STATUS_XDEV_LINK,
        FsError::SymlinkLoop => STATUS_SYMLINK_LOOP,
    }
}

fn ffi_range<T>(ptr: *const T, len: usize) -> Option<(usize, usize)> {
    if len == 0 {
        let address = ptr as usize;
        return Some((address, address));
    }
    if ptr.is_null() || !(ptr as usize).is_multiple_of(align_of::<T>()) {
        return None;
    }
    let bytes = len.checked_mul(size_of::<T>())?;
    if bytes > isize::MAX as usize {
        return None;
    }
    let start = ptr as usize;
    let end = start.checked_add(bytes)?;
    Some((start, end))
}

unsafe fn ffi_slice<T>(ptr: *const T, len: usize, _scope: &()) -> Option<&[T]> {
    if len == 0 {
        return Some(&[]);
    }
    ffi_range(ptr, len)?;
    // SAFETY: the FFI contract supplies readable storage. The gate
    // above rejects null, misaligned, overflowing, and over-isize
    // ranges before Rust constructs a slice, and the scope token
    // prevents the returned borrow from escaping this call.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

unsafe fn ffi_inout_slice_mut<T>(ptr: *mut T, len: usize, _scope: &mut ()) -> Option<&mut [T]> {
    if len == 0 {
        return Some(&mut []);
    }
    ffi_range(ptr, len)?;
    // SAFETY: the FFI contract supplies initialized, exclusively
    // borrowed in/out storage. Numeric range and alignment checks
    // were completed above.
    Some(unsafe { core::slice::from_raw_parts_mut(ptr, len) })
}

unsafe fn ffi_output_bytes(ptr: *mut u8, len: usize, scope: &mut ()) -> Option<&mut [u8]> {
    if len == 0 {
        return Some(&mut []);
    }
    ffi_range(ptr, len)?;
    // SAFETY: the FFI contract supplies exclusive writable storage.
    // Raw zero-initialization makes every byte valid before the
    // initialized in/out helper constructs a Rust reference.
    unsafe { core::ptr::write_bytes(ptr, 0, len) };
    unsafe { ffi_inout_slice_mut(ptr, len, scope) }
}

fn ffi_ranges_overlap<L, R>(left: *const L, left_len: usize, right: *const R, right_len: usize) -> Option<bool> {
    let (left_start, left_end) = ffi_range(left, left_len)?;
    let (right_start, right_end) = ffi_range(right, right_len)?;
    if left_start == left_end || right_start == right_end {
        return Some(false);
    }
    Some(left_start < right_end && right_start < left_end)
}

fn ffi_optional_range<T>(ptr: *const T, len: usize) -> Option<(usize, usize)> {
    if ptr.is_null() {
        Some((0, 0))
    } else {
        ffi_range(ptr, len)
    }
}

fn ffi_optional_range_valid<T>(ptr: *const T, len: usize) -> bool {
    ffi_optional_range(ptr, len).is_some()
}

fn ffi_output_ranges_disjoint(ranges: &[Option<(usize, usize)>]) -> bool {
    for (index, left) in ranges.iter().enumerate() {
        let Some((left_start, left_end)) = left else {
            return false;
        };
        if left_start == left_end {
            continue;
        }
        for right in &ranges[index + 1..] {
            let Some((right_start, right_end)) = right else {
                return false;
            };
            if right_start != right_end && left_start < right_end && right_start < left_end {
                return false;
            }
        }
    }
    true
}

unsafe fn ffi_write_optional<T: Copy>(out: *mut T, value: T) -> bool {
    if out.is_null() {
        return true;
    }
    if ffi_range(out, 1).is_none() {
        return false;
    }
    // SAFETY: the caller supplies writable storage and the range gate
    // above verifies alignment and arithmetic before the write.
    unsafe { core::ptr::write(out, value) };
    true
}

// SAFETY: caller guarantees `desc` is valid + readable, that callback-
// reachable backing storage is stable and disjoint from all FFI ranges,
// and that every callback operates correctly on its cookie for the
// lifetime of this call. No retention across calls.
//
// The returned device holds the DuetFS metadata lock (meta_lock.rs) until
// it is dropped at the end of the FFI call, so the whole call (Fs::open,
// node / block allocation, directory update, journal commit) is atomic
// with respect to every other FFI call. `Fs` values are declared after
// the device, so they drop (and finish any write-back) before the lock.
unsafe fn make_dev(desc: *const DuetFsDevice) -> Option<FfiDev> {
    match unsafe { make_dev_or_refused(desc, DevUse::Mount) } {
        DevOpen::Ready(dev) => Some(dev),
        DevOpen::BadDescriptor | DevOpen::LockRefused => None,
    }
}

/// `make_dev` for the calls that work on the medium itself (format, fsck,
/// snapshots, journal, raw reads): any kept mount state is dropped first and
/// none is left behind.
unsafe fn make_dev_raw(desc: *const DuetFsDevice) -> Option<FfiDev> {
    match unsafe { make_dev_or_refused(desc, DevUse::Raw) } {
        DevOpen::Ready(dev) => Some(dev),
        DevOpen::BadDescriptor | DevOpen::LockRefused => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DevUse {
    /// `open_fs` follows: kept mount state may be used and left.
    Mount,
    Raw,
    /// Superblock only: no overlay, and kept state stays where it is.
    Probe,
}

// Returned once per call and unpacked by the caller at once: a box would cost an
// allocation that can fail, to save a copy of one device.
#[allow(clippy::large_enum_variant)]
enum DevOpen {
    Ready(FfiDev),
    BadDescriptor,
    /// Caller inside a critical section: the metadata lock cannot be taken.
    LockRefused,
}

/// make_dev, telling a refused lock apart from a bad descriptor (probe
/// must not report a real volume as "not DuetFS" just because it could
/// not look). The device is wrapped in `ReplayView::new` (on a read-only
/// device it reads the journal and overlays a committed txn), except for a
/// probe and for a call that found kept state (only kept when there was
/// nothing to overlay): those use `ReplayView::passthrough` (no journal
/// reads, no allocation).
unsafe fn make_dev_or_refused(desc: *const DuetFsDevice, dev_use: DevUse) -> DevOpen {
    if ffi_range(desc, 1).is_none() {
        return DevOpen::BadDescriptor;
    }
    let d = unsafe { &*desc };
    let dev = ExternBlockDevice {
        cookie: d.cookie,
        block_count: d.block_count,
        ops: ExternBlockDeviceOps {
            read: d.read,
            write: d.write,
            flush: d.flush,
            read_many: d.read_many,
            write_many: d.write_many,
        },
        read_only: d.read_only != 0,
        single_only: Cell::new(false),
    };
    let key = MediumKey {
        cache_id: d.cache_id,
        block_count: d.block_count,
        read_only: d.read_only != 0,
    };
    // A refused lock (caller in a critical section) fails the call closed.
    // The ReplayView is built under the lock: on a read-only device it
    // reads the journal to overlay a committed-but-unapplied txn.
    let Some(meta) = MetaLockGuard::acquire() else {
        return DevOpen::LockRefused;
    };
    let (mut ticket, mut kept) = (None, None);
    if key.cache_id != 0 && dev_use != DevUse::Probe {
        let (t, k) = mount_cache::take(&meta, key);
        ticket = Some(t);
        kept = k.filter(|_| dev_use == DevUse::Mount);
    }
    let overlay = kept.is_none() && dev_use != DevUse::Probe;
    let (resume, blocks) = match kept {
        Some(k) => (Some(k.mount), k.blocks),
        None => (None, BlockCache::new()),
    };
    DevOpen::Ready(FfiDev {
        dev: if overlay {
            ReplayView::new(dev)
        } else {
            ReplayView::passthrough(dev)
        },
        key,
        ticket,
        resume,
        keep: None,
        blocks: RefCell::new(blocks),
        cacheable: None,
        sb_crc: Cell::new(None),
        sb_unchecked: false,
        wrong_volume: false,
        wrote: false,
        failed: Cell::new(false),
        _meta: meta,
    })
}

/// Device of one FFI call plus its hold of the metadata lock. Owned by
/// the FFI function's stack frame; never retained across calls. Dropping it
/// hands the mount state on (or drops it) and then releases the lock: `Drop`
/// runs before the fields drop, and `_meta` is the last field.
struct FfiDev {
    dev: ReplayView<ExternBlockDevice>,
    key: MediumKey,
    /// Set when this call emptied the state slot (mount_cache.rs).
    ticket: Option<u64>,
    /// Kept state found for this medium, until `open_fs` uses it.
    resume: Option<Mount>,
    /// State to keep, set only when an `OpenFs` ended cleanly.
    keep: Option<Mount>,
    blocks: RefCell<BlockCache>,
    /// Node-table range and first data block of the mounted volume: only
    /// those blocks go through `blocks`. `None` = cache nothing.
    cacheable: Option<(core::ops::Range<u32>, u32)>,
    /// CRC of the superblock block last read or written.
    sb_crc: Cell<Option<u32>>,
    /// Running on kept state: compare the superblock before the first write.
    sb_unchecked: bool,
    /// That comparison failed: refuse every write of this call.
    wrong_volume: bool,
    wrote: bool,
    /// A device call failed or a block arrived damaged. What memory holds may
    /// not be what the medium holds, so nothing is served from memory from here
    /// on, or kept.
    failed: Cell<bool>,
    _meta: MetaLockGuard,
}

impl FfiDev {
    fn is_cacheable(&self, lba: u32) -> bool {
        !self.failed.get()
            && self
                .cacheable
                .as_ref()
                .is_some_and(|(nodes, data_lba)| nodes.contains(&lba) || lba >= *data_lba)
    }

    /// Every write starts here: refuse the call's writes if the volume is not
    /// the one its kept state came from.
    fn before_write(&mut self) -> BlockResult<()> {
        if self.sb_unchecked {
            self.sb_unchecked = false;
            self.wrong_volume = !self.is_same_volume();
        }
        if self.wrong_volume {
            self.failed.set(true);
            return Err(BlockError::Io);
        }
        self.wrote = true;
        Ok(())
    }

    fn note(&self, r: BlockResult<()>) -> BlockResult<()> {
        if r.is_err() {
            self.check_failed();
        }
        r
    }

    /// The superblock on the device is still the one this call's kept state
    /// was validated against.
    fn is_same_volume(&self) -> bool {
        let want = self.sb_crc.get();
        let Ok(mut sb) = BlockBuf::new_zeroed() else {
            return false;
        };
        self.note(self.dev.read_block(SUPERBLOCK_LBA, &mut *sb)).is_ok() && want == Some(crc32(&*sb))
    }

    /// The probe found no volume here: forget any state kept for it.
    fn forget_kept(&self) {
        if self.key.cache_id != 0 {
            mount_cache::forget_all(&self._meta);
        }
    }
}

impl Drop for FfiDev {
    fn drop(&mut self) {
        let Some(ticket) = self.ticket else {
            return;
        };
        let failed = self.failed.get();
        let key = self.key;
        let blocks = core::mem::replace(self.blocks.get_mut(), BlockCache::new());
        let kept = self
            .keep
            .take()
            .filter(|_| !failed)
            .map(|mount| Kept { key, mount, blocks });
        mount_cache::put(&self._meta, ticket, kept);
    }
}

impl BlockDevice for FfiDev {
    fn block_count(&self) -> u32 {
        self.dev.block_count()
    }

    fn is_read_only(&self) -> bool {
        self.dev.is_read_only()
    }

    fn read_block(&self, lba: u32, dst: &mut [u8]) -> BlockResult<()> {
        let cacheable = self.is_cacheable(lba);
        if cacheable && self.blocks.borrow_mut().read(lba, dst) {
            return Ok(());
        }
        self.note(self.dev.read_block(lba, dst))?;
        if cacheable {
            self.blocks.borrow_mut().insert(lba, dst);
        } else if lba == SUPERBLOCK_LBA && self.ticket.is_some() {
            self.sb_crc.set(Some(crc32(dst)));
        }
        Ok(())
    }

    fn write_block(&mut self, lba: u32, src: &[u8]) -> BlockResult<()> {
        self.before_write()?;
        let r = self.dev.write_block(lba, src);
        self.note(r)?;
        self.blocks.borrow_mut().wrote(lba, src);
        if lba == SUPERBLOCK_LBA && self.ticket.is_some() {
            self.sb_crc.set(Some(crc32(src)));
        }
        Ok(())
    }

    /// Runs are file data: they go past `blocks`, whose copies never differ
    /// from the device, and leave its room to metadata.
    fn read_blocks(&self, lba: u32, dst: &mut [u8]) -> BlockResult<()> {
        self.note(self.dev.read_blocks(lba, dst))
    }

    fn write_blocks(&mut self, lba: u32, src: &[u8]) -> BlockResult<()> {
        self.before_write()?;
        let r = self.dev.write_blocks(lba, src);
        self.note(r)?;
        let mut blocks = self.blocks.borrow_mut();
        for (i, block) in (lba..).zip(src.chunks_exact(BLOCK_SIZE)) {
            blocks.wrote(i, block);
        }
        Ok(())
    }

    fn flush(&mut self) -> BlockResult<()> {
        let r = self.dev.flush();
        self.note(r)
    }

    /// The bad copy may be in `blocks`, or the kept CRC table may be the one
    /// that is wrong: drop both, so the next call reads the medium again.
    fn check_failed(&self) {
        self.failed.set(true);
        self.blocks.borrow_mut().clear();
    }
}

/// The volume mounted for one FFI call: a full `Fs::open`, or the state an
/// earlier call left for the same medium. Reads go through `Deref`; the only
/// way to a `&mut Fs` is `mutate`, so no change can escape the check in
/// `drop` that decides whether the state may be kept.
struct OpenFs<'d> {
    fs: ManuallyDrop<Fs<'d, FfiDev>>,
    mutated: bool,
    /// A change failed after it had started to write.
    broken: bool,
}

fn open_fs(dev: &mut FfiDev) -> FsResult<OpenFs<'_>> {
    let fs = match dev.resume.take() {
        Some(mount) => {
            dev.sb_crc.set(Some(mount.sb_block_crc));
            dev.sb_unchecked = true;
            Fs::resume(dev, mount)
        }
        None => Fs::open(dev)?,
    };
    if fs.dev.ticket.is_some() {
        let nodes = fs.layout.node_table_lba;
        fs.dev.cacheable = Some((nodes..nodes + fs.layout.node_table_blocks, fs.layout.data_lba));
    }
    Ok(OpenFs {
        fs: ManuallyDrop::new(fs),
        mutated: false,
        broken: false,
    })
}

impl<'d> OpenFs<'d> {
    /// Run one change of the volume.
    fn mutate<T>(&mut self, op: impl FnOnce(&mut Fs<'d, FfiDev>) -> FsResult<T>) -> FsResult<T> {
        self.mutated = true;
        let r = op(&mut self.fs);
        self.broken |= r.is_err() && self.fs.dev.wrote;
        r
    }
}

impl<'d> Deref for OpenFs<'d> {
    type Target = Fs<'d, FfiDev>;

    fn deref(&self) -> &Self::Target {
        &self.fs
    }
}

impl Drop for OpenFs<'_> {
    fn drop(&mut self) {
        // SAFETY: taken once, here; nothing uses `self.fs` after a drop.
        let fs = unsafe { ManuallyDrop::take(&mut self.fs) };
        let clean = !self.broken && (!self.mutated || fs.matches_device());
        let Fs {
            dev,
            sb,
            layout,
            bitmap,
            crc_table,
            next_txn_id,
            ..
        } = fs;
        // With a journal overlay the state describes the overlaid volume,
        // not the medium the next call would read.
        if dev.ticket.is_none() || !clean || dev.dev.overlaid_blocks() != 0 {
            return;
        }
        dev.keep = dev.sb_crc.get().map(|sb_block_crc| Mount {
            sb,
            layout,
            bitmap,
            crc_table,
            next_txn_id,
            sb_block_crc,
        });
    }
}

unsafe fn cstr_to_slice(p: *const c_uchar, max: usize, _scope: &()) -> Option<&[u8]> {
    if max == 0 || max > FFI_PATH_CSTRING_MAX {
        return None;
    }
    let bytes = unsafe { ffi_slice(p, max, _scope) }?;
    let n = bytes.iter().position(|&b| b == 0).unwrap_or(max);
    Some(&bytes[..n])
}

/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_probe(desc: *const DuetFsDevice) -> c_uint {
    // No replay overlay: probe reads only the superblock, which no journal
    // txn may target (is_valid_journal_target), so the overlay could never
    // change its answer and would cost journal reads and heap blocks.
    let dev = match unsafe { make_dev_or_refused(desc, DevUse::Probe) } {
        DevOpen::Ready(dev) => dev,
        DevOpen::BadDescriptor => return 0,
        DevOpen::LockRefused => return PROBE_REFUSED,
    };
    if dev.block_count() < MIN_TOTAL_BLOCKS {
        return 0;
    }
    // Probe inspects ONLY block 0 (superblock magic, version, owner GUID,
    // DiskLayout consistency, and sb_crc32). Never call Fs::open here:
    // probing must stay read-only (no journal replay), zero-alloc (no
    // CrcTable Vec), and small-stack (no inline BitmapAllocator).
    let is_volume = read_validated_superblock(&dev).is_ok();
    if !is_volume {
        dev.forget_kept();
    }
    is_volume as c_uint
}

/// Forget the mount state kept between calls, whatever device it belongs to
/// (a volume can be overwritten through its own handle, a partition's or the
/// whole disk's). STATUS_INVALID when the metadata lock is refused.
#[no_mangle]
pub extern "C" fn duetfs_forget_mounts() -> c_uint {
    let Some(meta) = MetaLockGuard::acquire() else {
        return STATUS_INVALID;
    };
    mount_cache::forget_all(&meta);
    STATUS_OK
}

/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_mkfs(desc: *const DuetFsDevice) -> c_uint {
    let Some(mut dev) = (unsafe { make_dev_raw(desc) }) else {
        return STATUS_INVALID;
    };
    match mkfs::format(&mut dev) {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_lookup(
    desc: *const DuetFsDevice,
    path: *const c_uchar,
    path_max: usize,
    out: *mut DuetFsLookupResult,
) -> c_uint {
    if !ffi_output_ranges_disjoint(&[ffi_range(desc, 1), ffi_optional_range(out, 1)])
        || (!out.is_null() && ffi_ranges_overlap(path, path_max, out, 1) != Some(false))
    {
        return STATUS_INVALID;
    }
    let miss = DuetFsLookupResult {
        kind: KIND_MISS,
        node_id: 0,
        size_bytes: 0,
        child_count: 0,
        mode: 0,
    };
    if !unsafe { ffi_write_optional(out, miss) } {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let path_scope = ();
    let Some(path_bytes) = (unsafe { cstr_to_slice(path, path_max, &path_scope) }) else {
        return STATUS_INVALID;
    };
    let fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    match fs.lookup_path(path_bytes) {
        Ok(r) => {
            let result = DuetFsLookupResult {
                kind: r.node.kind,
                node_id: r.node_id,
                size_bytes: r.node.size_bytes,
                child_count: r.node.child_count,
                mode: r.node.mode(),
            };
            if !unsafe { ffi_write_optional(out, result) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// Like `duetfs_lookup` but follows the final component too.
/// POSIX-`stat`-style: a path landing on a symlink returns the
/// symlink's resolved target rather than the symlink node itself.
/// Returns `kStatusSymlinkLoop` on chains deeper than the
/// `MAX_SYMLINK_HOPS` floor (8 hops).
///
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_lookup_follow(
    desc: *const DuetFsDevice,
    path: *const c_uchar,
    path_max: usize,
    out: *mut DuetFsLookupResult,
) -> c_uint {
    if !ffi_output_ranges_disjoint(&[ffi_range(desc, 1), ffi_optional_range(out, 1)])
        || (!out.is_null() && ffi_ranges_overlap(path, path_max, out, 1) != Some(false))
    {
        return STATUS_INVALID;
    }
    let miss = DuetFsLookupResult {
        kind: KIND_MISS,
        node_id: 0,
        size_bytes: 0,
        child_count: 0,
        mode: 0,
    };
    if !unsafe { ffi_write_optional(out, miss) } {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let path_scope = ();
    let Some(path_bytes) = (unsafe { cstr_to_slice(path, path_max, &path_scope) }) else {
        return STATUS_INVALID;
    };
    let fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    match fs.lookup_path_follow(path_bytes) {
        Ok(r) => {
            let result = DuetFsLookupResult {
                kind: r.node.kind,
                node_id: r.node_id,
                size_bytes: r.node.size_bytes,
                child_count: r.node.child_count,
                mode: r.node.mode(),
            };
            if !unsafe { ffi_write_optional(out, result) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_read_file(
    desc: *const DuetFsDevice,
    node_id: u32,
    offset: u32,
    dst: *mut c_void,
    dst_max: usize,
    out_copied: *mut usize,
) -> c_uint {
    if dst.is_null() || dst_max == 0 {
        return STATUS_INVALID;
    }
    let bounded_dst_max = core::cmp::min(dst_max, FFI_MAX_IO_BYTES);
    if !ffi_output_ranges_disjoint(&[
        ffi_range(desc, 1),
        ffi_range(dst as *const u8, bounded_dst_max),
        ffi_optional_range(out_copied, 1),
    ]) || !unsafe { ffi_write_optional(out_copied, 0) }
    {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let mut dst_scope = ();
    let Some(buf) = (unsafe { ffi_output_bytes(dst as *mut u8, bounded_dst_max, &mut dst_scope) }) else {
        return STATUS_INVALID;
    };
    match fs.read_at(node_id, offset, buf) {
        Ok(n) => {
            if !unsafe { ffi_write_optional(out_copied, n as usize) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// One directory child, surfaced to the C++ side by `duetfs_readdir`.
/// `name` is NUL-padded; `name_len` is the valid byte count.
#[repr(C)]
pub struct DuetFsDirEntry {
    pub node_id: u32,
    pub kind: u32,
    pub size_bytes: u32,
    pub name_len: u32,
    pub name: [u8; NAME_MAX],
}

/// Enumerate the children of directory `dir_node_id`, starting at
/// child slot `start_index`, filling up to `out_max` entries. Writes
/// the number produced to `*out_count` (0 once `start_index` reaches
/// `child_count`). The caller pages by advancing `start_index` by the
/// returned count until it gets 0. Child slots [0, child_count) are
/// dense — `dir_remove_child` swaps the tail down — so no UNUSED
/// filtering is needed here.
///
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_readdir(
    desc: *const DuetFsDevice,
    dir_node_id: u32,
    start_index: u32,
    out: *mut DuetFsDirEntry,
    out_max: usize,
    out_count: *mut usize,
) -> c_uint {
    if out.is_null() || out_max == 0 {
        return STATUS_INVALID;
    }
    let bounded_out_max = core::cmp::min(out_max, BLOCK_SIZE / size_of::<u32>());
    if !ffi_output_ranges_disjoint(&[
        ffi_range(desc, 1),
        ffi_range(out, bounded_out_max),
        ffi_optional_range(out_count, 1),
    ]) || !unsafe { ffi_write_optional(out_count, 0) }
    {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let mut written = 0usize;
    let res = fs.readdir(dir_node_id, start_index, bounded_out_max, |info| {
        let entry = DuetFsDirEntry {
            node_id: info.node_id,
            kind: info.kind,
            size_bytes: info.size_bytes,
            name_len: info.name_len,
            name: info.name,
        };
        // SAFETY: `ffi_range(out, bounded_out_max)` was validated above and
        // `written < bounded_out_max`; raw construction permits C callers to
        // provide uninitialized DirEntry storage.
        unsafe { core::ptr::write(out.add(written), entry) };
        written += 1;
    });
    if let Err(e) = res {
        return err_to_status(e);
    }
    if !unsafe { ffi_write_optional(out_count, written) } {
        return STATUS_INVALID;
    }
    STATUS_OK
}

/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_write_at(
    desc: *const DuetFsDevice,
    node_id: u32,
    offset: u32,
    src: *const c_void,
    src_max: usize,
    out_written: *mut usize,
) -> c_uint {
    // Work bound: FFI_MAX_IO_BYTES caps the bytes copied; FFI_MAX_HOLE_FILL_BYTES
    // caps the zero-fill of the hole [live size, offset) that a write past EOF
    // allocates (the extent format has no unallocated-extent form), checked in
    // the same metadata-lock hold as the write below. Growing a file further in
    // one step is duetfs_truncate's job (volume-bounded: the allocator clamps
    // to MAX_TOTAL_BLOCKS) or a sequence of appends.
    // GAP: no sparse holes - a hole larger than FFI_MAX_HOLE_FILL_BYTES is
    // refused (STATUS_HOLE_TOO_LARGE) rather than filled; revisit with an
    // unallocated-extent marker (an on-disk format change).
    let Some(write_end) = (offset as usize).checked_add(src_max) else {
        return STATUS_INVALID;
    };
    if (src.is_null() && src_max != 0) || src_max > FFI_MAX_IO_BYTES || write_end > FFI_MAX_FILE_BYTES {
        return STATUS_INVALID;
    }
    if !ffi_output_ranges_disjoint(&[ffi_range(desc, 1), ffi_optional_range(out_written, 1)])
        || (!out_written.is_null() && ffi_ranges_overlap(src as *const u8, src_max, out_written, 1) != Some(false))
        || !unsafe { ffi_write_optional(out_written, 0) }
    {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let mut fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let src_scope = ();
    let Some(buf) = (unsafe { ffi_slice(src as *const u8, src_max, &src_scope) }) else {
        return STATUS_INVALID;
    };
    // An unused or unreadable node falls through to write_at, which reports it.
    if fs
        .read_node(node_id)
        .is_ok_and(|node| (offset as usize) > (node.size_bytes as usize).saturating_add(FFI_MAX_HOLE_FILL_BYTES))
    {
        return STATUS_HOLE_TOO_LARGE;
    }
    match fs.mutate(|fs| fs.write_at(node_id, offset, buf)) {
        Ok(n) => {
            if !unsafe { ffi_write_optional(out_written, n as usize) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_write_at_no_hole(
    desc: *const DuetFsDevice,
    node_id: u32,
    offset: u32,
    src: *const c_void,
    src_max: usize,
    out_written: *mut usize,
) -> c_uint {
    // Same ingress bounds as duetfs_write_at, plus atomic offset <= size_bytes
    // enforcement under the metadata lock so no zero-filled hole can ever be
    // allocated even if another task truncates concurrently.
    let Some(write_end) = (offset as usize).checked_add(src_max) else {
        return STATUS_INVALID;
    };
    if (src.is_null() && src_max != 0) || src_max > FFI_MAX_IO_BYTES || write_end > FFI_MAX_FILE_BYTES {
        return STATUS_INVALID;
    }
    if !ffi_output_ranges_disjoint(&[ffi_range(desc, 1), ffi_optional_range(out_written, 1)])
        || (!out_written.is_null() && ffi_ranges_overlap(src as *const u8, src_max, out_written, 1) != Some(false))
        || !unsafe { ffi_write_optional(out_written, 0) }
    {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let mut fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let src_scope = ();
    let Some(buf) = (unsafe { ffi_slice(src as *const u8, src_max, &src_scope) }) else {
        return STATUS_INVALID;
    };
    match fs.mutate(|fs| fs.write_at_no_hole(node_id, offset, buf)) {
        Ok(n) => {
            if !unsafe { ffi_write_optional(out_written, n as usize) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_write_in_place(
    desc: *const DuetFsDevice,
    node_id: u32,
    offset: u32,
    src: *const c_void,
    src_max: usize,
    out_written: *mut usize,
) -> c_uint {
    // Never extends the file, so no hole fill: bounded by FFI_MAX_IO_BYTES.
    if (src.is_null() && src_max != 0) || src_max > FFI_MAX_IO_BYTES {
        return STATUS_INVALID;
    }
    if !ffi_output_ranges_disjoint(&[ffi_range(desc, 1), ffi_optional_range(out_written, 1)])
        || (!out_written.is_null() && ffi_ranges_overlap(src as *const u8, src_max, out_written, 1) != Some(false))
        || !unsafe { ffi_write_optional(out_written, 0) }
    {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let mut fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let src_scope = ();
    let Some(buf) = (unsafe { ffi_slice(src as *const u8, src_max, &src_scope) }) else {
        return STATUS_INVALID;
    };
    match fs.mutate(|fs| fs.write_in_place(node_id, offset, buf)) {
        Ok(n) => {
            if !unsafe { ffi_write_optional(out_written, n as usize) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_create_path(
    desc: *const DuetFsDevice,
    path: *const c_uchar,
    path_max: usize,
    kind: u32,
    out_node_id: *mut u32,
) -> c_uint {
    unsafe { create_path_inner(desc, path, path_max, kind, None, out_node_id) }
}

/// `duetfs_create_path` whose new node carries `mode` (`0..=0o7777`) from the
/// start (owner decision 2026-12-13: DuetFS stores POSIX modes). Mode bits
/// outside 0o7777 are kStatusInvalid.
///
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_create_path_mode(
    desc: *const DuetFsDevice,
    path: *const c_uchar,
    path_max: usize,
    kind: u32,
    mode: u32,
    out_node_id: *mut u32,
) -> c_uint {
    unsafe { create_path_inner(desc, path, path_max, kind, Some(mode), out_node_id) }
}

/// Shared body of `duetfs_create_path` / `duetfs_create_path_mode`.
///
/// # Safety
/// As `duetfs_create_path`.
unsafe fn create_path_inner(
    desc: *const DuetFsDevice,
    path: *const c_uchar,
    path_max: usize,
    kind: u32,
    mode: Option<u32>,
    out_node_id: *mut u32,
) -> c_uint {
    if !ffi_output_ranges_disjoint(&[ffi_range(desc, 1), ffi_optional_range(out_node_id, 1)])
        || (!out_node_id.is_null() && ffi_ranges_overlap(path, path_max, out_node_id, 1) != Some(false))
    {
        return STATUS_INVALID;
    }
    if !unsafe { ffi_write_optional(out_node_id, 0) } {
        return STATUS_INVALID;
    }
    if kind != NODE_KIND_FILE && kind != NODE_KIND_DIR {
        return STATUS_INVALID;
    }
    if matches!(mode, Some(m) if m & !NODE_MODE_PERM_MASK != 0) {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let path_scope = ();
    let Some(path_bytes) = (unsafe { cstr_to_slice(path, path_max, &path_scope) }) else {
        return STATUS_INVALID;
    };
    let Some((parent_path, name)) = split_parent_and_name(path_bytes) else {
        return STATUS_INVALID;
    };
    let mut fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let parent = match fs.lookup_path(parent_path) {
        Ok(r) => r,
        Err(e) => return err_to_status(e),
    };
    let res = match mode {
        Some(m) => fs.mutate(|fs| fs.create_with_mode(parent.node_id, name, kind, m)),
        None if kind == NODE_KIND_FILE => fs.mutate(|fs| fs.create_file(parent.node_id, name)),
        None => fs.mutate(|fs| fs.create_dir(parent.node_id, name)),
    };
    match res {
        Ok(id) => {
            if !unsafe { ffi_write_optional(out_node_id, id) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// Permission bits (`0..=0o7777`) of `node_id`: the stored mode, or the
/// kind's default (0644 file, 0755 directory, 0777 symlink) on a node that
/// never had one stored. kStatusNotFound for an unused node.
///
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_node_mode(desc: *const DuetFsDevice, node_id: u32, out_mode: *mut u32) -> c_uint {
    if out_mode.is_null()
        || !ffi_output_ranges_disjoint(&[ffi_range(desc, 1), ffi_optional_range(out_mode, 1)])
        || !unsafe { ffi_write_optional(out_mode, 0) }
    {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    match fs.node_mode(node_id) {
        Ok(mode) => {
            if !unsafe { ffi_write_optional(out_mode, mode) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// chmod by node id (fchmod): store `mode` (`0..=0o7777`) on a file or
/// directory. kStatusReadOnly on a read-only device, kStatusNotFound for an
/// unused node, kStatusInvalid for a symlink or bits outside 0o7777.
///
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_set_mode(desc: *const DuetFsDevice, node_id: u32, mode: u32) -> c_uint {
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let mut fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    match fs.mutate(|fs| fs.set_mode(node_id, mode)) {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

/// chmod by path: resolve `path` following every symlink (POSIX chmod), then
/// store `mode` as `duetfs_set_mode` does. Resolve and store are one call
/// under the metadata lock, so the name cannot move to another node between.
///
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_set_mode_path(
    desc: *const DuetFsDevice,
    path: *const c_uchar,
    path_max: usize,
    mode: u32,
) -> c_uint {
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let path_scope = ();
    let Some(path_bytes) = (unsafe { cstr_to_slice(path, path_max, &path_scope) }) else {
        return STATUS_INVALID;
    };
    let mut fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let target = match fs.lookup_path_follow(path_bytes) {
        Ok(r) => r,
        Err(e) => return err_to_status(e),
    };
    match fs.mutate(|fs| fs.set_mode(target.node_id, mode)) {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

/// Masked chmod by path: resolve `path` with no symlink followed, then store
/// `(mode & !clear_bits) | set_bits` in one read-modify-write under the same
/// session, so the name cannot move between resolve and store. Only bits in
/// `0o777` may be named (setuid / setgid / sticky are `STATUS_INVALID`).
///
/// The caller (SYS_FILE_SET_MODE) has already expanded symlinks inside its
/// own root, so `path` must be symlink-free: any symlink component,
/// intermediate or final, is `STATUS_SYMLINK_LOOP` and nothing is stored.
/// Following one here would resolve it from the volume root and could leave
/// the caller's root.
///
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_update_mode_path(
    desc: *const DuetFsDevice,
    path: *const c_uchar,
    path_max: usize,
    clear_bits: u32,
    set_bits: u32,
) -> c_uint {
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let path_scope = ();
    let Some(path_bytes) = (unsafe { cstr_to_slice(path, path_max, &path_scope) }) else {
        return STATUS_INVALID;
    };
    let mut fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let target = match fs.lookup_path_no_symlinks(path_bytes) {
        Ok(r) => r,
        Err(e) => return err_to_status(e),
    };
    match fs.mutate(|fs| fs.update_mode(target.node_id, clear_bits, set_bits)) {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_unlink_path(
    desc: *const DuetFsDevice,
    path: *const c_uchar,
    path_max: usize,
) -> c_uint {
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let path_scope = ();
    let Some(path_bytes) = (unsafe { cstr_to_slice(path, path_max, &path_scope) }) else {
        return STATUS_INVALID;
    };
    let Some((parent_path, name)) = split_parent_and_name(path_bytes) else {
        return STATUS_INVALID;
    };
    let mut fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let parent = match fs.lookup_path(parent_path) {
        Ok(r) => r,
        Err(e) => return err_to_status(e),
    };
    match fs.mutate(|fs| fs.unlink(parent.node_id, name)) {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

/// Hard-link count of `node_id` (0 for an unused node). Lets the kernel
/// tell the unlink of a node's last name (the id becomes reusable) from the
/// unlink of one of several hard links.
///
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_node_link_count(
    desc: *const DuetFsDevice,
    node_id: u32,
    out_link_count: *mut u32,
) -> c_uint {
    if out_link_count.is_null()
        || !ffi_output_ranges_disjoint(&[ffi_range(desc, 1), ffi_optional_range(out_link_count, 1)])
        || !unsafe { ffi_write_optional(out_link_count, 0) }
    {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    match fs.read_node(node_id) {
        Ok(node) => {
            let count = if node.kind == NODE_KIND_UNUSED {
                0
            } else {
                node.link_count
            };
            if !unsafe { ffi_write_optional(out_link_count, count) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// Logical size in bytes of `node_id` (`STATUS_NOT_FOUND` for an unused node).
/// Lets callers check live EOF without walking a path (including after
/// another handle shrinks or grows the file).
///
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_node_size(desc: *const DuetFsDevice, node_id: u32, out_size_bytes: *mut u32) -> c_uint {
    if out_size_bytes.is_null()
        || !ffi_output_ranges_disjoint(&[ffi_range(desc, 1), ffi_optional_range(out_size_bytes, 1)])
        || !unsafe { ffi_write_optional(out_size_bytes, 0) }
    {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    match fs.read_node(node_id) {
        Ok(node) => {
            if node.kind == NODE_KIND_UNUSED {
                return STATUS_NOT_FOUND;
            }
            if !unsafe { ffi_write_optional(out_size_bytes, node.size_bytes) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_truncate(desc: *const DuetFsDevice, node_id: u32, new_size: u32) -> c_uint {
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let mut fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    match fs.mutate(|fs| fs.truncate(node_id, new_size)) {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetFsFsckReport {
    pub leaked_blocks: u32,
    pub missing_blocks: u32,
    pub orphan_nodes: u32,
    pub bad_extents: u32,
    pub repaired: u32,
    pub sb_crc_mismatch: u32,
    pub block_crc_mismatch: u32,
    pub link_count_mismatch: u32,
}

const _: () = {
    assert!(size_of::<DuetFsDevice>() == 64);
    assert!(align_of::<DuetFsDevice>() == 8);
    assert!(size_of::<DuetFsLookupResult>() == 20);
    assert!(align_of::<DuetFsLookupResult>() == 4);
    assert!(size_of::<DuetFsDirEntry>() == 80);
    assert!(align_of::<DuetFsDirEntry>() == 4);
    assert!(size_of::<DuetFsFsckReport>() == 32);
    assert!(align_of::<DuetFsFsckReport>() == 4);
};

/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_fsck(desc: *const DuetFsDevice, repair: u32, out: *mut DuetFsFsckReport) -> c_uint {
    if !ffi_output_ranges_disjoint(&[ffi_range(desc, 1), ffi_optional_range(out, 1)])
        || !unsafe { ffi_write_optional(out, DuetFsFsckReport::default()) }
    {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev_raw(desc) }) else {
        return STATUS_INVALID;
    };
    let mut fs = match Fs::open_for_fsck(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    match fs.fsck(repair != 0) {
        Ok(r) => {
            let report = DuetFsFsckReport {
                leaked_blocks: r.leaked_blocks,
                missing_blocks: r.missing_blocks,
                orphan_nodes: r.orphan_nodes,
                bad_extents: r.bad_extents,
                repaired: r.repaired,
                sb_crc_mismatch: r.sb_crc_mismatch,
                block_crc_mismatch: r.block_crc_mismatch,
                link_count_mismatch: r.link_count_mismatch,
            };
            if !unsafe { ffi_write_optional(out, report) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// Create a symbolic link at `path` pointing at `target`. Both
/// strings are NUL-terminated kernel buffers.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_create_symlink(
    desc: *const DuetFsDevice,
    path: *const c_uchar,
    path_max: usize,
    target: *const c_uchar,
    target_max: usize,
    out_node_id: *mut u32,
) -> c_uint {
    if !ffi_output_ranges_disjoint(&[ffi_range(desc, 1), ffi_optional_range(out_node_id, 1)])
        || (!out_node_id.is_null()
            && (ffi_ranges_overlap(path, path_max, out_node_id, 1) != Some(false)
                || ffi_ranges_overlap(target, target_max, out_node_id, 1) != Some(false)))
    {
        return STATUS_INVALID;
    }
    if !unsafe { ffi_write_optional(out_node_id, 0) } {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let path_scope = ();
    let Some(path_bytes) = (unsafe { cstr_to_slice(path, path_max, &path_scope) }) else {
        return STATUS_INVALID;
    };
    let target_scope = ();
    let Some(target_bytes) = (unsafe { cstr_to_slice(target, target_max, &target_scope) }) else {
        return STATUS_INVALID;
    };
    let Some((parent_path, name)) = split_parent_and_name(path_bytes) else {
        return STATUS_INVALID;
    };
    let mut fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let parent = match fs.lookup_path(parent_path) {
        Ok(r) => r,
        Err(e) => return err_to_status(e),
    };
    match fs.mutate(|fs| fs.create_symlink(parent.node_id, name, target_bytes)) {
        Ok(id) => {
            if !unsafe { ffi_write_optional(out_node_id, id) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// Read a symlink's target into `dst`. Returns kStatusOk + bytes
/// copied via `*out_copied`. Same shape as duetfs_read_file but
/// requires the node to be a symlink.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_readlink(
    desc: *const DuetFsDevice,
    node_id: u32,
    dst: *mut c_void,
    dst_max: usize,
    out_copied: *mut usize,
) -> c_uint {
    if dst.is_null() || dst_max == 0 {
        return STATUS_INVALID;
    }
    let bounded_dst_max = core::cmp::min(dst_max, SYMLINK_TARGET_MAX as usize);
    if !ffi_output_ranges_disjoint(&[
        ffi_range(desc, 1),
        ffi_range(dst as *const u8, bounded_dst_max),
        ffi_optional_range(out_copied, 1),
    ]) || !unsafe { ffi_write_optional(out_copied, 0) }
    {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let mut dst_scope = ();
    let Some(buf) = (unsafe { ffi_output_bytes(dst as *mut u8, bounded_dst_max, &mut dst_scope) }) else {
        return STATUS_INVALID;
    };
    match fs.readlink(node_id, buf) {
        Ok(n) => {
            if !unsafe { ffi_write_optional(out_copied, n as usize) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// Create a hard link at `new_path` pointing at the same inode as
/// `existing_path`. Stores an independent dirent name in the target
/// directory without mutating the inode's `name` field.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_link(
    desc: *const DuetFsDevice,
    existing_path: *const c_uchar,
    existing_max: usize,
    new_path: *const c_uchar,
    new_max: usize,
) -> c_uint {
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let existing_path_scope = ();
    let Some(existing_bytes) = (unsafe { cstr_to_slice(existing_path, existing_max, &existing_path_scope) }) else {
        return STATUS_INVALID;
    };
    let new_path_scope = ();
    let Some(new_bytes) = (unsafe { cstr_to_slice(new_path, new_max, &new_path_scope) }) else {
        return STATUS_INVALID;
    };
    let Some((parent_path, name)) = split_parent_and_name(new_bytes) else {
        return STATUS_INVALID;
    };
    let mut fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let target = match fs.lookup_path(existing_bytes) {
        Ok(r) => r,
        Err(e) => return err_to_status(e),
    };
    let parent = match fs.lookup_path(parent_path) {
        Ok(r) => r,
        Err(e) => return err_to_status(e),
    };
    match fs.mutate(|fs| fs.link(target.node_id, parent.node_id, name)) {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

/// Rename / move `old_path` to `new_path` (same-dir or cross-dir).
/// Updates only the moved dirent without mutating sibling hard links' names.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_rename(
    desc: *const DuetFsDevice,
    old_path: *const c_uchar,
    old_max: usize,
    new_path: *const c_uchar,
    new_max: usize,
) -> c_uint {
    unsafe { rename_paths(desc, old_path, old_max, new_path, new_max, false) }
}

/// Linux `RENAME_NOREPLACE`: as `duetfs_rename`, but an existing
/// `new_path` (even `old_path` itself) fails with `STATUS_NAME_EXISTS`
/// and nothing changes. Check and move are one call under the metadata
/// lock, so no other DuetFS call can create `new_path` in between.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_rename_noreplace(
    desc: *const DuetFsDevice,
    old_path: *const c_uchar,
    old_max: usize,
    new_path: *const c_uchar,
    new_max: usize,
) -> c_uint {
    unsafe { rename_paths(desc, old_path, old_max, new_path, new_max, true) }
}

// SAFETY: same contract as `duetfs_rename`.
unsafe fn rename_paths(
    desc: *const DuetFsDevice,
    old_path: *const c_uchar,
    old_max: usize,
    new_path: *const c_uchar,
    new_max: usize,
    noreplace: bool,
) -> c_uint {
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let old_path_scope = ();
    let Some(old_bytes) = (unsafe { cstr_to_slice(old_path, old_max, &old_path_scope) }) else {
        return STATUS_INVALID;
    };
    let new_path_scope = ();
    let Some(new_bytes) = (unsafe { cstr_to_slice(new_path, new_max, &new_path_scope) }) else {
        return STATUS_INVALID;
    };
    let Some((old_parent_path, old_name)) = split_parent_and_name(old_bytes) else {
        return STATUS_INVALID;
    };
    let Some((new_parent_path, new_name)) = split_parent_and_name(new_bytes) else {
        return STATUS_INVALID;
    };
    let mut fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let old_parent = match fs.lookup_path(old_parent_path) {
        Ok(r) => r,
        Err(e) => return err_to_status(e),
    };
    let new_parent = match fs.lookup_path(new_parent_path) {
        Ok(r) => r,
        Err(e) => return err_to_status(e),
    };
    let res = if noreplace {
        fs.mutate(|fs| fs.rename_noreplace(old_parent.node_id, old_name, new_parent.node_id, new_name))
    } else {
        fs.mutate(|fs| fs.rename(old_parent.node_id, old_name, new_parent.node_id, new_name))
    };
    match res {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

// Constants kept linked so the header's enums stay greppable.
#[no_mangle]
pub static DUETFS_KIND_UNUSED: u32 = NODE_KIND_UNUSED;
#[no_mangle]
pub static DUETFS_KIND_FILE: u32 = NODE_KIND_FILE;
#[no_mangle]
pub static DUETFS_KIND_DIR: u32 = NODE_KIND_DIR;
#[no_mangle]
pub static DUETFS_ROOT_NODE_ID: u32 = ROOT_NODE_ID;

// ----------------------------------------------------------------
// Journal FFI — diagnostic + self-test helpers.
// ----------------------------------------------------------------

/// Read a raw block at `lba` into `dst`. Bypasses the FS — useful
/// for the journal self-test which inspects on-disk state directly.
/// Returns kStatusOk on success.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_block_read(desc: *const DuetFsDevice, lba: u32, dst: *mut u8) -> c_uint {
    if !ffi_output_ranges_disjoint(&[ffi_range(desc, 1), ffi_range(dst, BLOCK_SIZE)]) {
        return STATUS_INVALID;
    }
    let Some(dev) = (unsafe { make_dev_raw(desc) }) else {
        return STATUS_INVALID;
    };
    if lba >= dev.block_count() {
        return STATUS_INVALID;
    }
    let mut dst_scope = ();
    let Some(buf) = (unsafe { ffi_output_bytes(dst, BLOCK_SIZE, &mut dst_scope) }) else {
        return STATUS_INVALID;
    };
    match dev.read_block(lba, buf) {
        Ok(()) => STATUS_OK,
        Err(_) => STATUS_IO,
    }
}

/// Apply a single (target_lba, payload) write through the journal.
/// Atomic against torn writes — either the new payload reaches the
/// target or the FS is left exactly as it was. `payload` MUST point
/// at a kernel-space buffer of at least kBlockSize bytes.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_journal_apply(
    desc: *const DuetFsDevice,
    target_lba: u32,
    payload: *const u8,
) -> c_uint {
    let Some(mut dev) = (unsafe { make_dev_raw(desc) }) else {
        return STATUS_INVALID;
    };
    let payload_scope = ();
    let Some(buf) = (unsafe { ffi_slice(payload, BLOCK_SIZE, &payload_scope) }) else {
        return STATUS_INVALID;
    };
    // The journal + snapshot exclusion ranges move with the CRC
    // table, so take them from the fully validated superblock layout.
    let layout = match read_validated_superblock(&dev) {
        Ok((_, layout)) => layout,
        Err(e) => return err_to_status(e),
    };
    // txn_id of 1 is fine for the standalone helper — Fs::open's
    // replay path doesn't depend on monotonicity (it only reads the
    // descriptor's `state`).
    match journal::apply(&mut dev, &layout, 1, &[(target_lba, buf)]) {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

/// Test-only: stage a single (target_lba, payload) write through
/// the journal AND mark it COMMITTED, but skip the apply step.
/// Simulates a torn write between "journal fsync'd" and "apply
/// finished" — the next call to a function that opens the FS
/// (probe / lookup / mkfs aren't probe-only — only FFIs that go
/// through Fs::open) will replay it. Used exclusively by the boot
/// self-test in kernel/fs/duetfs.cpp.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_journal_inject_for_test(
    desc: *const DuetFsDevice,
    target_lba: u32,
    payload: *const u8,
) -> c_uint {
    let Some(mut dev) = (unsafe { make_dev_raw(desc) }) else {
        return STATUS_INVALID;
    };
    let payload_scope = ();
    let Some(buf) = (unsafe { ffi_slice(payload, BLOCK_SIZE, &payload_scope) }) else {
        return STATUS_INVALID;
    };
    let layout = match read_validated_superblock(&dev) {
        Ok((_, layout)) => layout,
        Err(e) => return err_to_status(e),
    };
    match journal::inject_committed_for_test(&mut dev, &layout, 1, &[(target_lba, buf)]) {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

/// Read the journal descriptor's `state` field. 0 = empty, 1 =
/// committed (replay pending). Other values reflect a corrupt
/// descriptor and are reported verbatim. Diagnostic — never fails
/// the FS-open path (Fs::open replays first), so a clean mount
/// always reports state == 0.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_journal_state(desc: *const DuetFsDevice) -> c_uint {
    let Some(mut dev) = (unsafe { make_dev_raw(desc) }) else {
        return c_uint::MAX;
    };
    let layout = match read_validated_superblock(&dev) {
        Ok((_, layout)) => layout,
        Err(_) => return c_uint::MAX,
    };
    match journal::peek_descriptor(&mut dev, layout.journal_lba) {
        Ok(d) => d.state,
        Err(_) => c_uint::MAX,
    }
}

// ----------------------------------------------------------------
// Crypto FFI — v6. AES-256-XTS block primitives + Argon2id KDF.
// Designed so the kernel C++ side composes them into an
// "encrypted Device" wrapper: it holds the derived 64-byte key in
// kernel memory, intercepts every read/write callback, and calls
// duetfs_xts_encrypt_block / duetfs_xts_decrypt_block on the
// payload before forwarding to the underlying storage.
// ----------------------------------------------------------------

/// Argon2id KDF. Derives a 64-byte XTS key from a password + salt
/// and (m_cost_kib, t_cost, p_cost). Returns kStatusOk on success
/// or kStatusInvalid for parameter / null-pointer / output-size
/// problems.
///
/// `out_key` MUST point at a 64-byte buffer. The first 32 bytes
/// become the AES-256-XTS data-cipher key; the remaining 32 bytes
/// the tweak-cipher key. Both are randomly distinguishable from
/// each other by the KDF — Argon2id's output stream is uniform.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_kdf_argon2id(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    out_key: *mut u8,
) -> c_uint {
    if password_len == 0
        || password_len > crypto::ARGON2_MAX_PASSWORD_BYTES
        || salt_len == 0
        || salt_len > crypto::ARGON2_MAX_SALT_BYTES
        || !crypto::argon2id_params_valid(m_cost_kib, t_cost, p_cost)
    {
        return STATUS_INVALID;
    }
    let Some(password_overlap) = ffi_ranges_overlap(password, password_len, out_key, crypto::XTS_KEY_BYTES) else {
        return STATUS_INVALID;
    };
    let Some(salt_overlap) = ffi_ranges_overlap(salt, salt_len, out_key, crypto::XTS_KEY_BYTES) else {
        return STATUS_INVALID;
    };
    if password_overlap || salt_overlap {
        return STATUS_INVALID;
    }
    let password_scope = ();
    let Some(pw) = (unsafe { ffi_slice(password, password_len, &password_scope) }) else {
        return STATUS_INVALID;
    };
    let salt_scope = ();
    let Some(s) = (unsafe { ffi_slice(salt, salt_len, &salt_scope) }) else {
        return STATUS_INVALID;
    };
    let mut key = [0u8; crypto::XTS_KEY_BYTES];
    if !crypto::argon2id_kdf(pw, s, m_cost_kib, t_cost, p_cost, &mut key) {
        return STATUS_INVALID;
    }
    let mut output_scope = ();
    let Some(dst) = (unsafe { ffi_output_bytes(out_key, crypto::XTS_KEY_BYTES, &mut output_scope) }) else {
        return STATUS_INVALID;
    };
    dst.copy_from_slice(&key);
    STATUS_OK
}

/// Encrypt a 4096-byte block in place using AES-256-XTS. `key`
/// points at a 64-byte key (data || tweak). `sector` is the LBA —
/// the XTS tweak is derived from it so the same plaintext at
/// different LBAs produces different ciphertext.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_xts_encrypt_block(key: *const u8, sector: u64, buf: *mut u8) -> c_uint {
    let Some(overlap) = ffi_ranges_overlap(key, crypto::XTS_KEY_BYTES, buf, crypto::SECTOR_BYTES) else {
        return STATUS_INVALID;
    };
    if overlap {
        return STATUS_INVALID;
    }
    let mut k = [0u8; crypto::XTS_KEY_BYTES];
    let key_scope = ();
    let Some(raw_key) = (unsafe { ffi_slice(key, crypto::XTS_KEY_BYTES, &key_scope) }) else {
        return STATUS_INVALID;
    };
    k.copy_from_slice(raw_key);
    let mut payload_scope = ();
    let Some(payload) = (unsafe { ffi_inout_slice_mut(buf, crypto::SECTOR_BYTES, &mut payload_scope) }) else {
        return STATUS_INVALID;
    };
    crypto::xts_encrypt_in_place(&k, sector, payload);
    STATUS_OK
}

/// Decrypt a 4096-byte block in place. Inverse of
/// `duetfs_xts_encrypt_block`.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_xts_decrypt_block(key: *const u8, sector: u64, buf: *mut u8) -> c_uint {
    let Some(overlap) = ffi_ranges_overlap(key, crypto::XTS_KEY_BYTES, buf, crypto::SECTOR_BYTES) else {
        return STATUS_INVALID;
    };
    if overlap {
        return STATUS_INVALID;
    }
    let mut k = [0u8; crypto::XTS_KEY_BYTES];
    let key_scope = ();
    let Some(raw_key) = (unsafe { ffi_slice(key, crypto::XTS_KEY_BYTES, &key_scope) }) else {
        return STATUS_INVALID;
    };
    k.copy_from_slice(raw_key);
    let mut payload_scope = ();
    let Some(payload) = (unsafe { ffi_inout_slice_mut(buf, crypto::SECTOR_BYTES, &mut payload_scope) }) else {
        return STATUS_INVALID;
    };
    crypto::xts_decrypt_in_place(&k, sector, payload);
    STATUS_OK
}

/// Format an encrypted volume. `dev` MUST already wrap the underlying
/// storage in the C++ AES-XTS encrypt/decrypt callbacks (the kernel
/// builds that wrapper after deriving the key with
/// duetfs_kdf_argon2id). `salt` (16 bytes) and the (m_cost_kib,
/// t_cost, p_cost) triple get persisted in the SB so a future
/// mounter can re-derive the key from the same password.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_mkfs_encrypted(
    desc: *const DuetFsDevice,
    salt: *const u8,
    salt_len: usize,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> c_uint {
    if salt_len != SALT_BYTES || !crypto::argon2id_params_valid(m_cost_kib, t_cost, p_cost) {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev_raw(desc) }) else {
        return STATUS_INVALID;
    };
    let mut salt_arr = [0u8; SALT_BYTES];
    let salt_scope = ();
    let Some(raw) = (unsafe { ffi_slice(salt, SALT_BYTES, &salt_scope) }) else {
        return STATUS_INVALID;
    };
    salt_arr.copy_from_slice(raw);
    match mkfs::format_encrypted(&mut dev, &salt_arr, m_cost_kib, t_cost, p_cost) {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

// ----------------------------------------------------------------
// LZ4 compression FFI — v7. Block-format primitives that operate on
// kernel-staged buffers. The on-disk shape is the standard
// "size-prefixed LZ4 frame" — a u32-le uncompressed-length header
// followed by the LZ4 bytes — so external tooling decompresses the
// raw payload as-is.
// ----------------------------------------------------------------

/// Compress `src_len` bytes from `src` into `dst`. The output is a
/// size-prefixed LZ4 frame (u32-le uncompressed length header +
/// LZ4 bytes). On success writes the byte count to `*out_len` and
/// returns kStatusOk; on dst-too-small returns kStatusInvalid (caller
/// queried the worst-case bound from `duetfs_lz4_compress_bound`).
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_lz4_compress(
    src: *const u8,
    src_len: usize,
    dst: *mut u8,
    dst_max: usize,
    out_len: *mut usize,
) -> c_uint {
    if !ffi_optional_range_valid(out_len, 1) {
        return STATUS_INVALID;
    }
    let dst_extent = core::cmp::min(dst_max, compress::compress_bound(src_len));
    if !out_len.is_null()
        && (ffi_ranges_overlap(src, src_len, out_len as *const u8, size_of::<usize>()) != Some(false)
            || ffi_ranges_overlap(dst, dst_extent, out_len as *const u8, size_of::<usize>()) != Some(false))
    {
        return STATUS_INVALID;
    }
    if !unsafe { ffi_write_optional(out_len, 0) } {
        return STATUS_INVALID;
    }
    let Some(overlap) = ffi_ranges_overlap(src, src_len, dst, dst_extent) else {
        return STATUS_INVALID;
    };
    if overlap || src_len == 0 || src_len > compress::MAX_INPUT_BYTES {
        return STATUS_INVALID;
    }
    let source_scope = ();
    let Some(s) = (unsafe { ffi_slice(src, src_len, &source_scope) }) else {
        return STATUS_INVALID;
    };
    let mut destination_scope = ();
    let Some(d) = (unsafe { ffi_output_bytes(dst, dst_extent, &mut destination_scope) }) else {
        return STATUS_INVALID;
    };
    let n = compress::compress_prepend_size(s, d);
    if n == 0 && src_len != 0 {
        return STATUS_INVALID;
    }
    if !unsafe { ffi_write_optional(out_len, n) } {
        return STATUS_INVALID;
    }
    STATUS_OK
}

/// Decompress a size-prefixed LZ4 frame from `src` into `dst`. On
/// success writes the byte count to `*out_len` and returns
/// kStatusOk; on any error (truncated input, bad header, dst short)
/// returns kStatusInvalid.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_lz4_decompress(
    src: *const u8,
    src_len: usize,
    dst: *mut u8,
    dst_max: usize,
    out_len: *mut usize,
) -> c_uint {
    if !ffi_optional_range_valid(out_len, 1) {
        return STATUS_INVALID;
    }
    let max_frame_bytes = compress::compress_bound(compress::MAX_INPUT_BYTES);
    if src_len < 4 || src_len > max_frame_bytes {
        return STATUS_INVALID;
    }
    let bounded_dst_extent = core::cmp::min(dst_max, compress::MAX_INPUT_BYTES);
    if !out_len.is_null()
        && (ffi_ranges_overlap(src, src_len, out_len as *const u8, size_of::<usize>()) != Some(false)
            || ffi_ranges_overlap(dst, bounded_dst_extent, out_len as *const u8, size_of::<usize>()) != Some(false))
    {
        return STATUS_INVALID;
    }
    if !unsafe { ffi_write_optional(out_len, 0) } {
        return STATUS_INVALID;
    }
    let source_scope = ();
    let Some(s) = (unsafe { ffi_slice(src, src_len, &source_scope) }) else {
        return STATUS_INVALID;
    };
    let expected = u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize;
    if expected == 0 || expected > compress::MAX_INPUT_BYTES || expected > dst_max {
        return STATUS_INVALID;
    }
    let Some(overlap) = ffi_ranges_overlap(src, src_len, dst, expected) else {
        return STATUS_INVALID;
    };
    if overlap {
        return STATUS_INVALID;
    }
    let mut destination_scope = ();
    let Some(d) = (unsafe { ffi_output_bytes(dst, expected, &mut destination_scope) }) else {
        return STATUS_INVALID;
    };
    let n = compress::decompress_size_prepended(s, d);
    if n == 0 {
        return STATUS_INVALID;
    }
    if !unsafe { ffi_write_optional(out_len, n) } {
        return STATUS_INVALID;
    }
    STATUS_OK
}

/// Worst-case output size for `duetfs_lz4_compress` on an input of
/// `n` bytes — caller sizes the dst buffer to this. Includes the
/// 4-byte size header. Cheap (no I/O).
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_lz4_compress_bound(n: usize) -> usize {
    compress::compress_bound(n)
}

// ----------------------------------------------------------------
// Snapshot FFI — v7. Single-slot save / restore + CoW pinning. The
// pinning is applied transparently inside Fs::alloc_run; FFI only
// surfaces create / restore / status to the C++ side.
// ----------------------------------------------------------------

/// Take a snapshot of the live FS metadata. Persists SB + bitmap +
/// CRC table + node table into the snapshot slot. After this call
/// every block the live allocator considers in-use is pinned —
/// alloc_run treats it as unavailable until snapshot_restore.
///
/// `ts_ns` is opaque to the FS — typically the kernel monotonic
/// clock at snapshot time. Stored verbatim in the SB so the C++
/// side can render "snapshot taken N seconds ago".
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_snapshot_create(desc: *const DuetFsDevice, ts_ns: u64) -> c_uint {
    let Some(mut dev) = (unsafe { make_dev_raw(desc) }) else {
        return STATUS_INVALID;
    };
    match snapshot::create(&mut dev, ts_ns) {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

/// Restore the snapshot slot back to the live metadata. The FS
/// returns to exactly the state captured by the most recent
/// `duetfs_snapshot_create`. Idempotent — restoring an already-
/// restored snapshot is a no-op re-apply.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_snapshot_restore(desc: *const DuetFsDevice) -> c_uint {
    let Some(mut dev) = (unsafe { make_dev_raw(desc) }) else {
        return STATUS_INVALID;
    };
    match snapshot::restore(&mut dev) {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

// ----------------------------------------------------------------
// xattr FFI — v8. Per-node extended attributes. Path-addressed; the
// kernel C++ side sees the same FFI shape as setxattr(2) / getxattr
// / listxattr / removexattr.
// ----------------------------------------------------------------

/// Set / replace `name`'s value on the node at `path`. Allocates
/// the per-node xattr block on first set; rewrites in place after.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_xattr_set(
    desc: *const DuetFsDevice,
    path: *const c_uchar,
    path_max: usize,
    name: *const c_uchar,
    name_len: usize,
    value: *const u8,
    value_len: usize,
) -> c_uint {
    if name_len == 0 || name_len > XATTR_NAME_MAX || value_len > XATTR_VALUE_MAX {
        return STATUS_INVALID;
    }
    if value.is_null() && value_len != 0 {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let path_scope = ();
    let Some(path_bytes) = (unsafe { cstr_to_slice(path, path_max, &path_scope) }) else {
        return STATUS_INVALID;
    };
    let mut fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let target = match fs.lookup_path(path_bytes) {
        Ok(r) => r,
        Err(e) => return err_to_status(e),
    };
    let name_scope = ();
    let Some(name_bytes) = (unsafe { ffi_slice(name, name_len, &name_scope) }) else {
        return STATUS_INVALID;
    };
    let value_scope = ();
    let Some(value_bytes) = (unsafe { ffi_slice(value, value_len, &value_scope) }) else {
        return STATUS_INVALID;
    };
    match fs.mutate(|fs| fs.xattr_set(target.node_id, name_bytes, value_bytes)) {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

/// Read `name`'s value on the node at `path` into `dst`. Writes the
/// full value length (which may exceed `dst_max`) to `*out_len`.
/// Caller treats `*out_len > dst_max` as "buffer too small".
/// Returns kStatusOk on hit, kStatusNotFound on no such xattr.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_xattr_get(
    desc: *const DuetFsDevice,
    path: *const c_uchar,
    path_max: usize,
    name: *const c_uchar,
    name_len: usize,
    dst: *mut u8,
    dst_max: usize,
    out_len: *mut usize,
) -> c_uint {
    if name_len == 0 || name_len > XATTR_NAME_MAX {
        return STATUS_INVALID;
    }
    let dst_extent = core::cmp::min(dst_max, XATTR_VALUE_MAX);
    if !ffi_output_ranges_disjoint(&[
        ffi_range(desc, 1),
        ffi_range(dst, dst_extent),
        ffi_optional_range(out_len, 1),
    ]) || ffi_ranges_overlap(path, path_max, dst, dst_extent) != Some(false)
        || ffi_ranges_overlap(name, name_len, dst, dst_extent) != Some(false)
        || (!out_len.is_null()
            && (ffi_ranges_overlap(path, path_max, out_len, 1) != Some(false)
                || ffi_ranges_overlap(name, name_len, out_len, 1) != Some(false)))
        || !unsafe { ffi_write_optional(out_len, 0) }
    {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let path_scope = ();
    let Some(path_bytes) = (unsafe { cstr_to_slice(path, path_max, &path_scope) }) else {
        return STATUS_INVALID;
    };
    let fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let target = match fs.lookup_path(path_bytes) {
        Ok(r) => r,
        Err(e) => return err_to_status(e),
    };
    let name_scope = ();
    let Some(name_bytes) = (unsafe { ffi_slice(name, name_len, &name_scope) }) else {
        return STATUS_INVALID;
    };
    // dst can be empty for a probe call ("how big is the buffer I need?").
    let mut dst_scope = ();
    let Some(dst_slice) = (unsafe { ffi_output_bytes(dst, dst_extent, &mut dst_scope) }) else {
        return STATUS_INVALID;
    };
    match fs.xattr_get(target.node_id, name_bytes, dst_slice) {
        Ok(n) => {
            if !unsafe { ffi_write_optional(out_len, n) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// List xattr names on the node at `path` as a NUL-separated stream
/// in `dst`. Writes the total bytes-needed to `*out_len`. Caller
/// treats `*out_len > dst_max` as "buffer too small".
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_xattr_list(
    desc: *const DuetFsDevice,
    path: *const c_uchar,
    path_max: usize,
    dst: *mut u8,
    dst_max: usize,
    out_len: *mut usize,
) -> c_uint {
    let dst_extent = core::cmp::min(dst_max, BLOCK_SIZE);
    if !ffi_output_ranges_disjoint(&[
        ffi_range(desc, 1),
        ffi_range(dst, dst_extent),
        ffi_optional_range(out_len, 1),
    ]) || ffi_ranges_overlap(path, path_max, dst, dst_extent) != Some(false)
        || (!out_len.is_null() && ffi_ranges_overlap(path, path_max, out_len, 1) != Some(false))
        || !unsafe { ffi_write_optional(out_len, 0) }
    {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let path_scope = ();
    let Some(path_bytes) = (unsafe { cstr_to_slice(path, path_max, &path_scope) }) else {
        return STATUS_INVALID;
    };
    let fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let target = match fs.lookup_path(path_bytes) {
        Ok(r) => r,
        Err(e) => return err_to_status(e),
    };
    let mut dst_scope = ();
    let Some(dst_slice) = (unsafe { ffi_output_bytes(dst, dst_extent, &mut dst_scope) }) else {
        return STATUS_INVALID;
    };
    match fs.xattr_list(target.node_id, dst_slice) {
        Ok(n) => {
            if !unsafe { ffi_write_optional(out_len, n) } {
                return STATUS_INVALID;
            }
            STATUS_OK
        }
        Err(e) => err_to_status(e),
    }
}

/// Remove `name`'s entry on the node at `path`. Frees the xattr
/// block if the last entry is removed. Returns kStatusNotFound when
/// no such xattr exists.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_xattr_remove(
    desc: *const DuetFsDevice,
    path: *const c_uchar,
    path_max: usize,
    name: *const c_uchar,
    name_len: usize,
) -> c_uint {
    if name_len == 0 || name_len > XATTR_NAME_MAX {
        return STATUS_INVALID;
    }
    let Some(mut dev) = (unsafe { make_dev(desc) }) else {
        return STATUS_INVALID;
    };
    let path_scope = ();
    let Some(path_bytes) = (unsafe { cstr_to_slice(path, path_max, &path_scope) }) else {
        return STATUS_INVALID;
    };
    let mut fs = match open_fs(&mut dev) {
        Ok(f) => f,
        Err(e) => return err_to_status(e),
    };
    let target = match fs.lookup_path(path_bytes) {
        Ok(r) => r,
        Err(e) => return err_to_status(e),
    };
    let name_scope = ();
    let Some(name_bytes) = (unsafe { ffi_slice(name, name_len, &name_scope) }) else {
        return STATUS_INVALID;
    };
    match fs.mutate(|fs| fs.xattr_remove(target.node_id, name_bytes)) {
        Ok(()) => STATUS_OK,
        Err(e) => err_to_status(e),
    }
}

/// Snapshot presence. 0 = absent, 1 = present, 0xFFFFFFFFu = read
/// error / corrupt SB.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_snapshot_present(desc: *const DuetFsDevice) -> c_uint {
    let Some(dev) = (unsafe { make_dev_raw(desc) }) else {
        return c_uint::MAX;
    };
    let mut block = [0u8; BLOCK_SIZE];
    if dev.read_block(SUPERBLOCK_LBA, &mut block).is_err() {
        return c_uint::MAX;
    }
    let sb = unsafe { core::ptr::read_unaligned(block.as_ptr() as *const crate::format::Superblock) };
    if sb.magic != crate::format::MAGIC
        || sb.version != crate::format::VERSION
        || sb.owner_guid != crate::format::DUETOS_OWNER_GUID
    {
        return c_uint::MAX;
    }
    sb.snapshot_present
}

/// Read the SB's encryption metadata without mounting the FS.
/// Lets the C++ side discover salt + cost params for a previously-
/// formatted encrypted volume so it can prompt for a password,
/// derive the key, and build the encrypted-Device wrapper before
/// any other duetfs FFI call. `dev` here is the RAW device, NOT a
/// crypto wrapper — the SB lives at LBA 0 plaintext.
/// # Safety
/// Raw pointer arguments must satisfy the C ABI contract in `include/duetfs.h`
/// for the duration of the call; DuetFS never retains them after returning.
#[no_mangle]
pub unsafe extern "C" fn duetfs_read_encryption_meta(
    desc: *const DuetFsDevice,
    out_encrypted: *mut u32,
    out_m_cost: *mut u32,
    out_t_cost: *mut u32,
    out_p_cost: *mut u32,
    out_salt: *mut u8,
    salt_buf_len: usize,
) -> c_uint {
    if !ffi_output_ranges_disjoint(&[
        ffi_range(desc, 1),
        ffi_optional_range(out_encrypted, 1),
        ffi_optional_range(out_m_cost, 1),
        ffi_optional_range(out_t_cost, 1),
        ffi_optional_range(out_p_cost, 1),
        ffi_optional_range(out_salt, SALT_BYTES),
    ]) {
        return STATUS_INVALID;
    }
    let Some(dev) = (unsafe { make_dev_raw(desc) }) else {
        return STATUS_INVALID;
    };
    if salt_buf_len < SALT_BYTES {
        return STATUS_INVALID;
    }
    let mut block = [0u8; BLOCK_SIZE];
    if dev.read_block(0, &mut block).is_err() {
        return STATUS_IO;
    }
    let sb = unsafe { core::ptr::read_unaligned(block.as_ptr() as *const crate::format::Superblock) };
    if sb.magic != crate::format::MAGIC
        || sb.version != crate::format::VERSION
        || sb.owner_guid != crate::format::DUETOS_OWNER_GUID
    {
        return STATUS_INVALID;
    }
    if sb.encrypted != ENCRYPTED_NO && sb.encrypted != ENCRYPTED_AES_XTS_256 {
        return STATUS_CORRUPT;
    }
    if sb.encrypted == ENCRYPTED_AES_XTS_256
        && !crypto::argon2id_params_valid(sb.kdf_m_cost_kib, sb.kdf_t_cost, sb.kdf_p_cost)
    {
        return STATUS_CORRUPT;
    }
    if !unsafe { ffi_write_optional(out_encrypted, sb.encrypted) }
        || !unsafe { ffi_write_optional(out_m_cost, sb.kdf_m_cost_kib) }
        || !unsafe { ffi_write_optional(out_t_cost, sb.kdf_t_cost) }
        || !unsafe { ffi_write_optional(out_p_cost, sb.kdf_p_cost) }
    {
        return STATUS_INVALID;
    }
    if !out_salt.is_null() {
        let mut salt_scope = ();
        let Some(dst) = (unsafe { ffi_output_bytes(out_salt, SALT_BYTES, &mut salt_scope) }) else {
            return STATUS_INVALID;
        };
        dst.copy_from_slice(&sb.kdf_salt);
    }
    STATUS_OK
}
