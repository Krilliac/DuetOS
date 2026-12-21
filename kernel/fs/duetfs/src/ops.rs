// DuetFS path / dir / file operations.
//
// Builds on `Fs` from fs.rs. Same path-shape rules as kernel/fs/vfs.h.
//
// File data is held in up to MAX_INLINE_EXTENTS (8) inline extents on
// the Node, spilling to an optional single-level 4 KiB IndirectExtentBlock
// (`node.indirect_extent_block`, up to MAX_INDIRECT_EXTENTS = 510 overflow
// extents, for MAX_TOTAL_EXTENTS = 518 extents per file). Read walks
// the unified extent list to find which extent contains the byte at a given
// offset. File-data mutations (`write_at`, sparse-gap zeroing, and
// `truncate`) use journaled Copy-on-Write: modified or grown logical
// blocks — plus any new or modified indirect extent block — are always
// written to freshly allocated unpinned LBAs before the inode, live
// bitmap, and CRC table commit atomically through the journal. Replaced
// old data and indirect blocks are freed in the live bitmap on commit
// while remaining pinned by any active snapshot bitmap.

use alloc::vec::Vec;

use crate::alloc_bitmap::BitmapAllocator;
use crate::block_dev::{BlockBuf, BlockDevice};
use crate::crc32::crc32;
use crate::format::{
    blocks_for_bytes, Extent, IndirectExtentBlock, Node, BLOCK_SIZE, JOURNAL_DESCRIPTOR_MAGIC, JOURNAL_STATE_COMMITTED,
    MAX_INLINE_EXTENTS, MAX_TOTAL_EXTENTS, NODE_KIND_DIR, NODE_KIND_FILE, NODE_KIND_SYMLINK, NODE_KIND_UNUSED,
    NODE_MODE_PERM_MASK, ROOT_NODE_ID, SYMLINK_TARGET_MAX,
};
use crate::fs::{Fs, FsError, FsResult, NodeFold};
use crate::journal;

#[derive(Clone, Copy)]
pub struct Resolved {
    pub node_id: u32,
    pub node: Node,
}

/// Maximum number of symbolic-link hops `lookup_path_with` will
/// follow before failing with `FsError::SymlinkLoop`. Matches the
/// POSIX `SYMLOOP_MAX` floor (8); a path that needs more is almost
/// certainly cyclic.
const MAX_SYMLINK_HOPS: u32 = 8;

/// Scratch-buffer size for the rewritten path during symlink
/// follow. Holds the longest legal path the resolver can construct
/// — a `SYMLINK_TARGET_MAX` (1024) target stacked under at most a
/// few cycles of remaining components. 4 KiB is generous; an
/// overflow surfaces as `FsError::SymlinkLoop` so a hostile FS
/// can't drive a stack blow-up.
const PATH_SCRATCH_BYTES: usize = 4096;

pub(crate) fn try_vec_with_capacity<T>(cap: usize) -> FsResult<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(cap).map_err(|_| FsError::Io)?;
    Ok(v)
}

pub(crate) fn try_push<T>(v: &mut Vec<T>, item: T) -> FsResult<()> {
    if v.len() == v.capacity() {
        v.try_reserve(1).map_err(|_| FsError::Io)?;
    }
    v.push(item);
    Ok(())
}

/// Resolve a byte offset to `(extent_index, in_extent_byte_offset)` across
/// a unified extent slice (inline + optional indirect extents).
fn locate_in_extents(extents: &[Extent], offset: u32) -> Option<(usize, u32)> {
    let target = offset as u64;
    let mut walked: u64 = 0;
    for (i, ext) in extents.iter().enumerate() {
        let ext_size = (ext.blocks as u64) * (BLOCK_SIZE as u64);
        let end = walked.checked_add(ext_size)?;
        if target < end {
            return Some((i, (target - walked) as u32));
        }
        walked = end;
    }
    None
}

pub(crate) fn total_blocks_of(extents: &[Extent]) -> FsResult<u32> {
    let mut total = 0u32;
    for ext in extents {
        total = total.checked_add(ext.blocks).ok_or(FsError::Corrupt)?;
    }
    Ok(total)
}

/// Linear cursor over an extent slice so Phase 2/3 walks stay O(total_blocks).
pub(crate) struct ExtentCursor<'a> {
    exts: &'a [Extent],
    idx: usize,
    off: u32,
}

impl<'a> ExtentCursor<'a> {
    pub(crate) fn new(exts: &'a [Extent]) -> Self {
        Self { exts, idx: 0, off: 0 }
    }

    pub(crate) fn next_lba(&mut self) -> Option<u32> {
        while self.idx < self.exts.len() {
            let e = self.exts[self.idx];
            if self.off < e.blocks {
                let lba = e.block + self.off;
                self.off += 1;
                return Some(lba);
            }
            self.idx += 1;
            self.off = 0;
        }
        None
    }
}

/// Append `ext` to `out`, coalescing with the previous entry if physically
/// contiguous. Returns `Ok(false)` if appending would exceed `max_extents`.
fn push_extent(out: &mut Vec<Extent>, max_extents: usize, ext: Extent) -> FsResult<bool> {
    if ext.blocks == 0 {
        return Ok(true);
    }
    if let Some(prev) = out.last_mut() {
        if prev.block.checked_add(prev.blocks) == Some(ext.block) {
            prev.blocks += ext.blocks;
            return Ok(true);
        }
    }
    if out.len() >= max_extents {
        return Ok(false);
    }
    try_push(out, ext)?;
    Ok(true)
}

/// Slice `src` extents to the logical block sub-range `[lo..hi)`.
fn slice_extents(src: &[Extent], lo: u32, hi: u32, max_extents: usize) -> FsResult<Vec<Extent>> {
    if lo >= hi {
        return Ok(Vec::new());
    }
    let mut out = try_vec_with_capacity(src.len().min(max_extents))?;
    let mut walked = 0u32;
    for &e in src {
        if e.blocks == 0 {
            continue;
        }
        let e_start = walked;
        let e_end = walked.saturating_add(e.blocks);
        walked = e_end;
        let ov_start = e_start.max(lo);
        let ov_end = e_end.min(hi);
        if ov_start < ov_end {
            let sliced = Extent {
                block: e.block + (ov_start - e_start),
                blocks: ov_end - ov_start,
            };
            let ok = push_extent(&mut out, max_extents, sliced)?;
            debug_assert!(ok);
        }
    }
    Ok(out)
}

fn combine_extents(
    prefix: &[Extent],
    middle: &[Extent],
    suffix: &[Extent],
    max_extents: usize,
) -> FsResult<Option<Vec<Extent>>> {
    let cap = (prefix.len() + middle.len() + suffix.len()).min(max_extents);
    let mut out = try_vec_with_capacity(cap)?;
    for &e in prefix.iter().chain(middle.iter()).chain(suffix.iter()) {
        if !push_extent(&mut out, max_extents, e)? {
            return Ok(None);
        }
    }
    Ok(Some(out))
}

pub(crate) fn undo_alloc_runs(bitmap: &mut BitmapAllocator, runs: &[Extent]) {
    for &r in runs {
        if r.blocks > 0 {
            bitmap.free_run(r.block, r.blocks);
        }
    }
}

pub(crate) struct CowPlan {
    pub(crate) new_extents: Vec<Extent>,
    pub(crate) alloc_runs: Vec<Extent>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PlanFail {
    NeedMoreSlots,
    NoSpaceData,
    Io,
}

impl From<FsError> for PlanFail {
    fn from(_: FsError) -> Self {
        PlanFail::Io
    }
}

/// Try to plan a CoW replacement for the single logical block window
/// `[win_start..win_end)`, keeping `[0..win_start)` and `[win_end..target_blocks)`
/// from `old_exts` within `max_extents` total slots. On error, leaves `bitmap`
/// unchanged.
fn try_plan_single_window(
    old_exts: &[Extent],
    target_blocks: u32,
    win_start: u32,
    win_end: u32,
    pinned: Option<&[u8; BLOCK_SIZE]>,
    bitmap: &mut BitmapAllocator,
    max_extents: usize,
) -> Result<CowPlan, PlanFail> {
    let prefix = slice_extents(old_exts, 0, win_start, MAX_TOTAL_EXTENTS)?;
    let suffix = slice_extents(old_exts, win_end, target_blocks, MAX_TOTAL_EXTENTS)?;
    let p_n = prefix.len();
    let s_n = suffix.len();

    let win_len = win_end.saturating_sub(win_start);
    if win_len == 0 {
        let new_extents = combine_extents(&prefix, &[], &suffix, max_extents)?.ok_or(PlanFail::NeedMoreSlots)?;
        return Ok(CowPlan {
            new_extents,
            alloc_runs: Vec::new(),
        });
    }

    if bitmap.free_count_with_pinned(pinned) < win_len {
        return Err(PlanFail::NoSpaceData);
    }

    if p_n + s_n > max_extents {
        return Err(PlanFail::NeedMoreSlots);
    }

    // 1. Prefer extending contiguously right after prefix.last() so it
    //    coalesces into prefix without spending a new extent slot.
    if p_n > 0 {
        let last = prefix[p_n - 1];
        if let Some(next_lba) = last.block.checked_add(last.blocks) {
            if bitmap.alloc_specific_run_with_pinned(next_lba, win_len, pinned) {
                let run = Extent {
                    block: next_lba,
                    blocks: win_len,
                };
                match combine_extents(&prefix, &[run], &suffix, max_extents) {
                    Ok(Some(new_extents)) => {
                        let mut alloc_runs = match try_vec_with_capacity(1) {
                            Ok(v) => v,
                            Err(_) => {
                                bitmap.free_run(next_lba, win_len);
                                return Err(PlanFail::Io);
                            }
                        };
                        alloc_runs.push(run);
                        return Ok(CowPlan {
                            new_extents,
                            alloc_runs,
                        });
                    }
                    Ok(None) => bitmap.free_run(next_lba, win_len),
                    Err(_) => {
                        bitmap.free_run(next_lba, win_len);
                        return Err(PlanFail::Io);
                    }
                }
            }
        }
    }

    // 2. When no spare slot remains, check if prepending immediately before
    //    suffix[0] succeeds and coalesces into suffix[0].
    if s_n > 0 && p_n + s_n == max_extents {
        if let Some(prev_lba) = suffix[0].block.checked_sub(win_len) {
            if bitmap.alloc_specific_run_with_pinned(prev_lba, win_len, pinned) {
                let run = Extent {
                    block: prev_lba,
                    blocks: win_len,
                };
                match combine_extents(&prefix, &[run], &suffix, max_extents) {
                    Ok(Some(new_extents)) => {
                        let mut alloc_runs = match try_vec_with_capacity(1) {
                            Ok(v) => v,
                            Err(_) => {
                                bitmap.free_run(prev_lba, win_len);
                                return Err(PlanFail::Io);
                            }
                        };
                        alloc_runs.push(run);
                        return Ok(CowPlan {
                            new_extents,
                            alloc_runs,
                        });
                    }
                    Ok(None) => bitmap.free_run(prev_lba, win_len),
                    Err(_) => {
                        bitmap.free_run(prev_lba, win_len);
                        return Err(PlanFail::Io);
                    }
                }
            }
        }
    }

    if p_n + s_n >= max_extents {
        return Err(PlanFail::NeedMoreSlots);
    }

    // 3. Allocate a single contiguous run anywhere in free+unpinned space.
    if let Some(lba) = bitmap.alloc_run_with_pinned(win_len, pinned) {
        let run = Extent {
            block: lba,
            blocks: win_len,
        };
        match combine_extents(&prefix, &[run], &suffix, max_extents) {
            Ok(Some(new_extents)) => {
                let mut alloc_runs = match try_vec_with_capacity(1) {
                    Ok(v) => v,
                    Err(_) => {
                        bitmap.free_run(lba, win_len);
                        return Err(PlanFail::Io);
                    }
                };
                alloc_runs.push(run);
                return Ok(CowPlan {
                    new_extents,
                    alloc_runs,
                });
            }
            Ok(None) => {
                bitmap.free_run(lba, win_len);
                return Err(PlanFail::NeedMoreSlots);
            }
            Err(_) => {
                bitmap.free_run(lba, win_len);
                return Err(PlanFail::Io);
            }
        }
    }

    // 4. Fragmented free space: greedily pack the largest available runs
    //    within the remaining extent-slot budget. Coalescing with prefix and
    //    suffix can absorb at most 2 runs.
    let max_alloc_runs = (max_extents + 2).saturating_sub(p_n + s_n);
    let mut alloc_runs: Vec<Extent> = Vec::new();
    let mut remaining = win_len;

    if p_n > 0 {
        let last = prefix[p_n - 1];
        if let Some(next_lba) = last.block.checked_add(last.blocks) {
            let k = bitmap.contiguous_free_from_with_pinned(next_lba, remaining, pinned);
            if k > 0 {
                if try_push(
                    &mut alloc_runs,
                    Extent {
                        block: next_lba,
                        blocks: k,
                    },
                )
                .is_err()
                {
                    return Err(PlanFail::Io);
                }
                for i in 0..k {
                    bitmap.mark_used(next_lba + i);
                }
                remaining -= k;
            }
        }
    }

    while remaining > 0 {
        if alloc_runs.len() >= max_alloc_runs {
            undo_alloc_runs(bitmap, &alloc_runs);
            return Err(PlanFail::NeedMoreSlots);
        }
        let Some((lba, got)) = bitmap.alloc_run_up_to_with_pinned(remaining, pinned) else {
            undo_alloc_runs(bitmap, &alloc_runs);
            return Err(PlanFail::NoSpaceData);
        };
        if try_push(
            &mut alloc_runs,
            Extent {
                block: lba,
                blocks: got,
            },
        )
        .is_err()
        {
            bitmap.free_run(lba, got);
            undo_alloc_runs(bitmap, &alloc_runs);
            return Err(PlanFail::Io);
        }
        remaining -= got;
    }

    match combine_extents(&prefix, &alloc_runs, &suffix, max_extents) {
        Ok(Some(new_extents)) => Ok(CowPlan {
            new_extents,
            alloc_runs,
        }),
        Ok(None) => {
            undo_alloc_runs(bitmap, &alloc_runs);
            Err(PlanFail::NeedMoreSlots)
        }
        Err(_) => {
            undo_alloc_runs(bitmap, &alloc_runs);
            Err(PlanFail::Io)
        }
    }
}

/// Tight-space fallback when a mid-extent split exceeds `max_extents`
/// and free space is too small to CoW the entire split extent: coalesce the
/// cheapest adjacent pair/triple of untouched extents in `prefix` or `suffix`
/// to reclaim the needed 1-2 extent slots.
fn try_plan_side_compaction(
    old_exts: &[Extent],
    target_blocks: u32,
    cow_start: u32,
    cow_end: u32,
    pinned: Option<&[u8; BLOCK_SIZE]>,
    bitmap: &mut BitmapAllocator,
    max_extents: usize,
) -> FsResult<Option<CowPlan>> {
    let cow_len = cow_end.saturating_sub(cow_start);
    if cow_len == 0 {
        return Ok(None);
    }
    let prefix = slice_extents(old_exts, 0, cow_start, MAX_TOTAL_EXTENTS)?;
    let suffix = slice_extents(old_exts, cow_end, target_blocks, MAX_TOTAL_EXTENTS)?;
    let p_n = prefix.len();
    let s_n = suffix.len();

    let total_needed = p_n + 1 + s_n;
    if total_needed <= max_extents {
        return Ok(None);
    }
    let deficit = total_needed - max_extents;
    let win_exts = deficit + 1;

    let mut best: Option<(bool, usize, u32)> = None;
    let mut scan = |slice: &[Extent], in_suffix: bool| {
        if slice.len() < win_exts {
            return;
        }
        for i in 0..=(slice.len() - win_exts) {
            let mut sum = 0u32;
            let mut ok = true;
            for e in &slice[i..i + win_exts] {
                match sum.checked_add(e.blocks) {
                    Some(v) => sum = v,
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && best.is_none_or(|(_, _, b)| sum < b) {
                best = Some((in_suffix, i, sum));
            }
        }
    };
    scan(&prefix, false);
    scan(&suffix, true);

    let Some((in_suffix, start_idx, merge_blocks)) = best else {
        return Ok(None);
    };
    let Some(total_alloc) = cow_len.checked_add(merge_blocks) else {
        return Ok(None);
    };
    if bitmap.free_count_with_pinned(pinned) < total_alloc {
        return Ok(None);
    }

    let Some(cow_lba) = bitmap.alloc_run_with_pinned(cow_len, pinned) else {
        return Ok(None);
    };
    let Some(merge_lba) = bitmap.alloc_run_with_pinned(merge_blocks, pinned) else {
        bitmap.free_run(cow_lba, cow_len);
        return Ok(None);
    };

    let cow_run = Extent {
        block: cow_lba,
        blocks: cow_len,
    };
    let merge_run = Extent {
        block: merge_lba,
        blocks: merge_blocks,
    };

    let mut new_extents = match try_vec_with_capacity(max_extents) {
        Ok(v) => v,
        Err(e) => {
            bitmap.free_run(cow_lba, cow_len);
            bitmap.free_run(merge_lba, merge_blocks);
            return Err(e);
        }
    };
    let emit_side = |slice: &[Extent], is_target_side: bool, out: &mut Vec<Extent>| -> FsResult<bool> {
        let mut i = 0usize;
        while i < slice.len() {
            if is_target_side && i == start_idx {
                if !push_extent(out, max_extents, merge_run)? {
                    return Ok(false);
                }
                i += win_exts;
            } else {
                if !push_extent(out, max_extents, slice[i])? {
                    return Ok(false);
                }
                i += 1;
            }
        }
        Ok(true)
    };

    let build_res = (|| -> FsResult<bool> {
        Ok(emit_side(&prefix, !in_suffix, &mut new_extents)?
            && push_extent(&mut new_extents, max_extents, cow_run)?
            && emit_side(&suffix, in_suffix, &mut new_extents)?)
    })();

    let push_all_ok = match build_res {
        Ok(ok) => ok,
        Err(e) => {
            bitmap.free_run(cow_lba, cow_len);
            bitmap.free_run(merge_lba, merge_blocks);
            return Err(e);
        }
    };

    if !push_all_ok {
        bitmap.free_run(cow_lba, cow_len);
        bitmap.free_run(merge_lba, merge_blocks);
        return Ok(None);
    }

    let mut alloc_runs = match try_vec_with_capacity(2) {
        Ok(v) => v,
        Err(e) => {
            bitmap.free_run(cow_lba, cow_len);
            bitmap.free_run(merge_lba, merge_blocks);
            return Err(e);
        }
    };
    alloc_runs.push(cow_run);
    alloc_runs.push(merge_run);
    Ok(Some(CowPlan {
        new_extents,
        alloc_runs,
    }))
}

/// Plan fresh unpinned allocations for logical blocks `[cow_start..cow_end)`
/// while maintaining `new_extents.len() <= max_extents`.
///
/// Strategy ladder:
/// 1. Exact minimal window `[cow_start..cow_end)` (fast path).
/// 2. Extent-aligned window widening to absorb split/adjacent extents (up to
///    full-file compaction `[0..target_blocks)`).
/// 3. Tight-space side-compaction of 2-3 small adjacent untouched extents.
pub(crate) fn plan_cow_extents(
    old_exts: &[Extent],
    target_blocks: u32,
    cow_start: u32,
    cow_end: u32,
    pinned: Option<&[u8; BLOCK_SIZE]>,
    bitmap: &mut BitmapAllocator,
    max_extents: usize,
) -> FsResult<CowPlan> {
    // Strategy 1: exact minimal CoW window.
    match try_plan_single_window(old_exts, target_blocks, cow_start, cow_end, pinned, bitmap, max_extents) {
        Ok(plan) => return Ok(plan),
        Err(PlanFail::NoSpaceData) => return Err(FsError::NoSpaceData),
        Err(PlanFail::Io) => return Err(FsError::Io),
        Err(PlanFail::NeedMoreSlots) => {}
    }

    // Strategy 2: snap to extent boundaries and widen by absorbing the smaller
    // adjacent extent until the result fits in `max_extents`.
    let mut bounds = try_vec_with_capacity(old_exts.len() + 2)?;
    bounds.push(0);
    let mut walked = 0u32;
    for &e in old_exts {
        if e.blocks == 0 {
            continue;
        }
        walked = walked.saturating_add(e.blocks);
        let clamped = walked.min(target_blocks);
        if clamped > *bounds.last().unwrap_or(&0) {
            try_push(&mut bounds, clamped)?;
        }
    }
    if target_blocks > *bounds.last().unwrap_or(&0) {
        try_push(&mut bounds, target_blocks)?;
    }

    let b_len = bounds.len();
    let mut lo_idx = 0usize;
    for (i, &b) in bounds.iter().enumerate() {
        if b <= cow_start {
            lo_idx = i;
        }
    }
    let mut hi_idx = b_len - 1;
    for (i, &b) in bounds.iter().enumerate() {
        if b >= cow_end {
            hi_idx = i;
            break;
        }
    }

    // If Strategy 1 already tried this exact aligned window, widen once immediately.
    let mut saw_nospace = false;
    let widen = |lo: &mut usize, hi: &mut usize| -> bool {
        let left_cost = if *lo > 0 {
            Some(bounds[*lo] - bounds[*lo - 1])
        } else {
            None
        };
        let right_cost = if *hi + 1 < b_len {
            Some(bounds[*hi + 1] - bounds[*hi])
        } else {
            None
        };
        match (left_cost, right_cost) {
            (Some(l), Some(r)) => {
                if l <= r {
                    *lo -= 1;
                } else {
                    *hi += 1;
                }
                true
            }
            (Some(_), None) => {
                *lo -= 1;
                true
            }
            (None, Some(_)) => {
                *hi += 1;
                true
            }
            (None, None) => false,
        }
    };

    if bounds[lo_idx] == cow_start && bounds[hi_idx] == cow_end && !widen(&mut lo_idx, &mut hi_idx) {
        return Err(FsError::NoSpaceExtents);
    }

    loop {
        match try_plan_single_window(
            old_exts,
            target_blocks,
            bounds[lo_idx],
            bounds[hi_idx],
            pinned,
            bitmap,
            max_extents,
        ) {
            Ok(plan) => return Ok(plan),
            Err(PlanFail::NoSpaceData) => {
                saw_nospace = true;
                break;
            }
            Err(PlanFail::Io) => return Err(FsError::Io),
            Err(PlanFail::NeedMoreSlots) => {
                if !widen(&mut lo_idx, &mut hi_idx) {
                    break;
                }
            }
        }
    }

    // Strategy 3: tight-space side-compaction fallback.
    if saw_nospace {
        if let Some(plan) =
            try_plan_side_compaction(old_exts, target_blocks, cow_start, cow_end, pinned, bitmap, max_extents)?
        {
            return Ok(plan);
        }
        return Err(FsError::NoSpaceData);
    }

    Err(FsError::NoSpaceExtents)
}

struct FileMutation<'a> {
    new_size: u32,
    target_blocks: u32,
    cow_start: u32,
    cow_end: u32,
    zero_start: u32,
    zero_end: u32,
    write_offset: u32,
    write_data: &'a [u8],
}

impl<'d, D: BlockDevice + ?Sized> Fs<'d, D> {
    /// POSIX-style path resolution. Symlinks at intermediate
    /// components are followed transparently; the final component
    /// is returned as-is (so a caller landing on a symlink sees
    /// `kind == NODE_KIND_SYMLINK` and can pivot to `readlink`).
    /// Resolution caps at `MAX_SYMLINK_HOPS` hops; deeper / cyclic
    /// chains return `FsError::SymlinkLoop`.
    pub fn lookup_path(&self, path: &[u8]) -> FsResult<Resolved> {
        self.lookup_path_with(path, /*follow_final=*/ false)
    }

    /// Variant that follows the final component too. Equivalent to
    /// POSIX `stat()` (vs `lookup_path`'s `lstat()` semantics) — a
    /// path landing on a symlink returns the symlink's TARGET
    /// resolved, not the symlink node itself. Returns
    /// `FsError::NotFound` if the target doesn't exist;
    /// `FsError::SymlinkLoop` on cyclic chains.
    pub fn lookup_path_follow(&self, path: &[u8]) -> FsResult<Resolved> {
        self.lookup_path_with(path, /*follow_final=*/ true)
    }

    /// Strict resolution for callers that already expanded every symlink in
    /// their own namespace: no component, intermediate or final, may be a
    /// symlink (`FsError::SymlinkLoop`). A name swapped for a symlink after
    /// the caller's expansion therefore fails closed instead of being
    /// followed from the volume root. `..` is `FsError::Invalid`, as in
    /// `lookup_path`.
    pub fn lookup_path_no_symlinks(&self, path: &[u8]) -> FsResult<Resolved> {
        if path.len() > PATH_SCRATCH_BYTES {
            return Err(FsError::SymlinkLoop);
        }
        let root = self.read_node(ROOT_NODE_ID)?;
        let mut current = Resolved {
            node_id: ROOT_NODE_ID,
            node: root,
        };
        for comp in path.split(|b| *b == b'/') {
            if comp.is_empty() || comp == b"." {
                continue;
            }
            if comp == b".." {
                return Err(FsError::Invalid);
            }
            if current.node.kind != NODE_KIND_DIR {
                return Err(FsError::NotADir);
            }
            let found = self.find_in_dir(&current.node, comp)?;
            if found.node.kind == NODE_KIND_SYMLINK {
                return Err(FsError::SymlinkLoop);
            }
            current = found;
        }
        Ok(current)
    }

    fn lookup_path_with(&self, path: &[u8], follow_final: bool) -> FsResult<Resolved> {
        if path.len() > PATH_SCRATCH_BYTES {
            return Err(FsError::SymlinkLoop);
        }

        // Scratch buffer holds the path we're currently walking.
        // Heap-allocated fallibly to keep debug kernel stack frames small.
        // On a symlink follow we rewrite it to (target + remaining)
        // and reset the cursor to 0 (absolute targets also reset
        // the current node to root).
        let mut buf = try_vec_with_capacity::<u8>(PATH_SCRATCH_BYTES)?;
        buf.resize(PATH_SCRATCH_BYTES, 0);
        buf[..path.len()].copy_from_slice(path);
        let mut buf_len = path.len();
        let mut cursor: usize = 0;
        let mut hops: u32 = 0;

        let root = self.read_node(ROOT_NODE_ID)?;
        // `current` is the directory we resolve the next component
        // against (and after we consume the final component, it
        // holds the final result). When we follow a symlink, the
        // target resolves relative to the dir that held the symlink
        // — which IS `current` at the moment of the follow, since
        // we haven't yet descended into the symlink's node.
        let mut current = Resolved {
            node_id: ROOT_NODE_ID,
            node: root,
        };

        loop {
            // Skip leading separators.
            while cursor < buf_len && buf[cursor] == b'/' {
                cursor += 1;
            }
            if cursor >= buf_len {
                return Ok(current);
            }

            // Slice the next component.
            let comp_start = cursor;
            while cursor < buf_len && buf[cursor] != b'/' {
                cursor += 1;
            }
            let comp = &buf[comp_start..cursor];
            if comp == b"." {
                continue;
            }
            if comp == b".." {
                // PathIter rejects "..", keep the same contract here.
                return Err(FsError::Invalid);
            }

            if current.node.kind != NODE_KIND_DIR {
                return Err(FsError::NotADir);
            }
            let found = self.find_in_dir(&current.node, comp)?;

            // Is this the final component? (Only trailing separators
            // / "." entries left in the buffer.)
            let is_final = {
                let mut peek = cursor;
                while peek < buf_len && buf[peek] == b'/' {
                    peek += 1;
                }
                peek >= buf_len
            };

            if found.node.kind == NODE_KIND_SYMLINK && (!is_final || follow_final) {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(FsError::SymlinkLoop);
                }

                // Read the target. SYMLINK_TARGET_MAX caps the on-disk
                // payload at 1024 bytes; using that as the read buffer
                // captures everything stored there.
                let mut tgt = try_vec_with_capacity::<u8>(SYMLINK_TARGET_MAX as usize)?;
                tgt.resize(SYMLINK_TARGET_MAX as usize, 0);
                let n = self.read_at(found.node_id, 0, &mut tgt[..])? as usize;
                if n == 0 {
                    return Err(FsError::Corrupt);
                }
                let tgt_bytes = &tgt[..n];
                let absolute = tgt_bytes[0] == b'/';

                // Rewrite buf to (target + remaining-after-symlink),
                // ensuring a single '/' between them.
                if tgt_bytes.len() > PATH_SCRATCH_BYTES {
                    return Err(FsError::SymlinkLoop);
                }
                let mut new_buf = try_vec_with_capacity::<u8>(PATH_SCRATCH_BYTES)?;
                new_buf.resize(PATH_SCRATCH_BYTES, 0);
                new_buf[..tgt_bytes.len()].copy_from_slice(tgt_bytes);
                let mut new_len: usize = tgt_bytes.len();
                let remaining = &buf[cursor..buf_len];
                if !remaining.is_empty() {
                    let need_sep = new_len > 0 && new_buf[new_len - 1] != b'/' && remaining[0] != b'/';
                    if need_sep {
                        if new_len + 1 > PATH_SCRATCH_BYTES {
                            return Err(FsError::SymlinkLoop);
                        }
                        new_buf[new_len] = b'/';
                        new_len += 1;
                    }
                    if new_len + remaining.len() > PATH_SCRATCH_BYTES {
                        return Err(FsError::SymlinkLoop);
                    }
                    new_buf[new_len..new_len + remaining.len()].copy_from_slice(remaining);
                    new_len += remaining.len();
                }
                buf = new_buf;
                buf_len = new_len;
                cursor = 0;

                if absolute {
                    // Restart from root.
                    current = Resolved {
                        node_id: ROOT_NODE_ID,
                        node: self.read_node(ROOT_NODE_ID)?,
                    };
                }
                // Relative target keeps `current` pointed at the dir
                // that held the symlink — no work needed.
                continue;
            }

            // Descend into the found node and consume the component.
            current = found;
        }
    }

    pub fn read_at(&self, node_id: u32, offset: u32, dst: &mut [u8]) -> FsResult<u32> {
        let node = self.read_node(node_id)?;
        if node.kind != NODE_KIND_FILE && node.kind != NODE_KIND_SYMLINK {
            return Err(FsError::NotAFile);
        }
        if offset >= node.size_bytes {
            return Ok(0);
        }
        let avail = node.size_bytes - offset;
        let want = dst.len().min(avail as usize) as u32;
        if want == 0 {
            return Ok(0);
        }
        let loaded_extents;
        let extents: &[Extent] = if node.indirect_extent_block != 0 {
            loaded_extents = self.load_node_extents(&node)?;
            &loaded_extents
        } else {
            let n = (node.extent_count as usize).min(MAX_INLINE_EXTENTS);
            &node.extents[..n]
        };
        let mut copied: u32 = 0;
        let mut block_buf = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
        while copied < want {
            let cur = offset + copied;
            let (ext_idx, in_ext) = locate_in_extents(extents, cur).ok_or(FsError::Corrupt)?;
            let lba = extents[ext_idx].block + in_ext / (BLOCK_SIZE as u32);
            let in_block = (in_ext as usize) % BLOCK_SIZE;
            // Whole blocks go straight to the caller, a run of them at a time.
            let left_in_ext = extents[ext_idx].blocks - in_ext / (BLOCK_SIZE as u32);
            let whole = left_in_ext.min((want - copied) / (BLOCK_SIZE as u32));
            if in_block == 0 && whole != 0 {
                let bytes = whole * (BLOCK_SIZE as u32);
                self.read_data_run(lba, &mut dst[copied as usize..(copied + bytes) as usize])?;
                copied += bytes;
                continue;
            }
            self.read_data_block(lba, &mut *block_buf)?;
            let chunk = ((BLOCK_SIZE - in_block) as u32).min(want - copied);
            let dst_off = copied as usize;
            dst[dst_off..dst_off + chunk as usize].copy_from_slice(&block_buf[in_block..in_block + chunk as usize]);
            copied += chunk;
        }
        Ok(copied)
    }

    pub fn write_at(&mut self, node_id: u32, offset: u32, src: &[u8]) -> FsResult<u32> {
        self.write_at_inner(node_id, offset, src, true)
    }

    /// Write `src` at `offset` without ever creating a zero-filled hole past
    /// live EOF: if `offset > node.size_bytes` under the current `Fs` open /
    /// metadata lock hold, returns `Err(FsError::Invalid)` without modifying
    /// the file.
    pub fn write_at_no_hole(&mut self, node_id: u32, offset: u32, src: &[u8]) -> FsResult<u32> {
        self.write_at_inner(node_id, offset, src, false)
    }

    fn write_at_inner(&mut self, node_id: u32, offset: u32, src: &[u8], allow_hole: bool) -> FsResult<u32> {
        if self.dev.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        let node = self.read_node(node_id)?;
        if node.kind != NODE_KIND_FILE {
            return Err(FsError::NotAFile);
        }
        let src_len = u32::try_from(src.len()).map_err(|_| FsError::Invalid)?;
        let need_size = offset.checked_add(src_len).ok_or(FsError::Invalid)?;
        let old_size = node.size_bytes;
        if !allow_hole && offset > old_size {
            return Err(FsError::Invalid);
        }
        if src_len == 0 && offset <= old_size {
            return Ok(0);
        }
        let old_exts = self.load_node_extents(&node)?;
        let old_blocks = total_blocks_of(&old_exts)?;
        let new_size = old_size.max(need_size);
        let target_blocks = old_blocks.max(blocks_for_bytes(new_size));
        let (zero_start, zero_end) = if offset > old_size { (old_size, offset) } else { (0, 0) };
        let mod_byte_start = if offset > old_size { old_size } else { offset };
        let cow_start = mod_byte_start / (BLOCK_SIZE as u32);
        let cow_end = blocks_for_bytes(need_size);

        self.mutate_file_cow(
            node_id,
            &node,
            &old_exts,
            old_blocks,
            FileMutation {
                new_size,
                target_blocks,
                cow_start,
                cow_end,
                zero_start,
                zero_end,
                write_offset: offset,
                write_data: src,
            },
        )?;
        Ok(src_len)
    }

    /// `write_at` that never extends the file: bytes at or past the node's
    /// live size are dropped (a short write; 0 when `offset` is at or past
    /// EOF). Page-cache writeback uses it so a truncate that completed after
    /// the page was dirtied is never undone. The size check and the write
    /// run inside one `Fs` (one FFI call under the metadata lock), so no
    /// truncate can land between them.
    pub fn write_in_place(&mut self, node_id: u32, offset: u32, src: &[u8]) -> FsResult<u32> {
        if self.dev.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        let node = self.read_node(node_id)?;
        if node.kind != NODE_KIND_FILE {
            return Err(FsError::NotAFile);
        }
        if offset >= node.size_bytes {
            return Ok(0);
        }
        let room = (node.size_bytes - offset) as usize;
        let len = src.len().min(room);
        self.write_at(node_id, offset, &src[..len])
    }

    pub fn create_file(&mut self, parent_id: u32, name: &[u8]) -> FsResult<u32> {
        self.create_child(parent_id, name, NODE_KIND_FILE, &[], None)
    }

    pub fn create_dir(&mut self, parent_id: u32, name: &[u8]) -> FsResult<u32> {
        self.create_child(parent_id, name, NODE_KIND_DIR, &[], None)
    }

    /// Create a file or directory whose node carries `mode`
    /// (`0..=NODE_MODE_PERM_MASK`) from the start: the mode is in the node
    /// before the dirent publishes it. Other kinds or mode bits: Invalid.
    pub fn create_with_mode(&mut self, parent_id: u32, name: &[u8], kind: u32, mode: u32) -> FsResult<u32> {
        if !matches!(kind, NODE_KIND_FILE | NODE_KIND_DIR) || mode & !NODE_MODE_PERM_MASK != 0 {
            return Err(FsError::Invalid);
        }
        self.create_child(parent_id, name, kind, &[], Some(mode))
    }

    /// Permission bits of `node_id` (`Node::mode`): the stored mode, else the
    /// kind's default. NotFound for an unused node.
    pub fn node_mode(&self, node_id: u32) -> FsResult<u32> {
        let node = self.read_node(node_id)?;
        if node.kind == NODE_KIND_UNUSED {
            return Err(FsError::NotFound);
        }
        Ok(node.mode())
    }

    /// chmod: store `mode` (`0..=NODE_MODE_PERM_MASK`) on a file or directory
    /// through one journaled node write. The kind (file-type bits) never
    /// changes. ReadOnly on a read-only device, NotFound for an unused node,
    /// Invalid for a symlink (Linux has no symlink modes) or stray bits.
    pub fn set_mode(&mut self, node_id: u32, mode: u32) -> FsResult<()> {
        if self.dev.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        if mode & !NODE_MODE_PERM_MASK != 0 {
            return Err(FsError::Invalid);
        }
        let mut node = self.read_node(node_id)?;
        match node.kind {
            NODE_KIND_FILE | NODE_KIND_DIR => {}
            NODE_KIND_UNUSED => return Err(FsError::NotFound),
            _ => return Err(FsError::Invalid),
        }
        node.set_mode(mode);
        self.write_node(node_id, &node)
    }

    /// Masked chmod: store `(mode & !clear) | set` as one read-modify-write
    /// through this `Fs` session, so a concurrent chmod on the same node
    /// cannot lose bits between the read and the write. Only the permission
    /// bits `0o777` may be named in `clear` / `set` (setuid / setgid /
    /// sticky are refused) and a bit may not be in both. Otherwise as
    /// `set_mode`.
    pub fn update_mode(&mut self, node_id: u32, clear: u32, set: u32) -> FsResult<()> {
        if (clear | set) & !0o777 != 0 || clear & set != 0 {
            return Err(FsError::Invalid);
        }
        let current = self.node_mode(node_id)?;
        self.set_mode(node_id, (current & !clear) | set)
    }

    /// Create a symbolic link at parent/name pointing at `target`.
    /// The target is stored as bytes inside the symlink node's
    /// first extent (one block, capped at SYMLINK_TARGET_MAX).
    pub fn create_symlink(&mut self, parent_id: u32, name: &[u8], target: &[u8]) -> FsResult<u32> {
        if target.is_empty() || target.len() as u32 > SYMLINK_TARGET_MAX {
            return Err(FsError::Invalid);
        }
        // create_child writes the target block and size before it publishes
        // the node and the dirent, so no failure leaves an empty symlink.
        self.create_child(parent_id, name, NODE_KIND_SYMLINK, target, None)
    }

    /// Read the target of a symlink into `dst`. Returns bytes copied.
    pub fn readlink(&self, node_id: u32, dst: &mut [u8]) -> FsResult<u32> {
        let node = self.read_node(node_id)?;
        if node.kind != NODE_KIND_SYMLINK {
            return Err(FsError::NotASymlink);
        }
        // read_at handles SYMLINK kind alongside FILE.
        self.read_at(node_id, 0, dst)
    }

    /// Add a hard link at `parent/new_name` to an existing file or symlink.
    /// The target must not be a directory (directory hard links would allow
    /// cycles). Inserts a distinct dirent `(target_id, new_name)` into `parent`
    /// without mutating `target.name` and increments `link_count`; the inode is
    /// reclaimed only when `link_count` reaches 0.
    ///
    /// Crash ordering: the raised `link_count` rides in the dirent's own
    /// journal txn (`NodeFold`), so the new name and the count that covers
    /// it commit, or replay, together. Every commit boundary and every error
    /// path keeps `link_count` equal to the dirents naming the target; a
    /// failed update needs no undo (triage B6).
    pub fn link(&mut self, target_id: u32, parent_id: u32, new_name: &[u8]) -> FsResult<()> {
        if self.dev.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        self.validate_name(new_name)?;
        let parent = self.read_node(parent_id)?;
        if parent.kind != NODE_KIND_DIR {
            return Err(FsError::NotADir);
        }
        match self.find_in_dir(&parent, new_name) {
            Ok(_) => return Err(FsError::NameExists),
            Err(FsError::NotFound) => {}
            Err(e) => return Err(e),
        }
        let mut target = self.read_node(target_id)?;
        if target.kind != NODE_KIND_FILE && target.kind != NODE_KIND_SYMLINK {
            return Err(FsError::Invalid);
        }
        target.link_count = target.link_count.checked_add(1).ok_or(FsError::Invalid)?;
        self.dir_update_with_fold(NodeFold::new(parent_id, &[(target_id, target)])?, |fs| {
            fs.dir_add_child(parent_id, target_id, new_name)
        })
    }

    /// Run the directory update `op` on `fold.host_dir` with `fold`'s node
    /// records riding in that update's commit txn (triage B6). The host is
    /// migrated to `DDIR` first, so a legacy-format migration (a commit of
    /// its own) can never carry the fold. The fold is disarmed whatever `op`
    /// returns: a failed update takes its nodes with it (they reached the
    /// disk only if its txn committed, then together with the dirent). An
    /// `Ok` that did not commit the fold (no directory update does that; the
    /// debug assertion catches a new one) writes the nodes on their own so
    /// the dirent change is never left without its count.
    fn dir_update_with_fold<T>(&mut self, fold: NodeFold, op: impl FnOnce(&mut Self) -> FsResult<T>) -> FsResult<T> {
        self.ensure_ddir(fold.host_dir)?;
        self.fold = Some(fold);
        let res = op(self);
        let left = self.fold.take();
        if res.is_ok() {
            debug_assert!(
                left.is_none(),
                "directory update returned Ok without committing its fold"
            );
            if let Some(f) = left {
                for (id, node) in f.nodes() {
                    self.write_node(*id, node)?;
                }
            }
        }
        res
    }

    /// `node` (a multiply-linked inode losing the dirent `(dir_id, name)`)
    /// with its `link_count` lowered and its `parent_id` moved off `dir_id`
    /// when no dirent there names it any more.
    fn node_after_name_loss(&self, node_id: u32, node: &Node, dir_id: u32, name: &[u8]) -> FsResult<Node> {
        let mut out = *node;
        out.link_count = out.link_count.checked_sub(1).ok_or(FsError::Corrupt)?;
        if out.parent_id == dir_id {
            if let Some(live_parent) = self.find_any_parent_dir_for(node_id, dir_id, name)? {
                out.parent_id = live_parent;
            }
        }
        Ok(out)
    }

    /// What `(parent_id, name)` names on disk after a failed directory
    /// update, reported only when that answer is final: `Some(None)` =
    /// absent, `Some(Some(id))` = names node `id`, `None` = unknown.
    ///
    /// A dirent update can return Err after its journal txn committed
    /// (`journal::apply` fails on a target write or the clear after the
    /// COMMITTED descriptor is down). The commit paths then try a replay;
    /// if the descriptor is still COMMITTED, the next mount's replay may
    /// yet roll the dirent forward, so the answer is unknown. Once the
    /// journal is clear, the on-disk dirent is the truth. A failed read is
    /// unknown too. Callers undo a `link_count` raise only on a known
    /// answer that does not name the node: lowering the count under a name
    /// that exists (or may appear on replay) would let one unlink free an
    /// inode another name still points at.
    pub(crate) fn settled_dirent_target(&mut self, parent_id: u32, name: &[u8]) -> Option<Option<u32>> {
        if self.journal_txn_may_be_pending() {
            return None;
        }
        let parent = self.read_node(parent_id).ok()?;
        match self.find_in_dir(&parent, name) {
            Ok(r) => Some(Some(r.node_id)),
            Err(FsError::NotFound) => Some(None),
            Err(_) => None,
        }
    }

    /// True when the journal holds a COMMITTED txn (the next replay may
    /// still write its targets) or its descriptor cannot be read. Only a
    /// false answer means the on-disk metadata is final.
    pub(crate) fn journal_txn_may_be_pending(&mut self) -> bool {
        match journal::peek_descriptor(self.dev, self.layout.journal_lba) {
            Ok(desc) => desc.magic == JOURNAL_DESCRIPTOR_MAGIC && desc.state == JOURNAL_STATE_COMMITTED,
            Err(_) => true,
        }
    }

    pub fn unlink(&mut self, parent_id: u32, name: &[u8]) -> FsResult<()> {
        if self.dev.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        let parent = self.read_node(parent_id)?;
        if parent.kind != NODE_KIND_DIR {
            return Err(FsError::NotADir);
        }
        let target = self.find_in_dir(&parent, name)?;
        if target.node.kind == NODE_KIND_DIR && target.node.child_count > 0 {
            return Err(FsError::DirNotEmpty);
        }
        let node = target.node;
        if node.link_count <= 1 {
            // Last name: the dirent goes first, the inode and its blocks
            // after (a crash in between leaves an unnamed node, a leak).
            let exts = self.load_node_extents(&node)?;
            let removed_id = self.dir_remove_child_by_name(parent_id, name)?;
            debug_assert_eq!(removed_id, target.node_id);
            return self.free_node_and_extents(target.node_id, &node, &exts);
        }
        // Another name stays: the lowered count rides in the removal's txn
        // (triage B6), so the count always equals the names.
        let lowered = self.node_after_name_loss(target.node_id, &node, parent_id, name)?;
        let removed_id = self.dir_update_with_fold(NodeFold::new(parent_id, &[(target.node_id, lowered)])?, |fs| {
            fs.dir_remove_child_by_name(parent_id, name)
        })?;
        debug_assert_eq!(removed_id, target.node_id);
        Ok(())
    }

    /// Rename / move a directory entry from `(old_parent_id, old_name)` to
    /// `(new_parent_id, new_name)` following POSIX semantics:
    /// - Updates only the moved dirent without overwriting `Node::name` so
    ///   sibling hard links keep their own names and `link_count` stays exact.
    /// - Rejects moving a directory into itself or any descendant.
    /// - When `(new_parent_id, new_name)` already exists:
    ///   - Same inode -> no-op (`Ok(())`, POSIX `rename(2)`).
    ///   - Dir replacing non-dir -> `NotADir`; non-dir replacing dir -> `NotAFile`;
    ///     dir replacing non-empty dir -> `DirNotEmpty`.
    ///   - Otherwise atomically replaces target dirent and decrements / frees
    ///     the replaced inode cleanly.
    pub fn rename(&mut self, old_parent_id: u32, old_name: &[u8], new_parent_id: u32, new_name: &[u8]) -> FsResult<()> {
        self.rename_impl(old_parent_id, old_name, new_parent_id, new_name, false)
    }

    /// Linux `RENAME_NOREPLACE`: like `rename`, but an existing
    /// `(new_parent_id, new_name)` -- even the source's own name -- fails
    /// with `NameExists` and nothing is modified. The existence check and
    /// the move run inside one `Fs` (one FFI call under the metadata lock),
    /// so no other DuetFS call can create the target in between.
    pub fn rename_noreplace(
        &mut self,
        old_parent_id: u32,
        old_name: &[u8],
        new_parent_id: u32,
        new_name: &[u8],
    ) -> FsResult<()> {
        self.rename_impl(old_parent_id, old_name, new_parent_id, new_name, true)
    }

    fn rename_impl(
        &mut self,
        old_parent_id: u32,
        old_name: &[u8],
        new_parent_id: u32,
        new_name: &[u8],
        noreplace: bool,
    ) -> FsResult<()> {
        if self.dev.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        self.validate_name(old_name)?;
        self.validate_name(new_name)?;

        let old_parent = self.read_node(old_parent_id)?;
        if old_parent.kind != NODE_KIND_DIR {
            return Err(FsError::NotADir);
        }
        let new_parent = self.read_node(new_parent_id)?;
        if new_parent.kind != NODE_KIND_DIR {
            return Err(FsError::NotADir);
        }

        let src = self.find_in_dir(&old_parent, old_name)?;
        if src.node_id == ROOT_NODE_ID {
            return Err(FsError::Invalid);
        }
        if noreplace {
            match self.find_in_dir(&new_parent, new_name) {
                Ok(_) => return Err(FsError::NameExists),
                Err(FsError::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        if old_parent_id == new_parent_id && old_name == new_name {
            return Ok(());
        }

        // Prevent moving a directory into itself or any of its descendants,
        // and fail closed if the destination parent chain contains a cycle.
        if src.node.kind == NODE_KIND_DIR && old_parent_id != new_parent_id {
            let mut cur = new_parent_id;
            let mut reached_root = false;
            for _ in 0..self.sb.node_count {
                if cur == src.node_id {
                    return Err(FsError::Invalid);
                }
                if cur == ROOT_NODE_ID {
                    reached_root = true;
                    break;
                }
                let anc = self.read_node(cur)?;
                if anc.kind != NODE_KIND_DIR {
                    return Err(FsError::Corrupt);
                }
                cur = anc.parent_id;
            }
            if !reached_root {
                return Err(FsError::Corrupt);
            }
        }

        let dst_opt = match self.find_in_dir(&new_parent, new_name) {
            Ok(r) => Some(r),
            Err(FsError::NotFound) => None,
            Err(e) => return Err(e),
        };

        let dst_exts_to_free = if let Some(dst) = dst_opt {
            if dst.node_id == src.node_id {
                return Ok(());
            }
            if dst.node_id == ROOT_NODE_ID {
                return Err(FsError::Invalid);
            }
            if src.node.kind == NODE_KIND_DIR {
                if dst.node.kind != NODE_KIND_DIR {
                    return Err(FsError::NotADir);
                }
                if dst.node.child_count > 0 {
                    return Err(FsError::DirNotEmpty);
                }
            } else if dst.node.kind == NODE_KIND_DIR {
                return Err(FsError::NotAFile);
            }
            if dst.node.link_count <= 1 {
                Some(self.load_node_extents(&dst.node)?)
            } else {
                None
            }
        } else {
            None
        };

        if old_parent_id == new_parent_id {
            match dst_opt {
                None => self.dir_rename_entry_in_place(old_parent_id, old_name, new_name)?,
                Some(dst) => {
                    if let Some(exts) = dst_exts_to_free {
                        // The replaced inode's last name: freed after the
                        // directory commit (a crash in between leaks it).
                        self.dir_same_dir_replace(old_parent_id, old_name, new_name)?;
                        self.free_node_and_extents(dst.node_id, &dst.node, &exts)?;
                    } else {
                        // It keeps another name: its lowered count rides in
                        // the directory commit (triage B6).
                        let dnode = self.node_after_name_loss(dst.node_id, &dst.node, new_parent_id, new_name)?;
                        self.dir_update_with_fold(NodeFold::new(old_parent_id, &[(dst.node_id, dnode)])?, |fs| {
                            fs.dir_same_dir_replace(old_parent_id, old_name, new_name)
                        })?;
                    }
                }
            }
            return Ok(());
        }

        // Cross-directory rename. The new and old dirents sit in different
        // directories, so they commit as two journal txns and the source is
        // briefly named twice. Each txn carries the source node
        // (`NodeFold`, triage B6): the first adds the new name together with
        // the raised count (and, when the replaced inode keeps another name,
        // its lowered count); the second removes the old name together with
        // the restored count and the `parent_id` update. Every commit
        // boundary, and every error path, keeps each named node's
        // `link_count` equal to its dirents; a crash between the two leaves
        // a consistent volume where the source has both names.
        let src_links = src.node.link_count;
        let mut raised = src.node;
        raised.link_count = src_links.checked_add(1).ok_or(FsError::Invalid)?;
        // The replaced inode, when it keeps another name, loses the new name
        // in the same txn; on its last name it is freed after both commits
        // (until then it is an unnamed node, a leak).
        let dst_lowered = match dst_opt {
            Some(dst) if dst_exts_to_free.is_none() => {
                Some(self.node_after_name_loss(dst.node_id, &dst.node, new_parent_id, new_name)?)
            }
            _ => None,
        };
        let add_fold = match (dst_opt, dst_lowered) {
            (Some(dst), Some(dnode)) => NodeFold::new(new_parent_id, &[(src.node_id, raised), (dst.node_id, dnode)])?,
            _ => NodeFold::new(new_parent_id, &[(src.node_id, raised)])?,
        };
        self.dir_update_with_fold(add_fold, |fs| match dst_opt {
            None => fs.dir_add_child(new_parent_id, src.node_id, new_name),
            Some(_) => fs.dir_replace_entry_target(new_parent_id, new_name, src.node_id),
        })?;

        let mut moved = src.node;
        if src.node.kind == NODE_KIND_DIR || src.node.parent_id == old_parent_id {
            moved.parent_id = new_parent_id;
        }
        let removed = self.dir_update_with_fold(NodeFold::new(old_parent_id, &[(src.node_id, moved)])?, |fs| {
            fs.dir_remove_child_by_name(old_parent_id, old_name)
        });
        if let Err(e) = removed {
            match self.settled_dirent_target(old_parent_id, old_name) {
                // The old name is gone despite the error (its txn committed
                // and the commit path's replay finished it, count and
                // parent_id with it): the move is done on disk. Finish it.
                Some(None) => {}
                // The old name is known to still name the source: take the
                // new name back (or point it back at the replaced inode),
                // with the source's original count, and the replaced inode's
                // when it was lowered, in that same txn. Its result is not
                // trusted either way: a failed take-back leaves both names
                // under the raised count, which is still exact.
                Some(Some(id)) if id == src.node_id => {
                    let _ = match dst_opt {
                        None => NodeFold::new(new_parent_id, &[(src.node_id, src.node)]).and_then(|back| {
                            self.dir_update_with_fold(back, |fs| fs.dir_remove_child_by_name(new_parent_id, new_name))
                                .map(|_| ())
                        }),
                        Some(dst) => {
                            let back = if dst_lowered.is_some() {
                                NodeFold::new(new_parent_id, &[(src.node_id, src.node), (dst.node_id, dst.node)])
                            } else {
                                NodeFold::new(new_parent_id, &[(src.node_id, src.node)])
                            };
                            back.and_then(|back| {
                                self.dir_update_with_fold(back, |fs| {
                                    fs.dir_replace_entry_target(new_parent_id, new_name, dst.node_id)
                                })
                            })
                        }
                    };
                    return Err(e);
                }
                // Unknown (a committed txn is pending, or the re-read
                // failed): keep both names; the raised count covers them, or
                // a pending replay restores it with the removal.
                _ => return Err(e),
            }
        }
        // The replaced inode lost its last name above; it is freed last.
        if let (Some(dst), Some(exts)) = (dst_opt, dst_exts_to_free) {
            self.free_node_and_extents(dst.node_id, &dst.node, &exts)?;
        }
        Ok(())
    }

    pub fn truncate(&mut self, node_id: u32, new_size: u32) -> FsResult<()> {
        if self.dev.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        let node = self.read_node(node_id)?;
        if node.kind != NODE_KIND_FILE {
            return Err(FsError::NotAFile);
        }

        let old_size = node.size_bytes;
        if new_size == old_size {
            return Ok(());
        }

        let old_exts = self.load_node_extents(&node)?;
        let old_blocks = total_blocks_of(&old_exts)?;
        let need_blocks = blocks_for_bytes(new_size);

        // POSIX-style truncate semantics with journaled CoW:
        // - Shrink: CoW-zero any partial tail block `[new_size .. block_end)`
        //   and free all blocks >= `need_blocks` atomically on commit.
        // - Grow: CoW-zero any existing slack `[old_size .. new_size)` and
        //   allocate fresh zeroed blocks up to `need_blocks`.
        let (target_blocks, zero_start, zero_end, cow_start, cow_end) = if new_size < old_size {
            let rem = new_size % (BLOCK_SIZE as u32);
            if rem != 0 {
                let block_end = new_size.saturating_add((BLOCK_SIZE as u32) - rem);
                let tail_blk = new_size / (BLOCK_SIZE as u32);
                (need_blocks, new_size, block_end, tail_blk, need_blocks)
            } else {
                (need_blocks, 0, 0, 0, 0)
            }
        } else {
            let start_blk = old_size / (BLOCK_SIZE as u32);
            (old_blocks.max(need_blocks), old_size, new_size, start_blk, need_blocks)
        };

        self.mutate_file_cow(
            node_id,
            &node,
            &old_exts,
            old_blocks,
            FileMutation {
                new_size,
                target_blocks,
                cow_start,
                cow_end,
                zero_start,
                zero_end,
                write_offset: 0,
                write_data: &[],
            },
        )
    }

    /// Write a run gathered by `mutate_file_cow`'s phase 2: `(first LBA, byte
    /// range in data)`, whole blocks.
    fn write_pending(&mut self, run: Option<(u32, usize, usize)>, data: &[u8]) -> FsResult<()> {
        match run {
            Some((lba, from, to)) => self.dev.write_blocks(lba, &data[from..to]).map_err(|_| FsError::Io),
            None => Ok(()),
        }
    }

    /// Execute a file-data mutation (`write_at` or `truncate`) using journaled
    /// Copy-on-Write across inline and optional indirect extents:
    ///
    /// 1. Plan & allocate fresh unpinned data blocks (plus a fresh unpinned
    ///    indirect extent block whenever `new_extents.len() > MAX_INLINE_EXTENTS`
    ///    and the indirect tail changed) in-memory — no disk writes yet, so
    ///    `NoSpaceData` / `NoSpaceExtents` leaves on-disk state untouched.
    /// 2. Populate every newly allocated data LBA and any newly allocated
    ///    indirect extent block on disk and stage their CRCs in `self.crc_table`
    ///    (rolling back in-memory bitmap + CRCs on error).
    /// 3. Free replaced/shrunk old data LBAs and any replaced/reclaimed old
    ///    indirect block in the live bitmap (any active snapshot still pins
    ///    them via its own bitmap copy) and atomically commit `node_block +
    ///    bitmap_block + dirty CRC blocks` through the journal.
    fn mutate_file_cow(
        &mut self,
        node_id: u32,
        old_node: &Node,
        old_exts: &[Extent],
        old_total_blocks: u32,
        m: FileMutation<'_>,
    ) -> FsResult<()> {
        // Ensure any pre-existing dirty metadata starts clean so Phase-2
        // rollback restores exact pre-call disk state.
        self.sync()?;

        let old_indirect_lba = old_node.indirect_extent_block;

        let (plan, new_indirect_lba, allocated_indirect) = {
            let pinned_buf = self.read_pinned_bitmap_opt()?;
            let pinned = pinned_buf.as_deref();
            let plan = match plan_cow_extents(
                old_exts,
                m.target_blocks,
                m.cow_start,
                m.cow_end,
                pinned,
                &mut self.bitmap,
                MAX_TOTAL_EXTENTS,
            ) {
                Ok(p) => p,
                Err(e) => {
                    self.bitmap.mark_clean();
                    return Err(e);
                }
            };

            if plan.new_extents.len() <= MAX_INLINE_EXTENTS {
                (plan, 0u32, false)
            } else if old_indirect_lba != 0
                && old_exts.len() > MAX_INLINE_EXTENTS
                && plan.new_extents[MAX_INLINE_EXTENTS..] == old_exts[MAX_INLINE_EXTENTS..]
            {
                // Indirect tail is identical: keep existing indirect block
                // read-only (never written in place, snapshot- and crash-safe).
                (plan, old_indirect_lba, false)
            } else if let Some(ib_lba) = self.bitmap.alloc_run_with_pinned(1, pinned) {
                (plan, ib_lba, true)
            } else {
                // Tight-space fallback: no spare block left for an indirect
                // block; undo and see if compacting to inline-only fits.
                undo_alloc_runs(&mut self.bitmap, &plan.alloc_runs);
                self.bitmap.mark_clean();
                let inline_plan = match plan_cow_extents(
                    old_exts,
                    m.target_blocks,
                    m.cow_start,
                    m.cow_end,
                    pinned,
                    &mut self.bitmap,
                    MAX_INLINE_EXTENTS,
                ) {
                    Ok(p) => p,
                    Err(FsError::Io) => {
                        self.bitmap.mark_clean();
                        return Err(FsError::Io);
                    }
                    Err(_) => {
                        self.bitmap.mark_clean();
                        return Err(FsError::NoSpaceData);
                    }
                };
                (inline_plan, 0u32, false)
            }
        };

        // Phase 2: write every newly allocated CoW / growth data block (plus
        // any newly allocated indirect extent block) on disk and stage its CRC
        // in memory. Never mutates any old data or indirect LBA in place.
        let new_exts = &plan.new_extents;
        let write_start = m.write_offset as u64;
        let write_end = write_start + m.write_data.len() as u64;
        let zero_start = m.zero_start as u64;
        let zero_end = m.zero_end as u64;

        let phase2: FsResult<()> = (|| {
            let mut block_buf = BlockBuf::new_zeroed().map_err(|_| FsError::Io)?;
            let mut old_cur = ExtentCursor::new(old_exts);
            let mut new_cur = ExtentCursor::new(new_exts);
            // Blocks the caller's data covers whole are written from it
            // directly: `pending` = first LBA and byte range in write_data of
            // a run not written yet. The blocks are all new and unreachable
            // until phase 3 commits, so their order does not matter.
            let mut pending: Option<(u32, usize, usize)> = None;
            for lb in 0..m.target_blocks {
                let new_lba = new_cur.next_lba().ok_or(FsError::Corrupt)?;
                let old_lba = if lb < old_total_blocks {
                    Some(old_cur.next_lba().ok_or(FsError::Corrupt)?)
                } else {
                    None
                };
                if old_lba == Some(new_lba) {
                    continue;
                }

                let blk_start = (lb as u64) * (BLOCK_SIZE as u64);
                let blk_end = blk_start + (BLOCK_SIZE as u64);

                let z_lo = blk_start.max(zero_start);
                let z_hi = blk_end.min(zero_end);
                let has_zero = z_lo < z_hi;

                let w_lo = blk_start.max(write_start);
                let w_hi = blk_end.min(write_end);
                let has_write = w_lo < w_hi;

                let full_overwrite = (has_write && w_lo == blk_start && w_hi == blk_end)
                    || (has_zero && z_lo == blk_start && z_hi == blk_end)
                    || (has_zero && has_write && z_hi == w_lo && z_lo == blk_start && w_hi == blk_end);

                if has_write && w_lo == blk_start && w_hi == blk_end {
                    let src0 = (blk_start - write_start) as usize;
                    let src1 = src0 + BLOCK_SIZE;
                    self.crc_table.set(new_lba, crc32(&m.write_data[src0..src1]));
                    pending = Some(match pending {
                        Some((lba, from, to)) if to == src0 && lba + ((to - from) / BLOCK_SIZE) as u32 == new_lba => {
                            (lba, from, src1)
                        }
                        other => {
                            self.write_pending(other, m.write_data)?;
                            (new_lba, src0, src1)
                        }
                    });
                    continue;
                }

                if let Some(src_lba) = old_lba {
                    if !full_overwrite {
                        self.read_data_block(src_lba, &mut *block_buf)?;
                    } else {
                        block_buf.fill(0);
                    }
                } else {
                    block_buf.fill(0);
                }

                if has_zero {
                    let off0 = (z_lo - blk_start) as usize;
                    let off1 = (z_hi - blk_start) as usize;
                    block_buf[off0..off1].fill(0);
                }
                if has_write {
                    let off0 = (w_lo - blk_start) as usize;
                    let off1 = (w_hi - blk_start) as usize;
                    let src0 = (w_lo - write_start) as usize;
                    let src1 = (w_hi - write_start) as usize;
                    block_buf[off0..off1].copy_from_slice(&m.write_data[src0..src1]);
                }

                self.dev.write_block(new_lba, &*block_buf).map_err(|_| FsError::Io)?;
                self.crc_table.set(new_lba, crc32(&*block_buf));
            }
            self.write_pending(pending, m.write_data)?;

            if allocated_indirect {
                if !IndirectExtentBlock::encode_into(&new_exts[MAX_INLINE_EXTENTS..], &mut block_buf) {
                    return Err(FsError::NoSpaceExtents);
                }
                self.dev
                    .write_block(new_indirect_lba, &*block_buf)
                    .map_err(|_| FsError::Io)?;
                self.crc_table.set(new_indirect_lba, crc32(&*block_buf));
            }

            Ok(())
        })();

        if let Err(e) = phase2 {
            undo_alloc_runs(&mut self.bitmap, &plan.alloc_runs);
            if allocated_indirect {
                self.bitmap.mark_free(new_indirect_lba);
            }
            self.bitmap.mark_clean();
            let mut crc_ok = self.rollback_crc_for_runs(&plan.alloc_runs);
            if crc_ok && allocated_indirect {
                crc_ok = self.rollback_crc_for_runs(&[Extent {
                    block: new_indirect_lba,
                    blocks: 1,
                }]);
            }
            if crc_ok {
                self.crc_table.mark_clean();
            } else if self.crc_table.reload_from_disk(self.dev).is_err() {
                // The table may still hold the rolled-back CRCs: stop
                // every later metadata write (see `Fs::meta_stale`).
                self.meta_stale = true;
            }
            return Err(e);
        }

        // Phase 3: free replaced/shrunk old data blocks and any replaced or
        // reclaimed old indirect block in the live bitmap (any active snapshot
        // still pins them via its own bitmap copy), then commit inode + bitmap
        // + dirty CRC blocks atomically via the journal.
        let mut old_cur = ExtentCursor::new(old_exts);
        let mut new_cur = ExtentCursor::new(new_exts);
        for lb in 0..old_total_blocks {
            let old_lba = old_cur.next_lba().ok_or(FsError::Corrupt)?;
            let retained = if lb < m.target_blocks {
                new_cur.next_lba() == Some(old_lba)
            } else {
                false
            };
            if !retained {
                self.bitmap.mark_free(old_lba);
            }
        }
        if old_indirect_lba != 0 && new_indirect_lba != old_indirect_lba {
            self.bitmap.mark_free(old_indirect_lba);
        }

        let mut new_node = *old_node;
        let inline_n = new_exts.len().min(MAX_INLINE_EXTENTS);
        new_node.extents = [Extent::default(); MAX_INLINE_EXTENTS];
        new_node.extents[..inline_n].copy_from_slice(&new_exts[..inline_n]);
        new_node.extent_count = inline_n as u32;
        new_node.indirect_extent_block = new_indirect_lba;
        new_node.size_bytes = m.new_size;

        self.commit_node_and_bitmap(node_id, &new_node)
    }
}
