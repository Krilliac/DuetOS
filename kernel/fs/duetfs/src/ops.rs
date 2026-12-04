// DuetFS path / dir / file operations.
//
// Builds on `Fs` from fs.rs. Same path-shape rules as kernel/fs/vfs.h.
//
// File data is held in up to MAX_INLINE_EXTENTS extents. Read walks
// the extent list to find which extent contains the byte at a given
// offset. File-data mutations (`write_at`, sparse-gap zeroing, and
// `truncate`) use journaled Copy-on-Write: modified or grown logical
// blocks are always written to freshly allocated unpinned LBAs before
// the inode, live bitmap, and CRC table commit atomically through the
// journal. Replaced old blocks are freed in the live bitmap on commit
// while remaining pinned by any active snapshot bitmap.

use crate::alloc_bitmap::BitmapAllocator;
use crate::block_dev::BlockDevice;
use crate::crc32::crc32;
use crate::format::{
    blocks_for_bytes, Extent, Node, BLOCK_SIZE, INVALID_NODE_ID, MAX_INLINE_EXTENTS, NODE_KIND_DIR, NODE_KIND_FILE,
    NODE_KIND_SYMLINK, ROOT_NODE_ID, SYMLINK_TARGET_MAX,
};
use crate::fs::{Fs, FsError, FsResult};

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

/// Resolve a byte offset to (extent_index, in_extent_byte_offset).
fn locate(node: &Node, offset: u32) -> Option<(usize, u32)> {
    let mut walked: u32 = 0;
    let n = (node.extent_count as usize).min(MAX_INLINE_EXTENTS);
    for i in 0..n {
        let ext_size = node.extents[i].blocks.saturating_mul(BLOCK_SIZE as u32);
        if offset < walked.saturating_add(ext_size) {
            return Some((i, offset - walked));
        }
        walked = walked.saturating_add(ext_size);
    }
    None
}

/// Map a logical block index to its on-disk LBA using `extents`.
fn locate_block(extents: &[Extent], logical_blk: u32) -> Option<u32> {
    let mut walked: u32 = 0;
    for &ext in extents {
        if ext.blocks == 0 {
            continue;
        }
        let end = walked.saturating_add(ext.blocks);
        if logical_blk < end {
            return Some(ext.block + (logical_blk - walked));
        }
        walked = end;
    }
    None
}

/// Append `ext` to `out[..*count]`, coalescing with the previous entry if
/// physically contiguous. Returns `false` if appending would exceed
/// `MAX_INLINE_EXTENTS`.
fn push_extent(out: &mut [Extent; MAX_INLINE_EXTENTS], count: &mut usize, ext: Extent) -> bool {
    if ext.blocks == 0 {
        return true;
    }
    if *count > 0 {
        let prev = &mut out[*count - 1];
        if prev.block.checked_add(prev.blocks) == Some(ext.block) {
            prev.blocks += ext.blocks;
            return true;
        }
    }
    if *count >= MAX_INLINE_EXTENTS {
        return false;
    }
    out[*count] = ext;
    *count += 1;
    true
}

/// Slice `src` extents to the logical block sub-range `[lo..hi)`.
fn slice_extents(src: &[Extent], lo: u32, hi: u32, out: &mut [Extent; MAX_INLINE_EXTENTS]) -> usize {
    if lo >= hi {
        return 0;
    }
    let mut out_n = 0usize;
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
            let ok = push_extent(out, &mut out_n, sliced);
            debug_assert!(ok);
        }
    }
    out_n
}

fn combine_extents(
    prefix: &[Extent],
    middle: &[Extent],
    suffix: &[Extent],
) -> Option<([Extent; MAX_INLINE_EXTENTS], usize)> {
    let mut out = [Extent::default(); MAX_INLINE_EXTENTS];
    let mut n = 0usize;
    for &e in prefix.iter().chain(middle.iter()).chain(suffix.iter()) {
        if !push_extent(&mut out, &mut n, e) {
            return None;
        }
    }
    Some((out, n))
}

fn undo_alloc_runs(bitmap: &mut BitmapAllocator, runs: &[Extent]) {
    for &r in runs {
        if r.blocks > 0 {
            bitmap.free_run(r.block, r.blocks);
        }
    }
}

struct CowPlan {
    new_extents: [Extent; MAX_INLINE_EXTENTS],
    new_extent_count: usize,
    alloc_runs: [Extent; MAX_INLINE_EXTENTS],
    alloc_run_count: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PlanFail {
    NeedMoreSlots,
    NoSpaceData,
}

/// Try to plan a CoW replacement for the single logical block window
/// `[win_start..win_end)`, keeping `[0..win_start)` and `[win_end..target_blocks)`
/// from `old_exts`. On error, leaves `bitmap` unchanged.
fn try_plan_single_window(
    old_exts: &[Extent],
    target_blocks: u32,
    win_start: u32,
    win_end: u32,
    pinned: Option<&[u8; BLOCK_SIZE]>,
    bitmap: &mut BitmapAllocator,
) -> Result<CowPlan, PlanFail> {
    let mut prefix = [Extent::default(); MAX_INLINE_EXTENTS];
    let p_n = slice_extents(old_exts, 0, win_start, &mut prefix);
    let mut suffix = [Extent::default(); MAX_INLINE_EXTENTS];
    let s_n = slice_extents(old_exts, win_end, target_blocks, &mut suffix);

    let win_len = win_end.saturating_sub(win_start);
    if win_len == 0 {
        let (new_extents, new_extent_count) =
            combine_extents(&prefix[..p_n], &[], &suffix[..s_n]).ok_or(PlanFail::NeedMoreSlots)?;
        return Ok(CowPlan {
            new_extents,
            new_extent_count,
            alloc_runs: [Extent::default(); MAX_INLINE_EXTENTS],
            alloc_run_count: 0,
        });
    }

    if bitmap.free_count_with_pinned(pinned) < win_len {
        return Err(PlanFail::NoSpaceData);
    }

    if p_n + s_n > MAX_INLINE_EXTENTS {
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
                if let Some((new_extents, new_extent_count)) = combine_extents(&prefix[..p_n], &[run], &suffix[..s_n]) {
                    let mut alloc_runs = [Extent::default(); MAX_INLINE_EXTENTS];
                    alloc_runs[0] = run;
                    return Ok(CowPlan {
                        new_extents,
                        new_extent_count,
                        alloc_runs,
                        alloc_run_count: 1,
                    });
                }
                bitmap.free_run(next_lba, win_len);
            }
        }
    }

    // 2. When no spare slot remains, check if prepending immediately before
    //    suffix[0] succeeds and coalesces into suffix[0].
    if s_n > 0 && p_n + s_n == MAX_INLINE_EXTENTS {
        if let Some(prev_lba) = suffix[0].block.checked_sub(win_len) {
            if bitmap.alloc_specific_run_with_pinned(prev_lba, win_len, pinned) {
                let run = Extent {
                    block: prev_lba,
                    blocks: win_len,
                };
                if let Some((new_extents, new_extent_count)) = combine_extents(&prefix[..p_n], &[run], &suffix[..s_n]) {
                    let mut alloc_runs = [Extent::default(); MAX_INLINE_EXTENTS];
                    alloc_runs[0] = run;
                    return Ok(CowPlan {
                        new_extents,
                        new_extent_count,
                        alloc_runs,
                        alloc_run_count: 1,
                    });
                }
                bitmap.free_run(prev_lba, win_len);
            }
        }
    }

    if p_n + s_n >= MAX_INLINE_EXTENTS {
        return Err(PlanFail::NeedMoreSlots);
    }

    // 3. Allocate a single contiguous run anywhere in free+unpinned space.
    if let Some(lba) = bitmap.alloc_run_with_pinned(win_len, pinned) {
        let run = Extent {
            block: lba,
            blocks: win_len,
        };
        if let Some((new_extents, new_extent_count)) = combine_extents(&prefix[..p_n], &[run], &suffix[..s_n]) {
            let mut alloc_runs = [Extent::default(); MAX_INLINE_EXTENTS];
            alloc_runs[0] = run;
            return Ok(CowPlan {
                new_extents,
                new_extent_count,
                alloc_runs,
                alloc_run_count: 1,
            });
        }
        bitmap.free_run(lba, win_len);
        return Err(PlanFail::NeedMoreSlots);
    }

    // 4. Fragmented free space: greedily pack the largest available runs
    //    within the remaining extent-slot budget.
    let mut alloc_runs = [Extent::default(); MAX_INLINE_EXTENTS];
    let mut alloc_n = 0usize;
    let mut remaining = win_len;

    if p_n > 0 {
        let last = prefix[p_n - 1];
        if let Some(next_lba) = last.block.checked_add(last.blocks) {
            let k = bitmap.contiguous_free_from_with_pinned(next_lba, remaining, pinned);
            if k > 0 {
                for i in 0..k {
                    bitmap.mark_used(next_lba + i);
                }
                alloc_runs[alloc_n] = Extent {
                    block: next_lba,
                    blocks: k,
                };
                alloc_n += 1;
                remaining -= k;
            }
        }
    }

    while remaining > 0 {
        if alloc_n >= MAX_INLINE_EXTENTS {
            undo_alloc_runs(bitmap, &alloc_runs[..alloc_n]);
            return Err(PlanFail::NeedMoreSlots);
        }
        let Some((lba, got)) = bitmap.alloc_run_up_to_with_pinned(remaining, pinned) else {
            undo_alloc_runs(bitmap, &alloc_runs[..alloc_n]);
            return Err(PlanFail::NoSpaceData);
        };
        alloc_runs[alloc_n] = Extent {
            block: lba,
            blocks: got,
        };
        alloc_n += 1;
        remaining -= got;
        if combine_extents(&prefix[..p_n], &alloc_runs[..alloc_n], &suffix[..s_n]).is_none() {
            undo_alloc_runs(bitmap, &alloc_runs[..alloc_n]);
            return Err(PlanFail::NeedMoreSlots);
        }
    }

    match combine_extents(&prefix[..p_n], &alloc_runs[..alloc_n], &suffix[..s_n]) {
        Some((new_extents, new_extent_count)) => Ok(CowPlan {
            new_extents,
            new_extent_count,
            alloc_runs,
            alloc_run_count: alloc_n,
        }),
        None => {
            undo_alloc_runs(bitmap, &alloc_runs[..alloc_n]);
            Err(PlanFail::NeedMoreSlots)
        }
    }
}

/// Tight-space fallback when a mid-extent split exceeds `MAX_INLINE_EXTENTS`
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
) -> Option<CowPlan> {
    let cow_len = cow_end.saturating_sub(cow_start);
    if cow_len == 0 {
        return None;
    }
    let mut prefix = [Extent::default(); MAX_INLINE_EXTENTS];
    let p_n = slice_extents(old_exts, 0, cow_start, &mut prefix);
    let mut suffix = [Extent::default(); MAX_INLINE_EXTENTS];
    let s_n = slice_extents(old_exts, cow_end, target_blocks, &mut suffix);

    let total_needed = p_n + 1 + s_n;
    if total_needed <= MAX_INLINE_EXTENTS {
        return None;
    }
    let deficit = total_needed - MAX_INLINE_EXTENTS;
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
    scan(&prefix[..p_n], false);
    scan(&suffix[..s_n], true);

    let (in_suffix, start_idx, merge_blocks) = best?;
    let total_alloc = cow_len.checked_add(merge_blocks)?;
    if bitmap.free_count_with_pinned(pinned) < total_alloc {
        return None;
    }

    let cow_lba = bitmap.alloc_run_with_pinned(cow_len, pinned)?;
    let Some(merge_lba) = bitmap.alloc_run_with_pinned(merge_blocks, pinned) else {
        bitmap.free_run(cow_lba, cow_len);
        return None;
    };

    let cow_run = Extent {
        block: cow_lba,
        blocks: cow_len,
    };
    let merge_run = Extent {
        block: merge_lba,
        blocks: merge_blocks,
    };

    let mut new_extents = [Extent::default(); MAX_INLINE_EXTENTS];
    let mut new_n = 0usize;
    let emit_side =
        |slice: &[Extent], is_target_side: bool, out: &mut [Extent; MAX_INLINE_EXTENTS], out_n: &mut usize| -> bool {
            let mut i = 0usize;
            while i < slice.len() {
                if is_target_side && i == start_idx {
                    if !push_extent(out, out_n, merge_run) {
                        return false;
                    }
                    i += win_exts;
                } else {
                    if !push_extent(out, out_n, slice[i]) {
                        return false;
                    }
                    i += 1;
                }
            }
            true
        };

    let push_all_ok = emit_side(&prefix[..p_n], !in_suffix, &mut new_extents, &mut new_n)
        && push_extent(&mut new_extents, &mut new_n, cow_run)
        && emit_side(&suffix[..s_n], in_suffix, &mut new_extents, &mut new_n);

    if !push_all_ok {
        bitmap.free_run(cow_lba, cow_len);
        bitmap.free_run(merge_lba, merge_blocks);
        return None;
    }

    let mut alloc_runs = [Extent::default(); MAX_INLINE_EXTENTS];
    alloc_runs[0] = cow_run;
    alloc_runs[1] = merge_run;
    Some(CowPlan {
        new_extents,
        new_extent_count: new_n,
        alloc_runs,
        alloc_run_count: 2,
    })
}

/// Plan fresh unpinned allocations for logical blocks `[cow_start..cow_end)`
/// while maintaining `new_extent_count <= MAX_INLINE_EXTENTS`.
///
/// Strategy ladder:
/// 1. Exact minimal window `[cow_start..cow_end)` (fast path).
/// 2. Extent-aligned window widening to absorb split/adjacent extents (up to
///    full-file compaction `[0..target_blocks)`).
/// 3. Tight-space side-compaction of 2-3 small adjacent untouched extents.
fn plan_cow_extents(
    old_exts: &[Extent],
    target_blocks: u32,
    cow_start: u32,
    cow_end: u32,
    pinned: Option<&[u8; BLOCK_SIZE]>,
    bitmap: &mut BitmapAllocator,
) -> FsResult<CowPlan> {
    // Strategy 1: exact minimal CoW window.
    match try_plan_single_window(old_exts, target_blocks, cow_start, cow_end, pinned, bitmap) {
        Ok(plan) => return Ok(plan),
        Err(PlanFail::NoSpaceData) => return Err(FsError::NoSpaceData),
        Err(PlanFail::NeedMoreSlots) => {}
    }

    // Strategy 2: snap to extent boundaries and widen by absorbing the smaller
    // adjacent extent until the result fits in MAX_INLINE_EXTENTS.
    let mut bounds = [0u32; MAX_INLINE_EXTENTS + 2];
    let mut b_len = 1usize;
    let mut walked = 0u32;
    for &e in old_exts {
        if e.blocks == 0 {
            continue;
        }
        walked = walked.saturating_add(e.blocks);
        let clamped = walked.min(target_blocks);
        if clamped > bounds[b_len - 1] {
            bounds[b_len] = clamped;
            b_len += 1;
        }
    }
    if target_blocks > bounds[b_len - 1] {
        bounds[b_len] = target_blocks;
        b_len += 1;
    }

    let mut lo_idx = 0usize;
    for (i, &b) in bounds[..b_len].iter().enumerate() {
        if b <= cow_start {
            lo_idx = i;
        }
    }
    let mut hi_idx = b_len - 1;
    for (i, &b) in bounds[..b_len].iter().enumerate() {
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
        match try_plan_single_window(old_exts, target_blocks, bounds[lo_idx], bounds[hi_idx], pinned, bitmap) {
            Ok(plan) => return Ok(plan),
            Err(PlanFail::NoSpaceData) => {
                saw_nospace = true;
                break;
            }
            Err(PlanFail::NeedMoreSlots) => {
                if !widen(&mut lo_idx, &mut hi_idx) {
                    break;
                }
            }
        }
    }

    // Strategy 3: tight-space side-compaction fallback.
    if saw_nospace {
        if let Some(plan) = try_plan_side_compaction(old_exts, target_blocks, cow_start, cow_end, pinned, bitmap) {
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

    fn lookup_path_with(&self, path: &[u8], follow_final: bool) -> FsResult<Resolved> {
        if path.len() > PATH_SCRATCH_BYTES {
            return Err(FsError::SymlinkLoop);
        }

        // Scratch buffer holds the path we're currently walking.
        // On a symlink follow we rewrite it to (target + remaining)
        // and reset the cursor to 0 (absolute targets also reset
        // the current node to root).
        let mut buf = [0u8; PATH_SCRATCH_BYTES];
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
                let mut tgt = [0u8; SYMLINK_TARGET_MAX as usize];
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
                let mut new_buf = [0u8; PATH_SCRATCH_BYTES];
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
        let mut copied: u32 = 0;
        let mut block_buf = [0u8; BLOCK_SIZE];
        while copied < want {
            let cur = offset + copied;
            let (ext_idx, in_ext) = locate(&node, cur).ok_or(FsError::Corrupt)?;
            let lba = node.extents[ext_idx].block + in_ext / (BLOCK_SIZE as u32);
            let in_block = (in_ext as usize) % BLOCK_SIZE;
            self.read_data_block(lba, &mut block_buf)?;
            let chunk = ((BLOCK_SIZE - in_block) as u32).min(want - copied);
            let dst_off = copied as usize;
            dst[dst_off..dst_off + chunk as usize].copy_from_slice(&block_buf[in_block..in_block + chunk as usize]);
            copied += chunk;
        }
        Ok(copied)
    }

    pub fn write_at(&mut self, node_id: u32, offset: u32, src: &[u8]) -> FsResult<u32> {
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
        if src_len == 0 && offset <= old_size {
            return Ok(0);
        }
        let new_size = old_size.max(need_size);
        let old_blocks = node.total_blocks();
        let target_blocks = old_blocks.max(blocks_for_bytes(new_size));
        let (zero_start, zero_end) = if offset > old_size { (old_size, offset) } else { (0, 0) };
        let mod_byte_start = if offset > old_size { old_size } else { offset };
        let cow_start = mod_byte_start / (BLOCK_SIZE as u32);
        let cow_end = blocks_for_bytes(need_size);

        self.mutate_file_cow(
            node_id,
            &node,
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

    pub fn create_file(&mut self, parent_id: u32, name: &[u8]) -> FsResult<u32> {
        self.create_child(parent_id, name, NODE_KIND_FILE)
    }

    pub fn create_dir(&mut self, parent_id: u32, name: &[u8]) -> FsResult<u32> {
        self.create_child(parent_id, name, NODE_KIND_DIR)
    }

    /// Create a symbolic link at parent/name pointing at `target`.
    /// The target is stored as bytes inside the symlink node's
    /// first extent (one block, capped at SYMLINK_TARGET_MAX).
    pub fn create_symlink(&mut self, parent_id: u32, name: &[u8], target: &[u8]) -> FsResult<u32> {
        if target.is_empty() || target.len() as u32 > SYMLINK_TARGET_MAX {
            return Err(FsError::Invalid);
        }
        let id = self.create_child(parent_id, name, NODE_KIND_SYMLINK)?;
        // create_child set up one block of headroom; write the target in place.
        let mut node = self.read_node(id)?;
        let lba = node.extents[0].block;
        let mut buf = [0u8; BLOCK_SIZE];
        buf[..target.len()].copy_from_slice(target);
        self.write_data_block(lba, &buf)?;
        node.size_bytes = target.len() as u32;
        self.write_node(id, &node)?;
        Ok(id)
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

    /// Add a hard link at parent/new_name to an existing file. The
    /// target must be a file (not a dir — directory hard-links would
    /// allow cycles). Increments link_count; the node is not freed
    /// until link_count reaches 0.
    pub fn link(&mut self, target_id: u32, parent_id: u32, new_name: &[u8]) -> FsResult<()> {
        if self.dev.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        self.validate_name(new_name)?;
        let parent = self.read_node(parent_id)?;
        if parent.kind != NODE_KIND_DIR {
            return Err(FsError::NotADir);
        }
        if self.find_in_dir(&parent, new_name).is_ok() {
            return Err(FsError::NameExists);
        }
        let mut target = self.read_node(target_id)?;
        if target.kind != NODE_KIND_FILE && target.kind != NODE_KIND_SYMLINK {
            return Err(FsError::Invalid);
        }
        target.link_count += 1;
        self.write_node(target_id, &target)?;
        // Append the same node id to the parent's child list — but
        // we need the directory entry to use a *different* visible
        // name. v3's dir-entry shape is just a u32 child id; the
        // child's `name` field holds its name. So a "hard link"
        // here means `target_id` appears more than once in the
        // dir-children block, and the most recent name wins for
        // lookup. That matches POSIX where link(2) creates a new
        // dirent pointing at the same inode but doesn't rename
        // the inode itself.
        //
        // To avoid the name collision we record the new name in a
        // copy of the target — but storing two names per node
        // doesn't fit in a fixed Node. v3's compromise: hard links
        // share both the inode AND the name. Renaming via link(2)
        // is therefore not supported; the name passed in must
        // equal target's existing name. Future slice: dirent table.
        if new_name != target.name_bytes() {
            target.link_count -= 1;
            self.write_node(target_id, &target)?;
            return Err(FsError::Invalid);
        }
        self.dir_add_child(parent_id, target_id)?;
        Ok(())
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
        self.dir_remove_child(parent_id, target.node_id)?;
        let mut node = target.node;
        if node.link_count > 1 {
            node.link_count -= 1;
            self.write_node(target.node_id, &node)?;
        } else {
            self.free_node_extents(&node)?;
            let mut zero = Node::unused();
            zero.parent_id = INVALID_NODE_ID;
            self.write_node(target.node_id, &zero)?;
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

        let old_blocks = node.total_blocks();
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

    /// Execute a file-data mutation (`write_at` or `truncate`) using journaled
    /// Copy-on-Write:
    ///
    /// 1. Plan & allocate fresh unpinned blocks in-memory (no disk writes yet,
    ///    so `NoSpaceData` / `NoSpaceExtents` leaves on-disk state untouched).
    /// 2. Populate every newly allocated LBA on disk and stage its CRC in
    ///    `self.crc_table` (rolling back in-memory bitmap + CRCs on error).
    /// 3. Free replaced/shrunk old LBAs in the live bitmap (they remain pinned
    ///    by any active snapshot) and atomically commit `node_block +
    ///    bitmap_block + dirty CRC blocks` through the journal.
    fn mutate_file_cow(&mut self, node_id: u32, old_node: &Node, m: FileMutation<'_>) -> FsResult<()> {
        // Ensure any pre-existing dirty metadata starts clean so Phase-2
        // rollback restores exact pre-call disk state.
        self.sync()?;

        let old_n = (old_node.extent_count as usize).min(MAX_INLINE_EXTENTS);
        let old_exts = &old_node.extents[..old_n];
        let old_total_blocks = old_node.total_blocks();

        let plan = {
            let pinned_buf = self.read_pinned_bitmap_opt()?;
            plan_cow_extents(
                old_exts,
                m.target_blocks,
                m.cow_start,
                m.cow_end,
                pinned_buf.as_ref(),
                &mut self.bitmap,
            )?
        };

        // Phase 2: write every newly allocated CoW / growth block on disk and
        // stage its CRC in memory. Never mutates any old LBA.
        let new_exts = &plan.new_extents[..plan.new_extent_count];
        let write_start = m.write_offset as u64;
        let write_end = write_start + m.write_data.len() as u64;
        let zero_start = m.zero_start as u64;
        let zero_end = m.zero_end as u64;

        let phase2: FsResult<()> = (|| {
            let mut block_buf = [0u8; BLOCK_SIZE];
            for lb in 0..m.target_blocks {
                let new_lba = locate_block(new_exts, lb).ok_or(FsError::Corrupt)?;
                let old_lba = if lb < old_total_blocks {
                    Some(locate_block(old_exts, lb).ok_or(FsError::Corrupt)?)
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

                if let Some(src_lba) = old_lba {
                    if !full_overwrite {
                        self.read_data_block(src_lba, &mut block_buf)?;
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

                self.dev.write_block(new_lba, &block_buf).map_err(|_| FsError::Io)?;
                self.crc_table.set(new_lba, crc32(&block_buf));
            }
            Ok(())
        })();

        if let Err(e) = phase2 {
            undo_alloc_runs(&mut self.bitmap, &plan.alloc_runs[..plan.alloc_run_count]);
            self.bitmap.mark_clean();
            self.rollback_crc_for_runs(&plan.alloc_runs[..plan.alloc_run_count]);
            return Err(e);
        }

        // Phase 3: free replaced/shrunk old blocks in the live bitmap (any
        // active snapshot still pins them via its own bitmap copy) and commit
        // inode + bitmap + CRCs atomically via the journal.
        for lb in 0..old_total_blocks {
            let old_lba = locate_block(old_exts, lb).ok_or(FsError::Corrupt)?;
            let retained = lb < m.target_blocks && locate_block(new_exts, lb) == Some(old_lba);
            if !retained {
                self.bitmap.mark_free(old_lba);
            }
        }

        let mut new_node = *old_node;
        new_node.extents = plan.new_extents;
        new_node.extent_count = plan.new_extent_count as u32;
        new_node.size_bytes = m.new_size;

        self.commit_node_and_bitmap(node_id, &new_node)
    }
}
