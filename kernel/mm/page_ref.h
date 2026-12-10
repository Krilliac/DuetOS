#pragma once

#include "mm/frame_allocator.h"
#include "util/types.h"

/*
 * DuetOS — per-physical-frame sharer counts.
 *
 * WHAT
 *   One u32 per 4 KiB frame of the direct map, counting owners IN
 *   ADDITION to the first. A frame that was never shared has count 0 and
 *   costs nothing beyond its slot. Owners are user mappings (the AS region
 *   ledger), the page cache, and the global vDSO vvar page.
 *
 * WHY
 *   Copy-on-write fork, MAP_SHARED anonymous memory across fork, and the
 *   page cache all map one frame from several places. Every place that
 *   used to FreeFrame() an owned user frame now calls PageRefRelease(),
 *   which frees only when the caller was the last owner.
 *
 * HOW
 *   The table (1 MiB for the 1 GiB direct map) is allocated lazily from
 *   the kernel heap on the first PageRefShare() and published with a
 *   release-CAS; until then every frame is implicitly exclusive and
 *   PageRefRelease() degenerates to FreeFrame(). All updates are lock-free
 *   CAS loops, so the counts may be read and changed under any VM lock
 *   (including the IRQ-saving regions_lock).
 *
 * Invariants
 *   - Only a current owner may PageRefShare() a frame (it hands a new
 *     reference to a new owner). That is what makes "count == 0" stable for
 *     the sole owner while it holds its own VM mutation lock.
 *   - A frame is returned to the allocator exactly once, by the release
 *     that observes count == 0.
 *   - Frames outside the tracked range can never be shared (PageRefShare
 *     returns false and callers fall back to copying).
 *
 * Context: any thread. PageRefShare may allocate the table on first use,
 * so its first call must come from task context (fork / mmap / spawn).
 * PageRefRelease may call FreeFrame and therefore follows FreeFrame's
 * context rules (not from NMI).
 */

namespace duetos::mm
{

/// Hand one additional reference on `frame` to a new owner. The caller must
/// already own a reference. Returns false (no state change) if the count
/// table is unavailable (heap OOM), `frame` is outside the tracked direct
/// map, or the count would saturate; callers then copy instead of sharing.
bool PageRefShare(PhysAddr frame);

/// Drop the caller's reference. Frees the frame when it was the last one.
void PageRefRelease(PhysAddr frame);

/// Snapshot of the number of OTHER owners (0 = the caller is exclusive).
/// Stable for the sole owner as long as it prevents its own forks (holds
/// its AS mutation lock); otherwise a hint only.
u32 PageRefSharers(PhysAddr frame);

/// True once the count table exists. Diagnostics / self-test only.
bool PageRefTableAvailable();

namespace page_ref_detail
{

/// Saturation ceiling for the extra-owner count. Reaching it makes further
/// PageRefShare calls fail (callers copy), so the count can never wrap.
inline constexpr u32 kMaxSharers = 0xFFFFFFF0u;

/// Pure step functions the kernel CAS loops apply; exposed for host tests.
constexpr bool ShareStep(u32 current, u32* next)
{
    if (current >= kMaxSharers)
        return false;
    *next = current + 1u;
    return true;
}

/// Returns true when the release frees the frame (count was 0); otherwise
/// writes the decremented count.
constexpr bool ReleaseStep(u32 current, u32* next)
{
    if (current == 0)
        return true;
    *next = current - 1u;
    return false;
}

} // namespace page_ref_detail

} // namespace duetos::mm
