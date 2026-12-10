/**
 * @file kernel/proc/user_stack.h
 * @brief Demand-grown ring-3 stacks: reservation descriptor + #PF service.
 *
 * A Win32 PE declares how much stack it wants in the Optional
 * Header (`SizeOfStackReserve` / `SizeOfStackCommit`). Windows
 * *reserves* that much address space and *commits* only the top of
 * it, growing the committed part a page at a time as the thread's
 * stack pointer walks down. DuetOS does the same, for the same
 * reason: committing a PE's full 1 MiB reserve up front would cost
 * 256 frames per spawn across every boot PE and every PE-compat
 * battery row, and almost all of it would never be touched.
 *
 * Each ring-3 Task that owns a demand-grown stack carries its own
 * reservation descriptor. It looks like this, growing from `top`:
 *
 *     guard_lo        reserve_lo         commit_lo            top
 *        |                 |                  |                |
 *        [  guard region ][ reserved, uncommitted ][ committed ]
 *        <--  fatal   -->  <-- grows on demand -->  <-- mapped -->
 *
 * A PE main thread uses the fixed `kUserStackTopVa`; secondary threads
 * use disjoint tops from the Win32 thread-stack arena. `reserve_lo`
 * comes from the requested reserve, clamped; `commit_lo` starts at
 * `top - requested commit` (clamped) and walks down as that Task faults.
 * `[guard_lo, reserve_lo)` is the guard region, which ordinary growth
 * may NEVER extend into, so a genuine runaway still dies loudly.
 *
 * Growth is deliberately narrow — see UserStackClassify. A
 * mis-classified fault that silently commits memory is worse than
 * a crash, so the only fault that grows is a not-present fault
 * naming the page immediately below the committed region, taken by
 * the thread whose own rsp is inside this reservation.
 *
 * Concurrency: the descriptor is Task-owned, and only the current Task
 * can service or pre-commit its stack. A second Task sharing the same
 * Process therefore cannot mutate this descriptor. Growth additionally
 * requires the current rsp to lie inside the descriptor (condition 4).
 * No stack lock is needed, which is important because mapping may enter
 * MM paths that cannot run under the scheduler spinlock. The address-space
 * reservation token provides the ownership check for every committed page;
 * an existing PTE is a hard mapping failure, never inferred as ours.
 */
#pragma once

#include "util/types.h"
#include "mm/uaccess_bounds.h"

namespace duetos::mm
{
struct AddressSpace;
class AddressSpaceReservationToken;
} // namespace duetos::mm

namespace duetos::core
{

/// One-past-last byte of a PE main-thread stack reservation.
/// Sits immediately below KUSER_SHARED_DATA (0x7FFE0000) so the
/// reservation can grow downward through the empty span between
/// the TLS trampoline page (0x73000000) and here without meeting
/// another fixed loader VA. Kept inside the loader-reserved band
/// (0x60000000..0x80000000) that PeLoad refuses to let an image
/// overlap.
inline constexpr u64 kUserStackTopVa = 0x7FFE0000ULL;

/// Clamp on `SizeOfStackReserve`. Address space is free, frames
/// are not — but an unbounded reservation would still let a
/// crafted PE push `reserve_lo` down into the TLS/TEB fixed VAs.
/// 4 MiB is 4x the Windows default and leaves 0x73000000+ clear.
inline constexpr u64 kUserStackReserveMax = 4ULL * 1024 * 1024;

/// Floor on the reservation. A PE that declares a tiny (or zero)
/// `SizeOfStackReserve` still gets at least the 64 KiB that the
/// pre-growth fixed stack handed every image, so nothing that used
/// to run regresses.
inline constexpr u64 kUserStackReserveMin = 64ULL * 1024;

/// Bounds on how much of the reservation is committed at spawn.
/// `SizeOfStackCommit` picks the value inside this window. Two
/// pages is the floor because ring-3 entry lands rsp near `top`
/// and the first prologue writes a shadow-save area below it; the
/// ceiling stops a PE from demanding its whole reserve at spawn
/// under the guise of "commit".
inline constexpr u64 kUserStackCommitMinPages = 2;
inline constexpr u64 kUserStackCommitMaxPages = 16;

/// Size of the guard region below the reservation, in pages.
///
/// One page detects the overflow just as well, but the region is
/// also the ONLY stack the STATUS_STACK_OVERFLOW handler has to run
/// on: Windows commits the guard at the moment it raises the
/// exception so the thread's __except can execute, and our
/// KiUserExceptionDispatcher -> __C_specific_handler -> RtlUnwindEx
/// tower needs more than 4 KiB to do that (measured: a single page
/// ran out inside the dispatcher and the second fault task-killed
/// the thread). Four pages leaves headroom without materially
/// widening the window in which an overflow is still detected — the
/// detection boundary is `reserve_lo`, unchanged.
inline constexpr u64 kUserStackGuardPages = 4;

/// How far below the committed region a fault may name and still
/// count as stack growth: exactly one page. MSVC emits a
/// `__chkstk` call for any frame >= 4 KiB, and `__chkstk` probes
/// the stack one page at a time downward, so every legitimate
/// growth fault is adjacent to the committed region. A fault that
/// skips uncommitted pages is a wild pointer, not a stack probe.
inline constexpr u64 kUserStackGrowStep = 4096;

/// Ceiling on a single UserStackCommitRange call. The largest
/// kernel-side user-stack write is the SEH frame (an
/// EXCEPTION_RECORD + a CONTEXT + alignment, well under 8 KiB), so
/// four pages is generous; the bound exists so a bug in a caller
/// cannot turn one call into a whole-reservation commit.
inline constexpr u64 kUserStackKernelCommitMax = 4;

/// Per-task ring-3 stack reservation. All-zero means "this Task has no
/// growable stack" (native ring-3 smoke payloads, ELF tasks and Linux
/// clone Tasks using caller-supplied stacks), and every fault classifies
/// as NotStack.
struct UserStackRange
{
    u64 top;        // one-past-last byte of the reservation
    u64 reserve_lo; // lowest VA that may ever be committed by growth
    u64 commit_lo;  // lowest VA currently committed
    u64 guard_lo;   // guard region occupies [guard_lo, reserve_lo)
    // Set once, the first time the guard region is hit. Windows
    // commits the guard at the moment it raises
    // STATUS_STACK_OVERFLOW so the thread's __except handler has
    // somewhere to run; we do the same. It is a ONE-SHOT: the
    // recursion that overflowed still dies (the classifier returns
    // Guard, never Grow), and a second runaway walks off the bottom
    // of the now-committed guard region into unmapped space, where
    // it classifies NotStack and takes the ordinary task-kill.
    bool guard_taken;
};

/// Outcome of classifying a ring-3 #PF against a stack reservation.
enum class UserStackFault : u8
{
    NotStack, // fault is unrelated to the stack reservation — caller
              // must fall through to its existing handling unchanged
    Grow,     // classification only: this fault warrants a commit
    Grew,     // a page was committed; retry the faulting instruction
    Guard,    // fault landed in the guard region — stack overflow, fatal
    Failed,   // growth was warranted but the commit could not be done
              // (frame OOM / AS frame budget). Treat as fatal.
};

/// Compute the reservation layout an image asking for
/// `reserve_bytes` / `commit_bytes` gets, applying every clamp
/// above. Both inputs come straight off the PE Optional Header and
/// are untrusted. `clamped` (optional, may be null) is set true
/// when a clamp actually changed the requested reserve, so the
/// caller can log it.
///
/// Defined inline (with UserStackClassify below) so both stay pure
/// and freestanding — no kernel headers, no allocation, no locking
/// — and can be unit-tested directly off this header. See
/// tests/host/test_user_stack.cpp.
inline UserStackRange UserStackPlanAt(u64 top, u64 reserve_bytes, u64 commit_bytes, bool* clamped)
{
    constexpr u64 kPage = 4096;
    constexpr u64 kCanonicalUserTopExclusive = ::duetos::mm::kUserVaTopExclusive;
    auto align_up = [](u64 v)
    {
        if (v > ~u64{0} - (kPage - 1))
        {
            return ~u64{0} & ~(kPage - 1);
        }
        return (v + kPage - 1) & ~(kPage - 1);
    };

    const u64 requested_reserve = align_up(reserve_bytes);
    u64 reserve = requested_reserve;
    if (reserve < kUserStackReserveMin)
    {
        reserve = kUserStackReserveMin;
    }
    if (reserve > kUserStackReserveMax)
    {
        reserve = kUserStackReserveMax;
    }
    if (clamped != nullptr)
    {
        *clamped = (reserve != requested_reserve);
    }

    // Initial commit: honour SizeOfStackCommit, but inside the
    // [min, max] window and never past the reservation itself.
    u64 commit_pages = align_up(commit_bytes) / kPage;
    if (commit_pages < kUserStackCommitMinPages)
    {
        commit_pages = kUserStackCommitMinPages;
    }
    if (commit_pages > kUserStackCommitMaxPages)
    {
        commit_pages = kUserStackCommitMaxPages;
    }
    if (commit_pages * kPage > reserve)
    {
        commit_pages = reserve / kPage;
    }

    const u64 guard_bytes = kUserStackGuardPages * kPage;
    if ((top & (kPage - 1)) != 0 || top > kCanonicalUserTopExclusive || top < reserve + guard_bytes)
    {
        if (clamped != nullptr)
        {
            *clamped = true;
        }
        return UserStackRange{};
    }

    UserStackRange r{};
    r.top = top;
    r.reserve_lo = top - reserve;
    r.commit_lo = top - commit_pages * kPage;
    r.guard_lo = r.reserve_lo - kUserStackGuardPages * kPage;
    r.guard_taken = false;
    return r;
}

/// Main-thread convenience wrapper. Secondary thread arenas call
/// UserStackPlanAt with their disjoint per-task top.
inline UserStackRange UserStackPlan(u64 reserve_bytes, u64 commit_bytes, bool* clamped)
{
    return UserStackPlanAt(kUserStackTopVa, reserve_bytes, commit_bytes, clamped);
}

/// Validate every bound the mapping and reaper loops rely on. This stays
/// pure and freestanding so teardown can reject a corrupted descriptor
/// before it becomes an unbounded VA walk.
inline bool UserStackRangeIsValid(const UserStackRange& s)
{
    constexpr u64 kPage = 4096;
    constexpr u64 kCanonicalUserTopExclusive = ::duetos::mm::kUserVaTopExclusive;
    const u64 fields = s.top | s.reserve_lo | s.commit_lo | s.guard_lo;
    if (s.top == 0 || s.top > kCanonicalUserTopExclusive || (fields & (kPage - 1)) != 0)
    {
        return false;
    }
    if (s.guard_lo >= s.reserve_lo || s.reserve_lo >= s.top || s.commit_lo >= s.top)
    {
        return false;
    }
    if (s.reserve_lo - s.guard_lo != kUserStackGuardPages * kPage)
    {
        return false;
    }
    const u64 reserve = s.top - s.reserve_lo;
    if (reserve < kUserStackReserveMin || reserve > kUserStackReserveMax)
    {
        return false;
    }
    const u64 commit_floor = s.guard_taken ? s.guard_lo : s.reserve_lo;
    return s.commit_lo >= commit_floor;
}

/// True only when both descriptors are valid and their complete owned
/// windows (guard included) do not overlap. Address spaces are deliberately
/// not part of this pure helper; the scheduler compares those first.
inline bool UserStackRangesDisjoint(const UserStackRange& a, const UserStackRange& b)
{
    if (!UserStackRangeIsValid(a) || !UserStackRangeIsValid(b))
    {
        return false;
    }
    return a.top <= b.guard_lo || b.top <= a.guard_lo;
}

/// Decide what a ring-3 page fault means for `s`. Pure — no
/// mapping, no allocation, no locking — so the decision can be
/// unit-tested exhaustively without a live address space.
///
/// `fault_va` is cr2, `err_code` the #PF error code, `rsp` the
/// faulting thread's stack pointer from the trap frame.
///
/// Returns Guard for any fault inside the guard region
/// `[guard_lo, reserve_lo)`.
/// Returns Grow only when ALL of:
///   1. the fault is not-present (err bit 0 clear) — a protection
///      fault on an already-committed stack page is a real error;
///   2. `reserve_lo <= fault_va < commit_lo` — inside the
///      reservation but not yet committed;
///   3. `commit_lo - fault_va <= kUserStackGrowStep` — the fault
///      names the page immediately below the committed region;
///   4. `reserve_lo <= rsp <= top` — the faulting thread is the one
///      actually running on this stack.
/// Everything else is NotStack and the caller's existing
/// behaviour applies untouched.
inline UserStackFault UserStackClassify(const UserStackRange& s, u64 fault_va, u64 err_code, u64 rsp)
{
    if (s.top == 0)
    {
        return UserStackFault::NotStack; // no growable stack on this Task
    }

    // The guard region is checked FIRST and independently of the
    // error code: whatever the access was, landing there means the
    // thread walked off the bottom of its own reservation.
    if (fault_va >= s.guard_lo && fault_va < s.reserve_lo)
    {
        return UserStackFault::Guard;
    }

    // Condition 1 — a present-bit-set fault is a protection
    // violation on an already-committed page (write to RO, NX
    // fetch). Never growth.
    if ((err_code & 0x1u) != 0)
    {
        return UserStackFault::NotStack;
    }
    // Condition 2 — inside the reservation, below the committed edge.
    if (fault_va < s.reserve_lo || fault_va >= s.commit_lo)
    {
        return UserStackFault::NotStack;
    }
    // Condition 3 — the page immediately below the committed edge.
    // A fault that skips over uncommitted pages is a wild pointer.
    if (s.commit_lo - fault_va > kUserStackGrowStep)
    {
        return UserStackFault::NotStack;
    }
    // Condition 4 — the faulting thread is the one running on THIS
    // stack: its rsp lies inside the reservation.
    //
    // The tempting phrasing is "the access is below rsp", and it is
    // wrong: only `push` / `call` fault below rsp. A compiler that
    // has already done `sub rsp, N` writes at `[rsp + k]`, so the
    // faulting address is at or ABOVE rsp — that is what a real
    // recursion looks like, and rejecting it would refuse every
    // growth a normal function prologue asks for. (Observed live:
    // cr2 = rsp on the first frame of a recursing PE.)
    //
    // Anchoring on rsp's own location instead is both correct and
    // stronger. The service path already selects only the current
    // Task's descriptor; this condition additionally proves that Task
    // is actually executing on the stack it is asking the kernel to
    // grow.
    if (rsp < s.reserve_lo || rsp > s.top)
    {
        return UserStackFault::NotStack;
    }
    return UserStackFault::Grow;
}

/// Classify (as above) against the CURRENT task's reservation and
/// act on the verdict: Grow becomes Grew (or Failed if the commit
/// could not be done), Guard commits the one-shot guard page so a
/// __except handler has room to run and still reports Guard.
UserStackFault UserStackServiceFault(u64 fault_va, u64 err_code, u64 rsp);

/// Commit every page covering `[lo, hi)` in the current task's
/// stack reservation, for a kernel-side write the thread cannot
/// fault in itself. The Win32 SEH dispatcher uses this: it builds
/// the EXCEPTION_RECORD + CONTEXT on the faulting thread's own
/// user stack via mm::CopyToUser, which pre-checks accessibility
/// and returns false rather than faulting — so exception delivery
/// itself can be the thing that needs a page.
///
/// Returns true if the whole range is committed on return (already
/// was, or now is). Returns false if the range is not wholly inside
/// the reservation, reaches more than `kUserStackKernelCommitMax`
/// pages past the committed edge, or a frame allocation fails.
bool UserStackCommitRange(u64 lo, u64 hi);

/// Release the exact AS reservation capability backing an owned descriptor.
/// The caller must have made the owning Task unreachable (or still be the
/// private/current owner during unwind) and must keep `as` alive. Only pages
/// tagged with `token` are retired; a foreign PTE at the same VA is an
/// invariant violation, never something this helper guesses it owns.
void UserStackReleaseOwnedMappings(mm::AddressSpace* as, const UserStackRange& stack,
                                   const mm::AddressSpaceReservationToken& token);

/// Human-readable name for a UserStackFault — boot-log use.
const char* UserStackFaultName(UserStackFault f);

// Permanent unmapped guard gap placed below every secondary thread stack's
// guard region. Even after a thread hits its guard page and
// UserStackServiceFault sets guard_taken = true and commits
// [guard_lo, reserve_lo) for SEH STATUS_STACK_OVERFLOW, [slot_lo, guard_lo)
// stays unreserved and unmapped so stack overrun cannot reach a sibling slot.
inline constexpr u64 kUserStackSlotGapPages = 4;
inline constexpr u64 kUserStackThreadArenaBase = 0x68000000ULL;
// Reserve an unmapped safety margin immediately below the main TEB at 0x70000000.
inline constexpr u64 kUserStackThreadArenaLimit = 0x70000000ULL - kUserStackSlotGapPages * kUserStackGrowStep;

/// Clamp and page-align a Win32 `dwStackSize` reserve hint for a secondary
/// thread stack. `0` selects the default `kUserStackReserveMin`.
inline u64 UserStackPlanThreadReserveBytes(u64 requested_reserve_bytes, bool* clamped)
{
    bool did_clamp = false;
    u64 reserve = requested_reserve_bytes;
    if (reserve == 0)
    {
        reserve = kUserStackReserveMin;
    }
    else if (reserve > kUserStackReserveMax)
    {
        reserve = kUserStackReserveMax;
        did_clamp = true;
    }
    else
    {
        const u64 rem = reserve & (kUserStackGrowStep - 1);
        if (rem != 0)
        {
            reserve += (kUserStackGrowStep - rem);
            did_clamp = true;
        }
        if (reserve < kUserStackReserveMin)
        {
            reserve = kUserStackReserveMin;
            did_clamp = true;
        }
        if (reserve > kUserStackReserveMax)
        {
            reserve = kUserStackReserveMax;
            did_clamp = true;
        }
    }
    if (clamped != nullptr)
    {
        *clamped = did_clamp;
    }
    return reserve;
}

/// Total virtual footprint occupied by one guarded thread stack slot, including
/// its permanent bottom inter-slot gap `[slot_lo, guard_lo)`, SEH guard region
/// `[guard_lo, reserve_lo)`, and stack reservation `[reserve_lo, top)`.
inline u64 UserStackThreadSlotFootprint(u64 requested_reserve_bytes, bool* clamped = nullptr)
{
    const u64 reserve = UserStackPlanThreadReserveBytes(requested_reserve_bytes, clamped);
    const u64 gap_bytes = kUserStackSlotGapPages * kUserStackGrowStep;
    const u64 guard_bytes = kUserStackGuardPages * kUserStackGrowStep;
    return gap_bytes + guard_bytes + reserve;
}

/// Plan a secondary thread's guarded stack starting at `slot_lo`:
///   [slot_lo, range.guard_lo)    -- unmapped inter-slot gap (`kUserStackSlotGapPages` pages)
///   [range.guard_lo, reserve_lo) -- SEH guard pages (`kUserStackGuardPages` pages)
///   [reserve_lo, range.top)      -- demand-grown stack reservation
inline UserStackRange UserStackPlanThreadAt(u64 slot_lo, u64 requested_reserve_bytes, u64 commit_bytes,
                                            bool* clamped = nullptr)
{
    if (slot_lo == 0 || (slot_lo & (kUserStackGrowStep - 1)) != 0)
    {
        if (clamped != nullptr)
        {
            *clamped = true;
        }
        return UserStackRange{};
    }
    bool reserve_clamped = false;
    const u64 reserve = UserStackPlanThreadReserveBytes(requested_reserve_bytes, &reserve_clamped);
    const u64 gap_bytes = kUserStackSlotGapPages * kUserStackGrowStep;
    const u64 guard_bytes = kUserStackGuardPages * kUserStackGrowStep;
    const u64 footprint = gap_bytes + guard_bytes + reserve;
    if (slot_lo > (~0ULL - footprint))
    {
        if (clamped != nullptr)
        {
            *clamped = true;
        }
        return UserStackRange{};
    }
    bool plan_clamped = false;
    const UserStackRange planned = UserStackPlanAt(slot_lo + footprint, reserve, commit_bytes, &plan_clamped);
    if (clamped != nullptr)
    {
        *clamped = reserve_clamped || plan_clamped;
    }
    return planned;
}

/// Process-scoped secondary-thread stack arena manager. Tracks contiguous
/// non-overlapping slots within `[base, limit)` so exited thread stack windows
/// can be reclaimed once their asynchronous address-space reservations clear.
struct UserStackArena
{
    static constexpr u32 kCapacity = 64;

    enum class SlotState : u8
    {
        Empty = 0,
        Allocated = 1,
        Reclaimable = 2,
        Probing = 3,
    };

    struct Slot
    {
        u64 lo;
        u64 hi;
        SlotState state;
    };

    u64 base;
    u64 limit;
    u64 bump_cursor;
    u32 count;
    Slot slots[kCapacity];

    void Init(u64 arena_base = kUserStackThreadArenaBase, u64 arena_limit = kUserStackThreadArenaLimit)
    {
        count = 0;
        for (u32 i = 0; i < kCapacity; ++i)
        {
            slots[i] = Slot{0, 0, SlotState::Empty};
        }
        if (arena_base == 0 || arena_base >= arena_limit || (arena_base & (kUserStackGrowStep - 1)) != 0 ||
            (arena_limit & (kUserStackGrowStep - 1)) != 0)
        {
            base = 0;
            limit = 0;
            bump_cursor = 0;
            return;
        }
        base = arena_base;
        limit = arena_limit;
        bump_cursor = arena_base;
    }

    bool CoalesceOneReclaimablePair()
    {
        for (u32 i = 0; i + 1 < count; ++i)
        {
            if (slots[i].state == SlotState::Reclaimable && slots[i + 1].state == SlotState::Reclaimable &&
                slots[i].hi == slots[i + 1].lo)
            {
                slots[i].hi = slots[i + 1].hi;
                for (u32 k = i + 1; k + 1 < count; ++k)
                {
                    slots[k] = slots[k + 1];
                }
                slots[--count] = Slot{0, 0, SlotState::Empty};
                return true;
            }
        }
        return false;
    }

    bool BeginReclaimProbe(u64 requested_reserve_bytes, u64 commit_bytes, u64 min_lo, u64* out_slot_lo,
                           u64* out_span_hi, UserStackRange* out_range)
    {
        if (out_slot_lo == nullptr || out_span_hi == nullptr || out_range == nullptr || base == 0 || limit <= base)
        {
            return false;
        }
        const u64 footprint = UserStackThreadSlotFootprint(requested_reserve_bytes, nullptr);
        const u64 gap_bytes = kUserStackSlotGapPages * kUserStackGrowStep;

        // Pass 1: prefer a single Reclaimable slot large enough without touching neighbors.
        for (u32 i = 0; i < count; ++i)
        {
            if (slots[i].lo < min_lo || slots[i].state != SlotState::Reclaimable)
            {
                continue;
            }
            if (slots[i].hi - slots[i].lo < footprint)
            {
                continue;
            }
            const UserStackRange planned =
                UserStackPlanThreadAt(slots[i].lo, requested_reserve_bytes, commit_bytes, nullptr);
            if (!UserStackRangeIsValid(planned) || planned.guard_lo != slots[i].lo + gap_bytes ||
                planned.top > slots[i].hi || planned.top > limit)
            {
                continue;
            }
            slots[i].state = SlotState::Probing;
            *out_slot_lo = slots[i].lo;
            *out_span_hi = slots[i].hi;
            *out_range = planned;
            return true;
        }

        // Pass 2: probe a contiguous run of Reclaimable slots spanning `footprint`.
        for (u32 i = 0; i < count; ++i)
        {
            if (slots[i].lo < min_lo || slots[i].state != SlotState::Reclaimable)
            {
                continue;
            }
            u32 j = i;
            while (j + 1 < count && slots[j + 1].state == SlotState::Reclaimable && slots[j].hi == slots[j + 1].lo)
            {
                ++j;
            }
            if (slots[j].hi - slots[i].lo >= footprint)
            {
                const UserStackRange planned =
                    UserStackPlanThreadAt(slots[i].lo, requested_reserve_bytes, commit_bytes, nullptr);
                if (UserStackRangeIsValid(planned) && planned.guard_lo == slots[i].lo + gap_bytes &&
                    planned.top <= slots[j].hi && planned.top <= limit)
                {
                    for (u32 k = i; k <= j; ++k)
                    {
                        slots[k].state = SlotState::Probing;
                    }
                    *out_slot_lo = slots[i].lo;
                    *out_span_hi = slots[j].hi;
                    *out_range = planned;
                    return true;
                }
            }
            i = j;
        }
        return false;
    }

    bool FinishReclaimProbeSuccess(u64 slot_lo, u64 probe_hi, u64 span_hi)
    {
        if (probe_hi <= slot_lo || probe_hi > span_hi)
        {
            return false;
        }
        auto find_probing_span = [&](u32* out_i, u32* out_j) -> bool
        {
            for (u32 i = 0; i < count; ++i)
            {
                if (slots[i].lo == slot_lo && slots[i].state == SlotState::Probing)
                {
                    u32 j = i;
                    while (slots[j].hi < span_hi && j + 1 < count && slots[j + 1].state == SlotState::Probing &&
                           slots[j].hi == slots[j + 1].lo)
                    {
                        ++j;
                    }
                    if (slots[j].hi == span_hi)
                    {
                        *out_i = i;
                        *out_j = j;
                        return true;
                    }
                    return false;
                }
            }
            return false;
        };

        u32 i = 0;
        u32 j = 0;
        if (!find_probing_span(&i, &j))
        {
            return false;
        }

        if (probe_hi == span_hi)
        {
            const u32 removed = j - i;
            slots[i] = Slot{slot_lo, span_hi, SlotState::Allocated};
            if (removed > 0)
            {
                for (u32 k = i + 1; k + removed < count; ++k)
                {
                    slots[k] = slots[k + removed];
                }
                for (u32 k = count - removed; k < count; ++k)
                {
                    slots[k] = Slot{0, 0, SlotState::Empty};
                }
                count -= removed;
            }
            return true;
        }

        if (j > i)
        {
            const u32 removed = j - i - 1;
            slots[i] = Slot{slot_lo, probe_hi, SlotState::Allocated};
            slots[i + 1] = Slot{probe_hi, span_hi, SlotState::Reclaimable};
            if (removed > 0)
            {
                for (u32 k = i + 2; k + removed < count; ++k)
                {
                    slots[k] = slots[k + removed];
                }
                for (u32 k = count - removed; k < count; ++k)
                {
                    slots[k] = Slot{0, 0, SlotState::Empty};
                }
                count -= removed;
            }
            return true;
        }

        if (count >= kCapacity)
        {
            (void)CoalesceOneReclaimablePair();
            if (!find_probing_span(&i, &j))
            {
                return false;
            }
        }
        if (count < kCapacity)
        {
            for (u32 k = count; k > i + 1; --k)
            {
                slots[k] = slots[k - 1];
            }
            ++count;
            slots[i] = Slot{slot_lo, probe_hi, SlotState::Allocated};
            slots[i + 1] = Slot{probe_hi, span_hi, SlotState::Reclaimable};
        }
        else
        {
            slots[i] = Slot{slot_lo, span_hi, SlotState::Allocated};
        }
        return true;
    }

    bool AbortReclaimProbe(u64 slot_lo, u64 span_hi)
    {
        for (u32 i = 0; i < count; ++i)
        {
            if (slots[i].lo == slot_lo && slots[i].state == SlotState::Probing)
            {
                u32 j = i;
                while (slots[j].hi < span_hi && j + 1 < count && slots[j + 1].state == SlotState::Probing &&
                       slots[j].hi == slots[j + 1].lo)
                {
                    ++j;
                }
                if (slots[j].hi != span_hi)
                {
                    return false;
                }
                for (u32 k = i; k <= j; ++k)
                {
                    slots[k].state = SlotState::Reclaimable;
                }
                return true;
            }
        }
        return false;
    }

    bool BumpAllocate(u64 requested_reserve_bytes, u64 commit_bytes, u64* out_slot_lo, UserStackRange* out_range)
    {
        if (out_slot_lo == nullptr || out_range == nullptr || base == 0 || limit <= base ||
            (bump_cursor & (kUserStackGrowStep - 1)) != 0 || bump_cursor < base || bump_cursor > limit)
        {
            return false;
        }
        const u64 footprint = UserStackThreadSlotFootprint(requested_reserve_bytes, nullptr);
        if (footprint > (limit - bump_cursor))
        {
            return false;
        }
        if (count >= kCapacity && !CoalesceOneReclaimablePair())
        {
            return false;
        }
        const UserStackRange planned =
            UserStackPlanThreadAt(bump_cursor, requested_reserve_bytes, commit_bytes, nullptr);
        const u64 gap_bytes = kUserStackSlotGapPages * kUserStackGrowStep;
        if (!UserStackRangeIsValid(planned) || planned.guard_lo != bump_cursor + gap_bytes || planned.top > limit)
        {
            return false;
        }
        slots[count++] = Slot{bump_cursor, planned.top, SlotState::Allocated};
        *out_slot_lo = bump_cursor;
        bump_cursor = planned.top;
        *out_range = planned;
        return true;
    }

    bool MarkReclaimable(u64 slot_lo)
    {
        for (u32 i = 0; i < count; ++i)
        {
            if (slots[i].lo == slot_lo && slots[i].state == SlotState::Allocated)
            {
                slots[i].state = SlotState::Reclaimable;
                return true;
            }
        }
        return false;
    }

    bool ReleaseUnusedAllocated(u64 slot_lo)
    {
        for (u32 i = 0; i < count; ++i)
        {
            if (slots[i].lo == slot_lo && slots[i].state == SlotState::Allocated)
            {
                if (i + 1 == count && slots[i].hi == bump_cursor)
                {
                    bump_cursor = slots[i].lo;
                    slots[--count] = Slot{0, 0, SlotState::Empty};
                }
                else
                {
                    slots[i].state = SlotState::Reclaimable;
                }
                return true;
            }
        }
        return false;
    }

    template <typename ReserveFn>
    bool AllocateWithProbe(u64 requested_reserve_bytes, u64 commit_bytes, ReserveFn&& reserve_fn, u64* out_slot_lo,
                           UserStackRange* out_range)
    {
        if (out_slot_lo == nullptr || out_range == nullptr)
        {
            return false;
        }
        u64 min_lo = base;
        for (;;)
        {
            u64 cand_lo = 0;
            u64 span_hi = 0;
            UserStackRange cand_range{};
            if (!BeginReclaimProbe(requested_reserve_bytes, commit_bytes, min_lo, &cand_lo, &span_hi, &cand_range))
            {
                break;
            }
            if (reserve_fn(cand_range.guard_lo, cand_range.top))
            {
                (void)FinishReclaimProbeSuccess(cand_lo, cand_range.top, span_hi);
                *out_slot_lo = cand_lo;
                *out_range = cand_range;
                return true;
            }
            (void)AbortReclaimProbe(cand_lo, span_hi);
            min_lo = cand_lo + kUserStackGrowStep;
        }

        u64 bump_lo = 0;
        UserStackRange bump_range{};
        if (!BumpAllocate(requested_reserve_bytes, commit_bytes, &bump_lo, &bump_range))
        {
            return false;
        }
        if (reserve_fn(bump_range.guard_lo, bump_range.top))
        {
            *out_slot_lo = bump_lo;
            *out_range = bump_range;
            return true;
        }
        (void)ReleaseUnusedAllocated(bump_lo);
        return false;
    }
};

} // namespace duetos::core
