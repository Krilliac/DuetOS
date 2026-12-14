#include "subsystems/win32/vmap_syscall.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "cpu/critical.h"
#include "cpu/percpu.h"
#include "log/klog.h"
#include "proc/process.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/paging.h"
#include "sched/sched.h"

namespace duetos::subsystems::win32
{

namespace
{

// ConfirmedUserTlbShootdown requires IF=1 so peer CPUs running sibling
// threads in the same AddressSpace can drain IPI-call mailboxes without
// deadlocking. Wrapping multi-page vmap protect/unmap loops once here
// avoids per-page sti/cli churn and keeps peer IPIs responsive between
// pages while restoring incoming IF on scope exit.
class ScopedIrqEnableForVmapShootdown
{
  public:
    ScopedIrqEnableForVmapShootdown()
    {
        const bool was_enabled = (arch::ReadRflags() & kRflagsIf) != 0;
        if (!was_enabled && CanEnableInterrupts())
        {
            arch::Sti();
            m_enabled_here = true;
        }
    }

    ~ScopedIrqEnableForVmapShootdown()
    {
        if (m_enabled_here)
        {
            arch::Cli();
        }
    }

    ScopedIrqEnableForVmapShootdown(const ScopedIrqEnableForVmapShootdown&) = delete;
    ScopedIrqEnableForVmapShootdown& operator=(const ScopedIrqEnableForVmapShootdown&) = delete;

  private:
    static constexpr u64 kRflagsIf = 1ULL << 9;

    static bool CanEnableInterrupts()
    {
        if (!cpu::BspInstalled() || sched::CurrentTask() == nullptr)
        {
            return false;
        }
        if (cpu::CriticalNesting() != 0 || arch::HardIrqNestDepth() != 0)
        {
            return false;
        }
        const cpu::PerCpu* self = cpu::CurrentCpu();
        if (self == nullptr || self->held_locks_count != 0)
        {
            return false;
        }
        return true;
    }

    bool m_enabled_here = false;
};

} // namespace

void DoVmap(arch::TrapFrame* frame)
{
    KLOG_TRACE_V("win32/vmap", "DoVmap: requested bytes", frame->rdi);
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        KLOG_WARN("win32/vmap", "DoVmap: no current Process");
        frame->rax = 0;
        return;
    }
    const u64 bytes = frame->rdi;
    if (bytes == 0)
    {
        KLOG_DEBUG("win32/vmap", "DoVmap: zero-byte request -> 0");
        frame->rax = 0;
        return;
    }
    if (bytes > (~u64(0) - (mm::kPageSize - 1)))
    {
        KLOG_WARN("win32/vmap", "DoVmap: byte-count rounding overflow");
        frame->rax = 0;
        return;
    }
    const u64 pages = (bytes + mm::kPageSize - 1) / mm::kPageSize;
    const u64 base = (pages != 0) ? core::VmapAllocPages(proc, pages, 1, false) : 0;
    if (base == 0)
    {
        KLOG_WARN_2V("win32/vmap", "DoVmap: arena cap exceeded", "pages", pages, "used",
                     static_cast<u64>(proc->vmap_pages_used));
        arch::SerialWrite("[sys] vmap oom pid=");
        arch::SerialWriteHex(proc->pid);
        arch::SerialWrite(" bytes=");
        arch::SerialWriteHex(bytes);
        arch::SerialWrite(" pages=");
        arch::SerialWriteHex(pages);
        arch::SerialWrite(" used=");
        arch::SerialWriteHex(proc->vmap_pages_used);
        arch::SerialWrite("\n");
        frame->rax = 0;
        return;
    }
    for (u64 i = 0; i < pages; ++i)
    {
        const mm::PhysAddr f = mm::AllocateFrame().value_or(mm::kNullFrame);
        if (f == mm::kNullFrame)
        {
            // OOM partway through — unwind mapped prefix and return the VA
            // range to the free-list only if every mapped page unmapped cleanly.
            bool all_unmapped = true;
            {
                ScopedIrqEnableForVmapShootdown irq_enable;
                for (u64 j = 0; j < i; ++j)
                {
                    const u64 va = base + j * mm::kPageSize;
                    (void)mm::AddressSpaceUnmapUserPage(proc->as, va);
                    if (mm::AddressSpaceProbePteRaw(proc->as, va) != 0)
                        all_unmapped = false;
                }
            }
            if (all_unmapped)
                core::VmapFreePages(proc, base, pages);
            arch::SerialWrite("[sys] vmap partial-oom pid=");
            arch::SerialWriteHex(proc->pid);
            arch::SerialWrite(" mapped=");
            arch::SerialWriteHex(i);
            arch::SerialWrite("/");
            arch::SerialWriteHex(pages);
            arch::SerialWrite("\n");
            KLOG_ERROR_2V("win32/vmap", "DoVmap: partial-OOM (mapping unwound)", "mapped", i, "wanted", pages);
            frame->rax = 0;
            return;
        }
        if (!mm::AddressSpaceMapUserPage(proc->as, base + i * mm::kPageSize, f,
                                         mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute))
        {
            mm::FreeFrame(f);
            bool all_unmapped = true;
            {
                ScopedIrqEnableForVmapShootdown irq_enable;
                for (u64 j = 0; j < i; ++j)
                {
                    const u64 va = base + j * mm::kPageSize;
                    (void)mm::AddressSpaceUnmapUserPage(proc->as, va);
                    if (mm::AddressSpaceProbePteRaw(proc->as, va) != 0)
                        all_unmapped = false;
                }
            }
            if (all_unmapped)
                core::VmapFreePages(proc, base, pages);
            KLOG_ERROR_2V("win32/vmap", "DoVmap: map refusal", "mapped", i, "wanted", pages);
            frame->rax = 0;
            return;
        }
    }
    arch::SerialWrite("[sys] vmap ok pid=");
    arch::SerialWriteHex(proc->pid);
    arch::SerialWrite(" va=");
    arch::SerialWriteHex(base);
    arch::SerialWrite(" pages=");
    arch::SerialWriteHex(pages);
    arch::SerialWrite("\n");
    KLOG_INFO_2V("win32/vmap", "DoVmap: ok", "va", base, "pages", pages);
    frame->rax = base;
}

void DoVunmap(arch::TrapFrame* frame)
{
    // v0: no-op with a range-validity check. A bump-only arena
    // can't free individual regions without turning into a real
    // allocator, so VirtualFree is documented as a leak.
    KLOG_TRACE_V("win32/vmap", "DoVunmap: va", frame->rdi);
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        KLOG_WARN("win32/vmap", "DoVunmap: no current Process");
        frame->rax = static_cast<u64>(-1);
        return;
    }
    const u64 va = frame->rdi;
    const u64 arena_end = proc->vmap_base + core::Process::kWin32VmapCapPages * mm::kPageSize;
    if (va < proc->vmap_base || va >= arena_end)
    {
        KLOG_WARN_V("win32/vmap", "DoVunmap: VA outside arena", va);
        frame->rax = static_cast<u64>(-1);
        return;
    }
    frame->rax = 0;
    KLOG_ONCE_INFO("win32/vmap", "DoVunmap: v0 leaks (no per-region free)");
}

// Win32 alloc-type / protection bits we recognise. The full set is
// well-documented in the SDK; we honour the ones whose semantics
// the kernel can enforce today.
namespace
{
constexpr u64 kMemCommit = 0x00001000ULL;
constexpr u64 kMemReserve = 0x00002000ULL;
constexpr u64 kMemDecommit = 0x00004000ULL;
constexpr u64 kMemRelease = 0x00008000ULL;
constexpr u64 kMemWriteWatch = 0x00200000ULL;

constexpr u64 kPageNoAccess = 0x01;
constexpr u64 kPageReadOnly = 0x02;
constexpr u64 kPageReadWrite = 0x04;
constexpr u64 kPageExecute = 0x10;
constexpr u64 kPageExecuteRead = 0x20;
constexpr u64 kPageExecuteReadWrite = 0x40;
constexpr u64 kPageGuard = 0x100;

bool TryCeilPagesForVmap(u64 size_bytes, u64& out_pages)
{
    if (size_bytes == 0 || size_bytes > (~u64(0) - (mm::kPageSize - 1)))
        return false;
    out_pages = (size_bytes + mm::kPageSize - 1) / mm::kPageSize;
    return out_pages > 0;
}

// Translate Win32 protection to AS page flags. Returns true on
// success; out_flags receives kPagePresent + kPageUser plus the
// matching read / write / execute bits. NOACCESS is mapped as
// "Present + User + NX, no Writable" — caller traps on read too
// because we can't fully clear Present without confusing the
// region tracker. v0 enforces W^X: any *EXECUTE* protection is
// rejected here (vmap pages stay NX).
//
// PAGE_GUARD combos (e.g. PAGE_READWRITE | PAGE_GUARD) are
// recognised: out_is_guard is set true and out_flags is forced
// to the NOACCESS shape (no Writable) so the first touch traps.
// The fault handler then strips the guard bit and re-applies the
// base protection via `Win32VmapPageGuardClear` (see below).
bool Win32ProtToPageFlags(u64 prot, u64& out_flags, bool& out_is_guard)
{
    out_is_guard = (prot & kPageGuard) != 0;
    const u64 base = prot & ~kPageGuard;
    out_flags = mm::kPagePresent | mm::kPageUser | mm::kPageNoExecute;
    switch (base)
    {
    case kPageNoAccess:
        // Closest we can get without confusing the region tracker.
        // A guard / NOACCESS region traps on write (no Writable),
        // and a future slice can extend the AS layer to clear
        // Present too.
        return true;
    case kPageReadOnly:
        // If guard-armed, keep the no-Writable shape. Otherwise the
        // user explicitly asked for read-only.
        return true;
    case kPageReadWrite:
        // Guard-armed: drop the Writable bit so the first write
        // faults. Otherwise install Writable as usual.
        if (!out_is_guard)
            out_flags |= mm::kPageWritable;
        return true;
    case kPageExecute:
    case kPageExecuteRead:
    case kPageExecuteReadWrite:
        // W^X — refuse any executable mapping in the heap arena.
        return false;
    default:
        // Unrecognised protection bit combination.
        return false;
    }
}

// Back-compat shim for callers that don't need the guard bit.
bool Win32ProtToPageFlags(u64 prot, u64& out_flags)
{
    bool unused = false;
    return Win32ProtToPageFlags(prot, out_flags, unused);
}

bool ProcessAllowsJitWx(const ::duetos::core::Process* proc)
{
    return proc != nullptr && proc->jit_wx_enabled && ::duetos::core::ProcessHasCap(proc, ::duetos::core::kCapJitCode);
}

bool IsWin32ExecProt(u64 prot)
{
    const u64 base = prot & ~kPageGuard;
    return base == kPageExecute || base == kPageExecuteRead || base == kPageExecuteReadWrite;
}

bool Win32JitProtToInitialState(u64 prot, u64& out_map_flags, bool& out_initial_exec, bool& out_is_guard)
{
    out_is_guard = (prot & kPageGuard) != 0;
    const u64 base = prot & ~kPageGuard;
    if (IsWin32ExecProt(prot))
    {
        // Guard pages are never combined with executable JIT pages.
        if (out_is_guard)
            return false;
        // Map initially RW+NX (never W+X); AddressSpaceMarkJitPage stamps
        // kPageUserJit and PAGE_EXECUTE/PAGE_EXECUTE_READ flips immediately to RX.
        out_map_flags = mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute;
        out_initial_exec = (base == kPageExecute || base == kPageExecuteRead);
        return true;
    }
    out_initial_exec = false;
    return Win32ProtToPageFlags(prot, out_map_flags, out_is_guard);
}

bool TryReserveJitPages(::duetos::core::Process* proc, u32 count)
{
    if (proc == nullptr || count == 0)
        return true;
    if (count > ::duetos::core::Process::kMaxJitPagesPerProcess)
        return false;
    u32 cur = __atomic_load_n(&proc->jit_pages_used, __ATOMIC_RELAXED);
    for (;;)
    {
        if (cur > ::duetos::core::Process::kMaxJitPagesPerProcess ||
            count > ::duetos::core::Process::kMaxJitPagesPerProcess - cur)
        {
            return false;
        }
        const u32 next = cur + count;
        if (__atomic_compare_exchange_n(&proc->jit_pages_used, &cur, next, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return true;
    }
}

void ReleaseJitPages(::duetos::core::Process* proc, u32 count)
{
    if (proc == nullptr || count == 0)
        return;
    u32 cur = __atomic_load_n(&proc->jit_pages_used, __ATOMIC_RELAXED);
    for (;;)
    {
        const u32 next = (count >= cur) ? 0u : (cur - count);
        if (__atomic_compare_exchange_n(&proc->jit_pages_used, &cur, next, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return;
    }
}

// VirtualProtect on pages outside any VirtualAlloc region — the loaded
// image, the thread stack, a preloaded DLL. Windows allows this on any
// committed page in the process; we only ever tracked VirtualAlloc
// regions, so every such call used to fail.
//
// That was not a cosmetic gap. MSVC's UCRT caches its resolved Win32
// thunks in a table inside its own .data, and guards each write with
// VirtualProtect(PAGE_READWRITE) / VirtualProtect(PAGE_READONLY),
// bailing out if either fails. A failure there makes
// __acrt_initialize_winapi_thunks fail, which fails __acrt_initialize,
// which fails __scrt_initialize_crt — and the CRT then aborts with
// __fastfail(FAST_FAIL_FATAL_APP_EXIT) before reaching main(). So this
// one missing fallback stopped essentially every MSVC-linked binary,
// however complete its imports were.
//
// Security: the range is gated to the user half and to pages already
// mapped in THIS process's address space (so a PE can only re-protect
// memory it already owns), and the flags still go through
// Win32ProtToPageFlags, which refuses every executable protection.
// Re-protecting a code page PAGE_READWRITE therefore drops it to
// writable+NX data — a downgrade, exactly as on Windows — and never
// yields a W+X page.
bool ProtectMappedRange(::duetos::core::Process* proc, u64 base_va, u64 size_bytes, u64 new_prot, u64 user_old_prot)
{
    if (proc == nullptr || proc->as == nullptr)
        return false;

    u64 new_flags = 0;
    bool is_guard = false;
    if (!Win32ProtToPageFlags(new_prot, new_flags, is_guard))
        return false;
    // Guard pages are bookkept per vmap region (r.guard_bits); outside
    // one there is nowhere to record the arming, and Win32VmapPageGuardClear
    // would never fire to un-arm it. Refuse rather than silently hand
    // back a page that traps once and never recovers.
    if (is_guard)
        return false;

    const u64 first = base_va & ~(mm::kPageSize - 1);
    const u64 end = base_va + size_bytes; // caller already rejected size 0
    if (end <= base_va)
        return false; // wrapped
    const u64 last = (end - 1) & ~(mm::kPageSize - 1);
    const u64 pages = ((last - first) / mm::kPageSize) + 1;

    // Bound the walk. 16 Ki pages = 64 MiB, comfortably above any real
    // VirtualProtect while keeping a bogus multi-GiB size from spinning
    // the kernel through millions of page-table probes.
    constexpr u64 kMaxPages = 16384;
    if (pages > kMaxPages)
        return false;
    if (!::duetos::mm::IsUserAddressRange(first, pages * mm::kPageSize))
        return false;

    // Two passes: probe every page first so a partially-applied
    // protection change is impossible. Windows fails the whole call if
    // any page in the range is not committed.
    for (u64 i = 0; i < pages; ++i)
    {
        if (::duetos::mm::AddressSpaceProbePteRaw(proc->as, first + i * mm::kPageSize) == 0)
            return false;
    }

    if (user_old_prot != 0)
    {
        u32 old = Win32ProtFromUserPte(::duetos::mm::AddressSpaceProbePteRaw(proc->as, first));
        if (!::duetos::mm::CopyToUser(reinterpret_cast<void*>(user_old_prot), &old, sizeof(old)))
            return false;
    }

    {
        ScopedIrqEnableForVmapShootdown irq_enable;
        for (u64 i = 0; i < pages; ++i)
        {
            ::duetos::mm::AddressSpaceProtectUserPage(proc->as, first + i * mm::kPageSize, new_flags);
        }
    }
    return true;
}

// Find an existing region whose [base_va, base_va + pages*4096)
// covers `va`. Returns the slot index or kCap on miss.
u64 FindRegionContaining(const ::duetos::core::Process* proc, u64 va)
{
    using ::duetos::core::Process;
    for (u64 i = 0; i < Process::kWin32VmapRegionCap; ++i)
    {
        const auto& r = proc->vmap_regions[i];
        if (!r.in_use)
            continue;
        if (va >= r.base_va && va < r.base_va + static_cast<u64>(r.pages) * mm::kPageSize)
            return i;
    }
    return Process::kWin32VmapRegionCap;
}

u64 FindFreeRegionSlot(const ::duetos::core::Process* proc)
{
    using ::duetos::core::Process;
    for (u64 i = 0; i < Process::kWin32VmapRegionCap; ++i)
        if (!proc->vmap_regions[i].in_use)
            return i;
    return Process::kWin32VmapRegionCap;
}

// Allocate frames + map for the page indices in `commit_mask`.
// Returns true on full success. On partial OOM, unmaps the pages
// that were mapped and returns false; the region's
// committed_bits stays unchanged on failure.
bool CommitPages(::duetos::core::Process* proc, ::duetos::core::Process::Win32VmapRegion& r, u32 commit_mask,
                 u64 page_flags, bool mark_jit = false, bool initial_exec = false)
{
    using namespace ::duetos::mm;
    u32 jit_needed = 0;
    if (mark_jit)
    {
        for (u32 i = 0; i < r.pages; ++i)
        {
            if ((commit_mask & (1u << i)) == 0)
                continue;
            if ((r.committed_bits & (1u << i)) == 0)
            {
                ++jit_needed;
            }
            else if (!UserPteIsJit(AddressSpaceProbePteRaw(proc->as, r.base_va + i * kPageSize)))
            {
                ++jit_needed;
            }
        }
        if (!TryReserveJitPages(proc, jit_needed))
            return false;
    }

    u32 mapped_mask = 0;
    for (u32 i = 0; i < r.pages; ++i)
    {
        if ((commit_mask & (1u << i)) == 0)
            continue;
        if ((r.committed_bits & (1u << i)) != 0)
            continue; // already committed — handled after all new allocations succeed
        const u64 va = r.base_va + i * kPageSize;
        auto f_r = AllocateFrame();
        if (!f_r)
        {
            // Roll back.
            ScopedIrqEnableForVmapShootdown irq_enable;
            for (u32 j = 0; j < i; ++j)
                if ((mapped_mask & (1u << j)) != 0)
                    AddressSpaceUnmapUserPage(proc->as, r.base_va + j * kPageSize);
            if (mark_jit)
                ReleaseJitPages(proc, jit_needed);
            return false;
        }
        const PhysAddr f = f_r.value();
        if (!AddressSpaceMapUserPage(proc->as, va, f, page_flags))
        {
            FreeFrame(f);
            ScopedIrqEnableForVmapShootdown irq_enable;
            for (u32 j = 0; j < i; ++j)
                if ((mapped_mask & (1u << j)) != 0)
                    AddressSpaceUnmapUserPage(proc->as, r.base_va + j * kPageSize);
            if (mark_jit)
                ReleaseJitPages(proc, jit_needed);
            return false;
        }
        mapped_mask |= (1u << i);
        if (mark_jit)
        {
            const bool marked = AddressSpaceMarkJitPage(proc->as, va);
            const bool flipped = marked && (!initial_exec || AddressSpaceFlipJitPage(proc->as, va, true));
            if (!flipped)
            {
                ScopedIrqEnableForVmapShootdown irq_enable;
                for (u32 j = 0; j <= i; ++j)
                    if ((mapped_mask & (1u << j)) != 0)
                        AddressSpaceUnmapUserPage(proc->as, r.base_va + j * kPageSize);
                ReleaseJitPages(proc, jit_needed);
                return false;
            }
        }
    }
    if (mark_jit)
    {
        for (u32 i = 0; i < r.pages; ++i)
        {
            if ((commit_mask & (1u << i)) == 0 || (r.committed_bits & (1u << i)) == 0)
                continue;
            const u64 va = r.base_va + i * kPageSize;
            const u64 existing_pte = AddressSpaceProbePteRaw(proc->as, va);
            if (!UserPteIsJit(existing_pte))
            {
                if ((existing_pte & kPageWritable) == 0 || (existing_pte & kPageNoExecute) == 0)
                {
                    ScopedIrqEnableForVmapShootdown irq_enable;
                    (void)AddressSpaceProtectUserPage(proc->as, va,
                                                      kPagePresent | kPageUser | kPageWritable | kPageNoExecute);
                }
                (void)AddressSpaceMarkJitPage(proc->as, va);
            }
            if (initial_exec)
                (void)AddressSpaceFlipJitPage(proc->as, va, true);
        }
    }
    r.committed_bits |= mapped_mask;
    return true;
}

// Returns true iff every targeted committed page actually unmapped (no live
// PTE remains — e.g. none pinned by an active AddressSpaceWriteLease). Any
// page that could not be unmapped keeps its bit set in `r.committed_bits`.
bool DecommitPages(::duetos::core::Process* proc, ::duetos::core::Process::Win32VmapRegion& r, u32 mask)
{
    bool all_unmapped = true;
    ScopedIrqEnableForVmapShootdown irq_enable;
    for (u32 i = 0; i < r.pages; ++i)
    {
        if ((mask & (1u << i)) != 0 && (r.committed_bits & (1u << i)) != 0)
        {
            const u64 va = r.base_va + i * ::duetos::mm::kPageSize;
            const u64 pte = ::duetos::mm::AddressSpaceProbePteRaw(proc->as, va);
            const bool was_jit = (pte & ::duetos::mm::kPageUserJit) != 0;
            if (::duetos::mm::AddressSpaceUnmapUserPage(proc->as, va) && was_jit)
                ReleaseJitPages(proc, 1);
            if (::duetos::mm::AddressSpaceProbePteRaw(proc->as, va) == 0)
            {
                r.committed_bits &= ~(1u << i);
                r.guard_bits &= ~(1u << i);
            }
            else
            {
                all_unmapped = false;
            }
        }
    }
    return all_unmapped;
}

bool CommitLargeRange(::duetos::core::Process* proc, ::duetos::core::Process::Win32VmapRegion& r, u32 first_page,
                      u32 last_page, u64 page_flags, bool mark_jit = false, bool initial_exec = false)
{
    using namespace ::duetos::mm;
    if (last_page < first_page || last_page > r.pages ||
        (last_page - first_page) > ::duetos::core::Process::kWin32VmapLargeCommitPagesMax)
        return false;
    u32 jit_needed = 0;
    if (mark_jit)
    {
        for (u32 i = first_page; i < last_page; ++i)
        {
            const u64 va = r.base_va + static_cast<u64>(i) * kPageSize;
            const u64 pte = AddressSpaceProbePteRaw(proc->as, va);
            if (pte == 0 || !UserPteIsJit(pte))
                ++jit_needed;
        }
        if (!TryReserveJitPages(proc, jit_needed))
            return false;
    }
    u32 mapped_end = first_page;
    bool had_existing = false;
    for (u32 i = first_page; i < last_page; ++i)
    {
        const u64 va = r.base_va + static_cast<u64>(i) * kPageSize;
        const u64 existing_pte = AddressSpaceProbePteRaw(proc->as, va);
        if (existing_pte != 0)
        {
            had_existing = true;
            continue;
        }
        auto f_r = AllocateFrame();
        if (!f_r)
        {
            ScopedIrqEnableForVmapShootdown irq_enable;
            for (u32 j = first_page; j < mapped_end; ++j)
                (void)AddressSpaceUnmapUserPage(proc->as, r.base_va + static_cast<u64>(j) * kPageSize);
            if (mark_jit)
                ReleaseJitPages(proc, jit_needed);
            return false;
        }
        const PhysAddr f = f_r.value();
        if (!AddressSpaceMapUserPage(proc->as, va, f, page_flags))
        {
            FreeFrame(f);
            ScopedIrqEnableForVmapShootdown irq_enable;
            for (u32 j = first_page; j < mapped_end; ++j)
                (void)AddressSpaceUnmapUserPage(proc->as, r.base_va + static_cast<u64>(j) * kPageSize);
            if (mark_jit)
                ReleaseJitPages(proc, jit_needed);
            return false;
        }
        mapped_end = i + 1;
        if (mark_jit)
        {
            const bool marked = AddressSpaceMarkJitPage(proc->as, va);
            const bool flipped = marked && (!initial_exec || AddressSpaceFlipJitPage(proc->as, va, true));
            if (!flipped)
            {
                ScopedIrqEnableForVmapShootdown irq_enable;
                for (u32 j = first_page; j < mapped_end; ++j)
                    (void)AddressSpaceUnmapUserPage(proc->as, r.base_va + static_cast<u64>(j) * kPageSize);
                ReleaseJitPages(proc, jit_needed);
                return false;
            }
        }
    }
    if (had_existing)
    {
        for (u32 i = first_page; i < last_page; ++i)
        {
            const u64 va = r.base_va + static_cast<u64>(i) * kPageSize;
            const u64 existing_pte = AddressSpaceProbePteRaw(proc->as, va);
            if (existing_pte == 0)
                continue;
            if (mark_jit)
            {
                if (!UserPteIsJit(existing_pte))
                {
                    if ((existing_pte & kPageWritable) == 0 || (existing_pte & kPageNoExecute) == 0)
                    {
                        ScopedIrqEnableForVmapShootdown irq_enable;
                        (void)AddressSpaceProtectUserPage(proc->as, va,
                                                          kPagePresent | kPageUser | kPageWritable | kPageNoExecute);
                    }
                    (void)AddressSpaceMarkJitPage(proc->as, va);
                }
                if (initial_exec)
                    (void)AddressSpaceFlipJitPage(proc->as, va, true);
            }
            else if ((existing_pte & kPageWritable) != (page_flags & kPageWritable))
            {
                ScopedIrqEnableForVmapShootdown irq_enable;
                (void)AddressSpaceProtectUserPage(proc->as, va, page_flags);
            }
        }
    }
    if (r.committed_hi_page == 0 || first_page < r.committed_lo_page)
        r.committed_lo_page = first_page;
    if (last_page > r.committed_hi_page)
        r.committed_hi_page = last_page;
    return true;
}

bool DecommitLargeRange(::duetos::core::Process* proc, ::duetos::core::Process::Win32VmapRegion& r, u32 first_page,
                        u32 last_page)
{
    using namespace ::duetos::mm;
    if (last_page <= first_page || r.committed_hi_page <= r.committed_lo_page)
        return true;
    const u32 lo = (first_page > r.committed_lo_page) ? first_page : r.committed_lo_page;
    const u32 hi = (last_page < r.committed_hi_page) ? last_page : r.committed_hi_page;
    if (lo >= hi)
        return true;
    bool all_unmapped = true;
    u32 pinned_lo = r.pages;
    u32 pinned_hi = 0;
    {
        ScopedIrqEnableForVmapShootdown irq_enable;
        for (u32 i = lo; i < hi; ++i)
        {
            const u64 va = r.base_va + static_cast<u64>(i) * kPageSize;
            const u64 pte = AddressSpaceProbePteRaw(proc->as, va);
            if (pte != 0)
            {
                const bool was_jit = (pte & kPageUserJit) != 0;
                if (AddressSpaceUnmapUserPage(proc->as, va) && was_jit)
                    ReleaseJitPages(proc, 1);
                if (AddressSpaceProbePteRaw(proc->as, va) != 0)
                {
                    all_unmapped = false;
                    if (i < pinned_lo)
                        pinned_lo = i;
                    if (i + 1 > pinned_hi)
                        pinned_hi = i + 1;
                }
            }
        }
    }
    if (all_unmapped)
    {
        if (lo <= r.committed_lo_page && hi >= r.committed_hi_page)
        {
            r.committed_lo_page = 0;
            r.committed_hi_page = 0;
        }
        else if (lo <= r.committed_lo_page)
        {
            r.committed_lo_page = hi;
        }
        else if (hi >= r.committed_hi_page)
        {
            r.committed_hi_page = lo;
        }
    }
    else
    {
        if (pinned_lo < r.committed_lo_page)
            r.committed_lo_page = pinned_lo;
        if (pinned_hi > r.committed_hi_page)
            r.committed_hi_page = pinned_hi;
    }
    return all_unmapped;
}

// Resolve a byte span [addr, addr + size_bytes) inside `r` to whole pages
// [out_first_page, out_first_page + out_pages), rounding addr down and
// addr + size_bytes up per Win32 VirtualAlloc/VirtualFree/VirtualProtect
// semantics. Rejects wraparound and out-of-region spans without overflow.
bool TryRegionPageSpan(const ::duetos::core::Process::Win32VmapRegion& r, u64 addr, u64 size_bytes, u64& out_first_page,
                       u64& out_pages)
{
    if (size_bytes == 0 || addr < r.base_va)
        return false;
    const u64 end_raw = addr + size_bytes;
    if (end_raw <= addr)
        return false;
    const u64 first_va = addr & ~(mm::kPageSize - 1);
    const u64 last_va = (end_raw - 1) & ~(mm::kPageSize - 1);
    if (first_va < r.base_va || last_va < first_va)
        return false;
    const u64 first_page = (first_va - r.base_va) / mm::kPageSize;
    const u64 pages = ((last_va - first_va) / mm::kPageSize) + 1;
    if (pages == 0 || pages > r.pages || first_page > (r.pages - pages))
        return false;
    out_first_page = first_page;
    out_pages = pages;
    return true;
}

void ProtectJitRegionPage(::duetos::core::Process* proc, u64 va, u64 new_prot, u64 new_flags, bool is_guard)
{
    using namespace ::duetos::mm;
    const u64 pte = AddressSpaceProbePteRaw(proc->as, va);
    if (pte == 0)
        return;
    const u64 base_prot = new_prot & ~kPageGuard;
    const bool to_exec = (base_prot == kPageExecute || base_prot == kPageExecuteRead);
    const bool to_rw = (base_prot == kPageExecuteReadWrite || (base_prot == kPageReadWrite && !is_guard));
    if (to_exec || to_rw)
    {
        if (!UserPteIsJit(pte))
        {
            if ((pte & kPageWritable) == 0 || (pte & kPageNoExecute) == 0)
            {
                (void)AddressSpaceProtectUserPage(proc->as, va,
                                                  kPagePresent | kPageUser | kPageWritable | kPageNoExecute);
            }
            (void)AddressSpaceMarkJitPage(proc->as, va);
        }
        (void)AddressSpaceFlipJitPage(proc->as, va, to_exec);
        return;
    }
    const bool was_jit = (pte & kPageUserJit) != 0;
    if (AddressSpaceProtectUserPage(proc->as, va, new_flags) && was_jit)
        ReleaseJitPages(proc, 1);
}

} // namespace

void DoVirtualAlloc(arch::TrapFrame* frame)
{
    using ::duetos::core::Process;
    Process* proc = ::duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 size_bytes = frame->rdi;
    const u64 alloc_type = frame->rsi;
    const u64 protection = frame->rdx;
    const u64 hint_va = frame->r10;

    if (size_bytes == 0)
    {
        frame->rax = 0;
        return;
    }
    if ((alloc_type & kMemWriteWatch) != 0)
    {
        // Reject — same as the legacy path.
        frame->rax = 0;
        return;
    }

    const u64 max_pages = proc->user_is_pe32 ? Process::kWin32VmapCapPages : Process::kWin32VmapHighCapPages;
    u64 pages64 = 0;
    if (!TryCeilPagesForVmap(size_bytes, pages64) || pages64 > max_pages)
    {
        frame->rax = 0;
        return;
    }
    const u32 pages = static_cast<u32>(pages64);

    const bool jit_allowed = ProcessAllowsJitWx(proc);
    const bool req_exec = IsWin32ExecProt(protection);
    if (req_exec && !jit_allowed)
    {
        frame->rax = 0;
        return;
    }

    u64 page_flags = 0;
    bool initial_exec = false;
    bool is_guard = false;
    const bool prot_ok = (jit_allowed && req_exec)
                             ? Win32JitProtToInitialState(protection, page_flags, initial_exec, is_guard)
                             : Win32ProtToPageFlags(protection, page_flags, is_guard);
    if (!prot_ok)
    {
        frame->rax = 0;
        return;
    }

    const bool reserve_only = (alloc_type & kMemCommit) == 0 && (alloc_type & kMemReserve) != 0;
    const bool commit_into_existing = (alloc_type & kMemCommit) != 0 && (alloc_type & kMemReserve) == 0 && hint_va != 0;
    const bool reserve_and_commit = !reserve_only && !commit_into_existing;

    // Serialise every vmap_regions[] lookup, slot claim, commit, and rollback
    // under the process VM transaction mutex (order: vm_transaction_lock ->
    // vmap_lock / AddressSpace lock) so sibling threads cannot double-claim a
    // slot or alias a VA across concurrent VirtualAlloc / VirtualFree calls.
    core::ScopedProcessVmTransaction vm_tx(proc);

    if (commit_into_existing)
    {
        // Find the matching region; commit the touched pages.
        const u64 idx = FindRegionContaining(proc, hint_va);
        if (idx == Process::kWin32VmapRegionCap)
        {
            frame->rax = 0;
            return;
        }
        auto& r = proc->vmap_regions[idx];
        u64 first_page = 0;
        u64 commit_pages = 0;
        if (!TryRegionPageSpan(r, hint_va, size_bytes, first_page, commit_pages))
        {
            frame->rax = 0;
            return;
        }
        const bool prev_is_jit = r.is_jit;
        if (req_exec)
            r.is_jit = true;
        const bool commit_as_jit =
            r.is_jit && jit_allowed && !is_guard && (req_exec || (protection & ~kPageGuard) == kPageReadWrite);
        const u64 last_page = first_page + commit_pages;
        if (r.pages <= Process::kWin32VmapRegionPagesMax)
        {
            static_assert(Process::kWin32VmapRegionPagesMax <= 32, "commit_mask bit-shift requires region pages <= 32");
            u32 commit_mask = 0;
            for (u64 i = first_page; i < last_page; ++i)
                commit_mask |= (1u << static_cast<u32>(i));
            if (!CommitPages(proc, r, commit_mask, page_flags, commit_as_jit, req_exec && initial_exec))
            {
                r.is_jit = prev_is_jit;
                frame->rax = 0;
                return;
            }
            r.protection = static_cast<u32>(protection);
            if (is_guard)
                r.guard_bits |= commit_mask;
            else
                r.guard_bits &= ~commit_mask;
        }
        else
        {
            if (is_guard || !CommitLargeRange(proc, r, static_cast<u32>(first_page), static_cast<u32>(last_page),
                                              page_flags, commit_as_jit, req_exec && initial_exec))
            {
                r.is_jit = prev_is_jit;
                frame->rax = 0;
                return;
            }
            r.protection = static_cast<u32>(protection);
        }
        frame->rax = r.base_va + first_page * mm::kPageSize;
        return;
    }

    if (pages > Process::kWin32VmapRegionPagesMax &&
        (is_guard || (reserve_and_commit && pages > Process::kWin32VmapLargeCommitPagesMax)))
    {
        frame->rax = 0;
        return;
    }

    // Fresh reservation. Align base VA to Windows' 64 KiB allocation
    // granularity (dwAllocationGranularity = 65536 = 16 pages) so
    // VirtualAlloc / MapViewOfFile callers that mask returned bases to
    // dwAllocationGranularity (e.g. Rust memmap2's VirtualProtect path)
    // always hit the exact start of their region.
    //
    // Route large 64-bit reservations (> 16 MiB) straight to the high-VA
    // arena so multi-hundred-MiB engine reserves (e.g. UnityPlayer.dll
    // 512 MiB MEM_RESERVE) never starve the low 256 MiB arena shared with
    // DoVmap and fiber stacks. Smaller 64-bit requests try the low arena
    // first for backward compatibility and spill over to the high arena if
    // the low arena fills up. 32-bit PE32 stays strictly inside low VA.
    constexpr u64 kAllocGranularityPages = 16;
    constexpr u64 kLowArenaPreferredMaxPages = 4096; // 16 MiB
    const u64 slot = FindFreeRegionSlot(proc);
    if (slot == Process::kWin32VmapRegionCap)
    {
        frame->rax = 0;
        return;
    }

    u64 region_base_va = 0;
    const bool try_low_arena = proc->user_is_pe32 || pages <= kLowArenaPreferredMaxPages;
    if (try_low_arena)
    {
        region_base_va = core::VmapAllocPages(proc, pages, kAllocGranularityPages, false);
    }
    if (region_base_va == 0 && !proc->user_is_pe32)
    {
        region_base_va = core::VmapAllocPages(proc, pages, kAllocGranularityPages, true);
    }
    if (region_base_va == 0)
    {
        frame->rax = 0;
        return;
    }

    auto& r = proc->vmap_regions[slot];
    r.in_use = true;
    r.is_jit = req_exec;
    r.base_va = region_base_va;
    r.pages = pages;
    r.protection = static_cast<u32>(protection);
    r.committed_bits = 0;
    r.guard_bits = 0;
    r.committed_lo_page = 0;
    r.committed_hi_page = 0;

    if (reserve_and_commit)
    {
        bool ok = false;
        if (pages <= Process::kWin32VmapRegionPagesMax)
        {
            u32 mask = 0;
            for (u32 i = 0; i < pages; ++i)
                mask |= (1u << i);
            ok = CommitPages(proc, r, mask, page_flags, r.is_jit, initial_exec);
            if (ok && is_guard)
                r.guard_bits = mask;
        }
        else
        {
            ok = CommitLargeRange(proc, r, 0, pages, page_flags, r.is_jit, initial_exec);
        }
        if (!ok)
        {
            // Unwind the reservation and return the VA range to the free-list
            // only if every page in the unwound range is confirmed unmapped.
            const u64 failed_va = r.base_va;
            const u64 failed_pages = r.pages;
            bool all_unmapped = true;
            if (proc->as != nullptr)
            {
                const u64 probe_pages = failed_pages;
                for (u64 i = 0; i < probe_pages; ++i)
                {
                    if (mm::AddressSpaceProbePteRaw(proc->as, failed_va + i * mm::kPageSize) != 0)
                    {
                        all_unmapped = false;
                        break;
                    }
                }
            }
            r.in_use = false;
            r.is_jit = false;
            r.base_va = 0;
            r.pages = 0;
            r.protection = 0;
            r.committed_bits = 0;
            r.guard_bits = 0;
            r.committed_lo_page = 0;
            r.committed_hi_page = 0;
            if (all_unmapped)
                core::VmapFreePages(proc, failed_va, failed_pages);
            frame->rax = 0;
            return;
        }
    }
    frame->rax = r.base_va;
}

u32 Win32ProtFromUserPte(u64 pte)
{
    if ((pte & mm::kPagePresent) == 0)
        return kPageNoAccess;
    const bool writable = (pte & mm::kPageWritable) != 0;
    // Image code pages (and a JIT page currently flipped to X) are
    // present without NX. W^X keeps writable+executable from ever being
    // mapped, but report it faithfully if it were.
    if ((pte & mm::kPageNoExecute) == 0)
        return writable ? kPageExecuteReadWrite : kPageExecuteRead;
    return writable ? kPageReadWrite : kPageReadOnly;
}

bool Win32VmapRangeOverlapsTracked(const ::duetos::core::Process* proc, u64 lo, u64 hi)
{
    using ::duetos::core::Process;
    if (proc == nullptr || hi <= lo)
        return false;
    for (u64 i = 0; i < Process::kWin32VmapRegionCap; ++i)
    {
        const auto& r = proc->vmap_regions[i];
        if (!r.in_use)
            continue;
        const u64 r_end = r.base_va + static_cast<u64>(r.pages) * mm::kPageSize;
        if (lo < r_end && r.base_va < hi)
            return true;
    }
    return false;
}

Win32VmapTrackedResult Win32VmapFreeTracked(::duetos::core::Process* proc, u64 base_va, u64 size_bytes, u64 free_type)
{
    using ::duetos::core::Process;
    const bool release = (free_type & kMemRelease) != 0;
    const bool decommit = (free_type & kMemDecommit) != 0;
    if (proc == nullptr || base_va == 0 || release == decommit) // both or neither — illegal mix
        return Win32VmapTrackedResult::Failed;

    const u64 idx = FindRegionContaining(proc, base_va);
    if (idx == Process::kWin32VmapRegionCap)
        return Win32VmapTrackedResult::NotTracked;
    auto& r = proc->vmap_regions[idx];

    if (release)
    {
        // Win32 contract: MEM_RELEASE requires size == 0 and
        // base_va == region.base_va.
        if (size_bytes != 0 || base_va != r.base_va)
        {
            return Win32VmapTrackedResult::Failed;
        }
        const u64 released_va = r.base_va;
        const u64 released_pages = r.pages;
        bool all_unmapped = false;
        if (r.pages <= Process::kWin32VmapRegionPagesMax)
        {
            u32 mask = 0;
            for (u32 i = 0; i < r.pages; ++i)
                mask |= (1u << i);
            all_unmapped = DecommitPages(proc, r, mask) && (r.committed_bits == 0);
            if (all_unmapped && proc->as != nullptr)
            {
                for (u32 i = 0; i < r.pages; ++i)
                {
                    if (mm::AddressSpaceProbePteRaw(proc->as, released_va + static_cast<u64>(i) * mm::kPageSize) != 0)
                    {
                        all_unmapped = false;
                        break;
                    }
                }
            }
        }
        else
        {
            all_unmapped = DecommitLargeRange(proc, r, 0, r.pages) && (r.committed_hi_page == 0);
        }
        // Never unlink the region or recycle its VA range if any page remains
        // mapped (e.g. pinned by an active AddressSpaceWriteLease).
        if (!all_unmapped)
        {
            return Win32VmapTrackedResult::Failed;
        }
        r.in_use = false;
        r.is_jit = false;
        r.base_va = 0;
        r.pages = 0;
        r.protection = 0;
        r.committed_bits = 0;
        r.guard_bits = 0;
        r.committed_lo_page = 0;
        r.committed_hi_page = 0;
        core::VmapFreePages(proc, released_va, released_pages);
        return Win32VmapTrackedResult::Ok;
    }

    // Reject size_bytes near 2^64 before +kPageSize-1 wraparound and check
    // bounds without integer overflow so huge sizes cannot slip past as 0.
    const u64 first_page = (base_va - r.base_va) / mm::kPageSize;
    u64 pages = (first_page < r.pages) ? (r.pages - first_page) : 0;
    if (size_bytes != 0)
    {
        if (!TryCeilPagesForVmap(size_bytes, pages))
        {
            return Win32VmapTrackedResult::Failed;
        }
        const u64 offset_in_page = base_va & (mm::kPageSize - 1);
        if (offset_in_page != 0 &&
            (size_bytes > (~u64(0) - offset_in_page) || !TryCeilPagesForVmap(size_bytes + offset_in_page, pages)))
        {
            return Win32VmapTrackedResult::Failed;
        }
    }
    if (pages == 0 || pages > r.pages || first_page > (r.pages - pages))
    {
        return Win32VmapTrackedResult::Failed;
    }
    bool all_unmapped = false;
    if (r.pages <= Process::kWin32VmapRegionPagesMax)
    {
        u32 mask = 0;
        for (u64 i = first_page; i < first_page + pages; ++i)
            mask |= (1u << i);
        all_unmapped = DecommitPages(proc, r, mask);
    }
    else
    {
        all_unmapped = DecommitLargeRange(proc, r, static_cast<u32>(first_page), static_cast<u32>(first_page + pages));
    }
    return all_unmapped ? Win32VmapTrackedResult::Ok : Win32VmapTrackedResult::Failed;
}

void DoVirtualFree(arch::TrapFrame* frame)
{
    using ::duetos::core::Process;
    Process* proc = ::duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    // Serialise release/decommit against concurrent VirtualAlloc / VirtualFree
    // / VirtualProtect on sibling threads so a VA range can never be recycled
    // while another thread is still unmapping or mutating it.
    core::ScopedProcessVmTransaction vm_tx(proc);
    frame->rax = Win32VmapFreeTracked(proc, frame->rdi, frame->rsi, frame->rdx) == Win32VmapTrackedResult::Ok ? 1 : 0;
}

Win32VmapTrackedResult Win32VmapProtectTracked(const ::duetos::core::Process* caller, ::duetos::core::Process* proc,
                                               u64 base_va, u64 size_bytes, u64 new_prot, u64 user_old_prot)
{
    using ::duetos::core::Process;
    if (caller == nullptr || proc == nullptr || base_va == 0 || size_bytes == 0)
        return Win32VmapTrackedResult::Failed;
    const u64 idx = FindRegionContaining(proc, base_va);
    if (idx == Process::kWin32VmapRegionCap)
        return Win32VmapTrackedResult::NotTracked;
    auto& r = proc->vmap_regions[idx];

    // Re-protecting another process's JIT region needs the caller's own JIT
    // authority, not just kCapDebug: the target's jit=1 + kCapJitCode say what
    // the TARGET may do to itself, and must not let a debugger that lacks
    // kCapJitCode mint (or revoke) RX in it. A JIT region's pages carry
    // kPageUserJit, which only the JIT path may flip, so the whole call is
    // refused rather than falling back to the plain NX path.
    if (r.is_jit && caller != proc && !::duetos::core::ProcessHasCap(caller, ::duetos::core::kCapJitCode))
    {
        return Win32VmapTrackedResult::Failed;
    }
    const bool jit_allowed = ProcessAllowsJitWx(proc);
    const bool req_exec = IsWin32ExecProt(new_prot);
    const bool use_jit = r.is_jit && jit_allowed;
    if (req_exec && !use_jit)
    {
        return Win32VmapTrackedResult::Failed;
    }

    u64 new_flags = 0;
    bool unused_initial_exec = false;
    bool is_guard = false;
    const bool prot_ok = (use_jit && req_exec)
                             ? Win32JitProtToInitialState(new_prot, new_flags, unused_initial_exec, is_guard)
                             : Win32ProtToPageFlags(new_prot, new_flags, is_guard);
    if (!prot_ok)
    {
        return Win32VmapTrackedResult::Failed;
    }

    // Reject size_bytes near 2^64 before +kPageSize-1 wraparound and check
    // bounds without integer overflow so huge sizes cannot wrap past cap.
    u64 pages = 0;
    if (!TryCeilPagesForVmap(size_bytes, pages))
    {
        return Win32VmapTrackedResult::Failed;
    }
    const u64 offset_in_page = base_va & (mm::kPageSize - 1);
    if (offset_in_page != 0 &&
        (size_bytes > (~u64(0) - offset_in_page) || !TryCeilPagesForVmap(size_bytes + offset_in_page, pages)))
    {
        return Win32VmapTrackedResult::Failed;
    }
    const u64 first_page = (base_va - r.base_va) / mm::kPageSize;
    if (pages > r.pages || first_page > (r.pages - pages))
    {
        return Win32VmapTrackedResult::Failed;
    }
    if (r.pages > Process::kWin32VmapRegionPagesMax && (is_guard || pages > Process::kWin32VmapLargeCommitPagesMax))
    {
        return Win32VmapTrackedResult::Failed;
    }

    const u64 base_new_prot = new_prot & ~kPageGuard;
    const bool jit_needs_tag = use_jit && (req_exec || (base_new_prot == kPageReadWrite && !is_guard));
    u32 jit_retag_reserved = 0;
    if (jit_needs_tag)
    {
        for (u64 i = 0; i < pages; ++i)
        {
            const u32 page_idx = static_cast<u32>(first_page + i);
            if (r.pages <= Process::kWin32VmapRegionPagesMax && (r.committed_bits & (1u << page_idx)) == 0)
                continue;
            const u64 va = r.base_va + static_cast<u64>(page_idx) * mm::kPageSize;
            const u64 pte = ::duetos::mm::AddressSpaceProbePteRaw(proc->as, va);
            if (pte != 0 && !::duetos::mm::UserPteIsJit(pte))
                ++jit_retag_reserved;
        }
        if (!TryReserveJitPages(proc, jit_retag_reserved))
        {
            return Win32VmapTrackedResult::Failed;
        }
    }

    // GAP: the tracker keeps one protection per region, so after a
    // sub-range protect OldProtect for a page outside that sub-range is the
    // last protection set anywhere in the region — revisit with per-page
    // protection bookkeeping.
    const u32 prev_prot = r.protection;
    if (user_old_prot != 0)
    {
        u32 v = prev_prot;
        if (!::duetos::mm::CopyToUser(reinterpret_cast<void*>(user_old_prot), &v, sizeof(v)))
        {
            ReleaseJitPages(proc, jit_retag_reserved);
            return Win32VmapTrackedResult::OutFault;
        }
    }

    {
        ScopedIrqEnableForVmapShootdown irq_enable;
        if (r.pages <= Process::kWin32VmapRegionPagesMax)
        {
            u32 touched_mask = 0;
            for (u32 i = 0; i < pages; ++i)
            {
                const u32 page_idx = static_cast<u32>(first_page) + i;
                // GAP: Windows fails VirtualProtect / NtProtectVirtualMemory
                // on reserved-only pages; here they are skipped and the call
                // succeeds — revisit if a caller depends on that failure.
                if ((r.committed_bits & (1u << page_idx)) == 0)
                    continue; // not committed — protection is a future-on-commit hint
                const u64 va = r.base_va + page_idx * mm::kPageSize;
                if (use_jit)
                    ProtectJitRegionPage(proc, va, new_prot, new_flags, is_guard);
                else
                    ::duetos::mm::AddressSpaceProtectUserPage(proc->as, va, new_flags);
                touched_mask |= (1u << page_idx);
            }
            r.protection = static_cast<u32>(new_prot);
            if (is_guard)
                r.guard_bits |= touched_mask;
            else
                r.guard_bits &= ~touched_mask;
        }
        else
        {
            for (u64 i = 0; i < pages; ++i)
            {
                const u64 va = r.base_va + (first_page + i) * mm::kPageSize;
                if (::duetos::mm::AddressSpaceProbePteRaw(proc->as, va) == 0)
                    continue;
                if (use_jit)
                    ProtectJitRegionPage(proc, va, new_prot, new_flags, is_guard);
                else
                    ::duetos::mm::AddressSpaceProtectUserPage(proc->as, va, new_flags);
            }
            r.protection = static_cast<u32>(new_prot);
        }
    }
    return Win32VmapTrackedResult::Ok;
}

void DoVirtualProtect(arch::TrapFrame* frame)
{
    using ::duetos::core::Process;
    Process* proc = ::duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 base_va = frame->rdi;
    const u64 size_bytes = frame->rsi;
    const u64 new_prot = frame->rdx;
    const u64 user_old_prot = frame->r10;

    if (base_va == 0 || size_bytes == 0)
    {
        frame->rax = 0;
        return;
    }
    core::ScopedProcessVmTransaction vm_tx(proc);
    const Win32VmapTrackedResult tracked =
        Win32VmapProtectTracked(proc, proc, base_va, size_bytes, new_prot, user_old_prot);
    if (tracked == Win32VmapTrackedResult::NotTracked)
    {
        // Not a VirtualAlloc region — the loaded image, the thread
        // stack or a preloaded DLL. Protect it through the process
        // address space directly; see ProtectMappedRange for why
        // failing here broke every MSVC CRT's startup.
        frame->rax = ProtectMappedRange(proc, base_va, size_bytes, new_prot, user_old_prot) ? 1 : 0;
        return;
    }
    frame->rax = tracked == Win32VmapTrackedResult::Ok ? 1 : 0;
}

bool Win32VmapPageGuardClear(u64 cr2)
{
    using ::duetos::core::Process;
    Process* proc = ::duetos::core::CurrentProcess();
    if (proc == nullptr)
        return false;
    ::duetos::core::ScopedProcessVmTransaction vm_tx(proc);
    const u64 idx = FindRegionContaining(proc, cr2);
    if (idx == Process::kWin32VmapRegionCap)
        return false;
    auto& r = proc->vmap_regions[idx];
    const u64 page_off = (cr2 - r.base_va) / mm::kPageSize;
    if (page_off >= r.pages || r.pages > Process::kWin32VmapRegionPagesMax)
        return false;
    const u32 page_idx = static_cast<u32>(page_off);
    if ((r.guard_bits & (1u << page_idx)) == 0)
        return false; // not guard-armed
    if ((r.committed_bits & (1u << page_idx)) == 0)
        return false; // uncommitted — fault is legitimate
    // Strip the guard bit from the stored protection and re-derive
    // the page flags. If translation rejects (shouldn't — the base
    // was validated at alloc/protect time), bail and let the normal
    // fault path handle the access.
    const u64 base_prot = static_cast<u64>(r.protection) & ~kPageGuard;
    u64 base_flags = 0;
    if (!Win32ProtToPageFlags(base_prot, base_flags))
        return false;
    {
        ScopedIrqEnableForVmapShootdown irq_enable;
        ::duetos::mm::AddressSpaceProtectUserPage(proc->as, r.base_va + page_idx * mm::kPageSize, base_flags);
    }
    r.guard_bits &= ~(1u << page_idx);
    return true;
}

void Win32VmapUnmapAndFreePages(::duetos::core::Process* proc, u64 base_va, u64 pages)
{
    if (proc == nullptr || base_va == 0 || pages == 0)
        return;
    bool all_unmapped = true;
    if (proc->as != nullptr)
    {
        ScopedIrqEnableForVmapShootdown irq_enable;
        for (u64 i = 0; i < pages; ++i)
        {
            const u64 va = base_va + i * ::duetos::mm::kPageSize;
            (void)::duetos::mm::AddressSpaceUnmapUserPage(proc->as, va);
            if (::duetos::mm::AddressSpaceProbePteRaw(proc->as, va) != 0)
                all_unmapped = false;
        }
    }
    // Never return a VA range to the free-list while any page still has a live
    // PTE (e.g. pinned by an active AddressSpaceWriteLease).
    if (all_unmapped)
        ::duetos::core::VmapFreePages(proc, base_va, pages);
}

} // namespace duetos::subsystems::win32
