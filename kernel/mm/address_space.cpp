/*
 * DuetOS — per-process address space: implementation.
 *
 * Companion to address_space.h — see there for the AddressSpace
 * struct and the kernel-half vs user-half split rules.
 *
 * WHAT
 *   An `AddressSpace` is one PML4 root + the bookkeeping needed
 *   to map/unmap pages into it. The kernel half (top 256 PML4
 *   entries) is shared across every AddressSpace via shared
 *   high-half tables installed at boot; the user half is
 *   per-process and zeroed at create time.
 *
 * HOW
 *   `Create` allocates a fresh PML4 frame, copies the kernel-
 *   half pointers from the boot PML4, and zeroes the user
 *   half. `Activate` writes CR3. User mappings are mutated through a
 *   task-context transaction lock; their page-table and owned-frame
 *   ledger commits remain bounded under an IRQ-safe structural lock.
 *
 *   Teardown (`Release`) drains owned leaf frames from the ledger,
 *   then frees the remaining user-half page-table tree and PML4.
 *   Empty intermediate tables are pruned earlier on unmap. The kernel
 *   half is left alone because it is shared.
 */

#include "mm/address_space.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/kpti.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "arch/x86_64/traps.h"
#include "log/klog.h"
#include "core/panic.h"
#include "cpu/critical.h"
#include "cpu/ipi_call.h"
#include "cpu/percpu.h"
#include "debug/probes.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/kpti_roots.h"
#include "mm/page.h"
#include "mm/page_cache.h"
#include "mm/page_ref.h"
#include "mm/reclaim.h"
#include "mm/sparse_pte_walk.h"
#include "mm/uaccess_bounds.h"
#include "sched/task_irq_window.h"
#include "util/string.h"

namespace duetos::mm
{

namespace
{

// Teardown breadcrumbs, printed only with the serial trace on.
void TraceAs(const char* line)
{
    if (core::SerialTraceEnabled())
    {
        arch::SerialWrite(line);
    }
}

// Same magic numbers paging.cpp uses; duplicated rather than exported
// so paging.cpp's internal constants stay internal. If they ever
// drift, the static_asserts below catch it.
constexpr u64 kEntriesPerTable = 512;
constexpr u64 kAddrMask = 0x000FFFFFFFFFF000ULL;
constexpr u64 kKernelHalfFirstIndex = 256;
// A consecutive kMaxBorrowedRangePages range spans at most
// ceil(kMaxBorrowedRangePages / 512) + 1 PTs, two PDs, and two PDPTs
// (13 prepared/retired intermediate frames at 4096 pages = 16 MiB).
static_assert(kMaxBorrowedRangePages <= kEntriesPerTable * kEntriesPerTable,
              "kMaxBorrowedRangePageTables formula assumes range <= 1 GiB (<= 2 PDs)");
constexpr u8 kMaxBorrowedRangePageTables =
    static_cast<u8>((kMaxBorrowedRangePages + kEntriesPerTable - 1) / kEntriesPerTable + 1 + 2 + 2);

// Lifetime counters — maintained inside the public release/create
// paths.
// Saturating: class BB (wrap-to-zero defense gap). Reported by
// inspect / health; never used for modular arithmetic.
// Atomic: no lock spans two address spaces being created, freed or activated.
constinit util::SatAtomicU64 g_created = 0;
constinit util::SatAtomicU64 g_destroyed = 0;
constinit util::SatAtomicU64 g_cr3_switches = 0;

// One boot-global reservation identity source. This deliberately does not
// live in AddressSpace: a per-AS sequence combined with an owner pointer can
// suffer allocator-address ABA after the old AS is destroyed and a new AS is
// allocated at the same address. UINT64_MAX is a permanent exhaustion
// sentinel and is never issued, so the source cannot wrap or reuse a value.
constinit u64 g_next_reservation_token = 1;

// Separate globally unique identities for short-lived write leases.  Keeping
// this source outside AddressSpace prevents allocator-address ABA: a stale
// copied lease can never match a row in a later AS allocated at the same VA.
// UINT64_MAX is a permanent exhaustion sentinel and is never issued.
constinit u64 g_next_write_lease_token = 1;

[[noreturn]] void PanicAs(const char* message, u64 value)
{
    core::PanicWithValue("mm/as", message, value);
}

u64 AllocateReservationTokenValue()
{
    u64 current = __atomic_load_n(&g_next_reservation_token, __ATOMIC_ACQUIRE);
    for (;;)
    {
        if (current == 0)
        {
            PanicAs("global reservation token source wrapped", current);
        }
        if (current == ~u64{0})
        {
            return 0;
        }
        const u64 next = current + 1;
        if (__atomic_compare_exchange_n(&g_next_reservation_token, &current, next, /*weak=*/false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
        {
            return current;
        }
    }
}

u64 AllocateWriteLeaseTokenValue()
{
    u64 current = __atomic_load_n(&g_next_write_lease_token, __ATOMIC_ACQUIRE);
    for (;;)
    {
        if (current == 0)
        {
            PanicAs("global write-lease token source wrapped", current);
        }
        if (current == ~u64{0})
        {
            return 0;
        }
        const u64 next = current + 1;
        if (__atomic_compare_exchange_n(&g_next_write_lease_token, &current, next, /*weak=*/false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
        {
            return current;
        }
    }
}

// Walker that mirrors WalkToPte in paging.cpp but operates on an
// arbitrary PML4 root — needed both for installing user mappings
// into a non-active AS and for tearing down user-half tables at
// destroy time. Can't share the paging.cpp implementation because
// it's anonymous-namespace local; the duplication is small (~30
// lines) and the alternative (exporting WalkToPte) would expand
// paging.h's surface for one consumer.
inline u64 IndexPml4(u64 v)
{
    return (v >> 39) & 0x1FF;
}
inline u64 IndexPdpt(u64 v)
{
    return (v >> 30) & 0x1FF;
}
inline u64 IndexPd(u64 v)
{
    return (v >> 21) & 0x1FF;
}
inline u64 IndexPt(u64 v)
{
    return (v >> 12) & 0x1FF;
}

inline void Invlpg(u64 v)
{
    asm volatile("invlpg (%0)" : : "r"(v) : "memory");
    // KPTI + PCID: invlpg reaches only the kernel PCID; drop the user PCID
    // on this CPU's next return to ring 3.
    arch::KptiNoteUserTlbFlush();
}

// Lifetime AddressSpaceCreate count; KptiInitBsp asserts it is still 0
// (every AS created afterwards owns a KPTI root pair).
constinit u64 g_as_created_total = 0;

// KPTI on: the kernel root and its user root are an 8 KiB-aligned frame
// pair (CR3 bit 12 selects the user root). AllocateContiguousFrames has no
// alignment parameter, so take three frames and return the unaligned spare.
core::Result<PhysAddr> AllocateKptiRootPair()
{
    auto r = AllocateContiguousFrames(3);
    if (!r)
    {
        return r;
    }
    const PhysAddr base = r.value();
    const PhysAddr pair = (base + kpti::kRootPairAlign - 1) & ~(kpti::kRootPairAlign - 1);
    FreeFrame(pair == base ? base + 2 * kPageSize : base);
    return pair;
}

struct UserTlbRange
{
    u64 start;
    u64 end;
};

// IPI-call callback. It deliberately does not inspect current_as: a target
// may switch away after the active-mask snapshot, but that CR3 reload already
// flushed the old non-PCID translations and invalidating the new AS is benign.
void InvalidateUserTlbRange(void* opaque)
{
    const auto* range = static_cast<const UserTlbRange*>(opaque);
    for (u64 virt = range->start; virt < range->end; virt += kPageSize)
    {
        Invlpg(virt);
    }
}

void ConfirmedUserTlbShootdown(AddressSpace* as, u64 start, u64 end)
{
    KASSERT(start < end && ((start | end) & (kPageSize - 1)) == 0, "mm/as", "invalid confirmed user TLB range");

    // Pin the requestor while retaining IF=1. Two CPUs may enter this barrier
    // together; each must remain able to drain the other's IPI-call mailbox.
    cpu::CriticalGuard critical_guard;
    cpu::PerCpu* self = cpu::CurrentCpu();
    const u32 self_id = (self != nullptr) ? self->cpu_id : 0u;

    UserTlbRange range{.start = start, .end = end};
    if ((as == nullptr && AddressSpaceCurrent() == nullptr) || AddressSpaceCurrent() == as)
    {
        InvalidateUserTlbRange(&range);
    }

    const u32 limit = arch::SmpCpuIdLimit();
    if (limit > acpi::kMaxCpus)
    {
        PanicAs("confirmed user TLB CPU limit exceeds target array", limit);
    }
    // Store->load ordering: the caller's PTE / table-entry clears must be
    // globally visible before the mask is sampled. AddressSpaceActivate does
    // the mirror (lock-or of its bit, then CR3 load and walks), so with this
    // full fence either we see the new CPU's bit and IPI it, or that CPU's
    // walks already see the cleared entries. The two sides are a Dekker pair:
    // today only the caller's incidental locked RMW (the regions_lock ticket
    // release) orders our side on x86, and the C++ model lets the compiler
    // hoist this acquire load above it. If both sides missed, a pruned table
    // frame could be freed under an unsynchronised walker
    // (mm/user_pte_walk.h lifetime rule).
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    const u32 active_mask = (as != nullptr) ? __atomic_load_n(&as->active_cpu_mask, __ATOMIC_ACQUIRE) : ~u32{0};
    u32 target_ids[acpi::kMaxCpus] = {};
    u32 target_count = 0;
    for (u32 id = 0; id < limit; ++id)
    {
        const u32 bit = u32{1} << id;
        if (id == self_id || (active_mask & bit) == 0)
        {
            continue;
        }
        cpu::PerCpu* peer = arch::SmpGetPercpu(id);
        if (peer != nullptr && __atomic_load_n(&peer->tlb_ipi_ready, __ATOMIC_ACQUIRE))
        {
            target_ids[target_count++] = id;
        }
    }
    if (target_count == 0)
    {
        return;
    }

    constexpr u64 kRflagsIf = 1ULL << 9;
    if ((arch::ReadRflags() & kRflagsIf) == 0)
    {
        PanicAs("confirmed user TLB shootdown with interrupts disabled", self_id);
    }

    for (u32 target_index = 0; target_index < target_count; ++target_index)
    {
        const u32 id = target_ids[target_index];
        while (!cpu::IpiCallOne(id, &InvalidateUserTlbRange, &range, /*wait=*/true))
        {
            // Mailbox pressure is transient and never grants permission to
            // recycle a frame behind a peer's stale user translation.
            asm volatile("pause" ::: "memory");
        }
    }
}

// IPI-call callback: drop every non-global translation on this CPU. User
// pages are never global, so a CR3 reload flushes all of them in the
// current (kernel) PCID. Under KPTI + PCID the user PCID keeps its copies
// (e.g. writable entries for pages fork just write-protected), so mark it
// for a flush on this CPU's next return to ring 3.
void ReloadCr3(void* /*unused*/)
{
    arch::WriteCr3(arch::ReadCr3());
    arch::KptiNoteUserTlbFlush();
}

// Whole-AS variant of ConfirmedUserTlbShootdown. Used after fork has
// write-protected an arbitrary scatter of parent pages, where per-page
// invlpg IPIs would cost one round trip per page. Same caller-context rules
// (task context; IF is enabled by the caller's ScopedTaskIrqEnableForShootdown
// when peers must be drained).
void ConfirmedUserTlbFlushAll(AddressSpace* as)
{
    KASSERT(as != nullptr, "mm/as", "whole-AS TLB flush without an AS");
    cpu::CriticalGuard critical_guard;
    cpu::PerCpu* self = cpu::CurrentCpu();
    const u32 self_id = (self != nullptr) ? self->cpu_id : 0u;
    if (AddressSpaceCurrent() == as)
    {
        ReloadCr3(nullptr);
    }
    const u32 limit = arch::SmpCpuIdLimit();
    if (limit > acpi::kMaxCpus)
    {
        PanicAs("whole-AS TLB flush CPU limit exceeds target array", limit);
    }
    // Same store->load fence as ConfirmedUserTlbShootdown.
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    const u32 active_mask = __atomic_load_n(&as->active_cpu_mask, __ATOMIC_ACQUIRE);
    u32 target_ids[acpi::kMaxCpus] = {};
    u32 target_count = 0;
    for (u32 id = 0; id < limit; ++id)
    {
        const u32 bit = u32{1} << id;
        if (id == self_id || (active_mask & bit) == 0)
        {
            continue;
        }
        cpu::PerCpu* peer = arch::SmpGetPercpu(id);
        if (peer != nullptr && __atomic_load_n(&peer->tlb_ipi_ready, __ATOMIC_ACQUIRE))
        {
            target_ids[target_count++] = id;
        }
    }
    if (target_count == 0)
    {
        return;
    }
    constexpr u64 kRflagsIf = 1ULL << 9;
    if ((arch::ReadRflags() & kRflagsIf) == 0)
    {
        PanicAs("whole-AS TLB flush with interrupts disabled", self_id);
    }
    for (u32 target_index = 0; target_index < target_count; ++target_index)
    {
        while (!cpu::IpiCallOne(target_ids[target_index], &ReloadCr3, nullptr, /*wait=*/true))
        {
            asm volatile("pause" ::: "memory");
        }
    }
}

// Allocate a fresh page-table frame, zero it, return its kernel
// virtual alias, or nullptr when the physical frame pool is dry.
// Returning null (instead of panicking) lets reserve preparation fail
// the single user mapping gracefully before structural commit — a
// userland exec hitting the frame ceiling must kill that process, never
// halt the kernel.
u64* AllocateTable()
{
    ReclaimIfNoLowFrame();
    auto frame_r = AllocateFrame();
    if (!frame_r)
    {
        return nullptr;
    }
    const PhysAddr frame = frame_r.value();
    auto* table = static_cast<u64*>(PhysToVirt(frame));
    for (u64 i = 0; i < kEntriesPerTable; ++i)
    {
        table[i] = 0;
    }
    return table;
}

class AddressSpaceMutationGuard
{
  public:
    explicit AddressSpaceMutationGuard(const AddressSpace& as) : m_lock(as.mutation_lock)
    {
        KASSERT(sched::CurrentTask() != nullptr, "mm/as", "address-space mutation before scheduler initialization");
        sched::MutexLock(&m_lock);
    }

    ~AddressSpaceMutationGuard() { sched::MutexUnlock(&m_lock); }

    AddressSpaceMutationGuard(const AddressSpaceMutationGuard&) = delete;
    AddressSpaceMutationGuard& operator=(const AddressSpaceMutationGuard&) = delete;

  private:
    sched::Mutex& m_lock;
};

// ConfirmedUserTlbShootdown requires IF=1 so peer CPUs running sibling
// threads in the same AddressSpace can drain IPI-call mailboxes without
// deadlocking. Syscall and user #PF entry paths (int 0x80 interrupt gate,
// SYSCALL via SFMASK, #PF guard-page recovery) enter with IF=0 even though
// AddressSpace mutators run in unlocked, sleepable task context (enforced
// by AddressSpaceMutationGuard). Re-enable interrupts strictly around the
// unlocked shootdown barrier only when no spinlock, critical section, or
// hardware IRQ frame is active, and restore incoming IF on scope exit so
// callers' return stubs (e.g. syscall_entry.S swapgs+iretq) still see IF=0.
using ScopedTaskIrqEnableForShootdown = sched::TaskIrqWindow;

// #PF resolution window. The #PF gate always enters with IF=0, and the
// interrupted context may itself have run with IF=0 (the Linux SYSCALL entry
// masks IF for the whole syscall, so every kernel user-copy faults that way).
// The caller (AddressSpaceTryResolveUserFault) has proven this CPU holds no
// spinlock, critical section, hard-IRQ frame or NMI / #DF / #MC (IST) frame,
// which is what makes the sleeping resolve legal; it then runs with
// interrupts enabled and IF=0 is restored for the trap return. The IST check
// is repeated here as a last line: an NMI / #MC handler must never enable
// interrupts or sleep, whatever its caller checked. Thread affinity: the
// faulting task only; not copyable.
class ScopedFaultResolveIrqEnable
{
  public:
    ScopedFaultResolveIrqEnable()
    {
        if ((arch::ReadRflags() & kRflagsIf) == 0 && arch::NmiIstNestDepth() == 0)
        {
            arch::Sti();
            m_enabled_here = true;
        }
    }

    ~ScopedFaultResolveIrqEnable()
    {
        if (m_enabled_here)
        {
            arch::Cli();
        }
    }

    ScopedFaultResolveIrqEnable(const ScopedFaultResolveIrqEnable&) = delete;
    ScopedFaultResolveIrqEnable& operator=(const ScopedFaultResolveIrqEnable&) = delete;

  private:
    static constexpr u64 kRflagsIf = 1ULL << 9;
    bool m_enabled_here = false;
};

// A map transaction prepares every page-table frame before taking the
// IRQ-saving regions_lock. Commit consumes the zeroed tables without
// calling the frame allocator; failure cleanup likewise runs after the
// structural lock has been released.
struct PageTableReserve
{
    u64* tables[kMaxBorrowedRangePageTables]{};
    u8 count{};
    u8 next{};
};

void ReleasePageTableReserve(PageTableReserve& reserve)
{
    for (u8 i = 0; i < reserve.count; ++i)
    {
        if (reserve.tables[i] != nullptr)
        {
            FreeFrame(VirtToPhys(reserve.tables[i]));
            reserve.tables[i] = nullptr;
        }
    }
    reserve.count = 0;
    reserve.next = 0;
}

bool PreparePageTableReserve(PageTableReserve& reserve, u8 count)
{
    KASSERT(count <= kMaxBorrowedRangePageTables, "mm/as", "page-table reserve exceeds bounded transaction cap");
    for (u8 i = 0; i < count; ++i)
    {
        u64* table = AllocateTable();
        if (table == nullptr)
        {
            ReleasePageTableReserve(reserve);
            return false;
        }
        reserve.tables[reserve.count++] = table;
    }
    return true;
}

u64* TakeReservedTable(PageTableReserve& reserve)
{
    KASSERT(reserve.next < reserve.count, "mm/as", "page-table transaction exhausted its reserve");
    u64* table = reserve.tables[reserve.next];
    reserve.tables[reserve.next] = nullptr;
    ++reserve.next;
    return table;
}

u64* WalkToPteIn(u64* pml4, u64 virt, PageTableReserve* reserve);

// Count how many intermediate tables are absent on the path to `virt`.
// Caller holds regions_lock, so the count remains valid until commit while
// the outer mutation_lock excludes every page-table writer.
u8 MissingTableCount(u64* pml4, u64 virt)
{
    const u64 i4 = IndexPml4(virt);
    const u64 i3 = IndexPdpt(virt);
    const u64 i2 = IndexPd(virt);

    const u64 pml4_entry = pml4[i4];
    if ((pml4_entry & kPagePresent) == 0)
    {
        return 3;
    }
    auto* pdpt = static_cast<u64*>(PhysToVirt(pml4_entry & kAddrMask));
    const u64 pdpt_entry = pdpt[i3];
    if ((pdpt_entry & kPagePresent) == 0)
    {
        return 2;
    }
    if ((pdpt_entry & kPageHugeOrPat) != 0)
    {
        PanicAs("AS walker hit a 1 GiB PS page", virt);
    }
    auto* pd = static_cast<u64*>(PhysToVirt(pdpt_entry & kAddrMask));
    const u64 pd_entry = pd[i2];
    if ((pd_entry & kPagePresent) == 0)
    {
        return 1;
    }
    if ((pd_entry & kPageHugeOrPat) != 0)
    {
        PanicAs("AS walker hit a 2 MiB PS page", virt);
    }
    return 0;
}

// Validate that a consecutive borrowed range has no present leaves and count
// the unique missing intermediate tables needed to commit it. The range is
// consecutive, so every (PML4), (PML4,PDPT), and (PML4,PDPT,PD) key appears in
// one contiguous run; remembering the preceding indices avoids counting a
// missing parent once per page. Caller holds regions_lock and mutation_lock.
bool PrepareBorrowedRangePlanLocked(u64* pml4, u64 virt, u64 count, u8& missing_tables)
{
    u64 previous_i4 = kEntriesPerTable;
    u64 previous_i3 = kEntriesPerTable;
    u64 previous_i2 = kEntriesPerTable;
    bool pml4_present = false;
    bool pdpt_entry_present = false;
    u64* pdpt = nullptr;
    u64* pd = nullptr;
    missing_tables = 0;

    for (u64 page = 0; page < count; ++page)
    {
        const u64 page_virt = virt + page * kPageSize;
        const u64 i4 = IndexPml4(page_virt);
        const u64 i3 = IndexPdpt(page_virt);
        const u64 i2 = IndexPd(page_virt);

        if (i4 != previous_i4)
        {
            previous_i4 = i4;
            previous_i3 = kEntriesPerTable;
            previous_i2 = kEntriesPerTable;
            const u64 pml4_entry = pml4[i4];
            pml4_present = (pml4_entry & kPagePresent) != 0;
            if (!pml4_present)
            {
                ++missing_tables;
                pdpt = nullptr;
            }
            else
            {
                pdpt = static_cast<u64*>(PhysToVirt(pml4_entry & kAddrMask));
            }
        }

        if (i3 != previous_i3)
        {
            previous_i3 = i3;
            previous_i2 = kEntriesPerTable;
            if (!pml4_present)
            {
                ++missing_tables;
                pdpt_entry_present = false;
                pd = nullptr;
            }
            else
            {
                const u64 pdpt_entry = pdpt[i3];
                if ((pdpt_entry & kPagePresent) != 0 && (pdpt_entry & kPageHugeOrPat) != 0)
                {
                    PanicAs("borrowed-range plan hit a 1 GiB PS page", page_virt);
                }
                pdpt_entry_present = (pdpt_entry & kPagePresent) != 0;
                if (!pdpt_entry_present)
                {
                    ++missing_tables;
                    pd = nullptr;
                }
                else
                {
                    pd = static_cast<u64*>(PhysToVirt(pdpt_entry & kAddrMask));
                }
            }
        }

        if (i2 != previous_i2)
        {
            previous_i2 = i2;
            if (!pml4_present || !pdpt_entry_present)
            {
                ++missing_tables;
            }
            else
            {
                const u64 pd_entry = pd[i2];
                if ((pd_entry & kPagePresent) != 0 && (pd_entry & kPageHugeOrPat) != 0)
                {
                    PanicAs("borrowed-range plan hit a 2 MiB PS page", page_virt);
                }
                if ((pd_entry & kPagePresent) == 0)
                {
                    ++missing_tables;
                }
            }
        }

        u64* existing = WalkToPteIn(pml4, page_virt, nullptr);
        if (existing != nullptr && (*existing & kPagePresent) != 0)
        {
            return false;
        }
    }

    KASSERT(missing_tables <= kMaxBorrowedRangePageTables, "mm/as", "borrowed-range plan exceeded page-table bound");
    return true;
}

// Walk to a leaf PTE without doing slow work. When `reserve` is null this
// is lookup-only and returns null for a missing level. Otherwise each
// missing level consumes one table prepared before regions_lock was taken.
u64* WalkToPteIn(u64* pml4, u64 virt, PageTableReserve* reserve)
{
    const u64 i4 = IndexPml4(virt);
    const u64 i3 = IndexPdpt(virt);
    const u64 i2 = IndexPd(virt);
    const u64 i1 = IndexPt(virt);

    u64& pml4_entry = pml4[i4];
    if ((pml4_entry & kPagePresent) == 0)
    {
        if (reserve == nullptr)
        {
            return nullptr;
        }
        u64* new_pdpt = TakeReservedTable(*reserve);
        const PhysAddr phys = VirtToPhys(new_pdpt);
        // PML4 entry must carry kPageUser when it covers a user-
        // accessible PT — without it the CPU page walker rejects
        // the user access at the PML4 level even if the leaf PTE
        // has User set. SMAP/SMEP gating still holds because
        // those check the leaf PTE's bits.
        const u64 value = phys | kPagePresent | kPageWritable | kPageUser;
        kpti::SetUserHalfPml4e(pml4, i4, value, arch::KptiActive() && i4 < kKernelHalfFirstIndex);
    }
    auto* pdpt = static_cast<u64*>(PhysToVirt(pml4_entry & kAddrMask));

    u64& pdpt_entry = pdpt[i3];
    if ((pdpt_entry & kPagePresent) == 0)
    {
        if (reserve == nullptr)
        {
            return nullptr;
        }
        u64* new_pd = TakeReservedTable(*reserve);
        const PhysAddr phys = VirtToPhys(new_pd);
        pdpt_entry = phys | kPagePresent | kPageWritable | kPageUser;
    }
    if (pdpt_entry & kPageHugeOrPat)
    {
        PanicAs("AS walker hit a 1 GiB PS page", virt);
    }
    auto* pd = static_cast<u64*>(PhysToVirt(pdpt_entry & kAddrMask));

    u64& pd_entry = pd[i2];
    if ((pd_entry & kPagePresent) == 0)
    {
        if (reserve == nullptr)
        {
            return nullptr;
        }
        u64* new_pt = TakeReservedTable(*reserve);
        const PhysAddr phys = VirtToPhys(new_pt);
        pd_entry = phys | kPagePresent | kPageWritable | kPageUser;
    }
    if (pd_entry & kPageHugeOrPat)
    {
        PanicAs("AS walker hit a 2 MiB PS page", virt);
    }
    auto* pt = static_cast<u64*>(PhysToVirt(pd_entry & kAddrMask));
    return &pt[i1];
}

struct RetiredPageTables
{
    PhysAddr frames[3]{};
    u8 count{};
};

bool PageTableIsEmpty(const u64* table)
{
    for (u64 i = 0; i < kEntriesPerTable; ++i)
    {
        if (table[i] != 0)
        {
            return false;
        }
    }
    return true;
}

void AppendRetiredTable(RetiredPageTables& retired, PhysAddr frame)
{
    KASSERT(retired.count < 3, "mm/as", "too many page-table levels retired for one VA");
    retired.frames[retired.count++] = frame;
}

void ReleaseRetiredPageTables(RetiredPageTables& retired)
{
    for (u8 i = 0; i < retired.count; ++i)
    {
        FreeFrame(retired.frames[i]);
        retired.frames[i] = kNullFrame;
    }
    retired.count = 0;
}

struct RetiredPageTableRange
{
    PhysAddr frames[kMaxBorrowedRangePageTables]{};
    u8 count{};
};

void AppendRetiredRangeTables(RetiredPageTableRange& range, const RetiredPageTables& path)
{
    for (u8 i = 0; i < path.count; ++i)
    {
        bool duplicate = false;
        for (u8 j = 0; j < range.count; ++j)
        {
            if (range.frames[j] == path.frames[i])
            {
                duplicate = true;
                break;
            }
        }
        if (duplicate)
        {
            continue;
        }
        KASSERT(range.count < kMaxBorrowedRangePageTables, "mm/as", "borrowed-range prune exceeded page-table bound");
        range.frames[range.count++] = path.frames[i];
    }
}

void ReleaseRetiredRangeTables(RetiredPageTableRange& range)
{
    for (u8 i = 0; i < range.count; ++i)
    {
        FreeFrame(range.frames[i]);
        range.frames[i] = kNullFrame;
    }
    range.count = 0;
}

// Leaf PTE at `virt` has already been cleared. Detach each now-empty
// intermediate table from the top-level tree while regions_lock is held,
// but merely record its frame here. The caller performs the TLB shootdown
// first and returns these frames to the allocator afterward.
RetiredPageTables PruneEmptyTablePathLocked(AddressSpace* as, u64 virt)
{
    KASSERT_WITH_VALUE(virt <= kUserCanonicalMax, "mm/as", "attempted to prune outside the canonical user half", virt);
    RetiredPageTables retired{};
    const u64 i4 = IndexPml4(virt);
    const u64 i3 = IndexPdpt(virt);
    const u64 i2 = IndexPd(virt);

    u64& pml4_entry = as->pml4_virt[i4];
    if ((pml4_entry & kPagePresent) == 0)
    {
        return retired;
    }
    auto* pdpt = static_cast<u64*>(PhysToVirt(pml4_entry & kAddrMask));
    u64& pdpt_entry = pdpt[i3];
    if ((pdpt_entry & kPagePresent) == 0 || (pdpt_entry & kPageHugeOrPat) != 0)
    {
        return retired;
    }
    auto* pd = static_cast<u64*>(PhysToVirt(pdpt_entry & kAddrMask));
    u64& pd_entry = pd[i2];
    if ((pd_entry & kPagePresent) == 0 || (pd_entry & kPageHugeOrPat) != 0)
    {
        return retired;
    }
    auto* pt = static_cast<u64*>(PhysToVirt(pd_entry & kAddrMask));
    if (!PageTableIsEmpty(pt))
    {
        return retired;
    }

    AppendRetiredTable(retired, pd_entry & kAddrMask);
    pd_entry = 0;
    if (!PageTableIsEmpty(pd))
    {
        return retired;
    }

    AppendRetiredTable(retired, pdpt_entry & kAddrMask);
    pdpt_entry = 0;
    if (!PageTableIsEmpty(pdpt))
    {
        return retired;
    }

    AppendRetiredTable(retired, pml4_entry & kAddrMask);
    kpti::SetUserHalfPml4e(as->pml4_virt, i4, 0, arch::KptiActive());
    return retired;
}

// Release every PT/PD/PDPT frame reachable from PML4[0..255] of `pml4`.
// Walks to the leaf level only inside present entries; never touches
// the kernel half (PML4[256..511]) since those entries are SHARED with
// every other AS via the boot PML4's PDPTs — freeing them would yank
// the kernel address space out from under every running process.
void FreeUserHalfTables(u64* pml4)
{
    for (u64 i4 = 0; i4 < kKernelHalfFirstIndex; ++i4)
    {
        const u64 e4 = pml4[i4];
        if ((e4 & kPagePresent) == 0)
        {
            continue;
        }
        const PhysAddr pdpt_phys = e4 & kAddrMask;
        auto* pdpt = static_cast<u64*>(PhysToVirt(pdpt_phys));
        for (u64 i3 = 0; i3 < kEntriesPerTable; ++i3)
        {
            const u64 e3 = pdpt[i3];
            if ((e3 & kPagePresent) == 0 || (e3 & kPageHugeOrPat) != 0)
            {
                continue;
            }
            const PhysAddr pd_phys = e3 & kAddrMask;
            auto* pd = static_cast<u64*>(PhysToVirt(pd_phys));
            for (u64 i2 = 0; i2 < kEntriesPerTable; ++i2)
            {
                const u64 e2 = pd[i2];
                if ((e2 & kPagePresent) == 0 || (e2 & kPageHugeOrPat) != 0)
                {
                    continue;
                }
                FreeFrame(e2 & kAddrMask); // free the PT page
            }
            FreeFrame(pd_phys);
        }
        FreeFrame(pdpt_phys);
        kpti::SetUserHalfPml4e(pml4, i4, 0, arch::KptiActive());
    }
}

constexpr u16 kNoReservation = u16(-1);

bool UserReservationRangeValid(u64 lo, u64 hi)
{
    if (lo >= hi || hi > kUserVaTopExclusive || ((lo | hi) & (kPageSize - 1)) != 0)
    {
        return false;
    }
    return (hi - lo) / kPageSize <= kMaxUserVmReservationPages;
}

u16 FindReservationIndex(const AddressSpace* as, u64 token_value)
{
    if (as == nullptr || token_value == 0)
    {
        return kNoReservation;
    }
    for (u16 i = 0; i < as->reservation_count; ++i)
    {
        // A closing row was already given back by its owner: the token is dead.
        if (as->reservations[i].token_value == token_value && !as->reservations[i].closing)
        {
            return i;
        }
    }
    return kNoReservation;
}

// Finish every reservation release a write lease has held up and that no lease
// overlaps any more. Caller holds mutation_lock (task context, no spinlock).
void FinishClosingReservationsMutationLocked(AddressSpace* as);

bool RangeOverlapsReservation(const AddressSpace* as, u64 lo, u64 hi)
{
    KASSERT(as != nullptr && lo < hi, "mm/as", "invalid reservation-overlap query");
    for (u16 i = 0; i < as->reservation_count; ++i)
    {
        const AddressSpaceUserReservation& reservation = as->reservations[i];
        if (lo < reservation.hi && hi > reservation.lo)
        {
            return true;
        }
    }
    return false;
}

bool RangeOverlapsClosingReservation(const AddressSpace* as, u64 lo, u64 hi)
{
    for (u16 i = 0; i < as->reservation_count; ++i)
    {
        const AddressSpaceUserReservation& reservation = as->reservations[i];
        if (reservation.closing && lo < reservation.hi && hi > reservation.lo)
        {
            return true;
        }
    }
    return false;
}

bool WriteLeaseRangeValid(u64 lo, u64 len, u64* hi_out)
{
    if (hi_out != nullptr)
    {
        *hi_out = 0;
    }
    if (len == 0 || lo >= kUserVaTopExclusive || len > kUserVaTopExclusive - lo)
    {
        return false;
    }
    const u64 hi = lo + len;
    const u64 first_page = lo & ~(kPageSize - 1);
    const u64 last_page = (hi - 1) & ~(kPageSize - 1);
    const u64 page_count = ((last_page - first_page) / kPageSize) + 1;
    if (page_count > kAddressSpaceWriteLeaseMaxPages)
    {
        return false;
    }
    if (hi_out != nullptr)
    {
        *hi_out = hi;
    }
    return true;
}

u16 FindWriteLeaseRowLocked(const AddressSpace& as, u64 token_value)
{
    if (token_value == 0)
    {
        return kAddressSpaceWriteLeaseCapacity;
    }
    for (u16 index = 0; index < kAddressSpaceWriteLeaseCapacity; ++index)
    {
        if (as.write_leases[index].token_value == token_value)
        {
            return index;
        }
    }
    return kAddressSpaceWriteLeaseCapacity;
}

// Corrupt rows count as an overlap: they fail closed against mutation. With a
// `latch`, an overlap also sets that deferred-work flag of `as` under
// write_leases_lock, so AddressSpaceReleaseWriteLease cannot miss the work the
// caller now leaves to it.
bool RangeOverlapsWriteLeaseLatch(AddressSpace* as, u64 lo, u64 hi, u8* latch)
{
    KASSERT(as != nullptr && lo < hi, "mm/as", "invalid write-lease overlap query");
    sync::SpinLockGuard guard(as->write_leases_lock);
    u16 live = 0;
    bool overlap = false;
    for (const AddressSpaceWriteLeaseRow& row : as->write_leases)
    {
        if (row.token_value == 0)
        {
            overlap = overlap || row.lo != 0 || row.hi != 0;
            continue;
        }
        ++live;
        overlap = overlap || row.lo >= row.hi || (lo < row.hi && hi > row.lo);
    }
    overlap = overlap || live != as->write_lease_count;
    if (overlap && latch != nullptr)
    {
        __atomic_store_n(latch, u8{1}, __ATOMIC_RELEASE);
    }
    return overlap;
}

bool RangeOverlapsWriteLease(AddressSpace* as, u64 lo, u64 hi)
{
    return RangeOverlapsWriteLeaseLatch(as, lo, hi, nullptr);
}

// For truncate revocation, which skips a leased past-EOF page.
bool RangeOverlapsWriteLeaseMarkDeferred(AddressSpace* as, u64 lo, u64 hi)
{
    return RangeOverlapsWriteLeaseLatch(as, lo, hi, &as->deferred_truncate_revoke);
}

bool AddressSpaceHasWriteLeases(AddressSpace* as)
{
    sync::SpinLockGuard guard(as->write_leases_lock);
    u16 live = 0;
    for (const AddressSpaceWriteLeaseRow& row : as->write_leases)
    {
        if (row.token_value != 0)
        {
            ++live;
        }
        else if (row.lo != 0 || row.hi != 0)
        {
            return true;
        }
    }
    return live != 0 || live != as->write_lease_count;
}

} // namespace

core::Result<AddressSpace*> AddressSpaceCreate(u64 frame_budget)
{
    KLOG_TRACE_SCOPE("mm/as", "AddressSpaceCreate");
    if (frame_budget == 0 || frame_budget > kMaxUserVmRegionsPerAs)
    {
        PanicAs("AddressSpaceCreate: frame_budget out of range [1..kMaxUserVmRegionsPerAs]", frame_budget);
    }

    auto* as = static_cast<AddressSpace*>(KMalloc(sizeof(AddressSpace)));
    if (as == nullptr)
    {
        // OOM during AddressSpace bookkeeping struct alloc — the
        // caller (typically ProcessCreate) returns nullptr upward
        // without a separate signal. Surface so a post-mortem can
        // tie the process-create failure to memory pressure.
        KLOG_ERROR("mm/as", "AddressSpaceCreate: KMalloc for AddressSpace struct failed");
        return core::Err{core::ErrorCode::OutOfMemory};
    }
    // Zero the chunk before populating. KMalloc returns memory still
    // carrying whatever was last in it — including the freed-payload
    // poison `kFreedPagePoison` (0xDE) from the C2 patch — and the
    // embedded locks are plain zero-valid structs (SpinLock ticket
    // counters plus Mutex owner/wait-queue links). KMalloc does not run
    // field initializers, so explicit zeroing is their initialization
    // contract. Without it, `mutation_lock.waiters.tail` reads back as
    // `0xdededededededede` and the first contended MutexLock dereferences
    // a non-canonical pointer and #GPs.
    memset(as, 0, sizeof(AddressSpace));

    // Heap-allocate the user-VM region table (grown on demand later in
    // AddressSpaceMapUserPage). Clamp the initial capacity down for
    // tiny-budget sandbox ASes. This replaces the old 128 KiB inline
    // array — a fresh AS now costs the struct + 512 bytes of ledgers
    // (384-byte region table + 128-byte reservation table), not 128 KiB.
    const u16 init_cap =
        (frame_budget < kInitialRegionCapacity) ? static_cast<u16>(frame_budget) : kInitialRegionCapacity;
    auto* regions = static_cast<AddressSpaceUserRegion*>(KMalloc(sizeof(AddressSpaceUserRegion) * init_cap));
    if (regions == nullptr)
    {
        KLOG_ERROR("mm/as", "AddressSpaceCreate: KMalloc for region table failed");
        KFree(as);
        return core::Err{core::ErrorCode::OutOfMemory};
    }

    auto* reservations = static_cast<AddressSpaceUserReservation*>(
        KMalloc(sizeof(AddressSpaceUserReservation) * kInitialUserVmReservationCapacity));
    if (reservations == nullptr)
    {
        KLOG_ERROR("mm/as", "AddressSpaceCreate: KMalloc for reservation table failed");
        KFree(regions);
        KFree(as);
        return core::Err{core::ErrorCode::OutOfMemory};
    }

    const bool kpti = arch::KptiActive();
    ReclaimIfNoLowFrame();
    auto pml4_frame_r = kpti ? AllocateKptiRootPair() : AllocateFrame();
    if (!pml4_frame_r)
    {
        // Frame allocator exhausted while reserving the PML4 root —
        // every user process needs one, so a fresh-process spawn
        // under high memory pressure dies here silently. Cleanup
        // releases the region table + struct alloc; we still return the
        // error but now the OOM is in the log.
        KLOG_ERROR("mm/as", "AddressSpaceCreate: AllocateFrame for PML4 root failed");
        KFree(reservations);
        KFree(regions);
        KFree(as);
        return core::Err{pml4_frame_r.error()};
    }
    const PhysAddr pml4_frame = pml4_frame_r.value();

    auto* pml4 = static_cast<u64*>(PhysToVirt(pml4_frame));

    // PML4 layout for a per-process AS:
    //
    //   [0..255]    — zero. User-half, fully private. MapUserPage
    //                 installs fresh PDPTs/PDs/PTs on demand.
    //                 BUT: ring3_smoke's ASLR picker MUST keep user
    //                 bases >= 1 GiB — the boot PML4's PML4[0]
    //                 PDPT[0] covers [0, 1 GiB) with 2 MiB PS pages
    //                 (the boot stack + IST stacks + kernel image
    //                 live there), and the per-AS walker would
    //                 descend into a PS entry and panic. User VAs
    //                 above 1 GiB land in fresh private tables.
    //   [256..511]  — copied from boot PML4 (kernel-half direct map +
    //                 MMIO arena). Shared via copied PDPTs so future
    //                 kernel-half mapping changes propagate everywhere
    //                 without shootdown.
    u64* boot_pml4 = BootPml4Virt();
    for (u64 i = 0; i < kKernelHalfFirstIndex; ++i)
    {
        pml4[i] = 0;
    }
    for (u64 i = kKernelHalfFirstIndex; i < kEntriesPerTable; ++i)
    {
        pml4[i] = boot_pml4[i];
    }
    if (kpti)
    {
        // User root (+4 KiB): mirrored user half, empty kernel half, shared
        // trampoline PDPT at [511]. Every later user-half PML4 write goes
        // through kpti::SetUserHalfPml4e so the two roots never diverge.
        kpti::BuildUserRoot(pml4, arch::KptiTrampPml4e());
    }
    ++g_as_created_total;

    as->pml4_phys = pml4_frame;
    as->pml4_virt = pml4;
    as->refcount = 1;
    as->frame_budget = frame_budget;
    as->kernel_pages = 0;
    as->region_count = 0;
    as->region_capacity = init_cap;
    as->regions = regions;
    as->reservation_count = 0;
    as->reservation_capacity = kInitialUserVmReservationCapacity;
    as->reservations = reservations;
    as->write_lease_count = 0;
    as->next_write_lease_hint = 0;

    ++g_created;

    if (core::SerialTraceEnabled())
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[as] created pml4_phys=");
        arch::SerialWriteHex(pml4_frame);
        arch::SerialWrite(" as=");
        arch::SerialWriteHex(reinterpret_cast<u64>(as));
        arch::SerialWrite("\n");
    }

    return as;
}

bool AddressSpaceChargeKernelPages(AddressSpace* as, u64 pages)
{
    if (as == nullptr)
    {
        return false;
    }
    sync::SpinLockGuard guard(as->regions_lock);
    const u64 used = as->region_count + as->kernel_pages;
    if (used > as->frame_budget || pages > as->frame_budget - used)
    {
        return false;
    }
    as->kernel_pages += pages;
    return true;
}

void AddressSpaceUnchargeKernelPages(AddressSpace* as, u64 pages)
{
    sync::SpinLockGuard guard(as->regions_lock);
    KASSERT(pages <= as->kernel_pages, "mm/as", "kernel page charge given back twice");
    as->kernel_pages -= pages;
}

bool AddressSpaceReserveUserRange(AddressSpace* as, u64 lo, u64 hi, AddressSpaceReservationToken* out_token)
{
    if (out_token != nullptr)
    {
        *out_token = AddressSpaceReservationToken{};
    }
    if (as == nullptr || out_token == nullptr || !UserReservationRangeValid(lo, hi))
    {
        return false;
    }

    AddressSpaceMutationGuard mutation(*as);
    // Normally done by the last lease holder; one that could not sleep left it.
    FinishClosingReservationsMutationLocked(as);
    if (as->reservation_count >= kMaxUserVmReservationsPerAs || RangeOverlapsReservation(as, lo, hi))
    {
        return false;
    }

    // The reservation begins empty. Scan both owned and borrowed PTEs:
    // borrowed views intentionally have no region-ledger row, so checking
    // only `regions` would recreate the exact Section-vs-stack hole this
    // token closes. mutation_lock already excludes every page-table writer
    // and final teardown, so the answer cannot go stale before the
    // reservation is recorded below.
    if (AddressSpaceNextPresentPage(as, lo, hi) != ~u64{0})
    {
        return false;
    }

    if (as->reservation_count == as->reservation_capacity)
    {
        u16 new_capacity = static_cast<u16>(as->reservation_capacity * 2u);
        if (new_capacity > kMaxUserVmReservationsPerAs)
        {
            new_capacity = kMaxUserVmReservationsPerAs;
        }
        auto* grown =
            static_cast<AddressSpaceUserReservation*>(KMalloc(sizeof(AddressSpaceUserReservation) * new_capacity));
        if (grown == nullptr)
        {
            return false;
        }
        memcpy(grown, as->reservations, sizeof(AddressSpaceUserReservation) * as->reservation_count);
        AddressSpaceUserReservation* old = as->reservations;
        as->reservations = grown;
        as->reservation_capacity = new_capacity;
        KFree(old);
    }

    const u64 token_value = AllocateReservationTokenValue();
    if (token_value == 0)
    {
        return false;
    }
    as->reservations[as->reservation_count++] = AddressSpaceUserReservation{lo, hi, token_value};
    *out_token = AddressSpaceReservationToken(as, token_value);
    return true;
}

bool AddressSpaceReservationMatches(AddressSpace* as, const AddressSpaceReservationToken& token, u64 lo, u64 hi)
{
    if (as == nullptr || !token.IsValid() || token.owner_ != as || !UserReservationRangeValid(lo, hi))
    {
        return false;
    }
    AddressSpaceMutationGuard mutation(*as);
    const u16 index = FindReservationIndex(as, token.value_);
    return index != kNoReservation && as->reservations[index].lo == lo && as->reservations[index].hi == hi;
}

bool AddressSpaceCommitUserReservation(AddressSpace* as, const AddressSpaceReservationToken& token, u64 expected_lo,
                                       u64 expected_hi)
{
    if (as == nullptr || !token.IsValid() || token.owner_ != as || !UserReservationRangeValid(expected_lo, expected_hi))
    {
        return false;
    }

    AddressSpaceMutationGuard mutation(*as);
    const u16 reservation_index = FindReservationIndex(as, token.value_);
    if (reservation_index == kNoReservation || as->reservations[reservation_index].lo != expected_lo ||
        as->reservations[reservation_index].hi != expected_hi)
    {
        return false;
    }

    const u64 expected_pages = (expected_hi - expected_lo) / kPageSize;
    u64 tagged_pages = 0;
    {
        sync::SpinLockGuard guard(as->regions_lock);
        for (u16 i = 0; i < as->region_count; ++i)
        {
            const AddressSpaceUserRegion& region = as->regions[i];
            if (region.reservation_token != token.value_)
            {
                continue;
            }
            if (region.vaddr < expected_lo || region.vaddr >= expected_hi)
            {
                return false;
            }
            u64* pte = WalkToPteIn(as->pml4_virt, region.vaddr, nullptr);
            if (pte == nullptr || (*pte & kPagePresent) == 0 || (*pte & kAddrMask) != region.frame)
            {
                return false;
            }
            ++tagged_pages;
        }
        if (tagged_pages != expected_pages)
        {
            return false;
        }
        for (u16 i = 0; i < as->region_count; ++i)
        {
            if (as->regions[i].reservation_token == token.value_)
            {
                as->regions[i].reservation_token = 0;
            }
        }
    }

    const u16 last = static_cast<u16>(as->reservation_count - 1);
    if (reservation_index != last)
    {
        as->reservations[reservation_index] = as->reservations[last];
    }
    --as->reservation_count;
    return true;
}

namespace
{

// Body of MapOwnedUserPage after argument validation. Caller holds
// as->mutation_lock (the fault resolver maps while revalidating under it).
bool MapOwnedUserPageMutationLocked(AddressSpace* as, u64 virt, PhysAddr frame, u64 flags, u64 reservation_token)
{
    if (reservation_token == 0)
    {
        if (RangeOverlapsReservation(as, virt, virt + kPageSize))
        {
            KLOG_WARN_V("mm/as", "MapUserPage: VA reserved by another owner", virt);
            return false;
        }
    }
    else
    {
        const u16 reservation_index = FindReservationIndex(as, reservation_token);
        if (reservation_index == kNoReservation || virt < as->reservations[reservation_index].lo ||
            virt >= as->reservations[reservation_index].hi)
        {
            KLOG_WARN_V("mm/as", "MapReservedUserPage: stale token or VA outside reservation", virt);
            return false;
        }
    }

    bool budget_exhausted = false;
    bool already_mapped = false;
    bool grow_regions = false;
    u16 region_count = 0;
    u16 new_capacity = 0;
    u8 missing_tables = 0;
    AddressSpaceUserRegion* current_regions = nullptr;
    {
        sync::SpinLockGuard guard(as->regions_lock);
        region_count = as->region_count;
        budget_exhausted = region_count + as->kernel_pages >= as->frame_budget;
        if (!budget_exhausted)
        {
            u64* existing = WalkToPteIn(as->pml4_virt, virt, nullptr);
            if (existing != nullptr && (*existing & kPagePresent) != 0)
            {
                already_mapped = true;
            }
            else
            {
                missing_tables = MissingTableCount(as->pml4_virt, virt);
                grow_regions = region_count == as->region_capacity;
                current_regions = as->regions;
                if (grow_regions)
                {
                    u32 cap = static_cast<u32>(as->region_capacity) * 2u;
                    if (cap > as->frame_budget)
                    {
                        cap = static_cast<u32>(as->frame_budget);
                    }
                    new_capacity = static_cast<u16>(cap);
                }
            }
        }
    }

    if (budget_exhausted)
    {
        KLOG_WARN_V("mm/as", "MapUserPage: frame budget exhausted — refusing mapping", region_count);
        return false;
    }
    if (already_mapped)
    {
        KLOG_WARN_V("mm/as", "MapUserPage: virtual address already mapped — refusing overwrite", virt);
        return false;
    }

    // Prepare both fallible resources before the bounded structural
    // commit. mutation_lock keeps the inspected table path and regions
    // pointer stable while regions_lock is intentionally dropped.
    AddressSpaceUserRegion* grown_regions = nullptr;
    if (grow_regions)
    {
        grown_regions = static_cast<AddressSpaceUserRegion*>(KMalloc(sizeof(AddressSpaceUserRegion) * new_capacity));
        if (grown_regions == nullptr)
        {
            KLOG_WARN_V("mm/as", "MapUserPage: region-table grow OOM — refusing mapping", region_count);
            return false;
        }
        memcpy(grown_regions, current_regions, sizeof(AddressSpaceUserRegion) * region_count);
    }

    PageTableReserve reserve{};
    if (!PreparePageTableReserve(reserve, missing_tables))
    {
        if (grown_regions != nullptr)
        {
            KFree(grown_regions);
        }
        KLOG_WARN_V("mm/as", "MapUserPage: frame pool dry building page tables — refusing mapping", virt);
        return false;
    }

    {
        sync::SpinLockGuard guard(as->regions_lock);
        if (grown_regions != nullptr)
        {
            as->regions = grown_regions;
            as->region_capacity = new_capacity;
        }
        u64* pte = WalkToPteIn(as->pml4_virt, virt, &reserve);
        KASSERT(pte != nullptr, "mm/as", "prepared map transaction produced no leaf PTE");
        KASSERT((*pte & kPagePresent) == 0, "mm/as", "map transaction raced an existing PTE");
        *pte = (frame & kAddrMask) | (UserPteStickyFlagsForMap(flags) | kPagePresent);
        as->regions[as->region_count] = AddressSpaceUserRegion{virt, frame, reservation_token};
        ++as->region_count;
    }

    KASSERT(reserve.next == reserve.count, "mm/as", "map transaction left prepared tables unused");
    ReleasePageTableReserve(reserve);
    if (grown_regions != nullptr)
    {
        KFree(current_regions);
    }

    // Invalidation is outside the IRQ-saving structural lock. The outer
    // mutation transaction prevents a same-VA unmap/remap from overtaking
    // this commit while the local translation state is synchronized. The
    // check and the invlpg share one pin so they hit the same CPU.
    {
        cpu::CurrentCpuPinned pcpu;
        if (pcpu->current_as == as)
        {
            Invlpg(virt);
        }
    }
    return true;
}

bool MapOwnedUserPage(AddressSpace* as, u64 virt, PhysAddr frame, u64 flags, u64 reservation_token)
{
    if (as == nullptr)
    {
        PanicAs("AddressSpaceMapUserPage with null AS", virt);
    }
    if ((virt & 0xFFF) != 0)
    {
        PanicAs("AddressSpaceMapUserPage: unaligned virt", virt);
    }
    if ((frame & 0xFFF) != 0)
    {
        PanicAs("AddressSpaceMapUserPage: unaligned phys", frame);
    }
    // Reject anything outside the canonical low half. A user mapping
    // installed in the kernel half would either silently land inside
    // shared kernel tables (corrupting every other AS's view of the
    // kernel) or hit the panic in the boot direct map. Refusing here
    // turns "obvious bug" into a named one.
    if (virt > kUserCanonicalMax)
    {
        PanicAs("AddressSpaceMapUserPage: virt outside canonical low half", virt);
    }
    // The last canonical page is never mappable (uaccess_bounds.h): an
    // instruction ending at 2^47 leaves a non-canonical return RIP. This is
    // the single chokepoint every user mapping funnels through, so refuse
    // (not panic) -- a caller that skipped its own bound check must fail the
    // request, not hand ring 3 a kernel-crash primitive or a panic.
    if (virt > kUserVaMax)
    {
        KLOG_WARN_V("mm/as", "MapUserPage: refusing the reserved top user page", virt);
        return false;
    }
    if ((flags & kPageUser) == 0)
    {
        PanicAs("AddressSpaceMapUserPage: flags missing kPageUser", flags);
    }
    // W^X enforcement — no user mapping may be BOTH writable AND
    // executable. That combination is the canonical shellcode-
    // injection substrate (write bytes to a page, then jump there).
    // A mapping that's writable must carry kPageNoExecute; a mapping
    // that's executable (NX clear) must NOT carry kPageWritable.
    // This applies to every caller of MapUserPage — loader, spawn,
    // future mprotect-equivalent, etc. Panicking here turns "I
    // accidentally introduced W+X in a new code path" into a boot-
    // time failure rather than a silent regression.
    //
    // The kernel's own mapping API (mm::MapPage) mirrors this
    // check; see paging.cpp.
    if ((flags & (kPageWritable | kPageUserEverWritable)) != 0 && (flags & kPageNoExecute) == 0)
    {
        PanicAs("AddressSpaceMapUserPage: W^X violation (writable+exec user page)", flags);
    }
    // Reject kPageGlobal on user pages. A global mapping survives a
    // CR3 flush, so a user page marked global would remain in the
    // TLB across a process switch — cross-process leak. Kernel-half
    // mappings legitimately use global; user-half never should.
    if ((flags & kPageGlobal) != 0)
    {
        PanicAs("AddressSpaceMapUserPage: kPageGlobal on user page", flags);
    }
    if ((flags & kPageUserJit) != 0)
    {
        PanicAs("AddressSpaceMapUserPage: kPageUserJit must be stamped via AddressSpaceMarkJitPage", flags);
    }
    AddressSpaceMutationGuard mutation(*as);
    return MapOwnedUserPageMutationLocked(as, virt, frame, flags, reservation_token);
}

} // namespace

bool AddressSpaceMapUserPage(AddressSpace* as, u64 virt, PhysAddr frame, u64 flags)
{
    return MapOwnedUserPage(as, virt, frame, flags, 0);
}

bool AddressSpaceMapReservedUserPage(AddressSpace* as, const AddressSpaceReservationToken& token, u64 virt,
                                     PhysAddr frame, u64 flags)
{
    if (!token.IsValid() || token.owner_ != as)
    {
        return false;
    }
    return MapOwnedUserPage(as, virt, frame, flags, token.value_);
}

namespace
{
struct RetiredUserPage
{
    u64 virt{};
    PhysAddr frame{kNullFrame};
    RetiredPageTables page_tables{};
    u64 pte{}; // leaf value atomically swapped out (carries the hardware dirty bit)
};

// Drop an owned user frame after its translation is gone from every CPU.
// A hardware-dirty MAP_SHARED page is reported to the page cache first so
// its contents reach the file; the frame may stay alive (other sharers or
// the page cache), so this is a reference drop, never a raw FreeFrame.
// Caller holds mutation_lock but NOT regions_lock (the page-cache note may
// sleep on the page-cache mutex).
void RetireOwnedFrame(PhysAddr frame, u64 old_pte)
{
    if (CowPteNeedsDirtyNote(old_pte))
    {
        PageCacheNoteFrameDirty(frame);
    }
    PageRefRelease(frame);
}

// Commit the structural half of an unmap. Caller holds regions_lock and
// the outer mutation_lock. TLB retirement and frame release happen only
// after the IRQ-saving structural lock has been dropped.
RetiredUserPage DetachUserPageByIndexLocked(AddressSpace* as, u16 idx)
{
    // Precondition the header comment describes but nothing
    // enforced: idx must address a live row. With region_count==0
    // the `u16(region_count - 1)` below wraps to 0xFFFF and the
    // compaction line writes 64 KiB past the table — silent heap
    // corruption. Always-on (not DEBUG_ASSERT): an OOB write into
    // the region table is a stability/security hole.
    KASSERT(as->region_count > 0, "mm/as", "UnmapUserPageByIndex on empty region table");
    KASSERT(idx < as->region_count, "mm/as", "UnmapUserPageByIndex idx out of range");

    const u64 virt = as->regions[idx].vaddr;
    const PhysAddr frame = as->regions[idx].frame;

    // Clear the leaf PTE. If the walk can't find one the tables
    // are corrupt relative to the region table — panic so the gap
    // is visible, rather than silently leaving the region list out
    // of sync with the page tables.
    u64* pte = WalkToPteIn(as->pml4_virt, virt, nullptr);
    if (pte == nullptr || (*pte & kPagePresent) == 0)
    {
        PanicAs("AddressSpaceUnmapUserPage: region table claims mapping but PTE absent", virt);
    }
    if ((*pte & kAddrMask) != frame)
    {
        PanicAs("AddressSpaceUnmapUserPage: region table/PTE frame mismatch", virt);
    }
    // Atomic swap: a peer CPU may be setting the dirty bit on this leaf
    // right now; the returned value is the last one it published.
    const u64 old_pte = __atomic_exchange_n(pte, u64{0}, __ATOMIC_ACQ_REL);
    RetiredPageTables page_tables = PruneEmptyTablePathLocked(as, virt);

    // Compact the region table — swap the dying slot with the last
    // in-use slot. Order doesn't matter; destroy walks `region_count`
    // entries.
    const u16 last = u16(as->region_count - 1);
    if (idx != last)
    {
        as->regions[idx] = as->regions[last];
    }
    --as->region_count;
    return RetiredUserPage{virt, frame, page_tables, old_pte};
}
} // namespace

bool AddressSpaceCommitUserReservationReplacingOwnedRange(AddressSpace* as,
                                                          const AddressSpaceReservationToken& destination_token,
                                                          u64 destination_lo, u64 destination_hi, u64 source_lo,
                                                          u64 source_hi)
{
    if (as == nullptr || !destination_token.IsValid() || destination_token.owner_ != as ||
        !UserReservationRangeValid(destination_lo, destination_hi) || !UserReservationRangeValid(source_lo, source_hi))
    {
        return false;
    }
    if (destination_lo < source_hi && destination_hi > source_lo)
    {
        return false;
    }

    AddressSpaceMutationGuard mutation(*as);
    const u16 reservation_index = FindReservationIndex(as, destination_token.value_);
    if (reservation_index == kNoReservation || as->reservations[reservation_index].lo != destination_lo ||
        as->reservations[reservation_index].hi != destination_hi ||
        RangeOverlapsReservation(as, source_lo, source_hi) || RangeOverlapsWriteLease(as, source_lo, source_hi) ||
        RangeOverlapsWriteLease(as, destination_lo, destination_hi))
    {
        return false;
    }

    constexpr u64 kSeenWordBits = 64;
    const u64 destination_pages = (destination_hi - destination_lo) / kPageSize;
    const u64 source_pages = (source_hi - source_lo) / kPageSize;
    const u64 destination_words = (destination_pages + kSeenWordBits - 1) / kSeenWordBits;
    const u64 source_words = (source_pages + kSeenWordBits - 1) / kSeenWordBits;
    const u64 destination_bytes = destination_words * sizeof(u64);
    const u64 source_bytes = source_words * sizeof(u64);

    struct SeenBitsetGuard
    {
        explicit SeenBitsetGuard(u64* ptr) : words(ptr) {}
        ~SeenBitsetGuard()
        {
            if (words != nullptr)
            {
                KFree(words);
            }
        }
        SeenBitsetGuard(const SeenBitsetGuard&) = delete;
        SeenBitsetGuard& operator=(const SeenBitsetGuard&) = delete;

        u64* words;
    };

    // Validate both ledgers and every corresponding leaf before publishing or
    // retiring anything. Heap-allocating the bitsets keeps up to 8 KiB off the
    // kernel stack while making duplicate VA rows a refusal rather than
    // allowing a matching row count to hide a hole.
    {
        u64* const destination_seen = static_cast<u64*>(KMalloc(destination_bytes));
        if (destination_seen == nullptr)
        {
            return false;
        }
        SeenBitsetGuard destination_seen_guard(destination_seen);
        u64* const source_seen = static_cast<u64*>(KMalloc(source_bytes));
        if (source_seen == nullptr)
        {
            return false;
        }
        SeenBitsetGuard source_seen_guard(source_seen);
        memset(destination_seen, 0, destination_bytes);
        memset(source_seen, 0, source_bytes);

        u64 destination_count = 0;
        u64 source_count = 0;
        {
            sync::SpinLockGuard guard(as->regions_lock);
            for (u16 i = 0; i < as->region_count; ++i)
            {
                const AddressSpaceUserRegion& region = as->regions[i];
                const bool in_destination = region.vaddr >= destination_lo && region.vaddr < destination_hi;
                const bool in_source = region.vaddr >= source_lo && region.vaddr < source_hi;

                if (!in_destination && !in_source)
                {
                    if (region.reservation_token == destination_token.value_)
                    {
                        return false;
                    }
                    continue;
                }

                const u64 page_index = in_destination ? (region.vaddr - destination_lo) / kPageSize
                                                      : (region.vaddr - source_lo) / kPageSize;
                u64* const seen = in_destination ? destination_seen : source_seen;
                const u64 word = page_index / kSeenWordBits;
                const u64 bit = u64{1} << (page_index % kSeenWordBits);
                if ((seen[word] & bit) != 0)
                {
                    return false;
                }
                seen[word] |= bit;

                if ((in_destination && region.reservation_token != destination_token.value_) ||
                    (in_source && region.reservation_token != 0))
                {
                    return false;
                }
                u64* pte = WalkToPteIn(as->pml4_virt, region.vaddr, nullptr);
                if (pte == nullptr || (*pte & kPagePresent) == 0 || (*pte & kAddrMask) != region.frame)
                {
                    return false;
                }
                if (in_destination)
                {
                    ++destination_count;
                }
                else
                {
                    ++source_count;
                }
            }
        }
        if (destination_count != destination_pages || source_count != source_pages)
        {
            return false;
        }
    }

    // Validation succeeded under the same outer mutation transaction. Retire
    // source rows with a persistent scan so swap-removal stays O(region_count)
    // and no page-sized receipt array is needed on the kernel stack.
    u16 scan = 0;
    u64 retired_count = 0;
    while (retired_count < source_pages)
    {
        RetiredUserPage retired{};
        bool found = false;
        {
            sync::SpinLockGuard guard(as->regions_lock);
            while (scan < as->region_count)
            {
                const AddressSpaceUserRegion& region = as->regions[scan];
                if (region.vaddr >= source_lo && region.vaddr < source_hi)
                {
                    KASSERT(region.reservation_token == 0, "mm/as", "validated replacement source changed ownership");
                    retired = DetachUserPageByIndexLocked(as, scan);
                    found = true;
                    break;
                }
                ++scan;
            }
        }
        KASSERT(found, "mm/as", "validated replacement source page disappeared");
        {
            ScopedTaskIrqEnableForShootdown shootdown_irq;
            TlbShootdownAddr(as, retired.virt);
        }
        RetireOwnedFrame(retired.frame, retired.pte);
        ReleaseRetiredPageTables(retired.page_tables);
        ++retired_count;
    }

    // Publish the destination only after every source translation and frame
    // is retired. No recoverable failure remains after the validation pass.
    {
        sync::SpinLockGuard guard(as->regions_lock);
        u64 committed_count = 0;
        for (u16 i = 0; i < as->region_count; ++i)
        {
            if (as->regions[i].reservation_token == destination_token.value_)
            {
                KASSERT(as->regions[i].vaddr >= destination_lo && as->regions[i].vaddr < destination_hi, "mm/as",
                        "replacement destination escaped reservation");
                as->regions[i].reservation_token = 0;
                ++committed_count;
            }
        }
        KASSERT(committed_count == destination_pages, "mm/as", "validated replacement destination disappeared");
    }

    const u16 current_reservation_index = FindReservationIndex(as, destination_token.value_);
    KASSERT(current_reservation_index != kNoReservation, "mm/as",
            "replacement destination reservation disappeared during exclusive commit");
    const u16 last = static_cast<u16>(as->reservation_count - 1);
    if (current_reservation_index != last)
    {
        as->reservations[current_reservation_index] = as->reservations[last];
    }
    --as->reservation_count;
    return true;
}

namespace
{

bool UnmapOwnedUserPageInternal(AddressSpace* as, u64 virt, PhysAddr expected_frame, bool check_expected)
{
    if (as == nullptr)
    {
        return false;
    }
    if ((virt & 0xFFF) != 0)
    {
        PanicAs("AddressSpaceUnmapUserPage: unaligned virt", virt);
    }
    if (virt > kUserCanonicalMax)
    {
        PanicAs("AddressSpaceUnmapUserPage: virt outside canonical low half", virt);
    }
    if (check_expected && (expected_frame == kNullFrame || (expected_frame & 0xFFF) != 0))
    {
        return false;
    }
    AddressSpaceMutationGuard mutation(*as);
    if (RangeOverlapsReservation(as, virt, virt + kPageSize) || RangeOverlapsWriteLease(as, virt, virt + kPageSize))
    {
        return false;
    }
    RetiredUserPage retired{};
    {
        sync::SpinLockGuard guard(as->regions_lock);
        // Find the region. Linear scan over region_count — typical
        // region_count is small (<=128), and munmap is infrequent; this
        // stays cheaper than building an index.
        u16 found = u16(-1);
        for (u16 i = 0; i < as->region_count; ++i)
        {
            if (as->regions[i].vaddr == virt)
            {
                found = i;
                break;
            }
        }
        if (found == u16(-1))
        {
            return false;
        }
        if (check_expected && as->regions[found].frame != expected_frame)
        {
            return false;
        }
        retired = DetachUserPageByIndexLocked(as, found);
    }

    // The transaction stays exclusive until every CPU has discarded the
    // old translation and only then returns the backing frame for reuse.
    {
        ScopedTaskIrqEnableForShootdown shootdown_irq;
        TlbShootdownAddr(as, retired.virt);
    }
    RetireOwnedFrame(retired.frame, retired.pte);
    ReleaseRetiredPageTables(retired.page_tables);
    return true;
}

} // namespace

bool AddressSpaceUnmapUserPage(AddressSpace* as, u64 virt)
{
    return UnmapOwnedUserPageInternal(as, virt, kNullFrame, false);
}

bool AddressSpaceUnmapUserPageIfFrame(AddressSpace* as, u64 virt, PhysAddr expected_frame)
{
    return UnmapOwnedUserPageInternal(as, virt, expected_frame, true);
}

namespace
{

// Take the row's pages out of the address space, then the row itself. Caller
// holds mutation_lock and has checked that no write lease overlaps the range.
void RetireReservationMutationLocked(AddressSpace* as, u16 reservation_index)
{
    const AddressSpaceUserReservation reservation = as->reservations[reservation_index];

    // Token-tagged rows are the exact owned-page set. Keep the reservation
    // live while each page is structurally detached and its TLB/frame/table
    // retirement completes; ordinary mappers remain excluded for the entire
    // transaction. Swap-removal means `scan` stays on the same index after a
    // match so the row moved into that slot is checked next.
    u16 scan = 0;
    for (;;)
    {
        RetiredUserPage retired{};
        bool found = false;
        {
            sync::SpinLockGuard guard(as->regions_lock);
            while (scan < as->region_count && as->regions[scan].reservation_token != reservation.token_value)
            {
                ++scan;
            }
            if (scan < as->region_count)
            {
                KASSERT(as->regions[scan].vaddr >= reservation.lo && as->regions[scan].vaddr < reservation.hi, "mm/as",
                        "reservation-tagged page escaped its VA window");
                retired = DetachUserPageByIndexLocked(as, scan);
                found = true;
            }
        }
        if (!found)
        {
            break;
        }
        {
            ScopedTaskIrqEnableForShootdown shootdown_irq;
            TlbShootdownAddr(as, retired.virt);
        }
        RetireOwnedFrame(retired.frame, retired.pte);
        ReleaseRetiredPageTables(retired.page_tables);
    }

    // No untagged owned or borrowed leaf may exist inside the capability's
    // window. Reservation creation started empty and every generic map/unmap
    // path rejects overlap, so a survivor is ledger corruption, not a
    // recoverable conflict. The outer mutation transaction excludes every
    // PTE writer and teardown; keep interrupts enabled during this bounded
    // verification walk just as reservation creation does.
    for (u64 va = reservation.lo; va < reservation.hi; va += kPageSize)
    {
        u64* pte = WalkToPteIn(as->pml4_virt, va, nullptr);
        KASSERT(pte == nullptr || (*pte & kPagePresent) == 0, "mm/as", "foreign PTE survived reservation release");
    }

    const u16 last = static_cast<u16>(as->reservation_count - 1);
    if (reservation_index != last)
    {
        as->reservations[reservation_index] = as->reservations[last];
    }
    --as->reservation_count;
}

void FinishClosingReservationsMutationLocked(AddressSpace* as)
{
    for (u16 i = 0; i < as->reservation_count;)
    {
        const AddressSpaceUserReservation& row = as->reservations[i];
        if (!row.closing || RangeOverlapsWriteLeaseLatch(as, row.lo, row.hi, &as->deferred_reservation_release))
        {
            ++i;
            continue;
        }
        RetireReservationMutationLocked(as, i); // swap-removal: look at this index again
    }
}

} // namespace

bool AddressSpaceReleaseUserReservation(AddressSpace* as, const AddressSpaceReservationToken& token, u64 expected_lo,
                                        u64 expected_hi)
{
    if (as == nullptr || !token.IsValid() || token.owner_ != as || !UserReservationRangeValid(expected_lo, expected_hi))
    {
        return false;
    }

    AddressSpaceMutationGuard mutation(*as);
    const u16 reservation_index = FindReservationIndex(as, token.value_);
    if (reservation_index == kNoReservation || as->reservations[reservation_index].lo != expected_lo ||
        as->reservations[reservation_index].hi != expected_hi)
    {
        return false;
    }
    if (RangeOverlapsWriteLeaseLatch(as, expected_lo, expected_hi, &as->deferred_reservation_release))
    {
        // A sibling thread is inside a syscall that will still store through
        // this range. Do not wait for it: the caller can be the reaper, and a
        // lease holder may be waiting for the reaper. The row keeps the range
        // closed to everybody and the last lease holder finishes the release.
        as->reservations[reservation_index].closing = true;
        return true;
    }
    RetireReservationMutationLocked(as, reservation_index);
    return true;
}

bool AddressSpaceMapBorrowedRange(AddressSpace* as, u64 virt, const PhysAddr* frames, u64 count, u64 flags)
{
    if (as == nullptr)
    {
        PanicAs("AddressSpaceMapBorrowedRange with null AS", virt);
    }
    if ((virt & 0xFFF) != 0)
    {
        PanicAs("AddressSpaceMapBorrowedRange: unaligned virt", virt);
    }
    if (frames == nullptr || count == 0 || count > kMaxBorrowedRangePages)
    {
        return false;
    }
    constexpr u64 kCanonicalLastPage = kUserCanonicalTopExclusive - kPageSize;
    const u64 last_page_offset = (count - 1) * kPageSize;
    if (virt > kCanonicalLastPage || last_page_offset > kCanonicalLastPage - virt)
    {
        PanicAs("AddressSpaceMapBorrowedRange: range outside canonical low half", virt);
    }
    if (virt > kUserVaLastPage || last_page_offset > kUserVaLastPage - virt)
    {
        return false; // the reserved top user page is never mappable
    }
    if ((flags & kPageUser) == 0)
    {
        PanicAs("AddressSpaceMapBorrowedRange: flags missing kPageUser", flags);
    }
    if ((flags & (kPageWritable | kPageUserEverWritable)) != 0 && (flags & kPageNoExecute) == 0)
    {
        PanicAs("AddressSpaceMapBorrowedRange: W^X violation", flags);
    }
    if ((flags & kPageGlobal) != 0)
    {
        PanicAs("AddressSpaceMapBorrowedRange: kPageGlobal on user page", flags);
    }
    for (u64 page = 0; page < count; ++page)
    {
        if ((frames[page] & 0xFFF) != 0)
        {
            PanicAs("AddressSpaceMapBorrowedRange: unaligned phys", frames[page]);
        }
    }

    AddressSpaceMutationGuard mutation(*as);
    const u64 range_hi = virt + count * kPageSize;
    if (RangeOverlapsReservation(as, virt, range_hi))
    {
        return false;
    }
    u8 missing_tables = 0;
    {
        sync::SpinLockGuard guard(as->regions_lock);
        if (!PrepareBorrowedRangePlanLocked(as->pml4_virt, virt, count, missing_tables))
        {
            return false;
        }
    }

    PageTableReserve reserve{};
    if (!PreparePageTableReserve(reserve, missing_tables))
    {
        KLOG_WARN_V("mm/as", "MapBorrowedRange: frame pool dry building page tables", virt);
        return false;
    }
    {
        sync::SpinLockGuard guard(as->regions_lock);
        for (u64 page = 0; page < count; ++page)
        {
            const u64 page_virt = virt + page * kPageSize;
            u64* pte = WalkToPteIn(as->pml4_virt, page_virt, &reserve);
            KASSERT(pte != nullptr, "mm/as", "prepared borrowed-range transaction produced no leaf PTE");
            KASSERT((*pte & kPagePresent) == 0, "mm/as", "borrowed-range transaction raced an existing PTE");
            *pte = (frames[page] & kAddrMask) | (UserPteStickyFlagsForMap(flags) | kPagePresent | kPageUserBorrowed);
        }
    }
    KASSERT(reserve.next == reserve.count, "mm/as", "borrowed-range transaction left prepared tables unused");
    ReleasePageTableReserve(reserve);
    {
        ScopedTaskIrqEnableForShootdown shootdown_irq;
        TlbShootdownRange(as, virt, count * kPageSize);
    }
    return true;
}

bool AddressSpaceMapBorrowedPage(AddressSpace* as, u64 virt, PhysAddr frame, u64 flags)
{
    return AddressSpaceMapBorrowedRange(as, virt, &frame, 1, flags);
}

PhysAddr AddressSpaceProbePte(const AddressSpace* as, u64 virt)
{
    if (as == nullptr)
        return kNullFrame;
    if ((virt & 0xFFF) != 0)
        PanicAs("AddressSpaceProbePte: unaligned virt", virt);
    sync::SpinLockGuard guard(as->regions_lock);
    u64* pte = WalkToPteIn(as->pml4_virt, virt, nullptr);
    if (pte == nullptr || (*pte & kPagePresent) == 0)
        return kNullFrame;
    return *pte & kAddrMask;
}

u64 AddressSpaceProbePteRaw(const AddressSpace* as, u64 virt)
{
    if (as == nullptr)
        return 0;
    if ((virt & 0xFFF) != 0)
        PanicAs("AddressSpaceProbePteRaw: unaligned virt", virt);
    sync::SpinLockGuard guard(as->regions_lock);
    u64* pte = WalkToPteIn(as->pml4_virt, virt, nullptr);
    if (pte == nullptr || (*pte & kPagePresent) == 0)
        return 0;
    return *pte;
}

u64 AddressSpaceNextPresentPage(const AddressSpace* as, u64 va, u64 hi)
{
    if (as == nullptr)
        return ~u64{0};
    if ((va & (kPageSize - 1)) != 0)
        PanicAs("AddressSpaceNextPresentPage: unaligned va", va);
    while (va < hi)
    {
        // regions_lock keeps the tables alive; dropping it every 512 probes
        // bounds the time interrupts stay off.
        sync::SpinLockGuard guard(as->regions_lock);
        const SparseWalkStep step = NextPresentLeaf(as->pml4_virt, va, hi, 512, [](PhysAddr table)
                                                    { return static_cast<const u64*>(PhysToVirt(table)); });
        if (step.found)
            return step.va;
        va = step.va;
    }
    return ~u64{0};
}

u64 AddressSpaceFrameBudgetFree(const AddressSpace* as)
{
    if (as == nullptr)
        return 0;
    sync::SpinLockGuard guard(as->regions_lock);
    const u64 used = as->region_count + as->kernel_pages;
    return used < as->frame_budget ? as->frame_budget - used : 0;
}

u64 AddressSpaceNewImageBudget(const AddressSpace* as)
{
    if (as == nullptr)
        return 0;
    sync::SpinLockGuard guard(as->regions_lock);
    return as->kernel_pages < as->frame_budget ? as->frame_budget - as->kernel_pages : 0;
}

UserPageFutexInfo AddressSpaceLookupUserFutexPage(const AddressSpace* as, u64 user_va)
{
    UserPageFutexInfo out{};
    if (as == nullptr || user_va > kUserVaMax)
        return out;
    const u64 page_va = user_va & ~(kPageSize - 1);
    sync::SpinLockGuard guard(as->regions_lock);
    u64* pte = WalkToPteIn(as->pml4_virt, page_va, nullptr);
    constexpr u64 kReadableUser = kPagePresent | kPageUser;
    if (pte == nullptr || (*pte & kReadableUser) != kReadableUser)
        return out;
    out.phys_frame = *pte & kAddrMask;
    out.present = true;
    out.is_borrowed = (*pte & kPageUserBorrowed) != 0;
    return out;
}

PhysAddr AddressSpaceWalkUserPhysAddr(const AddressSpace* as, u64 user_va)
{
    const UserPageFutexInfo info = AddressSpaceLookupUserFutexPage(as, user_va);
    if (!info.present || info.phys_frame == kNullFrame)
        return kNullFrame;
    return (info.phys_frame & ~(kPageSize - 1)) | (user_va & (kPageSize - 1));
}

// ---------------------------------------------------------------------------
// Copy-on-write, shared frames and file-backed VMAs.
// Lock order: see address_space.h "Copy-on-write, shared frames and file
// mappings". Every helper suffixed `MutationLocked` requires the caller to
// own as->mutation_lock; none of them is entered with regions_lock held.
// ---------------------------------------------------------------------------
namespace
{

constexpr u64 kUserVaEnd = kUserVaTopExclusive;
constexpr u16 kNoFileVma = 0xFFFF;

bool UserPageRangeValid(u64 lo, u64 hi)
{
    return lo < hi && (lo & (kPageSize - 1)) == 0 && (hi & (kPageSize - 1)) == 0 && hi <= kUserVaEnd;
}

u16 FindFileVmaMutationLocked(const AddressSpace* as, u64 va)
{
    for (u16 i = 0; i < as->file_vma_count; ++i)
    {
        if (va >= as->file_vmas[i].lo && va < as->file_vmas[i].hi)
        {
            return i;
        }
    }
    return kNoFileVma;
}

bool FileVmasOverlapMutationLocked(const AddressSpace* as, u64 lo, u64 hi)
{
    for (u16 i = 0; i < as->file_vma_count; ++i)
    {
        if (as->file_vmas[i].lo < hi && lo < as->file_vmas[i].hi)
        {
            return true;
        }
    }
    return false;
}

// Make room for `extra` more VMAs. KMalloc under a sleepable mutex is legal.
bool FileVmaReserveMutationLocked(AddressSpace* as, u32 extra)
{
    const u32 need = static_cast<u32>(as->file_vma_count) + extra;
    if (need > kMaxFileVmasPerAs)
    {
        return false;
    }
    if (need <= as->file_vma_capacity)
    {
        return true;
    }
    u32 cap = (as->file_vma_capacity == 0) ? 8u : static_cast<u32>(as->file_vma_capacity) * 2u;
    while (cap < need)
    {
        cap *= 2u;
    }
    if (cap > kMaxFileVmasPerAs)
    {
        cap = kMaxFileVmasPerAs;
    }
    auto* grown = static_cast<AddressSpaceFileVma*>(KMalloc(sizeof(AddressSpaceFileVma) * cap));
    if (grown == nullptr)
    {
        return false;
    }
    if (as->file_vma_count != 0)
    {
        memcpy(grown, as->file_vmas, sizeof(AddressSpaceFileVma) * as->file_vma_count);
    }
    KFree(as->file_vmas);
    as->file_vmas = grown;
    as->file_vma_capacity = static_cast<u16>(cap);
    return true;
}

// Drop the VMA references of a detached table, then the table. Must run
// with NO mutation_lock held: the last file reference writes the file back.
// Unsubscribes `owner` from each file BEFORE dropping the file reference (and
// strictly before `AddressSpaceRelease` frees `owner`).
void ReleaseDetachedFileVmas(AddressSpace* owner, AddressSpaceFileVma* vmas, u16 count)
{
    for (u16 i = 0; i < count; ++i)
    {
        PageCacheUnsubscribeMapping(vmas[i].file, owner);
        PageCacheFileRelease(vmas[i].file);
    }
    KFree(vmas);
}

// Fork: the child inherits every VMA not marked MADV_DONTFORK, subscribing and
// retaining each file. Caller owns parent->mutation_lock. Holding
// child->mutation_lock across subscription and child->file_vmas publication
// (parent->mutation_lock -> child->mutation_lock -> CacheLock, strictly acyclic
// because child is unpublished elsewhere) ensures a concurrent
// PageCacheNoteFileTruncate cannot observe partially-populated child->file_vmas.
bool CopyFileVmasForFork(const AddressSpace* parent, AddressSpace* child)
{
    u16 keep = 0;
    for (u16 i = 0; i < parent->file_vma_count; ++i)
    {
        if ((parent->file_vmas[i].flags & kFileVmaDontFork) == 0)
        {
            ++keep;
        }
    }
    if (keep == 0)
    {
        return true;
    }
    auto* vmas = static_cast<AddressSpaceFileVma*>(KMalloc(sizeof(AddressSpaceFileVma) * keep));
    if (vmas == nullptr)
    {
        return false;
    }
    AddressSpaceMutationGuard child_mutation(*child);
    u16 n = 0;
    for (u16 i = 0; i < parent->file_vma_count; ++i)
    {
        if ((parent->file_vmas[i].flags & kFileVmaDontFork) != 0)
        {
            continue;
        }
        vmas[n] = parent->file_vmas[i];
        if (!PageCacheSubscribeMapping(vmas[n].file, child))
        {
            for (u16 j = 0; j < n; ++j)
            {
                PageCacheUnsubscribeMapping(vmas[j].file, child);
                PageCacheFileRelease(vmas[j].file);
            }
            KFree(vmas);
            return false;
        }
        PageCacheFileRetain(vmas[n].file);
        ++n;
    }
    child->file_vmas = vmas;
    child->file_vma_count = n;
    child->file_vma_capacity = n;
    child->file_vma_generation = 1;
    return true;
}

// Unmap every ledger-owned, untokened page with vaddr in [lo, hi), one page
// per structural transaction (same shape as ReleaseUserReservation).
// `keep_leased` leaves pages under a live write lease mapped. `jit_pages`, if
// given, counts the JIT pages among them. Returns the number of pages retired.
u64 UnmapOwnedPagesInRangeMutationLocked(AddressSpace* as, u64 lo, u64 hi, bool keep_leased = false,
                                         u64* jit_pages = nullptr)
{
    // No lease can appear while the caller holds mutation_lock, so one question
    // about the whole range usually answers it for every page.
    const bool ask_per_page = keep_leased && RangeOverlapsWriteLease(as, lo, hi);
    u64 retired_count = 0;
    u16 scan = 0;
    for (;;)
    {
        RetiredUserPage retired{};
        bool found = false;
        {
            sync::SpinLockGuard guard(as->regions_lock);
            while (scan < as->region_count && (as->regions[scan].vaddr < lo || as->regions[scan].vaddr >= hi ||
                                               as->regions[scan].reservation_token != 0))
            {
                ++scan;
            }
            if (scan < as->region_count)
            {
                found = true;
                retired.virt = as->regions[scan].vaddr;
                if (!ask_per_page)
                {
                    retired = DetachUserPageByIndexLocked(as, scan);
                }
            }
        }
        if (!found)
        {
            break;
        }
        if (ask_per_page)
        {
            // Lock order: write_leases_lock comes before regions_lock. The row
            // stays where it is, because the caller owns mutation_lock.
            if (RangeOverlapsWriteLease(as, retired.virt, retired.virt + kPageSize))
            {
                ++scan;
                continue;
            }
            sync::SpinLockGuard guard(as->regions_lock);
            retired = DetachUserPageByIndexLocked(as, scan);
        }
        if (jit_pages != nullptr && (retired.pte & kPageUserJit) != 0)
        {
            ++*jit_pages;
        }
        {
            ScopedTaskIrqEnableForShootdown shootdown_irq;
            TlbShootdownAddr(as, retired.virt);
        }
        RetireOwnedFrame(retired.frame, retired.pte);
        ReleaseRetiredPageTables(retired.page_tables);
        ++retired_count;
    }
    return retired_count;
}

// Unmap the pages of every file VMA overlapping [lo, hi), clipped to it.
u64 UnmapFileVmaPagesMutationLocked(AddressSpace* as, u64 lo, u64 hi)
{
    u64 n = 0;
    for (u16 i = 0; i < as->file_vma_count; ++i)
    {
        const u64 a = (as->file_vmas[i].lo > lo) ? as->file_vmas[i].lo : lo;
        const u64 b = (as->file_vmas[i].hi < hi) ? as->file_vmas[i].hi : hi;
        if (a < b)
        {
            n += UnmapOwnedPagesInRangeMutationLocked(as, a, b);
        }
    }
    return n;
}

// Split VMAs so no VMA straddles `lo` or `hi`. Each split retains the file
// for the new half. Returns false (table unchanged past the failing split)
// on OOM; already-performed splits are harmless (identical mappings).
bool SplitFileVmasAtMutationLocked(AddressSpace* as, u64 cut)
{
    const u16 idx = FindFileVmaMutationLocked(as, cut);
    if (idx == kNoFileVma || as->file_vmas[idx].lo == cut)
    {
        return true;
    }
    if (!FileVmaReserveMutationLocked(as, 1))
    {
        return false;
    }
    AddressSpaceFileVma upper = as->file_vmas[idx];
    upper.pgoff += (cut - upper.lo) >> kPageSizeLog2;
    upper.lo = cut;
    if (!PageCacheSubscribeMapping(upper.file, as))
    {
        return false;
    }
    as->file_vmas[idx].hi = cut;
    PageCacheFileRetain(upper.file);
    as->file_vmas[as->file_vma_count++] = upper;
    ++as->file_vma_generation;
    return true;
}

// Break COW on the present Cow page at `page`. Caller owns mutation_lock,
// so no other mapper/unmapper/forker of `as` runs; hardware A/D updates are
// absorbed by CAS. Never holds regions_lock across the allocation or copy.
UserFaultResult BreakCowMutationLocked(AddressSpace* as, u64 page)
{
    u64 pte = 0;
    PhysAddr old_frame = kNullFrame;
    CowFaultAction action = CowFaultAction::NotCow;
    {
        sync::SpinLockGuard guard(as->regions_lock);
        u64* leaf = WalkToPteIn(as->pml4_virt, page, nullptr);
        if (leaf == nullptr)
        {
            return UserFaultResult::NotHandled;
        }
        pte = __atomic_load_n(leaf, __ATOMIC_ACQUIRE);
        old_frame = pte & kAddrMask;
        action = CowDecideWriteFault(pte, PageRefSharers(old_frame));
        if (action == CowFaultAction::ReuseInPlace)
        {
            // Sole owner: sharers==0 observed under our mutation_lock is
            // stable (only an owner holding its own mutation_lock can add a
            // sharer, and we are the only owner left).
            u64 observed = pte;
            while (!__atomic_compare_exchange_n(leaf, &observed, CowReusePte(observed), /*weak=*/false,
                                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            {
                KASSERT((observed & kAddrMask) == old_frame, "mm/as", "COW reuse: frame changed under mutation lock");
            }
        }
    }
    switch (action)
    {
    case CowFaultAction::NotCow:
        return UserFaultResult::NotHandled;
    case CowFaultAction::Spurious:
        return UserFaultResult::Handled;
    case CowFaultAction::ReuseInPlace:
        // Upgrade only (RO -> RW): a peer CPU holding the stale RO entry
        // takes one spurious fault and finds the page writable. Check and
        // invlpg share one pin so they hit the same CPU.
        {
            cpu::CurrentCpuPinned pcpu;
            if (pcpu->current_as == as)
            {
                Invlpg(page);
            }
        }
        return UserFaultResult::Handled;
    case CowFaultAction::Copy:
        break;
    }

    auto copy_r = AllocateUserFrame();
    if (!copy_r)
    {
        return UserFaultResult::OutOfMemory;
    }
    const PhysAddr copy = copy_r.value();
    // Our reference keeps `old_frame` alive; its contents are the logical
    // page contents of every Cow sharer (and of a page-cache file page).
    memcpy(PhysToVirt(copy), PhysToVirt(old_frame), kPageSize);
    {
        sync::SpinLockGuard guard(as->regions_lock);
        u64* leaf = WalkToPteIn(as->pml4_virt, page, nullptr);
        KASSERT(leaf != nullptr, "mm/as", "COW copy: leaf vanished under mutation lock");
        u64 observed = __atomic_load_n(leaf, __ATOMIC_ACQUIRE);
        for (;;)
        {
            // mutation_lock excludes every software PTE writer of `as`; only
            // hardware A/D bits can move underneath us.
            KASSERT((observed & kAddrMask) == old_frame && (observed & kPageUserCow) != 0, "mm/as",
                    "COW copy: leaf changed under mutation lock");
            if (__atomic_compare_exchange_n(leaf, &observed, CowCopiedPte(observed, copy), /*weak=*/false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            {
                break;
            }
        }
        // O(regions) ledger fix-up; the ledger has no VA index.
        for (u16 i = 0; i < as->region_count; ++i)
        {
            if (as->regions[i].vaddr == page)
            {
                as->regions[i].frame = copy;
                break;
            }
        }
    }
    // Every CPU running `as` must drop the RO translation of `old_frame`
    // before this AS's reference on it is released.
    {
        ScopedTaskIrqEnableForShootdown shootdown_irq;
        TlbShootdownAddr(as, page);
    }
    PageRefRelease(old_frame);
    return UserFaultResult::Handled;
}

UserFaultResult FileStatusToFault(PageCacheGetStatus status)
{
    switch (status)
    {
    case PageCacheGetStatus::Ok:
        return UserFaultResult::Handled;
    case PageCacheGetStatus::BeyondEof:
    case PageCacheGetStatus::IoError:
        return UserFaultResult::SigBus;
    case PageCacheGetStatus::NoMemory:
        return UserFaultResult::OutOfMemory;
    }
    return UserFaultResult::SigBus;
}

} // namespace

bool AddressSpaceMapSharedUserFrame(AddressSpace* as, u64 virt, PhysAddr frame, u64 flags)
{
    if (as == nullptr || frame == kNullFrame || !PageRefShare(frame))
    {
        return false;
    }
    if (!AddressSpaceMapUserPage(as, virt, frame, flags))
    {
        PageRefRelease(frame);
        return false;
    }
    return true;
}

UserFaultResult AddressSpaceResolveUserFault(AddressSpace* as, u64 user_va, bool is_write, bool is_exec,
                                             bool allow_file_fill)
{
    if (as == nullptr || user_va >= kUserVaEnd)
    {
        return UserFaultResult::NotHandled;
    }
    const u64 page = user_va & ~(kPageSize - 1);
    // Each round either resolves, fails, or observed a racing VMA change;
    // a private write to a freshly filled cache page takes two rounds
    // (fill read-only/Cow, then break COW).
    for (u32 round = 0; round < 8; ++round)
    {
        AddressSpaceFileVma snap{};
        u32 generation = 0;
        {
            AddressSpaceMutationGuard mutation(*as);
            u64 pte = 0;
            {
                sync::SpinLockGuard guard(as->regions_lock);
                u64* leaf = WalkToPteIn(as->pml4_virt, page, nullptr);
                pte = (leaf != nullptr) ? __atomic_load_n(leaf, __ATOMIC_ACQUIRE) : 0;
            }
            if ((pte & kPagePresent) != 0)
            {
                if ((pte & kPageUser) == 0)
                {
                    return UserFaultResult::NotHandled;
                }
                if (is_exec)
                {
                    // Present + executable means a stale TLB entry.
                    return ((pte & kPageNoExecute) == 0) ? UserFaultResult::Handled : UserFaultResult::NotHandled;
                }
                if (!is_write || (pte & kPageWritable) != 0)
                {
                    return UserFaultResult::Handled; // spurious (stale RO/NP entry)
                }
                return BreakCowMutationLocked(as, page);
            }
            const u16 idx = FindFileVmaMutationLocked(as, page);
            if (idx == kNoFileVma)
            {
                return UserFaultResult::NotHandled;
            }
            snap = as->file_vmas[idx];
            if ((is_write && (snap.pte_flags & kPageWritable) == 0) ||
                (is_exec && (snap.pte_flags & kPageNoExecute) != 0))
            {
                return UserFaultResult::NotHandled; // PROT violation: SIGSEGV
            }
            if (!allow_file_fill)
            {
                // The fill sleeps on the page-cache mutex, the filesystem
                // and the block driver; the faulting task owns a kernel
                // mutex one of them may need. Fail the access (extable
                // fixup / EFAULT) instead of risking a self-deadlock.
                return UserFaultResult::NotHandled;
            }
            PageCacheFileRetain(snap.file);
            generation = as->file_vma_generation;
        }

        // File I/O with no AS lock held.
        const bool shared = (snap.flags & kFileVmaShared) != 0;
        const u64 index = snap.pgoff + ((page - snap.lo) >> kPageSizeLog2);
        PhysAddr frame = kNullFrame;
        bool cached = false;
        u64 trunc_seq = 0;
        const PageCacheGetStatus status =
            PageCacheGetPageWithSeq(snap.file, index, shared, &frame, &cached, &trunc_seq);
        (void)cached;
        if (status != PageCacheGetStatus::Ok)
        {
            PageCacheFileRelease(snap.file);
            return FileStatusToFault(status);
        }

        bool mapped = false;
        bool raced = false;
        {
            AddressSpaceMutationGuard mutation(*as);
            if (as->file_vma_generation != generation || PageCacheFileTruncateSeq(snap.file) != trunc_seq)
            {
                raced = true;
            }
            else
            {
                u64 pte = 0;
                {
                    sync::SpinLockGuard guard(as->regions_lock);
                    u64* leaf = WalkToPteIn(as->pml4_virt, page, nullptr);
                    pte = (leaf != nullptr) ? __atomic_load_n(leaf, __ATOMIC_ACQUIRE) : 0;
                }
                if ((pte & kPagePresent) != 0)
                {
                    raced = true; // another thread filled it; re-evaluate
                }
                else
                {
                    u64 flags = snap.pte_flags & ~(kPageUserCow | kPageUserSoftPolicyMask);
                    flags |= kPageUserFileBacked;
                    if (shared)
                    {
                        flags |= kPageUserShared;
                    }
                    else if ((flags & kPageWritable) != 0)
                    {
                        // Private writable view of a file page: always install
                        // COW + FileBacked so both cached frames (CowCopiedPte)
                        // and uncached fallback frames (CowReusePte) clear
                        // kPageUserFileBacked on the first write fault.
                        flags = (flags & ~kPageWritable) | kPageUserCow | kPageUserEverWritable;
                    }
                    if ((snap.flags & kFileVmaDontFork) != 0)
                    {
                        flags |= kPageUserDontFork;
                    }
                    mapped = MapOwnedUserPageMutationLocked(as, page, frame, flags, 0);
                }
            }
        }
        if (!mapped)
        {
            PageRefRelease(frame);
        }
        PageCacheFileRelease(snap.file);
        if (raced)
        {
            continue;
        }
        if (!mapped)
        {
            return UserFaultResult::OutOfMemory;
        }
        if (is_write && !shared)
        {
            continue; // next round breaks COW on the page just mapped
        }
        return UserFaultResult::Handled;
    }
    return UserFaultResult::NotHandled;
}

UserFaultResult UserPageFaultTryResolve(u64 cr2, u64 error_code)
{
    constexpr u64 kPfPresent = 1ULL << 0;
    constexpr u64 kPfWrite = 1ULL << 1;
    constexpr u64 kPfReserved = 1ULL << 3;
    constexpr u64 kPfFetch = 1ULL << 4;
    constexpr u64 kPfProtKey = 1ULL << 5;
    if ((error_code & (kPfReserved | kPfProtKey)) != 0 || cr2 >= kUserVaEnd)
    {
        return UserFaultResult::NotHandled;
    }
    const bool is_write = (error_code & kPfWrite) != 0;
    const bool is_exec = (error_code & kPfFetch) != 0;
    // Only two kinds of fault are ours: a write to a present page (COW) and
    // a not-present access (file demand fill). Skip everything else before
    // touching any lock.
    if ((error_code & kPfPresent) != 0 && !is_write)
    {
        return UserFaultResult::NotHandled;
    }
    // The resolver sleeps (mutexes, frame allocation, file I/O); bail out
    // in any context that cannot. IF=0 alone is NOT such a context here: the
    // Linux SYSCALL entry masks IF for the whole syscall, so every kernel
    // copy faults with IF=0; non-preemptible code is caught by the
    // spinlock / critical / hard-IRQ checks below.
    if (!cpu::BspInstalled() || sched::CurrentTask() == nullptr || cpu::CriticalNesting() != 0 ||
        arch::HardIrqNestDepth() != 0 || arch::NmiIstNestDepth() != 0)
    {
        return UserFaultResult::NotHandled;
    }
    const cpu::PerCpu* self = cpu::CurrentCpu();
    if (self == nullptr || self->held_locks_count != 0)
    {
        return UserFaultResult::NotHandled;
    }
    AddressSpace* as = AddressSpaceCurrent();
    if (as == nullptr)
    {
        return UserFaultResult::NotHandled;
    }
    // Re-entrancy: a fault taken while this task already owns the AS
    // mutation lock (kernel copy inside an mm transaction) must not
    // self-deadlock on the non-recursive mutex.
    if (as->mutation_lock.owner == sched::CurrentTask())
    {
        return UserFaultResult::NotHandled;
    }
    // A kernel copy (extable path) may run while its task owns a kernel
    // mutex (filesystem, page cache, block driver, ...). The file fill would
    // sleep on those; refuse it (EFAULT) rather than self-deadlock. A COW
    // break needs only this AS's mutation lock (checked above) and frames.
    const bool allow_file_fill = !sched::CurrentTaskOwnsInternalMutex();
    // The #PF gate entered with IF=0: re-enable interrupts for the sleeping
    // resolve (block-device completion waits, TLB shootdown IPIs) and
    // restore IF=0 for the trap return.
    ScopedFaultResolveIrqEnable irq_window;
    return AddressSpaceResolveUserFault(as, cr2, is_write, is_exec, allow_file_fill);
}

namespace
{

bool PageCacheTryRetainAsCallback(void* owner)
{
    return AddressSpaceTryRetain(static_cast<AddressSpace*>(owner));
}

void PageCacheReleaseAsCallback(void* owner)
{
    AddressSpaceRelease(static_cast<AddressSpace*>(owner));
}

void PageCacheRevokePastEofAsCallback(void* owner, PageCacheFile* file, u64 first_past_eof_page)
{
    AddressSpaceRevokeTruncatedFilePages(static_cast<AddressSpace*>(owner), file, first_past_eof_page);
}

constinit bool g_page_cache_callbacks_registered = false;

void EnsurePageCacheMappingCallbacksRegistered()
{
    if (__atomic_load_n(&g_page_cache_callbacks_registered, __ATOMIC_ACQUIRE))
    {
        return;
    }
    const PageCacheMappingCallbacks cb{
        &PageCacheTryRetainAsCallback,
        &PageCacheReleaseAsCallback,
        &PageCacheRevokePastEofAsCallback,
    };
    PageCacheSetMappingCallbacks(&cb);
    __atomic_store_n(&g_page_cache_callbacks_registered, true, __ATOMIC_RELEASE);
}

u64 RevokeTruncatedFilePagesMutationLocked(AddressSpace* as, PageCacheFile* file, u64 first_past_eof_page)
{
    u64 revoked = 0;
    bool touched = false;
    for (u16 vi = 0; vi < as->file_vma_count; ++vi)
    {
        const AddressSpaceFileVma& v = as->file_vmas[vi];
        if (v.file != file)
        {
            continue;
        }
        const u64 vma_pages = (v.hi - v.lo) >> kPageSizeLog2;
        const u64 vma_end_pgoff = v.pgoff + vma_pages;
        if (vma_end_pgoff <= first_past_eof_page)
        {
            continue;
        }
        const u64 skip_pages = (first_past_eof_page > v.pgoff) ? (first_past_eof_page - v.pgoff) : 0u;
        if (skip_pages >= vma_pages)
        {
            continue;
        }
        const u64 zap_lo = v.lo + (skip_pages << kPageSizeLog2);
        const u64 zap_hi = v.hi;
        touched = true;

        u16 scan = 0;
        for (;;)
        {
            u64 cand_va = 0;
            bool found = false;
            {
                sync::SpinLockGuard guard(as->regions_lock);
                while (scan < as->region_count)
                {
                    const u64 va = as->regions[scan].vaddr;
                    if (va < zap_lo || va >= zap_hi || as->regions[scan].reservation_token != 0)
                    {
                        ++scan;
                        continue;
                    }
                    u64* leaf = WalkToPteIn(as->pml4_virt, va, nullptr);
                    const u64 pte = (leaf != nullptr) ? __atomic_load_n(leaf, __ATOMIC_ACQUIRE) : 0;
                    // Revoke ONLY pages still backed by the file cache
                    // (`kPageUserFileBacked`). Private COW copies clear
                    // `kPageUserFileBacked` (even if a later fork() re-sets
                    // `kPageUserCow`), while unbroken MAP_PRIVATE pages
                    // downgraded via mprotect(PROT_READ) preserve it.
                    if ((pte & kPageUserFileBacked) == 0)
                    {
                        ++scan;
                        continue;
                    }
                    cand_va = va;
                    found = true;
                    break;
                }
            }
            if (!found)
            {
                break;
            }
            // Check write leases outside regions_lock (write_leases_lock is a
            // peer spinlock); as->mutation_lock keeps regions[scan] stable.
            // Latch `deferred_truncate_revoke` under write_leases_lock so
            // AddressSpaceReleaseWriteLease completes revocation once the lease
            // drops.
            if (RangeOverlapsWriteLeaseMarkDeferred(as, cand_va, cand_va + kPageSize))
            {
                ++scan;
                continue;
            }
            RetiredUserPage retired{};
            {
                sync::SpinLockGuard guard(as->regions_lock);
                KASSERT(scan < as->region_count && as->regions[scan].vaddr == cand_va, "mm/as",
                        "truncate revoke: region row shifted under mutation_lock");
                retired = DetachUserPageByIndexLocked(as, scan);
            }
            {
                ScopedTaskIrqEnableForShootdown shootdown_irq;
                TlbShootdownAddr(as, retired.virt);
            }
            // Release frame directly without PageCacheNoteFrameDirty so a
            // truncated past-EOF page is never re-dirtied into the cache.
            PageRefRelease(retired.frame);
            ReleaseRetiredPageTables(retired.page_tables);
            ++revoked;
        }
    }
    if (touched)
    {
        ++as->file_vma_generation;
    }
    return revoked;
}

void RevokeDeferredTruncatedFilePages(AddressSpace* as)
{
    if (as == nullptr)
    {
        return;
    }
    // PTE revocation covers every file VMA unconditionally; kDropCap matches
    // the 32-lease ceiling for batching post-revoke idle page-cache drops.
    constexpr u32 kDropCap = 32;
    PageCacheFile* to_drop[kDropCap];
    u32 drop_count = 0;
    {
        AddressSpaceMutationGuard mutation(*as);
        for (u16 vi = 0; vi < as->file_vma_count; ++vi)
        {
            PageCacheFile* file = as->file_vmas[vi].file;
            if (file == nullptr)
            {
                continue;
            }
            // Skip duplicate file pointers already swept in this pass.
            bool seen = false;
            for (u16 pj = 0; pj < vi; ++pj)
            {
                if (as->file_vmas[pj].file == file)
                {
                    seen = true;
                    break;
                }
            }
            if (seen)
            {
                continue;
            }
            const u64 sz = PageCacheFileSize(file);
            const u64 first_past_eof = (sz == 0) ? 0u : (((sz - 1u) >> kPageSizeLog2) + 1u);
            if (RevokeTruncatedFilePagesMutationLocked(as, file, first_past_eof) != 0 && drop_count < kDropCap)
            {
                PageCacheFileRetain(file);
                to_drop[drop_count++] = file;
            }
        }
    }
    for (u32 i = 0; i < drop_count; ++i)
    {
        PageCacheDropIdlePastEof(to_drop[i]);
        PageCacheFileRelease(to_drop[i]);
    }
}

} // namespace

u64 AddressSpaceUnmapOwnedRange(AddressSpace* as, u64 lo, u64 hi, u64* jit_pages)
{
    if (as == nullptr || !UserPageRangeValid(lo, hi))
    {
        return 0;
    }
    AddressSpaceMutationGuard mutation(*as);
    return UnmapOwnedPagesInRangeMutationLocked(as, lo, hi, /*keep_leased=*/true, jit_pages);
}

OwnedPageCounts AddressSpaceCountOwnedPages(const AddressSpace* as, u64 lo, u64 hi)
{
    OwnedPageCounts counts{};
    if (as == nullptr || !UserPageRangeValid(lo, hi))
    {
        return counts;
    }
    AddressSpaceMutationGuard mutation(*as);
    sync::SpinLockGuard guard(as->regions_lock);
    for (u16 i = 0; i < as->region_count; ++i)
    {
        const u64 va = as->regions[i].vaddr;
        if (va < lo || va >= hi || as->regions[i].reservation_token != 0)
        {
            continue;
        }
        if (FindFileVmaMutationLocked(as, va) != kNoFileVma)
        {
            ++counts.file;
        }
        else
        {
            ++counts.non_file;
        }
    }
    return counts;
}

u64 AddressSpaceCountOwnedNonFilePages(const AddressSpace* as, u64 lo, u64 hi)
{
    return AddressSpaceCountOwnedPages(as, lo, hi).non_file;
}

void AddressSpaceRevokeTruncatedFilePages(AddressSpace* as, PageCacheFile* file, u64 first_past_eof_page)
{
    if (as == nullptr || file == nullptr)
    {
        return;
    }
    AddressSpaceMutationGuard mutation(*as);
    (void)RevokeTruncatedFilePagesMutationLocked(as, file, first_past_eof_page);
}

bool AddressSpaceMapFileRange(AddressSpace* as, u64 lo, u64 hi, PageCacheFile* file, u64 pgoff, u64 pte_flags,
                              bool shared, bool may_write)
{
    if (as == nullptr || file == nullptr || !UserPageRangeValid(lo, hi))
    {
        return false;
    }
    if ((pte_flags & kPageUser) == 0 || (pte_flags & (kPageGlobal | kPageUserJit)) != 0)
    {
        return false;
    }
    if ((pte_flags & kPageWritable) != 0)
    {
        if ((pte_flags & kPageNoExecute) == 0)
        {
            return false; // W^X
        }
        if (shared && (!may_write || !PageCacheFileWritable(file)))
        {
            return false;
        }
        pte_flags |= kPageUserEverWritable;
    }
    const u64 pages = (hi - lo) >> kPageSizeLog2;
    if (pgoff > (~u64{0} >> kPageSizeLog2) - pages)
    {
        return false;
    }
    EnsurePageCacheMappingCallbacksRegistered();
    AddressSpaceMutationGuard mutation(*as);
    if (RangeOverlapsReservation(as, lo, hi) || RangeOverlapsWriteLease(as, lo, hi) ||
        FileVmasOverlapMutationLocked(as, lo, hi))
    {
        return false;
    }
    {
        sync::SpinLockGuard guard(as->regions_lock);
        for (u16 i = 0; i < as->region_count; ++i)
        {
            if (as->regions[i].vaddr >= lo && as->regions[i].vaddr < hi)
            {
                return false; // caller must clear the range first
            }
        }
    }
    if (!FileVmaReserveMutationLocked(as, 1))
    {
        return false;
    }
    if (!PageCacheSubscribeMapping(file, as))
    {
        return false;
    }
    PageCacheFileRetain(file);
    as->file_vmas[as->file_vma_count++] =
        AddressSpaceFileVma{lo,    hi,
                            pgoff, pte_flags & ~(kPageUserCow | kPageUserSoftPolicyMask),
                            file,  shared ? (kFileVmaShared | (may_write ? kFileVmaMayWrite : 0u)) : 0u,
                            0u};
    ++as->file_vma_generation;
    return true;
}

i64 AddressSpaceUnmapFileRange(AddressSpace* as, u64 lo, u64 hi)
{
    if (as == nullptr || !UserPageRangeValid(lo, hi))
    {
        return 0;
    }
    PageCacheFile** to_flush = nullptr;
    PageCacheFile** to_drop = nullptr;
    u16 flush_count = 0;
    u16 drop_count = 0;
    u64 unmapped = 0;
    bool oom = false;
    {
        AddressSpaceMutationGuard mutation(*as);
        if (!FileVmasOverlapMutationLocked(as, lo, hi))
        {
            return 0;
        }
        if (!SplitFileVmasAtMutationLocked(as, lo) || !SplitFileVmasAtMutationLocked(as, hi))
        {
            oom = true;
        }
        else
        {
            unmapped = UnmapFileVmaPagesMutationLocked(as, lo, hi);
            u16 inside = 0;
            for (u16 i = 0; i < as->file_vma_count; ++i)
            {
                if (as->file_vmas[i].lo >= lo && as->file_vmas[i].hi <= hi)
                {
                    ++inside;
                }
            }
            to_flush = static_cast<PageCacheFile**>(KMalloc(sizeof(PageCacheFile*) * inside));
            to_drop = static_cast<PageCacheFile**>(KMalloc(sizeof(PageCacheFile*) * inside));
            if (to_flush == nullptr || to_drop == nullptr)
            {
                // Pages are already unmapped (dirty data noted to the cache);
                // keep the now-empty VMAs so nothing leaks. A later munmap /
                // exit retries the removal.
                oom = true;
            }
            else
            {
                u16 w = 0;
                for (u16 i = 0; i < as->file_vma_count; ++i)
                {
                    const AddressSpaceFileVma& v = as->file_vmas[i];
                    if (v.lo >= lo && v.hi <= hi)
                    {
                        if ((v.flags & kFileVmaShared) != 0)
                        {
                            PageCacheFileRetain(v.file);
                            to_flush[flush_count++] = v.file;
                        }
                        to_drop[drop_count++] = v.file;
                        continue;
                    }
                    as->file_vmas[w++] = v;
                }
                as->file_vma_count = w;
                ++as->file_vma_generation;
            }
        }
    }
    i64 rc = 0;
    for (u16 i = 0; i < flush_count; ++i)
    {
        if (PageCacheWriteback(to_flush[i]) < 0)
        {
            rc = -5;
        }
        PageCacheFileRelease(to_flush[i]);
    }
    for (u16 i = 0; i < drop_count; ++i)
    {
        PageCacheUnsubscribeMapping(to_drop[i], as);
        PageCacheFileRelease(to_drop[i]);
    }
    KFree(to_flush);
    KFree(to_drop);
    if (oom)
    {
        return -12;
    }
    return (rc < 0) ? rc : static_cast<i64>(unmapped);
}

i64 AddressSpaceSyncFileRange(AddressSpace* as, u64 lo, u64 hi)
{
    if (as == nullptr || !UserPageRangeValid(lo, hi))
    {
        return 0;
    }
    PageCacheFile** files = nullptr;
    u16 file_count = 0;
    {
        AddressSpaceMutationGuard mutation(*as);
        u16 shared_vmas = 0;
        for (u16 i = 0; i < as->file_vma_count; ++i)
        {
            const AddressSpaceFileVma& v = as->file_vmas[i];
            if ((v.flags & kFileVmaShared) != 0 && v.lo < hi && lo < v.hi)
            {
                ++shared_vmas;
            }
        }
        if (shared_vmas == 0)
        {
            return 0;
        }
        files = static_cast<PageCacheFile**>(KMalloc(sizeof(PageCacheFile*) * shared_vmas));
        if (files == nullptr)
        {
            return -12;
        }
        PhysAddr dirty_frames[16];
        u32 dirty_count = 0;
        auto flush_dirty = [&]()
        {
            if (dirty_count == 0)
            {
                return;
            }
            // The D bit is clear in the PTE; peers must re-set it on their
            // next store before the data counts as written back.
            {
                ScopedTaskIrqEnableForShootdown shootdown_irq;
                ConfirmedUserTlbFlushAll(as);
            }
            for (u32 k = 0; k < dirty_count; ++k)
            {
                PageCacheNoteFrameDirty(dirty_frames[k]);
            }
            dirty_count = 0;
        };
        for (u16 i = 0; i < as->file_vma_count; ++i)
        {
            const AddressSpaceFileVma& v = as->file_vmas[i];
            if ((v.flags & kFileVmaShared) == 0 || v.hi <= lo || hi <= v.lo)
            {
                continue;
            }
            PageCacheFileRetain(v.file);
            files[file_count++] = v.file;
            const u64 a = (v.lo > lo) ? v.lo : lo;
            const u64 b = (v.hi < hi) ? v.hi : hi;
            for (u64 va = a; va < b; va += kPageSize)
            {
                const bool leased = RangeOverlapsWriteLease(as, va, va + kPageSize);
                PhysAddr frame = kNullFrame;
                {
                    sync::SpinLockGuard guard(as->regions_lock);
                    u64* leaf = WalkToPteIn(as->pml4_virt, va, nullptr);
                    if (leaf == nullptr)
                    {
                        continue;
                    }
                    u64 observed = __atomic_load_n(leaf, __ATOMIC_ACQUIRE);
                    if ((observed & kPagePresent) == 0 || (observed & kCowPteDirty) == 0)
                    {
                        continue;
                    }
                    frame = observed & kAddrMask;
                    // A write-leased page may be written through the direct map
                    // at any time: keep it dirty, just report it.
                    if (!leased)
                    {
                        while (!__atomic_compare_exchange_n(leaf, &observed, observed & ~kCowPteDirty,
                                                            /*weak=*/false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                        {
                        }
                    }
                }
                dirty_frames[dirty_count++] = frame;
                if (dirty_count == 16)
                {
                    flush_dirty();
                }
            }
        }
        flush_dirty();
    }
    i64 rc = 0;
    for (u16 i = 0; i < file_count; ++i)
    {
        if (PageCacheWriteback(files[i]) < 0)
        {
            rc = -5;
        }
        PageCacheFileRelease(files[i]);
    }
    KFree(files);
    return rc;
}

bool AddressSpaceProtectFileRange(AddressSpace* as, u64 lo, u64 hi, u64 new_flags, bool commit)
{
    if (as == nullptr || !UserPageRangeValid(lo, hi) || (new_flags & kPageUser) == 0 ||
        (new_flags & (kPageGlobal | kPageUserJit)) != 0)
    {
        return false;
    }
    if ((new_flags & kPageWritable) != 0 && (new_flags & kPageNoExecute) == 0)
    {
        return false;
    }
    AddressSpaceMutationGuard mutation(*as);
    // Validate every overlapping part before changing anything.
    for (u16 i = 0; i < as->file_vma_count; ++i)
    {
        const AddressSpaceFileVma& v = as->file_vmas[i];
        if (v.hi <= lo || hi <= v.lo)
        {
            continue;
        }
        if ((new_flags & kPageNoExecute) == 0 && UserPteEverWritable(v.pte_flags))
        {
            return false; // sticky W^X
        }
        // A shared mapping writes through to the file: only one that was
        // writable-capable at mmap (O_RDWR + kCapFsWrite + writable backend)
        // may become writable. MAP_PRIVATE stays COW-writable.
        if ((new_flags & kPageWritable) != 0 && (v.flags & kFileVmaShared) != 0 &&
            ((v.flags & kFileVmaMayWrite) == 0 || !PageCacheFileWritable(v.file)))
        {
            return false;
        }
    }
    if (!SplitFileVmasAtMutationLocked(as, lo) || !SplitFileVmasAtMutationLocked(as, hi))
    {
        return false;
    }
    if (!commit)
    {
        return true; // validated + pre-split; protection unchanged
    }
    for (u16 i = 0; i < as->file_vma_count; ++i)
    {
        AddressSpaceFileVma& v = as->file_vmas[i];
        if (v.lo >= lo && v.hi <= hi)
        {
            v.pte_flags = UserPteMergedFlagsForProtect(v.pte_flags, new_flags) | kPagePresent;
        }
    }
    ++as->file_vma_generation;
    return true;
}

u64 AddressSpaceDropFileRangePages(AddressSpace* as, u64 lo, u64 hi)
{
    if (as == nullptr || !UserPageRangeValid(lo, hi))
    {
        return 0;
    }
    AddressSpaceMutationGuard mutation(*as);
    if (RangeOverlapsWriteLease(as, lo, hi))
    {
        return 0;
    }
    const u64 n = UnmapFileVmaPagesMutationLocked(as, lo, hi);
    ++as->file_vma_generation;
    return n;
}

u64 AddressSpaceFileVmaEnd(const AddressSpace* as, u64 va)
{
    if (as == nullptr || va >= kUserVaEnd)
    {
        return 0;
    }
    AddressSpaceMutationGuard mutation(*as);
    const u16 i = FindFileVmaMutationLocked(as, va & ~(kPageSize - 1));
    return i != kNoFileVma ? as->file_vmas[i].hi : 0;
}

u64 AddressSpaceLastFileVmaPage(const AddressSpace* as, u64 lo, u64 hi)
{
    if (as == nullptr || lo >= hi)
    {
        return ~u64{0};
    }
    AddressSpaceMutationGuard mutation(*as);
    u64 last = ~u64{0};
    for (u16 i = 0; i < as->file_vma_count; ++i)
    {
        const AddressSpaceFileVma& v = as->file_vmas[i];
        if (v.hi <= lo || hi <= v.lo)
        {
            continue;
        }
        const u64 end = (v.hi < hi) ? v.hi : hi;
        const u64 page = (end - 1) & ~(kPageSize - 1);
        if (last == ~u64{0} || page > last)
        {
            last = page;
        }
    }
    return last;
}

i64 AddressSpaceSetForkPolicy(AddressSpace* as, u64 lo, u64 hi, ForkPolicy policy)
{
    if (as == nullptr || !UserPageRangeValid(lo, hi))
    {
        return -22;
    }
    AddressSpaceMutationGuard mutation(*as);
    if (policy == ForkPolicy::WipeOnFork && FileVmasOverlapMutationLocked(as, lo, hi))
    {
        return -22;
    }
    if (policy == ForkPolicy::DontFork || policy == ForkPolicy::DoFork)
    {
        if (!SplitFileVmasAtMutationLocked(as, lo) || !SplitFileVmasAtMutationLocked(as, hi))
        {
            return -12;
        }
        for (u16 i = 0; i < as->file_vma_count; ++i)
        {
            AddressSpaceFileVma& v = as->file_vmas[i];
            if (v.lo >= lo && v.hi <= hi)
            {
                v.flags =
                    (policy == ForkPolicy::DontFork) ? (v.flags | kFileVmaDontFork) : (v.flags & ~kFileVmaDontFork);
            }
        }
    }
    sync::SpinLockGuard guard(as->regions_lock);
    if (policy == ForkPolicy::WipeOnFork)
    {
        for (u16 i = 0; i < as->region_count; ++i)
        {
            const u64 va = as->regions[i].vaddr;
            if (va < lo || va >= hi)
            {
                continue;
            }
            u64* leaf = WalkToPteIn(as->pml4_virt, va, nullptr);
            if (leaf != nullptr && (__atomic_load_n(leaf, __ATOMIC_ACQUIRE) & kPageUserShared) != 0)
            {
                return -22; // Linux: EINVAL for shared mappings
            }
        }
    }
    for (u16 i = 0; i < as->region_count; ++i)
    {
        const u64 va = as->regions[i].vaddr;
        if (va < lo || va >= hi)
        {
            continue;
        }
        u64* leaf = WalkToPteIn(as->pml4_virt, va, nullptr);
        if (leaf == nullptr)
        {
            continue;
        }
        // Software bits only: no TLB effect, CAS against hardware A/D.
        u64 observed = __atomic_load_n(leaf, __ATOMIC_ACQUIRE);
        for (;;)
        {
            u64 desired = observed;
            switch (policy)
            {
            case ForkPolicy::DontFork:
                desired |= kPageUserDontFork;
                break;
            case ForkPolicy::DoFork:
                desired &= ~kPageUserDontFork;
                break;
            case ForkPolicy::WipeOnFork:
                desired |= kPageUserWipeOnFork;
                break;
            case ForkPolicy::KeepOnFork:
                desired &= ~kPageUserWipeOnFork;
                break;
            }
            if (desired == observed || __atomic_compare_exchange_n(leaf, &observed, desired, /*weak=*/false,
                                                                   __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            {
                break;
            }
        }
    }
    return 0;
}

core::Result<AddressSpace*> AddressSpaceForkMutationLocked(const AddressSpace* parent_view)
{
    if (parent_view == nullptr)
        return core::Err{core::ErrorCode::InvalidArgument};
    KASSERT(sched::CurrentTask() != nullptr && parent_view->mutation_lock.owner == sched::CurrentTask(), "mm/as",
            "AddressSpaceForkMutationLocked requires caller to own parent->mutation_lock");
    // COW write-protects parent PTEs (the logical contents never change) and
    // the TLB flush / lease query APIs take a mutable AS. The caller's
    // mutation_lock is what makes that safe, not constness.
    AddressSpace* parent = const_cast<AddressSpace*>(parent_view);

    // Not RESULT_TRY_ASSIGN: clang-format misparses a pointer-typed
    // macro arg as multiplication (`AddressSpace * child`). The
    // explicit unwrap keeps the file's `Type* var` pointer style.
    auto child_r = AddressSpaceCreate(parent->frame_budget);
    if (!child_r)
        return core::Err{child_r.error()};
    AddressSpace* child = child_r.value();

    // Every parent PTE downgraded below must be flushed from every CPU
    // running the parent before parent->mutation_lock is released, on the
    // success AND the failure path: a stale writable translation would let
    // a parent thread write a frame the child now shares.
    bool parent_downgraded = false;
    struct ParentFlushGuard
    {
        AddressSpace* as;
        bool* needed;
        ~ParentFlushGuard()
        {
            if (*needed)
            {
                ScopedTaskIrqEnableForShootdown shootdown_irq;
                ConfirmedUserTlbFlushAll(as);
            }
        }
    } flush_guard{parent, &parent_downgraded};

    // Inherit file VMAs first (each retains its page-cache file) so the
    // child can demand-fill pages the parent never touched.
    if (!CopyFileVmasForFork(parent, child))
    {
        AddressSpaceRelease(child);
        return core::Err{core::ErrorCode::OutOfMemory};
    }

    // Caller holds parent->mutation_lock for the entire walk; take the
    // IRQ-saving structural lock only long enough to snapshot/downgrade one
    // row's PTE. Frame allocation, page copies and child maps stay sleepable.
    u16 parent_region_count = 0;
    {
        sync::SpinLockGuard parent_guard(parent->regions_lock);
        parent_region_count = parent->region_count;
    }
    for (u16 i = 0; i < parent_region_count; ++i)
    {
        AddressSpaceUserRegion parent_region{};
        u64 parent_pte = 0;
        {
            sync::SpinLockGuard parent_guard(parent->regions_lock);
            parent_region = parent->regions[i];
            u64* parent_pte_ptr = WalkToPteIn(parent->pml4_virt, parent_region.vaddr, nullptr);
            parent_pte = (parent_pte_ptr != nullptr && (*parent_pte_ptr & kPagePresent) != 0) ? *parent_pte_ptr : 0;
        }
        const u64 va = parent_region.vaddr;
        const PhysAddr parent_frame = parent_region.frame;
        if (parent_pte == 0 || (parent_pte & kAddrMask) != parent_frame)
        {
            // Region table thinks `va` is mapped but the PTE
            // walk found nothing present. That means an unmap
            // path mutated the page tables without removing
            // the matching region entry — a kernel-internal
            // invariant break. Surface it loudly so the next
            // such bug is found at fork time, not days later
            // when the child segfaults on a missing page.
            KLOG_WARN_2V("mm/address_space", "AddressSpaceFork: region table out of sync with PTEs", "va", va,
                         "pte_frame", parent_pte & kAddrMask);
            AddressSpaceRelease(child);
            return core::Err{core::ErrorCode::InvalidArgument};
        }

        // A live write lease pins W on its pages: deep-copy them instead of
        // write-protecting the parent underneath the lease holder.
        const bool leased = RangeOverlapsWriteLease(parent, va, va + kPageSize);
        CowForkKind kind = CowClassifyForFork(parent_pte, leased);
        if (kind == CowForkKind::Skip)
        {
            continue; // MADV_DONTFORK
        }
        const bool shares_frame =
            kind == CowForkKind::ShareCow || kind == CowForkKind::ShareRo || kind == CowForkKind::ShareShared;
        if (shares_frame && !PageRefShare(parent_frame))
        {
            // Sharer table unavailable: a private copy is always correct.
            // A MAP_SHARED page cannot be copied without breaking sharing,
            // so that is a hard failure.
            if (kind == CowForkKind::ShareShared)
            {
                AddressSpaceRelease(child);
                return core::Err{core::ErrorCode::OutOfMemory};
            }
            kind = CowForkKind::DeepCopy;
        }

        u64 parent_after = parent_pte;
        if (kind == CowForkKind::ShareCow)
        {
            // Write-protect the parent leaf. CAS so a concurrent hardware
            // A/D update by a peer CPU is neither lost nor resurrected with W.
            sync::SpinLockGuard parent_guard(parent->regions_lock);
            u64* parent_pte_ptr = WalkToPteIn(parent->pml4_virt, va, nullptr);
            KASSERT(parent_pte_ptr != nullptr, "mm/as", "fork: validated parent PTE disappeared");
            u64 observed = __atomic_load_n(parent_pte_ptr, __ATOMIC_ACQUIRE);
            for (;;)
            {
                KASSERT((observed & kAddrMask) == parent_frame, "mm/as", "fork: parent PTE frame changed under lock");
                const u64 desired = CowParentPteAfterFork(observed, CowForkKind::ShareCow);
                if (__atomic_compare_exchange_n(parent_pte_ptr, &observed, desired, /*weak=*/false, __ATOMIC_ACQ_REL,
                                                __ATOMIC_ACQUIRE))
                {
                    parent_after = desired;
                    break;
                }
            }
            if ((parent_pte & kPageWritable) != 0)
            {
                parent_downgraded = true;
            }
        }

        const u64 child_flags = CowChildFlagsForFork(parent_after, kind);
        PhysAddr child_frame = parent_frame;
        if (kind == CowForkKind::DeepCopy || kind == CowForkKind::WipeZero)
        {
            auto child_frame_r = AllocateUserFrame();
            if (!child_frame_r)
            {
                AddressSpaceRelease(child);
                return core::Err{child_frame_r.error()};
            }
            child_frame = child_frame_r.value();
            void* dst = PhysToVirt(child_frame);
            if (kind == CowForkKind::WipeZero)
            {
                memset(dst, 0, kPageSize);
            }
            else
            {
                memcpy(dst, PhysToVirt(parent_frame), kPageSize);
            }
        }
        // Deliberately drop parent_region.reservation_token here. Tokens are
        // capabilities scoped to one AS and are never inherited by fork;
        // committed caller-stack pages become ordinary child-owned mappings.
        // Linux child Tasks receive no owned-stack descriptor, so they cannot
        // demand-grow through the parent's uncommitted reservation window.
        if (!AddressSpaceMapUserPage(child, va, child_frame, child_flags))
        {
            // A fork is all-or-nothing. The child owns none of this
            // frame on refusal (drop the share / the private copy), and
            // releasing the partial AS reclaims every page committed by
            // earlier iterations. Parent pages already marked Cow stay
            // correct: once the child is gone their frames are exclusive
            // again and the next write reuses them in place.
            PageRefRelease(child_frame);
            AddressSpaceRelease(child);
            return core::Err{core::ErrorCode::OutOfMemory};
        }
    }
    // Fork-vs-truncate reconciliation (B22): `child` is already subscribed to
    // every inherited file VMA, so any future truncate will visit `child`. A
    // truncate that shrank a file BEFORE `child` subscribed (or before the
    // copy loop installed a past-EOF PTE from `parent`) could otherwise leave
    // a present `kPageUserFileBacked` past-EOF PTE in `child` while waiting on
    // `parent->mutation_lock`. Sweep each inherited file against its live EOF
    // now (while `child` is still unpublished) and reclaim any newly-idle
    // past-EOF cache slots. Private COW copies (`kPageUserFileBacked` clear)
    // remain untouched.
    for (u16 vi = 0; vi < child->file_vma_count; ++vi)
    {
        PageCacheFile* file = child->file_vmas[vi].file;
        if (file == nullptr)
        {
            continue;
        }
        bool seen = false;
        for (u16 pj = 0; pj < vi; ++pj)
        {
            if (child->file_vmas[pj].file == file)
            {
                seen = true;
                break;
            }
        }
        if (seen)
        {
            continue;
        }
        const u64 live_sz = PageCacheFileSize(file);
        const u64 first_past_eof = (live_sz == 0) ? 0u : (((live_sz - 1u) >> kPageSizeLog2) + 1u);
        u64 revoked = 0;
        {
            AddressSpaceMutationGuard child_mutation(*child);
            revoked = RevokeTruncatedFilePagesMutationLocked(child, file, first_past_eof);
        }
        if (revoked != 0)
        {
            PageCacheDropIdlePastEof(file);
        }
    }
    return child;
}

core::Result<AddressSpace*> AddressSpaceFork(const AddressSpace* parent)
{
    if (parent == nullptr)
        return core::Err{core::ErrorCode::InvalidArgument};
    AddressSpaceMutationGuard parent_mutation(*parent);
    return AddressSpaceForkMutationLocked(parent);
}

void AddressSpaceClearUserMappings(AddressSpace* as)
{
    if (as == nullptr)
        return;
    AddressSpaceFileVma* detached_vmas = nullptr;
    u16 detached_vma_count = 0;
    for (;;)
    {
        bool pinned = false;
        bool cleared = false;
        {
            AddressSpaceMutationGuard mutation(*as);
            pinned = AddressSpaceHasWriteLeases(as);
            if (!pinned)
            {
                FinishClosingReservationsMutationLocked(as);
                KASSERT(as->reservation_count == 0, "mm/as",
                        "AddressSpaceClearUserMappings with live user-VA reservation token");
                for (;;)
                {
                    RetiredUserPage retired{};
                    {
                        sync::SpinLockGuard guard(as->regions_lock);
                        if (as->region_count == 0)
                        {
                            cleared = true;
                            break;
                        }
                        retired = DetachUserPageByIndexLocked(as, u16(as->region_count - 1));
                    }
                    {
                        ScopedTaskIrqEnableForShootdown shootdown_irq;
                        TlbShootdownAddr(as, retired.virt);
                    }
                    RetireOwnedFrame(retired.frame, retired.pte);
                    ReleaseRetiredPageTables(retired.page_tables);
                }
                // exec: file mappings die with the old image.
                detached_vmas = as->file_vmas;
                detached_vma_count = as->file_vma_count;
                as->file_vmas = nullptr;
                as->file_vma_count = 0;
                as->file_vma_capacity = 0;
                ++as->file_vma_generation;
            }
        }
        if (cleared)
        {
            ReleaseDetachedFileVmas(as, detached_vmas, detached_vma_count);
            return;
        }
        KASSERT(pinned, "mm/as", "write-lease wait lost its predicate");
        sched::SchedYield();
    }
}

namespace
{

// Shared body of AddressSpaceProtectUserPage / AddressSpaceProtectUserPageNoAccess.
// `new_flags` has already passed the public invariants (kPageUser set, W^X,
// no Global / Jit). With `supervisor_no_access` the merged leaf is narrowed by
// UserPteFlagsForNoAccess after the usual sticky / COW merge, so the frame,
// the soft policy bits and kPageUserEverWritable survive exactly as they do
// for an ordinary read-only protect.
bool ProtectOwnedUserLeaf(AddressSpace* as, u64 virt, u64 new_flags, bool supervisor_no_access)
{
    AddressSpaceMutationGuard mutation(*as);
    if (RangeOverlapsReservation(as, virt, virt + kPageSize) || RangeOverlapsWriteLease(as, virt, virt + kPageSize))
    {
        return false;
    }
    bool refused_write_to_exec = false;
    {
        sync::SpinLockGuard guard(as->regions_lock);
        u64* pte = WalkToPteIn(as->pml4_virt, virt, nullptr);
        // The owner of a borrowed page must serialize protection with its own
        // frame/view lifetime transaction. The PTE says which pages those are:
        // mprotect comes here once per page, too often to search the ledger.
        if (pte == nullptr || (*pte & kPagePresent) == 0 || (*pte & kPageUserBorrowed) != 0)
            return false;
        // SEC-004 + sticky W^X: any page currently writable or ever mapped/protected
        // writable cannot transition to executable (blocks both W->X and RW->RO->RX).
        if (UserProtectGrantsExecOnEverWritable(*pte, new_flags))
        {
            refused_write_to_exec = true;
        }
        else
        {
            // CAS: hardware may set A/D concurrently. CowApplyProtect keeps
            // the soft policy bits (Shared / DontFork / WipeOnFork) and turns
            // a write grant on a still-shared private frame into Cow so the
            // next write copies instead of scribbling on the sibling's page.
            u64 observed = __atomic_load_n(pte, __ATOMIC_ACQUIRE);
            for (;;)
            {
                const u64 frame = observed & kAddrMask;
                const u64 merged = UserPteMergedFlagsForProtect(observed, new_flags);
                u64 desired = frame | CowApplyProtect(merged, observed, PageRefSharers(frame)) | kPagePresent;
                if (supervisor_no_access)
                    desired = UserPteFlagsForNoAccess(desired);
                if (__atomic_compare_exchange_n(pte, &observed, desired, /*weak=*/false, __ATOMIC_ACQ_REL,
                                                __ATOMIC_ACQUIRE))
                {
                    break;
                }
            }
        }
    }
    if (refused_write_to_exec)
    {
        KLOG_ONCE_WARN("mm/address_space",
                       "AddressSpaceProtectUserPage: W^X — refusing writable/ever-writable->X transition");
        return false;
    }
    // Protect downgrades (e.g. RW→RO) leave stale RW entries in
    // peer-CPU TLBs that allow writes through after the PTE was
    // already narrowed. Broadcast the shootdown. See class FF.
    {
        ScopedTaskIrqEnableForShootdown shootdown_irq;
        TlbShootdownAddr(as, virt);
    }
    return true;
}

} // namespace

bool AddressSpaceProtectUserPage(AddressSpace* as, u64 virt, u64 new_flags)
{
    if (as == nullptr)
        return false;
    if ((virt & 0xFFF) != 0)
        PanicAs("AddressSpaceProtectUserPage: unaligned virt", virt);
    if (virt > kUserCanonicalMax)
        PanicAs("AddressSpaceProtectUserPage: virt outside canonical low half", virt);
    if ((new_flags & kPageUser) == 0)
        PanicAs("AddressSpaceProtectUserPage: flags missing kPageUser", new_flags);
    if ((new_flags & (kPageWritable | kPageUserEverWritable)) != 0 && (new_flags & kPageNoExecute) == 0)
        PanicAs("AddressSpaceProtectUserPage: W^X violation", new_flags);
    if ((new_flags & kPageGlobal) != 0)
        PanicAs("AddressSpaceProtectUserPage: kPageGlobal on user page", new_flags);
    if ((new_flags & kPageUserJit) != 0)
        PanicAs("AddressSpaceProtectUserPage: kPageUserJit forbidden", new_flags);
    return ProtectOwnedUserLeaf(as, virt, new_flags, /*supervisor_no_access=*/false);
}

bool AddressSpaceProtectUserPageNoAccess(AddressSpace* as, u64 virt)
{
    if (as == nullptr)
        return false;
    if ((virt & 0xFFF) != 0)
        PanicAs("AddressSpaceProtectUserPageNoAccess: unaligned virt", virt);
    if (virt > kUserCanonicalMax)
        PanicAs("AddressSpaceProtectUserPageNoAccess: virt outside canonical low half", virt);
    return ProtectOwnedUserLeaf(as, virt, kPagePresent | kPageUser | kPageNoExecute, /*supervisor_no_access=*/true);
}

bool AddressSpaceMarkJitPage(AddressSpace* as, u64 virt)
{
    if (as == nullptr || (virt & 0xFFF) != 0)
        return false;
    if (virt > kUserVaMax)
        return false;

    AddressSpaceMutationGuard mutation(*as);
    if (RangeOverlapsReservation(as, virt, virt + kPageSize) || RangeOverlapsWriteLease(as, virt, virt + kPageSize))
    {
        return false;
    }

    {
        sync::SpinLockGuard guard(as->regions_lock);
        u64* pte = WalkToPteIn(as->pml4_virt, virt, nullptr);
        constexpr u64 kRequiredRwNx = kPagePresent | kPageUser | kPageWritable | kPageNoExecute;
        if (pte == nullptr || (*pte & kRequiredRwNx) != kRequiredRwNx ||
            (*pte & (kPageGlobal | kPageUserBorrowed)) != 0)
            return false;
        // A JIT page flips between RW and RX in place; its frame must be
        // exclusively this AS's (never COW-shared, page-cache or MAP_SHARED).
        if (!CowPteMayBecomeJit(*pte, PageRefSharers(*pte & kAddrMask)))
            return false;
        *pte = (*pte) | kPageUserJit | kPageUserEverWritable;
    }

    {
        ScopedTaskIrqEnableForShootdown shootdown_irq;
        TlbShootdownAddr(as, virt);
    }
    return true;
}

bool AddressSpaceFlipJitPage(AddressSpace* as, u64 virt, bool to_exec)
{
    if (as == nullptr || (virt & 0xFFF) != 0)
        return false;
    if (virt > kUserVaMax)
        return false;

    AddressSpaceMutationGuard mutation(*as);
    if (RangeOverlapsReservation(as, virt, virt + kPageSize) || RangeOverlapsWriteLease(as, virt, virt + kPageSize))
    {
        return false;
    }

    {
        sync::SpinLockGuard guard(as->regions_lock);
        u64* pte = WalkToPteIn(as->pml4_virt, virt, nullptr);
        if (pte == nullptr || !UserPteIsJit(*pte) || (*pte & (kPageGlobal | kPageUserBorrowed)) != 0)
            return false;
        const u64 frame = *pte & kAddrMask;
        const u64 next_pte = UserPteFlagsForJitFlip(frame, to_exec);
        KASSERT(((next_pte & kPageWritable) == 0) || ((next_pte & kPageNoExecute) != 0), "mm/as",
                "AddressSpaceFlipJitPage: W^X invariant violated");
        *pte = next_pte;
    }

    {
        ScopedTaskIrqEnableForShootdown shootdown_irq;
        TlbShootdownAddr(as, virt);
    }
    return true;
}

bool AddressSpaceUnmapBorrowedRangeExpected(AddressSpace* as, u64 virt, const PhysAddr* expected_frames, u64 count)
{
    if (as == nullptr)
    {
        return false;
    }
    if ((virt & 0xFFF) != 0)
    {
        PanicAs("AddressSpaceUnmapBorrowedRange: unaligned virt", virt);
    }
    if (count == 0 || count > kMaxBorrowedRangePages || expected_frames == nullptr)
    {
        return false;
    }
    constexpr u64 kCanonicalLastPage = kUserCanonicalTopExclusive - kPageSize;
    const u64 last_page_offset = (count - 1) * kPageSize;
    if (virt > kCanonicalLastPage || last_page_offset > kCanonicalLastPage - virt)
    {
        PanicAs("AddressSpaceUnmapBorrowedRange: range outside canonical low half", virt);
    }
    for (u64 page = 0; page < count; ++page)
    {
        if ((expected_frames[page] & 0xFFF) != 0)
        {
            PanicAs("AddressSpaceUnmapBorrowedRange: unaligned expected phys", expected_frames[page]);
        }
    }

    AddressSpaceMutationGuard mutation(*as);
    if (RangeOverlapsReservation(as, virt, virt + count * kPageSize) ||
        RangeOverlapsWriteLease(as, virt, virt + count * kPageSize))
    {
        return false;
    }
    RetiredPageTableRange retired_tables{};
    {
        sync::SpinLockGuard guard(as->regions_lock);
        // Validation pass first: failure cannot leave a partially-unmapped
        // view. The outer mutation lock keeps the checked leaves stable.
        for (u64 page = 0; page < count; ++page)
        {
            const u64 page_virt = virt + page * kPageSize;
            u64* pte = WalkToPteIn(as->pml4_virt, page_virt, nullptr);
            if (pte == nullptr || (*pte & kPagePresent) == 0 || (*pte & kAddrMask) != expected_frames[page])
            {
                return false;
            }
        }
        for (u64 page = 0; page < count; ++page)
        {
            u64* pte = WalkToPteIn(as->pml4_virt, virt + page * kPageSize, nullptr);
            KASSERT(pte != nullptr, "mm/as", "validated borrowed-range PTE disappeared during commit");
            *pte = 0;
        }
        // Prune after every leaf is clear. This lets a PT/PD shared by pages
        // in the same range retire exactly once, after its last leaf vanished.
        for (u64 page = 0; page < count; ++page)
        {
            const RetiredPageTables path = PruneEmptyTablePathLocked(as, virt + page * kPageSize);
            AppendRetiredRangeTables(retired_tables, path);
        }
    }
    {
        ScopedTaskIrqEnableForShootdown shootdown_irq;
        TlbShootdownRange(as, virt, count * kPageSize);
    }
    ReleaseRetiredRangeTables(retired_tables);
    return true;
}

bool AddressSpaceProtectBorrowedRangeExpected(AddressSpace* as, u64 virt, const PhysAddr* expected_frames, u64 count,
                                              u64 new_flags)
{
    if (as == nullptr || expected_frames == nullptr || count == 0 || count > kMaxBorrowedRangePages)
    {
        return false;
    }
    if ((virt & 0xFFF) != 0)
    {
        PanicAs("AddressSpaceProtectBorrowedRangeExpected: unaligned virt", virt);
    }
    constexpr u64 kCanonicalLastPage = kUserCanonicalTopExclusive - kPageSize;
    const u64 last_page_offset = (count - 1) * kPageSize;
    if (virt > kCanonicalLastPage || last_page_offset > kCanonicalLastPage - virt)
    {
        PanicAs("AddressSpaceProtectBorrowedRangeExpected: range outside canonical low half", virt);
    }
    if ((new_flags & kPageUser) == 0 || (new_flags & kPageGlobal) != 0)
    {
        return false;
    }
    if ((new_flags & kPageWritable) != 0 && (new_flags & kPageNoExecute) == 0)
    {
        return false;
    }
    for (u64 page = 0; page < count; ++page)
    {
        if ((expected_frames[page] & 0xFFF) != 0)
        {
            PanicAs("AddressSpaceProtectBorrowedRangeExpected: unaligned expected phys", expected_frames[page]);
        }
    }

    AddressSpaceMutationGuard mutation(*as);
    const u64 range_hi = virt + count * kPageSize;
    if (RangeOverlapsReservation(as, virt, range_hi) || RangeOverlapsWriteLease(as, virt, range_hi))
    {
        return false;
    }
    bool refused_write_to_exec = false;
    {
        sync::SpinLockGuard guard(as->regions_lock);
        for (u64 page = 0; page < count; ++page)
        {
            const u64 page_virt = virt + page * kPageSize;
            u64* pte = WalkToPteIn(as->pml4_virt, page_virt, nullptr);
            if (pte == nullptr || (*pte & kPagePresent) == 0 || (*pte & kAddrMask) != expected_frames[page])
            {
                return false;
            }
            if (UserProtectGrantsExecOnEverWritable(*pte, new_flags))
            {
                refused_write_to_exec = true;
                break;
            }
        }
        if (!refused_write_to_exec)
        {
            for (u64 page = 0; page < count; ++page)
            {
                u64* pte = WalkToPteIn(as->pml4_virt, virt + page * kPageSize, nullptr);
                KASSERT(pte != nullptr, "mm/as", "validated borrowed-range PTE disappeared during protect commit");
                u64 observed = __atomic_load_n(pte, __ATOMIC_ACQUIRE);
                for (;;)
                {
                    const u64 frame = observed & kAddrMask;
                    // The policy bits say whose page this is, which a new
                    // protection does not change: without kPageUserBorrowed
                    // madvise and futex would take it for private memory.
                    const u64 merged = (UserPteMergedFlagsForProtect(observed, new_flags) & ~kPageUserSoftPolicyMask) |
                                       (observed & kPageUserSoftPolicyMask);
                    const u64 desired = frame | merged | kPagePresent;
                    if (__atomic_compare_exchange_n(pte, &observed, desired, /*weak=*/false, __ATOMIC_ACQ_REL,
                                                    __ATOMIC_ACQUIRE))
                    {
                        break;
                    }
                }
            }
        }
    }
    if (refused_write_to_exec)
    {
        KLOG_ONCE_WARN("mm/address_space",
                       "AddressSpaceProtectBorrowedRangeExpected: W^X — refusing writable/ever-writable->X transition");
        return false;
    }
    {
        ScopedTaskIrqEnableForShootdown shootdown_irq;
        TlbShootdownRange(as, virt, count * kPageSize);
    }
    return true;
}

bool AddressSpaceRangeBusyForBorrowedOp(AddressSpace* as, u64 virt, u64 count)
{
    if (as == nullptr || count == 0 || count > kMaxBorrowedRangePages || (virt & 0xFFF) != 0)
    {
        return true;
    }
    constexpr u64 kCanonicalLastPage = kUserCanonicalTopExclusive - kPageSize;
    const u64 last_page_offset = (count - 1) * kPageSize;
    if (virt > kCanonicalLastPage || last_page_offset > kCanonicalLastPage - virt)
    {
        return true;
    }
    AddressSpaceMutationGuard mutation(*as);
    const u64 range_hi = virt + count * kPageSize;
    return RangeOverlapsReservation(as, virt, range_hi) || RangeOverlapsWriteLease(as, virt, range_hi);
}

u64 AddressSpaceUserOccupantEnd(AddressSpace* as, u64 lo, u64 hi)
{
    if (as == nullptr || lo >= hi || hi > kUserVaTopExclusive)
    {
        return hi;
    }
    const u64 first = lo & ~(kPageSize - 1);
    const u64 last = (hi + kPageSize - 1) & ~(kPageSize - 1);
    if (last - first > kMaxOccupantQueryBytes)
    {
        return hi;
    }

    AddressSpaceMutationGuard mutation(*as);
    u64 end = 0;
    auto note = [&](u64 taken_lo, u64 taken_hi)
    {
        if (taken_lo < last && first < taken_hi && taken_hi > end)
        {
            end = taken_hi;
        }
    };
    for (u16 i = 0; i < as->reservation_count; ++i)
    {
        note(as->reservations[i].lo, as->reservations[i].hi);
    }
    for (u16 i = 0; i < as->file_vma_count; ++i)
    {
        note(as->file_vmas[i].lo, as->file_vmas[i].hi);
    }
    {
        sync::SpinLockGuard guard(as->regions_lock);
        for (u16 i = 0; i < as->region_count; ++i)
        {
            note(as->regions[i].vaddr, as->regions[i].vaddr + kPageSize);
        }
    }
    // Borrowed views have no ledger row: probe the PTEs from the top, down to
    // what the ledgers already found.
    for (u64 va = last; va > first && va > end;)
    {
        va -= kPageSize;
        const u64* pte = WalkToPteIn(as->pml4_virt, va, nullptr);
        if (pte != nullptr && (*pte & kPagePresent) != 0)
        {
            end = va + kPageSize;
            break;
        }
    }
    return end;
}

void AddressSpaceActivate(AddressSpace* as)
{
    // One pin across the whole check-and-switch. The CR3 write, current_as
    // and the active_cpu_mask bit all describe ONE CPU; resolved unpinned, a
    // preempt + steal moved the caller so CR3 changed on the new CPU while
    // the old CPU's bit was cleared from an AS it was still running, and a
    // later shootdown skipped it (stale TLB over recycled frames). The
    // context switch calls this with IF=0 already, so the pin is a cli no-op.
    cpu::CurrentCpuPinned pcpu;
    cpu::PerCpu* const p = pcpu.Get();
    if (p->current_as == as)
    {
        return; // fast path: no-op same-AS switch
    }

    // Publish entry before CR3 and retire the old bit only after CR3 has
    // flushed its non-PCID translations. The brief overlap is intentional:
    // an unnecessary IPI is safe, while clearing the old bit first lets a
    // concurrent reclaimer miss this CPU and recycle a frame before the CR3
    // reload has removed its stale translation.
    const u32 bit = 1u << (p->cpu_id & 31u);
    AddressSpace* old_as = p->current_as;
    if (as != nullptr)
    {
        __atomic_fetch_or(&as->active_cpu_mask, bit, __ATOMIC_RELEASE);
    }

    const PhysAddr cr3 = (as != nullptr) ? as->pml4_phys : BootPml4Phys();
    arch::WriteCr3(cr3);
    // KPTI + PCID: the CR3 write (no NOFLUSH) flushed only the kernel PCID;
    // the shared user PCID still holds the previous AS's translations.
    arch::KptiNoteUserTlbFlush();
    p->current_as = as;
    if (old_as != nullptr)
    {
        __atomic_fetch_and(&old_as->active_cpu_mask, ~bit, __ATOMIC_RELEASE);
    }
    ++g_cr3_switches;
}

u64 AddressSpaceCreatedTotal()
{
    return g_as_created_total;
}

AddressSpace* AddressSpaceCurrent()
{
    // Pinned: resolved with IF=1 and loaded after a preempt + steal, the
    // slot was the OLD CPU's, i.e. the AddressSpace of whatever task runs
    // there now. Inside the pin the CPU runs this task, whose AS every
    // switch-in activates, so the value stays this task's after a migration.
    cpu::CurrentCpuPinned pcpu;
    return pcpu->current_as;
}

PhysAddr AddressSpaceLookupUserFrame(const AddressSpace* as, u64 virt)
{
    if (as == nullptr)
        return kNullFrame;
    sync::SpinLockGuard guard(as->regions_lock);
    const u64 page_va = virt & ~(kPageSize - 1);
    for (u16 i = 0; i < as->region_count; ++i)
    {
        if (as->regions[i].vaddr == page_va)
            return as->regions[i].frame;
    }
    return kNullFrame;
}

bool AddressSpaceIsExclusivePrePublication(const AddressSpace* as)
{
    if (as == nullptr)
        return false;
    return __atomic_load_n(&as->refcount.value, __ATOMIC_ACQUIRE) == 1 &&
           __atomic_load_n(&as->active_cpu_mask, __ATOMIC_ACQUIRE) == 0;
}

AddressSpaceRegionCopyStatus AddressSpaceCopyUserRegionPageByIndex(AddressSpace* as, u16 index, u64* vaddr_out,
                                                                   void* kernel_dst)
{
    if (vaddr_out != nullptr)
    {
        *vaddr_out = 0;
    }
    if (as == nullptr || vaddr_out == nullptr || kernel_dst == nullptr)
    {
        return AddressSpaceRegionCopyStatus::InvalidArgument;
    }

    AddressSpaceMutationGuard mutation(*as);
    u64 vaddr = 0;
    PhysAddr frame = kNullFrame;
    {
        sync::SpinLockGuard guard(as->regions_lock);
        if (as->region_count > as->region_capacity || as->region_count > as->frame_budget ||
            (as->region_count != 0 && as->regions == nullptr))
        {
            return AddressSpaceRegionCopyStatus::CorruptLedger;
        }
        if (index >= as->region_count)
        {
            return AddressSpaceRegionCopyStatus::EndOfTable;
        }
        const AddressSpaceUserRegion& region = as->regions[index];
        constexpr u64 kCanonicalLastPage = kUserCanonicalTopExclusive - kPageSize;
        if ((region.vaddr & (kPageSize - 1)) != 0 || region.vaddr > kCanonicalLastPage || region.frame == kNullFrame ||
            (region.frame & (kPageSize - 1)) != 0)
        {
            return AddressSpaceRegionCopyStatus::CorruptLedger;
        }
        u64* pte = WalkToPteIn(as->pml4_virt, region.vaddr, nullptr);
        constexpr u64 kReadableUser = kPagePresent | kPageUser;
        if (pte == nullptr || (*pte & kReadableUser) != kReadableUser || (*pte & kAddrMask) != region.frame)
        {
            return AddressSpaceRegionCopyStatus::CorruptLedger;
        }
        vaddr = region.vaddr;
        frame = region.frame;
    }

    // mutation_lock remains held across the direct-map copy, pinning `frame`
    // against concurrent unmap/release without holding regions_lock.
    memcpy(kernel_dst, PhysToVirt(frame), kPageSize);
    *vaddr_out = vaddr;
    return AddressSpaceRegionCopyStatus::Ok;
}

bool AddressSpaceTrySnapshotUserRegionSummary(const AddressSpace* as, AddressSpaceUserRegionSummary* out)
{
    if (out == nullptr)
    {
        return false;
    }
    *out = AddressSpaceUserRegionSummary{};
    if (as == nullptr)
    {
        return false;
    }

    // Panic/stop diagnostics must never wait here: this CPU or an
    // unacknowledged peer may already own the structural lock.
    sync::SpinLockTryGuard guard(as->regions_lock);
    if (!guard)
    {
        return false;
    }

    const u16 count = as->region_count;
    if (count > as->region_capacity || count > as->frame_budget || (count != 0 && as->regions == nullptr))
    {
        return false;
    }

    AddressSpaceUserRegionSummary summary{};
    summary.page_count = count;
    if (count == 0)
    {
        *out = summary;
        return true;
    }

    constexpr u64 kCanonicalLastPage = kUserCanonicalTopExclusive - kPageSize;
    summary.min_vaddr = ~u64{0};
    for (u16 index = 0; index < count; ++index)
    {
        const u64 vaddr = as->regions[index].vaddr;
        if ((vaddr & (kPageSize - 1)) != 0 || vaddr > kCanonicalLastPage)
        {
            return false;
        }
        if (vaddr < summary.min_vaddr)
        {
            summary.min_vaddr = vaddr;
        }
        const u64 end = vaddr + kPageSize;
        if (end > summary.max_vaddr_exclusive)
        {
            summary.max_vaddr_exclusive = end;
        }
    }
    *out = summary;
    return true;
}

namespace
{
enum class UserCopyAttempt : u8
{
    Done,
    Refused,
    NeedsFault, // Cow page (write) or not-yet-filled file page
};

UserCopyAttempt TryCopyUserMemoryOnce(AddressSpace* as, u64 user_va, void* kernel_buffer, u64 len, bool write)
{
    const u64 page_offset = user_va & (kPageSize - 1);
    AddressSpaceMutationGuard mutation(*as);
    u64 pte_value = 0;
    {
        sync::SpinLockGuard guard(as->regions_lock);
        u64* pte = WalkToPteIn(as->pml4_virt, user_va, nullptr);
        pte_value = (pte != nullptr) ? __atomic_load_n(pte, __ATOMIC_ACQUIRE) : 0;
        constexpr u64 kReadableUser = kPagePresent | kPageUser;
        if ((pte_value & kReadableUser) != kReadableUser)
        {
            return (pte_value & kPagePresent) == 0 &&
                           FindFileVmaMutationLocked(as, user_va & ~(kPageSize - 1)) != kNoFileVma
                       ? UserCopyAttempt::NeedsFault
                       : UserCopyAttempt::Refused;
        }
        if (write && (pte_value & kPageWritable) == 0)
        {
            return (pte_value & kPageUserCow) != 0 ? UserCopyAttempt::NeedsFault : UserCopyAttempt::Refused;
        }
        if (write && (pte_value & kPageUserShared) != 0)
        {
            // A direct-map store bypasses the MMU's dirty tracking; record it
            // so msync / munmap write the MAP_SHARED page back.
            __atomic_fetch_or(pte, kCowPteDirty, __ATOMIC_ACQ_REL);
        }
    }

    auto* direct = static_cast<u8*>(PhysToVirt(pte_value & kAddrMask)) + page_offset;
    if (write)
    {
        memcpy(direct, kernel_buffer, len);
    }
    else
    {
        memcpy(kernel_buffer, direct, len);
    }
    return UserCopyAttempt::Done;
}

bool CopyUserMemoryTransaction(AddressSpace* as, u64 user_va, void* kernel_buffer, u64 len, bool write)
{
    if (len == 0)
    {
        return true;
    }
    const u64 page_offset = user_va & (kPageSize - 1);
    if (as == nullptr || kernel_buffer == nullptr || user_va > kUserVaMax || len > (kPageSize - page_offset))
    {
        return false;
    }
    // A Cow / unfilled file page is resolved exactly like the user's own
    // access would be, then the copy is retried (bounded: a concurrent
    // fork may re-protect the page between rounds).
    for (u32 round = 0; round < 4; ++round)
    {
        switch (TryCopyUserMemoryOnce(as, user_va, kernel_buffer, len, write))
        {
        case UserCopyAttempt::Done:
            return true;
        case UserCopyAttempt::Refused:
            return false;
        case UserCopyAttempt::NeedsFault:
            // Same K7 rule as the #PF path: no sleeping file fill while this
            // task owns a kernel mutex the fill may need.
            if (AddressSpaceResolveUserFault(as, user_va, write, /*is_exec=*/false,
                                             !sched::CurrentTaskOwnsInternalMutex()) != UserFaultResult::Handled)
            {
                return false;
            }
            break;
        }
    }
    return false;
}
} // namespace

bool AddressSpaceReadUserMemory(AddressSpace* as, u64 user_va, void* kernel_dst, u64 len)
{
    return CopyUserMemoryTransaction(as, user_va, kernel_dst, len, false);
}

bool AddressSpaceWriteUserMemory(AddressSpace* as, u64 user_va, const void* kernel_src, u64 len)
{
    return CopyUserMemoryTransaction(as, user_va, const_cast<void*>(kernel_src), len, true);
}

AddressSpaceWriteLeaseStatus AddressSpaceAcquireWriteLease(AddressSpace* as, u64 user_va, u64 len,
                                                           AddressSpaceWriteLease* out_lease)
{
    u64 hi = 0;
    if (as == nullptr || out_lease == nullptr || !WriteLeaseRangeValid(user_va, len, &hi))
    {
        return AddressSpaceWriteLeaseStatus::InvalidArgument;
    }
    if (out_lease->owner_ != nullptr || out_lease->token_value_ != 0 || out_lease->lo_ != 0 || out_lease->hi_ != 0)
    {
        // Never overwrite a live or non-canonical output object: doing so could
        // orphan both the exact ledger row and its AddressSpace reference.
        return AddressSpaceWriteLeaseStatus::InvalidArgument;
    }

    // Break COW / fill file pages before the exclusive lease transaction so
    // the leased pages are genuinely writable (the lease writes through the
    // direct map, which never faults). Unresolvable pages fall through to
    // the Unmapped / NotWritable verdicts below.
    for (u64 page = user_va & ~(kPageSize - 1); page < hi; page += kPageSize)
    {
        const u64 pte = AddressSpaceProbePteRaw(as, page);
        if ((pte & kPagePresent) == 0 || (pte & kPageUserCow) != 0)
        {
            (void)AddressSpaceResolveUserFault(as, page, /*is_write=*/true, /*is_exec=*/false,
                                               !sched::CurrentTaskOwnsInternalMutex());
        }
    }

    AddressSpaceMutationGuard mutation(*as);
    // The range is already given back and only waits for older leases. A live
    // reservation is fine: every thread stack is one.
    if (RangeOverlapsClosingReservation(as, user_va, hi))
    {
        return AddressSpaceWriteLeaseStatus::Unmapped;
    }
    sync::SpinLockGuard lease_guard(as->write_leases_lock);
    if (as->write_lease_count > kAddressSpaceWriteLeaseCapacity ||
        as->next_write_lease_hint >= kAddressSpaceWriteLeaseCapacity)
    {
        return AddressSpaceWriteLeaseStatus::CorruptState;
    }

    u16 live = 0;
    u16 free_slot = kAddressSpaceWriteLeaseCapacity;
    for (u16 offset = 0; offset < kAddressSpaceWriteLeaseCapacity; ++offset)
    {
        const u16 index = static_cast<u16>((as->next_write_lease_hint + offset) % kAddressSpaceWriteLeaseCapacity);
        const AddressSpaceWriteLeaseRow& row = as->write_leases[index];
        if (row.token_value != 0)
        {
            if (row.lo >= row.hi)
            {
                return AddressSpaceWriteLeaseStatus::CorruptState;
            }
            ++live;
            continue;
        }
        if (row.lo != 0 || row.hi != 0)
        {
            return AddressSpaceWriteLeaseStatus::CorruptState;
        }
        if (free_slot == kAddressSpaceWriteLeaseCapacity)
        {
            free_slot = index;
        }
    }
    if (live != as->write_lease_count)
    {
        return AddressSpaceWriteLeaseStatus::CorruptState;
    }
    if (free_slot == kAddressSpaceWriteLeaseCapacity)
    {
        return AddressSpaceWriteLeaseStatus::CapacityExhausted;
    }

    {
        sync::SpinLockGuard regions_guard(as->regions_lock);
        const u64 first_page = user_va & ~(kPageSize - 1);
        const u64 last_page = (hi - 1) & ~(kPageSize - 1);
        for (u64 page = first_page;; page += kPageSize)
        {
            u64* pte = WalkToPteIn(as->pml4_virt, page, nullptr);
            constexpr u64 kReadableUser = kPagePresent | kPageUser;
            if (pte == nullptr || (*pte & kReadableUser) != kReadableUser)
            {
                return AddressSpaceWriteLeaseStatus::Unmapped;
            }
            if ((*pte & kPageWritable) == 0)
            {
                return AddressSpaceWriteLeaseStatus::NotWritable;
            }
            if ((*pte & kPageUserShared) != 0)
            {
                // Lease stores bypass the MMU: pre-mark the MAP_SHARED page
                // dirty (msync keeps leased pages dirty, see SyncFileRange).
                __atomic_fetch_or(pte, kCowPteDirty, __ATOMIC_ACQ_REL);
            }
            if (page == last_page)
            {
                break;
            }
        }
    }

    const u64 token_value = AllocateWriteLeaseTokenValue();
    if (token_value == 0)
    {
        return AddressSpaceWriteLeaseStatus::TokenExhausted;
    }
    as->write_leases[free_slot] = AddressSpaceWriteLeaseRow{user_va, hi, token_value};
    ++as->write_lease_count;
    as->next_write_lease_hint = static_cast<u16>((free_slot + 1U) % kAddressSpaceWriteLeaseCapacity);
    AddressSpaceRetain(as);
    out_lease->owner_ = as;
    out_lease->token_value_ = token_value;
    out_lease->lo_ = user_va;
    out_lease->hi_ = hi;
    return AddressSpaceWriteLeaseStatus::Ok;
}

bool AddressSpaceCopyToWriteLease(const AddressSpaceWriteLease& lease, u64 offset, const void* kernel_src, u64 len)
{
    if (!lease.IsValid() || (len != 0 && kernel_src == nullptr))
    {
        return false;
    }
    const u64 lease_bytes = lease.hi_ - lease.lo_;
    if (offset > lease_bytes || len > lease_bytes - offset)
    {
        return false;
    }

    AddressSpace* const as = lease.owner_;
    sync::SpinLockGuard lease_guard(as->write_leases_lock);
    const u16 slot = FindWriteLeaseRowLocked(*as, lease.token_value_);
    if (slot == kAddressSpaceWriteLeaseCapacity)
    {
        return false;
    }
    const AddressSpaceWriteLeaseRow& row = as->write_leases[slot];
    if (row.lo != lease.lo_ || row.hi != lease.hi_ || row.token_value != lease.token_value_)
    {
        return false;
    }
    if (len == 0)
    {
        return true;
    }

    sync::SpinLockGuard regions_guard(as->regions_lock);
    const u64 first_lease_page = row.lo & ~(kPageSize - 1);
    const u64 last_lease_page = (row.hi - 1) & ~(kPageSize - 1);
    for (u64 page = first_lease_page;; page += kPageSize)
    {
        u64* pte = WalkToPteIn(as->pml4_virt, page, nullptr);
        constexpr u64 kWritableUser = kPagePresent | kPageUser | kPageWritable;
        if (pte == nullptr || (*pte & kWritableUser) != kWritableUser)
        {
            return false;
        }
        if (page == last_lease_page)
        {
            break;
        }
    }

    const auto* source = static_cast<const u8*>(kernel_src);
    u64 destination = row.lo + offset;
    u64 remaining = len;
    while (remaining != 0)
    {
        u64* pte = WalkToPteIn(as->pml4_virt, destination, nullptr);
        KASSERT(pte != nullptr, "mm/as", "validated write-lease PTE disappeared");
        const u64 page_offset = destination & (kPageSize - 1);
        const u64 chunk = remaining < kPageSize - page_offset ? remaining : kPageSize - page_offset;
        auto* direct = static_cast<u8*>(PhysToVirt(*pte & kAddrMask)) + page_offset;
        memcpy(direct, source, chunk);
        source += chunk;
        destination += chunk;
        remaining -= chunk;
    }
    return true;
}

bool AddressSpaceReleaseWriteLease(AddressSpaceWriteLease* lease)
{
    if (lease == nullptr || !lease->IsValid())
    {
        return false;
    }
    AddressSpace* const as = lease->owner_;
    const u64 token_value = lease->token_value_;
    bool run_deferred_revoke = false;
    bool run_deferred_release = false;
    {
        sync::SpinLockGuard guard(as->write_leases_lock);
        const u16 slot = FindWriteLeaseRowLocked(*as, token_value);
        if (slot == kAddressSpaceWriteLeaseCapacity)
        {
            return false;
        }
        const AddressSpaceWriteLeaseRow& row = as->write_leases[slot];
        if (row.lo != lease->lo_ || row.hi != lease->hi_ || row.token_value != token_value ||
            as->write_lease_count == 0)
        {
            return false;
        }
        as->write_leases[slot] = AddressSpaceWriteLeaseRow{};
        --as->write_lease_count;
        if (__atomic_load_n(&as->deferred_truncate_revoke, __ATOMIC_ACQUIRE) != 0)
        {
            __atomic_store_n(&as->deferred_truncate_revoke, u8{0}, __ATOMIC_RELEASE);
            run_deferred_revoke = true;
        }
        if (__atomic_load_n(&as->deferred_reservation_release, __ATOMIC_ACQUIRE) != 0)
        {
            __atomic_store_n(&as->deferred_reservation_release, u8{0}, __ATOMIC_RELEASE);
            run_deferred_release = true;
        }
    }
    lease->owner_ = nullptr;
    lease->token_value_ = 0;
    lease->lo_ = 0;
    lease->hi_ = 0;
    if (run_deferred_revoke || run_deferred_release)
    {
        const cpu::PerCpu* self = cpu::BspInstalled() ? cpu::CurrentCpu() : nullptr;
        const bool can_sleep = (self != nullptr && self->held_locks_count == 0 && cpu::CriticalNesting() == 0 &&
                                arch::HardIrqNestDepth() == 0 && arch::NmiIstNestDepth() == 0 &&
                                sched::CurrentTask() != nullptr && as->mutation_lock.owner != sched::CurrentTask());
        if (run_deferred_revoke)
        {
            if (can_sleep)
            {
                RevokeDeferredTruncatedFilePages(as);
            }
            else
            {
                __atomic_store_n(&as->deferred_truncate_revoke, u8{1}, __ATOMIC_RELEASE);
            }
        }
        if (run_deferred_release)
        {
            if (can_sleep)
            {
                AddressSpaceMutationGuard mutation(*as);
                FinishClosingReservationsMutationLocked(as);
            }
            else
            {
                __atomic_store_n(&as->deferred_reservation_release, u8{1}, __ATOMIC_RELEASE);
            }
        }
    }
    AddressSpaceRelease(as);
    return true;
}

void AddressSpaceRetain(AddressSpace* as)
{
    if (as == nullptr)
    {
        return;
    }
    // Atomic CAS-loop retain — see ProcessRetain for the rationale.
    // Plain `++as->refcount` was a cross-CPU race that contributed
    // to the SMP=8 saturation UAF: a peer dropping the AS to 0
    // while this CPU was racing a retain could leave the AS
    // double-freed.
    while (true)
    {
        u64 cur = __atomic_load_n(&as->refcount.value, __ATOMIC_ACQUIRE);
        if (cur == 0)
        {
            PanicAs("AddressSpaceRetain on AS with refcount==0", reinterpret_cast<u64>(as));
        }
        if (cur == ~u64{0})
        {
            PanicAs("AddressSpaceRetain would wrap saturated refcount", reinterpret_cast<u64>(as));
        }
        const u64 next = cur + 1;
        if (__atomic_compare_exchange_n(&as->refcount.value, &cur, next, /*weak=*/false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
        {
            return;
        }
    }
}

bool AddressSpaceTryRetain(AddressSpace* as)
{
    if (as == nullptr)
    {
        return false;
    }
    while (true)
    {
        u64 cur = __atomic_load_n(&as->refcount.value, __ATOMIC_ACQUIRE);
        if (cur == 0 || cur == ~u64{0} || __atomic_load_n(&as->retiring, __ATOMIC_ACQUIRE) != 0)
        {
            return false;
        }
        const u64 next = cur + 1;
        if (__atomic_compare_exchange_n(&as->refcount.value, &cur, next, /*weak=*/false, __ATOMIC_SEQ_CST,
                                        __ATOMIC_ACQUIRE))
        {
            // The last owner stores `retiring`, then reads the count; this
            // raises the count, then reads `retiring`. One of the two sees the
            // other, so the owner never misses a reference that lasts.
            if (__atomic_load_n(&as->retiring, __ATOMIC_SEQ_CST) == 0)
            {
                return true;
            }
            // Cannot reach zero: the owner claims its reference only at 1.
            __atomic_sub_fetch(&as->refcount.value, 1, __ATOMIC_ACQ_REL);
            return false;
        }
    }
}

namespace
{
// Tear down `as`. The caller moved its refcount from 1 to 0.
void DestroyAddressSpace(AddressSpace* as);
} // namespace

bool AddressSpaceBeginLastRelease(AddressSpace* as)
{
    if (as == nullptr)
    {
        return true;
    }
    __atomic_store_n(&as->retiring, u8{1}, __ATOMIC_SEQ_CST);
    return __atomic_load_n(&as->refcount.value, __ATOMIC_SEQ_CST) == 1;
}

void AddressSpaceReleaseAsLastOwner(AddressSpace* as)
{
    if (as == nullptr)
    {
        return;
    }
    (void)AddressSpaceBeginLastRelease(as);
    u64 next_report = kAddressSpaceRefStallTicks;
    for (u64 waited = 0;; ++waited)
    {
        // Claim 1 -> 0 in one step: a TryRetain that passed the `retiring`
        // check before the store above either raised the count already (and is
        // waited for) or finds zero.
        u64 refs = 1;
        if (__atomic_compare_exchange_n(&as->refcount.value, &refs, u64{0}, /*weak=*/false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
        {
            break;
        }
        if (refs == 0)
        {
            PanicAs("AddressSpaceReleaseAsLastOwner on AS with refcount==0", reinterpret_cast<u64>(as));
        }
        if (waited == next_report)
        {
            KLOG_WARN_V("mm/as", "release waits for an address-space reference that stays; refcount", refs);
            KBP_PROBE_V(::duetos::debug::ProbeId::kAsReleaseStalled, refs);
            next_report += kAddressSpaceRefStallRepeatTicks;
        }
        sched::SchedSleepTicks(1);
    }
    DestroyAddressSpace(as);
}

void AddressSpaceRelease(AddressSpace* as)
{
    if (as == nullptr)
    {
        return;
    }
    // Checked CAS decrement. A load-then-sub sequence lets two buggy
    // releasers both witness 1: one reaches zero while the other underflows
    // freed storage to UINT64_MAX. Only an exact witnessed value may be
    // decremented, and only the sole zero-transition owner may destroy.
    u64 current = __atomic_load_n(&as->refcount.value, __ATOMIC_ACQUIRE);
    u64 new_count = 0;
    for (;;)
    {
        if (current == 0)
        {
            PanicAs("AddressSpaceRelease on AS with refcount==0", reinterpret_cast<u64>(as));
        }
        new_count = current - 1;
        if (__atomic_compare_exchange_n(&as->refcount.value, &current, new_count, /*weak=*/false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
        {
            break;
        }
    }
    if (new_count == 0)
    {
        DestroyAddressSpace(as);
    }
}

namespace
{
void DestroyAddressSpace(AddressSpace* as)
{
    // Last reference dropped. CRITICAL: if this AS is the currently-
    // active one on this CPU, switch back to the kernel AS BEFORE
    // freeing its tables — otherwise the next memory access would
    // walk freed page tables and the next interrupt would land on
    // a corrupt RSP0 stack. Reaper context is the canonical caller;
    // the reaper runs on its own task / AS, so this is normally a
    // no-op, but defensive switching is cheaper than diagnosing a
    // freed-page-table fault.
    // Comparison and switch share one pin so they describe the same CPU (see
    // AddressSpaceActivate); the nested pin inside Activate is a no-op.
    {
        cpu::CurrentCpuPinned pcpu;
        if (pcpu->current_as == as)
        {
            AddressSpaceActivate(nullptr);
            const u32 self_bit = 1u << (pcpu->cpu_id & 31u);
            KASSERT(pcpu->current_as == nullptr &&
                        (__atomic_load_n(&as->active_cpu_mask, __ATOMIC_ACQUIRE) & self_bit) == 0,
                    "mm/as", "AddressSpaceRelease left the dying AS live on this CPU");
        }
    }

    const u32 active_cpu_mask = __atomic_load_n(&as->active_cpu_mask, __ATOMIC_ACQUIRE);
    KASSERT_WITH_VALUE(active_cpu_mask == 0, "mm/as", "AddressSpaceRelease while AS active on a peer CPU",
                       active_cpu_mask);

    AddressSpaceFileVma* detached_vmas = nullptr;
    u16 detached_vma_count = 0;
    {
        AddressSpaceMutationGuard mutation(*as);
        KASSERT(!AddressSpaceHasWriteLeases(as), "mm/as", "AddressSpaceRelease with live write lease");
        u16 regions_at_destroy = 0;
        {
            sync::SpinLockGuard guard(as->regions_lock);
            regions_at_destroy = as->region_count;
        }

        if (core::SerialTraceEnabled())
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[as] destroying pml4_phys=");
            arch::SerialWriteHex(as->pml4_phys);
            arch::SerialWrite(" regions=");
            arch::SerialWriteHex(regions_at_destroy);
            arch::SerialWrite("\n");
        }

        // Detach one owned frame at a time under the structural lock,
        // then return it after interrupts are restored. The whole drain
        // remains one mutation transaction, so no mapper can repopulate
        // the AS between iterations.
        for (;;)
        {
            PhysAddr frame = kNullFrame;
            u64 old_pte = 0;
            {
                sync::SpinLockGuard guard(as->regions_lock);
                if (as->region_count == 0)
                {
                    break;
                }
                --as->region_count;
                frame = as->regions[as->region_count].frame;
                // No CPU runs this AS any more (asserted above), so the
                // leaf is stable; read it for the MAP_SHARED dirty bit.
                u64* pte = WalkToPteIn(as->pml4_virt, as->regions[as->region_count].vaddr, nullptr);
                old_pte = (pte != nullptr) ? *pte : 0;
            }
            // Frames may be shared (COW fork, page cache, vvar): drop this
            // AS's reference instead of freeing outright.
            RetireOwnedFrame(frame, old_pte);
        }
        TraceAs("[as] regions freed\n");
        detached_vmas = as->file_vmas;
        detached_vma_count = as->file_vma_count;
        as->file_vmas = nullptr;
        as->file_vma_count = 0;
        as->file_vma_capacity = 0;

        // KPTI boot self-test: the first teardown after ring-3 code has
        // round-tripped walks this AS's user root (no-op otherwise).
        arch::KptiSelfTestOnRoot(as->pml4_virt);

        // Free intermediate user-half tables, then the PML4 itself.
        FreeUserHalfTables(as->pml4_virt);
        TraceAs("[as] tables freed\n");
        FreeFrame(as->pml4_phys);
        if (arch::KptiActive())
        {
            FreeFrame(as->pml4_phys + kPageSize); // the paired KPTI user root
        }
        TraceAs("[as] pml4 frame freed\n");

        // Free the heap-allocated ledgers before the struct itself. Live
        // reservation rows are legal here (e.g. a PE load/spawn failure):
        // final AS destruction invalidates their untransferred tokens after
        // every owned frame has already been returned above.
        KFree(as->reservations);
        as->reservations = nullptr;
        KFree(as->regions);
        as->regions = nullptr;
    }

    // File references drop outside mutation_lock: the last one writes the
    // file back (FS I/O). Unsubscribe runs strictly BEFORE KFree(as).
    ReleaseDetachedFileVmas(as, detached_vmas, detached_vma_count);

    // mutation's destructor must release the embedded lock before the
    // AddressSpace allocation itself becomes invalid.
    KFree(as);
    TraceAs("[as] AddressSpace struct freed\n");
    ++g_destroyed;
    TraceAs("[as] release done\n");
}
} // namespace

AddressSpaceStats AddressSpaceStatsRead()
{
    const u64 created = g_created;
    const u64 destroyed = g_destroyed;
    return AddressSpaceStats{
        .created = created,
        .destroyed = destroyed,
        .cr3_switches = g_cr3_switches,
        // One may be created and freed between the two reads.
        .live = created > destroyed ? created - destroyed : 0,
    };
}

namespace
{

// Pages the kernel holds for a process and the pages it has mapped share one
// budget: whichever comes second is refused, and fits again once room is given back.
void KernelPageChargeSelfTest()
{
    constexpr u64 kBudget = 4;
    constexpr u64 kVa = 0x000000005A000000ULL;
    constexpr u64 kFlags = kPagePresent | kPageWritable | kPageUser | kPageNoExecute;
    auto as_r = AddressSpaceCreate(kBudget);
    const PhysAddr first = AllocateFrame().value_or(kNullFrame);
    const PhysAddr second = AllocateFrame().value_or(kNullFrame);
    if (!as_r || first == kNullFrame || second == kNullFrame)
    {
        PanicAs("self-test: kernel page charge setup failed", kVa);
    }
    AddressSpace* as = as_r.value();
    if (AddressSpaceChargeKernelPages(nullptr, 1) || AddressSpaceChargeKernelPages(as, kBudget + 1) ||
        AddressSpaceChargeKernelPages(as, ~0ULL) || !AddressSpaceChargeKernelPages(as, kBudget - 1) ||
        AddressSpaceChargeKernelPages(as, 2) || AddressSpaceChargeKernelPages(as, ~0ULL) ||
        AddressSpaceFrameBudgetFree(as) != 1)
    {
        PanicAs("self-test: kernel pages were charged past the frame budget", as->kernel_pages);
    }
    if (!AddressSpaceMapUserPage(as, kVa, first, kFlags))
    {
        PanicAs("self-test: the last page of the budget was refused", kVa);
    }
    if (AddressSpaceMapUserPage(as, kVa + kPageSize, second, kFlags) || AddressSpaceChargeKernelPages(as, 1))
    {
        PanicAs("self-test: a page fitted beside charged kernel pages past the budget", kVa + kPageSize);
    }
    AddressSpaceUnchargeKernelPages(as, 1);
    if (!AddressSpaceMapUserPage(as, kVa + kPageSize, second, kFlags) || AddressSpaceChargeKernelPages(as, 1))
    {
        PanicAs("self-test: a page given back was not free for a mapping", kVa + kPageSize);
    }
    if (!AddressSpaceUnmapUserPage(as, kVa) || !AddressSpaceChargeKernelPages(as, 1))
    {
        PanicAs("self-test: an unmapped page was not free for a charge", kVa);
    }
    AddressSpaceUnchargeKernelPages(as, kBudget - 1);
    AddressSpaceRelease(as);
    arch::SerialWrite("[mm/as] kernel page charge self-test OK\n");
}

} // namespace

void AddressSpaceSelfTest()
{
    KLOG_TRACE_SCOPE("mm/as", "AddressSpaceSelfTest");
    // Use a VA inside PDPT[1] of the low half — outside anything
    // ring3_smoke or any existing mapping touches. If ring3 ever
    // moves to the same VA range, bump this to stay disjoint.
    constexpr u64 kTestVa = 0x0000000050000000ULL;

    arch::SerialWrite("[mm/as] isolation self-test\n");

    auto a_r = AddressSpaceCreate(kFrameBudgetTrusted);
    if (!a_r)
    {
        PanicAs("self-test: AddressSpaceCreate failed for A", 0);
    }
    AddressSpace* a = a_r.value();
    auto b_r = AddressSpaceCreate(kFrameBudgetTrusted);
    if (!b_r)
    {
        PanicAs("self-test: AddressSpaceCreate failed for B", 0);
    }
    AddressSpace* b = b_r.value();

    auto frame_r = AllocateFrame();
    if (!frame_r)
    {
        PanicAs("self-test: AllocateFrame failed", 0);
    }
    const PhysAddr frame = frame_r.value();
    if (!AddressSpaceMapUserPage(a, kTestVa, frame, kPagePresent | kPageWritable | kPageUser | kPageNoExecute))
    {
        FreeFrame(frame);
        PanicAs("self-test: AddressSpaceMapUserPage refused test mapping", kTestVa);
    }

    // Walk a's tables directly — must find the PTE we just
    // installed, with Present + User bits set.
    const u64 a_pte = AddressSpaceProbePteRaw(a, kTestVa);
    if ((a_pte & kPagePresent) == 0 || (a_pte & kPageUser) == 0)
    {
        PanicAs("self-test: AS-A does not have the page we mapped", kTestVa);
    }

    // Walk b's tables at the same VA — must return nullptr (no
    // user-half tables exist for this VA in b's PML4 tree yet).
    // This is the CORE isolation assertion: two sibling ASes DO
    // NOT share a mapping installed in one of them.
    const u64 b_pte = AddressSpaceProbePteRaw(b, kTestVa);
    if ((b_pte & kPagePresent) != 0)
    {
        PanicAs("self-test: AS-B SAW AS-A's private page — ISOLATION BROKEN", kTestVa);
    }

    // Transaction-copy access must keep frame lookup, permission check,
    // and direct-map dereference inside one mutation lifetime. Exercise
    // both directions, isolation, and write refusal after an RO downgrade.
    const u8 write_probe[4] = {0xD0, 0xE7, 0xA5, 0x5A};
    u8 read_probe[4]{};
    if (!AddressSpaceWriteUserMemory(a, kTestVa + 37, write_probe, sizeof(write_probe)) ||
        !AddressSpaceReadUserMemory(a, kTestVa + 37, read_probe, sizeof(read_probe)))
    {
        PanicAs("self-test: transaction-copy read/write refused mapped page", kTestVa);
    }
    for (u32 i = 0; i < sizeof(write_probe); ++i)
    {
        if (read_probe[i] != write_probe[i])
        {
            PanicAs("self-test: transaction-copy data mismatch", i);
        }
    }
    if (AddressSpaceReadUserMemory(b, kTestVa + 37, read_probe, sizeof(read_probe)))
    {
        PanicAs("self-test: transaction-copy crossed address-space isolation", kTestVa);
    }
    if (AddressSpaceReadUserMemory(a, kTestVa + kPageSize - 2, read_probe, sizeof(read_probe)))
    {
        PanicAs("self-test: transaction-copy accepted a cross-page range", kTestVa);
    }

    // A write lease holds only a logical PTE/lifetime pin: it must exclude
    // unmap and protection changes without retaining mutation_lock, copy via
    // the direct map, and reject replay after consumption. Compile-time copy
    // deletion prevents an otherwise-dangling owner pointer after AS release.
    AddressSpaceWriteLease write_lease{};
    if (AddressSpaceAcquireWriteLease(a, kTestVa + 37, sizeof(write_probe), &write_lease) !=
            AddressSpaceWriteLeaseStatus::Ok ||
        !write_lease.IsValid() ||
        AddressSpaceAcquireWriteLease(a, kTestVa + 41, sizeof(write_probe), &write_lease) !=
            AddressSpaceWriteLeaseStatus::InvalidArgument)
    {
        PanicAs("self-test: writable mapping lease acquisition/reuse guard failed", kTestVa);
    }
    const u8 leased_probe[4] = {0x51, 0xA5, 0x7E, 0xD0};
    if (AddressSpaceProtectUserPage(a, kTestVa, kPagePresent | kPageUser | kPageNoExecute) ||
        AddressSpaceUnmapUserPage(a, kTestVa) ||
        !AddressSpaceCopyToWriteLease(write_lease, 0, leased_probe, sizeof(leased_probe)) ||
        !AddressSpaceReleaseWriteLease(&write_lease) || AddressSpaceReleaseWriteLease(&write_lease) ||
        !AddressSpaceReadUserMemory(a, kTestVa + 37, read_probe, sizeof(read_probe)))
    {
        PanicAs("self-test: exact write-lease exclusion/copy/replay failed", kTestVa);
    }
    for (u32 i = 0; i < sizeof(leased_probe); ++i)
    {
        if (read_probe[i] != leased_probe[i])
        {
            PanicAs("self-test: write-lease data mismatch", i);
        }
    }
    AddressSpaceWriteLease unmapped_lease{};
    if (AddressSpaceAcquireWriteLease(b, kTestVa + 37, sizeof(write_probe), &unmapped_lease) !=
            AddressSpaceWriteLeaseStatus::Unmapped ||
        unmapped_lease.IsValid())
    {
        PanicAs("self-test: write lease accepted unmapped sibling range", kTestVa);
    }
    if (!AddressSpaceProtectUserPage(a, kTestVa, kPagePresent | kPageUser | kPageNoExecute) ||
        AddressSpaceWriteUserMemory(a, kTestVa + 37, write_probe, sizeof(write_probe)))
    {
        PanicAs("self-test: transaction-copy bypassed read-only PTE", kTestVa);
    }
    // Sticky W^X: RW -> RO downgrade preserves kPageUserEverWritable and blocks
    // any subsequent RO -> RX re-enable both in-place and in forked children.
    if ((AddressSpaceProbePteRaw(a, kTestVa) & kPageUserEverWritable) == 0 ||
        AddressSpaceProtectUserPage(a, kTestVa, kPagePresent | kPageUser) ||
        (AddressSpaceProbePteRaw(a, kTestVa) & kPageNoExecute) == 0)
    {
        PanicAs("self-test: sticky ever_writable failed to block RW->RO->RX", kTestVa);
    }
    {
        auto fork_r = AddressSpaceFork(a);
        if (!fork_r)
        {
            PanicAs("self-test: AddressSpaceFork failed during sticky W^X check", kTestVa);
        }
        AddressSpace* forked = fork_r.value();
        if ((AddressSpaceProbePteRaw(forked, kTestVa) & kPageUserEverWritable) == 0 ||
            AddressSpaceProtectUserPage(forked, kTestVa, kPagePresent | kPageUser) ||
            (AddressSpaceProbePteRaw(forked, kTestVa) & kPageNoExecute) == 0)
        {
            AddressSpaceRelease(forked);
            PanicAs("self-test: forked child bypassed sticky ever_writable", kTestVa);
        }
        AddressSpaceRelease(forked);
    }
    constexpr u64 kCleanRxVa = kTestVa + kPageSize;
    if (auto rx_frame_r = AllocateFrame(); !rx_frame_r)
    {
        PanicAs("self-test: AllocateFrame failed for clean RX check", kCleanRxVa);
    }
    else
    {
        const PhysAddr rx_frame = rx_frame_r.value();
        if (!AddressSpaceMapUserPage(a, kCleanRxVa, rx_frame, kPagePresent | kPageUser) ||
            (AddressSpaceProbePteRaw(a, kCleanRxVa) & kPageUserEverWritable) != 0 ||
            !AddressSpaceProtectUserPage(a, kCleanRxVa, kPagePresent | kPageUser | kPageNoExecute) ||
            !AddressSpaceProtectUserPage(a, kCleanRxVa, kPagePresent | kPageUser) ||
            AddressSpaceMarkJitPage(a, kCleanRxVa) || !AddressSpaceUnmapUserPage(a, kCleanRxVa))
        {
            PanicAs("self-test: never-writable RX->RO->RX transition regressed", kCleanRxVa);
        }
    }

    // Hardware temporal-W^X JIT primitives: strict RW+NX <-> RX flipping,
    // zero simultaneous W+X, ordinary AddressSpaceProtectUserPage remains
    // blocked, and AddressSpaceFork strips kPageUserJit into NX + ever-writable.
    constexpr u64 kJitTestVa = kTestVa + 2 * kPageSize;
    if (auto jit_frame_r = AllocateFrame(); !jit_frame_r)
    {
        PanicAs("self-test: AllocateFrame failed for temporal-W^X JIT check", kJitTestVa);
    }
    else
    {
        const PhysAddr jit_frame = jit_frame_r.value();
        if (!AddressSpaceMapUserPage(a, kJitTestVa, jit_frame,
                                     kPagePresent | kPageUser | kPageWritable | kPageNoExecute) ||
            !AddressSpaceMarkJitPage(a, kJitTestVa) || !UserPteIsJit(AddressSpaceProbePteRaw(a, kJitTestVa)) ||
            AddressSpaceProtectUserPage(a, kJitTestVa, kPagePresent | kPageUser) ||
            !AddressSpaceFlipJitPage(a, kJitTestVa, true))
        {
            PanicAs("self-test: temporal-W^X mark/flip-to-RX failed", kJitTestVa);
        }
        const u64 rx_pte = AddressSpaceProbePteRaw(a, kJitTestVa);
        if (!UserPteIsJit(rx_pte) || (rx_pte & kPageWritable) != 0 || (rx_pte & kPageNoExecute) != 0 ||
            (rx_pte & kPageUserEverWritable) == 0)
        {
            PanicAs("self-test: temporal-W^X RX PTE violated invariants", rx_pte);
        }
        {
            auto jit_fork_r = AddressSpaceFork(a);
            if (!jit_fork_r)
            {
                PanicAs("self-test: AddressSpaceFork failed during temporal-W^X check", kJitTestVa);
            }
            AddressSpace* jit_forked = jit_fork_r.value();
            const u64 child_pte = AddressSpaceProbePteRaw(jit_forked, kJitTestVa);
            if ((child_pte & kPageUserJit) != 0 || (child_pte & kPageNoExecute) == 0 ||
                (child_pte & kPageUserEverWritable) == 0 || AddressSpaceFlipJitPage(jit_forked, kJitTestVa, true) ||
                AddressSpaceProtectUserPage(jit_forked, kJitTestVa, kPagePresent | kPageUser))
            {
                AddressSpaceRelease(jit_forked);
                PanicAs("self-test: forked child inherited temporal-W^X JIT privilege", child_pte);
            }
            AddressSpaceRelease(jit_forked);
        }
        if (!AddressSpaceFlipJitPage(a, kJitTestVa, false))
        {
            PanicAs("self-test: temporal-W^X flip-to-RW+NX failed", kJitTestVa);
        }
        const u64 rw_pte = AddressSpaceProbePteRaw(a, kJitTestVa);
        if (!UserPteIsJit(rw_pte) || (rw_pte & kPageWritable) == 0 || (rw_pte & kPageNoExecute) == 0 ||
            !AddressSpaceUnmapUserPage(a, kJitTestVa))
        {
            PanicAs("self-test: temporal-W^X RW+NX PTE violated invariants", rw_pte);
        }
    }

    // A sparse reservation must exclude every generic mapper, accept only
    // its exact AS-scoped capability, tag the owned page for exact release,
    // and make the VA reusable only after that token is retired.
    constexpr u64 kReservedVa = 0x0000000051000000ULL;
    constexpr u64 kReservedHi = kReservedVa + 3 * kPageSize;
    AddressSpaceReservationToken token_a{};
    AddressSpaceReservationToken token_b{};
    if (!AddressSpaceReserveUserRange(a, kReservedVa, kReservedHi, &token_a) || !token_a.IsValid() ||
        !AddressSpaceReservationMatches(a, token_a, kReservedVa, kReservedHi) ||
        !AddressSpaceReserveUserRange(b, kReservedVa, kReservedHi, &token_b) || token_a.value_ == token_b.value_)
    {
        PanicAs("self-test: user-VA reservation setup failed", kReservedVa);
    }

    // The occupant query (DLL placement) sees an empty reservation and a
    // borrowed view, which has no ledger row, and nothing beside them.
    constexpr u64 kViewVa = 0x0000000053000000ULL;
    PhysAddr view_frame = AllocateFrame().value_or(kNullFrame);
    if (view_frame == kNullFrame ||
        !AddressSpaceMapBorrowedPage(a, kViewVa, view_frame, kPagePresent | kPageUser | kPageNoExecute))
    {
        PanicAs("self-test: occupant-query view setup failed", kViewVa);
    }
    if (AddressSpaceUserOccupantEnd(a, kReservedVa - kPageSize, kReservedVa + 1) != kReservedHi ||
        AddressSpaceUserOccupantEnd(a, kReservedHi, kViewVa) != 0 ||
        AddressSpaceUserOccupantEnd(a, kViewVa - kPageSize, kViewVa + 4 * kPageSize) != kViewVa + kPageSize ||
        !AddressSpaceUnmapBorrowedRangeExpected(a, kViewVa, &view_frame, 1) ||
        AddressSpaceUserOccupantEnd(a, kViewVa, kViewVa + kPageSize) != 0)
    {
        PanicAs("self-test: occupant query is wrong", kViewVa);
    }
    FreeFrame(view_frame);

    PhysAddr rejected_owned = AllocateFrame().value_or(kNullFrame);
    if (rejected_owned == kNullFrame ||
        AddressSpaceMapUserPage(a, kReservedVa, rejected_owned,
                                kPagePresent | kPageWritable | kPageUser | kPageNoExecute))
    {
        PanicAs("self-test: ordinary owned map entered reserved range", kReservedVa);
    }
    FreeFrame(rejected_owned);

    PhysAddr rejected_borrowed = AllocateFrame().value_or(kNullFrame);
    if (rejected_borrowed == kNullFrame ||
        AddressSpaceMapBorrowedPage(a, kReservedVa, rejected_borrowed,
                                    kPagePresent | kPageWritable | kPageUser | kPageNoExecute))
    {
        PanicAs("self-test: borrowed map entered reserved range", kReservedVa);
    }
    FreeFrame(rejected_borrowed);

    PhysAddr wrong_token_frame = AllocateFrame().value_or(kNullFrame);
    if (wrong_token_frame == kNullFrame ||
        AddressSpaceMapReservedUserPage(a, token_b, kReservedVa, wrong_token_frame,
                                        kPagePresent | kPageWritable | kPageUser | kPageNoExecute))
    {
        PanicAs("self-test: foreign-AS reservation token was accepted", kReservedVa);
    }
    FreeFrame(wrong_token_frame);

    PhysAddr reserved_frame = AllocateFrame().value_or(kNullFrame);
    if (reserved_frame == kNullFrame ||
        !AddressSpaceMapReservedUserPage(a, token_a, kReservedVa, reserved_frame,
                                         kPagePresent | kPageWritable | kPageUser | kPageNoExecute))
    {
        PanicAs("self-test: exact reservation token map failed", kReservedVa);
    }
    if (!AddressSpaceReleaseUserReservation(a, token_a, kReservedVa, kReservedHi) ||
        AddressSpaceProbePte(a, kReservedVa) != kNullFrame ||
        AddressSpaceReservationMatches(a, token_a, kReservedVa, kReservedHi))
    {
        PanicAs("self-test: exact reservation release failed", kReservedVa);
    }
    if (!AddressSpaceReleaseUserReservation(b, token_b, kReservedVa, kReservedHi))
    {
        PanicAs("self-test: empty reservation release failed", kReservedVa);
    }

    // Fully populated reservations may commit into ordinary AS ownership;
    // incomplete ones must remain exact-token capabilities and unwind safely.
    constexpr u64 kCommittedVa = 0x0000000052000000ULL;
    constexpr u64 kCommittedHi = kCommittedVa + 2 * kPageSize;
    AddressSpaceReservationToken committed_token{};
    if (!AddressSpaceReserveUserRange(a, kCommittedVa, kCommittedHi, &committed_token))
    {
        PanicAs("self-test: committed reservation setup failed", kCommittedVa);
    }
    for (u64 va = kCommittedVa; va < kCommittedHi; va += kPageSize)
    {
        PhysAddr committed_frame = AllocateFrame().value_or(kNullFrame);
        if (committed_frame == kNullFrame ||
            !AddressSpaceMapReservedUserPage(a, committed_token, va, committed_frame,
                                             kPagePresent | kPageWritable | kPageUser | kPageNoExecute))
        {
            PanicAs("self-test: committed reservation map failed", va);
        }
    }
    if (!AddressSpaceCommitUserReservation(a, committed_token, kCommittedVa, kCommittedHi) ||
        AddressSpaceReservationMatches(a, committed_token, kCommittedVa, kCommittedHi) ||
        !AddressSpaceUnmapUserPage(a, kCommittedVa) || !AddressSpaceUnmapUserPage(a, kCommittedVa + kPageSize))
    {
        PanicAs("self-test: reservation commit did not publish ordinary ownership", kCommittedVa);
    }

    constexpr u64 kPartialVa = 0x0000000053000000ULL;
    constexpr u64 kPartialHi = kPartialVa + 2 * kPageSize;
    AddressSpaceReservationToken partial_token{};
    PhysAddr partial_frame = AllocateFrame().value_or(kNullFrame);
    if (partial_frame == kNullFrame || !AddressSpaceReserveUserRange(a, kPartialVa, kPartialHi, &partial_token) ||
        !AddressSpaceMapReservedUserPage(a, partial_token, kPartialVa, partial_frame,
                                         kPagePresent | kPageWritable | kPageUser | kPageNoExecute) ||
        AddressSpaceCommitUserReservation(a, partial_token, kPartialVa, kPartialHi) ||
        !AddressSpaceReleaseUserReservation(a, partial_token, kPartialVa, kPartialHi) ||
        AddressSpaceProbePte(a, kPartialVa) != kNullFrame)
    {
        PanicAs("self-test: partial reservation commit was not fail-closed", kPartialVa);
    }

    // A move-style replacement validates both complete ranges before it
    // retires the source or publishes the destination. Protection changes are
    // excluded while the destination capability remains live.
    constexpr u64 kReplaceSourceVa = 0x0000000054000000ULL;
    constexpr u64 kReplaceSourceHi = kReplaceSourceVa + 2 * kPageSize;
    constexpr u64 kReplaceDestinationVa = 0x0000000055000000ULL;
    constexpr u64 kReplaceDestinationHi = kReplaceDestinationVa + 3 * kPageSize;
    for (u64 va = kReplaceSourceVa; va < kReplaceSourceHi; va += kPageSize)
    {
        PhysAddr source_frame = AllocateFrame().value_or(kNullFrame);
        if (source_frame == kNullFrame ||
            !AddressSpaceMapUserPage(a, va, source_frame, kPagePresent | kPageWritable | kPageUser | kPageNoExecute))
        {
            PanicAs("self-test: replacement source setup failed", va);
        }
    }
    AddressSpaceReservationToken replace_token{};
    if (!AddressSpaceReserveUserRange(a, kReplaceDestinationVa, kReplaceDestinationHi, &replace_token))
    {
        PanicAs("self-test: replacement destination reservation failed", kReplaceDestinationVa);
    }
    for (u64 va = kReplaceDestinationVa; va < kReplaceDestinationHi; va += kPageSize)
    {
        PhysAddr destination_frame = AllocateFrame().value_or(kNullFrame);
        if (destination_frame == kNullFrame ||
            !AddressSpaceMapReservedUserPage(a, replace_token, va, destination_frame,
                                             kPagePresent | kPageWritable | kPageUser | kPageNoExecute))
        {
            PanicAs("self-test: replacement destination setup failed", va);
        }
    }
    if (AddressSpaceProtectUserPage(a, kReplaceDestinationVa, kPagePresent | kPageUser | kPageNoExecute) ||
        !AddressSpaceCommitUserReservationReplacingOwnedRange(
            a, replace_token, kReplaceDestinationVa, kReplaceDestinationHi, kReplaceSourceVa, kReplaceSourceHi) ||
        AddressSpaceReservationMatches(a, replace_token, kReplaceDestinationVa, kReplaceDestinationHi))
    {
        PanicAs("self-test: combined replacement transaction failed", kReplaceDestinationVa);
    }
    for (u64 va = kReplaceSourceVa; va < kReplaceSourceHi; va += kPageSize)
    {
        if (AddressSpaceProbePte(a, va) != kNullFrame)
        {
            PanicAs("self-test: combined replacement retained source page", va);
        }
    }
    if (!AddressSpaceProtectUserPage(a, kReplaceDestinationVa, kPagePresent | kPageUser | kPageNoExecute))
    {
        PanicAs("self-test: combined replacement did not publish destination", kReplaceDestinationVa);
    }
    for (u64 va = kReplaceDestinationVa; va < kReplaceDestinationHi; va += kPageSize)
    {
        if (!AddressSpaceUnmapUserPage(a, va))
        {
            PanicAs("self-test: replacement destination cleanup failed", va);
        }
    }

    // An incomplete source must leave both the ordinary source and exact
    // destination reservation intact so the caller can roll back safely.
    constexpr u64 kFailedSourceVa = 0x0000000056000000ULL;
    constexpr u64 kFailedSourceHi = kFailedSourceVa + 2 * kPageSize;
    constexpr u64 kFailedDestinationVa = 0x0000000057000000ULL;
    constexpr u64 kFailedDestinationHi = kFailedDestinationVa + 2 * kPageSize;
    PhysAddr failed_source_frame = AllocateFrame().value_or(kNullFrame);
    if (failed_source_frame == kNullFrame ||
        !AddressSpaceMapUserPage(a, kFailedSourceVa, failed_source_frame,
                                 kPagePresent | kPageWritable | kPageUser | kPageNoExecute))
    {
        PanicAs("self-test: failed-replacement source setup failed", kFailedSourceVa);
    }
    AddressSpaceReservationToken failed_replace_token{};
    if (!AddressSpaceReserveUserRange(a, kFailedDestinationVa, kFailedDestinationHi, &failed_replace_token))
    {
        PanicAs("self-test: failed-replacement destination reservation failed", kFailedDestinationVa);
    }
    for (u64 va = kFailedDestinationVa; va < kFailedDestinationHi; va += kPageSize)
    {
        PhysAddr destination_frame = AllocateFrame().value_or(kNullFrame);
        if (destination_frame == kNullFrame ||
            !AddressSpaceMapReservedUserPage(a, failed_replace_token, va, destination_frame,
                                             kPagePresent | kPageWritable | kPageUser | kPageNoExecute))
        {
            PanicAs("self-test: failed-replacement destination setup failed", va);
        }
    }
    if (AddressSpaceCommitUserReservationReplacingOwnedRange(a, failed_replace_token, kFailedDestinationVa,
                                                             kFailedDestinationHi, kFailedSourceVa, kFailedSourceHi) ||
        !AddressSpaceReservationMatches(a, failed_replace_token, kFailedDestinationVa, kFailedDestinationHi) ||
        AddressSpaceProbePte(a, kFailedSourceVa) == kNullFrame ||
        AddressSpaceProbePte(a, kFailedDestinationVa) == kNullFrame ||
        !AddressSpaceReleaseUserReservation(a, failed_replace_token, kFailedDestinationVa, kFailedDestinationHi) ||
        !AddressSpaceUnmapUserPage(a, kFailedSourceVa))
    {
        PanicAs("self-test: failed replacement was not failure-atomic", kFailedSourceVa);
    }

    // Exercise a borrowed transaction across a PDPT boundary. A mismatched
    // expected-frame vector must leave all three leaves intact, and the
    // generic owned-page protect API must refuse to mutate the borrowed view.
    constexpr u64 kBorrowedVa = 0x000000007FFFF000ULL;
    PhysAddr borrowed_frames[3]{};
    for (u64 page = 0; page < 3; ++page)
    {
        auto borrowed_r = AllocateFrame();
        if (!borrowed_r)
        {
            PanicAs("self-test: borrowed-range AllocateFrame failed", page);
        }
        borrowed_frames[page] = borrowed_r.value();
    }
    if (!AddressSpaceMapBorrowedRange(a, kBorrowedVa, borrowed_frames, 3,
                                      kPagePresent | kPageWritable | kPageUser | kPageNoExecute))
    {
        PanicAs("self-test: borrowed-range map refused test transaction", kBorrowedVa);
    }
    // Who owns a page is answered from its PTE.
    if (!AddressSpaceLookupUserFutexPage(a, kBorrowedVa + 4).is_borrowed ||
        AddressSpaceLookupUserFutexPage(a, kTestVa).is_borrowed || !AddressSpaceLookupUserFutexPage(a, kTestVa).present)
    {
        PanicAs("self-test: borrowed and owned pages are told apart wrongly", kBorrowedVa);
    }
    if (AddressSpaceUnmapOwnedRange(a, kBorrowedVa, kBorrowedVa + 3 * kPageSize, nullptr) != 0)
    {
        PanicAs("self-test: owned-range unmap took a borrowed page", kBorrowedVa);
    }
    if (AddressSpaceProtectUserPage(a, kBorrowedVa, kPagePresent | kPageUser | kPageNoExecute))
    {
        PanicAs("self-test: owned-page protect accepted borrowed mapping", kBorrowedVa);
    }
    // Its owner may narrow and widen it; the pages stay borrowed.
    if (!AddressSpaceProtectBorrowedRangeExpected(a, kBorrowedVa, borrowed_frames, 3,
                                                  kPagePresent | kPageUser | kPageNoExecute) ||
        !AddressSpaceProtectBorrowedRangeExpected(a, kBorrowedVa, borrowed_frames, 3,
                                                  kPagePresent | kPageWritable | kPageUser | kPageNoExecute) ||
        !AddressSpaceLookupUserFutexPage(a, kBorrowedVa).is_borrowed ||
        !AddressSpaceLookupUserFutexPage(a, kBorrowedVa + 2 * kPageSize).is_borrowed)
    {
        PanicAs("self-test: borrowed-range protect lost the borrowed mark", kBorrowedVa);
    }
    const PhysAddr wrong_frames[3] = {borrowed_frames[1], borrowed_frames[0], borrowed_frames[2]};
    if (AddressSpaceUnmapBorrowedRangeExpected(a, kBorrowedVa, wrong_frames, 3))
    {
        PanicAs("self-test: borrowed-range unmap accepted mismatched frame vector", kBorrowedVa);
    }
    for (u64 page = 0; page < 3; ++page)
    {
        if (AddressSpaceProbePte(a, kBorrowedVa + page * kPageSize) != borrowed_frames[page])
        {
            PanicAs("self-test: failed borrowed unmap partially cleared transaction", page);
        }
    }
    if (!AddressSpaceUnmapBorrowedRangeExpected(a, kBorrowedVa, borrowed_frames, 3))
    {
        PanicAs("self-test: borrowed-range expected unmap failed", kBorrowedVa);
    }
    for (u64 page = 0; page < 3; ++page)
    {
        if (AddressSpaceProbePte(a, kBorrowedVa + page * kPageSize) != kNullFrame)
        {
            PanicAs("self-test: borrowed-range PTE survived unmap", page);
        }
        FreeFrame(borrowed_frames[page]);
    }

    // Deliberately NOT flipping CR3 here. kernel_main runs on the
    // boot stack (.bss.boot — low-half VA, reachable only via
    // PML4[0] of the boot PML4). New ASes copy ONLY the kernel
    // half (PML4[256..511]), so switching CR3 to a freshly-made
    // AS while on the boot stack would triple-fault on the next
    // stack access. The switch mechanics are instead proven by
    // ring3_smoke (two tasks in two ASes run to completion on
    // KMalloc'd kernel stacks, which ARE in the higher-half
    // direct map and thus reachable after CR3 flip).
    //
    // If a worker-thread-hosted flavour of this self-test is ever
    // wanted, spawn it via sched::SchedCreate after scheduler
    // bring-up — the worker's kernel stack is in kernel-half, so
    // the CR3 flip is safe from that context.

    // Wave 13 lifetime contracts: exclusive pre-publication check, O(1)
    // transaction-safe indexed region copy, atomic exact-frame unmap, and
    // mutation-locked fork for sibling-quiesced MT fork().
    if (!AddressSpaceIsExclusivePrePublication(a))
    {
        PanicAs("self-test: fresh private AS did not report exclusive pre-publication", 0);
    }
    AddressSpaceRetain(a);
    if (AddressSpaceIsExclusivePrePublication(a))
    {
        AddressSpaceRelease(a);
        PanicAs("self-test: shared AS reported exclusive pre-publication", 0);
    }
    AddressSpaceRelease(a);

    {
        u8 copied_page[kPageSize]{};
        u64 copied_va = 0;
        if (AddressSpaceCopyUserRegionPageByIndex(a, 0, &copied_va, copied_page) != AddressSpaceRegionCopyStatus::Ok ||
            copied_va != kTestVa || copied_page[37] != leased_probe[0] || copied_page[40] != leased_probe[3])
        {
            PanicAs("self-test: AddressSpaceCopyUserRegionPageByIndex failed for index 0", copied_va);
        }
        if (AddressSpaceCopyUserRegionPageByIndex(a, 1, &copied_va, copied_page) !=
                AddressSpaceRegionCopyStatus::EndOfTable ||
            AddressSpaceCopyUserRegionPageByIndex(nullptr, 0, &copied_va, copied_page) !=
                AddressSpaceRegionCopyStatus::InvalidArgument)
        {
            PanicAs("self-test: AddressSpaceCopyUserRegionPageByIndex boundary check failed", copied_va);
        }
    }

    {
        constexpr u64 kExactUnmapVa = 0x0000000058000000ULL;
        auto exact_frame_r = AllocateFrame();
        if (!exact_frame_r)
        {
            PanicAs("self-test: AllocateFrame failed for exact-frame unmap check", kExactUnmapVa);
        }
        const PhysAddr exact_frame = exact_frame_r.value();
        if (!AddressSpaceMapUserPage(a, kExactUnmapVa, exact_frame,
                                     kPagePresent | kPageWritable | kPageUser | kPageNoExecute))
        {
            FreeFrame(exact_frame);
            PanicAs("self-test: MapUserPage failed for exact-frame unmap check", kExactUnmapVa);
        }
        if (AddressSpaceUnmapUserPageIfFrame(a, kExactUnmapVa, kNullFrame) ||
            AddressSpaceUnmapUserPageIfFrame(a, kExactUnmapVa, exact_frame + kPageSize) ||
            AddressSpaceProbePte(a, kExactUnmapVa) != exact_frame ||
            !AddressSpaceUnmapUserPageIfFrame(a, kExactUnmapVa, exact_frame) ||
            AddressSpaceProbePte(a, kExactUnmapVa) != kNullFrame ||
            AddressSpaceUnmapUserPageIfFrame(a, kExactUnmapVa, exact_frame))
        {
            PanicAs("self-test: AddressSpaceUnmapUserPageIfFrame contract failed", kExactUnmapVa);
        }
    }

    {
        sched::MutexLock(&a->mutation_lock);
        auto locked_fork_r = AddressSpaceForkMutationLocked(a);
        sched::MutexUnlock(&a->mutation_lock);
        if (!locked_fork_r)
        {
            PanicAs("self-test: AddressSpaceForkMutationLocked failed", kTestVa);
        }
        AddressSpace* locked_fork = locked_fork_r.value();
        if ((AddressSpaceProbePteRaw(locked_fork, kTestVa) & kPageUserEverWritable) == 0)
        {
            AddressSpaceRelease(locked_fork);
            PanicAs("self-test: AddressSpaceForkMutationLocked lost sticky W^X bit", kTestVa);
        }
        AddressSpaceRelease(locked_fork);
    }

    // Copy-on-write fork: parent and child share the frame read-only with
    // kPageUserCow; the child's first write copies, after which the parent
    // is the sole owner again and its write reuses the frame in place.
    {
        constexpr u64 kCowVa = kTestVa + 16 * kPageSize;
        auto cow_frame_r = AllocateFrame();
        if (!cow_frame_r)
        {
            PanicAs("self-test: AllocateFrame failed for COW check", kCowVa);
        }
        const PhysAddr cow_frame = cow_frame_r.value();
        const u8 original[4] = {0x11, 0x22, 0x33, 0x44};
        const u8 child_bytes[4] = {0xC1, 0xC2, 0xC3, 0xC4};
        const u8 parent_bytes[4] = {0xA1, 0xA2, 0xA3, 0xA4};
        if (!AddressSpaceMapUserPage(a, kCowVa, cow_frame, kPagePresent | kPageWritable | kPageUser | kPageNoExecute))
        {
            FreeFrame(cow_frame);
            PanicAs("self-test: COW map refused", kCowVa);
        }
        if (!AddressSpaceWriteUserMemory(a, kCowVa, original, sizeof(original)))
        {
            PanicAs("self-test: COW seed write failed", kCowVa);
        }
        auto cow_fork_r = AddressSpaceFork(a);
        if (!cow_fork_r)
        {
            PanicAs("self-test: AddressSpaceFork failed during COW check", kCowVa);
        }
        AddressSpace* cow_child = cow_fork_r.value();
        const u64 parent_pte = AddressSpaceProbePteRaw(a, kCowVa);
        const u64 child_pte = AddressSpaceProbePteRaw(cow_child, kCowVa);
        if ((parent_pte & (kPageWritable | kPageUserCow)) != kPageUserCow ||
            (child_pte & (kPageWritable | kPageUserCow)) != kPageUserCow || (parent_pte & kAddrMask) != cow_frame ||
            (child_pte & kAddrMask) != cow_frame || PageRefSharers(cow_frame) != 1)
        {
            PanicAs("self-test: fork did not share the frame copy-on-write", parent_pte);
        }
        u8 readback[4] = {};
        const auto same4 = [](const u8* x, const u8* y)
        { return x[0] == y[0] && x[1] == y[1] && x[2] == y[2] && x[3] == y[3]; };
        if (!AddressSpaceWriteUserMemory(cow_child, kCowVa, child_bytes, sizeof(child_bytes)) ||
            (AddressSpaceProbePteRaw(cow_child, kCowVa) & kAddrMask) == cow_frame ||
            (AddressSpaceProbePteRaw(cow_child, kCowVa) & kPageWritable) == 0 || PageRefSharers(cow_frame) != 0 ||
            !AddressSpaceReadUserMemory(a, kCowVa, readback, sizeof(readback)) || !same4(readback, original))
        {
            PanicAs("self-test: COW child write leaked into the parent", kCowVa);
        }
        if (!AddressSpaceWriteUserMemory(a, kCowVa, parent_bytes, sizeof(parent_bytes)) ||
            (AddressSpaceProbePteRaw(a, kCowVa) & kAddrMask) != cow_frame ||
            (AddressSpaceProbePteRaw(a, kCowVa) & (kPageWritable | kPageUserCow)) != kPageWritable ||
            !AddressSpaceReadUserMemory(cow_child, kCowVa, readback, sizeof(readback)) || !same4(readback, child_bytes))
        {
            PanicAs("self-test: COW sole-owner reuse failed", kCowVa);
        }
        AddressSpaceRelease(cow_child);
        if (AddressSpaceUnmapOwnedRange(a, kCowVa, kCowVa + kPageSize, nullptr) != 1)
        {
            PanicAs("self-test: COW page unmap failed", kCowVa);
        }
        arch::SerialWrite("[mm/as] COW fork self-test OK\n");
    }

    // User VA ceiling (mm/uaccess_bounds.h): the last canonical page is never
    // mappable, so no user instruction can end at 2^47 and hand iretq a
    // non-canonical return RIP. The mapping chokepoint refuses it without
    // panicking, and the page just below it stays mappable.
    {
        auto ceiling_r = AllocateFrame();
        if (!ceiling_r)
        {
            PanicAs("self-test: AllocateFrame failed for user-VA ceiling check", kUserVaLastPage);
        }
        const PhysAddr ceiling_frame = ceiling_r.value();
        if (AddressSpaceMapUserPage(a, kUserVaTopExclusive, ceiling_frame, kPagePresent | kPageUser))
        {
            PanicAs("self-test: reserved top user page was mappable", kUserVaTopExclusive);
        }
        if ((AddressSpaceProbePteRaw(a, kUserVaTopExclusive) & kPagePresent) != 0)
        {
            PanicAs("self-test: refused top-page map left a present PTE", kUserVaTopExclusive);
        }
        if (!AddressSpaceMapUserPage(a, kUserVaLastPage, ceiling_frame, kPagePresent | kPageUser | kPageNoExecute))
        {
            FreeFrame(ceiling_frame);
            PanicAs("self-test: last user page below the ceiling was refused", kUserVaLastPage);
        }
        if (!AddressSpaceUnmapUserPage(a, kUserVaLastPage))
        {
            PanicAs("self-test: last user page unmap failed", kUserVaLastPage);
        }
        arch::SerialWrite("[mm/as] user-va-ceiling self-test OK\n");
    }

    // Supervisor-only no-access leaf (Win32 PAGE_NOACCESS / armed
    // PAGE_GUARD). The owned frame stays Present so the ledger, unmap and
    // teardown paths are unchanged, kPageUser is clear so ring 3 faults on
    // every access, and the kernel's user-copy path refuses the page.
    {
        constexpr u64 kNoAccessVa = 0x0000000059000000ULL;
        constexpr u64 kRwNx = kPagePresent | kPageUser | kPageWritable | kPageNoExecute;
        auto na_r = AllocateFrame();
        if (!na_r)
        {
            PanicAs("self-test: AllocateFrame failed for no-access leaf", kNoAccessVa);
        }
        const PhysAddr na_frame = na_r.value();
        if (!AddressSpaceMapUserPage(a, kNoAccessVa, na_frame, kRwNx))
        {
            FreeFrame(na_frame);
            PanicAs("self-test: no-access leaf map failed", kNoAccessVa);
        }
        const u8 na_seed[4] = {0x4E, 0x41, 0x43, 0x43};
        u8 na_probe[4] = {};
        if (!AddressSpaceWriteUserMemory(a, kNoAccessVa, na_seed, sizeof(na_seed)) ||
            !AddressSpaceProtectUserPageNoAccess(a, kNoAccessVa))
        {
            PanicAs("self-test: no-access protect refused an owned RW page", kNoAccessVa);
        }
        const u64 na_pte = AddressSpaceProbePteRaw(a, kNoAccessVa);
        if ((na_pte & kPagePresent) == 0 || (na_pte & (kPageUser | kPageWritable)) != 0 ||
            (na_pte & kPageNoExecute) == 0 || (na_pte & kAddrMask) != na_frame || (na_pte & kPageUserEverWritable) == 0)
        {
            PanicAs("self-test: no-access leaf has the wrong shape", na_pte);
        }
        if (AddressSpaceReadUserMemory(a, kNoAccessVa, na_probe, sizeof(na_probe)))
        {
            PanicAs("self-test: kernel user-copy read a no-access leaf", kNoAccessVa);
        }
        if (!AddressSpaceProtectUserPage(a, kNoAccessVa, kRwNx) ||
            (AddressSpaceProbePteRaw(a, kNoAccessVa) & kPageUser) == 0 ||
            !AddressSpaceReadUserMemory(a, kNoAccessVa, na_probe, sizeof(na_probe)))
        {
            PanicAs("self-test: no-access leaf did not restore to RW", kNoAccessVa);
        }
        for (u32 i = 0; i < sizeof(na_seed); ++i)
        {
            if (na_probe[i] != na_seed[i])
            {
                PanicAs("self-test: no-access round trip lost the page data", i);
            }
        }
        if (!AddressSpaceProtectUserPageNoAccess(a, kNoAccessVa) || !AddressSpaceUnmapUserPage(a, kNoAccessVa) ||
            AddressSpaceProbePteRaw(a, kNoAccessVa) != 0)
        {
            PanicAs("self-test: no-access leaf unmap failed", kNoAccessVa);
        }
        if (AddressSpaceProtectUserPageNoAccess(a, kNoAccessVa))
        {
            PanicAs("self-test: no-access protect accepted an unmapped page", kNoAccessVa);
        }
        arch::SerialWrite("[mm/as] no-access leaf self-test OK\n");
    }

    AddressSpaceRelease(a);
    AddressSpaceRelease(b);
    KernelPageChargeSelfTest();

    arch::SerialWrite("[mm/as] isolation self-test OK\n");
}

// ---------------------------------------------------------------------------
// TLB shootdown. See address_space.h for the contract.
//
// The caller is migration-pinned while the exact sparse active/ready peer
// set is snapshotted. Every target executes the invalidation through the
// confirmed IPI-call mailbox path; a slow peer is waited out, never treated
// as permission to reclaim. Not-yet-ready APs are excluded because their
// monotonic shootdown-domain join performs a full TLB flush before publish.
// ---------------------------------------------------------------------------

void TlbShootdownAddr(AddressSpace* as, u64 virt)
{
    const u64 start = virt & ~(kPageSize - 1);
    if (start > ~u64{0} - kPageSize)
    {
        PanicAs("TlbShootdownAddr range overflow", virt);
    }
    ConfirmedUserTlbShootdown(as, start, start + kPageSize);
}

void TlbShootdownRange(AddressSpace* as, u64 virt, u64 len)
{
    if (len == 0)
    {
        return;
    }
    if (virt > ~u64{0} - len)
    {
        PanicAs("TlbShootdownRange input overflow", virt);
    }
    const u64 raw_end = virt + len;
    if (raw_end > ~u64{0} - (kPageSize - 1))
    {
        PanicAs("TlbShootdownRange alignment overflow", raw_end);
    }
    const u64 start = virt & ~(kPageSize - 1);
    const u64 end = (raw_end + kPageSize - 1) & ~(kPageSize - 1);
    ConfirmedUserTlbShootdown(as, start, end);
}

} // namespace duetos::mm
