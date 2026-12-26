/*
 * DuetOS — 4-level x86_64 paging: implementation.
 *
 * Companion to paging.h — see there for the managed page-table
 * API (`MapKernelPage`, `MapUserPage`, `Unmap`, `WalkResolve`)
 * and the page-flag bitmask (kPagePresent, kPageWritable, ...).
 *
 * WHAT
 *   Provides the read/write API for the kernel's PML4 trees:
 *   walking, mapping, and unmapping virtual->physical
 *   translations at 4 KiB granularity. Operates over the
 *   in-kernel direct map of physical memory installed by
 *   boot.S, so a PT entry's frame address is also dereferenced
 *   directly (no recursive-mapping trickery). Kernel-range reclamation uses
 *   the per-CPU IPI-call mailboxes as a confirmed remote invalidation barrier.
 *
 * HOW
 *   `WalkOrCreate` is the central helper: given a (PML4, va,
 *   create_missing), it descends 4 levels, allocating a fresh
 *   frame for each missing intermediate table when
 *   `create_missing=true`. Map/unmap call it then write the
 *   leaf PTE. UnmapPage invalidates the caller's TLB; owners that reclaim
 *   kernel backing frames additionally call KernelTlbReclaimBarrier before
 *   releasing those frames.
 *
 *   Bit semantics centralised in `EncodePte` so kPage* flags
 *   compose into the right PTE layout (NX bit moves between
 *   levels' high bit, user/writable inherited per level, etc.).
 *
 * WHY THIS FILE IS LARGE
 *   Four levels × (map / unmap / walk / dump) entry points,
 *   plus the kernel-half / user-half split, plus the W^X
 *   gating + KASLR-aware mapping helpers. Every path is short;
 *   they accumulate.
 */

#include "mm/paging.h"

#include "mm/address_space.h"
#include "mm/cow.h"
#include "mm/frame_allocator.h"
#include "mm/mmio_map_cache.h"
#include "mm/page.h"
#include "mm/user_pte_walk.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cet.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "cpu/critical.h"
#include "cpu/ipi_call.h"
#include "cpu/percpu.h"
#include "diag/diag_decode.h"
#include "log/klog.h"
#include "core/panic.h"
#include "proc/process.h"
#include "security/me_psp_guard.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#include "util/saturating.h"

namespace duetos::mm
{

namespace
{

using arch::ReadCr3;
using arch::SerialWrite;
using arch::SerialWriteHex;

// Each page table is 512 entries of 8 bytes = 4 KiB.
constexpr u64 kEntriesPerTable = 512;
constexpr u64 kPageMask = kPageSize - 1;
constexpr u64 kAddrMask = 0x000FFFFFFFFFF000ULL; // bits 12..51 = phys frame

constinit u64* g_pml4 = nullptr; // virtual pointer to the active PML4
constinit u64 g_mmio_cursor = 0; // bump-allocator offset within MMIO arena
// Serialises all kernel-half page-table walks/mutations (`g_pml4`, intermediate
// `AllocateTable()` installs, leaf PTE writes, PS-page splits, and `g_mmio_cursor`).
// Without this lock, concurrent SMP `AllocateKernelStack` calls crossing a
// 2 MiB PD boundary race on `pd[i2]` creation and silently clobber each other's PT.
constinit sync::SpinLock g_paging_lock{
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassPaging};
// Page-table mutation counters — saturating per class BB. Reported
// via inspect/health, not used for arithmetic that depends on wrap.
constinit util::SatU64 g_tables_allocated = 0;
constinit util::SatU64 g_mappings_installed = 0;
constinit util::SatU64 g_mappings_removed = 0;

[[noreturn]] void PanicPaging(const char* message, u64 value)
{
    core::PanicWithValue("mm/paging", message, value);
}

inline u64 IndexPml4(uptr v)
{
    return (v >> 39) & 0x1FF;
}
inline u64 IndexPdpt(uptr v)
{
    return (v >> 30) & 0x1FF;
}
inline u64 IndexPd(uptr v)
{
    return (v >> 21) & 0x1FF;
}
inline u64 IndexPt(uptr v)
{
    return (v >> 12) & 0x1FF;
}

inline void Invlpg(uptr v)
{
    asm volatile("invlpg (%0)" : : "r"(v) : "memory");
}

struct KernelTlbRange
{
    uptr start;
    uptr end;
};

// IPI-call callback. Runs on the target CPU with IF=0 and performs no
// allocation, logging, or locking. The request lives on the caller's stack;
// IpiCallOne(wait=true) keeps it alive until this callback has returned.
void InvalidateKernelTlbRange(void* opaque)
{
    const auto* range = static_cast<const KernelTlbRange*>(opaque);
    for (uptr virt = range->start; virt < range->end; virt += kPageSize)
    {
        Invlpg(virt);
    }
}

inline u64 ReadMsr(u32 msr)
{
    u32 lo, hi;
    asm volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return (static_cast<u64>(hi) << 32) | lo;
}

inline void WriteMsr(u32 msr, u64 value)
{
    const u32 lo = static_cast<u32>(value & 0xFFFFFFFF);
    const u32 hi = static_cast<u32>(value >> 32);
    asm volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));
}

// CPUID.7.0 feature bits consulted by the SMEP / SMAP / CET gates below.
// Bit positions per Intel SDM Vol. 2A "CPUID — CPU Identification".
constexpr u32 kCpuidLeaf7Ebx_Smep = 1U << 7;
constexpr u32 kCpuidLeaf7Ecx_Umip = 1U << 2;
constexpr u32 kCpuidLeaf7Ebx_Smap = 1U << 20;
#if defined(DUETOS_KERNEL_HAS_ENDBR)
constexpr u32 kCpuidLeaf7Edx_CetIbt = 1U << 20; // Indirect Branch Tracking
#endif

// CR4 enable bits for the kernel-protection features.
constexpr u64 kCr4_Umip = 1ULL << 11;
constexpr u64 kCr4_Smep = 1ULL << 20;
constexpr u64 kCr4_Smap = 1ULL << 21;
#if defined(DUETOS_KERNEL_HAS_ENDBR)
constexpr u64 kCr4_Cet = 1ULL << 23;

// CET MSRs.
constexpr u32 kIa32_S_Cet = 0x6A2;         // supervisor-mode CET config
constexpr u64 kCetMsr_EndbrEn = 1ULL << 2; // enable IBT (endbr64 enforcement)
#endif

inline void ReadCpuidLeaf7_0(u32& ebx_out, u32& ecx_out, u32& edx_out)
{
    u32 max_leaf = 0, cpuid_ebx = 0, cpuid_ecx = 0, cpuid_edx = 0;
    asm volatile("cpuid" : "=a"(max_leaf), "=b"(cpuid_ebx), "=c"(cpuid_ecx), "=d"(cpuid_edx) : "a"(0u), "c"(0u));
    if (max_leaf < 7)
    {
        ebx_out = 0;
        ecx_out = 0;
        edx_out = 0;
        return;
    }
    u32 eax = 7, ebx = 0, ecx = 0, edx = 0;
    asm volatile("cpuid" : "+a"(eax), "+c"(ecx), "=b"(ebx), "=d"(edx));
    ebx_out = ebx;
    ecx_out = ecx;
    edx_out = edx;
}

inline u64 ReadCr4()
{
    u64 v;
    asm volatile("mov %%cr4, %0" : "=r"(v));
    return v;
}

inline void WriteCr4(u64 v)
{
    asm volatile("mov %0, %%cr4" : : "r"(v) : "memory");
}

} // namespace

// SMAP-availability flag. Defined here, but lives outside the
// anonymous namespace because user_copy.S references it by
// unmangled name to gate STAC/CLAC at runtime. SMAP was added
// in Intel Broadwell / AMD Zen+; on older CPUs (qemu64, generic
// pre-Haswell models) STAC/CLAC are #UD. The asm checks this
// flag and skips the instructions when SMAP isn't on.
extern "C" volatile bool g_smap_enabled = false;

namespace
{

// Flip on SMEP (bit 20) and SMAP (bit 21) in CR4 if CPUID reports them.
// SMEP: kernel-mode code fetch from a user page #PFs — kills an entire
// class of "spray user shellcode, pivot to it via a ret-to-user bug"
// exploits. SMAP: kernel-mode data access to a user page #PFs UNLESS
// AC (RFLAGS.AC) is set via the stac instruction — forces every
// kernel→user touch to go through an explicit, auditable helper. The
// cost is ~nothing (both are 1-cycle CR4 flips + whatever stac/clac
// the copy helpers add). Both are present on any Intel CPU from
// Broadwell (2014) and any AMD CPU from Zen+ onwards; on older
// hardware we just stay in the pre-protection posture.
//
// `emit_log` gates the [mm] CR4 protection bits summary — BSP emits
// it once during paging init; APs would otherwise N-spam it during
// bring-up. Per-CPU CR4 writes still happen unconditionally.
void EnableKernelProtectionBitsImpl(bool emit_log)
{
    u32 leaf7_ebx = 0;
    u32 leaf7_ecx = 0;
    u32 leaf7_edx = 0;
    ReadCpuidLeaf7_0(leaf7_ebx, leaf7_ecx, leaf7_edx);

    // CR0.WP (bit 16) — Write Protect. With WP=0 (default), ring-0
    // stores bypass the page-table W bit: the kernel can overwrite
    // any page regardless of its RO flag. That defeats the prior
    // kernel-image W^X — a buggy kernel pointer could silently
    // scribble .text. Setting WP=1 enforces W against ring 0 too,
    // so any write to a RO page #PFs whether the writer is user or
    // kernel. The existing W^X bundles (kKernelData, kKernelMmio,
    // kKernelCode) + ProtectKernelImage all respect this; this
    // flip closes the ring-0 escape hatch.
    u64 cr0 = arch::ReadCr0();
    constexpr u64 kCr0_Wp = 1ULL << 16;
    if ((cr0 & kCr0_Wp) == 0)
    {
        arch::WriteCr0(cr0 | kCr0_Wp);
    }

    u64 cr4 = ReadCr4();
    const u64 before = cr4;
    bool cet_ibt_on = false;

    if ((leaf7_ebx & kCpuidLeaf7Ebx_Smep) != 0)
    {
        cr4 |= kCr4_Smep;
    }
    if ((leaf7_ebx & kCpuidLeaf7Ebx_Smap) != 0)
    {
        cr4 |= kCr4_Smap;
        g_smap_enabled = true;
    }
    if ((leaf7_ecx & kCpuidLeaf7Ecx_Umip) != 0)
    {
        cr4 |= kCr4_Umip;
    }

    // CET / IBT — the hardware side of Control-Flow Integrity.
    // CET-IBT couples a hardware *enforcement* to a compile-time
    // *invariant*: every indirect-branch target must begin with
    // `endbr64`. The compiler emits those prologues only when built
    // with `-fcf-protection=branch` (gated by DUETOS_KERNEL_HAS_ENDBR
    // — see cmake/toolchains/x86_64-kernel.cmake). If we set
    // IA32_S_CET.ENDBR_EN + CR4.CET while the kernel was built
    // WITHOUT that flag (current default — KVM emulator bug), the
    // next indirect call inside the kernel raises #CP (vector 21)
    // and triple-faults the box on real CET-IBT silicon (Tiger
    // Lake+, Zen 3+). So the enable must be gated on BOTH the
    // hardware advertising CET-IBT AND the build emitting endbr
    // prologues. Today QEMU+KVM hides CET-IBT in CPUID so the
    // unguarded form happened to work in test; this fix prevents
    // the latent crash when the kernel is booted on real silicon.
    //
    // IBT only, for now. Shadow stacks (CET_SS) need per-task
    // SHSTK allocation + context-switch plumbing; separate slice.
    // Also require the ring-0 entry landing-pad audit to pass so
    // flipping DUETOS_KERNEL_HAS_ENDBR can never bypass it.
#if defined(DUETOS_KERNEL_HAS_ENDBR)
    if ((leaf7_edx & kCpuidLeaf7Edx_CetIbt) != 0 && arch::CetAuditKernelEntryLandingPads().missing == 0)
    {
        const u64 s_cet = ReadMsr(kIa32_S_Cet);
        WriteMsr(kIa32_S_Cet, s_cet | kCetMsr_EndbrEn);
        cr4 |= kCr4_Cet;
        cet_ibt_on = true;
    }
#else
    (void)leaf7_edx;
    // Kernel built with -fcf-protection=none — leave CET-IBT off.
    // Re-derives the same `IBT supported but compile-time prologues
    // absent` posture as the original probe in arch/x86_64/cet.cpp,
    // and keeps the cet_ibt_on=false branch in the log message
    // accurate.
#endif

    if (cr4 != before)
    {
        WriteCr4(cr4);
    }

    if (emit_log)
    {
        // Wrap in SerialLineGuard so a concurrent AP klog / stress
        // line can't slice the multi-write summary at the per-call
        // lock boundary (same interleave shape boot_observe.cpp's
        // `[boot] phase=` lines exhibited 2026-05-22 under SMP=8).
        arch::SerialLineGuard guard;
        SerialWrite("[mm] CR4 protection bits: SMEP=");
        SerialWrite((cr4 & kCr4_Smep) ? "on" : "off");
        SerialWrite(" SMAP=");
        SerialWrite((cr4 & kCr4_Smap) ? "on" : "off");
        SerialWrite(" UMIP=");
        SerialWrite((cr4 & kCr4_Umip) ? "on" : "off");
        SerialWrite(" CET/IBT=");
        SerialWrite(cet_ibt_on ? "on" : "off");
        SerialWrite(" CR0.WP=");
        SerialWrite((arch::ReadCr0() & kCr0_Wp) ? "on" : "off");
        SerialWrite("\n");
    }
}

// Anon-namespace wrapper preserved for PagingInit's existing call.
void EnableKernelProtectionBits()
{
    EnableKernelProtectionBitsImpl(/*emit_log=*/true);
}

// Allocate a fresh page-table frame, zero it via the direct map, and return
// a virtual pointer into that frame. The physical address is recoverable
// from the entry stored by callers.
u64* AllocateTable()
{
    auto frame_r = AllocateFrame();
    if (!frame_r)
    {
        PanicPaging("AllocateFrame returned null while building page tables", 0);
    }
    const PhysAddr frame = frame_r.value();
    auto* table = static_cast<u64*>(PhysToVirt(frame));
    for (u64 i = 0; i < kEntriesPerTable; ++i)
    {
        table[i] = 0;
    }
    ++g_tables_allocated;
    // Register the frame as a live kernel page table so a stray
    // FreeFrame on this physical address panics instead of silently
    // poisoning the PT and un-mapping every 4 KiB it covers. v0
    // never frees kernel PTs once installed; if a future tear-down
    // path adds a legitimate FreeFrame on one of these, it must
    // unregister first via a paired primitive (not present today).
    FrameAllocatorRegisterKernelPt(frame);
    return table;
}

// Walk to (or create) the PT for `virt` inside the page-table tree
// rooted at `pml4`, returning a pointer to the PTE slot. `create`
// controls whether missing intermediate tables are allocated or
// treated as "no mapping" (returns nullptr).
//
// The pml4 argument is what makes per-process address spaces possible:
// the kernel can install a user mapping into AS X's tables while a
// task on AS Y is the active one — no CR3 flip required to populate.
// The kernel-half mappings inside `pml4` must alias the boot PML4's
// kernel-half entries (AddressSpaceCreate enforces this by copying
// indices 256..511 verbatim).
u64* WalkToPte(u64* pml4, uptr virt, bool create)
{
    const u64 i4 = IndexPml4(virt);
    const u64 i3 = IndexPdpt(virt);
    const u64 i2 = IndexPd(virt);
    const u64 i1 = IndexPt(virt);

    u64& pml4_entry = pml4[i4];
    if ((pml4_entry & kPagePresent) == 0)
    {
        if (!create)
            return nullptr;
        u64* new_pdpt = AllocateTable();
        const PhysAddr phys = VirtToPhys(new_pdpt);
        pml4_entry = phys | kPagePresent | kPageWritable;
    }
    auto* pdpt = static_cast<u64*>(PhysToVirt(pml4_entry & kAddrMask));

    u64& pdpt_entry = pdpt[i3];
    if ((pdpt_entry & kPagePresent) == 0)
    {
        if (!create)
            return nullptr;
        u64* new_pd = AllocateTable();
        const PhysAddr phys = VirtToPhys(new_pd);
        pdpt_entry = phys | kPagePresent | kPageWritable;
    }
    if (pdpt_entry & kPageHugeOrPat)
    {
        // 1 GiB PS page covers this address; can't split in v0.
        PanicPaging("WalkToPte hit a 1 GiB PS page", virt);
    }
    auto* pd = static_cast<u64*>(PhysToVirt(pdpt_entry & kAddrMask));

    u64& pd_entry = pd[i2];
    if ((pd_entry & kPagePresent) == 0)
    {
        if (!create)
            return nullptr;
        u64* new_pt = AllocateTable();
        const PhysAddr phys = VirtToPhys(new_pt);
        pd_entry = phys | kPagePresent | kPageWritable;
    }
    if (pd_entry & kPageHugeOrPat)
    {
        // 2 MiB PS page covers this address — boot direct map. Splitting
        // it would require new PT pages and a memmove of the existing 2
        // MiB worth of mappings. v0: callers must stay out of [0..1 GiB].
        PanicPaging("WalkToPte hit a 2 MiB PS page (direct map?)", virt);
    }
    auto* pt = static_cast<u64*>(PhysToVirt(pd_entry & kAddrMask));

    return &pt[i1];
}

} // namespace

void EnableKernelProtectionBitsForThisCpu(bool emit_log)
{
    EnableKernelProtectionBitsImpl(emit_log);
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
void PagingInit()
{
    KLOG_TRACE_SCOPE("mm/paging", "PagingInit");
    const u64 cr3 = ReadCr3();
    const PhysAddr pml4_phys = cr3 & kAddrMask;
    g_pml4 = static_cast<u64*>(PhysToVirt(pml4_phys));

    // Enable EFER.NXE so PageNoExecute mappings are honoured. Without this
    // bit, setting bit 63 in any PTE causes a #GP. Gated on CPUID
    // 0x80000001 EDX bit 20 (NX/XD) — every x86_64 CPU since K8/Yonah
    // advertises NX, but the CpuMinimumFeatureGate has already
    // hard-stopped the kernel if it doesn't; the gate here is
    // defence-in-depth so a future code path that calls PagingInit
    // outside the normal boot sequence cannot accidentally #GP.
    //
    // Also enable EFER.SCE (bit 0) so the `syscall` instruction is
    // legal from ring 3. Without it, the Linux-ABI entry at
    // MSR_LSTAR is never reached — the CPU raises #UD on the
    // syscall opcode. MSR_LSTAR itself gets programmed separately
    // by linux::SyscallInit once per-CPU data is up. The SYSCALL/
    // SYSRET feature was added in long mode and is implicit in
    // CPUID 0x80000001 EDX bit 11 (SYSCALL) — gated together with
    // NX so a missing extended-leaf doesn't leave EFER half-
    // programmed.
    constexpr u32 kEferMsr = 0xC0000080;
    constexpr u64 kEferNxeBit = 1ULL << 11;
    constexpr u64 kEferSceBit = 1ULL << 0;
    const u64 efer = ReadMsr(kEferMsr);
    u64 efer_want = efer;
    if (arch::CpuHas(arch::kCpuFeatNx))
    {
        efer_want |= kEferNxeBit;
    }
    else
    {
        // Belt-and-braces: the minimum-feature gate refuses to boot
        // a CPU without NX, so this branch is unreachable in
        // practice. If it's ever taken, surface it as a WARN so the
        // operator knows NX-marked mappings are silently ignored on
        // this machine.
        arch::SerialWrite("[mm/paging] WARN: NX not advertised by CPUID; EFER.NXE left clear\n");
    }
    efer_want |= kEferSceBit;
    if (efer != efer_want)
    {
        WriteMsr(kEferMsr, efer_want);
    }

    g_mmio_cursor = 0;
    g_tables_allocated = 0;
    g_mappings_installed = 0;
    g_mappings_removed = 0;

    EnableKernelProtectionBits();

    SerialWrite("[mm] paging adopted boot PML4: cr3_phys=");
    SerialWriteHex(pml4_phys);
    SerialWrite(" pml4_virt=");
    SerialWriteHex(reinterpret_cast<u64>(g_pml4));
    SerialWrite("\n");
}

void PagingMapHighMemory()
{
    KLOG_TRACE_SCOPE("mm/paging", "PagingMapHighMemory");
    const HighMapRuns& runs = FrameAllocatorHighRam();
    if (runs.count == 0)
    {
        SerialWrite("[mm] high map: no RAM above 1 GiB\n");
        return;
    }
    // Address spaces copy the kernel half of the boot PML4 when they are made.
    if (AddressSpaceCreatedTotal() != 0)
    {
        PanicPaging("high map built after an address space exists", AddressSpaceCreatedTotal());
    }
    const bool gib_pages = arch::CpuHas(arch::kCpuFeatPdpe1Gb);
    HighMapLeaves leaves[HighMapRuns::kMax] = {};
    {
        sync::SpinLockGuard guard(g_paging_lock);
        // AllocateTable panics when memory is out, so the build cannot fail.
        (void)HighMapBuild(
            g_pml4, runs, gib_pages, []() { return VirtToPhys(AllocateTable()); },
            [](u64 phys) { return static_cast<u64*>(PhysToVirt(phys)); }, leaves);
    }
    PublishHighPhysMap(runs);
    FrameAllocatorEnableHighMemory();
    if (runs.left_out != 0)
    {
        KLOG_WARN_V("mm/paging", "RAM above 1 GiB in too many pieces; bytes not used", runs.left_out);
    }
    for (u32 i = 0; i < runs.count; ++i)
    {
        SerialWrite("[mm] high map: phys ");
        SerialWriteHex(runs.run[i].base);
        SerialWrite(" .. ");
        SerialWriteHex(runs.run[i].end);
        SerialWrite(" pages-1g=");
        SerialWriteHex(leaves[i].gib);
        SerialWrite(" pages-2m=");
        SerialWriteHex(leaves[i].mib2);
        SerialWrite("\n");
    }
}

// ---------------------------------------------------------------------------
// User-pointer copy helpers
//
// Every kernel read/write through a user-supplied pointer goes through
// these. They:
//
//   1. Reject pointers outside the canonical low half (anything with the
//      top bits set belongs to kernel space — a syscall passing such a
//      pointer is either malicious or broken, either way the answer is
//      "no").
//   2. Reject len == 0 as success (no-op copy) and any length that wraps
//      around or crosses the low/high-half boundary.
//   3. Gate the actual byte-by-byte copy with stac / clac when SMAP is
//      active, so the CPU's SMAP check lets through the user access only
//      inside this helper. A bug that tries to dereference user memory
//      anywhere else still #PFs.
//
// The assembly copy loops live in recoverable fault ranges. If a page
// disappears after the pre-walk or the caller races a mapping change,
// trap dispatch redirects the faulting RIP to the copy fixup path and
// the C++ helper returns false. Callers must still treat a failed copy
// as partial: bytes before the fault may already have moved.
// ---------------------------------------------------------------------------

bool IsUserAddressRange(u64 addr, u64 len)
{
    // 64-bit user memory ends at mm::kUserVaMax (0x00007FFF_FFFFEFFF: the last
    // canonical page is reserved, see uaccess_bounds.h); compat-mode
    // PE32 processes (user_is_pe32) are confined to the 32-bit range ending at
    // 0x00000000_FFFFFFFF so a 32-bit caller cannot supply a >4 GiB or
    // wrap-around pointer. Guarded with cpu::BspInstalled() because
    // PagingSelfTest/UserStringCopySelfTest runs before PerCpuInitBsp().
    const core::Process* proc = cpu::BspInstalled() ? core::CurrentProcess() : nullptr;
    const bool is_pe32 = (proc != nullptr) && proc->user_is_pe32;
    return IsUserAddressRangeForMode(addr, len, is_pe32);
}

namespace
{

// Active PML4 = whatever CR3 currently points at. Used by the user-
// pointer validators so that a syscall coming out of process X reads
// X's tables, not some other process's. Reading CR3 once per syscall
// is cheap (a single instruction); caching it in per-CPU buys nothing
// because the syscall path already crossed at least one cacheline of
// per-CPU state on entry.
u64* ActivePml4()
{
    const u64 cr3 = arch::ReadCr3();
    return static_cast<u64*>(PhysToVirt(cr3 & kAddrMask));
}

// Kernel instance of the uwalk::UserRangeAccessible platform contract
// (mm/user_pte_walk.h). The prewalk reads the ACTIVE tables, so a syscall
// on behalf of process X validates against X's mappings, never another
// process's. It takes no lock: each page is walked inside one IRQ-masked
// window, which holds off the confirmed TLB shootdown that every
// page-table-frame free in address_space.cpp waits on (see the header for
// the full lifetime argument). Entries are read once each with a relaxed
// atomic load so a concurrent prune cannot be observed half-way.
struct ActiveUserTables
{
    static bool MaskIrqs()
    {
        constexpr u64 kRflagsIf = 1ULL << 9;
        const bool was_on = (arch::ReadRflags() & kRflagsIf) != 0;
        arch::Cli();
        return was_on;
    }

    static void RestoreIrqs(bool was_on)
    {
        if (was_on)
        {
            arch::Sti();
        }
    }

    static const u64* ActiveRoot() { return ActivePml4(); }

    static const u64* Table(u64 phys) { return static_cast<const u64*>(PhysToVirt(phys)); }

    static u64 LoadEntry(const u64* slot) { return __atomic_load_n(slot, __ATOMIC_RELAXED); }
};

// True only if every 4 KiB page covered by [addr, addr+len) is present
// with the user bit set (and, when `need_writable` is true, writable) in
// the active tables. The writable check lets CopyToUser fail a read-only
// destination cleanly instead of storing a prefix and faulting part-way;
// the asm copy's fault-fixup remains the safety net for a page that
// vanishes between this walk and the copy.
bool IsUserRangeAccessible(u64 addr, u64 len, bool need_writable)
{
    ActiveUserTables tables;
    return uwalk::UserRangeAccessible(tables, addr, len, need_writable);
}

} // namespace

// Defined in kernel/mm/user_copy.S. Both do the actual byte copy
// plus stac/clac around it. Their inner byte-mov instructions live
// inside [__copy_user_{from,to}_start, __copy_user_{from,to}_end)
// ranges that the trap dispatcher recognises as "recoverable": on
// a ring-0 #PF inside those ranges, TrapDispatch rewrites
// frame->rip to __copy_user_fault_fixup, which cleans up and
// returns 0 — the caller sees `false` without the kernel ever
// panicking.
//
// Return: non-zero on success (all bytes copied), zero on
// recovered fault (some prefix may have landed — partial copies
// aren't rolled back; the caller treats any failure as "don't
// trust any of the buffer").
extern "C" u64 _copy_user_from(void* kernel_dst, const void* user_src, u64 len);
extern "C" u64 _copy_user_to(void* user_dst, const void* kernel_src, u64 len);

bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    const u64 src_addr = reinterpret_cast<u64>(user_src);
    if (!IsUserAddressRange(src_addr, len))
    {
        return false;
    }
    // Pre-walk the PTEs to fail fast on obviously-bad pointers
    // (unmapped, supervisor-only). The asm helper's fault-fixup
    // is a SAFETY NET for the SMP / demand-paging case where a
    // page vanishes between pre-walk and copy; the pre-walk
    // itself keeps the common "bad ptr" path out of the fault
    // handler.
    if (!IsUserRangeAccessible(src_addr, len, /*need_writable=*/false))
    {
        return false;
    }
    if (len == 0)
    {
        return true;
    }
    return _copy_user_from(kernel_dst, user_src, len) != 0;
}

bool ProbeUserWriteRange(const void* user_dst, u64 len)
{
    const u64 dst_addr = reinterpret_cast<u64>(user_dst);
    return IsUserAddressRange(dst_addr, len) && IsUserRangeAccessible(dst_addr, len, /*need_writable=*/true);
}

namespace
{

template <typename CharT>
UserStringCopyResult CopyUserStringImpl(CharT* kernel_dst, u64 dst_cap, const void* user_src, bool truncate)
{
    if (dst_cap == 0 || kernel_dst == nullptr)
    {
        return {UserStringCopyStatus::BadArgument, 0};
    }

    // Keep the destination printable/inspectable for every failure
    // path where a destination exists, including null user pointers.
    for (u64 i = 0; i < dst_cap; ++i)
    {
        kernel_dst[i] = 0;
    }

    if (user_src == nullptr)
    {
        return {UserStringCopyStatus::BadArgument, 0};
    }

    const u64 base = reinterpret_cast<u64>(user_src);
    const u64 probe_count = truncate ? (dst_cap - 1) : dst_cap;
    for (u64 i = 0; i < probe_count; ++i)
    {
        const u64 offset = i * sizeof(CharT);
        if (sizeof(CharT) != 0 && offset / sizeof(CharT) != i)
        {
            return {UserStringCopyStatus::Fault, i};
        }
        if (base > (~0ULL - offset))
        {
            return {UserStringCopyStatus::Fault, i};
        }

        CharT c = 0;
        if (!CopyFromUser(&c, reinterpret_cast<const void*>(base + offset), sizeof(CharT)))
        {
            if (i < dst_cap)
            {
                kernel_dst[i] = 0;
            }
            return {UserStringCopyStatus::Fault, i};
        }

        kernel_dst[i] = c;
        if (c == 0)
        {
            return {UserStringCopyStatus::Ok, i};
        }
    }

    kernel_dst[dst_cap - 1] = 0;
    return {UserStringCopyStatus::NoTerminator, probe_count};
}

} // namespace

UserStringCopyResult CopyUserCString(char* kernel_dst, u64 dst_cap, const void* user_src)
{
    return CopyUserStringImpl(kernel_dst, dst_cap, user_src, /*truncate=*/false);
}

UserStringCopyResult CopyUserCStringTruncating(char* kernel_dst, u64 dst_cap, const void* user_src)
{
    return CopyUserStringImpl(kernel_dst, dst_cap, user_src, /*truncate=*/true);
}

UserStringCopyResult CopyUserString16(u16* kernel_dst, u64 dst_cap, const void* user_src)
{
    return CopyUserStringImpl(kernel_dst, dst_cap, user_src, /*truncate=*/false);
}

UserStringCopyResult CopyUserString16Truncating(u16* kernel_dst, u64 dst_cap, const void* user_src)
{
    return CopyUserStringImpl(kernel_dst, dst_cap, user_src, /*truncate=*/true);
}

namespace
{

void CheckUserStringResult(const char* label, UserStringCopyResult got, UserStringCopyStatus status, u64 length)
{
    if (got.status != status)
    {
        PanicPaging(label, static_cast<u64>(got.status));
    }
    if (got.length != length)
    {
        PanicPaging(label, got.length);
    }
}

void CheckChar(const char* label, char got, char want)
{
    if (got != want)
    {
        PanicPaging(label, static_cast<u64>(static_cast<u8>(got)));
    }
}

void CheckU16(const char* label, u16 got, u16 want)
{
    if (got != want)
    {
        PanicPaging(label, static_cast<u64>(got));
    }
}

void UserStringCopySelfTest()
{
    // Map one synthetic user page in the active boot address space and
    // fill it through a kernel MMIO alias. The second page is left
    // deliberately unmapped so the page-tail cases prove the string
    // helpers stop at NUL instead of bulk-copying the full cap.
    constexpr u64 kUserTestVa = 0x0000004000000000ULL;
    auto frame_r = AllocateFrame();
    if (!frame_r)
    {
        PanicPaging("user-string self-test: AllocateFrame returned null", 0);
    }
    const PhysAddr frame = frame_r.value();

    auto* alias = static_cast<volatile u8*>(MapMmio(frame, kPageSize));
    if (alias == nullptr)
    {
        PanicPaging("user-string self-test: MapMmio returned null", 0);
    }
    for (u64 i = 0; i < kPageSize; ++i)
    {
        alias[i] = 0;
    }

    alias[0] = 0;
    alias[16] = 'a';
    alias[17] = 'b';
    alias[18] = 'c';
    alias[19] = 0;
    alias[32] = 'x';
    alias[33] = 'y';
    alias[34] = 'z';
    alias[35] = 'w';
    alias[kPageSize - 2] = 'Z';
    alias[kPageSize - 1] = 0;

    MapPage(kUserTestVa, frame, kPagePresent | kPageWritable | kPageUser | kPageNoExecute);

    char buf[8];
    for (u64 i = 0; i < sizeof(buf); ++i)
    {
        buf[i] = static_cast<char>(0x7F);
    }
    CheckUserStringResult("user-string self-test: null source", CopyUserCString(buf, sizeof(buf), nullptr),
                          UserStringCopyStatus::BadArgument, 0);
    CheckChar("user-string self-test: null source clears", buf[0], 0);

    CheckUserStringResult("user-string self-test: empty",
                          CopyUserCString(buf, sizeof(buf), reinterpret_cast<const void*>(kUserTestVa)),
                          UserStringCopyStatus::Ok, 0);
    CheckChar("user-string self-test: empty terminator", buf[0], 0);

    CheckUserStringResult("user-string self-test: cap-minus-one",
                          CopyUserCString(buf, 4, reinterpret_cast<const void*>(kUserTestVa + 16)),
                          UserStringCopyStatus::Ok, 3);
    CheckChar("user-string self-test: cap-minus-one byte", buf[2], 'c');
    CheckChar("user-string self-test: cap-minus-one nul", buf[3], 0);

    CheckUserStringResult("user-string self-test: no terminator",
                          CopyUserCString(buf, 3, reinterpret_cast<const void*>(kUserTestVa + 16)),
                          UserStringCopyStatus::NoTerminator, 3);
    CheckChar("user-string self-test: no terminator clamps", buf[2], 0);

    CheckUserStringResult("user-string self-test: truncating",
                          CopyUserCStringTruncating(buf, 4, reinterpret_cast<const void*>(kUserTestVa + 32)),
                          UserStringCopyStatus::NoTerminator, 3);
    CheckChar("user-string self-test: truncating byte", buf[2], 'z');
    CheckChar("user-string self-test: truncating nul", buf[3], 0);

    CheckUserStringResult("user-string self-test: page tail",
                          CopyUserCString(buf, 4, reinterpret_cast<const void*>(kUserTestVa + kPageSize - 2)),
                          UserStringCopyStatus::Ok, 1);
    CheckChar("user-string self-test: page tail byte", buf[0], 'Z');
    CheckChar("user-string self-test: page tail nul", buf[1], 0);

    alias[kPageSize - 1] = 'Q';
    CheckUserStringResult("user-string self-test: fault before nul",
                          CopyUserCString(buf, 4, reinterpret_cast<const void*>(kUserTestVa + kPageSize - 1)),
                          UserStringCopyStatus::Fault, 1);

    alias[64] = 'A';
    alias[65] = 0;
    alias[66] = 0;
    alias[67] = 0;
    u16 wbuf[4];
    CheckUserStringResult("user-string self-test: utf16",
                          CopyUserString16(wbuf, 4, reinterpret_cast<const void*>(kUserTestVa + 64)),
                          UserStringCopyStatus::Ok, 1);
    CheckU16("user-string self-test: utf16 byte", wbuf[0], 'A');
    CheckU16("user-string self-test: utf16 nul", wbuf[1], 0);

    UnmapPage(kUserTestVa);
    UnmapMmio(const_cast<u8*>(alias), kPageSize);
    FreeFrame(frame);
}

} // namespace

static_assert(uwalk::kPteUserCow == kPageUserCow, "uwalk::kPteUserCow must match mm::kPageUserCow");

bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    const u64 dst_addr = reinterpret_cast<u64>(user_dst);
    if (!IsUserAddressRange(dst_addr, len))
    {
        return false;
    }
    // Writable check matters for destinations: without it, a copy into a
    // buffer whose tail crosses into a genuinely read-only user page would
    // store the leading bytes before faulting on the RO page. Untouched
    // post-fork CoW pages (kPageUserCow with W=0) are logically writable
    // (FL-mm-copytouser-cow): validate the whole range first, then break any
    // CoW pages before `_copy_user_to` runs so OOM or non-sleepable callers
    // fail cleanly with zero partial writes, while traps.cpp's extable
    // CoW-resolve path remains the safety net for a concurrent fork.
    ActiveUserTables tables;
    const auto resolve_cow = [](u64 page) -> bool
    {
        constexpr u64 kPfPresentWrite = (1ULL << 0) | (1ULL << 1);
        return UserPageFaultTryResolve(page, kPfPresentWrite) == UserFaultResult::Handled;
    };
    const bool ready = uwalk::UserRangePrepareWrite(tables, dst_addr, len, resolve_cow);
    if (!ready)
    {
        return false;
    }
    if (len == 0)
    {
        return true;
    }
    return _copy_user_to(user_dst, kernel_src, len) != 0;
}

namespace
{

void MapPageUnlocked(uptr virt, PhysAddr phys, u64 flags)
{
    if ((virt & kPageMask) != 0)
    {
        PanicPaging("MapPage: unaligned virtual address", virt);
    }
    if ((phys & kPageMask) != 0)
    {
        PanicPaging("MapPage: unaligned physical address", phys);
    }
    if (phys >= (1ULL << 52))
    {
        PanicPaging("MapPage: physical address > 52 bits", phys);
    }
    if ((flags & kPageWritable) != 0 && (flags & kPageNoExecute) == 0)
    {
        PanicPaging("MapPage: W^X violation (writable+exec kernel page)", flags);
    }

    u64* pte = WalkToPte(g_pml4, virt, /*create=*/true);
    if (*pte & kPagePresent)
    {
        PanicPaging("MapPage: virtual address already mapped", virt);
    }

    *pte = (phys & kAddrMask) | (flags | kPagePresent);
    Invlpg(virt);
    ++g_mappings_installed;
}

void UnmapPageUnlocked(uptr virt)
{
    if ((virt & kPageMask) != 0)
    {
        PanicPaging("UnmapPage: unaligned virtual address", virt);
    }

    u64* pte = WalkToPte(g_pml4, virt, /*create=*/false);
    if (pte == nullptr || (*pte & kPagePresent) == 0)
    {
        return; // not mapped — silent no-op
    }

    *pte = 0;
    Invlpg(virt);
    ++g_mappings_removed;
}

} // namespace

void MapPage(uptr virt, PhysAddr phys, u64 flags)
{
    sync::SpinLockGuard guard(g_paging_lock);
    MapPageUnlocked(virt, phys, flags);
}

void UnmapPage(uptr virt)
{
    sync::SpinLockGuard guard(g_paging_lock);
    UnmapPageUnlocked(virt);
}

void KernelTlbReclaimBarrier(uptr virt, u64 len)
{
    if (len == 0)
    {
        return;
    }
    if ((virt & kPageMask) != 0)
    {
        PanicPaging("KernelTlbReclaimBarrier: unaligned virtual address", virt);
    }
    if ((len & kPageMask) != 0)
    {
        PanicPaging("KernelTlbReclaimBarrier: unaligned length", len);
    }
    if (virt > static_cast<uptr>(~0ULL) - len)
    {
        PanicPaging("KernelTlbReclaimBarrier: range overflow", virt);
    }

    // Keep the requestor on one CPU while its peer snapshot is dispatched.
    // CriticalGuard leaves IRQs enabled, so simultaneous requestors can still
    // run one another's IPI callbacks instead of forming a wait cycle.
    cpu::CriticalGuard critical_guard;
    cpu::PerCpu* self = cpu::CurrentCpu();
    const u32 self_id = (self != nullptr) ? self->cpu_id : 0u;
    const u32 limit = arch::SmpCpuIdLimit();
    if (limit > acpi::kMaxCpus)
    {
        PanicPaging("KernelTlbReclaimBarrier: CPU limit exceeds target array", limit);
    }

    // Invalidate the range on THIS CPU too, under the same pin as the peer
    // snapshot. The caller's UnmapPage invalidated whichever CPU it happened
    // to run on, and a preemptible caller (ReaperMain -> FreeKernelStack)
    // can migrate between its unmap loop and this barrier. Skipping `self`
    // on the assumption that the unmap already flushed it left the barrier
    // CPU holding stale translations to frames about to be freed and
    // 0xDE-poisoned: the reaper later read a reused slot's canary through
    // one and panicked with 0xdededededededede. With the local flush here,
    // every CPU (self + every ready peer) is flushed after the PTE clear,
    // whatever CPU the unmap ran on.
    KernelTlbRange range{.start = virt, .end = virt + len};
    InvalidateKernelTlbRange(&range);

    u32 target_ids[acpi::kMaxCpus] = {};
    u32 target_count = 0;
    for (u32 id = 0; id < limit; ++id)
    {
        if (id == self_id)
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

    // With IF=0, two CPUs entering this synchronous barrier together could
    // each wait for a mailbox callback the other cannot service. Reclamation
    // cannot safely fall back to freeing frames, so fail-stop at the caller.
    constexpr u64 kRflagsIf = 1ULL << 9;
    if ((arch::ReadRflags() & kRflagsIf) == 0)
    {
        PanicPaging("KernelTlbReclaimBarrier: ready peer with interrupts disabled", self_id);
    }

    for (u32 target_index = 0; target_index < target_count; ++target_index)
    {
        const u32 id = target_ids[target_index];

        // Mailbox saturation is transient and is not permission to reclaim
        // behind a peer's stale TLB entry. Retry until the call is queued;
        // once queued, wait=true itself does not return before completion.
        while (!cpu::IpiCallOne(id, &InvalidateKernelTlbRange, &range, /*wait=*/true))
        {
            asm volatile("pause" ::: "memory");
        }
    }
}

namespace
{

// Windows handed out by MapMmioShared. Guarded by g_paging_lock; entries
// are never removed (the arena never reclaims VA).
constinit MmioMapCache g_mmio_shared_cache{};

// Intel ME / AMD PSP MMIO fence. The MEI and PSP drivers each
// register their own BAR with the guard once, immediately
// after their own (successful) probe-time mapping. Every
// later mapping attempt at the same physical range — by any
// driver, subsystem, or diagnostic path — is refused. The
// refusal is logged loudly because attempted re-mapping of
// a coprocessor host interface is by definition a security-
// relevant event.
bool MmioMapRefusedByMePsp(PhysAddr phys, u64 bytes)
{
    if (!::duetos::security::MePspGuardIsForbiddenMmio(phys, bytes))
    {
        return false;
    }
    arch::SerialWrite("[me-psp] WARN MapMmio refused phys=");
    arch::SerialWriteHex(phys);
    arch::SerialWrite(" bytes=");
    arch::SerialWriteHex(bytes);
    arch::SerialWrite("\n");
    KLOG_WARN("security/me-psp", "MapMmio refused — caller attempted to remap fenced coprocessor MMIO");
    return true;
}

} // namespace

void* MapMmio(PhysAddr phys, u64 bytes)
{
    KLOG_TRACE_SCOPE("mm/paging", "MapMmio");
    if (bytes == 0)
    {
        return nullptr;
    }
    // A single MMIO mapping can never legitimately exceed the whole
    // arena. Rejecting here also bounds `bytes` so the page-round-up
    // below cannot integer-overflow: without this, a `bytes` near
    // u64 max wraps `page_offset + bytes + kPageMask` to a tiny
    // `total`, the arena check passes, and the caller gets a pointer
    // addressing far less than it asked for (OOB into adjacent
    // arena mappings). All current callers pass fixed driver sizes.
    if (bytes > kMmioArenaBytes)
    {
        return nullptr;
    }
    if (MmioMapRefusedByMePsp(phys, bytes))
    {
        return nullptr;
    }
    const u64 page_offset = phys & kPageMask;
    const PhysAddr base_phys = phys & ~kPageMask;
    const u64 total = (page_offset + bytes + kPageMask) & ~kPageMask;
    const u64 frames = total >> kPageSizeLog2;

    uptr base_virt = 0;
    {
        sync::SpinLockGuard guard(g_paging_lock);
        // total <= kMmioArenaBytes + a page and g_mmio_cursor <=
        // kMmioArenaBytes, so this sum cannot overflow u64.
        if (g_mmio_cursor + total > kMmioArenaBytes)
        {
            return nullptr; // arena exhausted
        }

        base_virt = kMmioArenaBase + g_mmio_cursor;
        g_mmio_cursor += total;

        for (u64 i = 0; i < frames; ++i)
        {
            MapPageUnlocked(base_virt + i * kPageSize, base_phys + i * kPageSize, kKernelMmio);
        }
    }

    return reinterpret_cast<void*>(base_virt + page_offset);
}

void* MapMmioShared(PhysAddr phys, u64 bytes)
{
    KLOG_TRACE_SCOPE("mm/paging", "MapMmioShared");
    // Same bounds as MapMmio: also keeps the page round-up from overflowing.
    if (bytes == 0 || bytes > kMmioArenaBytes)
    {
        return nullptr;
    }
    // Fence check before the lookup, so a fenced range is refused even if a
    // window covering it was recorded before the fence went up.
    if (MmioMapRefusedByMePsp(phys, bytes))
    {
        return nullptr;
    }
    const u64 page_offset = phys & kPageMask;
    const PhysAddr base_phys = phys & ~kPageMask;
    const u64 total = (page_offset + bytes + kPageMask) & ~kPageMask;
    const u64 frames = total >> kPageSizeLog2;

    uptr virt = 0;
    bool recorded = false;
    {
        // One critical section for lookup, bump and map: two first-time
        // callers of the same window can never both allocate.
        sync::SpinLockGuard guard(g_paging_lock);
        virt = MmioMapCacheLookup(g_mmio_shared_cache, phys, bytes);
        if (virt != 0)
        {
            return reinterpret_cast<void*>(virt);
        }
        if (g_mmio_cursor + total > kMmioArenaBytes)
        {
            return nullptr; // arena exhausted
        }
        const uptr base_virt = kMmioArenaBase + g_mmio_cursor;
        g_mmio_cursor += total;
        for (u64 i = 0; i < frames; ++i)
        {
            MapPageUnlocked(base_virt + i * kPageSize, base_phys + i * kPageSize, kKernelMmio);
        }
        recorded = MmioMapCacheInsert(g_mmio_shared_cache, base_phys, total, base_virt);
        virt = base_virt + page_offset;
    }
    if (!recorded)
    {
        // Still a correct fresh mapping, just not reusable (the old cost).
        KLOG_ONCE_WARN_V("mm/paging", "shared MMIO map table full; mapping not recorded (slots)", kMmioMapCacheSlots);
    }
    return reinterpret_cast<void*>(virt);
}

void UnmapMmio(void* virt, u64 bytes)
{
    if (virt == nullptr || bytes == 0)
    {
        return;
    }
    const uptr v = reinterpret_cast<uptr>(virt);
    const uptr base_virt = v & ~kPageMask;
    const u64 page_offset = v & kPageMask;
    const u64 total = (page_offset + bytes + kPageMask) & ~kPageMask;
    const u64 frames = total >> kPageSizeLog2;

    bool shared = false;
    {
        sync::SpinLockGuard guard(g_paging_lock);
        // A MapMmioShared window stays mapped for its other users.
        shared = MmioMapCacheOverlapsVirt(g_mmio_shared_cache, base_virt, total);
        if (!shared)
        {
            for (u64 i = 0; i < frames; ++i)
            {
                UnmapPageUnlocked(base_virt + i * kPageSize);
            }
        }
    }
    if (shared)
    {
        KLOG_WARN_V("mm/paging", "UnmapMmio refused: range overlaps a shared MMIO mapping, va", base_virt);
    }
}

u64* BootPml4Virt()
{
    return g_pml4;
}

PhysAddr BootPml4Phys()
{
    return VirtToPhys(g_pml4);
}

// ---------------------------------------------------------------------------
// Kernel-image W^X — split PS-mapped direct map into 4 KiB pages.
// ---------------------------------------------------------------------------
//
// boot.S installs the first 1 GiB of physical memory into the kernel's
// higher half as 2 MiB PS-mapped pages. Every kernel byte (.text,
// .rodata, .data, .bss) thus gets R + W + X by default. ProtectKernelImage
// below walks the four kernel sections, splits each 2 MiB PS page that
// covers a section boundary or interior, then rewrites the per-4 KiB
// PTE flags to match the section's intended protection.

extern "C" u8 _text_start[];
extern "C" u8 _text_end[];
extern "C" u8 _rodata_start[];
extern "C" u8 _rodata_end[];
extern "C" u8 _data_start[];
extern "C" u8 _data_end[];
extern "C" u8 _bss_start[];
extern "C" u8 _bss_end[];

namespace
{

// Bring the arch::SerialWrite / SerialWriteHex names into scope for
// this anon namespace — paging.cpp's original anon block does the
// same via its own `using arch::...` directives, but those are
// confined to that block.
using arch::SerialWrite;
using arch::SerialWriteHex;

// Split the 2 MiB PS page covering `virt_2m_aligned` into 512 4 KiB
// PTEs. `virt_2m_aligned` must be the 2 MiB-aligned base of the PS
// region; the function is a no-op if the PD entry is already a
// pointer to a PT (not a PS page). Preserves the original PS
// entry's physical base and common flags (P/W/U — the PS bit
// itself is dropped since the new entry is a PT pointer).
void SplitPsPageUnlocked(u64 virt_2m_aligned)
{
    const u64 i4 = IndexPml4(virt_2m_aligned);
    const u64 i3 = IndexPdpt(virt_2m_aligned);
    const u64 i2 = IndexPd(virt_2m_aligned);

    u64& pml4_entry = g_pml4[i4];
    if ((pml4_entry & kPagePresent) == 0)
    {
        PanicPaging("SplitPsPage: PML4 entry not present", virt_2m_aligned);
    }
    auto* pdpt = static_cast<u64*>(PhysToVirt(pml4_entry & kAddrMask));

    u64& pdpt_entry = pdpt[i3];
    if ((pdpt_entry & kPagePresent) == 0)
    {
        PanicPaging("SplitPsPage: PDPT entry not present", virt_2m_aligned);
    }
    if (pdpt_entry & kPageHugeOrPat)
    {
        PanicPaging("SplitPsPage: 1 GiB PS page at PDPT level (unsupported)", virt_2m_aligned);
    }
    auto* pd = static_cast<u64*>(PhysToVirt(pdpt_entry & kAddrMask));

    u64 pd_entry = pd[i2];
    if ((pd_entry & kPagePresent) == 0)
    {
        PanicPaging("SplitPsPage: PD entry not present", virt_2m_aligned);
    }
    if ((pd_entry & kPageHugeOrPat) == 0)
    {
        return; // already a PT pointer — nothing to split
    }

    // Preserve the PS page's physical base + per-entry flag bits
    // that carry over to 4 KiB entries (P/W/U/WT/CD/A/D/G/NX). The
    // PS bit itself is in a different slot on a PTE (it's the PAT
    // bit), so we explicitly clear the PS bit and let each 4 KiB
    // entry inherit only the common flags.
    const u64 ps_phys_base = pd_entry & 0x000FFFFFFFE00000ULL; // 2 MiB-aligned
    const u64 ps_flags = pd_entry & ~(0x000FFFFFFFE00000ULL | kPageHugeOrPat);

    u64* new_pt = AllocateTable();
    for (u64 i = 0; i < kEntriesPerTable; ++i)
    {
        new_pt[i] = (ps_phys_base + i * kPageSize) | ps_flags | kPagePresent;
    }

    const PhysAddr pt_phys = VirtToPhys(new_pt);
    // Install the new PT pointer with PERMISSIVE flags at the PD
    // level: the CPU AND-combines each level's W bit and OR-combines
    // each level's NX bit during a walk. Setting NX=1 or W=0 on the
    // PD pointer would restrict every leaf under it regardless of
    // the leaf PTE's own flags — so for .text to stay executable
    // AND .data/.bss to stay writable through the same PD, the PD
    // pointer must have W=1 and NX=0. The per-4 KiB PTE rewrite in
    // SetPteFlags4K is what actually enforces W^X at leaf granularity.
    pd[i2] = pt_phys | kPagePresent | kPageWritable;

    // Flush every 4 KiB entry the split covers so the CPU can't
    // keep using the cached 2 MiB TLB entry.
    for (u64 off = 0; off < 2ULL * 1024 * 1024; off += kPageSize)
    {
        Invlpg(virt_2m_aligned + off);
    }
}

// Apply `flags` to every 4 KiB page in [va_start, va_end). Both
// addresses must be 4 KiB-aligned on entry; the linker script uses
// ALIGN(4K) after every section to ensure this.
void ProtectRange(u64 va_start, u64 va_end, u64 flags, const char* name)
{
    if (va_start >= va_end)
    {
        return;
    }
    SerialWrite("[mm/paging] protecting ");
    SerialWrite(name);
    SerialWrite(" [");
    SerialWriteHex(va_start);
    SerialWrite(" .. ");
    SerialWriteHex(va_end);
    SerialWrite(") flags=");
    SerialWriteHex(flags);
    ::duetos::core::WritePteFlags(flags);
    SerialWrite("\n");

    for (u64 v = va_start; v < va_end; v += kPageSize)
    {
        SetPteFlags4K(v, flags);
    }
}

} // namespace

// Overwrite the PTE flags for one 4 KiB page (keeping the physical
// base). Splits the parent 2 MiB PS if necessary. Panics if the
// page isn't mapped yet — we don't create mappings here, only
// adjust flags on existing ones.
//
// Lives at namespace scope (not in the anon block above) because
// the debug subsystem patches int3 bytes into .text and needs to
// flip per-page writability through this same API.
void SetPteFlags4K(u64 virt, u64 new_flags)
{
    if ((virt & kPageMask) != 0)
    {
        PanicPaging("SetPteFlags4K: unaligned virt", virt);
    }
    const u64 ps_base = virt & ~0x1FFFFFULL; // 2 MiB-aligned
    sync::SpinLockGuard guard(g_paging_lock);
    SplitPsPageUnlocked(ps_base);

    u64* pte = WalkToPte(g_pml4, virt, /*create=*/false);
    if (pte == nullptr || (*pte & kPagePresent) == 0)
    {
        PanicPaging("SetPteFlags4K: page not mapped", virt);
    }
    const u64 phys = *pte & kAddrMask;
    *pte = phys | (new_flags | kPagePresent);
    Invlpg(virt);
}

u64 GetPteFlags4K(u64 virt)
{
    sync::SpinLockGuard guard(g_paging_lock);
    // 4 KiB read-only sibling of `SetPteFlags4K`. Walks down the
    // active PML4 the same way; on any "can't reach a leaf entry"
    // condition (unmapped, inside a still-2 MiB-PS region) returns
    // 0 instead of panicking. The runtime checker uses 0 as the
    // sentinel for "skip this slot" so an early baseline against
    // a not-yet-split address doesn't crash the boot.
    u64* pte = WalkToPte(g_pml4, virt, /*create=*/false);
    if (pte == nullptr)
        return 0;
    return *pte & ~kAddrMask; // physical-frame bits stripped, flags only
}

PageWalkSnapshot SnapshotPageWalk(u64 virt)
{
    // Allocation-free, panic-free 4-level walk for the crash-dump
    // path. WalkToPte panics on PS-page hits and uses PhysToVirt
    // (which itself panics outside the 1 GiB direct map) — neither
    // is acceptable when we may already be inside a panic. Roll a
    // local walker that returns structured "stop reasons" instead.
    PageWalkSnapshot s{};
    s.virt = virt;
    s.cr3 = ReadCr3();
    s.idx_pml4 = static_cast<u16>(IndexPml4(virt));
    s.idx_pdpt = static_cast<u16>(IndexPdpt(virt));
    s.idx_pd = static_cast<u16>(IndexPd(virt));
    s.idx_pt = static_cast<u16>(IndexPt(virt));

    // Canonical-form check. Bits 63..48 must equal bit 47.
    {
        const u64 high = virt >> 47;
        if (high != 0 && high != 0x1FFFFULL)
        {
            s.stop = PageWalkStop::NonCanonical;
            return s;
        }
    }

    auto safe_table_ptr = [](u64 phys) -> u64*
    {
        // Equivalent to PhysToVirt but returns nullptr instead of
        // panicking. Page tables only ever live in the low map.
        if (phys >= kDirectMapBytes)
            return nullptr;
        return reinterpret_cast<u64*>(static_cast<uptr>(phys) + kKernelVirtualBase);
    };

    u64* pml4 = safe_table_ptr(s.cr3 & kAddrMask);
    if (pml4 == nullptr)
    {
        s.stop = PageWalkStop::OutOfDirectMap;
        return s;
    }

    s.entry_pml4 = pml4[s.idx_pml4];
    if ((s.entry_pml4 & kPagePresent) == 0)
    {
        s.stop = PageWalkStop::NotPresentPml4;
        return s;
    }

    u64* pdpt = safe_table_ptr(s.entry_pml4 & kAddrMask);
    if (pdpt == nullptr)
    {
        s.stop = PageWalkStop::OutOfDirectMap;
        return s;
    }

    s.entry_pdpt = pdpt[s.idx_pdpt];
    if ((s.entry_pdpt & kPagePresent) == 0)
    {
        s.stop = PageWalkStop::NotPresentPdpt;
        return s;
    }
    if (s.entry_pdpt & kPageHugeOrPat)
    {
        // 1 GiB PS leaf: phys = entry_pdpt[51:30] | virt[29:0]
        s.leaf_phys = (s.entry_pdpt & 0x000FFFFFC0000000ULL) | (virt & 0x3FFFFFFFULL);
        s.stop = PageWalkStop::OneGiB;
        return s;
    }

    u64* pd = safe_table_ptr(s.entry_pdpt & kAddrMask);
    if (pd == nullptr)
    {
        s.stop = PageWalkStop::OutOfDirectMap;
        return s;
    }

    s.entry_pd = pd[s.idx_pd];
    if ((s.entry_pd & kPagePresent) == 0)
    {
        s.stop = PageWalkStop::NotPresentPd;
        return s;
    }
    if (s.entry_pd & kPageHugeOrPat)
    {
        // 2 MiB PS leaf: phys = entry_pd[51:21] | virt[20:0]
        s.leaf_phys = (s.entry_pd & 0x000FFFFFFFE00000ULL) | (virt & 0x1FFFFFULL);
        s.stop = PageWalkStop::TwoMiB;
        return s;
    }

    u64* pt = safe_table_ptr(s.entry_pd & kAddrMask);
    if (pt == nullptr)
    {
        s.stop = PageWalkStop::OutOfDirectMap;
        return s;
    }

    s.entry_pt = pt[s.idx_pt];
    if ((s.entry_pt & kPagePresent) == 0)
    {
        s.stop = PageWalkStop::NotPresentPt;
        return s;
    }
    s.leaf_phys = (s.entry_pt & kAddrMask) | (virt & kPageMask);
    s.stop = PageWalkStop::FourKiB;
    return s;
}

void ProtectKernelImage()
{
    KLOG_TRACE_SCOPE("mm/paging", "ProtectKernelImage");
    // Flags for each section. .text is RO + executable; everything
    // else gets NX. .rodata stays non-writable too (constants); .data
    // and .bss are writable scratch/state for the kernel.
    constexpr u64 kText = kPagePresent;                                     // R + X
    constexpr u64 kRodata = kPagePresent | kPageNoExecute;                  // R
    constexpr u64 kDataBss = kPagePresent | kPageWritable | kPageNoExecute; // R + W

    ProtectRange(reinterpret_cast<u64>(_text_start), reinterpret_cast<u64>(_text_end), kText, ".text");
    ProtectRange(reinterpret_cast<u64>(_rodata_start), reinterpret_cast<u64>(_rodata_end), kRodata, ".rodata");
    ProtectRange(reinterpret_cast<u64>(_data_start), reinterpret_cast<u64>(_data_end), kDataBss, ".data");
    ProtectRange(reinterpret_cast<u64>(_bss_start), reinterpret_cast<u64>(_bss_end), kDataBss, ".bss");

    // Lock down every non-.text entry in the direct map above 2 MiB (boot_pd[1..511])
    // to NoExecute so kernel heap, frame aliases, and DMA buffers are never RWX.
    // boot_pd[0] (0..2 MiB) is split and hardened in InstallBootStackGuard + SmpStartAps.
    const u64 text_start = reinterpret_cast<u64>(_text_start) & ~kPageMask;
    const u64 text_end = (reinterpret_cast<u64>(_text_end) + kPageMask) & ~kPageMask;
    const u64 rodata_start = reinterpret_cast<u64>(_rodata_start) & ~kPageMask;
    const u64 rodata_end = (reinterpret_cast<u64>(_rodata_end) + kPageMask) & ~kPageMask;
    {
        sync::SpinLockGuard guard(g_paging_lock);
        u64* const hh_pdpt = static_cast<u64*>(PhysToVirt(g_pml4[IndexPml4(kKernelVirtualBase)] & kAddrMask));
        const u64 hh_pdpt_entry = hh_pdpt[IndexPdpt(kKernelVirtualBase)];
        if ((hh_pdpt_entry & kPagePresent) != 0 && (hh_pdpt_entry & kPageHugeOrPat) == 0)
        {
            u64* const pd = static_cast<u64*>(PhysToVirt(hh_pdpt_entry & kAddrMask));
            for (u64 i2 = 1; i2 < kEntriesPerTable; ++i2)
            {
                const u64 pd_entry = pd[i2];
                if ((pd_entry & kPagePresent) == 0)
                    continue;
                if ((pd_entry & kPageHugeOrPat) != 0)
                {
                    pd[i2] = pd_entry | kPageNoExecute;
                    continue;
                }
                u64* const pt = static_cast<u64*>(PhysToVirt(pd_entry & kAddrMask));
                const u64 chunk_va = kKernelVirtualBase + i2 * (2ULL * 1024 * 1024);
                for (u64 i1 = 0; i1 < kEntriesPerTable; ++i1)
                {
                    const u64 pte = pt[i1];
                    if ((pte & kPagePresent) == 0)
                        continue;
                    const u64 va = chunk_va + i1 * kPageSize;
                    if (va >= text_start && va < text_end)
                        continue;
                    u64 updated = pte | kPageNoExecute;
                    if (va >= rodata_start && va < rodata_end)
                        updated &= ~kPageWritable;
                    pt[i1] = updated;
                }
            }
            arch::WriteCr3(ReadCr3());
        }
    }

    arch::SerialWrite("[mm/paging] kernel image W^X applied\n");
}

// Boot-stack guard page. boot.S reserves `boot_stack_guard_page` (in
// .bss.boot, low VMA) as the 4 KiB immediately below `stack_bottom`. At
// runtime the boot stack is used through its higher-half alias (boot.S
// biases rsp by KERNEL_VIRTUAL_BASE right after long mode), so the guard's
// runtime VA is kKernelVirtualBase + its link address.
extern "C" u8 boot_stack_guard_page[];

// Resolved guard VA, stashed for the #PF dispatcher's IsBootStackGuardFault.
// 0 until InstallBootStackGuard runs (i.e. any pre-guard fault is NOT
// mis-attributed to the guard).
static u64 g_boot_stack_guard_va = 0;

void InstallBootStackGuard()
{
    const u64 guard_va = kKernelVirtualBase + reinterpret_cast<u64>(boot_stack_guard_page);
    if ((guard_va & kPageMask) != 0)
    {
        PanicPaging("InstallBootStackGuard: guard page not 4 KiB-aligned", guard_va);
    }
    // The first higher-half 2 MiB is still one PS page here — ProtectKernelImage
    // only splits the high kernel sections (.text/.rodata/.data/.bss at 2 MiB+),
    // not the boot region. Split it to 4 KiB granularity, then clear the present
    // bit on the guard page alone. UnmapPage zeroes the PTE WITHOUT freeing the
    // frame (the page stays kernel-image-owned); any access now #PFs with CR2 in
    // the guard. Because identity + higher-half share boot_pd, this also guards
    // the low alias — harmless, the boot stack is only used high post-jump.
    {
        sync::SpinLockGuard guard(g_paging_lock);
        SplitPsPageUnlocked(guard_va & ~0x1FFFFFULL);
        SplitPsPageUnlocked(kKernelVirtualBase);
        UnmapPageUnlocked(guard_va);
        g_boot_stack_guard_va = guard_va;

        // Mark every 4 KiB page in boot_pd[0] (0..2 MiB) NoExecute EXCEPT physical
        // 0x8000 (AP SMP trampoline) and 0x9000 (ACPI S3 wake trampoline); those two
        // are isolated after AP bring-up in SmpStartAps.
        u64* const hh_pdpt = static_cast<u64*>(PhysToVirt(g_pml4[IndexPml4(kKernelVirtualBase)] & kAddrMask));
        const u64 hh_pdpt_entry = hh_pdpt[IndexPdpt(kKernelVirtualBase)];
        if ((hh_pdpt_entry & kPagePresent) != 0 && (hh_pdpt_entry & kPageHugeOrPat) == 0)
        {
            u64* const pd = static_cast<u64*>(PhysToVirt(hh_pdpt_entry & kAddrMask));
            const u64 pd0_entry = pd[0];
            if ((pd0_entry & kPagePresent) != 0 && (pd0_entry & kPageHugeOrPat) == 0)
            {
                u64* const pt = static_cast<u64*>(PhysToVirt(pd0_entry & kAddrMask));
                const u64 text_start = reinterpret_cast<u64>(_text_start) & ~kPageMask;
                const u64 text_end = (reinterpret_cast<u64>(_text_end) + kPageMask) & ~kPageMask;
                for (u64 i1 = 0; i1 < kEntriesPerTable; ++i1)
                {
                    if ((pt[i1] & kPagePresent) == 0 || i1 == 8 || i1 == 9)
                        continue;
                    const u64 va = kKernelVirtualBase + i1 * kPageSize;
                    if (va >= text_start && va < text_end)
                        continue;
                    pt[i1] |= kPageNoExecute;
                }
                arch::WriteCr3(ReadCr3());
            }
        }
    }

    // Self-verify the PTE reads back not-present (flags 0), so a silent
    // mis-split can't leave the guard live.
    if (GetPteFlags4K(guard_va) != 0)
    {
        PanicPaging("InstallBootStackGuard: guard PTE still present after unmap", guard_va);
    }
    arch::SerialWrite("[mm/paging] boot-stack guard page armed @ ");
    arch::SerialWriteHex(guard_va);
    arch::SerialWrite(" (overflow below stack_bottom now faults here)\n");
}

bool IsBootStackGuardFault(u64 fault_va)
{
    return g_boot_stack_guard_va != 0 && fault_va >= g_boot_stack_guard_va &&
           fault_va < g_boot_stack_guard_va + kPageSize;
}

PagingStats PagingStatsRead()
{
    sync::SpinLockGuard guard(g_paging_lock);
    return PagingStats{
        .page_tables_allocated = g_tables_allocated,
        .mappings_installed = g_mappings_installed,
        .mappings_removed = g_mappings_removed,
        .mmio_arena_used_bytes = g_mmio_cursor,
    };
}

void PagingSelfTest()
{
    KLOG_TRACE_SCOPE("mm/paging", "PagingSelfTest");
    SerialWrite("[mm] paging self-test\n");

    // Allocate one frame, map it twice into the MMIO arena, and use the
    // second mapping to read what the first wrote. Proves: walker descent,
    // intermediate-table allocation, PTE install, TLB consistency.
    auto frame_r = AllocateFrame();
    if (!frame_r)
    {
        PanicPaging("self-test: AllocateFrame returned null", 0);
    }
    const PhysAddr frame = frame_r.value();

    auto* alias_a = static_cast<volatile u64*>(MapMmio(frame, kPageSize));
    auto* alias_b = static_cast<volatile u64*>(MapMmio(frame, kPageSize));
    if (alias_a == nullptr || alias_b == nullptr)
    {
        PanicPaging("self-test: MapMmio returned null", 0);
    }
    if (alias_a == alias_b)
    {
        PanicPaging("self-test: aliases share a virtual address", 0);
    }

    SerialWrite("  alias A    : ");
    SerialWriteHex(reinterpret_cast<u64>(alias_a));
    SerialWrite("\n");
    SerialWrite("  alias B    : ");
    SerialWriteHex(reinterpret_cast<u64>(alias_b));
    SerialWrite("\n");

    constexpr u64 kPattern = 0xA1B2C3D4DEADBEEFULL;
    alias_a[0] = kPattern;
    alias_a[127] = ~kPattern;

    if (alias_b[0] != kPattern || alias_b[127] != ~kPattern)
    {
        PanicPaging("self-test: aliased read did not see aliased write", 0);
    }

    UnmapMmio(const_cast<u64*>(alias_a), kPageSize);
    UnmapMmio(const_cast<u64*>(alias_b), kPageSize);
    FreeFrame(frame);

    UserStringCopySelfTest();

    const PagingStats s = PagingStatsRead();
    SerialWrite("  tables     : ");
    SerialWriteHex(s.page_tables_allocated);
    SerialWrite(" mappings_installed=");
    SerialWriteHex(s.mappings_installed);
    SerialWrite(" removed=");
    SerialWriteHex(s.mappings_removed);
    SerialWrite("\n");

    SerialWrite("[mm] paging self-test OK\n");
}

// ----- SafeReadKernel — extable-protected kernel-to-kernel read --------------
//
// The actual byte-mover lives in mm/safe_read.S as SafeReadKernelBytes (rep
// movsb between [start, end) labels). The trap dispatcher's startup hook
// registers the [start, end, fixup) row alongside the CopyFromUser /
// CopyToUser ones in TrapsRegisterExtable; on a #PF inside that range the
// dispatcher redirects to __safe_read_kernel_fault_fixup, which returns 0.
extern "C" int SafeReadKernelBytes(const void* src, void* dst, duetos::u64 len);

bool SafeReadKernel(void* kernel_dst, const void* kernel_src, u64 len)
{
    if (kernel_dst == nullptr || kernel_src == nullptr || len == 0)
        return false;
    return SafeReadKernelBytes(kernel_src, kernel_dst, len) != 0;
}

} // namespace duetos::mm
