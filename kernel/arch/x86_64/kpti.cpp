/*
 * DuetOS - Kernel Page Table Isolation (KPTI): decision, trampoline tree,
 * per-CPU entry areas, boot self-test. See kpti.h for the layout and
 * mm/kpti_roots.h for the root-pair invariants.
 *
 * Ownership: the trampoline PDPT/PD/PT pages and every frame handed out by
 * KptiAllocEntryPages / KptiAllocApPercpu are owned here for the CPU's
 * lifetime (APs are never torn down). Writers run single-threaded: BSP
 * init before any AddressSpace, AP preparation inside SmpStartAps.
 */

#include "arch/x86_64/kpti.h"

#include "arch/x86_64/cet.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/cpu_mitigations.h"
#include "arch/x86_64/gdt.h"
#include "arch/x86_64/idt.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "core/boot_cmdline.h"
#include "core/panic.h"
#include "cpu/percpu.h"
#include "debug/probes.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/kpti_roots.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "util/string.h"

extern "C"
{
    DUETOS_KPTI_ENTRY_DATA constinit duetos::u8 g_kpti_active = 0;
    DUETOS_KPTI_ENTRY_DATA constinit duetos::u8 g_kpti_pcid = 0;
    // CPL0 entries that found a user root live (NMI / #MC / #DB / a fault
    // inside an entry or exit window). Bumped by kpti_entry.S.
    DUETOS_KPTI_ENTRY_DATA constinit duetos::u64 g_kpti_paranoid_entries = 0;
    // #NP/#SS/#GP raised by kpti_return_to_user's iretq, re-delivered as a
    // ring-3 fault on the task's kernel stack (kpti_entry.S bad-iret path).
    DUETOS_KPTI_ENTRY_DATA constinit duetos::u64 g_kpti_bad_iret_entries = 0;

    extern const char _entry_text_start[];
    extern const char _entry_text_end[];
    extern const char _kpti_entry_data_start[];
    extern const char _kpti_entry_data_end[];
}

namespace duetos::arch
{

namespace
{

constexpr u64 kPage = 4096;
constexpr u64 kCr4Pcide = 1ULL << 17;
constexpr u32 kCpuid1EcxPcid = 1u << 17;
constexpr u64 kLeafCode = 0;                                         // P (implied), RO, executable
constexpr u64 kLeafData = mm::kpti::kPteWritable | mm::kpti::kPteNx; // P (implied), RW, NX

// Entry-set ranges mapped into the trampoline tree, for the self-test's
// "nothing else is mapped" walk. BSP text/data + per CPU: entry area,
// GDT/TSS page, three IST stacks.
struct MappedRange
{
    u64 base;
    u64 bytes;
};
constexpr u32 kMaxRanges = 8 + 5 * 32;
constinit MappedRange g_ranges[kMaxRanges] = {};
constinit u32 g_range_count = 0;

constinit u64* g_tramp_pdpt = nullptr;
constinit u64 g_tramp_pdpt_phys = 0;
constinit bool g_selftest_done = false;
constinit bool g_roundtrips_logged = false;

static_assert(kKptiGsRsp0 == -static_cast<i64>(kKptiSlotBytes), "real RSP0 slot sits at tramp_top + 0");
static_assert(kKptiGsFlush == kKptiGsRsp0 + 8 && kKptiGsScratch == kKptiGsRsp0 + 16 &&
                  kKptiGsTrampTop == kKptiGsRsp0 + 24 && kKptiGsCntIdt == kKptiGsRsp0 + 32 &&
                  kKptiGsCntSyscall == kKptiGsRsp0 + 40 && kKptiGsCntExit == kKptiGsRsp0 + 48 &&
                  kKptiGsCntExc == kKptiGsRsp0 + 56,
              "slot offsets are mirrored as .set constants in kpti_entry.S / the syscall stubs");
static_assert(kKptiEntryAreaBytes % kPage == 0, "entry area must own whole pages");

u64* TableVirt(u64 phys)
{
    return static_cast<u64*>(mm::PhysToVirt(phys));
}

u64 AllocZeroedTable()
{
    auto r = mm::AllocateFrame();
    if (!r)
    {
        return 0;
    }
    memset(mm::PhysToVirt(r.value()), 0, kPage);
    return r.value();
}

void WriteCr4(u64 value)
{
    asm volatile("mov %0, %%cr4" : : "r"(value) : "memory");
}

// PCID alone is enough: every user-PCID invalidation is a CR3 load of the
// user root without NOFLUSH (the per-CPU flush-pending slot), so INVPCID is
// neither required nor used.
bool CpuHasPcid()
{
    u32 a = 1, b = 0, c = 0, d = 0;
    asm volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d) : :);
    return (c & kCpuid1EcxPcid) != 0;
}

// Map [base, base+bytes) (page-aligned, direct-mapped) into the trampoline
// tree and record it. Returns false, without mapping anything, when the
// range table is full (each AP bring-up attempt records 5 ranges and a
// failed attempt's pages stay mapped, see KptiFreeApPercpu), and false
// after recording the mapped prefix when a trampoline table allocation
// fails. Callers at boot (BSP) assert; AP bring-up refuses the AP.
bool MapEntryRange(u64 base, u64 bytes, u64 leaf_flags)
{
    KASSERT_WITH_VALUE((base & (kPage - 1)) == 0 && (bytes & (kPage - 1)) == 0 && bytes != 0, "arch/kpti",
                       "entry range not page-aligned", base);
    if (g_range_count >= kMaxRanges)
    {
        KLOG_WARN_V("arch/kpti", "entry range table full; refusing entry pages at", base);
        return false;
    }
    for (u64 off = 0; off < bytes; off += kPage)
    {
        const void* va = reinterpret_cast<const void*>(base + off);
        if (!mm::kpti::TrampMapPage(g_tramp_pdpt, base + off, mm::VirtToPhys(va), leaf_flags, AllocZeroedTable,
                                    TableVirt))
        {
            KLOG_WARN_V("arch/kpti", "trampoline map failed at", base + off);
            if (off != 0)
            {
                g_ranges[g_range_count++] = {base, off}; // the mapped prefix stays in the entry set
            }
            return false;
        }
    }
    g_ranges[g_range_count++] = {base, bytes};
    return true;
}

// No unmap counterpart: entry-set pages are never removed (an AP that
// fails bring-up has its area quarantined, see KptiFreeApPercpu), so no
// user-PCID translation of the entry set can go stale.

bool IsEntryVa(u64 va)
{
    for (u32 i = 0; i < g_range_count; ++i)
    {
        if (va >= g_ranges[i].base && va - g_ranges[i].base < g_ranges[i].bytes)
        {
            return true;
        }
    }
    return false;
}

u64 PageRound(u64 bytes)
{
    return (bytes + kPage - 1) & ~(kPage - 1);
}

u64 ApPercpuPages()
{
    return PageRound(kKptiEntryAreaBytes + sizeof(cpu::PerCpu)) / kPage;
}

u64* Slots(cpu::PerCpu* pcpu)
{
    // Slot k of the entry area: reinterpret_cast<u64*>(pcpu)[-8 + k].
    return reinterpret_cast<u64*>(reinterpret_cast<u8*>(pcpu) - kKptiSlotBytes);
}

// kpti_idt_entry keeps vectors 2, 8 and 18 on their IST frame and moves
// every other ring-3 frame off the trampoline stack, so the IDT's IST
// assignment must be exactly that set.
bool IstVectorsMatchEntryStub()
{
    const u8* raw = IdtRawBase();
    for (u32 v = 0; v < 256; ++v)
    {
        const bool has_ist = (raw[v * 16 + 4] & 0x7) != 0;
        const bool expect_ist = v == 2 || v == 8 || v == 18;
        if (has_ist != expect_ist)
        {
            return false;
        }
    }
    return true;
}

const char* ModeName(KptiMode m)
{
    return m == KptiMode::kOn ? "on" : (m == KptiMode::kOff ? "off" : "auto");
}

} // namespace

bool KptiActive()
{
    return __atomic_load_n(&g_kpti_active, __ATOMIC_ACQUIRE) != 0;
}

bool KptiPrepareCpu(Tss* tss, cpu::PerCpu* pcpu)
{
    if (!MapEntryRange(reinterpret_cast<u64>(pcpu) - kKptiEntryAreaBytes, kKptiEntryAreaBytes, kLeafData))
    {
        return false;
    }
    u64* slots = Slots(pcpu);
    const u64 tramp_top = reinterpret_cast<u64>(slots);
    for (u64 i = 0; i < kKptiSlotBytes / sizeof(u64); ++i)
    {
        slots[i] = 0;
    }
    slots[0] = tss->rsp0; // real RSP0 (0 for a fresh AP; live value on the BSP)
    slots[1] = 1;         // first return to ring 3 drops any stale user-PCID entries
    slots[3] = tramp_top; // exit path reads gs:[-40]
    tss->rsp0 = tramp_top;
    return true;
}

void KptiInitBsp()
{
    char value[8] = {};
    const char* cmdline = core::FindBootCmdline(0);
    const KptiMode mode =
        core::CmdlineValue(cmdline, "kpti", value, sizeof(value)) ? KptiParseMode(value) : KptiMode::kAuto;
    const bool affected = CpuMitigationsGet().needs_kpti;
    const bool shstk = CetGet().ss_enabled;
    const bool enable = KptiShouldEnable(mode, affected, shstk);
    const bool pcid = enable && CpuHasPcid();

    SerialWrite("[kpti] mode=");
    SerialWrite(ModeName(mode));
    SerialWrite(affected ? " meltdown=affected" : " meltdown=not-affected");
    SerialWrite(enable ? " -> on" : " -> off");
    if (enable)
    {
        SerialWrite(pcid ? " pcid=yes" : " pcid=no");
    }
    if (shstk && mode != KptiMode::kOff && (affected || mode == KptiMode::kOn))
    {
        // GAP: CET supervisor shadow stacks are not in the entry set (PL0 SSP /
        // interrupt SSP table pages) - revisit when kernel CET-SS ships.
        SerialWrite(" (blocked: CET supervisor shadow stacks)");
    }
    SerialWrite("\n");
    if (!enable)
    {
        return;
    }

    KASSERT(mm::AddressSpaceCreatedTotal() == 0, "arch/kpti", "KPTI enabled after an AddressSpace exists");
    KASSERT_WITH_VALUE((mm::BootPml4Phys() & mm::kpti::kCr3UserRootBit) == 0, "arch/kpti",
                       "boot PML4 must be 8 KiB aligned (CR3 bit 12 marks a user root)", mm::BootPml4Phys());

    g_tramp_pdpt_phys = AllocZeroedTable();
    KASSERT(g_tramp_pdpt_phys != 0, "arch/kpti", "trampoline PDPT allocation failed");
    g_tramp_pdpt = TableVirt(g_tramp_pdpt_phys);

    const u64 text_start = reinterpret_cast<u64>(_entry_text_start);
    const u64 text_end = reinterpret_cast<u64>(_entry_text_end);
    const u64 data_start = reinterpret_cast<u64>(_kpti_entry_data_start);
    const u64 data_end = reinterpret_cast<u64>(_kpti_entry_data_end);
    // A half-built entry set would fault on the first ring-3 interrupt with
    // no way to report it: the BSP's entry set must map completely.
    const bool text_mapped = MapEntryRange(text_start, text_end - text_start, kLeafCode);
    const bool data_mapped = text_mapped && MapEntryRange(data_start, data_end - data_start, kLeafData);
    const bool bsp_mapped = data_mapped && KptiPrepareCpu(BspTssPtr(), cpu::CurrentCpu());
    KASSERT(bsp_mapped, "arch/kpti", "BSP entry set map failed");

    if (pcid)
    {
        KASSERT_WITH_VALUE((ReadCr3() & 0xFFF) == 0, "arch/kpti", "CR3 low bits must be clear to set CR4.PCIDE",
                           ReadCr3());
        WriteCr4(ReadCr4() | kCr4Pcide);
        __atomic_store_n(&g_kpti_pcid, u8{1}, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g_kpti_active, u8{1}, __ATOMIC_RELEASE);

    SerialWrite("[kpti] active: entry text ");
    SerialWriteHex(text_end - text_start);
    SerialWrite(" B, entry data ");
    SerialWriteHex(data_end - data_start);
    SerialWrite(" B, tramp pdpt=");
    SerialWriteHex(g_tramp_pdpt_phys);
    SerialWrite("\n");
}

cpu::PerCpu* KptiAllocApPercpu()
{
    if (!KptiActive())
    {
        return static_cast<cpu::PerCpu*>(mm::KMalloc(sizeof(cpu::PerCpu)));
    }
    const u64 pages = ApPercpuPages();
    auto r = mm::AllocateContiguousFrames(pages);
    if (!r)
    {
        return nullptr;
    }
    auto* base = static_cast<u8*>(mm::PhysToVirt(r.value()));
    memset(base, 0, pages * kPage);
    return reinterpret_cast<cpu::PerCpu*>(base + kKptiEntryAreaBytes);
}

void KptiFreeApPercpu(cpu::PerCpu* pcpu)
{
    if (pcpu == nullptr)
    {
        return;
    }
    if (!KptiActive())
    {
        mm::KFree(pcpu);
        return;
    }
    // KPTI on: deliberately leaked (left mapped and allocated). The area is
    // in every user root; another CPU's user PCID may hold a translation
    // for it (a speculative ring-3 access fills the TLB before the fault),
    // and nothing flushes a CPU that stays in ring 3. Freeing the frames
    // would hand that stale supervisor translation a reused frame for a
    // Meltdown read. Reached only when an AP fails to come up.
    KLOG_WARN_V("arch/kpti", "AP bring-up failed: entry area + PerCpu quarantined (leaked)",
                reinterpret_cast<u64>(pcpu));
}

void* KptiAllocEntryPages(u64 bytes)
{
    if (!KptiActive())
    {
        return nullptr;
    }
    const u64 rounded = PageRound(bytes);
    auto r = mm::AllocateContiguousFrames(rounded / kPage);
    if (!r)
    {
        return nullptr;
    }
    void* va = mm::PhysToVirt(r.value());
    memset(va, 0, rounded);
    if (!MapEntryRange(reinterpret_cast<u64>(va), rounded, kLeafData))
    {
        // Possibly partly mapped (and then recorded): quarantined like a
        // failed AP's area, never freed.
        return nullptr;
    }
    return va;
}

void KptiApCr4()
{
    if (__atomic_load_n(&g_kpti_pcid, __ATOMIC_ACQUIRE) == 0)
    {
        return;
    }
    KASSERT_WITH_VALUE((ReadCr3() & 0xFFF) == 0, "arch/kpti", "AP CR3 low bits must be clear to set CR4.PCIDE",
                       ReadCr3());
    WriteCr4(ReadCr4() | kCr4Pcide);
}

void KptiSetRsp0(Tss* tss, u64 rsp0)
{
    *reinterpret_cast<u64*>(tss->rsp0) = rsp0;
}

u64 KptiGetRsp0(const Tss* tss)
{
    return *reinterpret_cast<const u64*>(tss->rsp0);
}

u64 KptiTrampPml4e()
{
    return g_tramp_pdpt_phys | mm::kpti::kPtePresent | mm::kpti::kPteWritable;
}

void KptiSelfTestOnRoot(const u64* kernel_pml4)
{
    if (!KptiActive() || KptiBadIretProbeOnTeardown(kernel_pml4) || (g_selftest_done && g_roundtrips_logged))
    {
        return;
    }
    // Round-trip evidence first: run once some ring-3 code has really
    // entered and left the kernel through the KPTI paths.
    u64 cnt_idt = 0;
    u64 cnt_syscall = 0;
    u64 cnt_exit = 0;
    u64 cnt_exc = 0;
    const u32 limit = SmpCpuIdLimit();
    for (u32 id = 0; id < limit; ++id)
    {
        cpu::PerCpu* p = (id == 0) ? cpu::BspPercpu() : SmpGetPercpu(id);
        if (p == nullptr)
        {
            continue;
        }
        const u64* slots = Slots(p);
        cnt_idt += __atomic_load_n(&slots[4], __ATOMIC_RELAXED);
        cnt_syscall += __atomic_load_n(&slots[5], __ATOMIC_RELAXED);
        cnt_exit += __atomic_load_n(&slots[6], __ATOMIC_RELAXED);
        cnt_exc += __atomic_load_n(&slots[7], __ATOMIC_RELAXED);
    }
    if (!g_roundtrips_logged && cnt_syscall != 0 && cnt_idt != 0 && cnt_exc != 0)
    {
        // Every entry kind (SYSCALL, IDT interrupt, ring-3 exception) has
        // completed a round trip through the KPTI paths at least once.
        g_roundtrips_logged = true;
        SerialWrite("[kpti-selftest] round-trips syscall=");
        SerialWriteHex(cnt_syscall);
        SerialWrite(" idt=");
        SerialWriteHex(cnt_idt);
        SerialWrite(" exc=");
        SerialWriteHex(cnt_exc);
        SerialWrite(" exit=");
        SerialWriteHex(cnt_exit);
        SerialWrite("\n");
    }
    if (g_selftest_done || cnt_exit == 0)
    {
        return;
    }
    g_selftest_done = true;

    const auto report = mm::kpti::ValidateUserRoot(kernel_pml4, KptiTrampPml4e(), TableVirt, IsEntryVa);
    const u64* user = mm::kpti::UserRootOf(kernel_pml4);
    const u64 kernel_text = reinterpret_cast<u64>(&KptiSelfTestOnRoot);
    const u64 kernel_stack = ReadRsp();
    const bool text_absent = !mm::kpti::RootMapsVa(user, kernel_text, TableVirt);
    const bool stack_absent = !mm::kpti::RootMapsVa(user, kernel_stack, TableVirt);
    const bool entry_present = mm::kpti::RootMapsVa(user, reinterpret_cast<u64>(_entry_text_start), TableVirt);
    const bool kernel_has_text = mm::kpti::RootMapsVa(kernel_pml4, kernel_text, TableVirt);
    const bool roundtrips = cnt_syscall + cnt_idt != 0;
    // The high map reaches every process's pages. ValidateUserRoot already
    // rejects its PML4 slot; look a real address up as well.
    const mm::HighMapRuns& high_ram = mm::FrameAllocatorHighRam();
    const u64 high_va = (high_ram.count != 0) ? mm::kHighMapBase + high_ram.run[0].base : 0;
    const bool high_absent = high_va == 0 || !mm::kpti::RootMapsVa(user, high_va, TableVirt);
    const bool kernel_has_high = high_va == 0 || mm::kpti::RootMapsVa(kernel_pml4, high_va, TableVirt);

    u64 code = 0;
    if (report.fault != mm::kpti::UserRootFault::kNone)
    {
        code = 0x100 | static_cast<u64>(report.fault);
    }
    else if (!text_absent)
    {
        code = 0x201;
    }
    else if (!stack_absent)
    {
        code = 0x202;
    }
    else if (!entry_present)
    {
        code = 0x203;
    }
    else if (!kernel_has_text)
    {
        code = 0x204;
    }
    else if (!roundtrips)
    {
        code = 0x205;
    }
    else if (!IstVectorsMatchEntryStub())
    {
        code = 0x206;
    }
    else if (!high_absent)
    {
        code = 0x207;
    }
    else if (!kernel_has_high)
    {
        code = 0x208;
    }

    if (code != 0)
    {
        KLOG_WARN_V("arch/kpti", "self-test FAIL code", code);
        KLOG_DEBUG_V("arch/kpti", "self-test offending index/va", report.index_or_va);
        SerialWrite("[kpti-selftest] FAIL code=");
        SerialWriteHex(code);
        SerialWrite(" at=");
        SerialWriteHex(report.index_or_va);
        SerialWrite("\n");
        KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0x6B700000ULL | code);
        return;
    }
    SerialWrite("[kpti-selftest] PASS user-root-leaves=");
    SerialWriteHex(report.leaves);
    SerialWrite(" idt=");
    SerialWriteHex(cnt_idt);
    SerialWrite(" syscall=");
    SerialWriteHex(cnt_syscall);
    SerialWrite(" exc=");
    SerialWriteHex(cnt_exc);
    SerialWrite(" exit=");
    SerialWriteHex(cnt_exit);
    SerialWrite(" paranoid=");
    SerialWriteHex(__atomic_load_n(&g_kpti_paranoid_entries, __ATOMIC_RELAXED));
    SerialWrite(" high-map=");
    SerialWrite(high_va == 0 ? "none" : "kernel-only");
    SerialWrite(" bad-iret=");
    SerialWriteHex(__atomic_load_n(&g_kpti_bad_iret_entries, __ATOMIC_RELAXED));
    SerialWrite(g_kpti_pcid != 0 ? " pcid=yes\n" : " pcid=no\n");
    KptiBadIretProbeMaybeStart();
}

} // namespace duetos::arch
