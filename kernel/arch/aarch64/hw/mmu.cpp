#include "arch/aarch64/hw/mmu.h"

#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/spinlock.h"
#include "arch/aarch64/mmu_arm64.h"
#include "core/panic.h"

/*
 * DuetOS - AArch64 final kernel translation tables (see mmu.h).
 */

extern "C"
{
    // linker.ld section bounds (VAs in the kernel window).
    extern char _kernel_start[];
    extern char _text_end[];
    extern char _rodata_end[];
    extern char _kernel_end[];

    // hw/mmu_switch.S
    void Aarch64ReplaceTtbr1(duetos::u64 new_ttbr1_pa, duetos::u64 kimage_voffset);
}

namespace duetos::arch::aarch64::hw
{

namespace
{

u64 g_kernel_pa = 0;

// tables[] is the first member, so aligning the object page-aligns every
// table in the pool (Arm64MmuMapper::Init requires a page-aligned PA).
alignas(4096) Arm64MmuMapper g_mapper;
IrqSpinLock g_runtime_lock; // runtime Map/Unmap after MmuInitFinal

constexpr u64 kTcrEpd0 = 1ULL << 7;

PageAttrs NormalRwXn()
{
    PageAttrs a{};
    a.attr_idx = MairIndex::kNormalWbWa;
    a.shareability = TcrShareability::kInnerShareable;
    a.ap = AccessPerm::kEl1RwEl0None;
    a.pxn = true;
    a.uxn = true;
    return a;
}

PageAttrs KernelText()
{
    PageAttrs a = NormalRwXn();
    a.ap = AccessPerm::kEl1RoEl0None;
    a.pxn = false;
    return a;
}

PageAttrs KernelRo()
{
    PageAttrs a = NormalRwXn();
    a.ap = AccessPerm::kEl1RoEl0None;
    return a;
}

PageAttrs DeviceRwXn()
{
    PageAttrs a{};
    a.attr_idx = MairIndex::kDevicenGnRnE;
    a.shareability = TcrShareability::kNonShareable;
    a.ap = AccessPerm::kEl1RwEl0None;
    a.pxn = true;
    a.uxn = true;
    return a;
}

[[noreturn]] void MapFailed(const char* what, u64 va, MmuStatus st)
{
    ConsoleWrite("[mmu] mapping failed: ");
    ConsoleWrite(what);
    ConsoleWrite(" status=");
    ConsoleWriteDec(static_cast<u64>(st));
    ConsoleWrite("\n");
    core::PanicWithValue("mm/mmu-a64", "final table build failed at VA", va);
}

// Map [va, va+size) -> [pa, pa+size); 2 MiB blocks where both sides are
// aligned and enough remains, 4 KiB pages otherwise. `size` and both
// addresses must be page aligned.
void MapRange(const char* what, u64 va, u64 pa, u64 size, const PageAttrs& attrs, bool tolerate_existing)
{
    u64 off = 0;
    while (off < size)
    {
        const u64 v = va + off;
        const u64 p = pa + off;
        const u64 remaining = size - off;
        MmuStatus st = MmuStatus::kOk;
        u64 step = kArm64PageSize;
        if (((v | p) & kArm64Block2MMask) == 0 && remaining >= kArm64Block2MSize)
        {
            st = g_mapper.Map2M(v, p, attrs);
            step = kArm64Block2MSize;
        }
        else
        {
            st = g_mapper.Map4K(v, p, attrs);
        }
        if (st != MmuStatus::kOk && !(tolerate_existing && st == MmuStatus::kAlreadyMapped))
        {
            MapFailed(what, v, st);
        }
        off += step;
    }
}

u64 MinU64(u64 a, u64 b)
{
    return (a < b) ? a : b;
}

u64 MaxU64(u64 a, u64 b)
{
    return (a > b) ? a : b;
}

// Direct map of RAM [base, end): RW XN except the overlap with
// [ro_base, ro_end), which is RO XN.
void MapDirectRam(u64 base, u64 end, u64 ro_base, u64 ro_end, MmuSummary* s)
{
    const u64 lo_end = MinU64(end, ro_base);
    if (lo_end > base)
    {
        MapRange("direct map RAM", kPhysMapBase + base, base, lo_end - base, NormalRwXn(), false);
    }
    const u64 ro_b = MaxU64(base, ro_base);
    const u64 ro_e = MinU64(end, ro_end);
    if (ro_e > ro_b)
    {
        MapRange("direct map kernel RO alias", kPhysMapBase + ro_b, ro_b, ro_e - ro_b, KernelRo(), false);
        s->kernel_alias_ro_bytes += ro_e - ro_b;
    }
    const u64 hi_b = MaxU64(base, ro_end);
    if (end > hi_b)
    {
        MapRange("direct map RAM", kPhysMapBase + hi_b, hi_b, end - hi_b, NormalRwXn(), false);
    }
}

void MapDevice(const char* what, u64 pa, u64 size)
{
    if (pa == 0 || size == 0)
    {
        return;
    }
    const u64 base = pa & ~kArm64PageMask;
    const u64 end = (pa + size + kArm64PageMask) & ~kArm64PageMask;
    MapRange(what, kPhysMapBase + base, base, end - base, DeviceRwXn(), true);
}

u64 MapKernelSegment(const char* what, const char* start, const char* end, const PageAttrs& attrs)
{
    const u64 va = reinterpret_cast<u64>(start);
    const u64 size = static_cast<u64>(end - start);
    if ((va & kArm64PageMask) != 0 || (size & kArm64PageMask) != 0)
    {
        core::PanicWithValue("mm/mmu-a64", "kernel segment not page aligned", va);
    }
    // 4 KiB pages only: W^X boundaries are page granular.
    for (u64 off = 0; off < size; off += kArm64PageSize)
    {
        const MmuStatus st = g_mapper.Map4K(va + off, KernelImageVirtToPhys(start + off), attrs);
        if (st != MmuStatus::kOk)
        {
            MapFailed(what, va + off, st);
        }
    }
    return size / kArm64PageSize;
}

void ExpectTranslation(const char* what, u64 va, AccessType access, u64 want_pa)
{
    const TranslateResult r = g_mapper.TranslateVa(va, access, ExecLevel::kEl1);
    if (r.status != MmuStatus::kOk || r.phys_addr != want_pa)
    {
        ConsoleWrite("[mmu] self-check failed: ");
        ConsoleWrite(what);
        ConsoleWrite(" pa=");
        ConsoleWriteHex(r.phys_addr);
        ConsoleWrite(" want=");
        ConsoleWriteHex(want_pa);
        ConsoleWrite("\n");
        core::PanicWithValue("mm/mmu-a64", "final tables disagree with intent at VA", va);
    }
}

void ExpectDenied(const char* what, u64 va, AccessType access)
{
    const TranslateResult r = g_mapper.TranslateVa(va, access, ExecLevel::kEl1);
    if (r.status == MmuStatus::kOk)
    {
        ConsoleWrite("[mmu] self-check failed (access allowed): ");
        ConsoleWrite(what);
        ConsoleWrite("\n");
        core::PanicWithValue("mm/mmu-a64", "W^X violation in final tables at VA", va);
    }
}

} // namespace

void SetKernelPhysBase(u64 pa)
{
    g_kernel_pa = pa;
}

u64 KernelPhysBase()
{
    return g_kernel_pa;
}

u64 KernelImageVirtToPhys(const void* va)
{
    return reinterpret_cast<u64>(va) - kKernelVBase + g_kernel_pa;
}

u64 MmuKernelTtbr0()
{
    return g_mapper.Ttbr0El1();
}

void MmuEnableTtbr0Walks()
{
    const u64 daif = IrqSaveDisable();
    DUETOS_A64_WRITE_SYSREG(ttbr0_el1, g_mapper.Ttbr0El1()); // empty root, ASID 0
    Isb();
    DUETOS_A64_WRITE_SYSREG(tcr_el1, DUETOS_A64_READ_SYSREG(tcr_el1) & ~kTcrEpd0);
    Isb();
    asm volatile("tlbi vmalle1\n\tdsb nsh\n\tisb" ::: "memory");
    IrqRestore(daif);
}

bool MmuMapKernelPage(u64 va, u64 pa)
{
    MmuStatus st = MmuStatus::kOk;
    {
        IrqSpinGuard guard(g_runtime_lock);
        st = g_mapper.Map4K(va, pa, NormalRwXn());
    }
    // Table and leaf stores reach the walkers of every CPU before the
    // caller publishes the VA (e.g. by enqueueing a thread on it).
    DsbIshSt();
    Isb();
    return st == MmuStatus::kOk;
}

u64 MmuUnmapKernelPage(u64 va)
{
    u64 pa = 0;
    {
        IrqSpinGuard guard(g_runtime_lock);
        const TranslateResult r = g_mapper.TranslateVa(va, AccessType::kRead, ExecLevel::kEl1);
        if (r.status != MmuStatus::kOk || g_mapper.Unmap4K(va) != MmuStatus::kOk)
        {
            return 0;
        }
        pa = r.phys_addr;
    }
    const u64 op = (va >> 12) & ((1ULL << 44) - 1);
    asm volatile("dsb ishst\n\ttlbi vaae1is, %0\n\tdsb ish\n\tisb" ::"r"(op) : "memory");
    return pa;
}

u32 MmuFreeTablePages()
{
    IrqSpinGuard guard(g_runtime_lock);
    return g_mapper.FreeTablePages();
}

MmuSummary MmuInitFinal(const PlatformInfo& info, u64 kernel_pa)
{
    if (reinterpret_cast<u64>(_kernel_start) != kKernelVBase)
    {
        core::PanicWithValue("mm/mmu-a64", "_kernel_start is not at kKernelVBase",
                             reinterpret_cast<u64>(_kernel_start));
    }
    SetKernelPhysBase(kernel_pa);

    const MmuStatus init_st = g_mapper.Init(KernelImageVirtToPhys(&g_mapper.tables[0][0]));
    if (init_st != MmuStatus::kOk)
    {
        MapFailed("mapper init", 0, init_st);
    }

    MmuSummary s{};
    s.kernel_pages_rx = MapKernelSegment("kernel .text", _kernel_start, _text_end, KernelText());
    s.kernel_pages_ro = MapKernelSegment("kernel .rodata", _text_end, _rodata_end, KernelRo());
    s.kernel_pages_rw = MapKernelSegment("kernel .data/.bss/stack", _rodata_end, _kernel_end, NormalRwXn());

    // The direct-map alias of the kernel's .text/.rodata is read-only and
    // never executable: the only writable, executable-free view of kernel
    // code is gone. .data/.bss/.pgtbl/.stack keep an RW XN alias.
    const u64 ro_pa = kernel_pa;
    const u64 ro_pa_end = kernel_pa + static_cast<u64>(_rodata_end - _kernel_start);
    for (u32 i = 0; i < info.mem_count; ++i)
    {
        const u64 base = (info.mem[i].base + kArm64PageMask) & ~kArm64PageMask;
        const u64 end = (info.mem[i].base + info.mem[i].size) & ~kArm64PageMask;
        if (end > base)
        {
            MapDirectRam(base, end, ro_pa, ro_pa_end, &s);
            s.direct_map_bytes += end - base;
        }
    }

    MapDevice("PL011", ConsolePhysBase(), 0x1000);
    MapDevice("GIC distributor", info.gicd_pa, info.gicd_size);
    MapDevice("GIC cpu/redistributor", info.gic_cpu_pa, info.gic_cpu_size);
    if (info.gic_v2m_found)
    {
        MapDevice("GICv2m MSI frame", info.gic_v2m_pa, info.gic_v2m_size);
    }
    if (info.gic_its_found)
    {
        MapDevice("GICv3 ITS", info.gic_its_pa, info.gic_its_size);
    }
    for (u32 i = 0; i < info.virtio_count; ++i)
    {
        MapDevice("virtio-mmio", info.virtio[i].pa, info.virtio[i].size);
    }
    if (info.pci_found)
    {
        // Whole ECAM window (2 MiB blocks where aligned) + the first 2 MiB
        // of the 32-bit MMIO window, where pci.cpp assigns BARs.
        MapDevice("PCIe ECAM", info.pci_ecam_pa, info.pci_ecam_size);
        if (info.pci_mmio32_size != 0)
        {
            MapDevice("PCIe MMIO32 window", info.pci_mmio32_pa, MinU64(info.pci_mmio32_size, kArm64Block2MSize));
        }
    }

    // Software walk of the new tables before the hardware ever sees them.
    const u64 text_va = reinterpret_cast<u64>(_kernel_start);
    const u64 rw_va = reinterpret_cast<u64>(_rodata_end);
    ExpectTranslation("kernel text exec", text_va, AccessType::kExecute, kernel_pa);
    ExpectTranslation("kernel data write", rw_va, AccessType::kWrite, KernelImageVirtToPhys(_rodata_end));
    ExpectDenied("kernel text write", text_va, AccessType::kWrite);
    ExpectDenied("kernel data exec", rw_va, AccessType::kExecute);
    ExpectDenied("direct-map alias of kernel text write", kPhysMapBase + kernel_pa, AccessType::kWrite);
    ExpectDenied("direct-map alias of kernel text exec", kPhysMapBase + kernel_pa, AccessType::kExecute);
    ExpectTranslation("direct-map alias of kernel text read", kPhysMapBase + kernel_pa, AccessType::kRead, kernel_pa);
    ExpectTranslation("direct map DTB", kPhysMapBase + (info.dtb_pa & ~kArm64PageMask), AccessType::kRead,
                      info.dtb_pa & ~kArm64PageMask);

    s.ttbr1_pa = g_mapper.Ttbr1El1();
    s.table_pages_used = g_mapper.UsedTablePages();

    // Publish the tables to the walker, then swap TTBR1 from the identity
    // alias and retire TTBR0.
    DsbIshSt();
    const u64 daif = IrqSaveDisable();
    Aarch64ReplaceTtbr1(s.ttbr1_pa, kKernelVBase - kernel_pa);
    const u64 tcr = DUETOS_A64_READ_SYSREG(tcr_el1);
    DUETOS_A64_WRITE_SYSREG(tcr_el1, tcr | kTcrEpd0);
    DUETOS_A64_WRITE_SYSREG(ttbr0_el1, g_mapper.Ttbr0El1()); // empty root, walks disabled anyway
    Isb();
    asm volatile("tlbi vmalle1\n\tdsb ish\n\tisb" ::: "memory");
    IrqRestore(daif);
    return s;
}

} // namespace duetos::arch::aarch64::hw
