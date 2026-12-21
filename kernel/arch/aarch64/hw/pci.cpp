#include "arch/aarch64/hw/pci.h"

#include "arch/aarch64/cache.h"
#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/gic.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/its.h"
#include "arch/aarch64/hw/pci_bounds.h"
#include "arch/aarch64/hw/percpu.h"
#include "arch/aarch64/hw/sched.h"
#include "arch/aarch64/hw/timer.h"
#include "arch/arch_serial.h"
#include "mm/frame_allocator.h"

/*
 * DuetOS - AArch64 PCIe ECAM enumeration (see pci.h).
 *
 * References: PCI Express Base 4.0 section 7.2.2 (ECAM), PCI Local Bus 3.0
 * section 6.2.5 (BAR sizing), PCI Local Bus 3.0 section 6.8.2 (MSI-X),
 * Virtual I/O Device 1.2 section 4.1.4 (virtio-pci capabilities, common
 * configuration layout) and 4.1.5.1.2 (MSI-X vector configuration), ARM
 * Server Base System Architecture GICv2m (MSI_TYPER / MSI_SETSPI_NS).
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

constexpr u32 kCfgId = 0x00;
constexpr u32 kCfgCommand = 0x04; // command (low 16) + status (high 16)
constexpr u32 kCfgClass = 0x08;
constexpr u32 kCfgHeader = 0x0C;
constexpr u32 kCfgBar0 = 0x10;
constexpr u32 kCfgCapPtr = 0x34;
constexpr u32 kCfgIntLine = 0x3C;          // interrupt line (7:0) + interrupt pin (15:8)
constexpr u32 kCommandBusMaster = 1u << 2; // the device may DMA (QEMU gates virtqueue access on it)
constexpr u32 kCommandIntxDisable = 1u << 10;
constexpr u8 kCapIdMsix = 0x11;
constexpr u16 kVirtioRngDevice = 0x1044;
constexpr u32 kStatusCapList = 1u << (16 + 4);
constexpr u32 kCommandMemory = 1u << 1;
constexpr u16 kVendorVirtio = 0x1AF4;
constexpr u16 kVirtioModernBase = 0x1040;
constexpr u8 kCapIdVendor = 0x09;
constexpr u64 kMmio32Mapped = 2ULL << 20; // mmu.cpp maps this much of the window

struct VirtioCap
{
    bool present;
    u8 bar;
    u32 offset;
    u32 length;
};

u64 g_ecam_va = 0;
u32 g_bus_start = 0;

u64 CfgVa(u32 bus, u32 dev, u32 fn)
{
    return g_ecam_va +
           ((static_cast<u64>(bus - g_bus_start) << 20) | (static_cast<u64>(dev) << 15) | (static_cast<u64>(fn) << 12));
}

u32 Cfg32(u64 fva, u32 off)
{
    return MmioRead32(fva + off);
}

void CfgW32(u64 fva, u32 off, u32 v)
{
    MmioWrite32(fva + off, v);
}

const char* ClassName(u32 class_code)
{
    const u32 cls = class_code >> 16;
    const u32 sub = (class_code >> 8) & 0xFFu;
    if (cls == 0x06 && sub == 0x00)
    {
        return "host bridge";
    }
    switch (cls)
    {
    case 0x01:
        return "storage";
    case 0x02:
        return "network";
    case 0x03:
        return "display";
    case 0x06:
        return "bridge";
    case 0x0C:
        return "serial bus";
    case 0x00:
    case 0xFF:
        return "unclassified";
    default:
        return "other";
    }
}

const char* VirtioName(u16 device)
{
    switch (device - kVirtioModernBase)
    {
    case 1:
        return "net";
    case 2:
        return "blk";
    case 3:
        return "console";
    case 4:
        return "rng";
    default:
        return "device";
    }
}

void WriteBdf(u32 bus, u32 dev, u32 fn)
{
    static constexpr char kHex[] = "0123456789abcdef";
    ConsolePutc(kHex[(bus >> 4) & 0xF]);
    ConsolePutc(kHex[bus & 0xF]);
    ConsolePutc(':');
    ConsolePutc(kHex[(dev >> 4) & 0xF]);
    ConsolePutc(kHex[dev & 0xF]);
    ConsolePutc('.');
    ConsolePutc(kHex[fn & 0x7]);
}

void WriteHex16(u32 v)
{
    static constexpr char kHex[] = "0123456789abcdef";
    for (int s = 12; s >= 0; s -= 4)
    {
        ConsolePutc(kHex[(v >> s) & 0xF]);
    }
}

// Size BAR `bar` (memory decode must be off). Returns its size (0 if
// unimplemented, I/O, or malformed) and whether it is 64-bit.
u64 SizeBar(u64 fva, u32 bar, bool* is64)
{
    *is64 = false;
    if (bar >= 6u)
    {
        return 0;
    }
    const u32 off = kCfgBar0 + 4 * bar;
    const u32 orig = Cfg32(fva, off);
    if ((orig & 1u) != 0)
    {
        return 0; // I/O space
    }
    const bool wide = (orig & 0x6u) == 0x4u;
    if ((orig & 0x6u) == 0x6u || (wide && bar >= 5u))
    {
        // Reserved encoding or BAR5 claiming 64-bit (would probe 0x28 Cardbus CIS).
        return 0;
    }
    *is64 = wide;
    CfgW32(fva, off, 0xFFFFFFFFu);
    const u32 lo = Cfg32(fva, off) & ~0xFu;
    CfgW32(fva, off, orig);
    u64 mask = 0xFFFFFFFF00000000ULL | lo;
    if (wide)
    {
        const u32 orig_hi = Cfg32(fva, off + 4);
        CfgW32(fva, off + 4, 0xFFFFFFFFu);
        const u32 hi = Cfg32(fva, off + 4);
        CfgW32(fva, off + 4, orig_hi);
        mask = (static_cast<u64>(hi) << 32) | lo;
    }
    if ((!wide && lo == 0u) || mask == 0ULL)
    {
        return 0;
    }
    const u64 size = ~mask + 1ULL;
    if (size == 0ULL || (size & (size - 1ULL)) != 0ULL || mask != ~(size - 1ULL))
    {
        return 0;
    }
    return size;
}

struct Window
{
    u64 cpu_pa;
    u64 bus;
    u64 size;
    u64 next; // next free bus address
};

// A function's memory BARs after assignment (bar_va 0 = not assigned).
struct FnBars
{
    u64 fva;
    u32 bus;
    u32 dev;
    u32 fn;
    u64 bar_bus[6];
    u64 bar_va[6];
    u64 bar_size[6];
    bool bar_is64[6];
};

// Size and place every memory BAR of the function in the mapped part of
// the 32-bit window (memory decode must be off). A BAR that does not fit
// stays unassigned.
void AssignBars(FnBars* fb, Window* win)
{
    for (u32 bar = 0; bar < 6; ++bar)
    {
        bool is64 = false;
        const u64 size = SizeBar(fb->fva, bar, &is64);
        u64 addr = 0;
        if (size != 0 && AlignUpInWindow(win->bus, win->size, kMmio32Mapped, win->next, size, &addr))
        {
            const u64 win_off = addr - win->bus;
            if (win->cpu_pa <= (~0ULL - win_off) && (win->cpu_pa + win_off) <= (~0ULL - size))
            {
                const u32 off = kCfgBar0 + 4 * bar;
                CfgW32(fb->fva, off, static_cast<u32>(addr));
                if (is64)
                {
                    CfgW32(fb->fva, off + 4, static_cast<u32>(addr >> 32));
                }
                win->next = addr + size;
                fb->bar_bus[bar] = addr;
                fb->bar_size[bar] = size;
                fb->bar_is64[bar] = is64;
                fb->bar_va[bar] = reinterpret_cast<u64>(PhysToVirt(win->cpu_pa + win_off));
            }
        }
        if (is64)
        {
            ++bar; // the upper half of a 64-bit BAR
        }
    }
}

// ---- virtio-pci virtqueue + interrupt (virtio-rng) -----------------------

// Common configuration structure (virtio 1.2 4.1.4.3), byte offsets.
namespace vcc
{
constexpr u64 kDeviceFeatureSelect = 0x00;
constexpr u64 kDeviceFeature = 0x04;
constexpr u64 kDriverFeatureSelect = 0x08;
constexpr u64 kDriverFeature = 0x0C;
constexpr u64 kConfigMsixVector = 0x10;
constexpr u64 kDeviceStatus = 0x14;
constexpr u64 kQueueSelect = 0x16;
constexpr u64 kQueueSize = 0x18;
constexpr u64 kQueueMsixVector = 0x1A;
constexpr u64 kQueueEnable = 0x1C;
constexpr u64 kQueueNotifyOff = 0x1E;
constexpr u64 kQueueDesc = 0x20;
constexpr u64 kQueueDriver = 0x28;
constexpr u64 kQueueDevice = 0x30;
constexpr u64 kCommonCfgMinProbeBytes = 0x16;
constexpr u64 kCommonCfgMinVqBytes = 0x38; // includes 8-byte queue_device at 0x30..0x37
} // namespace vcc

inline void PciCpuYield()
{
#if defined(__aarch64__)
    asm volatile("yield" ::: "memory");
#endif
}

constexpr u8 kStAcknowledge = 1;
constexpr u8 kStDriver = 2;
constexpr u8 kStDriverOk = 4;
constexpr u8 kStFeaturesOk = 8;
constexpr u16 kNoVector = 0xFFFF;
constexpr u16 kDescWrite = 2;
constexpr u16 kRngQueueSize = 8;
constexpr u32 kRngRequests = 2;
constexpr u32 kRngBytes = 64;
constexpr u64 kRngTimeoutTicks = 200;
constexpr u64 kV2mTyper = 0x008;    // GICv2m MSI_TYPER: [25:16] first SPI, [9:0] count
constexpr u64 kV2mSetSpiNs = 0x040; // GICv2m MSI_SETSPI_NS: write the SPI's INTID

struct Desc
{
    u64 addr;
    u32 len;
    u16 flags;
    u16 next;
};
static_assert(sizeof(Desc) == 16, "virtq descriptor is 16 bytes");

void W8(u64 va, u8 v)
{
    *reinterpret_cast<volatile u8*>(va) = v;
}

u8 R8(u64 va)
{
    return *reinterpret_cast<volatile const u8*>(va);
}

void W16(u64 va, u16 v)
{
    *reinterpret_cast<volatile u16*>(va) = v;
}

u16 R16(u64 va)
{
    return *reinterpret_cast<volatile const u16*>(va);
}

// 64-bit common-config fields as two 32-bit halves (virtio 1.2 4.1.3.1).
void W64(u64 va, u64 v)
{
    MmioWrite32(va, static_cast<u32>(v));
    MmioWrite32(va + 4, static_cast<u32>(v >> 32));
}

// The rng queue interrupt. MSI-X: the GICv2m SPI is edge-triggered and
// only ours; an ITS LPI is edge (message) and only ours. INTx: a level-triggered SPI shared per interrupt-map line;
// reading the ISR byte acknowledges the device (deasserts INTx) and tells
// whether the interrupt was ours.
struct PciIrq
{
    Thread* waiter;
    u64 irqs;
    u32 cpu_mask;
    u64 isr_va; // 0 with MSI-X
    u32 not_ours;
};

PciIrq g_rng_irq{};

void OnRngIrq(void* ctx, u32 /*intid*/)
{
    auto* q = static_cast<PciIrq*>(ctx);
    if (q->isr_va != 0 && (R8(q->isr_va) & 1u) == 0)
    {
        __atomic_fetch_add(&q->not_ours, 1u, __ATOMIC_RELAXED);
        return;
    }
    __atomic_fetch_or(&q->cpu_mask, 1u << ThisCpu()->index, __ATOMIC_RELAXED);
    __atomic_fetch_add(&q->irqs, 1u, __ATOMIC_RELAXED);
    Thread* w = __atomic_load_n(&q->waiter, __ATOMIC_ACQUIRE);
    if (w != nullptr)
    {
        Wake(w);
    }
}

// INTx line of (bus, dev, fn) through the host bridge's interrupt-map.
const PciIntMapEntry* LookupIntx(const PlatformInfo& info, u32 bus, u32 dev, u32 fn, u32 pin)
{
    const u32 child[4] = {(bus << 16) | (dev << 11) | (fn << 8), 0, 0, pin};
    for (u32 i = 0; i < info.pci_intmap_count; ++i)
    {
        const PciIntMapEntry& e = info.pci_intmap[i];
        const u32 key[4] = {e.child_addr[0], e.child_addr[1], e.child_addr[2], e.pin};
        bool match = true;
        for (u32 k = 0; k < 4 && match; ++k)
        {
            match = (child[k] & info.pci_intmap_mask[k]) == (key[k] & info.pci_intmap_mask[k]);
        }
        if (match)
        {
            return &e;
        }
    }
    return nullptr;
}

// Bring the virtio-rng function up as a driver (FEATURES_OK, one
// virtqueue, DRIVER_OK), with its queue interrupt delivered as MSI-X
// through the GICv3 ITS (an LPI) or the GICv2m frame (an SPI) when the DTB
// has one and the msi-map covers the function, else as legacy INTx
// through the interrupt-map. Posts kRngRequests device-writable buffers
// one at a time and sleeps until the interrupt reports each completion.
bool RngVirtqueueTest(const PlatformInfo& info, const FnBars& fb, const VirtioCap* caps, u32 notify_mult, u32 msix_cap)
{
    const u64 fva = fb.fva;
    if (!caps[1].present || !caps[2].present || !caps[3].present || caps[1].bar >= 6u || caps[2].bar >= 6u ||
        caps[3].bar >= 6u)
    {
        ConsoleWrite("[virtio-pci] rng virtqueue FAIL: capability span outside assigned BAR\n");
        return false;
    }
    const VirtioCap& c1 = caps[1];
    const VirtioCap& c2 = caps[2];
    const VirtioCap& c3 = caps[3];
    const u64 c_min = vcc::kCommonCfgMinVqBytes;
    const bool c_ok = VirtioCapSpanValid(fb.bar_va[c1.bar], fb.bar_size[c1.bar], c1.offset, c1.length, c_min, 4ULL);
    const bool n_ok = VirtioCapSpanValid(fb.bar_va[c2.bar], fb.bar_size[c2.bar], c2.offset, c2.length, 2u, 2ULL);
    const bool i_ok = VirtioCapSpanValid(fb.bar_va[c3.bar], fb.bar_size[c3.bar], c3.offset, c3.length, 1u, 1ULL);
    if (!c_ok || !n_ok || !i_ok)
    {
        ConsoleWrite("[virtio-pci] rng virtqueue FAIL: capability span outside assigned BAR\n");
        return false;
    }
    const u64 common = fb.bar_va[caps[1].bar] + caps[1].offset;
    const u64 isr_va = fb.bar_va[caps[3].bar] + caps[3].offset;

    // Interrupt source.
    bool use_msix = false;
    u32 intid = 0;
    bool edge = false;
    u32 v2m_spis = 0;
    u32 msix_table_size = 0;
    u64 msix_table_va = 0;
    // GICv3 ITS: DeviceID = the requester ID through the msi-map.
    const u32 rid = (fb.bus << 8) | (fb.dev << 3) | fb.fn;
    const bool its_ok = info.gic_its_found && ItsGetInfo().up && msix_cap != 0 && PciCapOffsetValid(msix_cap, 12u) &&
                        info.pci_msi_map_found && info.pci_msi_phandle == info.gic_its_phandle &&
                        rid >= info.pci_msi_rid_base && rid - info.pci_msi_rid_base < info.pci_msi_length;
    const u32 its_device_id = its_ok ? rid - info.pci_msi_rid_base + info.pci_msi_base : 0;
    bool use_its = false;
    u64 its_doorbell = 0;
    const u32 target = CpuCountOnline() > 1 ? 1u : 0u;
    if (its_ok)
    {
        const u32 table = Cfg32(fva, msix_cap + 4);
        const u32 bir = table & 0x7u;
        const u32 table_off = table & ~0x7u;
        const u32 entries = ((Cfg32(fva, msix_cap) >> 16) & 0x7FFu) + 1u;
        if (bir < 6 && fb.bar_va[bir] != 0)
        {
            if (!MsixTableSpanValid(fb.bar_va[bir], fb.bar_size[bir], table_off, entries))
            {
                ConsoleWrite("[virtio-pci] rng virtqueue FAIL: MSI-X table outside assigned BAR\n");
                return false;
            }
            msix_table_size = entries;
            msix_table_va = fb.bar_va[bir] + table_off;
            use_its = true;
            use_msix = true;
            edge = true;
        }
    }
    if (!use_msix && info.gic_v2m_found && msix_cap != 0 && PciCapOffsetValid(msix_cap, 12u))
    {
        const u64 v2m_va = reinterpret_cast<u64>(PhysToVirt(info.gic_v2m_pa));
        const u32 typer = MmioRead32(v2m_va + kV2mTyper);
        const u32 table = Cfg32(fva, msix_cap + 4);
        const u32 bir = table & 0x7u;
        const u32 table_off = table & ~0x7u;
        const u32 entries = ((Cfg32(fva, msix_cap) >> 16) & 0x7FFu) + 1u;
        v2m_spis = typer & 0x3FFu;
        if (v2m_spis != 0 && bir < 6 && fb.bar_va[bir] != 0)
        {
            if (!MsixTableSpanValid(fb.bar_va[bir], fb.bar_size[bir], table_off, entries))
            {
                ConsoleWrite("[virtio-pci] rng virtqueue FAIL: MSI-X table outside assigned BAR\n");
                return false;
            }
            msix_table_size = entries;
            use_msix = true;
            intid = (typer >> 16) & 0x3FFu;
            edge = true;
            msix_table_va = fb.bar_va[bir] + table_off;
        }
    }
    u32 pin = 0;
    if (!use_msix)
    {
        pin = (Cfg32(fva, kCfgIntLine) >> 8) & 0xFFu;
        const PciIntMapEntry* e = (pin >= 1 && pin <= 4) ? LookupIntx(info, fb.bus, fb.dev, fb.fn, pin) : nullptr;
        if (e == nullptr)
        {
            ConsoleWrite("[virtio-pci] rng virtqueue FAIL: no MSI-X frame and no interrupt-map entry for INT pin ");
            ConsoleWriteDec(pin);
            ConsoleWrite("\n");
            return false;
        }
        intid = e->intid;
        edge = e->edge;
    }

    // Device initialization (virtio 1.2 3.1.1).
    W8(common + vcc::kDeviceStatus, 0);
    for (u32 spins = 0; R8(common + vcc::kDeviceStatus) != 0; ++spins)
    {
        if (spins > 1000000u)
        {
            ConsoleWrite("[virtio-pci] rng virtqueue FAIL: reset did not complete\n");
            return false;
        }
        PciCpuYield();
    }
    W8(common + vcc::kDeviceStatus, kStAcknowledge);
    W8(common + vcc::kDeviceStatus, kStAcknowledge | kStDriver);
    MmioWrite32(common + vcc::kDeviceFeatureSelect, 1);
    const u32 feat_hi = MmioRead32(common + vcc::kDeviceFeature);
    MmioWrite32(common + vcc::kDriverFeatureSelect, 0);
    MmioWrite32(common + vcc::kDriverFeature, 0);
    MmioWrite32(common + vcc::kDriverFeatureSelect, 1);
    MmioWrite32(common + vcc::kDriverFeature, feat_hi & 1u); // VIRTIO_F_VERSION_1 only
    W8(common + vcc::kDeviceStatus, kStAcknowledge | kStDriver | kStFeaturesOk);
    if ((R8(common + vcc::kDeviceStatus) & kStFeaturesOk) == 0)
    {
        ConsoleWrite("[virtio-pci] rng virtqueue FAIL: FEATURES_OK not accepted\n");
        W8(common + vcc::kDeviceStatus, 0);
        return false;
    }

    // Interrupt plumbing before the queue is enabled.
    g_rng_irq = PciIrq{};
    g_rng_irq.isr_va = use_msix ? 0 : isr_va;
    const u32 cmd = Cfg32(fva, kCfgCommand) & 0xFFFFu;
    if (use_its)
    {
        // MAPD/MAPTI/INV/SYNC: (DeviceID, EventID 0) -> a fresh LPI on the
        // target CPU's collection, handler installed first.
        intid = ItsMapMsi(its_device_id, 0, target, &OnRngIrq, &g_rng_irq, &its_doorbell);
        if (intid == 0)
        {
            ConsoleWrite("[virtio-pci] rng virtqueue FAIL: ITS refused DeviceID ");
            ConsoleWriteDec(its_device_id);
            ConsoleWrite("\n");
            W8(common + vcc::kDeviceStatus, 0);
            return false;
        }
    }
    if (!use_its && !GicEnableIrq(intid, edge, &OnRngIrq, &g_rng_irq))
    {
        ConsoleWrite("[virtio-pci] rng virtqueue FAIL: GIC refused INTID ");
        ConsoleWriteDec(intid);
        ConsoleWrite("\n");
        W8(common + vcc::kDeviceStatus, 0);
        return false;
    }
    if (use_msix)
    {
        // Table entry 0: address = the doorbell (GITS_TRANSLATER or
        // MSI_SETSPI_NS), data = EventID 0 or the SPI's INTID, unmasked;
        // then MSI-X enable with the function mask clear.
        const u64 msi_addr = use_its ? its_doorbell : info.gic_v2m_pa + kV2mSetSpiNs;
        MmioWrite32(msix_table_va + 0, static_cast<u32>(msi_addr));
        MmioWrite32(msix_table_va + 4, static_cast<u32>(msi_addr >> 32));
        MmioWrite32(msix_table_va + 8, use_its ? 0u : intid);
        MmioWrite32(msix_table_va + 12, 0);
        const u32 w0 = Cfg32(fva, msix_cap);
        CfgW32(fva, msix_cap, (w0 & ~(1u << 30)) | (1u << 31)); // ctrl bit 15 enable, bit 14 mask
        CfgW32(fva, kCfgCommand, cmd | kCommandBusMaster | kCommandIntxDisable);
    }
    else
    {
        CfgW32(fva, kCfgCommand, (cmd | kCommandBusMaster) & ~kCommandIntxDisable);
    }
    // An LPI goes to its collection's CPU (checked from the IRQ CPU mask
    // below); an SPI is re-routed through GICD_ITARGETSR / GICD_IROUTER.
    bool routed = use_its || (GicSetSpiTarget(intid, target) && GicSpiTarget(intid) == target);

    W16(common + vcc::kConfigMsixVector, kNoVector);
    W16(common + vcc::kQueueSelect, 0);
    const u16 qmax = R16(common + vcc::kQueueSize);
    const u16 qsize = qmax < kRngQueueSize ? qmax : kRngQueueSize;
    W16(common + vcc::kQueueSize, qsize);
    const u16 want_vec = use_msix ? 0 : kNoVector;
    W16(common + vcc::kQueueMsixVector, want_vec);
    const u16 got_vec = R16(common + vcc::kQueueMsixVector);
    if (qsize == 0 || got_vec != want_vec)
    {
        ConsoleWrite("[virtio-pci] rng virtqueue FAIL: queue size ");
        ConsoleWriteDec(qmax);
        ConsoleWrite(", MSI-X vector read back ");
        ConsoleWriteHex(got_vec);
        ConsoleWrite("\n");
        W8(common + vcc::kDeviceStatus, 0);
        return false;
    }
    auto ring = mm::AllocateFrame();
    auto bufs = mm::AllocateFrame();
    if (!ring.has_value() || !bufs.has_value())
    {
        if (ring.has_value())
        {
            mm::FreeFrame(ring.value());
        }
        if (bufs.has_value())
        {
            mm::FreeFrame(bufs.value());
        }
        ConsoleWrite("[virtio-pci] rng virtqueue FAIL: out of frames\n");
        W8(common + vcc::kDeviceStatus, 0);
        return false;
    }
    // One frame: descriptors at 0, avail ring at 256, used ring at 1024.
    auto* rbase = static_cast<u8*>(PhysToVirt(ring.value()));
    auto* bbase = static_cast<u8*>(PhysToVirt(bufs.value()));
    for (u64 i = 0; i < kPageSize; ++i)
    {
        rbase[i] = 0;
        bbase[i] = 0;
    }
    auto* desc = reinterpret_cast<Desc*>(rbase);
    auto* avail = reinterpret_cast<volatile u16*>(rbase + 256);
    const auto* used = reinterpret_cast<const volatile u8*>(rbase + 1024);
    DcacheCleanRange(rbase, kPageSize);
    DcacheCleanRange(bbase, kPageSize);

    const u16 q_notify_off = R16(common + vcc::kQueueNotifyOff);
    u64 notify_va = 0;
    if (!VirtioNotifyVaValid(fb.bar_va[caps[2].bar], fb.bar_size[caps[2].bar], caps[2].offset, caps[2].length,
                             q_notify_off, notify_mult, &notify_va))
    {
        ConsoleWrite("[virtio-pci] rng virtqueue FAIL: notify offset outside assigned BAR\n");
        W8(common + vcc::kDeviceStatus, 0);
        bool reset_ok = false;
        for (u32 spins = 0; !reset_ok && spins < 1000000u; ++spins)
        {
            reset_ok = R8(common + vcc::kDeviceStatus) == 0;
        }
        if (reset_ok)
        {
            mm::FreeFrame(ring.value());
            mm::FreeFrame(bufs.value());
        }
        return false;
    }
    W64(common + vcc::kQueueDesc, ring.value());
    W64(common + vcc::kQueueDriver, ring.value() + 256);
    W64(common + vcc::kQueueDevice, ring.value() + 1024);
    W16(common + vcc::kQueueEnable, 1);
    W8(common + vcc::kDeviceStatus, kStAcknowledge | kStDriver | kStFeaturesOk | kStDriverOk);

    // kRngRequests requests, one in flight, each completion by interrupt.
    __atomic_store_n(&g_rng_irq.waiter, CurrentThread(), __ATOMIC_RELEASE);
    u16 last_used = 0;
    u32 done = 0;
    u32 got_bytes[kRngRequests] = {};
    for (u32 r = 0; r < kRngRequests; ++r)
    {
        const u64 boff = r * 2048u;
        desc[0] = Desc{bufs.value() + boff, kRngBytes, kDescWrite, 0};
        DcacheCleanRange(desc, sizeof(Desc));
        DsbSy();
        avail[2 + (r % qsize)] = 0;
        DsbSy();
        avail[1] = static_cast<u16>(r + 1);
        DcacheCleanRange(avail, 4 + 2 * kRngQueueSize);
        DsbSy();
        W16(notify_va, 0);
        // Complete = the used ring advanced AND this request's interrupt
        // arrived (an MSI can land on its CPU after the used-ring write is
        // already visible here).
        const u64 deadline = TimerTicks() + kRngTimeoutTicks;
        bool completed = false;
        for (;;)
        {
            DcacheInvalidateRange(used, 4 + 8 * kRngQueueSize);
            if (*reinterpret_cast<const volatile u16*>(used + 2) != last_used &&
                __atomic_load_n(&g_rng_irq.irqs, __ATOMIC_ACQUIRE) > r)
            {
                completed = true;
                break;
            }
            const u64 now = TimerTicks();
            if (now >= deadline)
            {
                break;
            }
            (void)BlockTimeout(deadline - now);
        }
        if (!completed)
        {
            break;
        }
        const u32 slot = last_used % qsize;
        got_bytes[r] = *reinterpret_cast<const volatile u32*>(used + 4 + 8 * slot + 4);
        ++last_used;
        ++done;
    }
    __atomic_store_n(&g_rng_irq.waiter, static_cast<Thread*>(nullptr), __ATOMIC_RELEASE);
    DcacheInvalidateRange(bbase, kPageSize);
    bool nonzero = true;
    bool differ = false;
    for (u32 r = 0; r < kRngRequests; ++r)
    {
        bool any = false;
        for (u32 i = 0; i < kRngBytes; ++i)
        {
            any = any || bbase[r * 2048u + i] != 0;
            differ = differ || (r > 0 && bbase[r * 2048u + i] != bbase[i]);
        }
        nonzero = nonzero && any && got_bytes[r] == kRngBytes;
    }
    const u64 irqs = __atomic_load_n(&g_rng_irq.irqs, __ATOMIC_RELAXED);
    if (use_its)
    {
        routed = __atomic_load_n(&g_rng_irq.cpu_mask, __ATOMIC_RELAXED) == (1u << target);
    }
    const bool ok = done == kRngRequests && nonzero && differ && irqs >= kRngRequests && routed;
    // Reset: once device_status reads back 0 the device no longer touches
    // its queues (virtio 1.2 2.4 / 4.1.4.3.2), so the frames can go back
    // even after a timeout. A reset that never completes keeps them.
    W8(common + vcc::kDeviceStatus, 0);
    bool reset_done = false;
    for (u32 spins = 0; !reset_done && spins < 1000000u; ++spins)
    {
        reset_done = R8(common + vcc::kDeviceStatus) == 0;
    }
    if (reset_done)
    {
        mm::FreeFrame(ring.value());
        mm::FreeFrame(bufs.value());
    }

    {
        arch::SerialLineGuard line;
        ConsoleWrite(ok ? "[virtio-pci] rng virtqueue PASS: " : "[virtio-pci] rng virtqueue FAIL: ");
        ConsoleWriteDec(done);
        ConsoleWrite(" x ");
        ConsoleWriteDec(kRngBytes);
        ConsoleWrite("-byte entropy requests completed by interrupt via ");
        if (use_its)
        {
            ConsoleWrite("MSI-X vector 0 (table of ");
            ConsoleWriteDec(msix_table_size);
            ConsoleWrite(") -> GICv3 ITS DeviceID ");
            ConsoleWriteDec(its_device_id);
            ConsoleWrite(" EventID 0 -> LPI ");
            ConsoleWriteDec(intid);
            ConsoleWrite(" (MAPD+MAPTI+INV+SYNC, collection ");
            ConsoleWriteDec(target);
            ConsoleWrite(")");
        }
        else if (use_msix)
        {
            ConsoleWrite("MSI-X vector 0 (table of ");
            ConsoleWriteDec(msix_table_size);
            ConsoleWrite(") -> GICv2m SPI ");
            ConsoleWriteDec(intid);
            ConsoleWrite(" (edge, frame of ");
            ConsoleWriteDec(v2m_spis);
            ConsoleWrite(" SPIs)");
        }
        else
        {
            ConsoleWrite("INTx pin INT");
            ConsolePutc(static_cast<char>('A' + pin - 1));
            ConsoleWrite(" -> SPI ");
            ConsoleWriteDec(intid);
            ConsoleWrite(edge ? " (edge" : " (level");
            ConsoleWrite(", PCIe interrupt-map");
            ConsoleWrite(")");
        }
        ConsoleWrite(", routed to CPU ");
        ConsoleWriteDec(target);
        ConsoleWrite(routed ? "" : " (routing FAILED)");
        ConsoleWrite("; ");
        ConsoleWriteDec(irqs);
        ConsoleWrite(" IRQs on CPU mask ");
        ConsoleWriteHex(__atomic_load_n(&g_rng_irq.cpu_mask, __ATOMIC_RELAXED));
        ConsoleWrite(", buffers ");
        ConsoleWrite(differ ? "differ" : "IDENTICAL");
        ConsoleWrite(nonzero ? "" : ", a buffer came back short or all-zero");
        ConsoleWrite("\n");
    }
    return ok;
}

// Bring up one modern virtio-pci function: find the vendor caps (and
// MSI-X), assign the memory BARs, enable decode, talk to the common
// config; for virtio-rng also drive a virtqueue with interrupts.
bool ProbeVirtioPci(const PlatformInfo& info, u32 bus, u32 dev, u32 fn, u16 device, Window* win)
{
    const u64 fva = CfgVa(bus, dev, fn);
    VirtioCap caps[6] = {};
    u32 notify_mult = 0;
    u32 msix_cap = 0;
    static constexpr const char* kCapName[6] = {"", "common", "notify", "isr", "device", "pci-cfg"};
    if ((Cfg32(fva, kCfgCommand) & kStatusCapList) != 0)
    {
        u32 cap = Cfg32(fva, kCfgCapPtr) & 0xFCu;
        u64 visited = 0;
        for (u32 guard = 0; cap >= 0x40u && cap <= 0xFCu && guard < 48; ++guard)
        {
            const u64 bit = 1ULL << (cap >> 2u);
            if ((visited & bit) != 0ULL)
            {
                break; // capability list cycle
            }
            visited |= bit;
            const u32 w0 = Cfg32(fva, cap);
            if ((w0 & 0xFFu) == kCapIdVendor)
            {
                const u32 cap_len = (w0 >> 16) & 0xFFu;
                const u32 type = (w0 >> 24) & 0xFFu;
                const u32 need_len = (type == 2u) ? 20u : 16u;
                if (type >= 1 && type <= 5 && !caps[type].present && cap_len >= need_len &&
                    PciCapOffsetValid(cap, need_len))
                {
                    caps[type] = VirtioCap{true, static_cast<u8>(Cfg32(fva, cap + 4) & 0xFFu), Cfg32(fva, cap + 8),
                                           Cfg32(fva, cap + 12)};
                    if (type == 2)
                    {
                        notify_mult = Cfg32(fva, cap + 16); // virtio_pci_notify_cap.notify_off_multiplier
                    }
                }
            }
            else if ((w0 & 0xFFu) == kCapIdMsix && msix_cap == 0 && PciCapOffsetValid(cap, 12u))
            {
                msix_cap = cap;
            }
            cap = (w0 >> 8) & 0xFCu;
        }
    }
    {
        arch::SerialLineGuard line;
        ConsoleWrite("[pci] ");
        WriteBdf(bus, dev, fn);
        ConsoleWrite(" virtio-pci ");
        ConsoleWrite(VirtioName(device));
        ConsoleWrite(" (1af4:");
        WriteHex16(device);
        ConsoleWrite("): caps");
        for (u32 t = 1; t <= 4; ++t)
        {
            if (caps[t].present)
            {
                ConsoleWrite(" ");
                ConsoleWrite(kCapName[t]);
                ConsoleWrite("@BAR");
                ConsoleWriteDec(caps[t].bar);
                ConsoleWrite("+");
                ConsoleWriteHex(caps[t].offset);
            }
        }
        ConsoleWrite("\n");
    }
    const VirtioCap& common = caps[1];
    if (!common.present || common.bar > 5 || common.length < 0x16 || win->size == 0)
    {
        ConsoleWrite("[pci]   no usable common-config capability\n");
        return false;
    }

    // Size + assign the memory BARs from the window (decode off while sizing).
    const u32 cmd = Cfg32(fva, kCfgCommand) & 0xFFFFu;
    CfgW32(fva, kCfgCommand, cmd & ~kCommandMemory);
    FnBars fb{};
    fb.fva = fva;
    fb.bus = bus;
    fb.dev = dev;
    fb.fn = fn;
    AssignBars(&fb, win);
    const u64 common_va = fb.bar_va[common.bar];
    const u64 common_sz = fb.bar_size[common.bar];
    if (common_va == 0 ||
        !VirtioCapSpanValid(common_va, common_sz, common.offset, common.length, vcc::kCommonCfgMinProbeBytes, 4ULL))
    {
        ConsoleWrite("[pci]   common-config BAR unmapped or capability span outside assigned BAR\n");
        return false;
    }
    CfgW32(fva, kCfgCommand, cmd | kCommandMemory);
    const u64 size = fb.bar_size[common.bar];
    const u64 addr = fb.bar_bus[common.bar];
    const bool is64 = fb.bar_is64[common.bar];

    // Common config (virtio 1.2 4.1.4.3), through the direct map.
    const u64 cc = fb.bar_va[common.bar] + common.offset;
    MmioWrite32(cc + 0x00, 0); // device_feature_select
    const u32 feat_lo = MmioRead32(cc + 0x04);
    MmioWrite32(cc + 0x00, 1);
    const u32 feat_hi = MmioRead32(cc + 0x04);
    const u32 num_queues = *reinterpret_cast<volatile const u16*>(cc + 0x12); // field-width access
    auto* status = reinterpret_cast<volatile u8*>(cc + 0x14);
    *status = 0; // reset
    *status = 1; // ACKNOWLEDGE
    const u8 ack_back = *status;
    *status = 0;
    const bool ok = (feat_hi & 1u) != 0 /* VIRTIO_F_VERSION_1 */ && ack_back == 1 && num_queues != 0;
    ConsoleWrite(ok ? "[pci]   BAR" : "[pci]   FAILED: BAR");
    ConsoleWriteDec(common.bar);
    ConsoleWrite(is64 ? " (64-bit, " : " (32-bit, ");
    ConsoleWriteDec(size >> 10);
    ConsoleWrite(" KiB) -> ");
    ConsoleWriteHex(addr);
    ConsoleWrite("; common cfg: device_feature=");
    ConsoleWriteHex((static_cast<u64>(feat_hi) << 32) | feat_lo);
    ConsoleWrite(" (VERSION_1 ");
    ConsoleWrite((feat_hi & 1u) != 0 ? "set" : "MISSING");
    ConsoleWrite("), num_queues=");
    ConsoleWriteDec(num_queues);
    ConsoleWrite(", device_status ACKNOWLEDGE read back ");
    ConsoleWriteDec(ack_back);
    ConsoleWrite(", reset\n");
    for (u32 bar = 0; bar < 6; ++bar)
    {
        if (bar != common.bar && fb.bar_va[bar] != 0)
        {
            ConsoleWrite("[pci]   BAR");
            ConsoleWriteDec(bar);
            ConsoleWrite(fb.bar_is64[bar] ? " (64-bit, " : " (32-bit, ");
            ConsoleWriteDec(fb.bar_size[bar] >> 10);
            ConsoleWrite(" KiB) -> ");
            ConsoleWriteHex(fb.bar_bus[bar]);
            ConsoleWrite(msix_cap != 0 && (Cfg32(fva, msix_cap + 4) & 0x7u) == bar ? " (MSI-X table)\n" : "\n");
        }
    }
    if (ok && device == kVirtioRngDevice)
    {
        const VirtioCap& c2 = caps[2];
        const VirtioCap& c3 = caps[3];
        bool caps_ok = c2.present && c3.present && c2.bar < 6u && c3.bar < 6u;
        if (caps_ok)
        {
            const u64 c_min = vcc::kCommonCfgMinVqBytes;
            const u64 n_va = fb.bar_va[c2.bar];
            const u64 n_sz = fb.bar_size[c2.bar];
            const u64 i_va = fb.bar_va[c3.bar];
            const u64 i_sz = fb.bar_size[c3.bar];
            const bool c_ok = VirtioCapSpanValid(common_va, common_sz, common.offset, common.length, c_min, 4ULL);
            const bool n_ok = VirtioCapSpanValid(n_va, n_sz, c2.offset, c2.length, 2u, 2ULL);
            const bool i_ok = VirtioCapSpanValid(i_va, i_sz, c3.offset, c3.length, 1u, 1ULL);
            caps_ok = c_ok && n_ok && i_ok;
        }
        if (!caps_ok)
        {
            ConsoleWrite("[virtio-pci] rng virtqueue FAIL: capability span missing or outside assigned BAR\n");
            return false;
        }
        return RngVirtqueueTest(info, fb, caps, notify_mult, msix_cap);
    }
    return ok;
}

} // namespace

PciReport PciProbe(const PlatformInfo& info, u32 virtio_mmio_devices)
{
    PciReport r{};
    if (!info.pci_found)
    {
        ConsoleWrite("[pci] no pci-host-ecam-generic node in the DTB\n");
        return r;
    }
    r.host_found = true;
    g_ecam_va = reinterpret_cast<u64>(PhysToVirt(info.pci_ecam_pa));
    g_bus_start = info.pci_bus_start;
    Window win{info.pci_mmio32_pa, info.pci_mmio32_bus, info.pci_mmio32_size, info.pci_mmio32_bus};
    ConsoleWrite("[pci] ECAM host bridge at ");
    ConsoleWriteHex(info.pci_ecam_pa);
    ConsoleWrite(" (");
    ConsoleWriteDec(info.pci_ecam_size >> 20);
    ConsoleWrite(" MiB, buses ");
    ConsoleWriteDec(info.pci_bus_start);
    ConsoleWrite("-");
    ConsoleWriteDec(info.pci_bus_end);
    ConsoleWrite("), MMIO32 window ");
    ConsoleWriteHex(info.pci_mmio32_pa);
    ConsoleWrite("+");
    ConsoleWriteHex(info.pci_mmio32_size);
    ConsoleWrite("\n");

    bool virtio_all_ok = true;
    const u32 bus = info.pci_bus_start;
    for (u32 dev = 0; dev < 32; ++dev)
    {
        for (u32 fn = 0; fn < 8; ++fn)
        {
            const u64 fva = CfgVa(bus, dev, fn);
            const u32 id = Cfg32(fva, kCfgId);
            const u16 vendor = static_cast<u16>(id & 0xFFFFu);
            if (vendor == 0xFFFF)
            {
                if (fn == 0)
                {
                    break; // no device
                }
                continue;
            }
            const u16 device = static_cast<u16>(id >> 16);
            const u32 class_code = Cfg32(fva, kCfgClass) >> 8;
            const u32 header = (Cfg32(fva, kCfgHeader) >> 16) & 0xFFu;
            ++r.functions;
            {
                arch::SerialLineGuard line;
                ConsoleWrite("[pci] ");
                WriteBdf(bus, dev, fn);
                ConsoleWrite(" ");
                WriteHex16(vendor);
                ConsoleWrite(":");
                WriteHex16(device);
                ConsoleWrite(" class ");
                ConsoleWriteHex(class_code);
                ConsoleWrite(" header ");
                ConsoleWriteDec(header & 0x7Fu);
                ConsoleWrite(" (");
                ConsoleWrite(ClassName(class_code));
                ConsoleWrite(")\n");
            }
            if (vendor == kVendorVirtio && device >= kVirtioModernBase && device < kVirtioModernBase + 0x40)
            {
                const bool ok = ProbeVirtioPci(info, bus, dev, fn, device, &win);
                r.virtio_pci += ok ? 1u : 0u;
                virtio_all_ok = virtio_all_ok && ok;
            }
            if (fn == 0 && (header & 0x80u) == 0)
            {
                break; // single-function device
            }
        }
    }
    r.virtio_ok = virtio_all_ok;
    {
        arch::SerialLineGuard line;
        ConsoleWrite("[pci] bus ");
        ConsoleWriteDec(bus);
        ConsoleWrite(": ");
        ConsoleWriteDec(r.functions);
        ConsoleWrite(" function(s); ");
        ConsoleWriteDec(r.virtio_pci);
        ConsoleWrite(" virtio-pci device(s) up alongside ");
        ConsoleWriteDec(virtio_mmio_devices);
        ConsoleWrite(" virtio-mmio device(s)");
        ConsoleWrite(r.virtio_pci != 0 && virtio_mmio_devices != 0 ? " - both transports live\n" : "\n");
    }
    return r;
}

} // namespace duetos::arch::aarch64::hw
