#include "arch/aarch64/hw/pci.h"

#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/hw.h"

/*
 * DuetOS - AArch64 PCIe ECAM enumeration (see pci.h).
 *
 * References: PCI Express Base 4.0 section 7.2.2 (ECAM), PCI Local Bus 3.0
 * section 6.2.5 (BAR sizing), Virtual I/O Device 1.2 section 4.1.4
 * (virtio-pci capabilities, common configuration layout).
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
// unimplemented or I/O) and whether it is 64-bit.
u64 SizeBar(u64 fva, u32 bar, bool* is64)
{
    const u32 off = kCfgBar0 + 4 * bar;
    const u32 orig = Cfg32(fva, off);
    if ((orig & 1u) != 0)
    {
        return 0; // I/O space
    }
    *is64 = (orig & 0x6u) == 0x4u;
    CfgW32(fva, off, 0xFFFFFFFFu);
    const u32 lo = Cfg32(fva, off) & ~0xFu;
    CfgW32(fva, off, orig);
    u64 mask = 0xFFFFFFFF00000000ULL | lo;
    if (*is64)
    {
        const u32 orig_hi = Cfg32(fva, off + 4);
        CfgW32(fva, off + 4, 0xFFFFFFFFu);
        const u32 hi = Cfg32(fva, off + 4);
        CfgW32(fva, off + 4, orig_hi);
        mask = (static_cast<u64>(hi) << 32) | lo;
    }
    return (lo == 0 && !*is64) ? 0 : (~mask + 1);
}

struct Window
{
    u64 cpu_pa;
    u64 bus;
    u64 size;
    u64 next; // next free bus address
};

// Bring up one modern virtio-pci function: find the vendor caps, assign
// the common-config BAR, enable decode, talk to the common config.
bool ProbeVirtioPci(u32 bus, u32 dev, u32 fn, u16 device, Window* win)
{
    const u64 fva = CfgVa(bus, dev, fn);
    VirtioCap caps[6] = {};
    static constexpr const char* kCapName[6] = {"", "common", "notify", "isr", "device", "pci-cfg"};
    if ((Cfg32(fva, kCfgCommand) & kStatusCapList) != 0)
    {
        u32 cap = Cfg32(fva, kCfgCapPtr) & 0xFCu;
        for (u32 guard = 0; cap != 0 && guard < 48; ++guard)
        {
            const u32 w0 = Cfg32(fva, cap);
            if ((w0 & 0xFFu) == kCapIdVendor)
            {
                const u32 type = (w0 >> 24) & 0xFFu;
                if (type >= 1 && type <= 5 && !caps[type].present)
                {
                    caps[type] = VirtioCap{true, static_cast<u8>(Cfg32(fva, cap + 4) & 0xFFu), Cfg32(fva, cap + 8),
                                           Cfg32(fva, cap + 12)};
                }
            }
            cap = (w0 >> 8) & 0xFCu;
        }
    }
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
    const VirtioCap& common = caps[1];
    if (!common.present || common.bar > 5 || common.length < 0x16 || win->size == 0)
    {
        ConsoleWrite("[pci]   no usable common-config capability\n");
        return false;
    }

    // Size + assign the BAR from the window (decode off while sizing).
    const u32 cmd = Cfg32(fva, kCfgCommand) & 0xFFFFu;
    CfgW32(fva, kCfgCommand, cmd & ~kCommandMemory);
    bool is64 = false;
    const u64 size = SizeBar(fva, common.bar, &is64);
    const u64 addr = (win->next + size - 1) & ~(size - 1);
    if (size == 0 || (size & (size - 1)) != 0 || addr + size > win->bus + kMmio32Mapped ||
        addr + size > win->bus + win->size)
    {
        ConsoleWrite("[pci]   common-config BAR cannot be placed in the mapped window\n");
        return false;
    }
    const u32 off = kCfgBar0 + 4 * common.bar;
    CfgW32(fva, off, static_cast<u32>(addr));
    if (is64)
    {
        CfgW32(fva, off + 4, static_cast<u32>(addr >> 32));
    }
    win->next = addr + size;
    CfgW32(fva, kCfgCommand, cmd | kCommandMemory);

    // Common config (virtio 1.2 4.1.4.3), through the direct map.
    const u64 cc = reinterpret_cast<u64>(PhysToVirt(win->cpu_pa + (addr - win->bus))) + common.offset;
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
            if (vendor == kVendorVirtio && device >= kVirtioModernBase && device < kVirtioModernBase + 0x40)
            {
                const bool ok = ProbeVirtioPci(bus, dev, fn, device, &win);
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
    return r;
}

} // namespace duetos::arch::aarch64::hw
