#include "drivers/npu/npu.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"

#if !defined(DUETOS_HOST_TEST)
#include "drivers/pci/pci.h"
#include "log/klog.h"
#include "mm/paging.h"
#endif

namespace duetos::drivers::npu
{

using ::duetos::core::Err;
using ::duetos::core::ErrorCode;
using ::duetos::core::Result;

namespace
{

constinit NpuDeviceInfo g_devices[kMaxNpuDevices] = {};
constinit u32 g_count = 0u;
constinit bool g_init_done = false;

struct NpuPciIdEntry
{
    u16 vendor_id;
    u16 device_id;
    NpuKind kind;
    const char* codename;
};

// Official 2024-2026 NPU / AI-accelerator PCI ID table (aligned with Linux
// intel_vpu/ivpu and amdxdna upstream ID tables).
constexpr NpuPciIdEntry kKnownNpuIds[] = {
    {kVendorIntel, kIntelNpuMeteorLake, NpuKind::IntelNpu37, "Meteor Lake"},
    {kVendorIntel, kIntelNpuArrowLake, NpuKind::IntelNpu37, "Arrow Lake"},
    {kVendorIntel, kIntelNpuLunarLake, NpuKind::IntelNpu40, "Lunar Lake"},
    {kVendorIntel, kIntelNpuPantherLake, NpuKind::IntelNpu50, "Panther Lake"},
    {kVendorAmd, kAmdXdnaPhoenixHawk, NpuKind::AmdXdna1, "Phoenix/Hawk Point (Ryzen 7 255)"},
    {kVendorAmd, kAmdXdnaStrixKrackan, NpuKind::AmdXdna2, "Strix/Krackan Point"},
};

constexpr u32 kKnownNpuIdCount = static_cast<u32>(sizeof(kKnownNpuIds) / sizeof(kKnownNpuIds[0]));

const NpuPciIdEntry* FindNpuEntry(u16 vendor_id, u16 device_id) noexcept
{
    for (u32 i = 0u; i < kKnownNpuIdCount; ++i)
    {
        if (kKnownNpuIds[i].vendor_id == vendor_id && kKnownNpuIds[i].device_id == device_id)
        {
            return &kKnownNpuIds[i];
        }
    }
    return nullptr;
}

void Eq(u64 actual, u64 expected, const char* what)
{
    if (actual == expected)
    {
        return;
    }
    arch::SerialWrite("[npu] MISMATCH ");
    arch::SerialWrite(what);
    arch::SerialWrite(" actual=");
    arch::SerialWriteHex(actual);
    arch::SerialWrite(" expected=");
    arch::SerialWriteHex(expected);
    arch::SerialWrite("\n");
    core::PanicWithValue("drivers/npu", "NPU self-test mismatch", actual);
}

} // namespace

const char* NpuKindTag(NpuKind k)
{
    switch (k)
    {
    case NpuKind::Unknown:
        return "?";
    case NpuKind::IntelNpu37:
        return "intel-npu37";
    case NpuKind::IntelNpu40:
        return "intel-npu40";
    case NpuKind::IntelNpu50:
        return "intel-npu50";
    case NpuKind::AmdXdna1:
        return "amd-xdna1";
    case NpuKind::AmdXdna2:
        return "amd-xdna2";
    }
    return "?";
}

NpuKind NpuClassifyDevice(u16 vendor_id, u16 device_id)
{
    const NpuPciIdEntry* entry = FindNpuEntry(vendor_id, device_id);
    return (entry != nullptr) ? entry->kind : NpuKind::Unknown;
}

const char* NpuDeviceCodename(u16 vendor_id, u16 device_id)
{
    const NpuPciIdEntry* entry = FindNpuEntry(vendor_id, device_id);
    return (entry != nullptr) ? entry->codename : "unknown";
}

bool NpuIsIntelNpuDeviceId(u16 device_id)
{
    return FindNpuEntry(kVendorIntel, device_id) != nullptr;
}

bool NpuIsAmdXdnaDeviceId(u16 device_id)
{
    return FindNpuEntry(kVendorAmd, device_id) != nullptr;
}

bool NpuShouldProbePciDevice(u16 vendor_id, u16 device_id, u8 class_code)
{
    if (class_code == kPciClassProcessingAccel)
    {
        return true;
    }
    if (vendor_id == kVendorIntel && NpuIsIntelNpuDeviceId(device_id))
    {
        return true;
    }
    if (vendor_id == kVendorAmd && NpuIsAmdXdnaDeviceId(device_id))
    {
        return true;
    }
    return false;
}

bool NpuWorkloadSubmitAllowed(const NpuDeviceInfo& info)
{
    return NpuCheckWorkloadGate(info).has_value();
}

Result<void> NpuCheckWorkloadGate(const NpuDeviceInfo& info)
{
    if (!info.live)
    {
        return Err{ErrorCode::NoDevice};
    }
    if (info.kind == NpuKind::Unknown)
    {
        return Err{ErrorCode::Unsupported};
    }
    if (info.mmio_virt == nullptr || !info.fw_verified || !info.ring_ready)
    {
        return Err{ErrorCode::NotReady};
    }
    return {};
}

void NpuInit()
{
    if (g_init_done)
    {
        return;
    }
    g_init_done = true;

#if !defined(DUETOS_HOST_TEST)
    const u64 n = duetos::drivers::pci::PciDeviceCount();
    for (u64 i = 0u; i < n && g_count < kMaxNpuDevices; ++i)
    {
        const auto& d = duetos::drivers::pci::PciDevice(i);
        if ((d.header_type & 0x7Fu) != 0u)
        {
            continue;
        }
        if (!NpuShouldProbePciDevice(d.vendor_id, d.device_id, d.class_code))
        {
            continue;
        }

        NpuDeviceInfo info{};
        info.live = true;
        info.vendor_id = d.vendor_id;
        info.device_id = d.device_id;
        info.bus = d.addr.bus;
        info.device = d.addr.device;
        info.function = d.addr.function;
        info.kind = NpuClassifyDevice(d.vendor_id, d.device_id);
        info.kind_tag = NpuKindTag(info.kind);
        info.codename = NpuDeviceCodename(d.vendor_id, d.device_id);
        // Keep MMIO workload execution strictly gated until signed firmware
        // verification and command-ring initialization complete.
        info.fw_verified = false;
        info.ring_ready = false;

        const auto bar0 = duetos::drivers::pci::PciReadBar(d.addr, 0u);
        if (bar0.size != 0ULL && !bar0.is_io && bar0.address != 0ULL)
        {
            // Cap initial MMIO mapping at 64 KiB for safe read-only boot
            // preparation; never write mailboxes, doorbells, or fuses here.
            constexpr u64 kMmioCap = 0x10000ULL;
            const u64 map_bytes = (bar0.size > kMmioCap) ? kMmioCap : bar0.size;
            info.mmio_phys = bar0.address;
            info.mmio_size = bar0.size;
            info.mmio_virt = duetos::mm::MapMmio(bar0.address, map_bytes);
        }

        if (info.kind == NpuKind::Unknown)
        {
            KLOG_INFO_2V("drivers/npu", "probed uncatalogued class-0x12 accelerator (execution gated)", "vendor",
                         info.vendor_id, "device", info.device_id);
        }

        arch::SerialWrite("[npu] device=");
        arch::SerialWriteHex(info.device_id);
        arch::SerialWrite(" vendor=");
        arch::SerialWriteHex(info.vendor_id);
        arch::SerialWrite(" kind=");
        arch::SerialWrite(info.kind_tag);
        arch::SerialWrite(" codename=");
        arch::SerialWrite(info.codename);
        arch::SerialWrite(" bus=");
        arch::SerialWriteHex(info.bus);
        arch::SerialWrite(" mmio_phys=");
        arch::SerialWriteHex(info.mmio_phys);
        arch::SerialWrite(" mmio_size=");
        arch::SerialWriteHex(info.mmio_size);
        arch::SerialWrite(" exec_gate=locked\n");

        g_devices[g_count++] = info;
    }

    if (g_count == 0u)
    {
        KLOG_INFO("drivers/npu", "no NPU / AI-accelerator device present");
    }
    else
    {
        KLOG_INFO_V("drivers/npu", "online — devices probed (workload execution gated)", g_count);
    }
#endif
}

u32 NpuDeviceCount()
{
    return g_count;
}

const NpuDeviceInfo& NpuDevice(u32 index)
{
    KASSERT(index < g_count, "drivers/npu", "NpuDevice index out of range");
    return g_devices[index];
}

void NpuSelfTest()
{
    // Classifier coverage — all 2024-2026 Intel/AMD generations plus honest Unknown fallbacks.
    Eq(static_cast<u64>(NpuClassifyDevice(kVendorIntel, kIntelNpuMeteorLake)), static_cast<u64>(NpuKind::IntelNpu37),
       "MTL NPU37");
    Eq(static_cast<u64>(NpuClassifyDevice(kVendorIntel, kIntelNpuArrowLake)), static_cast<u64>(NpuKind::IntelNpu37),
       "ARL NPU37");
    Eq(static_cast<u64>(NpuClassifyDevice(kVendorIntel, kIntelNpuLunarLake)), static_cast<u64>(NpuKind::IntelNpu40),
       "LNL NPU40");
    Eq(static_cast<u64>(NpuClassifyDevice(kVendorIntel, kIntelNpuPantherLake)), static_cast<u64>(NpuKind::IntelNpu50),
       "PTL NPU50");
    Eq(static_cast<u64>(NpuClassifyDevice(kVendorAmd, kAmdXdnaPhoenixHawk)), static_cast<u64>(NpuKind::AmdXdna1),
       "Phoenix/Hawk XDNA1");
    Eq(static_cast<u64>(NpuClassifyDevice(kVendorAmd, kAmdXdnaStrixKrackan)), static_cast<u64>(NpuKind::AmdXdna2),
       "Strix/Krackan XDNA2");
    Eq(static_cast<u64>(NpuClassifyDevice(kVendorIntel, 0xFFFFu)), static_cast<u64>(NpuKind::Unknown),
       "unknown Intel ID");
    Eq(static_cast<u64>(NpuClassifyDevice(kVendorAmd, 0xFFFFu)), static_cast<u64>(NpuKind::Unknown), "unknown AMD ID");
    Eq(static_cast<u64>(NpuClassifyDevice(0x1234u, kIntelNpuMeteorLake)), static_cast<u64>(NpuKind::Unknown),
       "wrong vendor");

    // Intel & AMD secondary PCI-ID gates.
    Eq(u64(NpuIsIntelNpuDeviceId(kIntelNpuMeteorLake)), 1u, "intel gate MTL");
    Eq(u64(NpuIsIntelNpuDeviceId(kIntelNpuArrowLake)), 1u, "intel gate ARL");
    Eq(u64(NpuIsIntelNpuDeviceId(kIntelNpuLunarLake)), 1u, "intel gate LNL");
    Eq(u64(NpuIsIntelNpuDeviceId(kIntelNpuPantherLake)), 1u, "intel gate PTL");
    Eq(u64(NpuIsIntelNpuDeviceId(0x0000u)), 0u, "intel gate negative");
    Eq(u64(NpuIsAmdXdnaDeviceId(kAmdXdnaPhoenixHawk)), 1u, "amd gate XDNA1");
    Eq(u64(NpuIsAmdXdnaDeviceId(kAmdXdnaStrixKrackan)), 1u, "amd gate XDNA2");
    Eq(u64(NpuIsAmdXdnaDeviceId(0x0000u)), 0u, "amd gate negative");

    // Workload execution safety gate: closed until fw_verified && ring_ready && mmio_virt.
    NpuDeviceInfo gated{};
    gated.live = true;
    gated.vendor_id = kVendorIntel;
    gated.device_id = kIntelNpuPantherLake;
    gated.kind = NpuKind::IntelNpu50;
    gated.mmio_virt = &gated;
    gated.fw_verified = false;
    gated.ring_ready = false;
    Eq(u64(NpuWorkloadSubmitAllowed(gated)), 0u, "exec gate locked by default");
    gated.fw_verified = true;
    Eq(u64(NpuWorkloadSubmitAllowed(gated)), 0u, "exec gate requires ring_ready");
    gated.ring_ready = true;
    Eq(u64(NpuWorkloadSubmitAllowed(gated)), 1u, "exec gate opens when fw+ring verified");

    // Tag round-trip on the entries operators see.
    Eq(u64(NpuKindTag(NpuKind::IntelNpu37)[0]), u64('i'), "tag intel37[0]");
    Eq(u64(NpuKindTag(NpuKind::IntelNpu50)[0]), u64('i'), "tag intel50[0]");
    Eq(u64(NpuKindTag(NpuKind::AmdXdna2)[0]), u64('a'), "tag amd2[0]");
    Eq(u64(NpuKindTag(NpuKind::Unknown)[0]), u64('?'), "tag unknown[0]");

    arch::SerialWrite("[npu] selftest pass\n");
}

} // namespace duetos::drivers::npu
