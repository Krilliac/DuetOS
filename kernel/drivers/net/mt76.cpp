#include "drivers/net/mt76.h"

#include "drivers/net/mt76_fw.h"
#include "drivers/net/mt7921_contract.h"

#ifndef DUETOS_HOST_TEST
#include "arch/x86_64/serial.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#endif

namespace duetos::drivers::net
{

namespace
{

constexpr const char kMt76HwGateReason[] =
    "[HW-GATED] live MT792x BAR0 MMIO disabled pending verified hardware bring-up";

constinit Mt76Stats g_stats = {};

bool MapFamilyToContractProfile(Mt76Family family, mt7921::ChipProfile* out_profile)
{
    if (out_profile == nullptr)
        return false;
    switch (family)
    {
    case Mt76Family::Mt7921:
        *out_profile = mt7921::ChipProfile::Mt7921;
        return true;
    case Mt76Family::Mt7922:
        *out_profile = mt7921::ChipProfile::Mt7922;
        return true;
    case Mt76Family::Mt7925:
        *out_profile = mt7921::ChipProfile::Mt7925;
        return true;
    default:
        return false;
    }
}

#ifndef DUETOS_HOST_TEST
// Retained experimental MediaTek shell. MT76 PCIe generations require
// family-specific power ownership and L1 register mapping before register
// reads; BAR0+8 is not a universal safe identification probe. Mt76Matches
// fails closed, and BringUp repeats that gate before this dormant read.
constexpr u32 kRegHwBound = 0x0008;

u32 Mmio32Read(const NicInfo& n, u64 off)
{
    if (n.mmio_virt == nullptr)
        return 0xFFFFFFFFu;
    return *reinterpret_cast<volatile u32*>(static_cast<u8*>(n.mmio_virt) + off);
}
#endif

} // namespace

bool Mt76Matches(u16 vendor_id, u16 device_id)
{
    // Inventory recognizes exact upstream candidates, but the retired shell
    // treated BAR0+8 as a universal MT_HW_BOUND register. Current mt76 PCIe
    // transports require family-specific power ownership and L1 register
    // mapping before those reads. Fail closed ([HW-GATED]) until verified
    // live hardware bring-up exists.
    (void)Mt76FamilyFromIdentity(vendor_id, device_id);
    return false;
}

bool Mt76PreflightEvaluate(const NicInfo& nic, Mt76PreflightReport* out_report)
{
    if (out_report != nullptr)
    {
        *out_report = {};
        out_report->hw_gated = true;
        out_report->gate_reason = kMt76HwGateReason;
    }
    if (out_report == nullptr)
        return false;

    const Mt76Family family = Mt76FamilyFromIdentity(nic.vendor_id, nic.device_id);
    out_report->family = family;

    mt7921::ChipProfile profile = mt7921::ChipProfile::Mt7921;
    if (!MapFamilyToContractProfile(family, &profile))
        return false;

    mt7921::ChipProfileSpec spec = {};
    if (mt7921::GetChipProfileSpec(profile, &spec) != mt7921::Status::Ok)
        return false;

    out_report->wfdma_version = spec.wfdma_version;
    out_report->dma_address_bits = spec.dma_address_bits;
    out_report->rom_patch_basename = spec.rom_patch_path;
    out_report->wifi_ram_basename = spec.wifi_ram_path;
    out_report->hw_gated = !mt7921::ProfileLiveMmioAuthorized(profile);
    out_report->gate_reason = kMt76HwGateReason;

    mt7921::PciIdentity pci_id = {};
    pci_id.vendor_id = nic.vendor_id;
    pci_id.device_id = nic.device_id;
    pci_id.subsystem_vendor_id = nic.subsystem_vendor_id;
    pci_id.subsystem_device_id = nic.subsystem_device_id;
    pci_id.base_class = nic.class_code;
    pci_id.subclass = nic.subclass;
    pci_id.programming_interface = nic.programming_interface;
    pci_id.revision_id = nic.revision_id;
    pci_id.subsystem_known = nic.subsystem_known;

    out_report->identity_valid = (mt7921::ValidateIdentityForProfile(profile, pci_id) == mt7921::Status::Ok);

    // Read-only BAR0 geometry validation from NicInfo metadata only; never
    // dereferences nic.mmio_virt.
    mt7921::BarResource bar = {};
    bar.physical_base = nic.mmio_phys;
    bar.extent_bytes = nic.mmio_size;
    bar.mapped_bytes = nic.mmio_size;
    bar.index = nic.mmio_bar;
    bar.present = (nic.mmio_phys != 0 && nic.mmio_size != 0);
    bar.memory_space = true;
    bar.is_64_bit = true;
    bar.mapped_uncached = true;

    out_report->bar_valid = (mt7921::ValidateBarForProfile(profile, bar) == mt7921::Status::Ok);
    return out_report->identity_valid && out_report->bar_valid;
}

bool Mt76BringUp(NicInfo& n)
{
#ifdef DUETOS_HOST_TEST
    if (!Mt76Matches(n.vendor_id, n.device_id))
        return false;
    return false;
#else
    KLOG_TRACE_SCOPE("drivers/net/mt76", "BringUp");
    if (!Mt76Matches(n.vendor_id, n.device_id))
        return false;
    if (n.mmio_virt == nullptr)
    {
        KLOG_WARN("drivers/net/mt76", "no MMIO BAR — skipping");
        return false;
    }
    if (n.driver_online)
        return true;

    const u32 hw_bound = Mmio32Read(n, kRegHwBound);
    if (hw_bound == 0xFFFFFFFFu || hw_bound == 0)
    {
        // Same dead-chip shape as iwlwifi: all-ones / all-zeros on
        // the first register read means BAR mapping is broken or the
        // chip is wedged. Route through klog so the ring captures it.
        KLOG_ERROR_V("drivers/net/mt76", "chip not responsive — leaving in probe-only state", hw_bound);
        return false;
    }

    const Mt76Family family = Mt76FamilyFromIdentity(n.vendor_id, n.device_id);
    const u16 chip_class = u16((hw_bound >> 16) & 0xFFFFu);
    const u16 chip_revision = u16(hw_bound & 0xFFFFu);

    n.chip_id = hw_bound;
    n.driver_online = true;
    n.link_up = false;
    n.wireless_fw_state = NicInfo::WirelessFwState::Missing;

    duetos::core::FwLoadRequest req{};
    req.vendor = "mediatek-mt76";
    req.basename = Mt76FirmwareBasenameForFamily(family);
    req.min_bytes = kMt76FwMinBytes;
    req.max_bytes = kMt76FwMaxBytes;

    if (req.basename != nullptr)
    {
        auto fw = duetos::core::FwLoad(req);
        if (fw.has_value())
        {
            Mt76FirmwareParsed parsed{};
            auto p = Mt76FirmwareParse(fw.value().data, fw.value().size, &parsed);
            if (p.has_value() && parsed.valid)
            {
                Mt76FirmwareLog(parsed);
                n.firmware_pending = false;
                n.wireless_fw_state = NicInfo::WirelessFwState::Ready;
            }
            else
            {
                arch::SerialWrite("[mt76] firmware blob found but parse rejected — marking Incompatible\n");
                n.firmware_pending = true;
                n.wireless_fw_state = NicInfo::WirelessFwState::Incompatible;
            }
            duetos::core::FwRelease(fw.value());
        }
        else
        {
            n.firmware_pending = true;
            switch (fw.error())
            {
            case duetos::core::ErrorCode::NotFound:
                n.wireless_fw_state = NicInfo::WirelessFwState::Missing;
                break;
            case duetos::core::ErrorCode::Corrupt:
                n.wireless_fw_state = NicInfo::WirelessFwState::Incompatible;
                break;
            default:
                n.wireless_fw_state = NicInfo::WirelessFwState::LoadError;
                break;
            }
        }
    }
    else
    {
        // Family known by PCI ID but firmware basename not yet mapped.
        // Don't try to load: a missing basename is a code gap, not a
        // runtime miss, and the trace would lie about coverage.
        n.firmware_pending = true;
    }

    g_stats.hw_bound = hw_bound;
    g_stats.chip_class = chip_class;
    g_stats.chip_revision = chip_revision;
    ++g_stats.adapters_bound;

    arch::SerialWrite("[mt76] online pci=");
    arch::SerialWriteHex(n.bus);
    arch::SerialWrite(":");
    arch::SerialWriteHex(n.device);
    arch::SerialWrite(".");
    arch::SerialWriteHex(n.function);
    arch::SerialWrite(" did=");
    arch::SerialWriteHex(n.device_id);
    arch::SerialWrite(" family=");
    arch::SerialWrite(Mt76FamilyName(family));
    arch::SerialWrite(" hw_bound=");
    arch::SerialWriteHex(hw_bound);
    arch::SerialWrite(" class=");
    arch::SerialWriteHex(chip_class);
    arch::SerialWrite(" rev=");
    arch::SerialWriteHex(chip_revision);
    arch::SerialWrite(" status=fw-pending\n");

    return true;
#endif
}

void Mt76StartWatch(NicInfo& n)
{
    (void)n;
}

Mt76Stats Mt76StatsRead()
{
    return g_stats;
}

} // namespace duetos::drivers::net
