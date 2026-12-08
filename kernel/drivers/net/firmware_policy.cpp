#include "drivers/net/firmware_policy.h"

#ifndef DUETOS_HOST_TEST
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#endif

namespace duetos::drivers::net
{

namespace
{

constexpr FirmwareSourceFacts kSources[] = {
    {FirmwareFamily::IntelIwlwifi, FirmwareSourceKind::RedistributableBinary, FirmwareDisposition::RuntimePackage,
     "iwlwifi", "Intel Wi-Fi 6/6E/7 PCIe and CNVi families", "linux-firmware iwlwifi-*.ucode / *.pnvm",
     "Intel firmware license: redistributable binary; no source in public linux-firmware packages", false, false, false,
     true, true, true},
    {FirmwareFamily::IntelGpuUc, FirmwareSourceKind::RedistributableBinary, FirmwareDisposition::RuntimePackage,
     "intel-gpu-uc", "Intel Gen9+ graphics GuC/HuC/DMC/GSC firmware", "linux-firmware i915/ and xe/ firmware trees",
     "redistributable binary firmware used by Linux i915/xe; treat as out-of-tree package", false, false, false, true,
     true, true},
    {FirmwareFamily::AtherosAth9kHtc, FirmwareSourceKind::OpenSource, FirmwareDisposition::Preferred, "ath9k-htc-open",
     "Qualcomm Atheros AR7010 / AR9271 USB 802.11n adapters", "qca/open-ath9k-htc-firmware",
     "source-available firmware; mixed permissive/GPL-compatible tree in common distro packages", true, true, true,
     true, false, true},
    {FirmwareFamily::BroadcomB43OpenFwwf, FirmwareSourceKind::OpenSource, FirmwareDisposition::Preferred,
     "b43-openfwwf", "older Broadcom/AirForce BCM4306/4311 rev1/4318/4320 class devices",
     "OpenFWWF / b43-openfwwf distro packages",
     "GPL-2.0-only open firmware; limited feature set compared with proprietary b43 blobs", true, true, true, true,
     false, true},
    {FirmwareFamily::BroadcomBrcmFullMac, FirmwareSourceKind::PatchFramework, FirmwareDisposition::ResearchOnly,
     "nexmon-brcm", "Broadcom/Cypress FullMAC chips used by phones and some laptops",
     "Nexmon firmware patching framework",
     "open patching framework, but normal workflow depends on proprietary base firmware images", true, true, false,
     false, true, true},
    {FirmwareFamily::RealtekRtl88xx, FirmwareSourceKind::RedistributableBinary, FirmwareDisposition::RuntimePackage,
     "rtl88xx", "Realtek rtlwifi/rtw88/rtw89 USB and PCIe devices", "linux-firmware realtek/rtlwifi blobs",
     "redistributable binary firmware; no generally usable open replacement for current targets", false, false, false,
     true, true, true},
    {FirmwareFamily::MediatekMt76, FirmwareSourceKind::RedistributableBinary, FirmwareDisposition::RuntimePackage,
     "mt76", "MediaTek MT7615 / MT7663 / MT7915/16 / MT7921/22/25 Wi-Fi (very common in 2021+ AMD/Intel laptops)",
     "linux-firmware mediatek/ blobs",
     "redistributable binary firmware under MediaTek's firmware licence; no open replacement available", false, false,
     false, true, true, true},
    {FirmwareFamily::RealtekRtw89, FirmwareSourceKind::RedistributableBinary, FirmwareDisposition::RuntimePackage,
     "rtw89", "Realtek RTL8852AE / RTL8852BE / RTL8852CE / RTL8922AE Wi-Fi 6/6E/7 PCIe",
     "linux-firmware rtw89/rtw8852{a,b,c}_fw*.bin and rtw8922a_fw.bin",
     "redistributable binary firmware under Realtek's firmware licence; out-of-tree runtime package only", false, false,
     false, true, true, true},
    {FirmwareFamily::QualcommAth11k, FirmwareSourceKind::RedistributableBinary, FirmwareDisposition::RuntimePackage,
     "ath11k", "Qualcomm QCA6390 / WCN6855 / QCN9074 Wi-Fi 6/6E PCIe",
     "linux-firmware ath11k/{QCA6390,WCN6855,QCN9074}/hw*/{amss,m3,board-2}.bin",
     "redistributable binary firmware under Qualcomm's firmware licence; out-of-tree runtime package only", false,
     false, false, true, true, true},
    {FirmwareFamily::QualcommAth12k, FirmwareSourceKind::RedistributableBinary, FirmwareDisposition::RuntimePackage,
     "ath12k", "Qualcomm WCN7850 Wi-Fi 7 PCIe", "linux-firmware ath12k/WCN7850/hw2.0/{amss,m3,board-2}.bin",
     "redistributable binary firmware under Qualcomm's firmware licence; out-of-tree runtime package only", false,
     false, false, true, true, true},
};

constexpr u32 kSourceCount = sizeof(kSources) / sizeof(kSources[0]);

constexpr OfflineFirmwarePathPolicy kOfflinePaths[] = {
    {0x10ECu, 0x8852u, FirmwareFamily::RealtekRtw89, "rtw89/rtw8852a_fw.bin", nullptr, nullptr},
    {0x10ECu, 0xB852u, FirmwareFamily::RealtekRtw89, "rtw89/rtw8852b_fw-1.bin", nullptr, nullptr},
    {0x10ECu, 0xC852u, FirmwareFamily::RealtekRtw89, "rtw89/rtw8852c_fw.bin", nullptr, nullptr},
    {0x10ECu, 0x8922u, FirmwareFamily::RealtekRtw89, "rtw89/rtw8922a_fw.bin", nullptr, nullptr},
    {0x17CBu, 0x1101u, FirmwareFamily::QualcommAth11k, "ath11k/QCA6390/hw2.0/amss.bin", "ath11k/QCA6390/hw2.0/m3.bin",
     "ath11k/QCA6390/hw2.0/board-2.bin"},
    {0x17CBu, 0x1103u, FirmwareFamily::QualcommAth11k, "ath11k/WCN6855/hw2.0/amss.bin", "ath11k/WCN6855/hw2.0/m3.bin",
     "ath11k/WCN6855/hw2.0/board-2.bin"},
    {0x17CBu, 0x1104u, FirmwareFamily::QualcommAth11k, "ath11k/QCN9074/hw1.0/amss.bin", "ath11k/QCN9074/hw1.0/m3.bin",
     "ath11k/QCN9074/hw1.0/board-2.bin"},
    {0x17CBu, 0x1107u, FirmwareFamily::QualcommAth12k, "ath12k/WCN7850/hw2.0/amss.bin", "ath12k/WCN7850/hw2.0/m3.bin",
     "ath12k/WCN7850/hw2.0/board-2.bin"},
};

constexpr u32 kOfflinePathCount = sizeof(kOfflinePaths) / sizeof(kOfflinePaths[0]);

bool Streq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    while (*a != '\0' && *b != '\0')
    {
        if (*a != *b)
            return false;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

} // namespace

const char* FirmwareFamilyName(FirmwareFamily family)
{
    switch (family)
    {
    case FirmwareFamily::IntelIwlwifi:
        return "intel-iwlwifi";
    case FirmwareFamily::IntelGpuUc:
        return "intel-gpu-uc";
    case FirmwareFamily::AtherosAth9kHtc:
        return "ath9k-htc";
    case FirmwareFamily::BroadcomB43OpenFwwf:
        return "b43-openfwwf";
    case FirmwareFamily::BroadcomBrcmFullMac:
        return "brcm-fullmac";
    case FirmwareFamily::RealtekRtl88xx:
        return "rtl88xx";
    case FirmwareFamily::MediatekMt76:
        return "mediatek-mt76";
    case FirmwareFamily::RealtekRtw89:
        return "realtek-rtw89";
    case FirmwareFamily::QualcommAth11k:
        return "qualcomm-ath11k";
    case FirmwareFamily::QualcommAth12k:
        return "qualcomm-ath12k";
    }
    return "unknown";
}

const char* FirmwareSourceKindName(FirmwareSourceKind kind)
{
    switch (kind)
    {
    case FirmwareSourceKind::OpenSource:
        return "open-source";
    case FirmwareSourceKind::RedistributableBinary:
        return "redistributable-binary";
    case FirmwareSourceKind::ExtractedVendorBinary:
        return "extracted-vendor-binary";
    case FirmwareSourceKind::PatchFramework:
        return "patch-framework";
    }
    return "unknown";
}

const char* FirmwareDispositionName(FirmwareDisposition disposition)
{
    switch (disposition)
    {
    case FirmwareDisposition::Preferred:
        return "preferred";
    case FirmwareDisposition::RuntimePackage:
        return "runtime-package";
    case FirmwareDisposition::ResearchOnly:
        return "research-only";
    case FirmwareDisposition::Reject:
        return "reject";
    }
    return "unknown";
}

const FirmwareSourceFacts* FirmwarePolicyFind(FirmwareFamily family)
{
    for (u32 i = 0; i < kSourceCount; ++i)
    {
        if (kSources[i].family == family)
            return &kSources[i];
    }
    return nullptr;
}

const FirmwareSourceFacts* FirmwarePolicyFindByName(const char* short_name)
{
    for (u32 i = 0; i < kSourceCount; ++i)
    {
        if (Streq(kSources[i].short_name, short_name))
            return &kSources[i];
    }
    return nullptr;
}

const OfflineFirmwarePathPolicy* FirmwarePolicyFindOfflinePath(u16 vendor_id, u16 device_id)
{
    for (u32 i = 0; i < kOfflinePathCount; ++i)
    {
        if (kOfflinePaths[i].vendor_id == vendor_id && kOfflinePaths[i].device_id == device_id)
            return &kOfflinePaths[i];
    }
    return nullptr;
}

bool FirmwarePolicyIsOfflineRelativePathSafe(const char* path)
{
    if (path == nullptr || path[0] == '\0' || path[0] == '/')
        return false;

    u32 seg_len = 0;
    u32 dot_count = 0;
    u32 total_len = 0;
    for (u32 i = 0; path[i] != '\0'; ++i)
    {
        const unsigned char c = static_cast<unsigned char>(path[i]);
        ++total_len;
        if (total_len > 255u)
            return false;
        if (c < 0x21u || c > 0x7Eu || c == '\\' || c == ':')
            return false;
        if (c == '/')
        {
            if (seg_len == 0u)
                return false;
            if (dot_count == seg_len && (seg_len == 1u || seg_len == 2u))
                return false;
            seg_len = 0;
            dot_count = 0;
            continue;
        }
        ++seg_len;
        if (c == '.')
            ++dot_count;
    }
    if (seg_len == 0u)
        return false;
    if (dot_count == seg_len && (seg_len == 1u || seg_len == 2u))
        return false;
    return true;
}

bool FirmwarePolicyCanBundle(const FirmwareSourceFacts& facts)
{
    return facts.disposition == FirmwareDisposition::Preferred && facts.source_available &&
           facts.modification_allowed && facts.may_ship_in_tree;
}

bool FirmwarePolicyCanLoadRuntime(const FirmwareSourceFacts& facts)
{
    if (FirmwarePolicyCanBundle(facts))
        return true;
    return facts.disposition == FirmwareDisposition::RuntimePackage && !facts.may_ship_in_tree &&
           facts.may_ship_as_release_artifact && facts.requires_license_notice && facts.requires_exact_hash;
}

void FirmwarePolicySelfTest()
{
#ifndef DUETOS_HOST_TEST
    const FirmwareSourceFacts* iwl = FirmwarePolicyFind(FirmwareFamily::IntelIwlwifi);
    KASSERT(iwl != nullptr, "drivers/net/firmware_policy", "missing iwlwifi policy");
    KASSERT(!FirmwarePolicyCanBundle(*iwl), "drivers/net/firmware_policy", "iwlwifi blob should not bundle");
    KASSERT(FirmwarePolicyCanLoadRuntime(*iwl), "drivers/net/firmware_policy", "iwlwifi should be runtime-loadable");
    KASSERT(iwl->may_ship_as_release_artifact, "drivers/net/firmware_policy",
            "iwlwifi should be allowed in release firmware kit");
    KASSERT(iwl->requires_license_notice && iwl->requires_exact_hash, "drivers/net/firmware_policy",
            "iwlwifi runtime firmware needs notice + exact hash");

    const FirmwareSourceFacts* ath = FirmwarePolicyFindByName("ath9k-htc-open");
    KASSERT(ath != nullptr, "drivers/net/firmware_policy", "missing ath9k policy");
    KASSERT(FirmwarePolicyCanBundle(*ath), "drivers/net/firmware_policy", "ath9k open firmware should bundle");
    KASSERT(FirmwarePolicyCanLoadRuntime(*ath), "drivers/net/firmware_policy", "ath9k open firmware should load");
    KASSERT(ath->may_ship_as_release_artifact && !ath->requires_license_notice, "drivers/net/firmware_policy",
            "ath9k open firmware kit flags wrong");

    const FirmwareSourceFacts* nexmon = FirmwarePolicyFind(FirmwareFamily::BroadcomBrcmFullMac);
    KASSERT(nexmon != nullptr, "drivers/net/firmware_policy", "missing nexmon policy");
    KASSERT(!FirmwarePolicyCanBundle(*nexmon), "drivers/net/firmware_policy", "nexmon should not bundle");
    KASSERT(!FirmwarePolicyCanLoadRuntime(*nexmon), "drivers/net/firmware_policy", "nexmon should stay research-only");

    const FirmwareSourceFacts* mt76 = FirmwarePolicyFind(FirmwareFamily::MediatekMt76);
    KASSERT(mt76 != nullptr, "drivers/net/firmware_policy", "missing mt76 policy");
    KASSERT(!FirmwarePolicyCanBundle(*mt76), "drivers/net/firmware_policy", "mt76 blob should not bundle");
    KASSERT(FirmwarePolicyCanLoadRuntime(*mt76), "drivers/net/firmware_policy", "mt76 should be runtime-loadable");

    const FirmwareSourceFacts* rtw89 = FirmwarePolicyFind(FirmwareFamily::RealtekRtw89);
    KASSERT(rtw89 != nullptr, "drivers/net/firmware_policy", "missing rtw89 policy");
    KASSERT(!FirmwarePolicyCanBundle(*rtw89), "drivers/net/firmware_policy", "rtw89 blob should not bundle");
    KASSERT(FirmwarePolicyCanLoadRuntime(*rtw89), "drivers/net/firmware_policy", "rtw89 should be runtime-loadable");

    const FirmwareSourceFacts* ath11k = FirmwarePolicyFind(FirmwareFamily::QualcommAth11k);
    KASSERT(ath11k != nullptr, "drivers/net/firmware_policy", "missing ath11k policy");
    KASSERT(!FirmwarePolicyCanBundle(*ath11k), "drivers/net/firmware_policy", "ath11k blob should not bundle");
    KASSERT(FirmwarePolicyCanLoadRuntime(*ath11k), "drivers/net/firmware_policy", "ath11k should be runtime-loadable");

    const FirmwareSourceFacts* ath12k = FirmwarePolicyFind(FirmwareFamily::QualcommAth12k);
    KASSERT(ath12k != nullptr, "drivers/net/firmware_policy", "missing ath12k policy");
    KASSERT(!FirmwarePolicyCanBundle(*ath12k), "drivers/net/firmware_policy", "ath12k blob should not bundle");
    KASSERT(FirmwarePolicyCanLoadRuntime(*ath12k), "drivers/net/firmware_policy", "ath12k should be runtime-loadable");

    const OfflineFirmwarePathPolicy* wcn7850_fw = FirmwarePolicyFindOfflinePath(0x17CBu, 0x1107u);
    KASSERT(wcn7850_fw != nullptr && FirmwarePolicyIsOfflineRelativePathSafe(wcn7850_fw->primary_path),
            "drivers/net/firmware_policy", "wcn7850 offline path policy missing or unsafe");

    KASSERT(FirmwarePolicyFindByName("does-not-exist") == nullptr, "drivers/net/firmware_policy",
            "unknown firmware name should miss");
    KASSERT(FirmwareDispositionName(FirmwareDisposition::Preferred)[0] == 'p', "drivers/net/firmware_policy",
            "disposition name mismatch");

    arch::SerialWrite("[firmware-policy] selftest pass\n");
#endif
}

} // namespace duetos::drivers::net
