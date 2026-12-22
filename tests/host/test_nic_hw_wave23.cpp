// test_nic_hw_wave23.cpp — host unit tests for Wave 23 Track 5 commodity
// wired NIC breadth & hardware-contract hardening.
//
// Covers:
//   - kernel/drivers/net/nic_ids.h (Realtek RTL8111/8168/8125/8125BG/8126/8127,
//     Intel I219/I210/I211/I350/I225/I226, Aquantia AQC107/108/111/113,
//     Broadcom BCM57xx tg3, zero range-overlap & wireless-disjointness invariants)
//   - kernel/drivers/net/rtl8125_contract.h (OEM subsystem matching, live PCI
//     surprise-removal validation, BAR2/BAR4/BAR0 selection, TxConfig XID chip
//     revision decode, 16-bit PHYstatus 10..5000M decode, checksum-offload-off)
//   - kernel/drivers/net/intel_wired.h (igb/igc/I219 generation dispatch, BAR0
//     sizing & ring offset layout, RAL0/RAH0 MAC decode, STATUS 10..2500M decode,
//     128B ring alignment, IVAR MSI-X encoding, live identity contract)

#include "drivers/net/intel_wired.h"
#include "drivers/net/nic_ids.h"
#include "drivers/net/rtl8125_contract.h"
#include "host_test_helper.h"

using namespace duetos;
using namespace duetos::drivers::net;
using namespace duetos::drivers::net::nic_ids;

namespace
{

void TestRealtekWiredMatrix()
{
    // Legacy & 1GbE Realtek wired controllers.
    EXPECT_EQ(RealtekWiredFamilyFromDeviceId(0x8139), RealtekWiredFamily::Rtl8139);
    EXPECT_STREQ(RealtekWiredTag(0x8139), "rtl8139");

    EXPECT_EQ(RealtekWiredFamilyFromDeviceId(0x8136), RealtekWiredFamily::Rtl8101e);
    EXPECT_STREQ(RealtekWiredTag(0x8136), "rtl8101e");

    constexpr u16 kRtl8168Ids[] = {0x8168, 0x8161, 0x8162, 0x8167, 0x8169, 0x2502, 0x2600};
    for (const u16 did : kRtl8168Ids)
    {
        EXPECT_EQ(RealtekWiredFamilyFromDeviceId(did), RealtekWiredFamily::Rtl8168);
        EXPECT_STREQ(RealtekWiredTag(did), "rtl8169");
        EXPECT_FALSE(RealtekIs8125FamilyId(did));
        EXPECT_FALSE(Realtek8125BringUpEligible(did, 0x1849, 0x8168, 0x05));
    }

    // 2.5GbE RTL8125 / 8125B / 8125BG / 8125D / Killer E3000.
    constexpr u16 kRtl8125Ids[] = {0x8125, 0x3000};
    for (const u16 did : kRtl8125Ids)
    {
        EXPECT_EQ(RealtekWiredFamilyFromDeviceId(did), RealtekWiredFamily::Rtl8125);
        EXPECT_STREQ(RealtekWiredTag(did), "rtl8125-2.5g");
        EXPECT_TRUE(RealtekIs8125FamilyId(did));
    }

    // 5GbE RTL8126 and 10GbE RTL8127.
    EXPECT_EQ(RealtekWiredFamilyFromDeviceId(0x8126), RealtekWiredFamily::Rtl8126);
    EXPECT_STREQ(RealtekWiredTag(0x8126), "rtl8126-5g");
    EXPECT_TRUE(RealtekIs8125FamilyId(0x8126));

    EXPECT_EQ(RealtekWiredFamilyFromDeviceId(0x8127), RealtekWiredFamily::Rtl8127);
    EXPECT_STREQ(RealtekWiredTag(0x8127), "rtl8127-10g");
    EXPECT_FALSE(RealtekIs8125FamilyId(0x8127));

    // Exhaustive disjointness: no Realtek ID may classify as both wired and wireless,
    // and no wired tag may look wireless to NicFamilyLooksWireless.
    for (u32 did = 0; did <= 0xFFFFu; ++did)
    {
        const u16 id = static_cast<u16>(did);
        const RealtekWiredFamily wired = RealtekWiredFamilyFromDeviceId(id);
        const WirelessBackend wifi = RealtekWirelessBackendFromDeviceId(id);
        EXPECT_FALSE(wired != RealtekWiredFamily::None && wifi != WirelessBackend::None);
        if (wired != RealtekWiredFamily::None)
        {
            const char* tag = RealtekWiredFamilyTag(wired);
            EXPECT_TRUE(tag != nullptr);
            EXPECT_FALSE(NicFamilyLooksWireless(tag));
        }
    }
}

void TestIntelWiredMatrix()
{
    // Modern PCH I219-V/LM cohort (2016-2026).
    constexpr u16 kModernI219[] = {0x156F, 0x1570, 0x15B7, 0x15B8, 0x15BB, 0x15BC, 0x15DF, 0x15E0, 0x0D4E,
                                   0x0D4F, 0x15FB, 0x15FC, 0x1A1E, 0x1A1F, 0x550A, 0x550B, 0x0DC7, 0x0DC8,
                                   0x57A0, 0x57A1, 0x57B3, 0x57B4, 0x57B7, 0x57B8, 0x57B9, 0x57BA};
    for (const u16 did : kModernI219)
    {
        EXPECT_TRUE(IntelIsE1000eId(did));
        EXPECT_TRUE(IntelIsI219Id(did));
        EXPECT_EQ(IntelWiredFamilyFromDeviceId(did), IntelWiredFamily::E1000e);
        EXPECT_TRUE(IntelWiredExtendedProbeEligible(did));
        EXPECT_FALSE(IntelE1000BringUpEligible(did));
    }

    // igb I210/I211/I350 cohort (including I210 OEM1/IT).
    constexpr u16 kIgbSample[] = {0x1521, 0x1522, 0x1523, 0x1524, 0x1533, 0x1534, 0x1535,
                                  0x1536, 0x1537, 0x1538, 0x1539, 0x157B, 0x157C};
    for (const u16 did : kIgbSample)
    {
        EXPECT_TRUE(IntelIsIgbId(did));
        EXPECT_EQ(IntelWiredFamilyFromDeviceId(did), IntelWiredFamily::Igb);
        EXPECT_TRUE(IntelWiredExtendedProbeEligible(did));
        EXPECT_FALSE(IntelE1000BringUpEligible(did));
    }

    // igc I225/I226 2.5GbE cohort.
    constexpr u16 kIgcSample[] = {0x15F2, 0x15F3, 0x0D9F, 0x5502, 0x5503, 0x125B, 0x125C, 0x125D, 0x125E, 0x125F};
    for (const u16 did : kIgcSample)
    {
        EXPECT_TRUE(IntelIsIgcId(did));
        EXPECT_EQ(IntelWiredFamilyFromDeviceId(did), IntelWiredFamily::Igc);
        EXPECT_TRUE(IntelWiredExtendedProbeEligible(did));
        EXPECT_FALSE(IntelE1000BringUpEligible(did));
    }

    // Functional e1000 QEMU profiles remain strictly 0x100E, 0x100F and 0x10D3, disjoint from intel_wired.
    EXPECT_EQ(IntelE1000BringUpProfileFromDeviceId(0x100E), IntelE1000BringUpProfile::Legacy82540Emulated);
    EXPECT_EQ(IntelE1000BringUpProfileFromDeviceId(0x10D3), IntelE1000BringUpProfile::E1000e82574Emulated);
    EXPECT_FALSE(IntelWiredExtendedProbeEligible(0x100E));
    EXPECT_FALSE(IntelWiredExtendedProbeEligible(0x100F));
    EXPECT_FALSE(IntelWiredExtendedProbeEligible(0x10D3));

    for (u32 did = 0; did <= 0xFFFFu; ++did)
    {
        const u16 id = static_cast<u16>(did);
        const bool e1000_emulated = IntelE1000BringUpEligible(id);
        const bool extended = IntelWiredExtendedProbeEligible(id);
        EXPECT_EQ(e1000_emulated, id == 0x100E || id == 0x100F || id == 0x10D3);
        EXPECT_FALSE(e1000_emulated && extended);
        if (extended)
        {
            EXPECT_TRUE(IntelWirelessTag(id) == nullptr);
            EXPECT_NE(IntelWiredFamilyFromDeviceId(id), IntelWiredFamily::None);
        }
    }
}

void TestAquantiaAndBroadcomWiredMatrix()
{
    // Marvell/Aquantia 0x1D6A.
    EXPECT_EQ(kVendorAquantia, 0x1D6Au);
    EXPECT_EQ(AquantiaWiredFamilyFromDeviceId(0x07B1), AquantiaWiredFamily::Aqc107);
    EXPECT_EQ(AquantiaWiredFamilyFromDeviceId(0x87B1), AquantiaWiredFamily::Aqc107);
    EXPECT_STREQ(AquantiaWiredTag(0x07B1), "aqc107-10g");
    EXPECT_STREQ(AquantiaWiredTag(0x87B1), "aqc107-10g");

    EXPECT_EQ(AquantiaWiredFamilyFromDeviceId(0x08B1), AquantiaWiredFamily::Aqc108);
    EXPECT_STREQ(AquantiaWiredTag(0x08B1), "aqc108-5g");
    EXPECT_EQ(AquantiaWiredFamilyFromDeviceId(0x11B1), AquantiaWiredFamily::Aqc111);
    EXPECT_STREQ(AquantiaWiredTag(0x11B1), "aqc111-5g");

    EXPECT_EQ(AquantiaWiredFamilyFromDeviceId(0x04C0), AquantiaWiredFamily::Aqc113);
    EXPECT_EQ(AquantiaWiredFamilyFromDeviceId(0x14C0), AquantiaWiredFamily::Aqc113);
    EXPECT_EQ(AquantiaWiredFamilyFromDeviceId(0x94C0), AquantiaWiredFamily::Aqc113);
    EXPECT_STREQ(AquantiaWiredTag(0x94C0), "aqc113-10g");
    EXPECT_TRUE(AquantiaWiredTag(0x0000) == nullptr);
    EXPECT_TRUE(AquantiaWiredTag(0xFFFF) == nullptr);

    // Broadcom 0x14E4 tg3 explicit table (no coarse 0x1600..0x16FF range).
    constexpr u16 kTg3Sample[] = {0x165F, 0x1682, 0x1686, 0x1687, 0x1677};
    for (const u16 did : kTg3Sample)
    {
        EXPECT_TRUE(BroadcomIsTg3Id(did));
        EXPECT_EQ(BroadcomWiredFamilyFromDeviceId(did), BroadcomWiredFamily::Bcm57xxTg3);
        EXPECT_STREQ(BroadcomWiredTag(did), "bcm57xx-tg3");
        EXPECT_FALSE(NicFamilyLooksWireless(BroadcomWiredTag(did)));
    }
    EXPECT_FALSE(BroadcomIsTg3Id(0x1600));
    EXPECT_FALSE(BroadcomIsTg3Id(0x16FF));
    EXPECT_TRUE(BroadcomWiredTag(0x1600) == nullptr);
    EXPECT_TRUE(BroadcomWiredTag(0x16FF) == nullptr);

    // Zero overlap between Broadcom wired tg3 and wireless tables.
    for (u32 did = 0; did <= 0xFFFFu; ++did)
    {
        const u16 id = static_cast<u16>(did);
        if (BroadcomIsTg3Id(id))
            EXPECT_EQ(BroadcomWirelessCandidateBackendsFromDeviceId(id), 0u);
        const char* aq = AquantiaWiredTag(id);
        if (aq != nullptr)
            EXPECT_FALSE(NicFamilyLooksWireless(aq));
    }
}

void TestRtl8125HardeningContracts()
{
    namespace c = duetos::drivers::net::rtl8125::contract;

    // Reference exact-hardware check remains intact for legacy tests.
    EXPECT_TRUE(c::IsExactHardware(0x10EC, 0x8125, 0x10EC, 0x0123, 0x05));
    EXPECT_FALSE(c::IsExactHardware(0x10EC, 0x8125, 0x1849, 0x8125, 0x05));

    // Real OEM motherboards (ASRock, ASUS, Gigabyte, MSI) + Killer E3000 + RTL8126 accepted.
    EXPECT_TRUE(c::IsSupportedHardware(0x10EC, 0x8125, 0x1849, 0x8125, 0x05)); // ASRock
    EXPECT_TRUE(c::IsSupportedHardware(0x10EC, 0x8125, 0x1043, 0x87D7, 0x05)); // ASUS
    EXPECT_TRUE(c::IsSupportedHardware(0x10EC, 0x8125, 0x1458, 0xE000, 0x04)); // Gigabyte
    EXPECT_TRUE(c::IsSupportedHardware(0x10EC, 0x8125, 0x1462, 0x7D70, 0x06)); // MSI
    EXPECT_TRUE(c::IsSupportedHardware(0x10EC, 0x3000, 0x1043, 0x8810, 0x05)); // Killer E3000
    EXPECT_TRUE(c::IsSupportedHardware(0x10EC, 0x8126, 0x1462, 0x7E26, 0x01)); // RTL8126A 5GbE
    EXPECT_TRUE(Realtek8125BringUpEligible(0x8125, 0x1849, 0x8125, 0x05));
    EXPECT_TRUE(Realtek8125BringUpEligible(0x3000, 0x1043, 0x8810, 0x05));
    EXPECT_TRUE(Realtek8125BringUpEligible(0x8126, 0x1462, 0x7E26, 0x01));

    // Reject wrong vendor, wrong device, or surprise-removed 0xFFFF/0xFF tuples.
    EXPECT_FALSE(c::IsSupportedHardware(0x8086, 0x8125, 0x1849, 0x8125, 0x05));
    EXPECT_FALSE(c::IsSupportedHardware(0x10EC, 0x8168, 0x1849, 0x8168, 0x05));
    EXPECT_FALSE(c::IsSupportedHardware(0x10EC, 0x8125, 0xFFFF, 0x8125, 0x05));
    EXPECT_FALSE(c::IsSupportedHardware(0x10EC, 0x8125, 0x1849, 0xFFFF, 0x05));
    EXPECT_FALSE(c::IsSupportedHardware(0x10EC, 0x8125, 0x1849, 0x8125, 0xFF));
    EXPECT_FALSE(Realtek8125BringUpEligible(0x8125, 0xFFFF, 0xFFFF, 0xFF));

    // Live identity comparison against probed OEM tuple (catches surprise removal & swap).
    const u32 asrock_vd = 0x10ECu | (0x8125u << 16);
    const u32 asrock_cr = 0x02000005u; // Ethernet rev 0x05
    const u32 asrock_sub = 0x1849u | (0x8125u << 16);
    EXPECT_TRUE(
        c::LiveIdentityMatchesProbed(asrock_vd, asrock_cr, asrock_sub, 0x10EC, 0x8125, 0x05, 0x1849, 0x8125, true));
    // Subsystem changed unexpectedly -> rejected.
    EXPECT_FALSE(c::LiveIdentityMatchesProbed(asrock_vd, asrock_cr, 0x1043u | (0x87D7u << 16), 0x10EC, 0x8125, 0x05,
                                              0x1849, 0x8125, true));
    // Surprise-removed all-ones read -> rejected.
    EXPECT_FALSE(c::LiveIdentityMatchesProbed(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x10EC, 0x8125, 0x05, 0x1849,
                                              0x8125, true));
    // Unpopulated subsystem (subsystem_known=false) matches zeroed 0x2C, rejects non-zero mismatch.
    EXPECT_TRUE(
        c::LiveIdentityMatchesProbed(asrock_vd, asrock_cr, 0x00000000u, 0x10EC, 0x8125, 0x05, 0x0000, 0x0000, false));
    EXPECT_FALSE(
        c::LiveIdentityMatchesProbed(asrock_vd, asrock_cr, asrock_sub, 0x10EC, 0x8125, 0x05, 0x0000, 0x0000, false));

    // BAR2 -> BAR4 -> BAR0 selection.
    {
        const c::BarCandidate node1_board[3] = {
            {0, 0xE000, 256, true, false},            // I/O port BAR0
            {2, 0xFE200000ULL, 0x10000, false, true}, // 64 KiB 64-bit MMIO BAR2
            {4, 0xFE210000ULL, 0x4000, false, true},  // 16 KiB MSI-X BAR4
        };
        EXPECT_EQ(c::SelectMmioBar(node1_board, 3), 2u);
    }
    {
        const c::BarCandidate rtl8126_bar4[3] = {
            {0, 0xE000, 256, true, false},
            {2, 0, 0, false, false},                  // BAR2 unused
            {4, 0xFE400000ULL, 0x10000, false, true}, // 64 KiB 64-bit MMIO BAR4
        };
        EXPECT_EQ(c::SelectMmioBar(rtl8126_bar4, 3), 4u);
    }
    {
        const c::BarCandidate synthetic_bar0[3] = {
            {0, 0xFEB00000ULL, 0x4000, false, false},
            {2, 0, 0, false, false},
            {4, 0, 0, false, false},
        };
        EXPECT_EQ(c::SelectMmioBar(synthetic_bar0, 3), 0u);
    }
    {
        const c::BarCandidate undersized[2] = {
            {2, 0xFE200000ULL, 0x1000, false, true}, // < kMinimumMmioBytes (0x1A00)
            {4, 0xFE210000ULL, 0x1000, true, false}, // I/O
        };
        EXPECT_EQ(c::SelectMmioBar(undersized, 2), c::kInvalidBar);
        EXPECT_EQ(c::SelectMmioBar(nullptr, 0), c::kInvalidBar);
    }

    // TxConfig XID decode (including non-zero IFG bits 25:24 masked out by 0xFCF).
    EXPECT_EQ(c::ExtractTxConfigXid(0x60900000u), 0x609u);
    EXPECT_EQ(c::DecodeChipRevisionFromTxConfig(0x60900000u), c::ChipRevision::Rtl8125A);
    EXPECT_EQ(c::ExtractTxConfigXid(0x67100000u), 0x641u); // bits 25:24 = 0b11 masked -> 0x641
    EXPECT_EQ(c::DecodeChipRevisionFromTxConfig(0x67100000u), c::ChipRevision::Rtl8125B);
    EXPECT_STREQ(c::ChipRevisionName(c::ChipRevision::Rtl8125B), "RTL8125B/BG");
    EXPECT_EQ(c::DecodeChipRevisionFromTxConfig(0x68100000u), c::ChipRevision::Rtl8125BP);
    EXPECT_EQ(c::DecodeChipRevisionFromTxConfig(0x68800000u), c::ChipRevision::Rtl8125D);
    EXPECT_EQ(c::DecodeChipRevisionFromTxConfig(0x64900000u), c::ChipRevision::Rtl8126A);
    EXPECT_EQ(c::DecodeChipRevisionFromTxConfig(0x64A00000u), c::ChipRevision::Rtl8126A);
    EXPECT_EQ(c::ExtractTxConfigXid(0xFFFFFFFFu), 0xFFFFu);
    EXPECT_EQ(c::DecodeChipRevisionFromTxConfig(0xFFFFFFFFu), c::ChipRevision::Unknown);

    // 16-bit PHYstatus link & speed decode (10/100/1000/2500/5000M).
    EXPECT_FALSE(c::DecodePhyStatus(0x0000u).link_up);
    EXPECT_FALSE(c::DecodePhyStatus(0x0401u).link_up); // speed bits without LinkStatus
    EXPECT_FALSE(c::DecodePhyStatus(0xFFFFu).link_up); // surprise-removal all-ones

    const auto s10 = c::DecodePhyStatus(static_cast<u16>(c::kPhyLinkStatus | c::kPhySpeed10));
    EXPECT_TRUE(s10.link_up);
    EXPECT_FALSE(s10.full_duplex);
    EXPECT_EQ(s10.speed_mbps, 10u);

    const auto s100 = c::DecodePhyStatus(static_cast<u16>(c::kPhyLinkStatus | c::kPhyFullDuplex | c::kPhySpeed100));
    EXPECT_TRUE(s100.link_up);
    EXPECT_TRUE(s100.full_duplex);
    EXPECT_EQ(s100.speed_mbps, 100u);

    const auto s1000 = c::DecodePhyStatus(static_cast<u16>(c::kPhyLinkStatus | c::kPhyFullDuplex | c::kPhySpeed1000F));
    EXPECT_TRUE(s1000.link_up);
    EXPECT_TRUE(s1000.full_duplex);
    EXPECT_EQ(s1000.speed_mbps, 1000u);

    const auto s2500 = c::DecodePhyStatus(static_cast<u16>(c::kPhyLinkStatus | c::kPhySpeed2500F));
    EXPECT_TRUE(s2500.link_up);
    EXPECT_TRUE(s2500.full_duplex);
    EXPECT_EQ(s2500.speed_mbps, 2500u);

    const auto s5000 = c::DecodePhyStatus(static_cast<u16>(c::kPhyLinkStatus | c::kPhySpeed5000F));
    EXPECT_TRUE(s5000.link_up);
    EXPECT_TRUE(s5000.full_duplex);
    EXPECT_EQ(s5000.speed_mbps, 5000u);

    // C+ Command checksum offload & VLAN detagging cleared, other bits preserved.
    EXPECT_EQ(c::CpCmdChecksumOffloadDisabled(0x007Bu), 0x001Bu);
}

void TestIntelWiredContracts()
{
    namespace iw = duetos::drivers::net::intel_wired_contract;

    // Generation classification.
    EXPECT_EQ(iw::GenerationFromDeviceId(0x1533), iw::Generation::Igb);  // I210
    EXPECT_EQ(iw::GenerationFromDeviceId(0x1539), iw::Generation::Igb);  // I211
    EXPECT_EQ(iw::GenerationFromDeviceId(0x1521), iw::Generation::Igb);  // I350
    EXPECT_EQ(iw::GenerationFromDeviceId(0x15F2), iw::Generation::Igc);  // I225-LM
    EXPECT_EQ(iw::GenerationFromDeviceId(0x15F3), iw::Generation::Igc);  // I225-V
    EXPECT_EQ(iw::GenerationFromDeviceId(0x125C), iw::Generation::Igc);  // I226-V
    EXPECT_EQ(iw::GenerationFromDeviceId(0x1570), iw::Generation::I219); // I219-V
    EXPECT_EQ(iw::GenerationFromDeviceId(0x550B), iw::Generation::I219); // I219-V18
    EXPECT_EQ(iw::GenerationFromDeviceId(0x100E), iw::Generation::None); // QEMU e1000 excluded
    EXPECT_EQ(iw::GenerationFromDeviceId(0x10D3), iw::Generation::None); // QEMU e1000e excluded
    EXPECT_EQ(iw::GenerationFromDeviceId(0x10FB), iw::Generation::None); // ixgbe excluded
    EXPECT_EQ(iw::GenerationFromDeviceId(0x1572), iw::Generation::None); // i40e excluded
    EXPECT_EQ(iw::GenerationFromDeviceId(0x2723), iw::Generation::None); // iwlwifi excluded

    // BAR0 contract & ring register offsets.
    EXPECT_EQ(iw::RxRingBaseOffset(iw::Generation::I219), 0x02800u);
    EXPECT_EQ(iw::TxRingBaseOffset(iw::Generation::I219), 0x03800u);
    EXPECT_EQ(iw::RxRingBaseOffset(iw::Generation::Igb), 0x0C000u);
    EXPECT_EQ(iw::TxRingBaseOffset(iw::Generation::Igb), 0x0E000u);
    EXPECT_EQ(iw::RxRingBaseOffset(iw::Generation::Igc), 0x0C000u);
    EXPECT_EQ(iw::TxRingBaseOffset(iw::Generation::Igc), 0x0E000u);

    EXPECT_TRUE(iw::Bar0MatchesContract(iw::Generation::I219, 0xFE000000ULL, 0x20000, false));
    EXPECT_FALSE(iw::Bar0MatchesContract(iw::Generation::I219, 0xFE000000ULL, 0x4000, false));
    EXPECT_FALSE(iw::Bar0MatchesContract(iw::Generation::I219, 0xFE000000ULL, 0x20000, true));
    EXPECT_TRUE(iw::Bar0MatchesContract(iw::Generation::Igc, 0xFE100000ULL, 0x100000, false));
    EXPECT_FALSE(iw::Bar0MatchesContract(iw::Generation::Igc, 0xFE100000ULL, 0x8000, false));
    EXPECT_FALSE(iw::Bar0MatchesContract(iw::Generation::None, 0xFE100000ULL, 0x100000, false));

    // STATUS link-up and 10/100/1000/2500M decode.
    EXPECT_TRUE(iw::StatusGone(0xFFFFFFFFu));
    EXPECT_FALSE(iw::DecodeStatus(iw::Generation::Igc, 0xFFFFFFFFu).valid);

    const auto down = iw::DecodeStatus(iw::Generation::Igb, 0x00000081u);
    EXPECT_TRUE(down.valid);
    EXPECT_FALSE(down.link_up);
    EXPECT_EQ(down.speed_mbps, 0u);

    const auto l10 = iw::DecodeStatus(iw::Generation::I219, iw::kStatusLu);
    EXPECT_TRUE(l10.valid);
    EXPECT_TRUE(l10.link_up);
    EXPECT_FALSE(l10.full_duplex);
    EXPECT_EQ(l10.speed_mbps, 10u);

    const auto l100 = iw::DecodeStatus(iw::Generation::I219, iw::kStatusLu | iw::kStatusFd | (1u << 6));
    EXPECT_TRUE(l100.valid);
    EXPECT_TRUE(l100.link_up);
    EXPECT_TRUE(l100.full_duplex);
    EXPECT_EQ(l100.speed_mbps, 100u);

    const auto l1000_igb = iw::DecodeStatus(iw::Generation::Igb, iw::kStatusLu | iw::kStatusFd | (2u << 6));
    EXPECT_TRUE(l1000_igb.valid);
    EXPECT_TRUE(l1000_igb.link_up);
    EXPECT_EQ(l1000_igb.speed_mbps, 1000u);

    // Bit 22 (`IGC_STATUS_SPEED_2500`) decodes as 2500M on igc only, 1000M on igb/I219.
    const u32 st_2500 = iw::kStatusLu | iw::kStatusFd | (2u << 6) | iw::kStatusSpeed2500;
    const auto l2500_igc = iw::DecodeStatus(iw::Generation::Igc, st_2500);
    EXPECT_TRUE(l2500_igc.valid);
    EXPECT_TRUE(l2500_igc.link_up);
    EXPECT_TRUE(l2500_igc.full_duplex);
    EXPECT_EQ(l2500_igc.speed_mbps, 2500u);
    EXPECT_EQ(iw::DecodeStatus(iw::Generation::Igb, st_2500).speed_mbps, 1000u);

    // RAL0/RAH0 MAC decode.
    u8 mac[6]{};
    EXPECT_TRUE(iw::DecodeMacFromRalRah(0x44332202u, iw::kRahAddressValid | 0x00006655u, mac));
    EXPECT_EQ(mac[0], 0x02u);
    EXPECT_EQ(mac[1], 0x22u);
    EXPECT_EQ(mac[2], 0x33u);
    EXPECT_EQ(mac[3], 0x44u);
    EXPECT_EQ(mac[4], 0x55u);
    EXPECT_EQ(mac[5], 0x66u);
    EXPECT_FALSE(iw::DecodeMacFromRalRah(0x44332202u, 0x00006655u, mac));                        // AV=0
    EXPECT_FALSE(iw::DecodeMacFromRalRah(0x00000000u, iw::kRahAddressValid, mac));               // all-zero
    EXPECT_FALSE(iw::DecodeMacFromRalRah(0x44332201u, iw::kRahAddressValid | 0x00006655u, mac)); // multicast
    EXPECT_FALSE(iw::DecodeMacFromRalRah(0xFFFFFFFFu, 0xFFFFFFFFu, mac));                        // gone
    EXPECT_FALSE(iw::DecodeMacFromRalRah(0x44332202u, iw::kRahAddressValid | 0x00006655u, nullptr));

    // Ring alignment & MSI-X IVAR encoding.
    EXPECT_TRUE(iw::RingBaseValid(0x10000000ULL, 4096u));
    EXPECT_FALSE(iw::RingBaseValid(0x10000040ULL, 4096u)); // 64B aligned, needs 128B
    EXPECT_FALSE(iw::RingBaseValid(0ULL, 4096u));
    EXPECT_FALSE(iw::RingBaseValid(0x100000000ULL, 4096u)); // >32-bit Dma32
    EXPECT_EQ(iw::EncodeIvarByte(0u, true), 0x80u);
    EXPECT_EQ(iw::EncodeIvarByte(3u, false), 0x03u);
    EXPECT_EQ(iw::EncodeIvar0RxTx(0u, true, 1u, true), 0x00008180u);

    // Live PCI identity match & surprise-removal rejection.
    const u32 i226_vd = 0x8086u | (0x125Cu << 16);
    const u32 i226_cr = 0x02000004u;
    const u32 i226_sub = 0x1043u | (0x8838u << 16);
    EXPECT_TRUE(iw::LiveIdentityMatchesProbed(i226_vd, i226_cr, i226_sub, 0x8086, 0x125C, 0x04, 0x1043, 0x8838, true));
    EXPECT_FALSE(iw::LiveIdentityMatchesProbed(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x8086, 0x125C, 0x04, 0x1043,
                                               0x8838, true));
    EXPECT_FALSE(iw::LiveIdentityMatchesProbed(i226_vd, i226_cr, 0x1849u | (0x125Cu << 16), 0x8086, 0x125C, 0x04,
                                               0x1043, 0x8838, true));
}

} // namespace

int main()
{
    TestRealtekWiredMatrix();
    TestIntelWiredMatrix();
    TestAquantiaAndBroadcomWiredMatrix();
    TestRtl8125HardeningContracts();
    TestIntelWiredContracts();
    return ::duetos_host_test::finish_main("nic_hw_wave23");
}
