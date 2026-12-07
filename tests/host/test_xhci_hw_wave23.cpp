// test_xhci_hw_wave23.cpp — hosted unit tests for Wave 23 Track 7 real-hardware
// xHCI USB 3.x/2.0 & HID quirks:
//   - kernel/drivers/usb/xhci_quirks.h
//   - kernel/drivers/usb/xhci.h
//   - kernel/drivers/usb/xhci_internal.h
//   - kernel/drivers/usb/xhci_descparse.cpp
//
// Covers:
//   1. USBLEGSUP xECP extended capability walk loop bounds (<= 32), OOB/MMIO-gone
//      guards, and BIOS -> OS ownership handoff state machine (including RW1C
//      preservation and forced SMI disable on BIOS timeout).
//   2. Intel PCH / AMD FCH / ASMedia / Renesas controller quirk classification,
//      64-bit addressing (AC64) checks, and Intel USB2PR/USB3_PSSEN mask gating.
//   3. Port Power (PORTSC.PP) assertion and USB3 Warm Port Reset (WPR/WRC)
//      state-machine decisions.
//   4. Bounded USB Hub cascade (depth 1..2): Hub descriptor parsing (0x29/0x2A),
//      GET_PORT_STATUS speed decoding, xHCI Route String math, TT inheritance,
//      and Slot Context DW0/DW1/DW2 encoding.
//   5. Composite gaming HID (up to 8 interfaces, large wMaxPacketSize), 16-bit
//      XY + Wheel + AC-Pan + 5-button gaming mouse decoding, NKRO keyboard
//      bitmap decoding, and MSC Bulk-Only / Hub config parsing.

#include "host_test_helper.h"

#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_internal.h"
#include "drivers/usb/xhci_quirks.h"

#include <array>
#include <cstddef>
#include <cstdint>

using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::drivers::usb::xhci;
using namespace duetos::drivers::usb::xhci::internal;

// Host stubs for the kernel logging/panic symbols referenced by xhci_descparse.cpp.
namespace duetos::arch
{

void SerialWrite(const char* s)
{
    if (s != nullptr)
        std::fputs(s, stdout);
}

void SerialWriteHex(u64 v)
{
    std::printf("0x%llx", static_cast<unsigned long long>(v));
}

} // namespace duetos::arch

namespace duetos::core
{

[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64 value)
{
    std::printf("FAIL: kernel panic from %s: %s (value=0x%llx)\n", subsystem != nullptr ? subsystem : "?",
                message != nullptr ? message : "?", static_cast<unsigned long long>(value));
    std::exit(1);
}

} // namespace duetos::core

namespace
{

constexpr u8 kDescConfig = 0x02u;
constexpr u8 kDescInterface = 0x04u;
constexpr u8 kDescEndpoint = 0x05u;
constexpr u8 kDescHid = 0x21u;
constexpr u8 kDescReport = 0x22u;
constexpr u8 kClassHid = 0x03u;
constexpr u8 kClassMsc = 0x08u;
constexpr u8 kClassHub = 0x09u;
constexpr u8 kSubclassBoot = 0x01u;
constexpr u8 kProtoKeyboard = 0x01u;
constexpr u8 kProtoMouse = 0x02u;
constexpr u8 kEpBulk = 0x02u;
constexpr u8 kEpInterrupt = 0x03u;

void WriteLe16(u8* dst, u16 v)
{
    dst[0] = static_cast<u8>(v & 0xFFu);
    dst[1] = static_cast<u8>((v >> 8) & 0xFFu);
}

void AppendHidInterface(u8* dst, u32& pos, u8 iface_num, u8 subclass, u8 proto, u8 ep_addr, u16 mps, u8 interval,
                        u16 report_len)
{
    // Interface descriptor (9 bytes).
    dst[pos++] = 9u;
    dst[pos++] = kDescInterface;
    dst[pos++] = iface_num;
    dst[pos++] = 0u;
    dst[pos++] = 1u;
    dst[pos++] = kClassHid;
    dst[pos++] = subclass;
    dst[pos++] = proto;
    dst[pos++] = 0u;
    // HID class descriptor (9 bytes).
    dst[pos++] = 9u;
    dst[pos++] = kDescHid;
    dst[pos++] = 0x11u;
    dst[pos++] = 0x01u;
    dst[pos++] = 0u;
    dst[pos++] = 1u;
    dst[pos++] = kDescReport;
    WriteLe16(dst + pos, report_len);
    pos += 2u;
    // Interrupt-IN endpoint descriptor (7 bytes).
    dst[pos++] = 7u;
    dst[pos++] = kDescEndpoint;
    dst[pos++] = ep_addr;
    dst[pos++] = kEpInterrupt;
    WriteLe16(dst + pos, mps);
    pos += 2u;
    dst[pos++] = interval;
}

void test_xecp_walk_normal_and_bounds()
{
    // 1. xECP == 0 -> NotFound without touching MMIO.
    {
        u32 reads = 0u;
        const XhciExtCapSearchResult r = XhciFindExtendedCap(0x00000005u, 4096u, kXhciExtCapIdLegacySupport,
                                                             [&](u64) -> u32
                                                             {
                                                                 ++reads;
                                                                 return 0u;
                                                             });
        EXPECT_EQ(static_cast<u32>(r.status), static_cast<u32>(XhciExtCapWalkStatus::NotFound));
        EXPECT_EQ(r.caps_visited, 0u);
        EXPECT_EQ(reads, 0u);
    }

    // 2. Normal chain: cap0 @ 0x100 (Supported Protocol, next=4 dwords -> 0x110),
    //    cap1 @ 0x110 (USBLEGSUP, ID=1).
    {
        std::array<u32, 256> mmio{};
        mmio[0x100u / 4u] = static_cast<u32>(kXhciExtCapIdSupportedProto) | (4u << 8);
        mmio[0x110u / 4u] = static_cast<u32>(kXhciExtCapIdLegacySupport) | (0u << 8) | kUsbLegSupBiosOwned;
        const u32 hcc1 = (0x100u / 4u) << 16;
        const XhciExtCapSearchResult r =
            XhciFindExtendedCap(hcc1, mmio.size() * sizeof(u32), kXhciExtCapIdLegacySupport,
                                [&](u64 off) -> u32 { return mmio[static_cast<std::size_t>(off / 4u)]; });
        EXPECT_EQ(static_cast<u32>(r.status), static_cast<u32>(XhciExtCapWalkStatus::Found));
        EXPECT_EQ(r.offset, 0x110ULL);
        EXPECT_EQ(r.caps_visited, 2u);
    }

    // 3. Corrupt chain exceeding kXhciMaxExtCapWalk (32) must terminate cleanly.
    {
        std::array<u32, 512> mmio{};
        for (u32 i = 0u; i < 40u; ++i)
        {
            const u32 dword_idx = (0x100u / 4u) + i * 2u;
            mmio[dword_idx] = static_cast<u32>(kXhciExtCapIdSupportedProto) | (2u << 8);
        }
        const u32 hcc1 = (0x100u / 4u) << 16;
        const XhciExtCapSearchResult r =
            XhciFindExtendedCap(hcc1, mmio.size() * sizeof(u32), kXhciExtCapIdLegacySupport,
                                [&](u64 off) -> u32 { return mmio[static_cast<std::size_t>(off / 4u)]; });
        EXPECT_EQ(static_cast<u32>(r.status), static_cast<u32>(XhciExtCapWalkStatus::LimitExceeded));
        EXPECT_EQ(r.caps_visited, kXhciMaxExtCapWalk);
    }

    // 4. Out-of-bounds xECP and out-of-bounds next pointer never read past mapped_bytes.
    {
        u32 reads = 0u;
        const u32 hcc1_oob = (0x400u / 4u) << 16;
        const XhciExtCapSearchResult r = XhciFindExtendedCap(hcc1_oob, 0x200u, kXhciExtCapIdLegacySupport,
                                                             [&](u64) -> u32
                                                             {
                                                                 ++reads;
                                                                 return 0u;
                                                             });
        EXPECT_EQ(static_cast<u32>(r.status), static_cast<u32>(XhciExtCapWalkStatus::OutOfBounds));
        EXPECT_EQ(reads, 0u);
    }

    // 5. All-ones MMIO read aborts walk with MmioGone.
    {
        const u32 hcc1 = (0x80u / 4u) << 16;
        const XhciExtCapSearchResult r =
            XhciFindExtendedCap(hcc1, 0x1000u, kXhciExtCapIdLegacySupport, [](u64) -> u32 { return kXhciMmioAllOnes; });
        EXPECT_EQ(static_cast<u32>(r.status), static_cast<u32>(XhciExtCapWalkStatus::MmioGone));
        EXPECT_EQ(r.caps_visited, 1u);
    }
}

void test_usblegsup_handoff_state_machine()
{
    constexpr u64 kCapOff = 0x100u;
    constexpr u32 kHcc1 = static_cast<u32>((kCapOff / 4u) << 16);

    // 1. Already OS-owned: BIOS=0, OS=0, SMI enables set + RW1C status bits set.
    {
        u32 reg_legsup = static_cast<u32>(kXhciExtCapIdLegacySupport);
        u32 reg_ctlsts = kUsbLegCtlStsSmiEnableMask | kUsbLegCtlStsRw1cMask | (1u << 20);
        u32 written_ctlsts = 0xFFFFFFFFu;
        u32 delays = 0u;

        const XhciLegSupOutcome out = XhciPerformBiosHandoff(
            kHcc1, 0x400u, 100u, [&](u64 off) -> u32 { return (off == kCapOff) ? reg_legsup : reg_ctlsts; },
            [&](u64 off, u32 val)
            {
                if (off == kCapOff)
                    reg_legsup = val;
                else if (off == kCapOff + 4u)
                {
                    written_ctlsts = val;
                    // Simulate RW1C semantics on bits 29..31: writing 1 clears, 0 preserves.
                    const u32 preserved_rw1c = reg_ctlsts & kUsbLegCtlStsRw1cMask & ~(val & kUsbLegCtlStsRw1cMask);
                    reg_ctlsts = (val & ~kUsbLegCtlStsRw1cMask) | preserved_rw1c;
                }
            },
            [&]() { ++delays; });

        EXPECT_EQ(static_cast<u32>(out.result), static_cast<u32>(XhciLegSupResult::AlreadyOsOwned));
        EXPECT_EQ(delays, 0u);
        EXPECT_TRUE((reg_legsup & kUsbLegSupOsOwned) != 0u);
        EXPECT_EQ(written_ctlsts & kUsbLegCtlStsSmiEnableMask, 0u);
        EXPECT_EQ(written_ctlsts & kUsbLegCtlStsRw1cMask, 0u);
        EXPECT_EQ(reg_ctlsts & kUsbLegCtlStsRw1cMask, kUsbLegCtlStsRw1cMask);
        EXPECT_TRUE((reg_ctlsts & (1u << 20)) != 0u);
    }

    // 2. BIOS yields after 4 polls.
    {
        u32 reg_legsup = static_cast<u32>(kXhciExtCapIdLegacySupport) | kUsbLegSupBiosOwned;
        u32 reg_ctlsts = kUsbLegCtlStsSmiEnableMask | (1u << 29);
        u32 poll_reads = 0u;
        u32 delays = 0u;

        const XhciLegSupOutcome out = XhciPerformBiosHandoff(
            kHcc1, 0x400u, 20u,
            [&](u64 off) -> u32
            {
                if (off == kCapOff)
                {
                    if ((reg_legsup & kUsbLegSupOsOwned) != 0u)
                    {
                        ++poll_reads;
                        if (poll_reads >= 4u)
                            reg_legsup &= ~kUsbLegSupBiosOwned;
                    }
                    return reg_legsup;
                }
                return reg_ctlsts;
            },
            [&](u64 off, u32 val)
            {
                if (off == kCapOff)
                    reg_legsup = val;
                else if (off == kCapOff + 4u)
                {
                    const u32 preserved = reg_ctlsts & kUsbLegCtlStsRw1cMask & ~(val & kUsbLegCtlStsRw1cMask);
                    reg_ctlsts = (val & ~kUsbLegCtlStsRw1cMask) | preserved;
                }
            },
            [&]() { ++delays; });

        EXPECT_EQ(static_cast<u32>(out.result), static_cast<u32>(XhciLegSupResult::HandedOff));
        EXPECT_EQ(out.polls_used, 4u);
        EXPECT_EQ(delays, 3u);
        EXPECT_EQ(reg_legsup & kUsbLegSupBiosOwned, 0u);
        EXPECT_TRUE((reg_legsup & kUsbLegSupOsOwned) != 0u);
        EXPECT_EQ(reg_ctlsts & kUsbLegCtlStsSmiEnableMask, 0u);
        EXPECT_EQ(reg_ctlsts & (1u << 29), 1u << 29);
    }

    // 3. BIOS refuses to yield -> TimedOutForced clears BIOS bit, keeps OS bit, clears SMIs.
    {
        u32 reg_legsup = static_cast<u32>(kXhciExtCapIdLegacySupport) | kUsbLegSupBiosOwned;
        u32 reg_ctlsts = kUsbLegCtlStsSmiEnableMask | kUsbLegCtlStsRw1cMask;
        u32 delays = 0u;

        const XhciLegSupOutcome out = XhciPerformBiosHandoff(
            kHcc1, 0x400u, 8u, [&](u64 off) -> u32 { return (off == kCapOff) ? reg_legsup : reg_ctlsts; },
            [&](u64 off, u32 val)
            {
                if (off == kCapOff)
                    reg_legsup = val;
                else if (off == kCapOff + 4u)
                {
                    const u32 preserved = reg_ctlsts & kUsbLegCtlStsRw1cMask & ~(val & kUsbLegCtlStsRw1cMask);
                    reg_ctlsts = (val & ~kUsbLegCtlStsRw1cMask) | preserved;
                }
            },
            [&]() { ++delays; });

        EXPECT_EQ(static_cast<u32>(out.result), static_cast<u32>(XhciLegSupResult::TimedOutForced));
        EXPECT_EQ(out.polls_used, 8u);
        EXPECT_EQ(delays, 8u);
        EXPECT_EQ(reg_legsup & kUsbLegSupBiosOwned, 0u);
        EXPECT_TRUE((reg_legsup & kUsbLegSupOsOwned) != 0u);
        EXPECT_EQ(reg_ctlsts & kUsbLegCtlStsSmiEnableMask, 0u);
        EXPECT_EQ(reg_ctlsts & kUsbLegCtlStsRw1cMask, kUsbLegCtlStsRw1cMask);
    }
}

void test_controller_quirks_ac64_and_intel_routing()
{
    const XhciControllerQuirks intel = XhciClassifyControllerQuirks(kPciVendorIntel, 0x8C31u);
    EXPECT_EQ(static_cast<u32>(intel.family), static_cast<u32>(XhciControllerFamily::IntelPch));
    EXPECT_TRUE((intel.flags & kXhciQuirkIntelPortRouting) != 0u);
    EXPECT_TRUE((intel.flags & kXhciQuirkWarmResetFallback) != 0u);
    EXPECT_TRUE(XhciIsIntelLegacyPortRouteDevice(kPciVendorIntel, 0x8C31u));
    EXPECT_FALSE(XhciIsIntelLegacyPortRouteDevice(kPciVendorIntel, 0x7A60u));
    EXPECT_FALSE(XhciIsIntelLegacyPortRouteDevice(kPciVendorAmd, 0x8C31u));

    const XhciControllerQuirks amd = XhciClassifyControllerQuirks(kPciVendorAmd, 0x15E0u);
    EXPECT_EQ(static_cast<u32>(amd.family), static_cast<u32>(XhciControllerFamily::AmdFch));
    EXPECT_TRUE((amd.flags & kXhciQuirkAmdPortPowerStabilize) != 0u);
    EXPECT_TRUE((amd.flags & kXhciQuirkSlowPortPower) != 0u);
    EXPECT_TRUE(amd.port_power_settle_ms >= 20u);

    const XhciControllerQuirks asmedia = XhciClassifyControllerQuirks(kPciVendorAsmedia, 0x2142u);
    EXPECT_EQ(static_cast<u32>(asmedia.family), static_cast<u32>(XhciControllerFamily::Asmedia));
    EXPECT_TRUE((asmedia.flags & kXhciQuirkSlowPortPower) != 0u);

    const XhciControllerQuirks renesas = XhciClassifyControllerQuirks(kPciVendorRenesas, 0x0014u);
    EXPECT_EQ(static_cast<u32>(renesas.family), static_cast<u32>(XhciControllerFamily::Renesas));
    EXPECT_TRUE((renesas.flags & kXhciQuirkRenesasResetDelay) != 0u);

    const XhciControllerQuirks generic = XhciClassifyControllerQuirks(0x1B36u, 0x000Du);
    EXPECT_EQ(static_cast<u32>(generic.family), static_cast<u32>(XhciControllerFamily::Generic));

    // Intel USB2PR/USB3_PSSEN mask gating.
    u32 next = 0u;
    EXPECT_FALSE(XhciComputeIntelPortRouteUpdate(0x00000000u, 0x00000000u, &next));
    EXPECT_FALSE(XhciComputeIntelPortRouteUpdate(0x00000000u, 0xFFFFFFFFu, &next));
    EXPECT_FALSE(XhciComputeIntelPortRouteUpdate(0xFFFFFFFFu, 0x0000003Fu, &next));
    EXPECT_FALSE(XhciComputeIntelPortRouteUpdate(0x0000003Fu, 0x0000003Fu, &next));
    EXPECT_TRUE(XhciComputeIntelPortRouteUpdate(0x00000105u, 0x0000003Fu, &next));
    EXPECT_EQ(next, 0x0000013Fu);

    // HCCPARAMS1.AC64 addressing checks.
    EXPECT_TRUE(XhciSupports64BitAddressing(0x00000001u));
    EXPECT_FALSE(XhciSupports64BitAddressing(0x00000004u));
    EXPECT_TRUE(XhciPhysAddressAllowed(0x1'8000'0000ULL, true));
    EXPECT_FALSE(XhciPhysAddressAllowed(0x1'8000'0000ULL, false));
    EXPECT_TRUE(XhciPhysAddressAllowed(0xFFFF'F000ULL, false));
}

void test_port_power_and_wpr_decisions()
{
    // Asserting PP must preserve unrelated bits and never set RW1C bits.
    const u32 cold_port = kXhciPortScCcs | kXhciPortScCsc | kXhciPortScPed;
    const u32 pp_write = XhciPortScAssertPowerValue(cold_port);
    EXPECT_TRUE((pp_write & kXhciPortScPp) != 0u);
    EXPECT_EQ(pp_write & kPortScMaskRw1c, 0u);

    // SuperSpeed port in RxDetect (PLS=5): needs WPR only after normal PR fails.
    const u32 ss_rxdetect = kPortScMaskPp | (4u << kPortScSpeedShift) | (static_cast<u32>(kPortPlsRxDetect) << 5);
    EXPECT_FALSE(XhciPortNeedsWarmReset(ss_rxdetect, false));
    EXPECT_TRUE(XhciPortNeedsWarmReset(ss_rxdetect, true));

    // SuperSpeed+ port in Inactive (PLS=6) or Compliance (PLS=10): needs WPR immediately.
    const u32 ss_inactive = kPortScMaskPp | (5u << kPortScSpeedShift) | (static_cast<u32>(kPortPlsInactive) << 5);
    const u32 ss_compliance = kPortScMaskPp | (0u << kPortScSpeedShift) | (static_cast<u32>(kPortPlsCompliance) << 5);
    EXPECT_TRUE(XhciPortNeedsWarmReset(ss_inactive, false));
    EXPECT_TRUE(XhciPortNeedsWarmReset(ss_compliance, false));

    // USB 2.0 speeds (FS=1, LS=2, HS=3) must NEVER receive WPR.
    const u32 hs_rxdetect = kPortScMaskPp | (3u << kPortScSpeedShift) | (static_cast<u32>(kPortPlsRxDetect) << 5);
    const u32 fs_inactive = kPortScMaskPp | (1u << kPortScSpeedShift) | (static_cast<u32>(kPortPlsInactive) << 5);
    const u32 ls_compliance = kPortScMaskPp | (2u << kPortScSpeedShift) | (static_cast<u32>(kPortPlsCompliance) << 5);
    EXPECT_FALSE(XhciPortNeedsWarmReset(hs_rxdetect, true));
    EXPECT_FALSE(XhciPortNeedsWarmReset(fs_inactive, true));
    EXPECT_FALSE(XhciPortNeedsWarmReset(ls_compliance, true));

    // Unpowered, already-enabled, U0, and gone ports never trigger WPR.
    EXPECT_FALSE(XhciPortNeedsWarmReset(ss_inactive & ~kPortScMaskPp, true));
    EXPECT_FALSE(XhciPortNeedsWarmReset(ss_inactive | kPortScMaskPed, true));
    EXPECT_FALSE(XhciPortNeedsWarmReset(kPortScMaskPp | (4u << kPortScSpeedShift), true));
    EXPECT_FALSE(XhciPortNeedsWarmReset(kXhciMmioAllOnes, true));

    // WPR write mask & WRC completion / ACK.
    const u32 wpr_wr = XhciPortScWarmResetValue(ss_inactive | kPortScMaskWrc | kPortScMaskPed);
    EXPECT_TRUE((wpr_wr & kPortScMaskWpr) != 0u);
    EXPECT_EQ(wpr_wr & kPortScMaskRw1c, 0u);

    const u32 wpr_done = kPortScMaskPp | kPortScMaskPed | kPortScMaskWrc | kPortScMaskPrc;
    EXPECT_TRUE(XhciWarmResetComplete(wpr_done));
    const u32 ack = XhciPortScAckResetChangesValue(wpr_done);
    EXPECT_EQ(ack & (kPortScMaskWrc | kPortScMaskPrc), kPortScMaskWrc | kPortScMaskPrc);
    EXPECT_EQ(ack & kPortScMaskPed, 0u);
}

void test_hub_cascade_route_string_and_slot_context()
{
    // Route String construction across depth 0 -> 1 -> 2 and port > 15 clamping.
    EXPECT_EQ(XhciBuildRouteStringTier(3u, 0u), 0x00003u);
    EXPECT_EQ(XhciBuildRouteStringTier(5u, 1u), 0x00050u);
    EXPECT_EQ(XhciBuildRouteStringTier(18u, 2u), 0x00F00u);
    EXPECT_EQ(XhciBuildRouteStringTier(0u, 0u), 0u);
    EXPECT_EQ(XhciBuildRouteStringTier(2u, 5u), 0u);

    const u32 tier1_route = XhciAppendRouteString(0u, 0u, 2u);
    EXPECT_EQ(tier1_route, 0x00002u);
    const u32 tier2_route = XhciAppendRouteString(tier1_route, 1u, 7u);
    EXPECT_EQ(tier2_route, 0x00072u);

    // USB 2.0 Hub Descriptor (0x29): 4 ports, TTT = 2 (bits 6:5 = 10 -> 0x40),
    // bPwrOn2PwrGood = 50 (100 ms).
    const u8 usb2_hub_desc[9] = {9u, kUsbDescTypeHub, 4u, 0x49u, 0x00u, 50u, 100u, 0x00u, 0xFFu};
    const XhciHubDescriptorInfo h2 = XhciParseHubDescriptor(usb2_hub_desc, sizeof(usb2_hub_desc), false);
    EXPECT_TRUE(h2.valid);
    EXPECT_FALSE(h2.is_superspeed);
    EXPECT_EQ(static_cast<u32>(h2.num_ports), 4u);
    EXPECT_EQ(static_cast<u32>(h2.tt_think_time), 2u);
    EXPECT_EQ(static_cast<u32>(h2.power_on_good_ms), 100u);

    // SuperSpeed Hub Descriptor (0x2A): 16 ports (clamped to 15), 5*2ms -> clamped to 20ms min.
    const u8 ss_hub_desc[12] = {12u, kUsbDescTypeSsHub, 16u, 0x00u, 0x00u, 5u, 0u, 0u, 0u, 0u, 0u, 0u};
    const XhciHubDescriptorInfo h3 = XhciParseHubDescriptor(ss_hub_desc, sizeof(ss_hub_desc), true);
    EXPECT_TRUE(h3.valid);
    EXPECT_TRUE(h3.is_superspeed);
    EXPECT_EQ(static_cast<u32>(h3.num_ports), 15u);
    EXPECT_EQ(static_cast<u32>(h3.tt_think_time), 0u);
    EXPECT_EQ(static_cast<u32>(h3.power_on_good_ms), 20u);

    // Reject malformed / wrong-type / truncated hub descriptors.
    EXPECT_FALSE(XhciParseHubDescriptor(usb2_hub_desc, 6u, false).valid);
    EXPECT_FALSE(XhciParseHubDescriptor(usb2_hub_desc, sizeof(usb2_hub_desc), true).valid);
    const u8 zero_port_hub[9] = {9u, kUsbDescTypeHub, 0u, 0u, 0u, 50u, 0u, 0u, 0u};
    EXPECT_FALSE(XhciParseHubDescriptor(zero_port_hub, sizeof(zero_port_hub), false).valid);

    // Hub GET_PORT_STATUS decoding across LS/FS/HS/SS.
    const u8 raw_ls[4] = {0x03u, 0x03u, 0x11u, 0x00u}; // conn+en + power+LS, C_CONN+C_RESET
    const XhciHubPortStatus ps_ls = XhciDecodeHubPortStatus(3u, raw_ls);
    EXPECT_TRUE(ps_ls.connected);
    EXPECT_TRUE(ps_ls.enabled);
    EXPECT_TRUE(ps_ls.powered);
    EXPECT_EQ(static_cast<u32>(ps_ls.xhci_speed), 2u);

    const u8 raw_hs[4] = {0x03u, 0x05u, 0x10u, 0x00u}; // conn+en + power+HS
    const XhciHubPortStatus ps_hs = XhciDecodeHubPortStatus(3u, raw_hs);
    EXPECT_EQ(static_cast<u32>(ps_hs.xhci_speed), 3u);

    const u8 raw_fs[4] = {0x03u, 0x01u, 0x00u, 0x00u}; // conn+en + power, neither LS nor HS
    const XhciHubPortStatus ps_fs = XhciDecodeHubPortStatus(3u, raw_fs);
    EXPECT_EQ(static_cast<u32>(ps_fs.xhci_speed), 1u);

    const u8 raw_ss[4] = {0x03u, 0x02u, 0x00u, 0x00u}; // SS hub: conn+en + SS power (bit 9)
    const XhciHubPortStatus ps_ss = XhciDecodeHubPortStatus(4u, raw_ss);
    EXPECT_TRUE(ps_ss.powered);
    EXPECT_EQ(static_cast<u32>(ps_ss.xhci_speed), 4u);

    // Topology derivation & Slot Context DW0/DW1/DW2 encoding.
    XhciSlotTopology root_hs_hub = XhciRootPortTopology(6u);
    root_hs_hub.is_hub = true;
    root_hs_hub.mtt = true;
    root_hs_hub.hub_num_ports = 4u;
    root_hs_hub.hub_ttt = 2u;

    const u32 hub_dw0 = XhciSlotContextDw0(root_hs_hub.route_string, 3u, root_hs_hub.mtt, root_hs_hub.is_hub, 3u);
    const u32 hub_dw1 = XhciSlotContextDw1(root_hs_hub.root_port_num, root_hs_hub.is_hub, root_hs_hub.hub_num_ports);
    const u32 hub_dw2 = XhciSlotContextDw2(root_hs_hub.parent_hub_slot_id, root_hs_hub.parent_port_num,
                                           root_hs_hub.is_hub, root_hs_hub.hub_ttt);
    EXPECT_EQ(hub_dw0, (3u << 20) | (1u << 25) | (1u << 26) | (3u << 27));
    EXPECT_EQ(hub_dw1, (6u << 16) | (4u << 24));
    EXPECT_EQ(hub_dw2, (2u << 16));

    // LS gaming keyboard on HS MTT hub slot 4, port 2 -> TT populated.
    const XhciSlotTopology ls_child = XhciDeriveChildTopology(root_hs_hub, /*parent_slot=*/4u, /*parent_speed=*/3u,
                                                              /*port=*/2u, /*child_speed=*/2u);
    EXPECT_EQ(static_cast<u32>(ls_child.root_port_num), 6u);
    EXPECT_EQ(ls_child.route_string, 0x00002u);
    EXPECT_EQ(static_cast<u32>(ls_child.hub_depth), 1u);
    EXPECT_EQ(static_cast<u32>(ls_child.parent_hub_slot_id), 4u);
    EXPECT_EQ(static_cast<u32>(ls_child.parent_port_num), 2u);
    EXPECT_TRUE(ls_child.mtt);

    // HS flash drive on same HS hub port 3 -> TT fields stay 0.
    const XhciSlotTopology hs_child = XhciDeriveChildTopology(root_hs_hub, 4u, 3u, 3u, 3u);
    EXPECT_EQ(hs_child.route_string, 0x00003u);
    EXPECT_EQ(static_cast<u32>(hs_child.parent_hub_slot_id), 0u);
    EXPECT_EQ(static_cast<u32>(hs_child.parent_port_num), 0u);
    EXPECT_FALSE(hs_child.mtt);

    // Depth-2 FS mouse behind a FS hub on HS hub slot 4 port 2 -> inherits HS hub TT.
    const XhciSlotTopology fs_tier1_hub = XhciDeriveChildTopology(root_hs_hub, 4u, 3u, 2u, 1u);
    const XhciSlotTopology fs_tier2_mouse = XhciDeriveChildTopology(fs_tier1_hub, 9u, 1u, 5u, 1u);
    EXPECT_EQ(fs_tier2_mouse.route_string, 0x00052u);
    EXPECT_EQ(static_cast<u32>(fs_tier2_mouse.hub_depth), 2u);
    EXPECT_EQ(static_cast<u32>(fs_tier2_mouse.parent_hub_slot_id), 4u);
    EXPECT_EQ(static_cast<u32>(fs_tier2_mouse.parent_port_num), 2u);
    EXPECT_TRUE(fs_tier2_mouse.mtt);
}

void test_composite_gaming_hid_nkro_high_dpi_and_msc()
{
    // 1. 8-interface composite gaming device fits cleanly; 9th interface is counted as dropped.
    {
        EXPECT_EQ(kMaxHidInterfacesPerPort, 8u);
        u8 buf[9u + 9u * 25u] = {};
        u32 pos = 9u;
        for (u8 i = 0u; i < 9u; ++i)
        {
            const u8 sub = (i == 0u || i == 1u) ? kSubclassBoot : 0u;
            const u8 proto = (i == 0u) ? kProtoKeyboard : (i == 1u) ? kProtoMouse : 0u;
            // Include large wMaxPacketSize values (64, 512, 1024, and oversized 0x17FF clamped to 1024).
            const u16 mps = (i == 0u) ? 64u : (i == 1u) ? 512u : (i == 2u) ? 1024u : (i == 3u) ? 0x17FFu : 32u;
            AppendHidInterface(buf, pos, i, sub, proto, static_cast<u8>(0x81u + i), mps, 1u,
                               static_cast<u16>(0x40u + i));
        }
        buf[0] = 9u;
        buf[1] = kDescConfig;
        WriteLe16(buf + 2, static_cast<u16>(pos));
        buf[4] = 9u;
        buf[5] = 1u;
        buf[7] = 0xA0u;
        buf[8] = 0xFAu;

        PortRecord port{};
        EXPECT_TRUE(ParseConfigForHidBoot(buf, pos, port));
        EXPECT_EQ(static_cast<u32>(port.hid_iface_count), 8u);
        EXPECT_EQ(static_cast<u32>(port.hid_ifaces_dropped), 1u);
        EXPECT_TRUE(port.hid_keyboard);
        EXPECT_TRUE(port.hid_mouse);
        EXPECT_TRUE(port.hid_gamepad);
        EXPECT_EQ(static_cast<u32>(port.hid_ifaces[0].ep_max_packet), 64u);
        EXPECT_EQ(static_cast<u32>(port.hid_ifaces[1].ep_max_packet), 512u);
        EXPECT_EQ(static_cast<u32>(port.hid_ifaces[2].ep_max_packet), 1024u);
        EXPECT_EQ(static_cast<u32>(port.hid_ifaces[3].ep_max_packet), kXhciMaxHidInterruptPacketBytes);
    }

    // 2. High-DPI 16-bit XY + Wheel + AC-Pan + 5-button mouse report with Report ID prefix.
    {
        const XhciMouseFieldSpec f_buttons{true, false, 8u, 0u};
        const XhciMouseFieldSpec f_x{true, true, 16u, 8u};
        const XhciMouseFieldSpec f_y{true, true, 16u, 24u};
        const XhciMouseFieldSpec f_wheel{true, true, 8u, 40u};
        const XhciMouseFieldSpec f_pan{true, true, 8u, 48u};

        // Report ID 0x02, 5 buttons = 0x1F, dx = -1234 (0xFB2E), dy = +4095 (0x0FFF),
        // wheel = -3 (0xFD), ac_pan = +2 (0x02).
        const u8 pkt[8] = {0x02u, 0x1Fu, 0x2Eu, 0xFBu, 0xFFu, 0x0Fu, 0xFDu, 0x02u};
        const XhciDecodedMouseReport m =
            XhciDecodeMouseReport(pkt, sizeof(pkt), 0x02u, f_buttons, f_x, f_y, f_wheel, f_pan);
        EXPECT_TRUE(m.valid);
        EXPECT_EQ(static_cast<u32>(m.buttons_5bit), 0x1Fu);
        EXPECT_EQ(m.dx, -1234);
        EXPECT_EQ(m.dy, 4095);
        EXPECT_EQ(m.dz, -3);
        EXPECT_EQ(m.ac_pan, 2);

        // Wrong report ID is rejected cleanly.
        const XhciDecodedMouseReport wrong_id =
            XhciDecodeMouseReport(pkt, sizeof(pkt), 0x05u, f_buttons, f_x, f_y, f_wheel, f_pan);
        EXPECT_FALSE(wrong_id.valid);
    }

    // 3. NKRO keyboard decoding: boot 8B, rollover, Report-ID 9B, and 16B NKRO bitmap (10 keys).
    {
        XhciNkroDecodeResult res{};

        const u8 boot_pkt[8] = {0x02u, 0x00u, 0x04u, 0x05u, 0x06u, 0x00u, 0x00u, 0x00u};
        EXPECT_TRUE(XhciDecodeKeyboardReport(boot_pkt, sizeof(boot_pkt), false, 0u, &res));
        EXPECT_TRUE(res.valid);
        EXPECT_FALSE(res.rollover_error);
        EXPECT_EQ(static_cast<u32>(res.modifiers), 0x02u);
        EXPECT_EQ(static_cast<u32>(res.usage_count), 3u);
        EXPECT_EQ(static_cast<u32>(res.usages[0]), 0x04u);
        EXPECT_EQ(static_cast<u32>(res.usages[2]), 0x06u);

        const u8 rollover_pkt[8] = {0x00u, 0x00u, 0x01u, 0x01u, 0x01u, 0x01u, 0x01u, 0x01u};
        EXPECT_TRUE(XhciDecodeKeyboardReport(rollover_pkt, sizeof(rollover_pkt), false, 0u, &res));
        EXPECT_TRUE(res.rollover_error);

        const u8 id_boot_pkt[9] = {0x01u, 0x01u, 0x00u, 0x1Au, 0x16u, 0x00u, 0x00u, 0x00u, 0x00u};
        EXPECT_TRUE(XhciDecodeKeyboardReport(id_boot_pkt, sizeof(id_boot_pkt), true, 0x01u, &res));
        EXPECT_EQ(static_cast<u32>(res.modifiers), 0x01u);
        EXPECT_EQ(static_cast<u32>(res.usage_count), 2u);
        EXPECT_EQ(static_cast<u32>(res.usages[0]), 0x1Au);
        EXPECT_EQ(static_cast<u32>(res.usages[1]), 0x16u);

        // 16-byte NKRO bitmap report with 10 simultaneous keys (usages 0x04..0x0D) + LShift+LCtrl.
        u8 nkro_pkt[16] = {};
        nkro_pkt[0] = 0x03u; // LCtrl | LShift
        // Usage 0x04..0x07 live in byte 1 bits 4..7; usage 0x08..0x0D live in byte 2 bits 0..5.
        nkro_pkt[1] = 0xF0u;
        nkro_pkt[2] = 0x3Fu;
        EXPECT_TRUE(XhciDecodeKeyboardReport(nkro_pkt, sizeof(nkro_pkt), false, 0u, &res));
        EXPECT_TRUE(res.valid);
        EXPECT_FALSE(res.rollover_error);
        EXPECT_EQ(static_cast<u32>(res.modifiers), 0x03u);
        EXPECT_EQ(static_cast<u32>(res.usage_count), 10u);
        EXPECT_EQ(static_cast<u32>(res.usages[0]), 0x04u);
        EXPECT_EQ(static_cast<u32>(res.usages[9]), 0x0Du);
    }

    // 4. MSC Bulk-Only (0x08/0x06/0x50) and Hub Interrupt-IN config parsing.
    {
        // clang-format off
        constexpr u8 kMscConfig[] = {
            0x09u, kDescConfig, 0x20u, 0x00u, 0x01u, 0x01u, 0x00u, 0x80u, 0x32u,
            0x09u, kDescInterface, 0x00u, 0x00u, 0x02u, kClassMsc, 0x06u, 0x50u, 0x00u,
            0x07u, kDescEndpoint, 0x81u, kEpBulk, 0x00u, 0x02u, 0x00u,
            0x07u, kDescEndpoint, 0x02u, kEpBulk, 0x00u, 0x02u, 0x00u,
        };
        // clang-format on
        PortRecord port{};
        EXPECT_TRUE(ParseConfigForMscBulk(kMscConfig, sizeof(kMscConfig), port));
        EXPECT_TRUE(port.msc_present);
        EXPECT_EQ(static_cast<u32>(port.msc_iface_num), 0u);
        EXPECT_EQ(static_cast<u32>(port.msc_bulk_in_ep), 0x81u);
        EXPECT_EQ(static_cast<u32>(port.msc_bulk_in_mps), 512u);
        EXPECT_EQ(static_cast<u32>(port.msc_bulk_out_ep), 0x02u);
        EXPECT_EQ(static_cast<u32>(port.msc_bulk_out_mps), 512u);

        // clang-format off
        constexpr u8 kHubConfig[] = {
            0x09u, kDescConfig, 0x19u, 0x00u, 0x01u, 0x02u, 0x00u, 0xE0u, 0x00u,
            0x09u, kDescInterface, 0x00u, 0x00u, 0x01u, kClassHub, 0x00u, 0x01u, 0x00u,
            0x07u, kDescEndpoint, 0x81u, kEpInterrupt, 0x01u, 0x00u, 0x0Cu,
        };
        // clang-format on
        u8 cfg = 0u;
        u8 ep = 0u;
        u16 mps = 0u;
        u8 interval = 0u;
        EXPECT_TRUE(ParseConfigForHubInterruptIn(kHubConfig, sizeof(kHubConfig), &cfg, &ep, &mps, &interval));
        EXPECT_EQ(static_cast<u32>(cfg), 2u);
        EXPECT_EQ(static_cast<u32>(ep), 0x81u);
        EXPECT_EQ(static_cast<u32>(mps), 1u);
        EXPECT_EQ(static_cast<u32>(interval), 0x0Cu);
    }
}

} // namespace

int main()
{
    test_xecp_walk_normal_and_bounds();
    test_usblegsup_handoff_state_machine();
    test_controller_quirks_ac64_and_intel_routing();
    test_port_power_and_wpr_decisions();
    test_hub_cascade_route_string_and_slot_context();
    test_composite_gaming_hid_nkro_high_dpi_and_msc();
    return duetos_host_test::finish_main("xhci_hw_wave23");
}
