#pragma once

#include "util/types.h"

/*
 * DuetOS — xHCI real-hardware quirks, BIOS ownership handoff (USBLEGSUP),
 * SuperSpeed Warm Port Reset (WPR), bounded USB hub cascade / Route String
 * math, and composite gaming HID decoding helpers.
 *
 * Pure freestanding C++23 header (depends only on util/types.h) so both
 * kernel xHCI translation units and hosted unit tests share the exact
 * bit-level definitions and state machines with zero drift.
 */

namespace duetos::drivers::usb::xhci
{

// =====================================================================
// PCI vendor IDs & controller quirk classification
// =====================================================================

inline constexpr u16 kPciVendorIntel = 0x8086u;
inline constexpr u16 kPciVendorAmd = 0x1022u;
inline constexpr u16 kPciVendorAsmedia = 0x1B21u;
inline constexpr u16 kPciVendorRenesas = 0x1912u;

enum class XhciControllerFamily : u8
{
    Generic = 0,
    IntelPch,
    AmdFch,
    Asmedia,
    Renesas,
};

inline constexpr u32 kXhciQuirkNone = 0u;
inline constexpr u32 kXhciQuirkIntelPortRouting = 1u << 0;
inline constexpr u32 kXhciQuirkAmdPortPowerStabilize = 1u << 1;
inline constexpr u32 kXhciQuirkWarmResetFallback = 1u << 2;
inline constexpr u32 kXhciQuirkSlowPortPower = 1u << 3;
inline constexpr u32 kXhciQuirkRenesasResetDelay = 1u << 4;
inline constexpr u32 kXhciQuirkForce32BitDma = 1u << 5;

// Intel PCH xHCI companion port-routing PCI config registers (offsets).
// Only inspected on Intel PCH controllers, and writes are strictly gated
// by non-zero, non-all-ones routing masks so modern PCHs without EHCI
// companions are never disturbed.
inline constexpr u8 kIntelRegUsb2Pr = 0xD0u;
inline constexpr u8 kIntelRegUsb2Prm = 0xD4u;
inline constexpr u8 kIntelRegUsb3Pssen = 0xD8u;
inline constexpr u8 kIntelRegUsb3Prm = 0xDCu;

struct XhciControllerQuirks
{
    XhciControllerFamily family;
    u32 flags;
    u32 port_power_settle_ms;
    u32 reset_settle_ms;
};

constexpr const char* XhciControllerFamilyName(XhciControllerFamily family)
{
    switch (family)
    {
    case XhciControllerFamily::IntelPch:
        return "intel-pch";
    case XhciControllerFamily::AmdFch:
        return "amd-fch";
    case XhciControllerFamily::Asmedia:
        return "asmedia";
    case XhciControllerFamily::Renesas:
        return "renesas";
    default:
        return "generic";
    }
}

/// True for Intel PCH xHCI device IDs known to expose EHCI/xHCI companion
/// port-routing registers (Panther Point, Lynx Point, Wildcat Point,
/// Wellsburg, Bay Trail / Cherry Trail).
constexpr bool XhciIsIntelLegacyPortRouteDevice(u16 vendor_id, u16 device_id)
{
    if (vendor_id != kPciVendorIntel)
        return false;
    switch (device_id)
    {
    case 0x1E31u: // Panther Point
    case 0x8C31u: // Lynx Point
    case 0x9C31u: // Lynx Point-LP
    case 0x8CB1u: // Wildcat Point
    case 0x9CB1u: // Wildcat Point-LP
    case 0x8D31u: // Wellsburg
    case 0x0F35u: // Bay Trail
    case 0x22B5u: // Cherry Trail
        return true;
    default:
        return false;
    }
}

/// Classify xHCI hardware quirks from PCI (vendor_id, device_id).
constexpr XhciControllerQuirks XhciClassifyControllerQuirks(u16 vendor_id, u16 device_id)
{
    XhciControllerQuirks q{};
    q.family = XhciControllerFamily::Generic;
    q.flags = kXhciQuirkWarmResetFallback;
    q.port_power_settle_ms = 20u;
    q.reset_settle_ms = 0u;

    if (vendor_id == kPciVendorIntel)
    {
        q.family = XhciControllerFamily::IntelPch;
        q.flags = kXhciQuirkWarmResetFallback | kXhciQuirkIntelPortRouting;
        q.port_power_settle_ms = 20u;
        q.reset_settle_ms = 2u;
    }
    else if (vendor_id == kPciVendorAmd)
    {
        q.family = XhciControllerFamily::AmdFch;
        q.flags = kXhciQuirkAmdPortPowerStabilize | kXhciQuirkWarmResetFallback | kXhciQuirkSlowPortPower;
        q.port_power_settle_ms = 30u;
        q.reset_settle_ms = 2u;
    }
    else if (vendor_id == kPciVendorAsmedia)
    {
        q.family = XhciControllerFamily::Asmedia;
        q.flags = kXhciQuirkWarmResetFallback | kXhciQuirkSlowPortPower;
        q.port_power_settle_ms = 30u;
        q.reset_settle_ms = 5u;
    }
    else if (vendor_id == kPciVendorRenesas)
    {
        q.family = XhciControllerFamily::Renesas;
        q.flags = kXhciQuirkWarmResetFallback | kXhciQuirkSlowPortPower | kXhciQuirkRenesasResetDelay;
        q.port_power_settle_ms = 25u;
        q.reset_settle_ms = 10u;
    }
    (void)device_id;
    return q;
}

/// Safe Intel PCH port-routing update computation for USB2PR/USB3_PSSEN.
/// Returns true and sets `*out_next_val` ONLY when `routing_mask` is valid
/// (non-zero and not all-ones) and at least one routable port bit in
/// `current_val` is still routed away from xHCI. Never touches bits outside
/// `routing_mask`.
constexpr bool XhciComputeIntelPortRouteUpdate(u32 current_val, u32 routing_mask, u32* out_next_val)
{
    if (out_next_val == nullptr)
        return false;
    if (routing_mask == 0u || routing_mask == 0xFFFFFFFFu || current_val == 0xFFFFFFFFu)
        return false;
    if ((current_val & routing_mask) == routing_mask)
        return false;
    *out_next_val = current_val | routing_mask;
    return true;
}

// =====================================================================
// HCCPARAMS1, 64-bit addressing, xECP walk, & USBLEGSUP BIOS handoff
// =====================================================================

inline constexpr u32 kXhciMmioAllOnes = 0xFFFFFFFFu;
inline constexpr u32 kHccParams1Ac64Bit = 1u << 0;
inline constexpr u32 kHccParams1XecpShift = 16u;
inline constexpr u32 kHccParams1XecpMask = 0xFFFFu;

inline constexpr u8 kXhciExtCapIdLegacySupport = 0x01u;
inline constexpr u8 kXhciExtCapIdSupportedProto = 0x02u;

/// Hard upper bound on extended capability chain traversal so a corrupt
/// or cyclic xECP pointer chain can never infinite-loop during boot.
inline constexpr u32 kXhciMaxExtCapWalk = 32u;

// USBLEGSUP (+0x00) semaphore bits (xHCI 1.2 §7.1.1).
inline constexpr u32 kUsbLegSupBiosOwned = 1u << 16;
inline constexpr u32 kUsbLegSupOsOwned = 1u << 24;

// USBLEGCTLSTS (+0x04) SMI enable and RW1C status bits (xHCI 1.2 §7.1.2).
// Enable bits to clear: USB SMI (0), SMI on HSE (4), SMI on OS Ownership (13),
// SMI on PCI Command (14), SMI on BAR (15).
inline constexpr u32 kUsbLegCtlStsSmiEnableMask = (1u << 0) | (1u << 4) | (1u << 13) | (1u << 14) | (1u << 15);
// RW1C status bits: SMI on OS Ownership Change (29), SMI on PCI Command (30),
// SMI on BAR (31). Writing 0 to these positions preserves latched status bits.
inline constexpr u32 kUsbLegCtlStsRw1cMask = (1u << 29) | (1u << 30) | (1u << 31);

constexpr bool XhciSupports64BitAddressing(u32 hccparams1)
{
    return (hccparams1 & kHccParams1Ac64Bit) != 0u;
}

constexpr bool XhciPhysAddressAllowed(u64 phys, bool ac64)
{
    return ac64 || (phys <= 0xFFFFFFFFULL);
}

constexpr bool XhciPhysRangeAllowed(u64 phys, u32 len, bool ac64)
{
    if (len == 0u)
        return XhciPhysAddressAllowed(phys, ac64);
    if (phys > ~0ULL - static_cast<u64>(len - 1u))
        return false;
    return XhciPhysAddressAllowed(phys + static_cast<u64>(len - 1u), ac64);
}

constexpr u64 XhciExtCapInitialOffset(u32 hccparams1)
{
    const u64 xecp_dwords = static_cast<u64>((hccparams1 >> kHccParams1XecpShift) & kHccParams1XecpMask);
    return xecp_dwords << 2;
}

/// Compute the safe USBLEGCTLSTS write value that clears all SMI enable bits
/// while preserving RW1C status bits (writes 0 to RW1C positions).
constexpr u32 XhciClearSmiEnablesValue(u32 usblegctlsts)
{
    return usblegctlsts & ~(kUsbLegCtlStsSmiEnableMask | kUsbLegCtlStsRw1cMask);
}

enum class XhciExtCapWalkStatus : u8
{
    Found = 0,
    NotFound,
    LimitExceeded,
    OutOfBounds,
    MmioGone,
};

struct XhciExtCapSearchResult
{
    XhciExtCapWalkStatus status;
    u64 offset;
    u32 caps_visited;
};

/// Bounded walker over the xHCI Extended Capabilities list rooted at
/// `HCCPARAMS1.xECP` (xHCI 1.2 §7.1). Stops after at most `kXhciMaxExtCapWalk`
/// capabilities, rejects out-of-bounds or misaligned offsets, and aborts on
/// all-ones MMIO reads.
template <typename ReadFn>
XhciExtCapSearchResult XhciFindExtendedCap(u32 hccparams1, u64 mapped_bytes, u8 target_cap_id, ReadFn&& read32)
{
    XhciExtCapSearchResult res{};
    res.status = XhciExtCapWalkStatus::NotFound;
    res.offset = 0u;
    res.caps_visited = 0u;

    u64 off = XhciExtCapInitialOffset(hccparams1);
    if (off == 0u)
        return res;

    // Extended capability structures must sit past the mandatory 0x20-byte
    // base capability header and be dword-aligned.
    for (u32 step = 0u; step < kXhciMaxExtCapWalk; ++step)
    {
        if (off < 0x20u || (off & 0x3u) != 0u || off > mapped_bytes || mapped_bytes - off < 8u)
        {
            res.status = XhciExtCapWalkStatus::OutOfBounds;
            return res;
        }
        const u32 cap = static_cast<u32>(read32(off));
        ++res.caps_visited;
        if (cap == kXhciMmioAllOnes)
        {
            res.status = XhciExtCapWalkStatus::MmioGone;
            return res;
        }
        const u8 cap_id = static_cast<u8>(cap & 0xFFu);
        if (cap_id == target_cap_id)
        {
            res.status = XhciExtCapWalkStatus::Found;
            res.offset = off;
            return res;
        }
        const u64 next_dwords = static_cast<u64>((cap >> 8) & 0xFFu);
        if (next_dwords == 0u)
        {
            res.status = XhciExtCapWalkStatus::NotFound;
            return res;
        }
        const u64 next_bytes = next_dwords << 2;
        if (next_bytes > mapped_bytes - off)
        {
            res.status = XhciExtCapWalkStatus::OutOfBounds;
            return res;
        }
        off += next_bytes;
    }

    res.status = XhciExtCapWalkStatus::LimitExceeded;
    return res;
}

enum class XhciLegSupResult : u8
{
    NotPresent = 0,
    AlreadyOsOwned,
    HandedOff,
    TimedOutForced,
    MmioGone,
};

struct XhciLegSupOutcome
{
    XhciLegSupResult result;
    u64 cap_offset;
    u32 caps_visited;
    u32 polls_used;
    u32 final_legsup;
    u32 final_ctlsts;
};

/// Execute the xHCI 1.2 §4.22.1 BIOS -> OS Pre-OS Ownership Handoff on
/// `USBLEGSUP` (Extended Cap ID = 1) before controller reset (`HCRST`).
///
/// - Walks `HCCPARAMS1.xECP` with a strict `<= 32` cap bound.
/// - If `HC BIOS Owned Semaphore` (bit 16) is set, asserts `HC OS Owned`
///   (bit 24) and polls up to `max_polls` steps (calling `delay_step()`
///   between polls) for bit 16 to clear.
/// - Clears SMI enable bits in `USBLEGCTLSTS` (+4) while preserving RW1C
///   status bits.
/// - If BIOS fails to yield in time, force-clears bit 16, keeps bit 24 set,
///   and clears SMI enable bits safely so `HCRST` never triggers a BIOS SMI
///   storm.
template <typename ReadFn, typename WriteFn, typename DelayFn>
XhciLegSupOutcome XhciPerformBiosHandoff(u32 hccparams1, u64 mapped_bytes, u32 max_polls, ReadFn&& read32,
                                         WriteFn&& write32, DelayFn&& delay_step)
{
    XhciLegSupOutcome out{};
    out.result = XhciLegSupResult::NotPresent;

    const XhciExtCapSearchResult found =
        XhciFindExtendedCap(hccparams1, mapped_bytes, kXhciExtCapIdLegacySupport, read32);
    out.caps_visited = found.caps_visited;
    out.cap_offset = found.offset;

    if (found.status == XhciExtCapWalkStatus::MmioGone)
    {
        out.result = XhciLegSupResult::MmioGone;
        return out;
    }
    if (found.status != XhciExtCapWalkStatus::Found)
    {
        out.result = XhciLegSupResult::NotPresent;
        return out;
    }

    const u64 cap_off = found.offset;
    const u64 ctl_off = cap_off + 4u;
    u32 legsup = static_cast<u32>(read32(cap_off));
    if (legsup == kXhciMmioAllOnes)
    {
        out.result = XhciLegSupResult::MmioGone;
        return out;
    }

    auto sanitize_smi = [&]() -> bool
    {
        const u32 ctl = static_cast<u32>(read32(ctl_off));
        if (ctl == kXhciMmioAllOnes)
            return false;
        const u32 clean = XhciClearSmiEnablesValue(ctl);
        if ((ctl & kUsbLegCtlStsSmiEnableMask) != 0u)
            write32(ctl_off, clean);
        out.final_ctlsts = clean;
        return true;
    };

    if ((legsup & kUsbLegSupBiosOwned) == 0u)
    {
        if ((legsup & kUsbLegSupOsOwned) == 0u)
        {
            legsup |= kUsbLegSupOsOwned;
            write32(cap_off, legsup);
        }
        out.final_legsup = legsup;
        if (!sanitize_smi())
        {
            out.result = XhciLegSupResult::MmioGone;
            return out;
        }
        out.result = XhciLegSupResult::AlreadyOsOwned;
        return out;
    }

    // Request ownership from BIOS by asserting HC OS Owned Semaphore (bit 24).
    const u32 requested = legsup | kUsbLegSupOsOwned;
    write32(cap_off, requested);
    out.final_legsup = requested;

    bool bios_yielded = false;
    for (u32 p = 0u; p < max_polls; ++p)
    {
        ++out.polls_used;
        const u32 cur = static_cast<u32>(read32(cap_off));
        if (cur == kXhciMmioAllOnes)
        {
            out.result = XhciLegSupResult::MmioGone;
            return out;
        }
        out.final_legsup = cur;
        if ((cur & kUsbLegSupBiosOwned) == 0u)
        {
            bios_yielded = true;
            break;
        }
        delay_step();
    }

    if (!bios_yielded)
    {
        // BIOS failed to yield within the handoff window: force-clear BIOS
        // ownership and assert OS ownership, then clear SMI enables cleanly.
        const u32 forced = (out.final_legsup & ~kUsbLegSupBiosOwned) | kUsbLegSupOsOwned;
        write32(cap_off, forced);
        out.final_legsup = forced;
        if (!sanitize_smi())
        {
            out.result = XhciLegSupResult::MmioGone;
            return out;
        }
        out.result = XhciLegSupResult::TimedOutForced;
        return out;
    }

    if (!sanitize_smi())
    {
        out.result = XhciLegSupResult::MmioGone;
        return out;
    }
    out.result = XhciLegSupResult::HandedOff;
    return out;
}

// =====================================================================
// PORTSC Port Power (PP) & SuperSpeed Warm Port Reset (WPR) helpers
// =====================================================================

inline constexpr u32 kPortScMaskPed = 1u << 1;
inline constexpr u32 kPortScMaskPr = 1u << 4;
inline constexpr u32 kPortScPlsShift = 5u;
inline constexpr u32 kPortScPlsMask = 0xFu;
inline constexpr u32 kPortScMaskPp = 1u << 9;
inline constexpr u32 kPortScSpeedShift = 10u;
inline constexpr u32 kPortScSpeedMask = 0xFu;
inline constexpr u32 kPortScMaskWrc = 1u << 19;
inline constexpr u32 kPortScMaskPrc = 1u << 21;
inline constexpr u32 kPortScMaskPlc = 1u << 22;
inline constexpr u32 kPortScMaskWpr = 1u << 31;
inline constexpr u32 kPortScMaskRw1c = (1u << 1) | (0x7Fu << 17);

// Port Link State (PLS, PORTSC bits 8:5) values (xHCI 1.2 §5.4.8).
inline constexpr u8 kPortPlsU0 = 0u;
inline constexpr u8 kPortPlsU1 = 1u;
inline constexpr u8 kPortPlsU2 = 2u;
inline constexpr u8 kPortPlsU3 = 3u;
inline constexpr u8 kPortPlsDisabled = 4u;
inline constexpr u8 kPortPlsRxDetect = 5u;
inline constexpr u8 kPortPlsInactive = 6u;
inline constexpr u8 kPortPlsPolling = 7u;
inline constexpr u8 kPortPlsRecovery = 8u;
inline constexpr u8 kPortPlsHotReset = 9u;
inline constexpr u8 kPortPlsCompliance = 10u;

constexpr u8 XhciPortLinkState(u32 portsc)
{
    return static_cast<u8>((portsc >> kPortScPlsShift) & kPortScPlsMask);
}

constexpr u8 XhciPortSpeed(u32 portsc)
{
    return static_cast<u8>((portsc >> kPortScSpeedShift) & kPortScSpeedMask);
}

constexpr bool XhciPortIsPowered(u32 portsc)
{
    return portsc != kXhciMmioAllOnes && (portsc & kPortScMaskPp) != 0u;
}

/// Build the PORTSC write value to assert Port Power (PP, bit 9) without
/// disturbing any RW1C bits (PED, CSC, WRC, PRC, ...).
constexpr u32 XhciPortScAssertPowerValue(u32 portsc)
{
    return (portsc & ~kPortScMaskRw1c) | kPortScMaskPp;
}

/// Build the PORTSC write value to initiate a USB3 Warm Port Reset
/// (WPR, bit 31) without accidentally clearing PED or unrelated RW1C bits.
constexpr u32 XhciPortScWarmResetValue(u32 portsc)
{
    return (portsc & ~kPortScMaskRw1c) | kPortScMaskWpr;
}

/// Build the PORTSC write value to acknowledge WRC and/or PRC change latches
/// after a reset without clearing PED or unrelated change bits.
constexpr u32 XhciPortScAckResetChangesValue(u32 portsc)
{
    return (portsc & ~kPortScMaskRw1c) | (portsc & (kPortScMaskWrc | kPortScMaskPrc));
}

/// Decide whether a root-hub port requires a USB3 Warm Port Reset (WPR).
///
/// - Never triggers on USB 2.0 speeds (1=FS, 2=LS, 3=HS), unpowered ports,
///   already-enabled ports (PED=1), or gone MMIO.
/// - Triggers immediately when a powered non-USB2 port is wedged in the
///   USB3-specific error link states `Inactive` (PLS=6) or `Compliance`
///   (PLS=10).
/// - Also triggers after a normal `PR` reset failed when a SuperSpeed port
///   (speed >= 4) remains stuck in `RxDetect` (PLS=5), `Inactive` (PLS=6),
///   or `Compliance` (PLS=10).
constexpr bool XhciPortNeedsWarmReset(u32 portsc, bool normal_reset_failed)
{
    if (portsc == kXhciMmioAllOnes)
        return false;
    if ((portsc & kPortScMaskPp) == 0u)
        return false;
    if ((portsc & kPortScMaskPed) != 0u)
        return false;

    const u8 speed = XhciPortSpeed(portsc);
    const u8 pls = XhciPortLinkState(portsc);

    // USB 2.0 speeds (1=Full, 2=Low, 3=High) must never receive WPR.
    if (speed >= 1u && speed <= 3u)
        return false;

    if (pls == kPortPlsInactive || pls == kPortPlsCompliance)
        return true;

    if (normal_reset_failed && speed >= 4u && pls == kPortPlsRxDetect)
        return true;

    return false;
}

/// True when a SuperSpeed Warm Port Reset has finished (WRC latched, or
/// PR cleared with PED asserted).
constexpr bool XhciWarmResetComplete(u32 portsc)
{
    if (portsc == kXhciMmioAllOnes)
        return false;
    if ((portsc & kPortScMaskWrc) != 0u)
        return true;
    return (portsc & kPortScMaskPr) == 0u && (portsc & kPortScMaskPed) != 0u;
}

// =====================================================================
// Bounded USB Hub Cascade, Route String, & Slot Context topology helpers
// =====================================================================

/// Bounded hub cascade depth:
///   depth 0 = device directly attached to root hub
///   depth 1 = device behind a root-attached hub
///   depth 2 = device behind a tier-2 hub (hub behind a tier-1 hub)
inline constexpr u8 kXhciMaxHubDepth = 2u;
inline constexpr u8 kXhciMaxHubPorts = 15u;
inline constexpr u8 kXhciMaxRouteTiers = 5u;

// USB Hub class descriptor types & class-specific request codes
// (USB 2.0 §11.24, USB 3.0 §10.14).
inline constexpr u8 kUsbDescTypeHub = 0x29u;
inline constexpr u8 kUsbDescTypeSsHub = 0x2Au;

inline constexpr u8 kUsbHubReqGetStatus = 0x00u;
inline constexpr u8 kUsbHubReqClearFeature = 0x01u;
inline constexpr u8 kUsbHubReqSetFeature = 0x03u;
inline constexpr u8 kUsbHubReqGetDescriptor = 0x06u;
inline constexpr u8 kUsbHubReqSetHubDepth = 0x0Cu;

// Hub port feature selectors.
inline constexpr u16 kUsbHubFeatPortReset = 4u;
inline constexpr u16 kUsbHubFeatPortPower = 8u;
inline constexpr u16 kUsbHubFeatCPortConnection = 16u;
inline constexpr u16 kUsbHubFeatCPortEnable = 17u;
inline constexpr u16 kUsbHubFeatCPortReset = 20u;

// Hub GET_PORT_STATUS wPortStatus / wPortChange bits.
inline constexpr u16 kHubPortStatusConnection = 0x0001u;
inline constexpr u16 kHubPortStatusEnable = 0x0002u;
inline constexpr u16 kHubPortStatusReset = 0x0010u;
inline constexpr u16 kHubPortStatusUsb2Power = 0x0100u;
inline constexpr u16 kHubPortStatusLowSpeed = 0x0200u;
inline constexpr u16 kHubPortStatusHighSpeed = 0x0400u;
inline constexpr u16 kHubPortStatusSsPower = 0x0200u;

inline constexpr u16 kHubPortChangeConnection = 0x0001u;
inline constexpr u16 kHubPortChangeEnable = 0x0002u;
inline constexpr u16 kHubPortChangeReset = 0x0010u;

struct XhciHubDescriptorInfo
{
    bool valid;
    bool is_superspeed;
    u8 num_ports;
    u8 tt_think_time;
    u16 power_on_good_ms;
    u16 characteristics;
};

/// Parse a USB 2.0 Hub Descriptor (0x29, >= 7 bytes) or SuperSpeed Hub
/// Descriptor (0x2A, >= 12 bytes) into `XhciHubDescriptorInfo`.
constexpr XhciHubDescriptorInfo XhciParseHubDescriptor(const u8* buf, u32 len, bool expect_superspeed)
{
    XhciHubDescriptorInfo info{};
    if (buf == nullptr)
        return info;

    const u32 min_len = expect_superspeed ? 12u : 7u;
    if (len < min_len)
        return info;

    const u8 b_length = buf[0];
    const u8 b_type = buf[1];
    const u8 expected_type = expect_superspeed ? kUsbDescTypeSsHub : kUsbDescTypeHub;
    if (b_length < min_len || b_length > len || b_type != expected_type)
        return info;

    const u8 raw_ports = buf[2];
    if (raw_ports == 0u)
        return info;

    const u16 chars = static_cast<u16>(static_cast<u16>(buf[3]) | static_cast<u16>(static_cast<u16>(buf[4]) << 8));
    const u8 pwr_on_2ms = buf[5];
    u16 pwr_ms = static_cast<u16>(static_cast<u16>(pwr_on_2ms) * 2u);
    if (pwr_ms < 20u)
        pwr_ms = 20u;

    info.valid = true;
    info.is_superspeed = expect_superspeed;
    info.num_ports = (raw_ports > kXhciMaxHubPorts) ? kXhciMaxHubPorts : raw_ports;
    info.characteristics = chars;
    // USB 2.0 §11.23.2.1: wHubCharacteristics bits 6:5 = TT Think Time.
    info.tt_think_time = expect_superspeed ? 0u : static_cast<u8>((chars >> 5) & 0x3u);
    info.power_on_good_ms = pwr_ms;
    return info;
}

/// Decode downstream device xHCI speed (1=FS, 2=LS, 3=HS, 4=SS) from the
/// parent hub's xHCI speed and the hub's `GET_PORT_STATUS` `wPortStatus`.
constexpr u8 XhciDecodeHubPortSpeed(u8 hub_speed, u16 w_port_status)
{
    if (hub_speed >= 4u)
        return 4u; // SuperSpeed hub downstream ports operate at SuperSpeed
    if ((w_port_status & kHubPortStatusLowSpeed) != 0u)
        return 2u; // Low Speed
    if ((w_port_status & kHubPortStatusHighSpeed) != 0u)
        return 3u; // High Speed
    return 1u;     // Full Speed
}

struct XhciHubPortStatus
{
    u16 status;
    u16 change;
    bool connected;
    bool enabled;
    bool resetting;
    bool powered;
    u8 xhci_speed;
};

/// Decode a 4-byte USB Hub `GET_PORT_STATUS` reply (`{wPortStatus, wPortChange}`).
constexpr XhciHubPortStatus XhciDecodeHubPortStatus(u8 hub_speed, const u8 raw[4])
{
    XhciHubPortStatus out{};
    if (raw == nullptr)
        return out;
    out.status = static_cast<u16>(static_cast<u16>(raw[0]) | static_cast<u16>(static_cast<u16>(raw[1]) << 8));
    out.change = static_cast<u16>(static_cast<u16>(raw[2]) | static_cast<u16>(static_cast<u16>(raw[3]) << 8));
    out.connected = (out.status & kHubPortStatusConnection) != 0u;
    out.enabled = (out.status & kHubPortStatusEnable) != 0u;
    out.resetting = (out.status & kHubPortStatusReset) != 0u;
    out.powered = (hub_speed >= 4u) ? ((out.status & kHubPortStatusSsPower) != 0u)
                                    : ((out.status & kHubPortStatusUsb2Power) != 0u);
    out.xhci_speed = out.connected ? XhciDecodeHubPortSpeed(hub_speed, out.status) : 0u;
    return out;
}

/// Compute one tier nibble of an xHCI Route String (`(port & 0xF) << (4 * tier)`).
/// Per xHCI 1.2 §6.2.2, port numbers > 15 clamp to 15; port 0 or tier >= 5
/// returns 0.
constexpr u32 XhciBuildRouteStringTier(u8 downstream_port, u8 tier)
{
    if (downstream_port == 0u || tier >= kXhciMaxRouteTiers)
        return 0u;
    const u32 clamped = (downstream_port > 15u) ? 15u : static_cast<u32>(downstream_port);
    return (clamped & 0xFu) << (4u * static_cast<u32>(tier));
}

/// Append one downstream hub port to a parent hub's Route String.
/// `parent_hub_depth` is 0 for a hub directly attached to a root port,
/// 1 for a tier-2 hub, etc.
constexpr u32 XhciAppendRouteString(u32 parent_route, u8 parent_hub_depth, u8 downstream_port)
{
    if (downstream_port == 0u || parent_hub_depth >= kXhciMaxRouteTiers)
        return parent_route & 0xFFFFFu;
    return (parent_route & 0xFFFFFu) | XhciBuildRouteStringTier(downstream_port, parent_hub_depth);
}

/// Complete xHCI Slot Context topology metadata for a root-attached device,
/// hub, or hub-downstream device.
struct XhciSlotTopology
{
    u8 root_port_num;      // 1-based root hub port number (Slot DW1 bits 23:16)
    u32 route_string;      // 20-bit xHCI Route String (Slot DW0 bits 19:0)
    u8 hub_depth;          // 0 = root-attached, 1 = behind tier-1 hub, 2 = tier-2
    u8 parent_hub_slot_id; // TT Parent Hub Slot ID (Slot DW2 bits 7:0), 0 if none
    u8 parent_port_num;    // TT Parent Port Number (Slot DW2 bits 15:8), 0 if none
    bool mtt;              // Multi-TT flag (Slot DW0 bit 25)
    bool is_hub;           // Hub flag (Slot DW0 bit 26)
    u8 hub_num_ports;      // Number of Ports (Slot DW1 bits 31:24), iff is_hub
    u8 hub_ttt;            // TT Think Time (Slot DW2 bits 17:16), iff HS hub
};

/// Build the `XhciSlotTopology` for a root-hub-attached device.
constexpr XhciSlotTopology XhciRootPortTopology(u8 root_port_num)
{
    XhciSlotTopology t{};
    t.root_port_num = root_port_num;
    return t;
}

/// Derive the `XhciSlotTopology` for a downstream device attached to
/// `downstream_port` (1-based) on `parent` hub (whose xHCI slot ID is
/// `parent_slot_id` and link speed is `parent_speed`).
///
/// Per xHCI 1.2 §6.2.2:
/// - `Parent Hub Slot ID` / `Parent Port Number` (TT fields) are populated
///   ONLY for Low-Speed (2) and Full-Speed (1) devices behind a High-Speed
///   (3) hub (or inherited through a Full-Speed hub that itself sits behind
///   a High-Speed hub).
/// - High-Speed (3) and SuperSpeed (4/5) devices leave TT fields 0.
constexpr XhciSlotTopology XhciDeriveChildTopology(const XhciSlotTopology& parent, u8 parent_slot_id, u8 parent_speed,
                                                   u8 downstream_port, u8 child_speed)
{
    XhciSlotTopology child{};
    child.root_port_num = parent.root_port_num;
    child.route_string = XhciAppendRouteString(parent.route_string, parent.hub_depth, downstream_port);
    child.hub_depth = static_cast<u8>(parent.hub_depth + 1u);

    const bool child_needs_tt = (child_speed == 1u || child_speed == 2u);
    if (child_needs_tt)
    {
        if (parent_speed == 3u)
        {
            child.parent_hub_slot_id = parent_slot_id;
            child.parent_port_num = downstream_port;
            child.mtt = parent.mtt;
        }
        else if (parent.parent_hub_slot_id != 0u)
        {
            // Inherit upstream High-Speed hub TT through an intermediate FS hub.
            child.parent_hub_slot_id = parent.parent_hub_slot_id;
            child.parent_port_num = parent.parent_port_num;
            child.mtt = parent.mtt;
        }
    }
    return child;
}

/// Encode xHCI Slot Context DW0 (xHCI 1.2 §6.2.2 Table 6-4).
constexpr u32 XhciSlotContextDw0(u32 route_string, u8 speed, bool mtt, bool is_hub, u8 ctx_entries)
{
    u32 dw0 = (route_string & 0xFFFFFu) | (static_cast<u32>(speed & 0xFu) << 20) |
              (static_cast<u32>(ctx_entries & 0x1Fu) << 27);
    if (mtt)
        dw0 |= (1u << 25);
    if (is_hub)
        dw0 |= (1u << 26);
    return dw0;
}

/// Encode xHCI Slot Context DW1 (xHCI 1.2 §6.2.2 Table 6-4).
constexpr u32 XhciSlotContextDw1(u8 root_port_num, bool is_hub, u8 hub_num_ports)
{
    u32 dw1 = static_cast<u32>(root_port_num) << 16;
    if (is_hub)
        dw1 |= static_cast<u32>(hub_num_ports) << 24;
    return dw1;
}

/// Encode xHCI Slot Context DW2 (xHCI 1.2 §6.2.2 Table 6-4).
constexpr u32 XhciSlotContextDw2(u8 tt_hub_slot_id, u8 tt_port_num, bool is_hub, u8 hub_ttt)
{
    u32 dw2 = static_cast<u32>(tt_hub_slot_id) | (static_cast<u32>(tt_port_num) << 8);
    if (is_hub)
        dw2 |= static_cast<u32>(hub_ttt & 0x3u) << 16;
    return dw2;
}

// =====================================================================
// Composite Gaming HID & NKRO / High-DPI Mouse helpers
// =====================================================================

// USB HID 1.11 §7.2 class-specific requests.
inline constexpr u8 kUsbHidReqSetIdle = 0x0Au;
inline constexpr u8 kUsbHidReqSetProtocol = 0x0Bu;
inline constexpr u16 kUsbHidProtocolBoot = 0u;
inline constexpr u16 kUsbHidProtocolReport = 1u;

// Safe packet/report bounds for HID interrupt endpoints.
inline constexpr u16 kXhciMaxHidInterruptPacketBytes = 1024u;
inline constexpr u32 kXhciMaxHidMouseReportBytes = 64u;
inline constexpr u32 kXhciMaxHidNkroReportBytes = 64u;
inline constexpr u32 kXhciMaxNkroSimultaneousKeys = 32u;

/// Extract and sanitize an interrupt endpoint's wMaxPacketSize (bits 10:0).
/// Clamps to `kXhciMaxHidInterruptPacketBytes` (1024) so a malformed or
/// high-bandwidth descriptor can never overrun a 4 KiB DMA page.
constexpr u16 XhciSanitizeInterruptMaxPacket(u16 raw_w_max_packet_size)
{
    const u16 mps = static_cast<u16>(raw_w_max_packet_size & 0x07FFu);
    return (mps > kXhciMaxHidInterruptPacketBytes) ? kXhciMaxHidInterruptPacketBytes : mps;
}

/// Little-endian bit-field extractor over a HID report payload.
constexpr u32 XhciExtractBitsLe(const u8* report, u32 len, u32 bit_off, u32 bits)
{
    if (report == nullptr || bits == 0u || bits > 32u)
        return 0u;
    u32 acc = 0u;
    for (u32 i = 0u; i < bits; ++i)
    {
        const u32 src_bit = bit_off + i;
        const u32 byte_off = src_bit >> 3;
        const u32 in_byte = src_bit & 7u;
        if (byte_off >= len)
            break;
        const u32 b = static_cast<u32>((report[byte_off] >> in_byte) & 1u);
        acc |= b << i;
    }
    return acc;
}

/// Sign-extend a `bits`-wide unsigned value to signed 32-bit integer.
constexpr i32 XhciSignExtend(u32 value, u32 bits)
{
    if (bits == 0u || bits >= 32u)
        return static_cast<i32>(value);
    const u32 mask = (1u << bits) - 1u;
    value &= mask;
    const u32 sign_bit = 1u << (bits - 1u);
    if ((value & sign_bit) != 0u)
        return static_cast<i32>(value | ~mask);
    return static_cast<i32>(value);
}

struct XhciMouseFieldSpec
{
    bool present;
    bool is_signed;
    u8 bit_size;
    u32 bit_offset;
};

struct XhciDecodedMouseReport
{
    bool valid;
    u8 buttons_5bit; // bit0=L, bit1=R, bit2=M, bit3=Btn4, bit4=Btn5
    u32 buttons_raw; // full button mask up to 32 bits
    i32 dx;
    i32 dy;
    i32 dz;     // vertical wheel
    i32 ac_pan; // horizontal wheel / Consumer AC Pan (0x238)
};

constexpr i32 XhciExtractMouseFieldValue(const u8* report, u32 len, const XhciMouseFieldSpec& f)
{
    if (!f.present || f.bit_size == 0u || f.bit_size > 32u)
        return 0;
    const u32 raw = XhciExtractBitsLe(report, len, f.bit_offset, f.bit_size);
    return f.is_signed ? XhciSignExtend(raw, f.bit_size) : static_cast<i32>(raw);
}

/// Decode a high-DPI / composite HID mouse report using field bit-offsets
/// (supporting optional Report ID prefix, 5+ buttons, 16-bit signed X/Y,
/// vertical Wheel, and Consumer AC Pan).
constexpr XhciDecodedMouseReport XhciDecodeMouseReport(const u8* report, u32 len, u8 expected_report_id,
                                                       const XhciMouseFieldSpec& buttons, const XhciMouseFieldSpec& x,
                                                       const XhciMouseFieldSpec& y, const XhciMouseFieldSpec& wheel,
                                                       const XhciMouseFieldSpec& ac_pan)
{
    XhciDecodedMouseReport out{};
    if (report == nullptr || len == 0u)
        return out;

    if (len > kXhciMaxHidMouseReportBytes)
        len = kXhciMaxHidMouseReportBytes;

    if (expected_report_id != 0u)
    {
        if (report[0] != expected_report_id)
            return out;
        ++report;
        --len;
        if (len == 0u)
            return out;
    }

    out.valid = true;
    if (buttons.present && buttons.bit_size > 0u && buttons.bit_size <= 32u)
    {
        const u32 raw = XhciExtractBitsLe(report, len, buttons.bit_offset, buttons.bit_size);
        out.buttons_raw = raw;
        out.buttons_5bit = static_cast<u8>(raw & 0x1Fu);
    }
    out.dx = XhciExtractMouseFieldValue(report, len, x);
    out.dy = XhciExtractMouseFieldValue(report, len, y);
    out.dz = XhciExtractMouseFieldValue(report, len, wheel);
    out.ac_pan = XhciExtractMouseFieldValue(report, len, ac_pan);
    return out;
}

struct XhciNkroDecodeResult
{
    bool valid;
    bool rollover_error;
    u8 modifiers;
    u8 usage_count;
    u8 usages[kXhciMaxNkroSimultaneousKeys];
};

/// Decode a USB HID keyboard report in either:
///   - Standard 8-byte boot format (`[mod, rsvd, k0..k5]`)
///   - 9-byte Report-ID-prefixed boot format (`[id, mod, rsvd, k0..k5]`)
///   - NKRO bitmap report (`[id?, mod, bitmap[0..N-1]]`, >= 12 bytes payload),
///     where bit `u` in `bitmap` maps to HID Keyboard/Keypad usage `u`
///     (usages 0x04..0xE7; usages 0..3 are ignored per HUT §10).
constexpr bool XhciDecodeKeyboardReport(const u8* report, u32 len, bool has_report_id, u8 expected_report_id,
                                        XhciNkroDecodeResult* out)
{
    if (report == nullptr || out == nullptr || len < 8u)
        return false;

    *out = XhciNkroDecodeResult{};
    if (len > kXhciMaxHidNkroReportBytes)
        len = kXhciMaxHidNkroReportBytes;

    if (has_report_id)
    {
        if (expected_report_id != 0u && report[0] != expected_report_id)
            return false;
        ++report;
        --len;
        if (len < 8u)
            return false;
    }

    out->valid = true;
    out->modifiers = report[0];

    // Standard 8-byte boot-protocol keycode array: [mod, rsvd, k0..k5].
    if (len == 8u)
    {
        bool all_rollover = true;
        for (u32 i = 2u; i < 8u; ++i)
        {
            if (report[i] != 0x01u)
            {
                all_rollover = false;
                break;
            }
        }
        if (all_rollover)
        {
            out->rollover_error = true;
            return true;
        }
        for (u32 i = 2u; i < 8u; ++i)
        {
            const u8 u = report[i];
            if (u < 0x04u)
                continue;
            bool dup = false;
            for (u8 k = 0u; k < out->usage_count; ++k)
            {
                if (out->usages[k] == u)
                {
                    dup = true;
                    break;
                }
            }
            if (!dup && out->usage_count < kXhciMaxNkroSimultaneousKeys)
                out->usages[out->usage_count++] = u;
        }
        return true;
    }

    // NKRO bitmap report: byte 0 = modifiers, remaining bytes = bitset of
    // HID Keyboard/Keypad page usages (bit 0 of byte 1 = usage 0x00, or
    // common 15..31 byte NKRO layouts covering usages 0x00..0xF7).
    const u32 bitmap_bytes = len - 1u;
    for (u32 bi = 0u; bi < bitmap_bytes; ++bi)
    {
        const u8 bits = report[1u + bi];
        if (bits == 0u)
            continue;
        for (u32 bit = 0u; bit < 8u; ++bit)
        {
            if ((bits & static_cast<u8>(1u << bit)) == 0u)
                continue;
            const u32 usage = bi * 8u + bit;
            if (usage < 0x04u || usage > 0xE7u)
                continue;
            if (out->usage_count < kXhciMaxNkroSimultaneousKeys)
                out->usages[out->usage_count++] = static_cast<u8>(usage);
        }
    }
    return true;
}

} // namespace duetos::drivers::usb::xhci
