#pragma once

#include "util/types.h"

/*
 * DuetOS -- xHCI isochronous encoders (pure, host-testable).
 *
 * Bit-level helpers shared by xhci_isoch.cpp and its consumers (USB Audio
 * playback drain, btusb SCO pump): Isoch TRB control word (xHCI 1.2 sec. 6.4.1.3),
 * Endpoint Context isoch fields (sec. 6.2.3), bInterval -> xHCI Interval (sec. 6.2.3.6),
 * Max Burst / Max ESIT Payload, and the in-order TD retire count. Depends only
 * on util/types.h so tests/host can include it directly.
 */

namespace duetos::drivers::usb::xhci
{

inline constexpr u32 kTrbTypeIsoch = 5u;   // xHCI 1.2 sec. 6.4.1.3
inline constexpr u32 kEpTypeIsochOut = 1u; // xHCI 1.2 sec. 6.2.3 table 6-9
inline constexpr u32 kEpTypeIsochIn = 5u;
inline constexpr u16 kXhciIsochMaxPacket = 1024u;
inline constexpr u32 kXhciIsochMaxInFlight = 32u;

// Transfer Event completion codes isoch callers act on (sec. 6.4.5).
inline constexpr u32 kXhciCcSuccess = 1u;
inline constexpr u32 kXhciCcShortPacket = 13u;
inline constexpr u32 kXhciCcRingUnderrun = 14u;
inline constexpr u32 kXhciCcRingOverrun = 15u;
inline constexpr u32 kXhciCcMissedService = 23u;

inline constexpr u32 kIsochTrbCtlIsp = 1u << 2;
inline constexpr u32 kIsochTrbCtlIoc = 1u << 5;
inline constexpr u32 kIsochTrbCtlSia = 1u << 31; // Start Isoch ASAP (Frame ID ignored)

/// xHCI Interval (period = 2^Interval x 125 us) for an isoch endpoint (sec. 6.2.3.6).
/// `speed` is the PORTSC speed ID (1 = FS, 2 = LS, 3 = HS, >= 4 = SS).
/// Isoch bInterval is an exponent at every speed: FS period = 2^(b-1) frames,
/// HS/SS period = 2^(b-1) microframes. bInterval clamped to [1, 16], result
/// clamped to [0, 15].
constexpr u8 XhciIsochInterval(u8 speed, u8 b_interval)
{
    const u32 b = (b_interval == 0u) ? 1u : (b_interval > 16u ? 16u : static_cast<u32>(b_interval));
    const u32 v = (speed == 1u || speed == 2u) ? ((b - 1u) + 3u) : (b - 1u);
    return static_cast<u8>(v > 15u ? 15u : v);
}

/// xHCI Max Burst Size for an isoch endpoint: High-Speed high-bandwidth
/// endpoints carry 1..2 extra transactions per microframe in wMaxPacketSize
/// bits 12:11 (USB 2.0 sec. 9.6.6). Full Speed has none.
/// GAP: SuperSpeed companion bMaxBurst / Mult not parsed -- SS isoch runs at
/// burst 0; revisit with a SuperSpeed isoch device.
constexpr u8 XhciIsochMaxBurst(u8 speed, u16 w_max_packet)
{
    if (speed != 3u)
        return 0u;
    const u32 extra = (static_cast<u32>(w_max_packet) >> 11u) & 0x3u;
    return static_cast<u8>(extra > 2u ? 2u : extra);
}

/// Maximum bytes transferred in one Endpoint Service Interval Time (ESIT).
constexpr u32 XhciIsochMaxEsitPayload(u8 speed, u16 w_max_packet)
{
    const u32 mps = static_cast<u32>(w_max_packet) & 0x7FFu;
    const u32 burst = static_cast<u32>(XhciIsochMaxBurst(speed, w_max_packet));
    return mps * (burst + 1u);
}

/// Control bits (beyond TRB Type + Cycle, owned by EnqueueRingTrb) for one
/// single-burst Isoch TD: SIA=1, TBC=0, TLBPC = packets - 1 (bits 19:16),
/// optional IOC, and ISP on IN so short packets report their residual.
constexpr u32 XhciIsochTrbExtraControl(u32 len, u16 mps, u8 max_burst, bool is_in, bool ioc)
{
    const u32 m = (mps == 0u) ? 1u : static_cast<u32>(mps);
    u32 packets = (len == 0u) ? 1u : ((len + m - 1u) / m);
    const u32 max_pkts = static_cast<u32>(max_burst) + 1u;
    if (packets > max_pkts)
        packets = max_pkts;
    const u32 tlbpc = (packets > 0u) ? (packets - 1u) : 0u;
    return kIsochTrbCtlSia | ((tlbpc & 0xFu) << 16u) | (ioc ? kIsochTrbCtlIoc : 0u) | (is_in ? kIsochTrbCtlIsp : 0u);
}

/// Convenience overload for single-packet IOC Isoch TDs (TBC = TLBPC = 0).
constexpr u32 XhciIsochTrbExtraControl(bool is_in)
{
    return kIsochTrbCtlSia | kIsochTrbCtlIoc | (is_in ? kIsochTrbCtlIsp : 0u);
}

/// Finish an Input Context's Endpoint Context at index `(1 + dci)` for an
/// isochronous endpoint (sec. 6.2.3, sec. 6.2.5.1): preserves DW2/DW3 (TR Dequeue +
/// DCS), sets CErr = 0 (isoch is never retried), EP Type, Max Burst Size,
/// Max Packet Size, Interval (DW0 23:16), Max ESIT Payload Hi (DW0 31:24),
/// Max ESIT Payload Lo (DW4 31:16), and Average TRB Length (DW4 15:0).
inline void XhciPatchIsochEpContext(void* input_ctx_virt, u32 ctx_bytes, u8 dci, u32 ep_type, u16 mps, u8 xhci_interval,
                                    u8 max_burst, u32 max_esit_payload)
{
    if (input_ctx_virt == nullptr || ctx_bytes < 32u || dci < 2u || dci > 31u)
        return;
    auto* ep =
        reinterpret_cast<volatile u32*>(static_cast<u8*>(input_ctx_virt) + (static_cast<u32>(dci) + 1u) * ctx_bytes);
    ep[0] = (static_cast<u32>(xhci_interval & 0x0Fu) << 16u) | (((max_esit_payload >> 16u) & 0xFFu) << 24u);
    ep[1] = ((ep_type & 0x7u) << 3u) | (static_cast<u32>(max_burst) << 8u) | (static_cast<u32>(mps) << 16u);
    ep[4] = ((max_esit_payload & 0xFFFFu) << 16u) | (max_esit_payload & 0xFFFFu);
}

/// How many TDs to retire from the head of an in-order isoch TD queue.
/// `done[k]` / `age[k]` describe the k-th queued TD (0 = head). TDs on one
/// isoch ring are serviced in order, so every TD before the newest one that
/// completed is finished (undone TDs before it were skipped by Missed Service,
/// which may post no per-TD event or a NULL TRB pointer). A head TD older than
/// `max_age` with no event at all is treated as lost (pointer-less Underrun
/// or side-cache eviction).
constexpr u32 XhciIsochRetireCount(const bool* done, const u32* age, u32 count, u32 max_age)
{
    if (done == nullptr || age == nullptr)
        return 0u;
    u32 n = 0u;
    for (u32 k = 0u; k < count; ++k)
    {
        if (done[k])
            n = k + 1u;
    }
    while (n < count && age[n] > max_age)
        ++n;
    return n;
}

} // namespace duetos::drivers::usb::xhci
