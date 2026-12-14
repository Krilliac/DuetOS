#pragma once

/*
 * DuetOS — RNDIS bulk-IN record walker (pure, no kernel state).
 *
 * One bulk-IN transfer from an RNDIS device carries one or more
 * RNDIS_PACKET_MSG records back to back (RNDIS spec §3.4.4). Every
 * length and offset in a record comes from the device, so a hostile
 * or broken device controls them all. The walker bounds each one by
 * subtraction against quantities already proven in range, so no sum
 * can wrap u32:
 *
 *   - `cursor + 44 <= got` holds at the top of each iteration, so
 *     `got - cursor` cannot underflow and `msg_len > got - cursor`
 *     rejects a record that runs past the transfer (the old
 *     `cursor + msg_len > got` wrapped for msg_len near 2^32 and let
 *     `cursor += msg_len` move backwards).
 *   - `msg_len >= 44` holds before the data-span check, so
 *     `msg_len - 8 - data_off` cannot underflow once
 *     `data_off <= msg_len - 8` is checked.
 *
 * Walking stops at the first non-packet or malformed record so a runt
 * tail byte can't desync the loop. Context: any; no allocation.
 */

#include "util/types.h"

namespace duetos::drivers::usb
{

inline constexpr u32 kRndisMsgTypePacket = 0x00000001;
inline constexpr u32 kRndisPacketHeaderBytes = 44;
inline constexpr u32 kRndisMinEthernetFrame = 14;

struct RndisRxWalkResult
{
    u32 delivered; // records whose data span was handed to the sink
    u32 dropped;   // malformed records + a terminating non-packet record
};

inline u32 RndisLeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}

// Walk `buf[0..got)` and call `sink(frame, frame_len)` for each valid
// record's Ethernet payload. `frame` always lies inside `buf[0..got)`.
template <typename Sink> RndisRxWalkResult RndisWalkRxRecords(const u8* buf, u32 got, Sink&& sink)
{
    RndisRxWalkResult result{0, 0};
    u32 cursor = 0;
    while (got >= kRndisPacketHeaderBytes && cursor <= got - kRndisPacketHeaderBytes)
    {
        const u8* hdr = buf + cursor;
        if (RndisLeU32(hdr + 0) != kRndisMsgTypePacket)
        {
            // Probably a control-plane indication (RNDIS_INDICATE_STATUS_MSG).
            ++result.dropped;
            break;
        }
        const u32 msg_len = RndisLeU32(hdr + 4);
        const u32 data_off = RndisLeU32(hdr + 8);
        const u32 data_len = RndisLeU32(hdr + 12);
        if (msg_len < kRndisPacketHeaderBytes || msg_len > got - cursor)
        {
            ++result.dropped;
            break;
        }
        // data_off is measured from offset 8 (the DataOffset field); the
        // [8 + data_off, 8 + data_off + data_len) span must lie inside
        // this record.
        if (data_off <= msg_len - 8 && data_len >= kRndisMinEthernetFrame && data_len <= msg_len - 8 - data_off)
        {
            sink(hdr + 8 + data_off, data_len);
            ++result.delivered;
        }
        else
        {
            ++result.dropped;
        }
        cursor += msg_len;
    }
    return result;
}

} // namespace duetos::drivers::usb
