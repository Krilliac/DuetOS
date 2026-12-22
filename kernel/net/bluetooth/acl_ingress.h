#pragma once

#include "net/bluetooth/hci.h"
#include "net/bluetooth/hci_transport.h"
#include "net/bluetooth/l2cap.h"
#include "util/types.h"

/*
 * DuetOS -- Shared HCI ACL fragment reassembler (Vol 4 Part E 5.4.2 PB flag).
 *
 * Both USB (btusb) and H:4 UART (BtUartHciLink) receive fragmented HCI ACL
 * packets (LE controllers commonly fragment at 27 bytes, splitting 69-byte
 * SMP Public Key PDUs or GATT Read Blob responses across START + CONT).
 * This pure, lock-free helper decodes the 4-byte HCI ACL header, reassembles
 * START + CONT fragments per 12-bit ACL connection handle, and delivers
 * complete L2CAP B-frames to a BtHostAclSink.
 *
 * Callers serialise access to each BtAclReassembler instance (btusb under
 * g_upcall_mutex; BtUartHciLink on its single RX task).
 */

namespace duetos::net::bluetooth
{

inline constexpr u32 kBtAclHeaderBytes = 4u;
inline constexpr u8 kBtAclPbContinuation = 0x01u;
inline constexpr u32 kBtAclReasmSlots = 4u;
inline constexpr u32 kBtAclReasmBytes = kL2capHeaderBytes + kL2capMaxMtu;

struct BtAclReasmSlot
{
    bool active;
    u16 handle;
    u32 want;
    u32 have;
    u64 last_use;
    u8 buf[kBtAclReasmBytes];
};

struct BtAclReassembler
{
    BtAclReasmSlot slots[kBtAclReasmSlots];
    u64 seq;

    static constexpr u16 ReadLe16(const u8* p)
    {
        return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
    }

    void Reset()
    {
        for (u32 i = 0u; i < kBtAclReasmSlots; ++i)
            slots[i].active = false;
    }

    /// Show every HCI event of the same transport: a successful Disconnection
    /// Complete drops the handle's partial PDU, so that the next link with this
    /// handle cannot complete it. Same serialisation as the Feed calls.
    void OnHciEvent(const u8* evt, u32 len)
    {
        if (evt == nullptr || len < 6u || evt[0] != kEvtDisconnectionComplete || evt[1] < 4u || evt[2] != 0u)
            return;
        BtAclReasmSlot* r = FindSlot(static_cast<u16>(ReadLe16(evt + 3) & 0x0FFFu), false);
        if (r != nullptr)
            r->active = false;
    }

    BtAclReasmSlot* FindSlot(u16 handle, bool create)
    {
        for (u32 i = 0u; i < kBtAclReasmSlots; ++i)
        {
            if (slots[i].active && slots[i].handle == handle)
                return &slots[i];
        }
        if (!create)
            return nullptr;
        u32 victim = 0u;
        for (u32 i = 0u; i < kBtAclReasmSlots; ++i)
        {
            if (!slots[i].active)
            {
                victim = i;
                break;
            }
            if (slots[i].last_use < slots[victim].last_use)
                victim = i; // evict the stalest partial PDU
        }
        slots[victim].active = false;
        return &slots[victim];
    }

    /// Feed one HCI ACL payload fragment (post-4-byte ACL header).
    /// Returns true iff a complete L2CAP B-frame was delivered to `sink`.
    bool FeedFragment(u16 handle, u8 pb, const u8* frag, u32 frag_len, BtHostAclSink sink, void* sink_ctx)
    {
        if (frag == nullptr || frag_len == 0u || sink == nullptr)
            return false;
        BtAclReasmSlot* r = nullptr;
        if (pb == kBtAclPbContinuation)
        {
            r = FindSlot(handle, false);
            if (r == nullptr)
                return false;
            if (frag_len > r->want - r->have)
            {
                r->active = false;
                return false;
            }
            for (u32 i = 0u; i < frag_len; ++i)
                r->buf[r->have + i] = frag[i];
            r->have += frag_len;
        }
        else
        {
            if (frag_len < kL2capHeaderBytes)
            {
                BtAclReasmSlot* stale = FindSlot(handle, false);
                if (stale != nullptr)
                    stale->active = false;
                return false;
            }
            const u32 want = kL2capHeaderBytes + static_cast<u32>(ReadLe16(frag));
            if (want > kBtAclReasmBytes || frag_len > want)
            {
                BtAclReasmSlot* stale = FindSlot(handle, false);
                if (stale != nullptr)
                    stale->active = false;
                return false;
            }
            r = FindSlot(handle, true);
            r->active = true;
            r->handle = handle;
            r->want = want;
            r->have = frag_len;
            for (u32 i = 0u; i < frag_len; ++i)
                r->buf[i] = frag[i];
        }
        r->last_use = ++seq;
        if (r->have == r->want)
        {
            r->active = false;
            sink(sink_ctx, handle, r->buf, r->want);
            return true;
        }
        return false;
    }

    /// Decode a raw HCI ACL packet ([handle+flags LE16, data_len LE16, payload...])
    /// and feed its unicast non-reserved fragment into the reassembler.
    /// Returns true iff a complete L2CAP B-frame was delivered to `sink`.
    bool FeedAclPacket(const u8* acl_pkt, u32 len, BtHostAclSink sink, void* sink_ctx)
    {
        if (acl_pkt == nullptr || len < kBtAclHeaderBytes || sink == nullptr)
            return false;
        const u16 hf = ReadLe16(acl_pkt);
        const u16 handle = static_cast<u16>(hf & 0x0FFFu);
        const u8 pb = static_cast<u8>((hf >> 12u) & 0x03u);
        const u8 bc = static_cast<u8>((hf >> 14u) & 0x03u);
        const u16 data_len = ReadLe16(acl_pkt + 2u);
        if (kBtAclHeaderBytes + static_cast<u32>(data_len) > len || bc != 0u || pb == 0x03u || data_len == 0u)
            return false;
        return FeedFragment(handle, pb, acl_pkt + kBtAclHeaderBytes, data_len, sink, sink_ctx);
    }
};

} // namespace duetos::net::bluetooth
