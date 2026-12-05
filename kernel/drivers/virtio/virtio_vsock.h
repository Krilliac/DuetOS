#pragma once

#include "drivers/virtio/virtio_pci.h"
#include "util/types.h"

/*
 * DuetOS — virtio-vsock host/guest socket transport driver & wire contract
 * (virtio 1.0 §5.10).
 *
 * Queues:
 *   queue 0: rx    (host -> guest packets)
 *   queue 1: tx    (guest -> host packets)
 *   queue 2: event (transport reset notifications)
 */

namespace duetos::drivers::virtio
{

namespace virtio_vsock_contract
{

inline constexpr u64 kFeatureStream = 1ULL << 0;
inline constexpr u64 kFeatureSeqpacket = 1ULL << 1;

inline constexpr u16 kQueueRx = 0u;
inline constexpr u16 kQueueTx = 1u;
inline constexpr u16 kQueueEvent = 2u;
inline constexpr u16 kMinQueues = 3u;

// Well-known CIDs (virtio 1.0 §5.10.4).
inline constexpr u64 kCidHypervisor = 0ULL;
inline constexpr u64 kCidLocal = 1ULL;
inline constexpr u64 kCidHost = 2ULL;
inline constexpr u64 kCidMinGuest = 3ULL;
inline constexpr u64 kCidInvalid = 0xFFFFFFFFFFFFFFFFULL;

// Socket types (§5.10.6).
inline constexpr u16 kTypeStream = 1u;
inline constexpr u16 kTypeSeqpacket = 2u;

// Operations (§5.10.6.1).
inline constexpr u16 kOpInvalid = 0u;
inline constexpr u16 kOpRequest = 1u;
inline constexpr u16 kOpResponse = 2u;
inline constexpr u16 kOpRst = 3u;
inline constexpr u16 kOpShutdown = 4u;
inline constexpr u16 kOpRw = 5u;
inline constexpr u16 kOpCreditUpdate = 6u;
inline constexpr u16 kOpCreditRequest = 7u;

// Events (§5.10.6.7).
inline constexpr u32 kEventTransportReset = 0u;

inline constexpr u32 kMaxPayloadBytes = 2048u;
inline constexpr u32 kDefaultBufAlloc = 16384u;
inline constexpr u32 kMaxStreams = 8u;

// Wire header (virtio 1.0 §5.10.6): 44 bytes, naturally 4-byte aligned via
// split lo/hi CID dwords so sizeof == 44 without packed-alignment UB.
struct PacketHdr
{
    u32 src_cid_lo;
    u32 src_cid_hi;
    u32 dst_cid_lo;
    u32 dst_cid_hi;
    u32 src_port;
    u32 dst_port;
    u32 len;
    u16 type;
    u16 op;
    u32 flags;
    u32 buf_alloc;
    u32 fwd_cnt;

    constexpr u64 SrcCid() const { return static_cast<u64>(src_cid_lo) | (static_cast<u64>(src_cid_hi) << 32u); }
    constexpr u64 DstCid() const { return static_cast<u64>(dst_cid_lo) | (static_cast<u64>(dst_cid_hi) << 32u); }
    constexpr void SetSrcCid(u64 cid)
    {
        src_cid_lo = static_cast<u32>(cid & 0xFFFFFFFFULL);
        src_cid_hi = static_cast<u32>((cid >> 32u) & 0xFFFFFFFFULL);
    }
    constexpr void SetDstCid(u64 cid)
    {
        dst_cid_lo = static_cast<u32>(cid & 0xFFFFFFFFULL);
        dst_cid_hi = static_cast<u32>((cid >> 32u) & 0xFFFFFFFFULL);
    }
};
static_assert(sizeof(PacketHdr) == 44u, "virtio_vsock_hdr must be 44 bytes");

struct EventRecord
{
    u32 id;
};
static_assert(sizeof(EventRecord) == 4u, "virtio_vsock_event must be 4 bytes");

constexpr bool GuestCidValid(u64 cid)
{
    return cid >= kCidMinGuest && cid != kCidInvalid && static_cast<u32>(cid & 0xFFFFFFFFULL) != kVirtioMmioGone32;
}

constexpr bool ValidateRxPacket(const PacketHdr& hdr, u32 used_len, u32 max_payload)
{
    if (used_len < sizeof(PacketHdr))
        return false;
    if (hdr.type != kTypeStream)
        return false;
    if (hdr.op == kOpInvalid || hdr.op > kOpCreditRequest)
        return false;
    if (hdr.len > max_payload)
        return false;
    if (used_len - static_cast<u32>(sizeof(PacketHdr)) < hdr.len)
        return false;
    if (hdr.op != kOpRw && hdr.len != 0u)
        return false;
    return true;
}

/// Compute remaining peer receive-buffer credit per §5.10.6.3 using modular
/// 32-bit unsigned arithmetic (`buf_alloc - (tx_cnt - peer_fwd_cnt)`).
constexpr u32 ComputeCreditFree(u32 peer_buf_alloc, u32 tx_cnt, u32 peer_fwd_cnt)
{
    const u32 in_flight = tx_cnt - peer_fwd_cnt;
    return (in_flight >= peer_buf_alloc) ? 0u : (peer_buf_alloc - in_flight);
}

struct TxChainResult
{
    bool ok;
    u16 desc_count;
    u16 head_index;
};

/// Build a 1- or 2-descriptor split virtqueue TX chain: header (44 B) +
/// optional payload (len bytes when payload_len > 0).
constexpr TxChainResult BuildTxChain(VirtqDesc* desc_table, u16 queue_size, u16 head, u64 hdr_phys, u64 payload_phys,
                                     u32 payload_len)
{
    TxChainResult res{};
    if (desc_table == nullptr || hdr_phys == 0u || payload_len > kMaxPayloadBytes)
        return res;
    const u16 needed = (payload_len == 0u) ? static_cast<u16>(1u) : static_cast<u16>(2u);
    if (queue_size < needed || head > queue_size - needed)
        return res;
    if (payload_len > 0u && payload_phys == 0u)
        return res;

    desc_table[head].addr = hdr_phys;
    desc_table[head].len = sizeof(PacketHdr);
    if (payload_len == 0u)
    {
        desc_table[head].flags = 0u;
        desc_table[head].next = 0u;
    }
    else
    {
        desc_table[head].flags = kVirtqDescNext;
        desc_table[head].next = static_cast<u16>(head + 1u);

        desc_table[head + 1u].addr = payload_phys;
        desc_table[head + 1u].len = payload_len;
        desc_table[head + 1u].flags = 0u;
        desc_table[head + 1u].next = 0u;
    }
    res.ok = true;
    res.desc_count = needed;
    res.head_index = head;
    return res;
}

enum class StreamState : u8
{
    Closed = 0,
    Connecting = 1,
    Connected = 2,
    Closing = 3,
};

struct StreamSlot
{
    StreamState state;
    u8 _pad[3];
    u32 local_port;
    u32 peer_port;
    u64 peer_cid;
    u32 tx_cnt;
    u32 rx_fwd_cnt;
    u32 peer_buf_alloc;
    u32 peer_fwd_cnt;
};

struct StreamTable
{
    StreamSlot slots[kMaxStreams];
    u32 active_count;
};

constexpr void ResetAllStreams(StreamTable* table)
{
    if (table == nullptr)
        return;
    *table = {};
}

constexpr i32 OpenStream(StreamTable* table, u32 local_port, u64 peer_cid, u32 peer_port)
{
    if (table == nullptr || local_port == 0u || peer_port == 0u)
        return -1;
    for (u32 i = 0u; i < kMaxStreams; ++i)
    {
        if (table->slots[i].state != StreamState::Closed && table->slots[i].local_port == local_port)
            return -1;
    }
    for (u32 i = 0u; i < kMaxStreams; ++i)
    {
        if (table->slots[i].state == StreamState::Closed)
        {
            table->slots[i] = {};
            table->slots[i].state = StreamState::Connecting;
            table->slots[i].local_port = local_port;
            table->slots[i].peer_port = peer_port;
            table->slots[i].peer_cid = peer_cid;
            ++table->active_count;
            return static_cast<i32>(i);
        }
    }
    return -1;
}

constexpr bool ApplyControlPacket(StreamTable* table, const PacketHdr& hdr)
{
    if (table == nullptr)
        return false;
    for (u32 i = 0u; i < kMaxStreams; ++i)
    {
        StreamSlot& s = table->slots[i];
        if (s.state == StreamState::Closed)
            continue;
        if (s.local_port != hdr.dst_port || s.peer_port != hdr.src_port || s.peer_cid != hdr.SrcCid())
            continue;
        s.peer_buf_alloc = hdr.buf_alloc;
        s.peer_fwd_cnt = hdr.fwd_cnt;
        switch (hdr.op)
        {
        case kOpResponse:
            if (s.state == StreamState::Connecting)
                s.state = StreamState::Connected;
            return true;
        case kOpCreditUpdate:
        case kOpRw:
            return s.state == StreamState::Connected;
        case kOpShutdown:
            s.state = StreamState::Closing;
            return true;
        case kOpRst:
            s = {};
            if (table->active_count > 0u)
                --table->active_count;
            return true;
        default:
            return false;
        }
    }
    return false;
}

} // namespace virtio_vsock_contract

bool VirtioVsockProbe(const VirtioPciLayout& L);
void VirtioVsockQuiesce();
bool VirtioVsockDetach(pci::DeviceAddress addr);
bool VirtioVsockPresent();
u64 VirtioVsockGuestCid();

/// Transmit one vsock packet (header + optional payload) over txq (queue 1).
bool VirtioVsockSendPacket(const virtio_vsock_contract::PacketHdr& hdr, const void* payload, u32 payload_len);

/// Poll one received packet off rxq (queue 0). Copies header and up to
/// `payload_cap` bytes of payload. Returns true if a valid packet was popped.
bool VirtioVsockPollRx(virtio_vsock_contract::PacketHdr* out_hdr, void* out_payload, u32 payload_cap,
                       u32* out_payload_len);

/// Boot self-test: validates packet headers, TX chain builder, credit math,
/// and stream state machine unconditionally; skips live device I/O cleanly
/// when no virtio-vsock device is attached.
void VirtioVsockSelfTest();

} // namespace duetos::drivers::virtio
