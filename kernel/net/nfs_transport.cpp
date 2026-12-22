#include "net/nfs_transport.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/compiler.h"

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "net/socket.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#endif

namespace duetos::net::nfs
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define NFS_TR_NOINLINE __declspec(noinline)
#else
#define NFS_TR_NOINLINE __attribute__((noinline))
#endif

// ---------------------------------------------------------------------------
// Static `.bss` Scratch Pool (Zero Heap, Stack Frames < 2048 B)
// ---------------------------------------------------------------------------

NfsSocketSessionScratch g_session_scratch_pool[kNfsSessionPoolSlots] = {};
bool g_scratch_slot_busy[kNfsSessionPoolSlots] = {};

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
struct TransportPoolLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

constinit TransportPoolLock g_transport_scratch_lock = {};

class TransportLockGuard
{
  public:
    explicit TransportLockGuard(TransportPoolLock& lock) : m_lock(lock)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange(&m_lock.state, 1) != 0)
        {
            _mm_pause();
        }
#else
        while (__atomic_exchange_n(&m_lock.state, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
#endif
    }

    ~TransportLockGuard()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    TransportLockGuard(const TransportLockGuard&) = delete;
    TransportLockGuard& operator=(const TransportLockGuard&) = delete;

  private:
    TransportPoolLock& m_lock;
};
#else
constinit sync::SpinLock g_transport_scratch_lock = {};
using TransportLockGuard = sync::SpinLockGuard;
#endif

i32 AcquireStaticScratchSlot()
{
    TransportLockGuard guard(g_transport_scratch_lock);
    for (u32 i = 0u; i < kNfsSessionPoolSlots; ++i)
    {
        if (!g_scratch_slot_busy[i])
        {
            g_scratch_slot_busy[i] = true;
            return static_cast<i32>(i);
        }
    }
    return -1;
}

void ReleaseStaticScratchSlot(i32 slot)
{
    if (slot < 0 || static_cast<u32>(slot) >= kNfsSessionPoolSlots)
    {
        return;
    }
    TransportLockGuard guard(g_transport_scratch_lock);
    g_scratch_slot_busy[static_cast<u32>(slot)] = false;
}

// ---------------------------------------------------------------------------
// Low-Level Freestanding Helpers
// ---------------------------------------------------------------------------

inline u32 LoadBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24u) | (static_cast<u32>(p[1]) << 16u) | (static_cast<u32>(p[2]) << 8u) |
           static_cast<u32>(p[3]);
}

void ZeroMem(u8* dst, usize len)
{
    for (usize i = 0u; i < len; ++i)
    {
        dst[i] = 0u;
    }
}

void CopyMem(u8* dst, const u8* src, usize len)
{
    for (usize i = 0u; i < len; ++i)
    {
        dst[i] = src[i];
    }
}

void CopyStrBounded(char* dst, usize dst_cap, const char* src)
{
    if (dst == nullptr || dst_cap == 0u)
    {
        return;
    }
    if (src == nullptr)
    {
        dst[0] = '\0';
        return;
    }
    usize i = 0u;
    while (i + 1u < dst_cap && src[i] != '\0')
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

bool ValidateNetOps(const NfsNetOps& ops)
{
    return ops.socket_open != nullptr && ops.connect != nullptr && ops.send != nullptr && ops.recv != nullptr &&
           ops.close != nullptr && ops.monotonic_ticks != nullptr;
}

u64 ElapsedTicks(u64 start_tick, u64 now_tick)
{
    return (now_tick >= start_tick) ? (now_tick - start_tick) : 0u;
}

u32 ClampRetransmits(u32 count)
{
    return (count > kNfsMaxRetransmitsLimit) ? kNfsMaxRetransmitsLimit : count;
}

bool SendWireBytes(NfsSocketSession* s, const u8* data, usize len)
{
    if (s == nullptr || !s->connected || s->sock_handle < 0 || data == nullptr || len == 0u)
    {
        return false;
    }

    const u64 start_tick = s->ops.monotonic_ticks(s->ops.ctx);
    if (!s->config.use_tcp)
    {
        if (len > kRpcMaxRecordBytes)
        {
            return false;
        }
        const u32 dgram_len = static_cast<u32>(len);
        for (u32 iter = 0u; iter < kNfsTransportMaxPollIters; ++iter)
        {
            const i64 n = s->ops.send(s->ops.ctx, s->sock_handle, data, dgram_len);
            if (n == static_cast<i64>(dgram_len))
            {
                return true;
            }
            if (n != kNfsNetWouldBlock)
            {
                return false;
            }
            const u64 now = s->ops.monotonic_ticks(s->ops.ctx);
            if (ElapsedTicks(start_tick, now) >= s->config.timeout_ticks)
            {
                return false;
            }
            if (s->ops.poll_readable != nullptr)
            {
                (void)s->ops.poll_readable(s->ops.ctx, s->sock_handle, 1u);
            }
        }
        return false;
    }

    usize sent = 0u;
    for (u32 iter = 0u; iter < kNfsTransportMaxPollIters && sent < len; ++iter)
    {
        const usize rem = len - sent;
        const u32 chunk = static_cast<u32>((rem > 0x7FFFFFFFu) ? 0x7FFFFFFFu : rem);
        const i64 n = s->ops.send(s->ops.ctx, s->sock_handle, data + sent, chunk);
        if (n > 0)
        {
            if (static_cast<usize>(n) > static_cast<usize>(chunk))
            {
                return false;
            }
            sent += static_cast<usize>(n);
            continue;
        }
        if (n != kNfsNetWouldBlock)
        {
            return false;
        }
        const u64 now = s->ops.monotonic_ticks(s->ops.ctx);
        if (ElapsedTicks(start_tick, now) >= s->config.timeout_ticks)
        {
            return false;
        }
        if (s->ops.poll_readable != nullptr)
        {
            (void)s->ops.poll_readable(s->ops.ctx, s->sock_handle, 1u);
        }
    }
    return sent == len;
}

bool SendPendingCall(NfsSocketSession* s)
{
    if (s == nullptr || s->scratch == nullptr || s->pending_tx_len < 4u || s->pending_tx_len > kRpcMaxRecordBytes)
    {
        return false;
    }

    u8* const raw_call = s->scratch->tx_buf + kRpcRecordMarkBytes;
    if (s->config.use_tcp)
    {
        if (!RpcEncodeRecordMark(static_cast<u32>(s->pending_tx_len), true, s->scratch->tx_buf))
        {
            return false;
        }
        return SendWireBytes(s, s->scratch->tx_buf, kRpcRecordMarkBytes + s->pending_tx_len);
    }
    return SendWireBytes(s, raw_call, s->pending_tx_len);
}

void DropTcpSocket(NfsSocketSession* s)
{
    if (s->sock_handle >= 0)
    {
        s->ops.close(s->ops.ctx, s->sock_handle);
        s->sock_handle = -1;
    }
    s->connected = false;
}

// No further attempt: the mount is going away or the calling task is being killed.
bool RetriesStopped(const NfsSocketSession* s)
{
    return NetfsFlagGet(s->retries_stopped) || (s->ops.kill_pending != nullptr && s->ops.kill_pending(s->ops.ctx));
}

// Ticks the current call may still spend on connects. The first question opens
// the call's window.
u64 OutageTicksLeft(NfsSocketSession* s)
{
    const u64 now = s->ops.monotonic_ticks(s->ops.ctx);
    if (!s->outage)
    {
        s->outage = true;
        s->outage_tick = now;
    }
    const u64 used = ElapsedTicks(s->outage_tick, now);
    return (used < s->config.timeout_ticks) ? (s->config.timeout_ticks - used) : 0u;
}

// Waits for the server at most until the call's window ends.
bool ReconnectTcpSession(NfsSocketSession* s)
{
    if (s == nullptr || !s->owner_open || !s->config.use_tcp || s->scratch == nullptr || !ValidateNetOps(s->ops))
    {
        return false;
    }
    DropTcpSocket(s);
    const u64 connect_ticks = OutageTicksLeft(s);
    if (connect_ticks == 0u || RetriesStopped(s))
    {
        return false;
    }
    s->reconnect_failed = false;
    s->stream_pos = 0u;
    s->stream_len = 0u;
    NfsTcpFramerReset(&s->framer);

    const u64 start_tick = s->ops.monotonic_ticks(s->ops.ctx);
    const i32 fd = s->ops.socket_open(s->ops.ctx, true);
    if (fd < 0 || !s->ops.connect(s->ops.ctx, fd, s->server_ip, s->active_port, connect_ticks))
    {
        if (fd >= 0)
        {
            s->ops.close(s->ops.ctx, fd);
        }
        s->reconnect_failed = true;
        s->reconnect_failed_tick = s->ops.monotonic_ticks(s->ops.ctx);
        const u64 scaled = ElapsedTicks(start_tick, s->reconnect_failed_tick) * kNfsReconnectHoldoffFactor;
        s->reconnect_holdoff_ticks = (scaled > kNfsReconnectHoldoffTicks) ? scaled : kNfsReconnectHoldoffTicks;
        return false;
    }
    s->sock_handle = fd;
    s->connected = true;
    return true;
}

// A call on a mount whose connection was lost in an earlier call (server
// restart, network outage): connect again, so the mount recovers by itself.
bool RestoreLostTcpSession(NfsSocketSession* s)
{
    if (s->reconnect_failed &&
        ElapsedTicks(s->reconnect_failed_tick, s->ops.monotonic_ticks(s->ops.ctx)) < s->reconnect_holdoff_ticks)
    {
        return false;
    }
    return ReconnectTcpSession(s);
}

// Wait until `wait_ticks` after `start_tick`, when the failed connect began: a
// refused one fails at once, so without this every retry would be spent within
// microseconds; one that waited for a silent server has used its share already.
// Bounded for a stuck clock.
void WaitBeforeReconnect(NfsSocketSession* s, u64 start_tick, u64 wait_ticks)
{
    if (s->ops.poll_readable == nullptr)
    {
        return;
    }
    for (u32 iter = 0u; iter < kNfsTransportMaxPollIters && !RetriesStopped(s); ++iter)
    {
        if (ElapsedTicks(start_tick, s->ops.monotonic_ticks(s->ops.ctx)) >= wait_ticks)
        {
            return;
        }
        (void)s->ops.poll_readable(s->ops.ctx, -1, 1u);
    }
}

bool ReceiveMatchedReply(NfsSocketSession* s, bool initial_already_sent, usize* out_reply_len)
{
    if (s == nullptr || !s->connected || s->scratch == nullptr || out_reply_len == nullptr || !ValidateNetOps(s->ops) ||
        s->pending_tx_len < 4u)
    {
        return false;
    }

    const u32 max_retries = ClampRetransmits(s->config.max_retransmits);
    const u32 max_attempts = 1u + max_retries;
    bool need_tcp_reconnect = false;

    for (u32 attempt = 0u; attempt < max_attempts; ++attempt)
    {
        if (attempt > 0u && RetriesStopped(s))
        {
            break;
        }
        u64 start_tick = s->last_tx_tick;
        if (attempt > 0u || !initial_already_sent)
        {
            if (attempt > 0u)
            {
                ++s->retransmit_count;
            }
            if (s->config.use_tcp &&
                (need_tcp_reconnect || s->framer.failed || s->framer.in_fragment || s->framer.hdr_have != 0u))
            {
                const u64 connect_tick = s->ops.monotonic_ticks(s->ops.ctx);
                const u64 left = OutageTicksLeft(s);
                if (left == 0u)
                {
                    need_tcp_reconnect = true;
                    break;
                }
                if (!ReconnectTcpSession(s))
                {
                    need_tcp_reconnect = true;
                    if (attempt + 1u < max_attempts)
                    {
                        const u64 share = s->config.timeout_ticks / max_retries;
                        WaitBeforeReconnect(s, connect_tick, (share < left) ? share : left);
                    }
                    continue;
                }
                need_tcp_reconnect = false;
            }
            if (!SendPendingCall(s))
            {
                if (s->config.use_tcp)
                {
                    need_tcp_reconnect = true;
                }
                continue;
            }
            ++s->tx_calls;
            start_tick = s->ops.monotonic_ticks(s->ops.ctx);
            s->last_tx_tick = start_tick;
        }

        bool attempt_timed_out = false;
        for (u32 iter = 0u; iter < kNfsTransportMaxPollIters; ++iter)
        {
            if (s->config.use_tcp)
            {
                // 1. Drain any buffered TCP stream bytes first (handles pipelined records).
                if (s->stream_pos < s->stream_len)
                {
                    usize consumed = 0u;
                    const NfsTcpFramerStatus st = NfsTcpFramerFeed(&s->framer, s->scratch->stream_buf + s->stream_pos,
                                                                   s->stream_len - s->stream_pos, &consumed);
                    s->stream_pos += consumed;
                    if (s->stream_pos >= s->stream_len)
                    {
                        s->stream_pos = 0u;
                        s->stream_len = 0u;
                    }
                    if (st == NfsTcpFramerStatus::RecordReady)
                    {
                        const usize rec_len = s->framer.record_len;
                        if (rec_len < 4u)
                        {
                            ++s->malformed_frame_count;
                            NfsTcpFramerConsumeRecord(&s->framer);
                            need_tcp_reconnect = true;
                            break;
                        }
                        const u32 rx_xid = LoadBe32(s->framer.record_buf);
                        NfsTcpFramerConsumeRecord(&s->framer);
                        if (rx_xid == s->expected_xid)
                        {
                            ++s->rx_replies;
                            *out_reply_len = rec_len;
                            return true;
                        }
                        ++s->xid_mismatch_count;
                        // Keep reading within the same timeout window.
                        const u64 now = s->ops.monotonic_ticks(s->ops.ctx);
                        if (s->stream_pos >= s->stream_len && ElapsedTicks(start_tick, now) >= s->config.timeout_ticks)
                        {
                            attempt_timed_out = true;
                            break;
                        }
                        continue;
                    }
                    if (st == NfsTcpFramerStatus::Malformed)
                    {
                        ++s->malformed_frame_count;
                        s->stream_pos = 0u;
                        s->stream_len = 0u;
                        NfsTcpFramerReset(&s->framer);
                        need_tcp_reconnect = true;
                        break;
                    }
                }

                // 2. Read next chunk from TCP socket.
                const i64 n = s->ops.recv(s->ops.ctx, s->sock_handle, s->scratch->stream_buf, kNfsStreamChunkBytes);
                if (n > 0)
                {
                    if (static_cast<usize>(n) > kNfsStreamChunkBytes)
                    {
                        ++s->malformed_frame_count;
                        need_tcp_reconnect = true;
                        break;
                    }
                    s->stream_pos = 0u;
                    s->stream_len = static_cast<usize>(n);
                    continue;
                }
                if (n == kNfsNetWouldBlock)
                {
                    u64 now = s->ops.monotonic_ticks(s->ops.ctx);
                    u64 elapsed = ElapsedTicks(start_tick, now);
                    if (elapsed >= s->config.timeout_ticks)
                    {
                        attempt_timed_out = true;
                        break;
                    }
                    if (s->ops.poll_readable != nullptr)
                    {
                        const u64 rem = s->config.timeout_ticks - elapsed;
                        (void)s->ops.poll_readable(s->ops.ctx, s->sock_handle, (rem > 1u) ? 1u : rem);
                    }
                    now = s->ops.monotonic_ticks(s->ops.ctx);
                    if (ElapsedTicks(start_tick, now) >= s->config.timeout_ticks)
                    {
                        attempt_timed_out = true;
                        break;
                    }
                    continue;
                }
                // EOF (n == 0) or socket error (n < 0).
                need_tcp_reconnect = true;
                break;
            }
            else
            {
                // UDP datagram receive path.
                u8* const rx_dst = s->scratch->rx_buf + kRpcRecordMarkBytes;
                const i64 n = s->ops.recv(s->ops.ctx, s->sock_handle, rx_dst, kRpcMaxRecordBytes);
                if (n > 0)
                {
                    if (static_cast<usize>(n) > kRpcMaxRecordBytes)
                    {
                        ++s->malformed_frame_count;
                        continue;
                    }
                    if (n < 4)
                    {
                        ++s->malformed_frame_count;
                        const u64 now = s->ops.monotonic_ticks(s->ops.ctx);
                        if (ElapsedTicks(start_tick, now) >= s->config.timeout_ticks)
                        {
                            attempt_timed_out = true;
                            break;
                        }
                        continue;
                    }
                    const u32 rx_xid = LoadBe32(rx_dst);
                    if (rx_xid == s->expected_xid)
                    {
                        ++s->rx_replies;
                        *out_reply_len = static_cast<usize>(n);
                        return true;
                    }
                    ++s->xid_mismatch_count;
                    const u64 now = s->ops.monotonic_ticks(s->ops.ctx);
                    if (ElapsedTicks(start_tick, now) >= s->config.timeout_ticks)
                    {
                        attempt_timed_out = true;
                        break;
                    }
                    continue;
                }
                if (n == kNfsNetWouldBlock)
                {
                    u64 now = s->ops.monotonic_ticks(s->ops.ctx);
                    u64 elapsed = ElapsedTicks(start_tick, now);
                    if (elapsed >= s->config.timeout_ticks)
                    {
                        attempt_timed_out = true;
                        break;
                    }
                    if (s->ops.poll_readable != nullptr)
                    {
                        const u64 rem = s->config.timeout_ticks - elapsed;
                        (void)s->ops.poll_readable(s->ops.ctx, s->sock_handle, (rem > 1u) ? 1u : rem);
                    }
                    now = s->ops.monotonic_ticks(s->ops.ctx);
                    if (ElapsedTicks(start_tick, now) >= s->config.timeout_ticks)
                    {
                        attempt_timed_out = true;
                        break;
                    }
                    continue;
                }
                // Hard error on UDP socket -> allow retransmit if attempts remain.
                break;
            }
        }

        if (attempt_timed_out)
        {
            ++s->timeout_count;
        }
        else if (!need_tcp_reconnect)
        {
            // Poll iteration cap reached without a matching reply (e.g. frozen clock).
            ++s->timeout_count;
        }
    }

    if (s->config.use_tcp && need_tcp_reconnect)
    {
        DropTcpSocket(s);
    }
    return false;
}

// ---------------------------------------------------------------------------
// NfsTransport Callbacks Bridging `NfsClient` -> `NfsSocketSession`
// ---------------------------------------------------------------------------

i64 SessionTransportWrite(void* ctx, const u8* buf, u32 len)
{
    auto* s = static_cast<NfsSocketSession*>(ctx);
    if (s == nullptr || s->scratch == nullptr || buf == nullptr || len < 4u)
    {
        return -1;
    }
    s->outage = false;
    if (!s->connected && !RestoreLostTcpSession(s))
    {
        return -1;
    }

    // Detect whether `NfsClient` prepended an RFC 5531 single-fragment Record Mark
    // (`use_record_marking = true`) or sent a raw RPC call (`use_record_marking = false`).
    // Unframed RPCv2 CALL has bytes[8..11] == 2 (kRpcVersion2); RM-framed has bytes[8..11] == 0 (kRpcMsgCall).
    bool has_rm = false;
    if (len >= 16u)
    {
        const u32 w0 = LoadBe32(buf);
        const bool is_last = (w0 & kRpcRecordLastFragBit) != 0u;
        const u32 frag_len = w0 & kRpcRecordLenMask;
        if (is_last && frag_len == (len - kRpcRecordMarkBytes) && LoadBe32(buf + 8u) == kRpcMsgCall &&
            LoadBe32(buf + 12u) == kRpcVersion2)
        {
            has_rm = true;
        }
    }

    const u8* const raw_call = has_rm ? (buf + kRpcRecordMarkBytes) : buf;
    const usize raw_len = has_rm ? (static_cast<usize>(len) - kRpcRecordMarkBytes) : static_cast<usize>(len);
    if (raw_len < 4u || raw_len > kRpcMaxRecordBytes)
    {
        return -1;
    }

    CopyMem(s->scratch->tx_buf + kRpcRecordMarkBytes, raw_call, raw_len);
    s->pending_tx_len = raw_len;
    s->expected_xid = LoadBe32(raw_call);
    s->client_rm_mode = has_rm;
    s->has_buffered_rx = false;
    s->buffered_rx_pos = 0u;
    s->buffered_rx_len = 0u;

    if (!SendPendingCall(s))
    {
        if (!s->config.use_tcp || s->config.max_retransmits == 0u)
        {
            if (s->config.use_tcp)
            {
                DropTcpSocket(s); // a dead stream: the next call connects again
            }
            s->tx_pending = false;
            return -1;
        }
        ++s->retransmit_count;
        if (!ReconnectTcpSession(s) || !SendPendingCall(s))
        {
            s->tx_pending = false;
            return -1;
        }
    }

    ++s->tx_calls;
    s->last_tx_tick = s->ops.monotonic_ticks(s->ops.ctx);
    s->tx_pending = true;
    return static_cast<i64>(len);
}

i64 SessionTransportRead(void* ctx, u8* buf, u32 len)
{
    auto* s = static_cast<NfsSocketSession*>(ctx);
    if (s == nullptr || s->scratch == nullptr || buf == nullptr || len == 0u)
    {
        return -1;
    }

    if (!s->has_buffered_rx)
    {
        if (!s->tx_pending)
        {
            return -1;
        }
        usize reply_len = 0u;
        const bool ok = ReceiveMatchedReply(s, /*initial_already_sent=*/true, &reply_len);
        s->tx_pending = false;
        if (!ok || reply_len == 0u || reply_len > kRpcMaxRecordBytes)
        {
            return -1;
        }
        if (s->client_rm_mode)
        {
            if (!RpcEncodeRecordMark(static_cast<u32>(reply_len), true, s->scratch->rx_buf))
            {
                return -1;
            }
            s->buffered_rx_pos = 0u;
            s->buffered_rx_len = kRpcRecordMarkBytes + reply_len;
        }
        else
        {
            s->buffered_rx_pos = kRpcRecordMarkBytes;
            s->buffered_rx_len = kRpcRecordMarkBytes + reply_len;
        }
        s->has_buffered_rx = true;
    }

    const usize avail = s->buffered_rx_len - s->buffered_rx_pos;
    const usize take = (static_cast<usize>(len) < avail) ? static_cast<usize>(len) : avail;
    CopyMem(buf, s->scratch->rx_buf + s->buffered_rx_pos, take);
    s->buffered_rx_pos += take;
    if (s->buffered_rx_pos >= s->buffered_rx_len)
    {
        s->has_buffered_rx = false;
        s->buffered_rx_pos = 0u;
        s->buffered_rx_len = 0u;
    }
    return static_cast<i64>(take);
}

// ---------------------------------------------------------------------------
// Live Kernel Socket Backend (`#if !defined(DUETOS_HOST_TEST)`)
// ---------------------------------------------------------------------------

#if !defined(DUETOS_HOST_TEST)
i32 KernelSocketOpen(void*, bool use_tcp)
{
    const u16 stype = static_cast<u16>(use_tcp ? kSocketTypeStream : kSocketTypeDgram);
    const i32 idx = SocketAlloc(kSocketDomainInet, stype);
    if (idx < 0)
    {
        return -1;
    }
    if (!use_tcp)
    {
        const Ipv4Address any_ip{{0u, 0u, 0u, 0u}};
        if (!SocketBind(static_cast<u32>(idx), any_ip, 0u))
        {
            SocketRelease(static_cast<u32>(idx));
            return -1;
        }
    }
    return idx;
}

bool KernelSocketConnect(void*, i32 handle, Ipv4Address peer_ip, u16 peer_port, u64 timeout_ticks)
{
    if (handle < 0)
    {
        return false;
    }
    // RPC call/reply flights: Nagle would park a short tail behind the peer's delayed ACK (RFC 9293 3.7.4).
    SocketSetTcpNodelay(static_cast<u32>(handle), true);
    return SocketConnect(static_cast<u32>(handle), peer_ip, peer_port, timeout_ticks);
}

i64 KernelSocketSend(void*, i32 handle, const u8* buf, u32 len)
{
    if (handle < 0 || (len > 0u && buf == nullptr))
    {
        return -1;
    }
    const u32 uidx = static_cast<u32>(handle);
    if (SocketTypeOf(uidx) == static_cast<u16>(kSocketTypeStream))
    {
        return SocketSendStreamNonblocking(uidx, buf, len);
    }
    const Ipv4Address zero_ip{{0u, 0u, 0u, 0u}};
    return SocketSendDgram(uidx, zero_ip, 0u, buf, len);
}

i64 KernelSocketRecv(void*, i32 handle, u8* buf, u32 cap)
{
    if (handle < 0 || (cap > 0u && buf == nullptr))
    {
        return -1;
    }
    const u32 uidx = static_cast<u32>(handle);
    if (SocketTypeOf(uidx) == static_cast<u16>(kSocketTypeStream))
    {
        return SocketRecvStreamNonblocking(uidx, buf, cap);
    }
    u32 dgram_len = 0u;
    Ipv4Address src_ip{{0u, 0u, 0u, 0u}};
    u16 src_port = 0u;
    return SocketRecvDgramEx(uidx, buf, cap, &dgram_len, &src_ip, &src_port, nullptr, nullptr, true);
}

bool KernelPollReadable(void*, i32 handle, u64 wait_ticks)
{
    if (handle < 0)
    {
        if (wait_ticks != 0u)
        {
            sched::SchedSleepTicks(1u);
        }
        return false;
    }
    constexpr u32 kReadableOrCloseMask = 0x01u | 0x20u; // FD_READ | FD_CLOSE
    const u32 uidx = static_cast<u32>(handle);
    if ((SocketPollEvents(uidx) & kReadableOrCloseMask) != 0u)
    {
        return true;
    }
    if (wait_ticks == 0u)
    {
        return false;
    }
    const u64 step = (wait_ticks > 1u) ? 1u : wait_ticks;
    sched::SchedSleepTicks(step);
    return (SocketPollEvents(uidx) & kReadableOrCloseMask) != 0u;
}

void KernelSocketClose(void*, i32 handle)
{
    if (handle >= 0)
    {
        SocketRelease(static_cast<u32>(handle));
    }
}

u64 KernelMonotonicTicks(void*)
{
    return time::TickCount();
}

bool KernelKillPending(void*)
{
    return sched::SchedCurrentTaskKillPending();
}
#endif

// ---------------------------------------------------------------------------
// Auth & Temporary Mount Helper (Keeps Stack Frames Small)
// ---------------------------------------------------------------------------

void ConfigureClientAuth(NfsClient* client, const NfsNetOps& ops, const NfsTransportConfig& cfg)
{
    if (client == nullptr)
    {
        return;
    }
    if (cfg.machine_name[0] != '\0' || cfg.uid != 0u || cfg.gid != 0u)
    {
        RpcAuthSys auth{};
        auth.stamp = (ops.monotonic_ticks != nullptr) ? static_cast<u32>(ops.monotonic_ticks(ops.ctx)) : 1u;
        if (cfg.machine_name[0] != '\0')
        {
            CopyStrBounded(auth.machine_name, sizeof(auth.machine_name), cfg.machine_name);
        }
        else
        {
            CopyStrBounded(auth.machine_name, sizeof(auth.machine_name), "duetos");
        }
        auth.uid = cfg.uid;
        auth.gid = cfg.gid;
        auth.gid_count = 0u;
        (void)NfsClientSetAuthSys(client, auth);
    }
    else
    {
        NfsClientSetAuthNone(client);
    }
}

NFS_TR_NOINLINE bool MountViaTemporarySession(NfsClient* client, const NfsNetOps& ops, Ipv4Address server_ip,
                                              u16 mount_port, const NfsTransportConfig& cfg, const char* export_path,
                                              NfsMountResult* out_mount_res)
{
    NfsSocketSession tmp_mount{};
    NfsSocketSessionInit(&tmp_mount, ops, cfg, nullptr);
    if (!NfsSocketSessionOpen(&tmp_mount, server_ip, mount_port))
    {
        return false;
    }
    NfsClientSetMountTransport(client, MakeNfsSocketTransport(&tmp_mount));
    const bool ok = NfsMountExport(client, export_path, out_mount_res);
    // Clear mount_transport so the registered NfsClient never retains a dangling pointer.
    NfsClientSetMountTransport(client, NfsTransport{nullptr, nullptr, nullptr});
    NfsSocketSessionClose(&tmp_mount);
    return ok;
}

// ---------------------------------------------------------------------------
// Boot Self-Test Static Fixtures & Checks (Zero Heap, Stack < 2048 B)
// ---------------------------------------------------------------------------

constexpr u32 kSelftestMaxSocks = 4u;
constexpr usize kSelftestWireCap = 8192u;
constexpr u16 kSelftestMountPort = 20048u;

struct SelftestSocket
{
    bool in_use = false;
    bool use_tcp = false;
    u16 peer_port = 0u;
    u8 rx_wire[kSelftestWireCap] = {};
    usize rx_len = 0u;
    usize rx_pos = 0u;
};

struct SelftestNetState
{
    u64 ticks = 1u;
    u32 recv_calls = 0u;
    u32 nfs_calls_seen = 0u;
    bool drop_first_nfs_reply = false;
    bool inject_stale_xid_once = false;
    SelftestSocket socks[kSelftestMaxSocks] = {};
};

NfsLoopbackServer g_transport_selftest_srv = {};
SelftestNetState g_transport_selftest_net = {};
u8 g_transport_selftest_framer_buf[1024] = {};

bool SelftestBuildPortmapReply(const u8* req_raw, usize req_len, u8* out_frame, usize out_cap, bool use_tcp,
                               usize* out_len)
{
    XdrReader r{};
    XdrReaderInit(&r, req_raw, req_len);
    u32 xid = 0u;
    u32 mtype = 0u;
    u32 rpcv = 0u;
    u32 prog = 0u;
    u32 vers = 0u;
    u32 proc = 0u;
    RpcOpaqueAuthView cred{};
    RpcOpaqueAuthView verf{};
    u32 map_prog = 0u;
    u32 map_vers = 0u;
    u32 map_prot = 0u;
    u32 map_port = 0u;
    if (!XdrDecodeU32(&r, &xid) || !XdrDecodeU32(&r, &mtype) || !XdrDecodeU32(&r, &rpcv) || !XdrDecodeU32(&r, &prog) ||
        !XdrDecodeU32(&r, &vers) || !XdrDecodeU32(&r, &proc) || !RpcDecodeOpaqueAuth(&r, &cred) ||
        !RpcDecodeOpaqueAuth(&r, &verf) || !XdrDecodeU32(&r, &map_prog) || !XdrDecodeU32(&r, &map_vers) ||
        !XdrDecodeU32(&r, &map_prot) || !XdrDecodeU32(&r, &map_port))
    {
        return false;
    }
    if (mtype != kRpcMsgCall || rpcv != kRpcVersion2 || prog != kPortmapProgram || vers != kPortmapVersion2 ||
        proc != kPortmapProcGetPort)
    {
        return false;
    }

    u32 resolved = 0u;
    if (map_prog == kNfsProgram && map_vers == kNfsVersion3 && map_prot == kPortmapProtoTcp)
    {
        resolved = kNfsDefaultPort;
    }
    else if (map_prog == kMountProgram && map_vers == kMountVersion3 && map_prot == kPortmapProtoTcp)
    {
        resolved = kSelftestMountPort;
    }

    const usize prefix = use_tcp ? kRpcRecordMarkBytes : 0u;
    if (out_cap < prefix + 32u)
    {
        return false;
    }
    XdrWriter w{};
    XdrWriterInit(&w, out_frame + prefix, out_cap - prefix);
    if (!XdrEncodeU32(&w, xid) || !XdrEncodeU32(&w, kRpcMsgReply) || !XdrEncodeU32(&w, kRpcReplyAccepted) ||
        !RpcEncodeOpaqueAuth(&w, kAuthFlavorNone, nullptr, 0u) || !XdrEncodeU32(&w, kRpcAcceptSuccess) ||
        !XdrEncodeU32(&w, resolved))
    {
        return false;
    }
    if (use_tcp)
    {
        if (!RpcEncodeRecordMark(static_cast<u32>(w.pos), true, out_frame))
        {
            return false;
        }
    }
    *out_len = prefix + w.pos;
    return true;
}

i32 SelftestSockOpen(void* ctx, bool use_tcp)
{
    auto* st = static_cast<SelftestNetState*>(ctx);
    for (u32 i = 0u; i < kSelftestMaxSocks; ++i)
    {
        if (!st->socks[i].in_use)
        {
            st->socks[i] = SelftestSocket{};
            st->socks[i].in_use = true;
            st->socks[i].use_tcp = use_tcp;
            return static_cast<i32>(i);
        }
    }
    return -1;
}

bool SelftestSockConnect(void* ctx, i32 handle, Ipv4Address /*peer_ip*/, u16 peer_port, u64 /*timeout_ticks*/)
{
    auto* st = static_cast<SelftestNetState*>(ctx);
    if (handle < 0 || static_cast<u32>(handle) >= kSelftestMaxSocks || !st->socks[static_cast<u32>(handle)].in_use)
    {
        return false;
    }
    st->socks[static_cast<u32>(handle)].peer_port = peer_port;
    return true;
}

i64 SelftestSockSend(void* ctx, i32 handle, const u8* buf, u32 len)
{
    auto* st = static_cast<SelftestNetState*>(ctx);
    if (handle < 0 || static_cast<u32>(handle) >= kSelftestMaxSocks)
    {
        return -1;
    }
    SelftestSocket& sock = st->socks[static_cast<u32>(handle)];
    if (!sock.in_use || buf == nullptr || len == 0u)
    {
        return -1;
    }

    if (sock.peer_port == kPortmapDefaultPort)
    {
        const u8* req_raw = buf;
        usize req_len = static_cast<usize>(len);
        if (sock.use_tcp)
        {
            if (len < kRpcRecordMarkBytes)
            {
                return -1;
            }
            req_raw = buf + kRpcRecordMarkBytes;
            req_len = static_cast<usize>(len) - kRpcRecordMarkBytes;
        }
        usize rep_len = 0u;
        if (!SelftestBuildPortmapReply(req_raw, req_len, sock.rx_wire, kSelftestWireCap, sock.use_tcp, &rep_len))
        {
            return -1;
        }
        sock.rx_pos = 0u;
        sock.rx_len = rep_len;
        return static_cast<i64>(len);
    }

    // NFS / MOUNT port -> delegate to static loopback server.
    if (sock.peer_port == kNfsDefaultPort)
    {
        ++st->nfs_calls_seen;
        if (st->drop_first_nfs_reply && st->nfs_calls_seen == 1u)
        {
            // Intentionally drop reply to prove timeout + retransmit recovery.
            return static_cast<i64>(len);
        }
    }

    const NfsTransport lb = NfsLoopbackTransport(&g_transport_selftest_srv);
    if (lb.write(lb.ctx, buf, len) != static_cast<i64>(len))
    {
        return -1;
    }

    sock.rx_pos = 0u;
    sock.rx_len = 0u;

    // On the retransmitted NFS call, prepend a stale wrong-XID frame ahead of the real reply.
    if (sock.peer_port == kNfsDefaultPort && st->inject_stale_xid_once && st->nfs_calls_seen == 2u)
    {
        st->inject_stale_xid_once = false;
        u8 stale[64] = {};
        XdrWriter sw{};
        XdrWriterInit(&sw, stale + kRpcRecordMarkBytes, sizeof(stale) - kRpcRecordMarkBytes);
        if (XdrEncodeU32(&sw, 0xDEADBEEFu) && XdrEncodeU32(&sw, kRpcMsgReply) && XdrEncodeU32(&sw, kRpcReplyAccepted) &&
            RpcEncodeOpaqueAuth(&sw, kAuthFlavorNone, nullptr, 0u) && XdrEncodeU32(&sw, kRpcAcceptSuccess) &&
            RpcEncodeRecordMark(static_cast<u32>(sw.pos), true, stale))
        {
            const usize stale_tot = kRpcRecordMarkBytes + sw.pos;
            CopyMem(sock.rx_wire, stale, stale_tot);
            sock.rx_len = stale_tot;
        }
    }

    const i64 got = lb.read(lb.ctx, sock.rx_wire + sock.rx_len, static_cast<u32>(kSelftestWireCap - sock.rx_len));
    if (got <= 0)
    {
        return -1;
    }
    sock.rx_len += static_cast<usize>(got);
    return static_cast<i64>(len);
}

i64 SelftestSockRecv(void* ctx, i32 handle, u8* buf, u32 cap)
{
    auto* st = static_cast<SelftestNetState*>(ctx);
    if (handle < 0 || static_cast<u32>(handle) >= kSelftestMaxSocks)
    {
        return -1;
    }
    SelftestSocket& sock = st->socks[static_cast<u32>(handle)];
    if (!sock.in_use || buf == nullptr || cap == 0u)
    {
        return -1;
    }
    if (sock.rx_pos >= sock.rx_len)
    {
        return kNfsNetWouldBlock;
    }
    ++st->recv_calls;
    // Inject periodic EAGAIN short reads to exercise TCP split-header/fragment handling.
    if (sock.use_tcp && (st->recv_calls & 3u) == 1u)
    {
        return kNfsNetWouldBlock;
    }
    const usize avail = sock.rx_len - sock.rx_pos;
    usize take = (static_cast<usize>(cap) < avail) ? static_cast<usize>(cap) : avail;
    if (sock.use_tcp && take > 13u)
    {
        take = 13u; // Prime chunk size splits 4-byte RM headers & payloads across recv() calls.
    }
    CopyMem(buf, sock.rx_wire + sock.rx_pos, take);
    sock.rx_pos += take;
    if (sock.rx_pos >= sock.rx_len)
    {
        sock.rx_pos = 0u;
        sock.rx_len = 0u;
    }
    return static_cast<i64>(take);
}

bool SelftestPollReadable(void* ctx, i32 handle, u64 wait_ticks)
{
    auto* st = static_cast<SelftestNetState*>(ctx);
    st->ticks += (wait_ticks > 0u) ? wait_ticks : 1u;
    if (handle < 0 || static_cast<u32>(handle) >= kSelftestMaxSocks)
    {
        return false;
    }
    const SelftestSocket& sock = st->socks[static_cast<u32>(handle)];
    return sock.in_use && sock.rx_pos < sock.rx_len;
}

void SelftestSockClose(void* ctx, i32 handle)
{
    auto* st = static_cast<SelftestNetState*>(ctx);
    if (handle >= 0 && static_cast<u32>(handle) < kSelftestMaxSocks)
    {
        st->socks[static_cast<u32>(handle)].in_use = false;
    }
}

u64 SelftestTicks(void* ctx)
{
    return static_cast<const SelftestNetState*>(ctx)->ticks;
}

NFS_TR_NOINLINE bool SelftestCheckPortmapCodec()
{
    u8 call_buf[64] = {};
    usize call_len = 0u;
    if (!NfsPortmapEncodeGetPort(0x11223344u, kNfsProgram, kNfsVersion3, kPortmapProtoTcp, call_buf, sizeof(call_buf),
                                 &call_len) ||
        call_len != kPortmapGetPortCallBytes)
    {
        return false;
    }
    // Reject invalid protocol / small buffer.
    if (NfsPortmapEncodeGetPort(1u, kNfsProgram, kNfsVersion3, 99u, call_buf, sizeof(call_buf), &call_len) ||
        NfsPortmapEncodeGetPort(1u, kNfsProgram, kNfsVersion3, kPortmapProtoUdp, call_buf, 16u, &call_len))
    {
        return false;
    }

    // Valid reply -> port 2049.
    u8 rep_buf[48] = {};
    XdrWriter w{};
    XdrWriterInit(&w, rep_buf, sizeof(rep_buf));
    if (!XdrEncodeU32(&w, 0x11223344u) || !XdrEncodeU32(&w, kRpcMsgReply) || !XdrEncodeU32(&w, kRpcReplyAccepted) ||
        !RpcEncodeOpaqueAuth(&w, kAuthFlavorNone, nullptr, 0u) || !XdrEncodeU32(&w, kRpcAcceptSuccess) ||
        !XdrEncodeU32(&w, 2049u))
    {
        return false;
    }
    u16 port = 0u;
    if (!NfsPortmapDecodeGetPortReply(rep_buf, w.pos, 0x11223344u, &port) || port != 2049u)
    {
        return false;
    }
    // Reject wrong XID, port 0, port > 65535, trailing bytes.
    if (NfsPortmapDecodeGetPortReply(rep_buf, w.pos, 0x99999999u, &port))
    {
        return false;
    }
    if (NfsPortmapDecodeGetPortReply(rep_buf, w.pos + 4u, 0x11223344u, &port))
    {
        return false;
    }

    XdrWriterInit(&w, rep_buf, sizeof(rep_buf));
    if (!XdrEncodeU32(&w, 0x55u) || !XdrEncodeU32(&w, kRpcMsgReply) || !XdrEncodeU32(&w, kRpcReplyAccepted) ||
        !RpcEncodeOpaqueAuth(&w, kAuthFlavorNone, nullptr, 0u) || !XdrEncodeU32(&w, kRpcAcceptSuccess) ||
        !XdrEncodeU32(&w, 0u))
    {
        return false;
    }
    if (NfsPortmapDecodeGetPortReply(rep_buf, w.pos, 0x55u, &port))
    {
        return false;
    }
    return true;
}

NFS_TR_NOINLINE bool SelftestCheckTcpFramer()
{
    NfsTcpFramer f{};
    NfsTcpFramerInit(&f, g_transport_selftest_framer_buf, sizeof(g_transport_selftest_framer_buf));

    // 2-fragment record: "DUET" (non-last) + "OS21" (last), fed 1 byte at a time.
    u8 wire[24] = {};
    if (!RpcEncodeRecordMark(4u, false, wire) || !RpcEncodeRecordMark(4u, true, wire + 8u))
    {
        return false;
    }
    wire[4] = 'D';
    wire[5] = 'U';
    wire[6] = 'E';
    wire[7] = 'T';
    wire[12] = 'O';
    wire[13] = 'S';
    wire[14] = '2';
    wire[15] = '1';

    NfsTcpFramerStatus st = NfsTcpFramerStatus::NeedMore;
    for (usize i = 0u; i < 16u; ++i)
    {
        usize consumed = 0u;
        st = NfsTcpFramerFeed(&f, wire + i, 1u, &consumed);
        if (consumed != 1u)
        {
            return false;
        }
        if (i < 15u && st != NfsTcpFramerStatus::NeedMore)
        {
            return false;
        }
    }
    if (st != NfsTcpFramerStatus::RecordReady || f.record_len != 8u || f.record_buf[0] != 'D' || f.record_buf[7] != '1')
    {
        return false;
    }
    NfsTcpFramerConsumeRecord(&f);

    // Reject zero-length non-last fragment.
    u8 bad_zero[4] = {0u, 0u, 0u, 0u};
    usize consumed = 0u;
    if (NfsTcpFramerFeed(&f, bad_zero, sizeof(bad_zero), &consumed) != NfsTcpFramerStatus::Malformed)
    {
        return false;
    }
    NfsTcpFramerReset(&f);

    // Reject oversized fragment (> buffer cap).
    u8 bad_big[4] = {};
    if (!RpcEncodeRecordMark(2048u, true, bad_big))
    {
        return false;
    }
    if (NfsTcpFramerFeed(&f, bad_big, sizeof(bad_big), &consumed) != NfsTcpFramerStatus::Malformed)
    {
        return false;
    }
    return true;
}

NFS_TR_NOINLINE const char* SelftestCheckLoopbackTransport()
{
    g_transport_selftest_net = SelftestNetState{};
    g_transport_selftest_net.drop_first_nfs_reply = true;
    g_transport_selftest_net.inject_stale_xid_once = true;

    NfsLoopbackInit(&g_transport_selftest_srv, "/export/transport", true);
    g_transport_selftest_srv.force_multi_fragment_reply = true;
    static constexpr u8 kPayload[] = "DuetOS-NFS-W21";
    if (!NfsLoopbackAddFile(&g_transport_selftest_srv, "hello.txt", kPayload, static_cast<u32>(sizeof(kPayload) - 1u)))
    {
        return "seed-file";
    }

    NfsNetOps ops{};
    ops.socket_open = &SelftestSockOpen;
    ops.connect = &SelftestSockConnect;
    ops.send = &SelftestSockSend;
    ops.recv = &SelftestSockRecv;
    ops.poll_readable = &SelftestPollReadable;
    ops.close = &SelftestSockClose;
    ops.monotonic_ticks = &SelftestTicks;
    ops.ctx = &g_transport_selftest_net;

    NfsTransportConfig cfg{};
    cfg.timeout_ticks = 64u;
    cfg.max_retransmits = 2u;
    cfg.use_tcp = true;
    cfg.server_port = 0u; // Resolve NFS via Portmapper v2
    cfg.mount_port = 0u;  // Resolve MOUNT via Portmapper v2
    cfg.portmap_port = kPortmapDefaultPort;
    CopyStrBounded(cfg.machine_name, sizeof(cfg.machine_name), "duetos-tr");
    cfg.uid = 1000u;
    cfg.gid = 1000u;

    NfsSocketSession sess{};
    const Ipv4Address server_ip{{127u, 0u, 0u, 1u}};
    const u32 mh = NfsMountWithSession(&sess, ops, server_ip, "127.0.0.1", "tr-test", "/mnt/tr-test",
                                       "/export/transport", cfg, false);
    if (mh == kNfsInvalidHandle)
    {
        NfsSocketSessionClose(&sess);
        return "mount-with-session";
    }

    u8 read_buf[32] = {};
    const i64 nread = NfsReadFile(mh, "/hello.txt", 0u, read_buf, sizeof(read_buf));
    const u32 retransmits = sess.retransmit_count;
    const u32 mismatches = sess.xid_mismatch_count;
    const u32 timeouts = sess.timeout_count;

    (void)NfsUnregisterMount(mh);
    NfsSocketSessionClose(&sess);

    if (nread != static_cast<i64>(sizeof(kPayload) - 1u))
    {
        return "read-len";
    }
    for (usize i = 0u; i < sizeof(kPayload) - 1u; ++i)
    {
        if (read_buf[i] != kPayload[i])
        {
            return "read-bytes";
        }
    }
    if (retransmits < 1u || mismatches < 1u || timeouts < 1u)
    {
        return "retransmit-xid-telemetry";
    }
    return nullptr;
}

void EmitTransportSelftestFail(const char* line)
{
    arch::SerialWrite(line);
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2101u);
}

} // namespace

// ===========================================================================
// Public API — Kernel Socket Ops
// ===========================================================================

#if !defined(DUETOS_HOST_TEST)
NfsNetOps MakeKernelNfsNetOps()
{
    NfsNetOps ops{};
    ops.socket_open = &KernelSocketOpen;
    ops.connect = &KernelSocketConnect;
    ops.send = &KernelSocketSend;
    ops.recv = &KernelSocketRecv;
    ops.poll_readable = &KernelPollReadable;
    ops.close = &KernelSocketClose;
    ops.monotonic_ticks = &KernelMonotonicTicks;
    ops.kill_pending = &KernelKillPending;
    ops.ctx = nullptr;
    return ops;
}
#endif

// ===========================================================================
// Public API — ONC-RPC Portmapper v2 (RFC 1833)
// ===========================================================================

bool NfsPortmapEncodeGetPort(u32 xid, u32 program, u32 version, u32 protocol, u8* out, usize out_cap, usize* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < kPortmapGetPortCallBytes || program == 0u)
    {
        return false;
    }
    if (protocol != kPortmapProtoTcp && protocol != kPortmapProtoUdp)
    {
        return false;
    }

    XdrWriter w{};
    XdrWriterInit(&w, out, out_cap);

    RpcCallHeader hdr{};
    hdr.xid = xid;
    hdr.program = kPortmapProgram;
    hdr.version = kPortmapVersion2;
    hdr.procedure = kPortmapProcGetPort;
    hdr.cred_flavor = kAuthFlavorNone;
    hdr.verf_flavor = kAuthFlavorNone;

    if (!RpcEncodeCallHeader(&w, hdr) || !XdrEncodeU32(&w, program) || !XdrEncodeU32(&w, version) ||
        !XdrEncodeU32(&w, protocol) || !XdrEncodeU32(&w, 0u))
    {
        return false;
    }
    *out_len = w.pos;
    return true;
}

bool NfsPortmapDecodeGetPortReply(const u8* buf, usize len, u32 expected_xid, u16* out_port, RpcReplyHeader* out_hdr)
{
    if (buf == nullptr || out_port == nullptr || len == 0u || len > kRpcMaxRecordBytes)
    {
        return false;
    }

    XdrReader r{};
    XdrReaderInit(&r, buf, len);
    RpcReplyHeader rep{};
    if (!RpcDecodeReplyHeader(&r, &rep))
    {
        return false;
    }
    if (out_hdr != nullptr)
    {
        *out_hdr = rep;
    }
    if (rep.xid != expected_xid || rep.reply_stat != kRpcReplyAccepted || rep.accept_stat != kRpcAcceptSuccess)
    {
        return false;
    }

    u32 raw_port = 0u;
    if (!XdrDecodeU32(&r, &raw_port) || XdrReaderRemaining(&r) != 0u)
    {
        return false;
    }
    // RFC 1833 §3.2: port == 0 indicates program is not registered; ports > 65535 are invalid.
    if (raw_port == 0u || raw_port > 65535u)
    {
        return false;
    }
    *out_port = static_cast<u16>(raw_port);
    return true;
}

NFS_TR_NOINLINE bool NfsPortmapGetPort(const NfsNetOps& ops, Ipv4Address server_ip, const NfsTransportConfig& cfg,
                                       u32 program, u32 version, bool query_tcp_proto, u16* out_port)
{
    if (out_port == nullptr || !ValidateNetOps(ops) || cfg.portmap_port == 0u)
    {
        return false;
    }

    u8 req_buf[64] = {};
    usize req_len = 0u;
    const u32 xid = 0x504D0001u ^ (program & 0xFFFFu) ^ ((version & 0xFFu) << 8u);
    const u32 proto = query_tcp_proto ? kPortmapProtoTcp : kPortmapProtoUdp;
    if (!NfsPortmapEncodeGetPort(xid, program, version, proto, req_buf, sizeof(req_buf), &req_len))
    {
        return false;
    }

    NfsSocketSession pm_sess{};
    NfsSocketSessionInit(&pm_sess, ops, cfg, nullptr);
    if (!NfsSocketSessionOpen(&pm_sess, server_ip, cfg.portmap_port))
    {
        return false;
    }

    u8 resp_buf[128] = {};
    usize resp_len = 0u;
    const bool tx_ok = NfsSocketSessionTransact(&pm_sess, req_buf, req_len, resp_buf, sizeof(resp_buf), &resp_len);
    NfsSocketSessionClose(&pm_sess);
    if (!tx_ok)
    {
        return false;
    }

    return NfsPortmapDecodeGetPortReply(resp_buf, resp_len, xid, out_port);
}

// ===========================================================================
// Public API — RFC 5531 TCP Record Marking Stream Framer
// ===========================================================================

void NfsTcpFramerInit(NfsTcpFramer* framer, u8* record_buf, usize record_cap)
{
    if (framer == nullptr)
    {
        return;
    }
    *framer = NfsTcpFramer{};
    framer->record_buf = record_buf;
    if (record_buf != nullptr)
    {
        framer->record_cap = (record_cap > kRpcMaxRecordBytes) ? kRpcMaxRecordBytes : record_cap;
    }
}

void NfsTcpFramerReset(NfsTcpFramer* framer)
{
    if (framer == nullptr)
    {
        return;
    }
    u8* const saved_buf = framer->record_buf;
    const usize saved_cap = framer->record_cap;
    *framer = NfsTcpFramer{};
    framer->record_buf = saved_buf;
    framer->record_cap = saved_cap;
}

void NfsTcpFramerConsumeRecord(NfsTcpFramer* framer)
{
    if (framer == nullptr || framer->failed)
    {
        return;
    }
    framer->record_len = 0u;
    framer->hdr_have = 0u;
    framer->frag_remaining = 0u;
    framer->frag_count = 0u;
    framer->in_fragment = false;
    framer->current_last = false;
    framer->record_ready = false;
}

NfsTcpFramerStatus NfsTcpFramerFeed(NfsTcpFramer* framer, const u8* data, usize len, usize* out_consumed)
{
    if (out_consumed != nullptr)
    {
        *out_consumed = 0u;
    }
    if (framer == nullptr || framer->record_buf == nullptr || framer->record_cap == 0u || framer->failed)
    {
        return NfsTcpFramerStatus::Malformed;
    }
    if (framer->record_ready)
    {
        return NfsTcpFramerStatus::RecordReady;
    }
    if (len == 0u)
    {
        return NfsTcpFramerStatus::NeedMore;
    }
    if (data == nullptr)
    {
        framer->failed = true;
        return NfsTcpFramerStatus::Malformed;
    }

    usize pos = 0u;
    while (pos < len)
    {
        if (!framer->in_fragment)
        {
            const u32 need_hdr = kRpcRecordMarkBytes - framer->hdr_have;
            const usize avail = len - pos;
            const u32 take_hdr = (avail < static_cast<usize>(need_hdr)) ? static_cast<u32>(avail) : need_hdr;
            CopyMem(framer->hdr_buf + framer->hdr_have, data + pos, take_hdr);
            framer->hdr_have += take_hdr;
            pos += static_cast<usize>(take_hdr);

            if (framer->hdr_have < kRpcRecordMarkBytes)
            {
                break;
            }

            u32 frag_len = 0u;
            bool last_frag = false;
            if (!RpcDecodeRecordMark(framer->hdr_buf, &frag_len, &last_frag))
            {
                framer->failed = true;
                if (out_consumed != nullptr)
                {
                    *out_consumed = pos;
                }
                return NfsTcpFramerStatus::Malformed;
            }
            if (framer->frag_count >= kRpcMaxFragments)
            {
                framer->failed = true;
                if (out_consumed != nullptr)
                {
                    *out_consumed = pos;
                }
                return NfsTcpFramerStatus::Malformed;
            }
            if (frag_len == 0u && !last_frag)
            {
                // Reject empty non-terminal fragments (infinite-loop DoS vector).
                framer->failed = true;
                if (out_consumed != nullptr)
                {
                    *out_consumed = pos;
                }
                return NfsTcpFramerStatus::Malformed;
            }
            if (frag_len == 0u && last_frag && framer->record_len == 0u)
            {
                // Empty 0-byte ONC-RPC record is invalid.
                framer->failed = true;
                if (out_consumed != nullptr)
                {
                    *out_consumed = pos;
                }
                return NfsTcpFramerStatus::Malformed;
            }
            if (static_cast<usize>(frag_len) > framer->record_cap - framer->record_len)
            {
                framer->failed = true;
                if (out_consumed != nullptr)
                {
                    *out_consumed = pos;
                }
                return NfsTcpFramerStatus::Malformed;
            }

            ++framer->frag_count;
            framer->hdr_have = 0u;

            if (frag_len == 0u && last_frag)
            {
                framer->record_ready = true;
                if (out_consumed != nullptr)
                {
                    *out_consumed = pos;
                }
                return NfsTcpFramerStatus::RecordReady;
            }

            framer->in_fragment = true;
            framer->frag_remaining = frag_len;
            framer->current_last = last_frag;
        }

        if (framer->in_fragment && pos < len)
        {
            const usize avail = len - pos;
            const usize take = (avail < static_cast<usize>(framer->frag_remaining))
                                   ? avail
                                   : static_cast<usize>(framer->frag_remaining);
            CopyMem(framer->record_buf + framer->record_len, data + pos, take);
            framer->record_len += take;
            framer->frag_remaining -= static_cast<u32>(take);
            pos += take;

            if (framer->frag_remaining == 0u)
            {
                framer->in_fragment = false;
                if (framer->current_last)
                {
                    framer->record_ready = true;
                    if (out_consumed != nullptr)
                    {
                        *out_consumed = pos;
                    }
                    return NfsTcpFramerStatus::RecordReady;
                }
            }
        }
    }

    if (out_consumed != nullptr)
    {
        *out_consumed = pos;
    }
    return NfsTcpFramerStatus::NeedMore;
}

// ===========================================================================
// Public API — Socket Session & NfsTransport Adapter
// ===========================================================================

void NfsSocketSessionInit(NfsSocketSession* session, const NfsNetOps& ops, const NfsTransportConfig& cfg,
                          NfsSocketSessionScratch* scratch)
{
    if (session == nullptr)
    {
        return;
    }
    *session = NfsSocketSession{};
    session->config = cfg;
    session->config.max_retransmits = ClampRetransmits(cfg.max_retransmits);
    session->ops = ops;
    session->sock_handle = -1;
    session->scratch = scratch;
    session->static_scratch_slot = -1;
}

bool NfsSocketSessionOpen(NfsSocketSession* session, Ipv4Address server_ip, u16 port)
{
    if (session == nullptr || port == 0u || !ValidateNetOps(session->ops))
    {
        return false;
    }

    // Close any prior socket while preserving caller-supplied scratch pointer.
    NfsSocketSessionScratch* const caller_scratch = (session->static_scratch_slot < 0) ? session->scratch : nullptr;
    NfsSocketSessionClose(session);
    session->scratch = caller_scratch;

    if (session->scratch == nullptr)
    {
        const i32 slot = AcquireStaticScratchSlot();
        if (slot < 0)
        {
            return false;
        }
        session->static_scratch_slot = slot;
        session->scratch = &g_session_scratch_pool[static_cast<u32>(slot)];
        ZeroMem(session->scratch->stream_buf, sizeof(session->scratch->stream_buf));
    }

    const i32 fd = session->ops.socket_open(session->ops.ctx, session->config.use_tcp);
    if (fd < 0)
    {
        if (session->static_scratch_slot >= 0)
        {
            ReleaseStaticScratchSlot(session->static_scratch_slot);
            session->static_scratch_slot = -1;
            session->scratch = nullptr;
        }
        return false;
    }

    if (!session->ops.connect(session->ops.ctx, fd, server_ip, port, kNfsConnectTimeoutTicks))
    {
        session->ops.close(session->ops.ctx, fd);
        if (session->static_scratch_slot >= 0)
        {
            ReleaseStaticScratchSlot(session->static_scratch_slot);
            session->static_scratch_slot = -1;
            session->scratch = nullptr;
        }
        return false;
    }

    session->server_ip = server_ip;
    session->active_port = port;
    session->sock_handle = fd;
    session->connected = true;
    session->owner_open = true;
    NetfsFlagSet(session->retries_stopped, false);
    session->reconnect_failed = false;
    session->stream_pos = 0u;
    session->stream_len = 0u;
    session->tx_pending = false;
    session->has_buffered_rx = false;
    session->buffered_rx_pos = 0u;
    session->buffered_rx_len = 0u;
    NfsTcpFramerInit(&session->framer, session->scratch->rx_buf + kRpcRecordMarkBytes, kRpcMaxRecordBytes);
    return true;
}

void NfsSocketSessionClose(NfsSocketSession* session)
{
    if (session == nullptr)
    {
        return;
    }
    if (session->sock_handle >= 0 && session->ops.close != nullptr)
    {
        session->ops.close(session->ops.ctx, session->sock_handle);
    }
    session->sock_handle = -1;
    session->connected = false;
    session->owner_open = false;
    session->tx_pending = false;
    session->has_buffered_rx = false;
    session->pending_tx_len = 0u;
    session->buffered_rx_pos = 0u;
    session->buffered_rx_len = 0u;
    session->stream_pos = 0u;
    session->stream_len = 0u;
    NfsTcpFramerReset(&session->framer);

    if (session->static_scratch_slot >= 0)
    {
        ReleaseStaticScratchSlot(session->static_scratch_slot);
        session->static_scratch_slot = -1;
        session->scratch = nullptr;
    }
}

bool NfsSocketSessionTransact(NfsSocketSession* session, const u8* req, usize req_len, u8* resp_out, usize resp_cap,
                              usize* out_resp_len)
{
    if (session == nullptr || !session->connected || session->scratch == nullptr || req == nullptr || req_len < 4u ||
        req_len > kRpcMaxRecordBytes || resp_out == nullptr || out_resp_len == nullptr)
    {
        return false;
    }

    CopyMem(session->scratch->tx_buf + kRpcRecordMarkBytes, req, req_len);
    session->pending_tx_len = req_len;
    session->expected_xid = LoadBe32(req);
    session->has_buffered_rx = false;
    session->tx_pending = false;
    session->outage = false;

    usize reply_len = 0u;
    if (!ReceiveMatchedReply(session, /*initial_already_sent=*/false, &reply_len))
    {
        return false;
    }
    if (reply_len > resp_cap)
    {
        return false;
    }
    CopyMem(resp_out, session->scratch->rx_buf + kRpcRecordMarkBytes, reply_len);
    *out_resp_len = reply_len;
    return true;
}

static u64 SessionTransportTicks(void* ctx)
{
    const auto* s = static_cast<const NfsSocketSession*>(ctx);
    return (s != nullptr && s->ops.monotonic_ticks != nullptr) ? s->ops.monotonic_ticks(s->ops.ctx) : 0u;
}

static void SessionTransportStopRetries(void* ctx)
{
    NetfsFlagSet(static_cast<NfsSocketSession*>(ctx)->retries_stopped, true);
}

NfsTransport MakeNfsSocketTransport(NfsSocketSession* session)
{
    // An open session has a clock (its ops were checked), see NfsListDirStream.
    return NfsTransport{&SessionTransportRead, &SessionTransportWrite, session, &SessionTransportTicks,
                        &SessionTransportStopRetries};
}

// ===========================================================================
// Public API — VFS / Boot Wiring Helpers & Self-Test
// ===========================================================================

bool NfsConnectSession(NfsSocketSession* nfs_session, NfsClient* out_client, const NfsNetOps& ops,
                       Ipv4Address server_ip, const NfsTransportConfig& cfg, NfsSocketSession* mount_session,
                       NfsSocketSessionScratch* nfs_scratch, NfsSocketSessionScratch* mount_scratch)
{
    if (nfs_session == nullptr || out_client == nullptr || !ValidateNetOps(ops))
    {
        return false;
    }

    u16 resolved_nfs_port = cfg.server_port;
    if (resolved_nfs_port == 0u)
    {
        if (!NfsPortmapGetPort(ops, server_ip, cfg, kNfsProgram, kNfsVersion3, cfg.use_tcp, &resolved_nfs_port))
        {
            return false;
        }
    }

    NfsSocketSessionInit(nfs_session, ops, cfg, nfs_scratch);
    if (!NfsSocketSessionOpen(nfs_session, server_ip, resolved_nfs_port))
    {
        return false;
    }

    NfsClientInit(out_client, MakeNfsSocketTransport(nfs_session), /*use_record_marking=*/false);
    ConfigureClientAuth(out_client, ops, cfg);

    if (mount_session != nullptr)
    {
        u16 resolved_mount_port = cfg.mount_port;
        if (resolved_mount_port == 0u)
        {
            if (cfg.portmap_port == 0u)
            {
                resolved_mount_port = resolved_nfs_port;
            }
            else if (!NfsPortmapGetPort(ops, server_ip, cfg, kMountProgram, kMountVersion3, cfg.use_tcp,
                                        &resolved_mount_port))
            {
                NfsSocketSessionClose(nfs_session);
                return false;
            }
        }

        NfsSocketSessionInit(mount_session, ops, cfg, mount_scratch);
        if (!NfsSocketSessionOpen(mount_session, server_ip, resolved_mount_port))
        {
            NfsSocketSessionClose(nfs_session);
            return false;
        }
        NfsClientSetMountTransport(out_client, MakeNfsSocketTransport(mount_session));
    }

    return true;
}

NFS_TR_NOINLINE u32 NfsMountWithSession(NfsSocketSession* nfs_session, const NfsNetOps& ops, Ipv4Address server_ip,
                                        const char* server_label, const char* mount_name, const char* mount_point,
                                        const char* export_path, const NfsTransportConfig& cfg, bool read_only,
                                        NfsSocketSessionScratch* nfs_scratch, NfsMountResult* out_mount_res)
{
    if (nfs_session == nullptr || server_label == nullptr || mount_name == nullptr || mount_point == nullptr ||
        export_path == nullptr || !ValidateNetOps(ops))
    {
        return kNfsInvalidHandle;
    }

    NfsClient client{};
    if (!NfsConnectSession(nfs_session, &client, ops, server_ip, cfg, nullptr, nfs_scratch, nullptr))
    {
        return kNfsInvalidHandle;
    }

    u16 resolved_mount_port = cfg.mount_port;
    if (resolved_mount_port == 0u)
    {
        if (cfg.portmap_port != 0u)
        {
            u16 pm_port = 0u;
            if (NfsPortmapGetPort(ops, server_ip, cfg, kMountProgram, kMountVersion3, cfg.use_tcp, &pm_port))
            {
                resolved_mount_port = pm_port;
            }
            else if (cfg.server_port == 0u)
            {
                // Portmapper was required for NFS discovery, so MOUNT discovery failure must fail closed.
                NfsSocketSessionClose(nfs_session);
                return kNfsInvalidHandle;
            }
            else
            {
                resolved_mount_port = nfs_session->active_port;
            }
        }
        else
        {
            resolved_mount_port = nfs_session->active_port;
        }
    }

    bool mounted = false;
    if (resolved_mount_port == nfs_session->active_port)
    {
        mounted = NfsMountExport(&client, export_path, out_mount_res);
    }
    else
    {
        mounted =
            MountViaTemporarySession(&client, ops, server_ip, resolved_mount_port, cfg, export_path, out_mount_res);
    }

    if (!mounted)
    {
        NfsSocketSessionClose(nfs_session);
        return kNfsInvalidHandle;
    }

    const u32 handle = NfsRegisterMount(mount_name, mount_point, server_label, export_path, client, read_only);
    if (handle == kNfsInvalidHandle)
    {
        NfsSocketSessionClose(nfs_session);
        return kNfsInvalidHandle;
    }
    return handle;
}

NFS_TR_NOINLINE void NfsTransportSelfTest()
{
    if (!SelftestCheckPortmapCodec())
    {
        EmitTransportSelftestFail("[nfs-transport-selftest] FAIL (portmap-v2-codec)\n");
        return;
    }
    if (!SelftestCheckTcpFramer())
    {
        EmitTransportSelftestFail("[nfs-transport-selftest] FAIL (tcp-record-framer)\n");
        return;
    }
    const char* const lb_err = SelftestCheckLoopbackTransport();
    if (lb_err != nullptr)
    {
        // Emit single-line failure diagnostic + boot selftest failure probe 0x2101.
        char line[128] = {};
        static constexpr char kPrefix[] = "[nfs-transport-selftest] FAIL (";
        usize pos = 0u;
        for (usize i = 0u; i + 1u < sizeof(kPrefix); ++i)
        {
            line[pos++] = kPrefix[i];
        }
        for (usize i = 0u; lb_err[i] != '\0' && pos + 3u < sizeof(line); ++i)
        {
            line[pos++] = lb_err[i];
        }
        line[pos++] = ')';
        line[pos++] = '\n';
        line[pos] = '\0';
        EmitTransportSelftestFail(line);
        return;
    }

    arch::SerialWrite("[nfs-transport-selftest] PASS (portmap-v2+tcp-framer+xid-retransmit+loopback-mount)\n");
}

} // namespace duetos::net::nfs
