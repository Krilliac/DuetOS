#include "net/drsh/drsh_internal.h"

#include "mm/kheap.h"
#include "net/socket.h"
#include "sched/sched.h"

/*
 * DRSH — socket-backed transport.
 *
 * Wraps a kernel TCP socket (post-accept) in the DrshTransport vtable
 * the protocol layer talks to. ReadExact / WriteAll drive SocketRecv-
 * Stream / SocketSendStreamNonblocking in a loop until the requested
 * byte count is delivered or the socket reports EOF / error. Writes are
 * non-blocking so a peer that never opens its window costs at most
 * kWriteStallMaxTicks and a stop request is seen every tick (D-BS20):
 * the blocking SocketSendStream would park inside the call with no
 * deadline.
 *
 * Why this lives in its own TU: keeps the framer + auth + channel
 * code free of socket-layer knowledge. When the kernel grows a
 * second carrier (a VirtIO console, a USB CDC pipe, etc.), a new
 * transport TU plugs in without touching the protocol.
 *
 * The TCP v1 TCB table carries independent connections by 5-tuple.
 * DRSH still services one channel at a time inside each accepted
 * session; that protocol limit is separate from TCP concurrency.
 */

namespace duetos::net::drsh::internal
{

namespace
{

struct SocketCtx
{
    u32 socket_idx;
    u32 completed_exact_reads;
    volatile bool* stop_requested;
    bool authenticated;
    bool closed;
    // Bytes WriteSoon took that the socket has not taken yet: soon[soon_at,
    // soon_len). They go out before anything else is written.
    u8 soon_at;
    u8 soon_len;
    u8 soon[kDrshSoonBytes];
};

constexpr u32 kReadsInClientHelloFrame = 3; // header, payload, MAC.
// A peer that has delivered a complete, well-formed ClientHello is no longer
// a silent slowloris. Give its host-side PBKDF + Auth frame enough room under
// loaded TCG and commodity-hardware scheduling. The pre-hello timeout remains
// the listener's strict 50 ms boundary.
constexpr u64 kPostClientHelloRecvTimeoutTicks = 200; // 2 s at the 100 Hz scheduler tick.
// Bound transient -EAGAIN retries before authentication and zero-window /
// stalled writes so a malicious peer cannot pin a DRSH worker slot forever
// or stall `drshd stop`.
constexpr u32 kPreAuthEagainMaxTicks = 250; // ~2.5 s
constexpr u32 kWriteStallMaxTicks = 500;    // ~5.0 s without forward progress

bool SocketReadExact(void* opaque, u8* buf, u32 len)
{
    auto* ctx = reinterpret_cast<SocketCtx*>(opaque);
    if (ctx == nullptr || ctx->closed)
        return false;
    u32 got = 0;
    u32 eagain_ticks = 0;
    while (got < len)
    {
        if (ctx->stop_requested != nullptr && *ctx->stop_requested)
        {
            ctx->closed = true;
            return false;
        }
        const i64 r = duetos::net::SocketRecvStream(ctx->socket_idx, buf + got, len - got);
        if (r == 0)
        {
            // EOF / peer half-close — the requested byte count is
            // not deliverable. Caller must drop the frame and tear
            // down. Mark closed so any later WriteAll fails fast.
            ctx->closed = true;
            return false;
        }
        if (r < 0)
        {
            // -EAGAIN comes back during handshake startup; everything
            // else is fatal. Yield one tick and bound pre-auth retries
            // so a half-open peer cannot bypass handshake timeouts.
            if (r == -11) // EAGAIN
            {
                if (!ctx->authenticated && ++eagain_ticks > kPreAuthEagainMaxTicks)
                {
                    ctx->closed = true;
                    return false;
                }
                duetos::sched::SchedSleepTicks(1);
                continue;
            }
            if (r == -110 && ctx->authenticated)
            {
                // Authenticated idle sessions use a bounded receive timeout
                // so `drshd stop` can be observed without a foreign task
                // closing this socket. Keep an interactive shell alive while
                // the service is running; the stop flag turns the next
                // timeout into a clean transport failure.
                if (ctx->stop_requested != nullptr && *ctx->stop_requested)
                {
                    ctx->closed = true;
                    return false;
                }
                continue;
            }
            ctx->closed = true;
            return false;
        }
        eagain_ticks = 0;
        got += static_cast<u32>(r);
    }
    ++ctx->completed_exact_reads;
    if (ctx->completed_exact_reads == kReadsInClientHelloFrame)
    {
        // Once a complete ClientHello frame is in hand, allow a little more
        // room for the client to derive and send its PBKDF-backed Auth frame.
        // Silent or partial-header peers still hit the short server-side
        // timeout armed before MakeSocketTransport.
        duetos::net::SocketSetRecvTimeout(ctx->socket_idx, kPostClientHelloRecvTimeoutTicks);
    }
    return true;
}

// Writes all of `buf`, sleeping a tick at a time while the socket takes
// nothing, up to the stall limit.
bool WriteWaiting(SocketCtx* ctx, const u8* buf, u32 len)
{
    u32 sent = 0;
    u32 stall_ticks = 0;
    while (sent < len)
    {
        if (ctx->stop_requested != nullptr && *ctx->stop_requested)
        {
            ctx->closed = true;
            return false;
        }
        const i64 w = duetos::net::SocketSendStreamNonblocking(ctx->socket_idx, buf + sent, len - sent);
        if (w == 0)
        {
            if (++stall_ticks > kWriteStallMaxTicks)
            {
                ctx->closed = true;
                return false;
            }
            duetos::sched::SchedSleepTicks(1);
            continue;
        }
        if (w < 0)
        {
            if (w == -11) // EAGAIN — handshake / window-full
            {
                if (++stall_ticks > kWriteStallMaxTicks)
                {
                    ctx->closed = true;
                    return false;
                }
                duetos::sched::SchedSleepTicks(1);
                continue;
            }
            ctx->closed = true;
            return false;
        }
        stall_ticks = 0;
        sent += static_cast<u32>(w);
    }
    return true;
}

bool SocketWriteAll(void* opaque, const u8* buf, u32 len)
{
    auto* ctx = reinterpret_cast<SocketCtx*>(opaque);
    if (ctx == nullptr || ctx->closed)
        return false;
    if (ctx->soon_at < ctx->soon_len)
    {
        // What WriteSoon took comes first, or the frames would interleave.
        if (!WriteWaiting(ctx, ctx->soon + ctx->soon_at, static_cast<u32>(ctx->soon_len - ctx->soon_at)))
            return false;
        ctx->soon_at = 0;
        ctx->soon_len = 0;
    }
    return WriteWaiting(ctx, buf, len);
}

// Hands the socket what is left of the WriteSoon bytes without waiting. True
// once nothing is left. A dead link marks the transport closed.
bool PushSoonBytes(SocketCtx* ctx)
{
    while (ctx->soon_at < ctx->soon_len)
    {
        const i64 w = duetos::net::SocketSendStreamNonblocking(ctx->socket_idx, ctx->soon + ctx->soon_at,
                                                               static_cast<u32>(ctx->soon_len - ctx->soon_at));
        if (w == 0 || w == -11) // no room now
            return false;
        if (w < 0)
        {
            ctx->closed = true;
            return false;
        }
        ctx->soon_at = static_cast<u8>(ctx->soon_at + w);
    }
    ctx->soon_at = 0;
    ctx->soon_len = 0;
    return true;
}

bool SocketWriteSoon(void* opaque, const u8* buf, u32 len)
{
    auto* ctx = reinterpret_cast<SocketCtx*>(opaque);
    if (ctx == nullptr || ctx->closed || buf == nullptr || len == 0 || len > sizeof(ctx->soon))
        return false;
    if (!PushSoonBytes(ctx))
        return false; // the earlier bytes still wait, or the link is gone
    for (u32 i = 0; i < len; ++i)
        ctx->soon[i] = buf[i];
    ctx->soon_len = static_cast<u8>(len);
    (void)PushSoonBytes(ctx);
    return !ctx->closed;
}

bool SocketPeerFinished(void* opaque)
{
    const auto* ctx = reinterpret_cast<const SocketCtx*>(opaque);
    if (ctx == nullptr || ctx->closed)
        return false;
    duetos::net::SocketPollState state{};
    return duetos::net::SocketPollStateRead(ctx->socket_idx, &state) && state.peer_finished;
}

bool SocketPeerGone(void* opaque)
{
    const auto* ctx = reinterpret_cast<const SocketCtx*>(opaque);
    return ctx == nullptr || ctx->closed || duetos::net::SocketConnectionGone(ctx->socket_idx);
}

void SocketCloseTransport(void* opaque)
{
    auto* ctx = reinterpret_cast<SocketCtx*>(opaque);
    if (ctx == nullptr)
        return;
    if (!ctx->closed)
    {
        // SHUT_RDWR — orderly half-close in both directions. The
        // socket itself is owned by the listener accept path; the
        // server loop releases the socket idx after this returns.
        duetos::net::SocketShutdown(ctx->socket_idx, 2);
        ctx->closed = true;
    }
    duetos::mm::KFree(ctx);
}

} // namespace

bool MakeSocketTransport(u32 socket_idx, volatile bool* stop_requested, DrshTransport& out)
{
    auto* ctx = reinterpret_cast<SocketCtx*>(duetos::mm::KMalloc(sizeof(SocketCtx)));
    if (ctx == nullptr)
        return false;
    ctx->socket_idx = socket_idx;
    ctx->completed_exact_reads = 0;
    ctx->stop_requested = stop_requested;
    ctx->authenticated = false;
    ctx->closed = false;
    ctx->soon_at = 0;
    ctx->soon_len = 0;
    out.ctx = ctx;
    out.ReadExact = &SocketReadExact;
    out.WriteAll = &SocketWriteAll;
    out.Close = &SocketCloseTransport;
    out.PeerClosed = &SocketPeerGone;
    out.PeerFinished = &SocketPeerFinished;
    out.WriteSoon = &SocketWriteSoon;
    return true;
}

void TransportMarkAuthenticated(DrshTransport& transport)
{
    auto* ctx = reinterpret_cast<SocketCtx*>(transport.ctx);
    if (ctx != nullptr)
        ctx->authenticated = true;
}

} // namespace duetos::net::drsh::internal
