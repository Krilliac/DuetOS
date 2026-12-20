#include "net/rdp_listener.h"

#include "crypto/wipe.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "net/socket.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/random.h"

/*
 * RDP TCP listener service: one listening socket, one client at a time, one worker task.
 *
 * Ownership and locking:
 *   - g_lock guards every flag, counter and socket index below. It is never held across socket
 *     I/O, the session bridge, or heap calls.
 *   - Sockets are released by whoever swaps their index to -1 under g_lock (TakeSockets), so a
 *     stop racing the worker cannot release one twice. While the worker is inside a pass
 *     (g_worker_busy) ListenerStop only clears g_listening; the worker tears down on its next pass.
 *   - g_conn, g_in and the tile buffers belong to the worker task alone.
 *   - The access key lives in g_key from start to stop and is zeroed on stop.
 */

namespace duetos::net::rdp::listener
{

namespace
{

constexpr u32 kTileOutBytes = 256u * 1024u;
constexpr u32 kWriteRetries = 200; // 2 s of would-block before a write is abandoned
constexpr i64 kWouldBlock = -11;
constexpr Ipv4Address kLoopbackBindIp{{127, 0, 0, 1}};

constinit sync::SpinLock g_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};
const ListenerPlatform* g_platform = nullptr;
bool g_listening = false;
bool g_allow_external = false;
bool g_worker_started = false;
bool g_worker_busy = false;
bool g_transition = false; // a Start is in flight
u16 g_port = 0;
i32 g_listen_sock = -1;
i32 g_conn_sock = -1;
bool g_client_active = false;
u32 g_consecutive_failures = 0;
u64 g_locked_until = 0;
u8 g_key[kAccessKeyBytes] = {};
ListenerStatus g_stats = {};

// Worker-owned.
Connection g_conn;
InputState g_in;
u64 g_auth_deadline = 0;
u64 g_next_tile_tick = 0;
u8* g_prev_fb = nullptr;
u64 g_prev_fb_bytes = 0;
u8* g_tile_out = nullptr;
u32 g_tile_out_len = 0;

i64 SockRead(void* ctx, u8* buf, u32 cap)
{
    const u32 sock = static_cast<u32>(reinterpret_cast<uptr>(ctx));
    const i64 n = SocketRecvStreamNonblocking(sock, buf, cap);
    if (n > 0)
        return n;
    if (n == kWouldBlock)
        return SocketPeerClosed(sock) ? -1 : 0;
    return -1; // 0 = orderly close, other negatives = error
}

bool SockWrite(void* ctx, const u8* buf, u32 len)
{
    const u32 sock = static_cast<u32>(reinterpret_cast<uptr>(ctx));
    u32 off = 0;
    u32 stalls = 0;
    while (off < len)
    {
        const i64 n = SocketSendStreamNonblocking(sock, buf + off, len - off);
        if (n > 0)
        {
            off += static_cast<u32>(n);
            stalls = 0;
            continue;
        }
        if (n != kWouldBlock || ++stalls > kWriteRetries)
            return false;
        sched::SchedSleepTicks(1);
    }
    return true;
}

void InputSink(const RdpInputEvent& ev, void*)
{
    // Runs under the session bridge lock, on the worker task (inside session.process).
    const ListenerPlatform* p = g_platform;
    if (ev.kind == RdpInputKind::KeyboardScancode)
    {
        const KeyOut k = MapKey(&g_in, ev.scancode, ev.kbd_flags);
        if (k.valid)
            p->inject_key(k.code, k.modifiers, k.release);
    }
    else
    {
        const MouseOut m = MapPointer(&g_in, ev.ptr_flags, ev.x, ev.y, ev.wheel_delta);
        if (m.valid)
            p->inject_mouse(m.dx, m.dy, m.dz, m.buttons);
    }
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    ++g_stats.input_events;
    sync::SpinLockRelease(g_lock, f);
}

bool TileSink(const u8* wire_tile, usize wire_len, void*)
{
    if (wire_len == 0 || wire_len > 0xFFFFFFu || g_tile_out_len + kTileEnvelopeBytes + wire_len > kTileOutBytes)
        return false; // buffer full: the tile stays dirty and goes out on the next scan
    u8* o = g_tile_out + g_tile_out_len;
    o[0] = kTileEnvelope;
    o[1] = static_cast<u8>(wire_len >> 16);
    o[2] = static_cast<u8>(wire_len >> 8);
    o[3] = static_cast<u8>(wire_len);
    for (usize i = 0; i < wire_len; ++i)
        o[kTileEnvelopeBytes + i] = wire_tile[i];
    g_tile_out_len += static_cast<u32>(kTileEnvelopeBytes + wire_len);
    return true;
}

void FreeTileBuffers()
{
    if (g_prev_fb != nullptr)
    {
        crypto::VolatileZero(g_prev_fb, g_prev_fb_bytes); // a copy of the screen
        mm::KFree(g_prev_fb);
    }
    if (g_tile_out != nullptr)
    {
        crypto::VolatileZero(g_tile_out, kTileOutBytes);
        mm::KFree(g_tile_out);
    }
    g_prev_fb = nullptr;
    g_prev_fb_bytes = 0;
    g_tile_out = nullptr;
    g_tile_out_len = 0;
}

// Swap the requested socket indices to -1 under the lock and release what was taken.
void TakeSockets(bool listener, bool conn)
{
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const i32 ls = listener ? g_listen_sock : -1;
    const i32 cs = conn ? g_conn_sock : -1;
    if (listener)
        g_listen_sock = -1;
    if (conn)
    {
        g_conn_sock = -1;
        g_client_active = false;
    }
    sync::SpinLockRelease(g_lock, f);
    if (cs >= 0)
        SocketRelease(static_cast<u32>(cs));
    if (ls >= 0)
        SocketRelease(static_cast<u32>(ls));
}

// Worker: end the current connection and return the session to "no transport".
void DropConnection(const ListenerPlatform* p)
{
    p->set_input_sink(nullptr, nullptr);
    p->session.begin(p->session.ctx); // a dropped client must not leave the session Active
    TakeSockets(/*listener=*/false, /*conn=*/true);
    FreeTileBuffers();
    crypto::VolatileZero(&g_conn, sizeof(g_conn));
    g_conn.phase = ConnPhase::Closed;
    g_in = InputState{};
}

void NoteAuthFailure(u64 now)
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    ++g_stats.auth_failures;
    if (++g_consecutive_failures >= kMaxAuthFailures)
    {
        g_consecutive_failures = 0;
        g_locked_until = now + kLockoutTicks;
    }
    sync::SpinLockRelease(g_lock, f);
}

void TryAccept(const ListenerPlatform* p, i32 listen_sock, bool allow_external, u64 now)
{
    Ipv4Address peer{};
    u16 peer_port = 0;
    const i32 s = SocketAcceptNonblocking(static_cast<u32>(listen_sock), &peer, &peer_port);
    if (s < 0)
        return;
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    ++g_stats.accepted;
    const bool locked = now < g_locked_until;
    const bool allowed = allow_external || peer.octets[0] == 127;
    if (locked)
        ++g_stats.refused_lockout;
    else if (!allowed)
        ++g_stats.refused_external;
    sync::SpinLockRelease(g_lock, f);
    if (locked || !allowed)
    {
        SocketRelease(static_cast<u32>(s));
        return;
    }
    u8 nonce[kAuthNonceBytes];
    core::RandomFillBytes(nonce, sizeof(nonce));
    ConnectionBegin(&g_conn, nonce);
    crypto::VolatileZero(nonce, sizeof(nonce));
    g_in = InputState{};
    g_auth_deadline = now + kAuthDeadlineTicks;
    // Attached now so no input PDU can ever meet a missing sink; the session forwards input only
    // once Active, and nothing reaches the session before the MAC verifies.
    p->set_input_sink(InputSink, nullptr);
    f = sync::SpinLockAcquire(g_lock);
    g_conn_sock = s;
    g_client_active = false;
    sync::SpinLockRelease(g_lock, f);
}

void SendTiles(const ListenerPlatform* p, i32 sock, u64 now)
{
    if (now < g_next_tile_tick)
        return;
    g_next_tile_tick = now + kTileIntervalTicks;
    FramebufferView fb{};
    if (!p->framebuffer(&fb) || fb.pixels == nullptr || fb.bpp != 32)
        return; // no exportable framebuffer: input-only session
    const u64 bytes = static_cast<u64>(fb.stride_bytes) * fb.height;
    if (g_prev_fb == nullptr || g_prev_fb_bytes != bytes)
    {
        FreeTileBuffers();
        g_prev_fb = static_cast<u8*>(mm::KMalloc(bytes));
        g_tile_out = static_cast<u8*>(mm::KMalloc(kTileOutBytes));
        if (g_prev_fb == nullptr || g_tile_out == nullptr)
        {
            FreeTileBuffers();
            return;
        }
        g_prev_fb_bytes = bytes;
        for (u64 i = 0; i < bytes; ++i)
            g_prev_fb[i] = 0; // the client starts from a black screen
    }
    g_tile_out_len = 0;
    // SinkRejected just means the out buffer filled; a geometry mismatch (InvalidArgs) or a
    // locked session yields no tiles. Either way, send what was collected.
    (void)p->scan_tiles(g_prev_fb, fb.pixels, fb.width, fb.height, fb.stride_bytes, TileSink, nullptr);
    if (g_tile_out_len == 0)
        return;
    const Transport t{SockRead, SockWrite, reinterpret_cast<void*>(static_cast<uptr>(sock))};
    if (!t.write(t.ctx, g_tile_out, g_tile_out_len))
    {
        g_conn.phase = ConnPhase::Closed;
        g_conn.reason = ConnClose::WriteFailed;
        return;
    }
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    g_stats.tile_bytes += g_tile_out_len;
    sync::SpinLockRelease(g_lock, f);
}

void WorkerPass()
{
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const ListenerPlatform* p = g_platform;
    const bool listening = g_listening;
    const bool allow_external = g_allow_external;
    const i32 listen_sock = g_listen_sock;
    const i32 conn_sock = g_conn_sock;
    u8 key[kAccessKeyBytes];
    for (u32 i = 0; i < kAccessKeyBytes; ++i)
        key[i] = g_key[i];
    g_worker_busy = true;
    sync::SpinLockRelease(g_lock, f);
    const crypto::ScopeWipe wipe_key(key, sizeof(key));

    if (p != nullptr)
    {
        const u64 now = sched::SchedNowTicks();
        if (!listening)
        {
            if (conn_sock >= 0)
                DropConnection(p);
            TakeSockets(/*listener=*/true, /*conn=*/false);
        }
        else if (conn_sock < 0)
        {
            if (listen_sock >= 0)
                TryAccept(p, listen_sock, allow_external, now);
        }
        else
        {
            const Transport t{SockRead, SockWrite, reinterpret_cast<void*>(static_cast<uptr>(conn_sock))};
            const u64 pdus_before = g_conn.pdus;
            PumpResult r = PumpResult::Progress;
            for (u32 round = 0; round < 8 && r == PumpResult::Progress; ++round)
            {
                const bool was_authenticated = g_conn.authenticated;
                r = ConnectionPump(&g_conn, key, t, p->session);
                if (!was_authenticated && g_conn.authenticated)
                {
                    f = sync::SpinLockAcquire(g_lock);
                    ++g_stats.sessions_served;
                    g_consecutive_failures = 0;
                    sync::SpinLockRelease(g_lock, f);
                }
            }
            f = sync::SpinLockAcquire(g_lock);
            g_stats.pdus += g_conn.pdus - pdus_before;
            g_client_active = g_conn.activated && g_conn.phase == ConnPhase::Rdp;
            sync::SpinLockRelease(g_lock, f);
            if (g_conn.phase == ConnPhase::Rdp && g_conn.activated)
                SendTiles(p, conn_sock, now);
            if (!g_conn.authenticated && g_conn.phase != ConnPhase::Closed && now >= g_auth_deadline)
            {
                g_conn.phase = ConnPhase::Closed;
                g_conn.reason = ConnClose::AuthFailed; // a silent client counts against the lockout too
            }
            if (g_conn.phase == ConnPhase::Closed)
            {
                if (g_conn.reason == ConnClose::AuthFailed)
                    NoteAuthFailure(now);
                DropConnection(p);
            }
        }
    }

    f = sync::SpinLockAcquire(g_lock);
    g_worker_busy = false;
    sync::SpinLockRelease(g_lock, f);
}

void WorkerEntry(void*)
{
    for (;;)
    {
        WorkerPass();
        sched::SchedSleepTicks(1);
    }
}

} // namespace

void ListenerSetPlatform(const ListenerPlatform* platform)
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    g_platform = platform;
    sync::SpinLockRelease(g_lock, f);
}

StartResult ListenerStart(u16 port, bool allow_external, u8 out_key[kAccessKeyBytes])
{
    if (port == 0 || out_key == nullptr)
        return StartResult::BadPort;
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    StartResult early = StartResult::Ok;
    if (g_platform == nullptr)
        early = StartResult::NoPlatform;
    else if (g_listening || g_transition)
        early = StartResult::AlreadyListening;
    else if (g_listen_sock >= 0 || g_conn_sock >= 0)
        early = StartResult::Stopping;
    if (early == StartResult::Ok)
        g_transition = true;
    const bool need_worker = !g_worker_started;
    sync::SpinLockRelease(g_lock, f);
    if (early != StartResult::Ok)
        return early;

    StartResult result = StartResult::Ok;
    i32 sock = -1;
    if (!core::RandomIsSeeded())
    {
        result = StartResult::NoEntropy;
    }
    else if (need_worker && sched::SchedCreate(WorkerEntry, nullptr, "rdp-listener") == nullptr)
    {
        result = StartResult::NoWorker;
    }
    else
    {
        if (need_worker)
        {
            f = sync::SpinLockAcquire(g_lock);
            g_worker_started = true;
            sync::SpinLockRelease(g_lock, f);
        }
        // Loopback-only mode binds 127.0.0.1: SocketListen then registers no wire TCB at all, so a
        // LAN peer never completes a handshake (the peer check in TryAccept stays as a second gate).
        // Only --external binds the wildcard address.
        const Ipv4Address bind_ip = allow_external ? Ipv4Address{} : kLoopbackBindIp;
        sock = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
        if (sock < 0 || !SocketBind(static_cast<u32>(sock), bind_ip, port) ||
            !SocketListen(static_cast<u32>(sock), 1))
        {
            if (sock >= 0)
                SocketRelease(static_cast<u32>(sock));
            result = StartResult::BindFailed;
        }
    }
    if (result != StartResult::Ok)
    {
        f = sync::SpinLockAcquire(g_lock);
        g_transition = false;
        sync::SpinLockRelease(g_lock, f);
        return result;
    }

    u8 key[kAccessKeyBytes];
    core::RandomFillBytes(key, sizeof(key));
    f = sync::SpinLockAcquire(g_lock);
    for (u32 i = 0; i < kAccessKeyBytes; ++i)
    {
        g_key[i] = key[i];
        out_key[i] = key[i];
    }
    g_listen_sock = sock;
    g_port = port;
    g_allow_external = allow_external;
    g_consecutive_failures = 0;
    g_locked_until = 0;
    g_listening = true;
    g_transition = false;
    sync::SpinLockRelease(g_lock, f);
    crypto::VolatileZero(key, sizeof(key));
    KLOG_INFO("net/rdp",
              allow_external ? "listener started (external peers allowed)" : "listener started (loopback only)");
    return StartResult::Ok;
}

void ListenerStop()
{
    sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    const bool was = g_listening;
    g_listening = false;
    crypto::VolatileZero(g_key, sizeof(g_key));
    const bool busy = g_worker_busy;
    const bool has_conn = g_conn_sock >= 0;
    sync::SpinLockRelease(g_lock, f);
    // The listening socket can go now unless the worker is using it this instant. A connected
    // client is always torn down by the worker, which owns the connection state.
    if (!busy)
        TakeSockets(/*listener=*/true, /*conn=*/false);
    (void)has_conn;
    if (was)
        KLOG_INFO("net/rdp", "listener stopped");
}

ListenerStatus ListenerStatusRead()
{
    const u64 now = sched::SchedNowTicks();
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    ListenerStatus s = g_stats;
    s.available = g_platform != nullptr;
    s.listening = g_listening;
    s.allow_external = g_allow_external;
    s.client_connected = g_conn_sock >= 0;
    s.client_active = g_client_active;
    s.locked_out = now < g_locked_until;
    s.port = g_listening ? g_port : 0;
    sync::SpinLockRelease(g_lock, f);
    return s;
}

#if defined(DUETOS_HOST_TEST)
void ListenerHostTestWorkerPass()
{
    WorkerPass();
}

void ListenerHostTestSetAllowExternal(bool allow_external)
{
    const sync::IrqFlags f = sync::SpinLockAcquire(g_lock);
    g_allow_external = allow_external;
    sync::SpinLockRelease(g_lock, f);
}
#endif

} // namespace duetos::net::rdp::listener
