/*
 * DuetOS — netd, the first resident userland network daemon, v0.
 *
 * A long-running TCP server: bind INADDR_ANY:7777, listen, then loop
 * forever accepting connections and echoing bytes back (with a one-
 * line banner on connect). It is DuetOS's first userland program that
 * is a network *server* rather than a run-once smoke — and the first
 * service the kernel service manager runs with restart=Always
 * (kernel/core/service.cpp). Two things it proves end-to-end:
 *
 *   1. The native libc's BSD socket wrappers (duet/socket.h) reach the
 *      same kernel socket pool the Win32 ws2_32.dll uses — one TCP/IP
 *      stack, two ABI front-ends.
 *   2. The service manager's Always-respawn path keeps a real resident
 *      process alive: netd never exits on the happy path, so `svc list`
 *      shows it `running`; if it ever dies, svcmon respawns it (rate-
 *      limited against crash loops).
 *
 * Serving model: up to NETD_MAX_CLIENTS clients at once, multiplexed by
 * one thread. With no client connected netd parks in a blocking
 * accept(), so an idle daemon costs nothing. With at least one client
 * it polls readiness (SYS_SOCKET_OP POLL_EVENTS, the same FD_* probe
 * ws2_32's WSAEnumNetworkEvents uses) for the listener and every client
 * and only issues a call the probe says will not block: accept() on
 * FD_ACCEPT, recv() on FD_READ, send() on FD_WRITE (the kernel's stream
 * send returns after the first partial push once any space is free).
 * A peer that has half-closed (FD_CLOSE, which hides FD_WRITE) still
 * gets the echo it is owed while the send provably cannot block (see
 * NETD_HALF_CLOSE_SEND_BUDGET in netd_serve_policy.h). A pass with no
 * progress sleeps NETD_POLL_MS. Every client that makes no progress for
 * NETD_IDLE_TIMEOUT_NS is closed, and a connection beyond
 * NETD_MAX_CLIENTS is accepted and closed at once, so one idle client,
 * or one that never reads its echo, cannot starve the others (the v0
 * loop served one client at a time and blocked in recv() with no
 * timeout, so one silent client denied the service to everyone).
 *
 * Limit: the idle clock resets on any progress, so NETD_MAX_CLIENTS
 * peers that each trickle a byte more often than the idle timeout hold
 * every slot indefinitely, and further clients are accepted and closed.
 * netd bounds the damage to a refused connection rather than a hung
 * daemon; it is not a defence against a deliberate slot-holding peer.
 *
 * Exit discipline: any setup failure (socket/bind/listen/state
 * allocation) returns a non-zero status, which the Always policy turns
 * into a respawn. A persistently broken net stack therefore trips the
 * supervisor's crash-loop guard and lands netd in `failed` rather than
 * looping forever — visible in `svc list`.
 */

#include "netd_serve_policy.h"

#include "duet/service_control.h"
#include "duet/socket.h"
#include "duet/syscall.h"
#include "stdio.h"

#include <stdint.h>

#define NETD_PORT 7777
#define NETD_BACKLOG 4
// GAP: the native ABI has no blocking multi-socket wait, so while a client
// is connected netd re-polls every NETD_POLL_MS — revisit when a native
// poll/select (or a ServiceEndpoint event wait) exists.
#define NETD_POLL_MS 10UL

/* SYS_SOCKET_OP readiness probe: kernel/syscall/syscall.h kSockOpPollEvents.
 * Returns the FD_* bitmask (NETD_FD_* in netd_serve_policy.h) of
 * kernel/net/socket.cpp SocketPollEvents, or 0 for a dead index or one this
 * process does not own. */
#ifndef DUET_SOCKOP_POLL_EVENTS
#define DUET_SOCKOP_POLL_EVENTS 14
#endif

#define NETD_STR2(x) #x
#define NETD_STR(x) NETD_STR2(x)

static const char kBanner[] = "DuetOS netd ready\n";

static void* AllocateWritableStorage(uint64_t bytes)
{
    uint64_t out_base = 0;
    long status;

    /* Client state cannot live in the native app image's R+X PT_LOAD, and
     * the native stack is small; SYS_VM_ALLOCATE is cap-free for the
     * current process and returns a RW+NX mapping. */
    __asm__ volatile("mov %[allocation_type], %%r10\n\t"
                     "mov %[protect], %%r8\n\t"
                     "mov %[out_base], %%r9\n\t"
                     "int $0x80"
                     : "=a"(status)
                     : [syscall_number] "a"((long)DUET_SYS_VM_ALLOCATE), [process_handle] "D"(-1L), [base_hint] "S"(0L),
                       [byte_count] "d"((long)bytes), [allocation_type] "r"(0x3000L), [protect] "r"(0x04L),
                       [out_base] "r"((long)(uintptr_t)&out_base)
                     : "r10", "r8", "r9", "rcx", "r11", "memory");
    return status == 0 && out_base != 0 ? (void*)(uintptr_t)out_base : (void*)0;
}

static uint64_t NowNs(void)
{
    long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long)DUET_SYS_NOW_NS) : "memory", "rcx", "r11");
    return (uint64_t)rv;
}

static unsigned PollEvents(int sock)
{
    const long rv = duet_socket_op(DUET_SOCKOP_POLL_EVENTS, sock, 0, 0, 0, 0);
    return rv > 0 ? (unsigned)rv : 0u;
}

static void CloseClient(NetdClient* client)
{
    duet_sock_close(client->sock);
    client->sock = -1;
    client->pending_off = 0;
    client->pending_len = 0;
    puts_str("[netd] client closed\n");
}

/* Take ownership of a freshly accepted socket. Returns 1 when a slot took
 * it; 0 when every slot is busy (the socket is closed, so the client sees
 * an immediate EOF instead of a silent hang). */
static int AdoptClient(NetdClient* clients, int sock, uint64_t now)
{
    const int slot = NetdFindFreeSlot(clients);
    if (slot < 0)
    {
        duet_sock_close(sock);
        puts_str("[netd] client rejected: all slots busy\n");
        return 0;
    }
    NetdClient* client = &clients[slot];
    client->sock = sock;
    client->last_progress_ns = now;
    client->bytes_pushed = 0;
    for (long b = 0; b < (long)sizeof(kBanner) - 1; ++b)
        client->buf[b] = kBanner[b];
    client->pending_off = 0;
    client->pending_len = (long)sizeof(kBanner) - 1;
    puts_str("[netd] client connected\n");
    return 1;
}

/* Advance one client by at most one non-blocking send or recv, chosen by
 * NetdChooseStep. Returns 1 when the client made progress, 0 otherwise
 * (including when it was closed for EOF, error, or idleness). */
static int ServiceClient(NetdClient* client, uint64_t now)
{
    switch (NetdChooseStep(PollEvents(client->sock), client->pending_len, client->bytes_pushed))
    {
    case NETD_STEP_SEND:
    {
        const long w = duet_send(client->sock, client->buf + client->pending_off, client->pending_len);
        if (w <= 0)
        {
            CloseClient(client);
            return 0;
        }
        client->pending_off += w;
        client->pending_len -= w;
        client->bytes_pushed += (uint64_t)w;
        client->last_progress_ns = now;
        return 1;
    }
    case NETD_STEP_RECV:
    {
        const long n = duet_recv(client->sock, client->buf, (long)sizeof(client->buf));
        if (n <= 0)
        {
            CloseClient(client);
            return 0;
        }
        client->pending_off = 0;
        client->pending_len = n;
        client->last_progress_ns = now;
        return 1;
    }
    case NETD_STEP_CLOSE:
        CloseClient(client);
        return 0;
    case NETD_STEP_WAIT:
        break;
    }

    if (NetdIdleExpired(now, client->last_progress_ns))
    {
        puts_str("[netd] idle client timed out\n");
        CloseClient(client);
    }
    return 0;
}

int main(void)
{
    NetdClient* clients = (NetdClient*)AllocateWritableStorage(sizeof(NetdClient) * NETD_MAX_CLIENTS);
    if (clients == (NetdClient*)0)
    {
        puts_str("[netd] FAIL client-table allocation\n");
        return 6;
    }
    for (int i = 0; i < NETD_MAX_CLIENTS; ++i)
    {
        clients[i].sock = -1;
        clients[i].bytes_pushed = 0;
        clients[i].pending_off = 0;
        clients[i].pending_len = 0;
    }

    const int s = duet_socket(DUET_AF_INET, DUET_SOCK_STREAM);
    if (s < 0)
    {
        puts_str("[netd] FAIL socket\n");
        return 2;
    }

    struct duet_sockaddr_in addr;
    duet_sockaddr_in_any(&addr, NETD_PORT);
    if (duet_bind(s, &addr, (int)sizeof(addr)) != 0)
    {
        puts_str("[netd] FAIL bind\n");
        return 3;
    }
    if (duet_listen(s, NETD_BACKLOG) != 0)
    {
        puts_str("[netd] FAIL listen\n");
        return 4;
    }

    (void)duet_service_mark_ready();

    puts_str("[netd] listening on 0.0.0.0:" NETD_STR(NETD_PORT) " (TCP echo, " NETD_STR(
        NETD_MAX_CLIENTS) " concurrent clients)\n");

    /* Resident serve loop — never returns on the happy path. */
    for (;;)
    {
        int active = 0;
        for (int i = 0; i < NETD_MAX_CLIENTS; ++i)
            active += clients[i].sock >= 0 ? 1 : 0;

        int progressed = 0;
        if (active == 0 || (PollEvents(s) & NETD_FD_ACCEPT) != 0)
        {
            /* With no client this blocks (cheap park). Otherwise the probe
             * saw a pending connection, so this normally returns at once. */
            // GAP: the native ABI has no non-blocking accept. If the only
            // pending wire-TCP connection is reset between the probe and this
            // call, accept parks until the next connection arrives and the
            // connected clients go unserved meanwhile — revisit when the
            // native socket ABI gains a non-blocking accept (the kernel has
            // SocketAcceptNonblocking; no SYS_SOCKET_OP reaches it).
            const int c = duet_accept(s, 0, 0);
            if (c < 0)
            {
                /* Listener torn down or a fatal accept error: bail so the
                 * Always policy can respawn us from a clean state. */
                puts_str("[netd] accept error — exiting for respawn\n");
                for (int i = 0; i < NETD_MAX_CLIENTS; ++i)
                    if (clients[i].sock >= 0)
                        duet_sock_close(clients[i].sock);
                duet_sock_close(s);
                return 5;
            }
            (void)AdoptClient(clients, c, NowNs());
            progressed = 1;
        }

        const uint64_t now = NowNs();
        for (int i = 0; i < NETD_MAX_CLIENTS; ++i)
            if (clients[i].sock >= 0)
                progressed |= ServiceClient(&clients[i], now);

        if (!progressed)
            duet_sleep_ms(NETD_POLL_MS);
    }
}
