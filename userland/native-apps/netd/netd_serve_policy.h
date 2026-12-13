/*
 * DuetOS — netd serve policy: the pure, side-effect-free decisions behind
 * netd's client multiplexer (userland/native-apps/netd/netd.c).
 *
 * Header-only (static inline) so netd stays a single-TU native app and the
 * hosted test tests/host/test_netd_serve_policy_w3s_e6.cpp can include the
 * exact code netd runs. Freestanding C: <stdint.h> only, no syscalls.
 *
 * Thread affinity: none needed. netd is single-threaded and every function
 * here only reads its arguments.
 */
#ifndef DUETOS_NETD_SERVE_POLICY_H
#define DUETOS_NETD_SERVE_POLICY_H

#include <stdint.h>

#define NETD_MAX_CLIENTS 4
#define NETD_BUFSZ 512
#define NETD_IDLE_TIMEOUT_NS (30ULL * 1000000000ULL)

/* FD_* bits of kernel/net/socket.cpp SocketPollEvents (SYS_SOCKET_OP
 * POLL_EVENTS). On wire TCP the kernel reports FD_CLOSE once the peer's FIN
 * has arrived and its receive data is drained, and while FD_CLOSE is set it
 * does NOT report FD_WRITE, even though the connection is only half-closed
 * (CloseWait) and sending is still legal. */
#define NETD_FD_READ 0x01u
#define NETD_FD_WRITE 0x02u
#define NETD_FD_ACCEPT 0x08u
#define NETD_FD_CLOSE 0x20u

/* Bytes netd may send to a peer that has FIN'd without the FD_WRITE
 * signal. The native stream send (kernel/net/socket.cpp SocketSendStream)
 * blocks only while the TCB send buffer is completely full. That buffer
 * holds at most the bytes netd has ever pushed into this connection, so
 * while (bytes pushed so far + bytes to send) stays within the buffer's
 * size, a send cannot block. The kernel buffer is 32768 bytes
 * (kernel/net/tcp.h kSndBufBytes); netd uses a quarter of that so a
 * future, smaller kernel buffer does not silently turn this into an
 * unbounded block. This covers the common half-close shape (a client
 * sends a request, then FINs). */
// GAP: a half-closed peer owed an echo after more than this many bytes of
// traffic is closed with the echo undelivered, because the kernel's poll
// hides FD_WRITE behind FD_CLOSE — revisit when SocketPollEvents reports
// FD_WRITE independently of FD_CLOSE.
#define NETD_HALF_CLOSE_SEND_BUDGET 8192ULL

/* One client slot. `sock` < 0 marks a free slot. `buf[pending_off ..
 * pending_off + pending_len)` is the echo (or banner) still owed to the
 * client; netd reads more only once it has all been sent, so a client
 * that stops reading stalls only itself until the idle timeout.
 * `bytes_pushed` counts every byte netd has sent on this connection. */
typedef struct NetdClient
{
    int sock;
    uint64_t last_progress_ns;
    uint64_t bytes_pushed;
    long pending_off;
    long pending_len;
    char buf[NETD_BUFSZ];
} NetdClient;

typedef enum NetdStep
{
    NETD_STEP_WAIT = 0, /* nothing can be done without blocking */
    NETD_STEP_SEND = 1, /* send the pending bytes; the call will not block */
    NETD_STEP_RECV = 2, /* recv; the call will not block (data or EOF) */
    NETD_STEP_CLOSE = 3 /* close the client */
} NetdStep;

/* Decide one client's next step from its poll result. */
static inline NetdStep NetdChooseStep(unsigned events, long pending_len, uint64_t bytes_pushed)
{
    if (pending_len > 0)
    {
        if ((events & NETD_FD_WRITE) != 0)
            return NETD_STEP_SEND;
        if ((events & NETD_FD_CLOSE) != 0)
        {
            /* The peer FIN'd (or the connection died). A half-closed peer
             * is still owed its echo; deliver it when the send provably
             * cannot block. A dead connection fails that send at once. */
            const uint64_t pending = (uint64_t)pending_len;
            if (pending <= NETD_HALF_CLOSE_SEND_BUDGET && bytes_pushed <= NETD_HALF_CLOSE_SEND_BUDGET - pending)
                return NETD_STEP_SEND;
            return NETD_STEP_CLOSE;
        }
        return NETD_STEP_WAIT;
    }
    /* FD_READ also covers a loopback peer's EOF: recv returns 0. */
    if ((events & NETD_FD_READ) != 0)
        return NETD_STEP_RECV;
    if ((events & NETD_FD_CLOSE) != 0)
        return NETD_STEP_CLOSE;
    return NETD_STEP_WAIT;
}

/* 1 when a client that last made progress at `last_progress_ns` has been
 * idle for the full timeout at `now_ns`. */
static inline int NetdIdleExpired(uint64_t now_ns, uint64_t last_progress_ns)
{
    return now_ns - last_progress_ns >= NETD_IDLE_TIMEOUT_NS ? 1 : 0;
}

/* Index of the first free slot, or -1 when all NETD_MAX_CLIENTS are busy
 * (the caller then closes the new connection at once). */
static inline int NetdFindFreeSlot(const NetdClient* clients)
{
    for (int i = 0; i < NETD_MAX_CLIENTS; ++i)
        if (clients[i].sock < 0)
            return i;
    return -1;
}

#endif /* DUETOS_NETD_SERVE_POLICY_H */
