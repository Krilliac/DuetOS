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
 * has arrived and its receive data is drained, and reports FD_WRITE
 * independently while the connection is half-closed (CloseWait) with free
 * send-buffer space. */
#define NETD_FD_READ 0x01u
#define NETD_FD_WRITE 0x02u
#define NETD_FD_ACCEPT 0x08u
#define NETD_FD_CLOSE 0x20u

/* Fallback send budget when a peer has FIN'd and FD_WRITE is not set.
 * With SocketPollEvents reporting FD_WRITE independently of FD_CLOSE on
 * wire-TCP CloseWait, normal half-closed peers with send-buffer room hit
 * the FD_WRITE branch directly regardless of total bytes sent; this budget
 * stays as a bounded fallback if FD_CLOSE arrives without FD_WRITE. */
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

/* The IPv4 address netd listens on, in network byte order: loopback. netd
 * echoes anything to anyone and its only clients are on this machine, so it
 * must not be reachable from the network. */
static inline void NetdListenAddr(unsigned char addr[4])
{
    addr[0] = 127;
    addr[1] = 0;
    addr[2] = 0;
    addr[3] = 1;
}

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

/* Positive EAGAIN magnitude matching kernel/syscall/error.h and DUET_EAGAIN. */
#define NETD_EAGAIN 11L

/* 1 when netd may park in a blocking accept (zero active clients); 0 when at
 * least one client is live and accept must be non-blocking so a peer reset
 * between POLL_EVENTS and accept cannot stall existing clients. */
static inline int NetdAcceptShouldBlock(int active_clients)
{
    return active_clients == 0 ? 1 : 0;
}

typedef enum NetdAcceptOutcome
{
    NETD_ACCEPT_ADOPT = 0, /* rv >= 0: adopt the newly accepted socket */
    NETD_ACCEPT_NONE = 1,  /* non-blocking accept returned -EAGAIN: keep serving */
    NETD_ACCEPT_FATAL = 2  /* fatal listener error: exit for supervisor respawn */
} NetdAcceptOutcome;

/* Classify the return value of duet_accept / duet_accept_nb. */
static inline NetdAcceptOutcome NetdClassifyAccept(long rv, int was_nonblocking)
{
    if (rv >= 0L)
        return NETD_ACCEPT_ADOPT;
    if (was_nonblocking && rv == -NETD_EAGAIN)
        return NETD_ACCEPT_NONE;
    return NETD_ACCEPT_FATAL;
}

#endif /* DUETOS_NETD_SERVE_POLICY_H */
