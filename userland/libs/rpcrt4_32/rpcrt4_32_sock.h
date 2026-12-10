/*
 * userland/libs/rpcrt4_32/rpcrt4_32_sock.h
 *
 * i386-only glue that drives rpcrt4_32_conn.h over a real TCP socket:
 * the SYS_SOCKET_OP (153) stream ops the PE32 ws2_32 uses, IPv4 /
 * DNS name resolution, and the process heap (the same SYS_HEAPEX
 * heap CoTaskMemAlloc draws from). Included by the rpcrt4_32 and
 * ole32_32 DLL translation units only; the freestanding PE32 DLLs link
 * without imports, so the socket is reached through the syscall
 * directly rather than through ws2_32.dll.
 *
 * Every receive is bounded: the socket is polled for FD_READ /
 * FD_CLOSE (kSockOpPollEvents) against a tick deadline before the
 * blocking recv is issued, so a silent or stalled peer costs at most
 * RPC32_RECV_TIMEOUT_TICKS instead of hanging the caller forever.
 * Kernel send/recv stage at most 1500 bytes per call; the loops below
 * handle the short counts.
 *
 * Thread affinity: an Rpc32Sock is driven by one thread at a time.
 * The syscalls used here take at most five arguments, so no function
 * needs the ebp-swapping six-argument trampoline.
 */

#ifndef DUETOS_RPCRT4_32_SOCK_H
#define DUETOS_RPCRT4_32_SOCK_H

#include "../common/duet32_syscall.h"
#include "rpcrt4_32_conn.h"

#define RPC32_SYS_YIELD 3
#define RPC32_SYS_PERF_COUNTER 13 /* 100 Hz tick count */
#define RPC32_SYS_SLEEP_MS 19
#define RPC32_SYS_SOCKET_OP 153
#define RPC32_SYS_HEAPEX_ALLOC 194
#define RPC32_SYS_HEAPEX_FREE 195
#define RPC32_HEAP_VA 0x50000000u

#define RPC32_SOCKOP_CREATE 1u
#define RPC32_SOCKOP_CONNECT 3u
#define RPC32_SOCKOP_SENDTO 6u
#define RPC32_SOCKOP_RECVFROM 7u
#define RPC32_SOCKOP_CLOSE 9u
#define RPC32_SOCKOP_RESOLVE_A 12u
#define RPC32_SOCKOP_POLL_EVENTS 14u
#define RPC32_FD_READ 0x01u
#define RPC32_FD_CLOSE 0x20u
#define RPC32_SOCK_STAGE 1500u
/* 30 s at 100 Hz: per-receive inactivity bound. */
#define RPC32_RECV_TIMEOUT_TICKS 3000u

static inline void* Rpc32HeapAlloc(unsigned n)
{
    if (n == 0)
        n = 1;
    return (void*)(unsigned long)(unsigned)duet_syscall2(RPC32_SYS_HEAPEX_ALLOC, RPC32_HEAP_VA, n);
}

static inline void Rpc32HeapFree(void* p)
{
    if (p != 0)
        (void)duet_syscall2(RPC32_SYS_HEAPEX_FREE, RPC32_HEAP_VA, (unsigned)(unsigned long)p);
}

typedef struct Rpc32Sock
{
    int sock; /* kernel socket index, -1 when closed */
} Rpc32Sock;

static inline void Rpc32SockClose(Rpc32Sock* s)
{
    if (s->sock >= 0)
        (void)duet_syscall2(RPC32_SYS_SOCKET_OP, RPC32_SOCKOP_CLOSE, (unsigned)s->sock);
    s->sock = -1;
}

/* TCP connect to ip:port. Any failure is RPC_S_SERVER_UNAVAILABLE:
 * that is what COM reports for an unreachable machine. */
static inline unsigned Rpc32SockConnect(Rpc32Sock* s, const unsigned char ip[4], unsigned port)
{
    s->sock = -1;
    if (port == 0 || port > 0xFFFFu)
        return RPC32_S_INVALID_ENDPOINT_FORMAT;
    const int idx = duet_syscall3(RPC32_SYS_SOCKET_OP, RPC32_SOCKOP_CREATE, 2u /* AF_INET */, 1u /* SOCK_STREAM */);
    if (idx < 0)
        return RPC32_S_SERVER_UNAVAILABLE;
    s->sock = idx;
    /* sockaddr_in: family u16, port (network order), addr[4], zero[8]. */
    unsigned char sa[16];
    RpcMemZero(sa, 16);
    sa[0] = 2;
    sa[2] = (unsigned char)((port >> 8) & 0xFFu);
    sa[3] = (unsigned char)(port & 0xFFu);
    for (unsigned i = 0; i < 4; ++i)
        sa[4 + i] = ip[i];
    const int rc =
        duet_syscall4(RPC32_SYS_SOCKET_OP, RPC32_SOCKOP_CONNECT, (unsigned)idx, (unsigned)(unsigned long)sa, 16u);
    if (rc < 0)
    {
        Rpc32SockClose(s);
        return RPC32_S_SERVER_UNAVAILABLE;
    }
    return RPC32_S_OK;
}

static inline unsigned Rpc32SockSendAll(void* ctx, const unsigned char* p, unsigned n)
{
    Rpc32Sock* s = (Rpc32Sock*)ctx;
    while (n > 0)
    {
        if (s->sock < 0)
            return RPC32_S_CALL_FAILED;
        const unsigned chunk = n < RPC32_SOCK_STAGE ? n : RPC32_SOCK_STAGE;
        /* Stream send ignores the destination; a5 = 0 means none. */
        const int rv = duet_syscall5(RPC32_SYS_SOCKET_OP, RPC32_SOCKOP_SENDTO, (unsigned)s->sock,
                                     (unsigned)(unsigned long)p, chunk, 0u);
        if (rv <= 0 || (unsigned)rv > chunk)
            return RPC32_S_CALL_FAILED;
        p += rv;
        n -= (unsigned)rv;
    }
    return RPC32_S_OK;
}

static inline unsigned Rpc32SockRecvExact(void* ctx, unsigned char* p, unsigned n)
{
    Rpc32Sock* s = (Rpc32Sock*)ctx;
    unsigned start = (unsigned)duet_syscall0(RPC32_SYS_PERF_COUNTER);
    while (n > 0)
    {
        if (s->sock < 0)
            return RPC32_S_CALL_FAILED;
        const unsigned ev = (unsigned)duet_syscall2(RPC32_SYS_SOCKET_OP, RPC32_SOCKOP_POLL_EVENTS, (unsigned)s->sock);
        if ((ev & (RPC32_FD_READ | RPC32_FD_CLOSE)) == 0)
        {
            const unsigned now = (unsigned)duet_syscall0(RPC32_SYS_PERF_COUNTER);
            if (now - start > RPC32_RECV_TIMEOUT_TICKS)
                return RPC32_S_CALL_FAILED;
            (void)duet_syscall1(RPC32_SYS_SLEEP_MS, 10u);
            continue;
        }
        const unsigned want = n < RPC32_SOCK_STAGE ? n : RPC32_SOCK_STAGE;
        const int rv = duet_syscall5(RPC32_SYS_SOCKET_OP, RPC32_SOCKOP_RECVFROM, (unsigned)s->sock,
                                     (unsigned)(unsigned long)p, want, 0u);
        if (rv <= 0 || (unsigned)rv > want)
            return RPC32_S_CALL_FAILED; /* reset, EOF mid-PDU, or a bogus count */
        p += rv;
        n -= (unsigned)rv;
        start = (unsigned)duet_syscall0(RPC32_SYS_PERF_COUNTER);
    }
    return RPC32_S_OK;
}

static inline void* Rpc32IoAlloc(void* ctx, unsigned n)
{
    (void)ctx;
    return Rpc32HeapAlloc(n);
}

static inline void Rpc32IoRelease(void* ctx, void* p)
{
    (void)ctx;
    Rpc32HeapFree(p);
}

static inline void Rpc32SockIo(Rpc32Sock* s, RpcCoIo* io)
{
    io->ctx = s;
    io->send_all = Rpc32SockSendAll;
    io->recv_exact = Rpc32SockRecvExact;
    io->alloc = Rpc32IoAlloc;
    io->release = Rpc32IoRelease;
}

/* Dotted-quad IPv4 literal -> ip[4]. Returns 1 on success. */
static inline int Rpc32ParseIpv4(const char* s, unsigned char ip[4])
{
    unsigned part = 0;
    unsigned idx = 0;
    unsigned digits = 0;
    for (const char* p = s;; ++p)
    {
        if (*p >= '0' && *p <= '9')
        {
            part = part * 10u + (unsigned)(*p - '0');
            if (++digits > 3 || part > 255u)
                return 0;
        }
        else if (*p == '.' || *p == '\0')
        {
            if (digits == 0 || idx >= 4)
                return 0;
            ip[idx++] = (unsigned char)part;
            part = 0;
            digits = 0;
            if (*p == '\0')
                break;
        }
        else
        {
            return 0;
        }
    }
    return idx == 4;
}

/* Literal or DNS A lookup (kSockOpResolveA). `name` is ASCII. */
static inline unsigned Rpc32ResolveHost(const char* name, unsigned char ip[4])
{
    if (Rpc32ParseIpv4(name, ip))
        return RPC32_S_OK;
    unsigned char be[4] = {0, 0, 0, 0};
    const int rc = duet_syscall3(RPC32_SYS_SOCKET_OP, RPC32_SOCKOP_RESOLVE_A, (unsigned)(unsigned long)name,
                                 (unsigned)(unsigned long)be);
    if (rc < 0)
        return RPC32_S_SERVER_UNAVAILABLE;
    for (unsigned i = 0; i < 4; ++i)
        ip[i] = be[i];
    return RPC32_S_OK;
}

/* Cooperative spinlock shared by the DLLs' tables. */
static inline void Rpc32SpinLock(volatile int* l)
{
    while (__atomic_exchange_n(l, 1, __ATOMIC_ACQUIRE) != 0)
        (void)duet_syscall0(RPC32_SYS_YIELD);
}

static inline void Rpc32SpinUnlock(volatile int* l)
{
    __atomic_store_n(l, 0, __ATOMIC_RELEASE);
}

#endif /* DUETOS_RPCRT4_32_SOCK_H */
