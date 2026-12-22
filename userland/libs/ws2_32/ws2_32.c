/*
 * ws2_32.dll — Winsock 2 facade backed by the kernel socket pool.
 *
 * Per the subsystem isolation rule, this DLL is a facade: every
 * call trampolines through int 0x80 → SYS_SOCKET_OP (153) and
 * the kernel arbitrates the gate (kCapNet) + the actual I/O.
 *
 * SOCKET = kernel socket pool index (small unsigned int). The
 * pool cap is 256; INVALID_SOCKET is 0xFFFFFFFF.
 *
 * Errno mapping: SYS_SOCKET_OP returns negative Linux errno on
 * failure. We translate to Win32 Winsock codes (WSAExxx) and
 * stash in g_wsa_last_error so WSAGetLastError() reflects
 * the most recent failure.
 */

typedef int INT;
typedef unsigned int SOCKET;
typedef int BOOL;
typedef unsigned int DWORD;
typedef unsigned short USHORT;
typedef short SHORT;
typedef unsigned long long USIZE_T;

#define INVALID_SOCKET (~(SOCKET)0)
#define SOCKET_ERROR (-1)

#define WSA_IO_PENDING 997
#define WSAEINTR 10004
#define WSAEACCES 10013
#define WSAEFAULT 10014
#define WSAEINVAL 10022
#define WSAEMFILE 10024
#define WSAEWOULDBLOCK 10035
#define WSAEINPROGRESS 10036
#define WSAEALREADY 10037
#define WSAENOTSOCK 10038
#define WSAEDESTADDRREQ 10039
#define WSAEMSGSIZE 10040
#define WSAEPROTOTYPE 10041
#define WSAENOPROTOOPT 10042
#define WSAEPROTONOSUPPORT 10043
#define WSAESOCKTNOSUPPORT 10044
#define WSAEOPNOTSUPP 10045
#define WSAEPFNOSUPPORT 10046
#define WSAEAFNOSUPPORT 10047
#define WSAEADDRINUSE 10048
#define WSAEADDRNOTAVAIL 10049
#define WSAENETDOWN 10050
#define WSAENETUNREACH 10051
#define WSAENETRESET 10052
#define WSAECONNABORTED 10053
#define WSAECONNRESET 10054
#define WSAENOBUFS 10055
#define WSAEISCONN 10056
#define WSAENOTCONN 10057
#define WSAESHUTDOWN 10058
#define WSAETIMEDOUT 10060
#define WSAECONNREFUSED 10061
#define WSAEHOSTDOWN 10064
#define WSAEHOSTUNREACH 10065
#define WSAHOST_NOT_FOUND 11001
#define WSATRY_AGAIN 11002

static int g_wsa_last_error = 0;

/* SYS_SOCKET_OP failure codes (negative Linux errno numbers, as the kernel
 * socket layer returns them) -> Winsock codes, for the ops ws2_32 issues.
 * Each "reachable" row names the kernel source of that value; "defensive"
 * rows are Linux socket errnos with a same-named Winsock code that no
 * SYS_SOCKET_OP path returns today, kept so a future kernel code is not
 * folded into WSAEINVAL. -1 has no row: its one SYS_SOCKET_OP source is a
 * cancelled kSockOpWaitEvents wait, which WSAWaitForMultipleEvents maps
 * itself (any other -1 is unspecific and reports WSAEINVAL). */
typedef struct
{
    unsigned char linux_errno;
    unsigned short wsa;
} WsaErrnoMap;

static const WsaErrnoMap kWsaErrnoMap[] = {
    /* Reachable. */
    {4, WSAEINTR},          /* socket.cpp stream send/recv: loopback pipe wait interrupted (-EINTR) */
    {9, WSAENOTSOCK},       /* syscall.cpp kSockEbadf, sock_iocp.cpp: handle not a live socket of this process */
    {11, WSAEWOULDBLOCK},   /* socket.cpp SocketRecvDgramEx(V6) empty queue; sock_iocp.cpp port ring full */
    {13, WSAEACCES},        /* cap_gate.cpp SyscallGate (no kCapNet) -> error.cpp EACCES; sock_iocp.cpp */
    {14, WSAEFAULT},        /* syscall.cpp SYS_SOCKET_OP CopyFromUser / CopyToUser failure */
    {22, WSAEINVAL},        /* syscall.cpp SYS_SOCKET_OP bad sockaddr / listen / accept / shutdown */
    {23, WSAEMFILE},        /* syscall.cpp kSockOpCreate: SocketAlloc found no free pool slot (-ENFILE) */
    {32, WSAESHUTDOWN},     /* socket.cpp SocketSendStream / SocketSendDgram after shutdown or peer close */
    {39, WSAEDESTADDRREQ},  /* socket.cpp SocketSendDgram with no destination (BSD EDESTADDRREQ number) */
    {88, WSAENOTSOCK},      /* socket.cpp send/recv on the wrong socket type (-ENOTSOCK) */
    {97, WSAEAFNOSUPPORT},  /* syscall.cpp kSockOpCreate: family other than AF_INET / AF_INET6 */
    {98, WSAEADDRINUSE},    /* syscall.cpp kSockOpBind; socket.cpp SocketSendDgram implicit bind */
    {99, WSAEADDRNOTAVAIL}, /* socket.cpp SocketSendDgram: no usable source address */
    {100, WSAENETDOWN},     /* syscall.cpp kSockOpConnect failure; socket.cpp SocketSendDgram no interface */
    {101, WSAENETUNREACH},  /* socket.cpp SocketSendDgram / SocketSendtoV6: no route */
    {107, WSAENOTCONN},     /* socket.cpp SocketSendStream / SocketRecvStream with no connection */
    {110, WSAETIMEDOUT},    /* socket.cpp SocketRecvStream receive timeout */
    /* Defensive. */
    {24, WSAEMFILE},          /* EMFILE */
    {34, WSAEFAULT},          /* ERANGE: only kSockOpGetLease, which ws2_32 does not issue */
    {89, WSAEDESTADDRREQ},    /* EDESTADDRREQ (Linux number) */
    {90, WSAEMSGSIZE},        /* EMSGSIZE */
    {91, WSAEPROTOTYPE},      /* EPROTOTYPE */
    {92, WSAENOPROTOOPT},     /* ENOPROTOOPT */
    {93, WSAEPROTONOSUPPORT}, /* EPROTONOSUPPORT */
    {94, WSAESOCKTNOSUPPORT}, /* ESOCKTNOSUPPORT */
    {95, WSAEOPNOTSUPP},      /* EOPNOTSUPP */
    {96, WSAEPFNOSUPPORT},    /* EPFNOSUPPORT */
    {102, WSAENETRESET},      /* ENETRESET */
    {103, WSAECONNABORTED},   /* ECONNABORTED */
    {104, WSAECONNRESET},     /* ECONNRESET */
    {105, WSAENOBUFS},        /* ENOBUFS */
    {106, WSAEISCONN},        /* EISCONN */
    {108, WSAESHUTDOWN},      /* ESHUTDOWN */
    {111, WSAECONNREFUSED},   /* ECONNREFUSED */
    {112, WSAEHOSTDOWN},      /* EHOSTDOWN */
    {113, WSAEHOSTUNREACH},   /* EHOSTUNREACH */
    {114, WSAEALREADY},       /* EALREADY */
    {115, WSAEINPROGRESS},    /* EINPROGRESS */
};

/* e is the negative kernel result. A code with no row reports WSAEINVAL. */
static int wsa_translate_errno(long long e)
{
    const long long v = -e;
    for (unsigned i = 0; i < sizeof(kWsaErrnoMap) / sizeof(kWsaErrnoMap[0]); ++i)
    {
        if (v == (long long)kWsaErrnoMap[i].linux_errno)
            return (int)kWsaErrnoMap[i].wsa;
    }
    return WSAEINVAL;
}

/* Six-arg syscall trampoline. SYS_SOCKET_OP = 153.
 *   rdi = op
 *   rsi = arg1
 *   rdx = arg2
 *   r10 = arg3
 *   r8  = arg4
 *   r9  = arg5
 * Returns kernel result (negative on errno failure, non-negative otherwise).
 *
 * Operand indices are zero-based starting from the first OUTPUT (%0 = rv),
 * then inputs (%1 = 153, %2 = op, %3 = a1, %4 = a2, %5 = a3, %6 = a4,
 * %7 = a5). The asm body must move %5/%6/%7 (a3/a4/a5) into r10/r8/r9 —
 * NOT %4/%5/%6 (which would put a2/a3/a4 there and lose a5 entirely). */
#ifndef DUETOS_WS2_32_HOST_TEST /* host tests supply a scripted ws2_op */
static long long ws2_op(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    long long rv;
    __asm__ volatile("mov %5, %%r10\n\t"
                     "mov %6, %%r8\n\t"
                     "mov %7, %%r9\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long long)153) /* SYS_SOCKET_OP */, "D"(op), "S"(a1), "d"(a2), "r"(a3), "r"(a4), "r"(a5)
                     : "r10", "r8", "r9", "memory");
    return rv;
}
#endif

/* FD_* network-event bits — shared by the lEvent masks the app passes to
 * WSAEventSelect / WSAAsyncSelect and by the kernel's kSockOpPollEvents
 * readiness bitmask (same encoding on both sides by design). */
#define WS2_FD_READ 0x01L
#define WS2_FD_WRITE 0x02L
#define WS2_FD_ACCEPT 0x08L
#define WS2_FD_CONNECT 0x10L
#define WS2_FD_CLOSE 0x20L

/* Per-socket non-blocking mode, set by ioctlsocket(FIONBIO) and implicitly
 * by WSAAsyncSelect (Win32 contract). The kernel socket layer is always-
 * blocking, so non-blocking semantics are emulated DLL-side: recv / send /
 * accept consult kSockOpPollEvents first and fail fast with WSAEWOULDBLOCK
 * when the matching readiness bit is absent. Socket handles are kernel pool
 * indices (pool cap 256); the mask covers the first 64. */
// GAP: sockets 64 to 255 stay blocking after FIONBIO / WSAAsyncSelect -- widen the mask when a program holds that many.
static unsigned long long g_ws2_nonblock_mask;

static int ws2_is_nonblocking(SOCKET s)
{
    return (s < 64) && (((g_ws2_nonblock_mask >> s) & 1ULL) != 0);
}

static void ws2_set_nonblocking(SOCKET s, int on)
{
    if (s >= 64)
        return;
    if (on)
        g_ws2_nonblock_mask |= (1ULL << s);
    else
        g_ws2_nonblock_mask &= ~(1ULL << s);
}

/* How often closesocket ran per handle (kernel pool cap 256). The kernel gives
 * a closed socket's number to the next one at once, so an overlapped operation
 * compares the count before every kernel call and never goes on there. */
#define WS2_SOCKET_CAP 256u
static unsigned g_ws2_close_count[WS2_SOCKET_CAP];

static unsigned ws2_close_count(SOCKET s)
{
    return s < WS2_SOCKET_CAP ? __atomic_load_n(&g_ws2_close_count[s], __ATOMIC_ACQUIRE) : 0u;
}

// GAP: only WSARecv can stay pending (its worker's queue holds 16); WSASend, WSARecvFrom and a WSARecv that finds the queue full wait in the calling thread -- hand them to the worker when a program posts one on a quiet socket.
/* One send (op 6) or receive (op 7) of an overlapped operation posted when
 * ws2_close_count(s) was `closes`. SO_SNDTIMEO and SO_RCVTIMEO bound blocking
 * calls only, so a kernel timeout (-ETIMEDOUT) means "still pending": ask
 * again, in place, so that operations on one socket keep their order. */
static long long ws2_overlapped_op(long long op, SOCKET s, const void* buf, long long len, const void* addr,
                                   long long cb, unsigned closes)
{
    while (ws2_close_count(s) == closes)
    {
        const long long rv = ws2_op(op, (long long)s, (long long)buf, len, (long long)addr, cb);
        if (rv != -110)
            return rv;
    }
    return -9; /* -EBADF: closed since the operation was posted */
}

/* Defined further down (poll producer + WSAAsyncSelect registry); recv /
 * send / accept / connect above them need these for the non-blocking gate,
 * the re-arm hooks, and the FD_CONNECT completion post. */
static long ws2_poll_events(SOCKET s);
static void ws2_async_rearm(SOCKET s, long bits);
static void ws2_async_notify_connect(SOCKET s, int wsa_err);
static void ws2_drop_socket_state(SOCKET s);

/* winsock2.h WSADATA, x64 member order (the 32-bit order differs). */
typedef struct
{
    USHORT wVersion;
    USHORT wHighVersion;
    USHORT iMaxSockets;
    USHORT iMaxUdpDg;
    char* lpVendorInfo;
    char szDescription[257];
    char szSystemStatus[129];
} WS2_WSADATA64;
_Static_assert(sizeof(WS2_WSADATA64) == 408 && __builtin_offsetof(WS2_WSADATA64, lpVendorInfo) == 8,
               "x64 WSADATA layout");

__declspec(dllexport) INT WSAStartup(USHORT req_ver, void* wsa_data)
{
    /* Touch the optional WSADATA so callers passing a real
     * struct see deterministic bytes. The Win32 contract is
     * "filled with version + system status"; v0 zero-fills the
     * caller-provided WSADATA (wHighVersion = req_ver,
     * wVersion = req_ver, szDescription / szSystemStatus empty). */
    (void)req_ver;
    if (wsa_data != (void*)0)
    {
        unsigned char* p = (unsigned char*)wsa_data;
        for (unsigned i = 0; i < sizeof(WS2_WSADATA64); ++i)
            p[i] = 0;
        p[0] = (unsigned char)(req_ver & 0xFF);
        p[1] = (unsigned char)((req_ver >> 8) & 0xFF);
        p[2] = (unsigned char)(req_ver & 0xFF);
        p[3] = (unsigned char)((req_ver >> 8) & 0xFF);
    }
    g_wsa_last_error = 0;
    return 0; /* success */
}
__declspec(dllexport) INT WSACleanup(void)
{
    return 0;
}
__declspec(dllexport) INT WSAGetLastError(void)
{
    return g_wsa_last_error;
}
__declspec(dllexport) void WSASetLastError(INT err)
{
    g_wsa_last_error = err;
}

__declspec(dllexport) SOCKET socket(INT af, INT type, INT proto)
{
    (void)proto;
    long long rv = ws2_op(1 /* kSockOpCreate */, (long long)af, (long long)type, 0, 0, 0);
    if (rv < 0)
    {
        g_wsa_last_error = wsa_translate_errno(rv);
        return INVALID_SOCKET;
    }
    return (SOCKET)rv;
}
__declspec(dllexport) INT closesocket(SOCKET s)
{
    /* Drop DLL-side per-socket state FIRST — the kernel reuses pool
     * indices, so a stale WSAAsyncSelect / WSAEventSelect registration or
     * non-blocking bit would silently attach to the next socket that lands
     * on this index. */
    ws2_drop_socket_state(s);
    if (s < WS2_SOCKET_CAP)
        (void)__atomic_add_fetch(&g_ws2_close_count[s], 1u, __ATOMIC_RELEASE);
    long long rv = ws2_op(9 /* kSockOpClose */, (long long)s, 0, 0, 0, 0);
    if (rv < 0)
    {
        g_wsa_last_error = wsa_translate_errno(rv);
        return SOCKET_ERROR;
    }
    return 0;
}
__declspec(dllexport) INT bind(SOCKET s, const void* addr, INT cb)
{
    long long rv = ws2_op(2 /* kSockOpBind */, (long long)s, (long long)addr, (long long)cb, 0, 0);
    if (rv < 0)
    {
        g_wsa_last_error = wsa_translate_errno(rv);
        return SOCKET_ERROR;
    }
    return 0;
}
__declspec(dllexport) INT listen(SOCKET s, INT backlog)
{
    long long rv = ws2_op(4 /* kSockOpListen */, (long long)s, (long long)backlog, 0, 0, 0);
    if (rv < 0)
    {
        g_wsa_last_error = wsa_translate_errno(rv);
        return SOCKET_ERROR;
    }
    return 0;
}
__declspec(dllexport) INT connect(SOCKET s, const void* addr, INT cb)
{
    /* The kernel connect is synchronous, so FD_CONNECT completion is known
     * right here — kSockOpPollEvents has no FD_CONNECT producer, so the
     * async-select notification for it is posted from this hook instead
     * (error code in the high word per WSAMAKESELECTREPLY). */
    long long rv = ws2_op(3 /* kSockOpConnect */, (long long)s, (long long)addr, (long long)cb, 0, 0);
    if (rv < 0)
    {
        g_wsa_last_error = wsa_translate_errno(rv);
        ws2_async_notify_connect(s, g_wsa_last_error);
        return SOCKET_ERROR;
    }
    ws2_async_notify_connect(s, 0);
    return 0;
}
__declspec(dllexport) SOCKET accept(SOCKET s, void* addr, INT* cb)
{
    /* Calling accept re-enables FD_ACCEPT for an async-selected listener
     * (Winsock re-arm contract). Non-blocking gate: fail fast when no
     * pending connection instead of blocking in the kernel.
     * kSockOpPollEvents probes both loopback listeners and wire-TCP
     * listener backlogs via tcp::BacklogCount. */
    ws2_async_rearm(s, WS2_FD_ACCEPT);
    if (ws2_is_nonblocking(s) && (ws2_poll_events(s) & WS2_FD_ACCEPT) == 0)
    {
        g_wsa_last_error = WSAEWOULDBLOCK;
        return INVALID_SOCKET;
    }
    long long rv = ws2_op(5 /* kSockOpAccept */, (long long)s, (long long)addr, (long long)cb, 0, 0);
    if (rv < 0)
    {
        g_wsa_last_error = wsa_translate_errno(rv);
        return INVALID_SOCKET;
    }
    return (SOCKET)rv;
}
/* Shared non-blocking gate for send / sendto. A non-blocking socket whose
 * poll mask is non-zero but lacks FD_WRITE (loopback pipe full) fails fast
 * with WSAEWOULDBLOCK; per the Winsock contract that is ALSO the moment
 * FD_WRITE re-arms for an async-selected socket (the buffer-space-available
 * notification only re-fires after a send has failed with WSAEWOULDBLOCK).
 * poll == 0 (unbound / unconnected) falls through so the kernel reports the
 * real errno (WSAENOTCONN et al.) instead of a bogus would-block. */
static int ws2_send_would_block(SOCKET s)
{
    if (!ws2_is_nonblocking(s))
        return 0;
    const long ev = ws2_poll_events(s);
    if (ev == 0 || (ev & (WS2_FD_WRITE | WS2_FD_CLOSE)) != 0)
        return 0;
    ws2_async_rearm(s, WS2_FD_WRITE);
    g_wsa_last_error = WSAEWOULDBLOCK;
    return 1;
}

/* Body of every send; `overlapped` says that SO_SNDTIMEO does not apply. */
static INT ws2_send_to(SOCKET s, const void* buf, INT len, const void* addr, INT cb, int overlapped)
{
    if (ws2_send_would_block(s))
        return SOCKET_ERROR;
    const long long rv = overlapped ? ws2_overlapped_op(6 /* kSockOpSendto */, s, buf, (long long)len, addr,
                                                        (long long)cb, ws2_close_count(s))
                                    : ws2_op(6 /* kSockOpSendto */, (long long)s, (long long)buf, (long long)len,
                                             (long long)addr, (long long)cb);
    if (rv < 0)
    {
        g_wsa_last_error = wsa_translate_errno(rv);
        return SOCKET_ERROR;
    }
    return (INT)rv;
}
__declspec(dllexport) INT send(SOCKET s, const void* buf, INT len, INT flags)
{
    (void)flags;
    return ws2_send_to(s, buf, len, (const void*)0, 0, 0);
}
/* Shared non-blocking gate for recv / recvfrom. Calling either re-enables
 * FD_READ for an async-selected socket (Winsock re-arm contract: the next
 * FD_READ posts only after the app has recv'd — so a drain loop sees one
 * message per state transition, not a flood). The gate fails fast with
 * WSAEWOULDBLOCK when neither data (FD_READ) nor EOF (FD_CLOSE, which a
 * recv must observe as 0) is pending; poll == 0 (unconnected) falls through
 * so the kernel reports the real errno. kSockOpPollEvents probes loopback
 * pipes, UDP rings, and wire-TCP RX queues (`tcp::RecvPendingBytes` /
 * `tcp::PeerClosed`). */
static int ws2_recv_would_block(SOCKET s)
{
    ws2_async_rearm(s, WS2_FD_READ);
    if (!ws2_is_nonblocking(s))
        return 0;
    const long ev = ws2_poll_events(s);
    if (ev == 0 || (ev & (WS2_FD_READ | WS2_FD_CLOSE)) != 0)
        return 0;
    g_wsa_last_error = WSAEWOULDBLOCK;
    return 1;
}

/* Body of every receive; `overlapped` says that SO_RCVTIMEO does not apply. */
static INT ws2_recv_from(SOCKET s, void* buf, INT len, void* addr, INT* cb, int overlapped)
{
    if (ws2_recv_would_block(s))
        return SOCKET_ERROR;
    const long long rv = overlapped ? ws2_overlapped_op(7 /* kSockOpRecvfrom */, s, buf, (long long)len, addr,
                                                        (long long)cb, ws2_close_count(s))
                                    : ws2_op(7 /* kSockOpRecvfrom */, (long long)s, (long long)buf, (long long)len,
                                             (long long)addr, (long long)cb);
    if (rv < 0)
    {
        g_wsa_last_error = wsa_translate_errno(rv);
        return SOCKET_ERROR;
    }
    return (INT)rv;
}

__declspec(dllexport) INT recv(SOCKET s, void* buf, INT len, INT flags)
{
    (void)flags;
    return ws2_recv_from(s, buf, len, (void*)0, (INT*)0, 0);
}
__declspec(dllexport) INT sendto(SOCKET s, const void* buf, INT len, INT flags, const void* addr, INT cb)
{
    (void)flags;
    return ws2_send_to(s, buf, len, addr, cb, 0);
}
__declspec(dllexport) INT recvfrom(SOCKET s, void* buf, INT len, INT flags, void* addr, INT* cb)
{
    (void)flags;
    return ws2_recv_from(s, buf, len, addr, cb, 0);
}
__declspec(dllexport) INT shutdown(SOCKET s, INT how)
{
    long long rv = ws2_op(8 /* kSockOpShutdown */, (long long)s, (long long)how, 0, 0, 0);
    if (rv < 0)
    {
        g_wsa_last_error = wsa_translate_errno(rv);
        return SOCKET_ERROR;
    }
    return 0;
}
/* Options the kernel maps (kSockOpSetOpt / kSockOpGetOpt, Winsock numbering): SO_KEEPALIVE, SO_REUSEADDR,
 * SO_SNDTIMEO and SO_RCVTIMEO (DWORD milliseconds, 0 = none) at SOL_SOCKET and TCP_NODELAY at IPPROTO_TCP.
 * Anything else is accepted and ignored.
 * GAP: SO_LINGER, SO_RCVBUF, SO_SNDBUF, SIO_KEEPALIVE_VALS and the rest are ignored. */
static int ws2_opt_is_mapped(INT lvl, INT opt)
{
    if (lvl == (INT)0xFFFF)
        return opt == 0x0008 || opt == 0x0004 || opt == 0x1005 || opt == 0x1006;
    if (lvl == 6)
        return opt == 0x0001;
    return 0;
}
__declspec(dllexport) INT setsockopt(SOCKET s, INT lvl, INT opt, const void* v, INT vl)
{
    if (!ws2_opt_is_mapped(lvl, opt))
        return 0;
    if (v == 0 || vl < 1)
    {
        g_wsa_last_error = WSAEFAULT;
        return SOCKET_ERROR;
    }
    /* Winsock passes BOOL (4 bytes) but some callers pass a single BOOLEAN byte. */
    INT val = (vl >= (INT)sizeof(INT)) ? *(const INT*)v : (INT)(*(const unsigned char*)v);
    long long rv = ws2_op(19 /* kSockOpSetOpt */, (long long)s, (long long)lvl, (long long)opt, (long long)val, 0);
    if (rv < 0)
    {
        g_wsa_last_error = wsa_translate_errno(rv);
        return SOCKET_ERROR;
    }
    return 0;
}
__declspec(dllexport) INT getsockopt(SOCKET s, INT lvl, INT opt, void* v, INT* vl)
{
    if (!ws2_opt_is_mapped(lvl, opt))
    {
        if (vl)
            *vl = 0;
        return 0;
    }
    if (v == 0 || vl == 0 || *vl < (INT)sizeof(INT))
    {
        g_wsa_last_error = WSAEFAULT;
        return SOCKET_ERROR;
    }
    long long rv = ws2_op(20 /* kSockOpGetOpt */, (long long)s, (long long)lvl, (long long)opt, 0, 0);
    if (rv < 0)
    {
        g_wsa_last_error = wsa_translate_errno(rv);
        return SOCKET_ERROR;
    }
    *(INT*)v = (INT)rv;
    *vl = (INT)sizeof(INT);
    return 0;
}
/* select: readiness multiplex over kSockOpPollEvents (the same producer
 * WSAPoll uses), with a 10 ms sleep cadence up to the timeout.
 *
 * fd_set (x64 mingw/MSVC layout): { u_int fd_count; <4 pad>; SOCKET
 * fd_array[64]; } - fd_array at offset 8, 8-byte stride (the layout
 * __WSAFDIsSet walks). timeval is { long tv_sec; long tv_usec; } with a
 * 32-bit Windows long. A NULL timeval blocks until something is ready.
 *
 * Readable = FD_READ | FD_ACCEPT | FD_CLOSE (a closed peer makes recv
 * return 0 immediately). Writable = FD_WRITE | FD_CONNECT. There is no
 * out-of-band data path, so the exceptfds set always comes back empty.
 * On return each set holds only the ready sockets; the return value is
 * their total, 0 on timeout. All three sets empty is WSAEINVAL. */
#define WS2_FDSET_MAX 64

static unsigned int ws2_fdset_count(const void* set)
{
    if (set == (const void*)0)
        return 0;
    unsigned int n = *(const unsigned int*)set;
    return n > WS2_FDSET_MAX ? WS2_FDSET_MAX : n;
}

/* Keep only the sockets whose bit is set in `ready_mask` per `probe`;
 * returns how many were kept. `probe` holds one poll-events mask per
 * original entry (index-aligned). */
static INT ws2_fdset_filter(void* set, const long* probe, long want_mask)
{
    if (set == (void*)0)
        return 0;
    const unsigned int n = ws2_fdset_count(set);
    unsigned long long* arr = (unsigned long long*)((unsigned char*)set + 8);
    unsigned int kept = 0;
    for (unsigned int i = 0; i < n; ++i)
    {
        if ((probe[i] & want_mask) != 0)
            arr[kept++] = arr[i];
    }
    *(unsigned int*)set = kept;
    return (INT)kept;
}

__declspec(dllexport) INT select(INT nfds, void* rfd, void* wfd, void* efd, const void* tv)
{
    (void)nfds; /* Winsock ignores it */
    const unsigned int nr = ws2_fdset_count(rfd);
    const unsigned int nw = ws2_fdset_count(wfd);
    if (nr + nw + ws2_fdset_count(efd) == 0)
    {
        g_wsa_last_error = WSAEINVAL;
        return SOCKET_ERROR;
    }
    long long timeout_ms = -1; /* infinite */
    if (tv != (const void*)0)
    {
        const long sec = *(const long*)tv;
        const long usec = *((const long*)tv + 1);
        timeout_ms = (long long)sec * 1000LL + (long long)(usec + 999) / 1000LL;
        if (timeout_ms < 0)
            timeout_ms = 0;
    }

    const long kReadMask = WS2_FD_READ | WS2_FD_ACCEPT | WS2_FD_CLOSE;
    const long kWriteMask = WS2_FD_WRITE | WS2_FD_CONNECT;
    long rprobe[WS2_FDSET_MAX];
    long wprobe[WS2_FDSET_MAX];
    long long elapsed_ms = 0;
    for (;;)
    {
        INT ready = 0;
        const unsigned long long* ra = rfd ? (const unsigned long long*)((const unsigned char*)rfd + 8) : 0;
        const unsigned long long* wa = wfd ? (const unsigned long long*)((const unsigned char*)wfd + 8) : 0;
        for (unsigned int i = 0; i < nr; ++i)
        {
            rprobe[i] = ws2_poll_events((SOCKET)ra[i]);
            if (rprobe[i] & kReadMask)
                ++ready;
        }
        for (unsigned int i = 0; i < nw; ++i)
        {
            wprobe[i] = ws2_poll_events((SOCKET)wa[i]);
            if (wprobe[i] & kWriteMask)
                ++ready;
        }
        if (ready > 0 || (timeout_ms >= 0 && elapsed_ms >= timeout_ms))
        {
            INT total = ws2_fdset_filter(rfd, rprobe, kReadMask) + ws2_fdset_filter(wfd, wprobe, kWriteMask);
            if (efd != (void*)0)
                *(unsigned int*)efd = 0;
            return total;
        }
        long long step = 10LL;
        if (timeout_ms >= 0 && timeout_ms - elapsed_ms < step)
            step = timeout_ms - elapsed_ms;
        long long rv;
        __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)19 /* SYS_SLEEP_MS */), "D"(step) : "memory");
        (void)rv;
        elapsed_ms += step;
    }
}

/* Backing function for the FD_ISSET macro. winsock2.h lays out fd_set as
 * { u_int fd_count; SOCKET fd_array[FD_SETSIZE]; } where SOCKET is UINT_PTR
 * (8 bytes on x64), so fd_array starts at offset 8. */
typedef struct
{
    unsigned int fd_count;
    unsigned long long fd_array[WS2_FDSET_MAX];
} WS2_FD_SET64;
_Static_assert(__builtin_offsetof(WS2_FD_SET64, fd_array) == 8 && sizeof(WS2_FD_SET64) == 520, "x64 fd_set layout");

__declspec(dllexport) INT __WSAFDIsSet(unsigned long long s, void* set)
{
    const unsigned int count = ws2_fdset_count(set);
    const WS2_FD_SET64* fds = (const WS2_FD_SET64*)set;
    for (unsigned int i = 0; i < count; ++i)
    {
        if (fds->fd_array[i] == s)
            return 1;
    }
    return 0;
}
__declspec(dllexport) USHORT htons(USHORT v)
{
    return (USHORT)((v << 8) | (v >> 8));
}
__declspec(dllexport) USHORT ntohs(USHORT v)
{
    return htons(v);
}
__declspec(dllexport) DWORD htonl(DWORD v)
{
    return ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) | ((v & 0xFF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
}
__declspec(dllexport) DWORD ntohl(DWORD v)
{
    return htonl(v);
}

/* Strict dotted quad. Stores the four bytes in network order and returns 1.
 * 255.255.255.255 is a valid address here even though inet_addr's return
 * value cannot tell it apart from INADDR_NONE.
 * GAP: the classful "a", "a.b", "a.b.c" and octal / hex part forms inet_addr
 * also accepts are refused - add when a PE is seen passing one. */
static int ws2_parse_ipv4(const char* s, unsigned char out[4])
{
    int idx = 0;
    int saw_digit = 0;
    DWORD acc = 0;
    for (const char* p = s;; ++p)
    {
        if (*p >= '0' && *p <= '9')
        {
            saw_digit = 1;
            acc = acc * 10u + (DWORD)(*p - '0');
            if (acc > 255u)
                return 0;
        }
        else if (*p == '.' || *p == 0)
        {
            if (!saw_digit || idx >= 4)
                return 0;
            out[idx++] = (unsigned char)acc;
            acc = 0;
            saw_digit = 0;
            if (*p == 0)
                break;
        }
        else
        {
            return 0;
        }
    }
    return idx == 4;
}

/* The in_addr DWORD whose in-memory bytes are `b` (network order). */
static DWORD ws2_pack_ipv4(const unsigned char b[4])
{
    return (DWORD)b[0] | ((DWORD)b[1] << 8) | ((DWORD)b[2] << 16) | ((DWORD)b[3] << 24);
}

__declspec(dllexport) DWORD inet_addr(const char* s)
{
    unsigned char b[4];
    if (!s || !ws2_parse_ipv4(s, b))
        return 0xFFFFFFFFu; /* INADDR_NONE */
    return ws2_pack_ipv4(b);
}

__declspec(dllexport) const char* inet_ntoa(DWORD addr)
{
    static char buf[16];
    unsigned int b0 = (addr >> 0) & 0xFFu;
    unsigned int b1 = (addr >> 8) & 0xFFu;
    unsigned int b2 = (addr >> 16) & 0xFFu;
    unsigned int b3 = (addr >> 24) & 0xFFu;
    int pos = 0;
    unsigned int parts[4] = {b0, b1, b2, b3};
    for (int i = 0; i < 4; ++i)
    {
        unsigned int v = parts[i];
        char tmp[4];
        int n = 0;
        if (v == 0)
            tmp[n++] = '0';
        else
            while (v)
            {
                tmp[n++] = (char)('0' + (v % 10u));
                v /= 10u;
            }
        for (int j = n - 1; j >= 0; --j)
            buf[pos++] = tmp[j];
        if (i < 3)
            buf[pos++] = '.';
    }
    buf[pos] = 0;
    return buf;
}

__declspec(dllexport) INT inet_pton(INT af, const char* src, void* dst)
{
    /* GAP: AF_INET6 text parsing - needs an IPv6 parser; reported as an
     * unsupported family until then. */
    if (af != 2 /* AF_INET */)
    {
        g_wsa_last_error = WSAEAFNOSUPPORT;
        return -1;
    }
    if (!src || !dst)
    {
        g_wsa_last_error = WSAEFAULT;
        return -1;
    }
    unsigned char b[4];
    if (!ws2_parse_ipv4(src, b))
        return 0;
    unsigned char* d = (unsigned char*)dst;
    for (int i = 0; i < 4; ++i)
        d[i] = b[i];
    return 1;
}

__declspec(dllexport) const char* inet_ntop(INT af, const void* src, char* dst, INT size)
{
    if (af != 2 || !src || !dst || size < 16)
        return (const char*)0;
    const unsigned char* s = (const unsigned char*)src;
    DWORD packed = (DWORD)s[0] | ((DWORD)s[1] << 8) | ((DWORD)s[2] << 16) | ((DWORD)s[3] << 24);
    const char* str = inet_ntoa(packed);
    int i = 0;
    for (; str[i] && i < size - 1; ++i)
        dst[i] = str[i];
    dst[i] = 0;
    return dst;
}

/* kSockOpResolveA failure: no answer (-ETIMEDOUT) and a busy or failing
 * resolver (-EAGAIN) say nothing about the name. */
static int ws2_resolve_error(long long rv)
{
    return (rv == -11 || rv == -110) ? WSATRY_AGAIN : WSAHOST_NOT_FOUND;
}

/* Static hostent storage. Single-threaded callers only — matches the
 * Win32 documented behaviour ("the buffer is allocated by Windows and
 * the calling thread must copy any data it wants to keep before the
 * next call"). */
static unsigned long g_gethostbyname_addr_be;
static char* g_gethostbyname_addr_list[2];
static struct
{
    char* h_name;
    char** h_aliases;
    short h_addrtype;
    short h_length;
    char** h_addr_list;
} g_gethostbyname_hostent;
static char g_gethostbyname_name[256];

__declspec(dllexport) void* gethostbyname(const char* n)
{
    if (n == (const char*)0)
        return (void*)0;
    /* Copy hostname locally so the kernel sees a stable buffer. */
    int i = 0;
    for (; i < (int)sizeof(g_gethostbyname_name) - 1 && n[i] != '\0'; ++i)
        g_gethostbyname_name[i] = n[i];
    g_gethostbyname_name[i] = '\0';

    long long rv =
        ws2_op(12 /* kSockOpResolveA */, (long long)g_gethostbyname_name, (long long)&g_gethostbyname_addr_be, 0, 0, 0);
    if (rv < 0)
    {
        g_wsa_last_error = ws2_resolve_error(rv);
        return (void*)0;
    }
    g_gethostbyname_addr_list[0] = (char*)&g_gethostbyname_addr_be;
    g_gethostbyname_addr_list[1] = (char*)0;
    g_gethostbyname_hostent.h_name = g_gethostbyname_name;
    g_gethostbyname_hostent.h_aliases = (char**)0;
    g_gethostbyname_hostent.h_addrtype = 2 /* AF_INET */;
    g_gethostbyname_hostent.h_length = 4;
    g_gethostbyname_hostent.h_addr_list = g_gethostbyname_addr_list;
    return &g_gethostbyname_hostent;
}
__declspec(dllexport) INT gethostname(char* buf, INT len)
{
    static const char kHost[] = "duetos";
    if (!buf || len <= 0)
        return -1;
    int i = 0;
    for (; kHost[i] && i + 1 < len; ++i)
        buf[i] = kHost[i];
    buf[i] = 0;
    return 0;
}

/* DNS cache + getaddrinfo / freeaddrinfo.
 *
 * gethostbyname above hits the kernel resolver through
 * `ws2_op(kSockOpResolveA)` on every call — fine for one-off
 * lookups, but a workload that repeatedly resolves the same
 * hostname (HTTP keep-alive, DNS-heavy crawler) burns wire-
 * time on every call. A 16-entry process-local cache absorbs
 * the hot lookups; on miss we fall through to the kernel and
 * insert at the freshest slot (an LRU eviction strategy).
 *
 * getaddrinfo: builds an addrinfo + sockaddr_in pair on the heap
 * (per Win32 contract — caller must call freeaddrinfo). Resolves
 * IP literals locally via inet_addr; resolves hostnames through
 * the cache + kernel fallback.
 *
 * Out of scope:
 *   - IPv6 (AF_INET6 / sockaddr_in6 — no resolver path yet).
 *   - Multiple result records per hostname (kSockOpResolveA
 *     returns a single A record).
 *   - Service-name resolution (the `service` parameter is parsed
 *     as a numeric port; symbolic names like "http" return
 *     WSANO_DATA — which a future getservbyname could fill).
 */
#define WS2_DNS_CACHE_SIZE 64
typedef struct
{
    char name[256];
    unsigned long addr_be;
    unsigned long long inserted_tick;
    int valid;
} WS2_DNS_CACHE_ENTRY;
static WS2_DNS_CACHE_ENTRY g_ws2_dns_cache[WS2_DNS_CACHE_SIZE];
static unsigned long long g_ws2_dns_cache_tick;

static int ws2_dns_cache_lookup(const char* name, unsigned long* out_be)
{
    if (name == (const char*)0)
        return 0;
    for (int i = 0; i < WS2_DNS_CACHE_SIZE; ++i)
    {
        if (!g_ws2_dns_cache[i].valid)
            continue;
        int j = 0;
        for (; j < 256 && g_ws2_dns_cache[i].name[j] != '\0' && name[j] != '\0'; ++j)
        {
            if (g_ws2_dns_cache[i].name[j] != name[j])
                break;
        }
        if (j < 256 && g_ws2_dns_cache[i].name[j] == '\0' && name[j] == '\0')
        {
            *out_be = g_ws2_dns_cache[i].addr_be;
            g_ws2_dns_cache[i].inserted_tick = ++g_ws2_dns_cache_tick;
            return 1;
        }
    }
    return 0;
}

static void ws2_dns_cache_insert(const char* name, unsigned long addr_be)
{
    /* LRU eviction: pick the empty slot first, otherwise the slot
     * with the lowest `inserted_tick`. */
    int victim = 0;
    unsigned long long lowest = (unsigned long long)-1;
    for (int i = 0; i < WS2_DNS_CACHE_SIZE; ++i)
    {
        if (!g_ws2_dns_cache[i].valid)
        {
            victim = i;
            lowest = 0;
            break;
        }
        if (g_ws2_dns_cache[i].inserted_tick < lowest)
        {
            lowest = g_ws2_dns_cache[i].inserted_tick;
            victim = i;
        }
    }
    int j = 0;
    for (; j < 255 && name[j] != '\0'; ++j)
        g_ws2_dns_cache[victim].name[j] = name[j];
    g_ws2_dns_cache[victim].name[j] = '\0';
    g_ws2_dns_cache[victim].addr_be = addr_be;
    g_ws2_dns_cache[victim].inserted_tick = ++g_ws2_dns_cache_tick;
    g_ws2_dns_cache[victim].valid = 1;
}

/* addrinfo layout (Win32 struct addrinfoA / addrinfo). The fields
 * we care about: ai_flags, ai_family, ai_socktype, ai_protocol,
 * ai_addrlen, ai_canonname, ai_addr, ai_next. */
typedef struct ws2_addrinfo
{
    INT ai_flags;
    INT ai_family;
    INT ai_socktype;
    INT ai_protocol;
    USIZE_T ai_addrlen;
    char* ai_canonname;
    void* ai_addr;
    struct ws2_addrinfo* ai_next;
} WS2_ADDRINFO;

typedef struct
{
    SHORT sin_family;
    USHORT sin_port;
    DWORD sin_addr; /* not `long`: 4 bytes on every host that builds this TU */
    char sin_zero[8];
} WS2_SOCKADDR_IN;
_Static_assert(sizeof(WS2_SOCKADDR_IN) == 16 && __builtin_offsetof(WS2_SOCKADDR_IN, sin_addr) == 4,
               "sockaddr_in layout");

/* HeapAlloc-style allocation through SYS_HEAP_ALLOC (11). The
 * matching free goes through SYS_HEAP_FREE (12) in freeaddrinfo. */
#ifndef DUETOS_WS2_32_HOST_HEAP /* host tests supply ws2_alloc / ws2_free */
static void* ws2_alloc(unsigned long bytes)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)bytes)
                     : "memory");
    return (void*)rv;
}

static void ws2_free(void* p)
{
    if (p == (void*)0)
        return;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)12) /* SYS_HEAP_FREE */, "D"((long long)p)
                     : "memory");
}
#endif

/* SYS_SLEEP_MS (19): suspend the calling thread for `ms`
 * milliseconds. ms == 0 yields the time slice. */
static void ws2_sleep_ms(unsigned long ms)
{
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)19) /* SYS_SLEEP_MS */, "D"((long long)ms)
                     : "memory");
}

/* SYS_EVENT_SET (31) / SYS_EVENT_WAIT (33): poke Win32 event
 * handles from the freestanding ws2_32 without dragging in a
 * kernel32 import. The handle values are the same opaque cookies
 * kernel32 returns; the syscall validates them against the
 * process's win32 handle table. */
#ifndef DUETOS_WS2_32_HOST_EVENTS /* host tests supply ws2_event_set / ws2_event_wait */
static void ws2_event_set(void* handle)
{
    if (handle == (void*)0)
        return;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)31) /* SYS_EVENT_SET */, "D"((long long)handle)
                     : "memory");
}

static long long ws2_event_wait(void* handle, unsigned long timeout_ms)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)33) /* SYS_EVENT_WAIT */, "D"((long long)handle), "S"((long long)timeout_ms)
                     : "memory");
    return rv;
}
#endif

/* Query the kernel's FD_* readiness bitmask for a socket. Issues
 * SYS_SOCKET_OP with op=kSockOpPollEvents=14, rsi=sock_idx. */
static long ws2_poll_events(SOCKET s)
{
    const long long rv = ws2_op(14LL, (long long)s, 0, 0, 0, 0);
    if (rv < 0)
        return 0;
    return (long)(unsigned long)rv;
}

/* Parse `service` as a decimal port number. Returns 0 if NULL or
 * empty; -1 on parse failure (caller treats as 0 — Win32's
 * getaddrinfo doesn't reject numeric-parse errors when AI_NUMERICSERV
 * isn't set). */
static int ws2_parse_port(const char* svc)
{
    if (svc == (const char*)0 || svc[0] == '\0')
        return 0;
    int port = 0;
    int i = 0;
    for (; svc[i] != '\0'; ++i)
    {
        if (svc[i] < '0' || svc[i] > '9')
            return -1;
        port = port * 10 + (svc[i] - '0');
        if (port > 65535)
            return -1;
    }
    return port;
}

/* ASCII case-insensitive equality; hostnames compare without case. */
static int ws2_name_is(const char* name, const char* lower)
{
    for (;; ++name, ++lower)
    {
        char c = *name;
        if (c >= 'A' && c <= 'Z')
            c = (char)(c - 'A' + 'a');
        if (c != *lower)
            return 0;
        if (c == '\0')
            return 1;
    }
}

__declspec(dllexport) INT getaddrinfo(const char* node, const char* service, const void* hints, void** result)
{
    (void)hints; /* AF_INET assumed; AF_INET6 is GAP. */
    if (result == (void**)0)
        return WSAEFAULT;
    *result = (void*)0;
    if (node == (const char*)0)
    {
        g_wsa_last_error = WSAEINVAL;
        return WSAEINVAL;
    }

    /* Resolve the hostname. IP literals are parsed here; "localhost" and
     * "localhost.localdomain" (only those two names) map to 127.0.0.1 so no
     * DNS server is needed; everything else hits the cache then the kernel. */
    unsigned long addr_be = 0;
    unsigned char literal[4];
    if (ws2_parse_ipv4(node, literal))
    {
        addr_be = ws2_pack_ipv4(literal);
    }
    else if (ws2_name_is(node, "localhost") || ws2_name_is(node, "localhost.localdomain"))
    {
        addr_be = 0x0100007Fu; /* 127.0.0.1 in network byte order */
    }
    else if (!ws2_dns_cache_lookup(node, &addr_be))
    {
        /* Cache miss - ask the kernel resolver, then cache the result. */
        unsigned long resolved_be = 0;
        char name_copy[256];
        int j = 0;
        for (; j < (int)sizeof(name_copy) - 1 && node[j] != '\0'; ++j)
            name_copy[j] = node[j];
        name_copy[j] = '\0';
        long long rv = ws2_op(12 /* kSockOpResolveA */, (long long)name_copy, (long long)&resolved_be, 0, 0, 0);
        if (rv < 0)
        {
            g_wsa_last_error = ws2_resolve_error(rv);
            return g_wsa_last_error;
        }
        addr_be = resolved_be;
        ws2_dns_cache_insert(node, addr_be);
    }

    int port = ws2_parse_port(service);
    if (port < 0)
        port = 0;

    /* Allocate addrinfo + sockaddr_in as a single block so
     * freeaddrinfo can release with one ws2_free. */
    void* block = ws2_alloc(sizeof(WS2_ADDRINFO) + sizeof(WS2_SOCKADDR_IN));
    if (block == (void*)0)
    {
        g_wsa_last_error = 8 /* WSA_NOT_ENOUGH_MEMORY */;
        return 8;
    }
    WS2_ADDRINFO* ai = (WS2_ADDRINFO*)block;
    WS2_SOCKADDR_IN* sa = (WS2_SOCKADDR_IN*)((unsigned char*)block + sizeof(WS2_ADDRINFO));
    ai->ai_flags = 0;
    ai->ai_family = 2 /* AF_INET */;
    ai->ai_socktype = 1 /* SOCK_STREAM */;
    ai->ai_protocol = 6 /* IPPROTO_TCP */;
    ai->ai_addrlen = sizeof(WS2_SOCKADDR_IN);
    ai->ai_canonname = (char*)0;
    ai->ai_addr = sa;
    ai->ai_next = (WS2_ADDRINFO*)0;
    sa->sin_family = 2;
    sa->sin_port = (USHORT)((port & 0xFF) << 8 | ((port >> 8) & 0xFF));
    sa->sin_addr = (DWORD)addr_be;
    for (int z = 0; z < 8; ++z)
        sa->sin_zero[z] = 0;
    *result = ai;
    return 0;
}
__declspec(dllexport) void freeaddrinfo(void* r)
{
    /* Single-block allocation in getaddrinfo — one free. If a
     * caller chains addrinfo records (we don't yet), the caller's
     * own walker would have to undo that chain manually. Today
     * getaddrinfo only ever returns a single record. */
    ws2_free(r);
}

__declspec(dllexport) unsigned long long htonll(unsigned long long v)
{
    return ((v & 0xFFULL) << 56) | ((v & 0xFF00ULL) << 40) | ((v & 0xFF0000ULL) << 24) | ((v & 0xFF000000ULL) << 8) |
           ((v & 0xFF00000000ULL) >> 8) | ((v & 0xFF0000000000ULL) >> 24) | ((v & 0xFF000000000000ULL) >> 40) |
           ((v & 0xFF00000000000000ULL) >> 56);
}
__declspec(dllexport) unsigned long long ntohll(unsigned long long v)
{
    return htonll(v);
}

__declspec(dllexport) INT WSAEnumProtocolsA(INT* lpiProtocols, void* lpProtocolBuffer, DWORD* lpdwBufferLength)
{
    (void)lpiProtocols;
    (void)lpProtocolBuffer;
    if (lpdwBufferLength)
        *lpdwBufferLength = 0;
    return -1;
}

__declspec(dllexport) INT WSAEnumProtocolsW(INT* lpiProtocols, void* lpProtocolBuffer, DWORD* lpdwBufferLength)
{
    return WSAEnumProtocolsA(lpiProtocols, lpProtocolBuffer, lpdwBufferLength);
}

__declspec(dllexport) INT getnameinfo(const void* addr, INT addrlen, char* host, DWORD hostlen, char* serv,
                                      DWORD servlen, INT flags)
{
    (void)addr;
    (void)addrlen;
    (void)flags;
    if (host && hostlen > 0)
        host[0] = 0;
    if (serv && servlen > 0)
        serv[0] = 0;
    return WSAENETDOWN;
}

__declspec(dllexport) INT WSAIoctl(SOCKET s, DWORD ioctl, void* in_buf, DWORD in_size, void* out_buf, DWORD out_size,
                                   DWORD* bytes_returned, void* overlapped, void* completion)
{
    (void)s;
    (void)ioctl;
    (void)in_buf;
    (void)in_size;
    (void)out_buf;
    (void)out_size;
    (void)overlapped;
    (void)completion;
    if (bytes_returned)
        *bytes_returned = 0;
    return SOCKET_ERROR;
}

/* ioctlsocket — the Win32 socket I/O-control surface. v0 honours
 * the two control codes every well-behaved client sends at
 * connect time:
 *   FIONBIO   — toggle non-blocking mode. Tracked in the per-socket
 *               g_ws2_nonblock_mask; recv / send / accept emulate
 *               the non-blocking contract DLL-side by consulting
 *               kSockOpPollEvents and failing fast with
 *               WSAEWOULDBLOCK (the kernel socket layer itself is
 *               always-blocking). The return value of 0 (= NO_ERROR)
 *               is what every caller checks; setting *argp on the
 *               way back is a Win32 quirk we don't need.
 *   FIONREAD  — number of bytes ready to read on a socket. v0
 *               returns 0 cleanly because we don't queue ahead
 *               of recv() in the kernel.
 *   SIOCATMARK — out-of-band data marker. v0 has no OOB tier;
 *               return 0 (no OOB data).
 * Anything else returns NO_ERROR with no side effect — preferable
 * to SOCKET_ERROR for callers probing unknown control codes. */
#define DUETOS_FIONBIO 0x8004667EUL
#define DUETOS_FIONREAD 0x4004667FUL
#define DUETOS_SIOCATMARK 0x40047307UL

__declspec(dllexport) INT ioctlsocket(SOCKET s, long cmd, DWORD* argp)
{
    switch ((unsigned long)cmd)
    {
    case DUETOS_FIONBIO:
        /* argp points at a non-zero "set non-blocking" flag or a
         * zero "clear non-blocking" flag. */
        if (argp == (DWORD*)0)
        {
            g_wsa_last_error = WSAEFAULT;
            return SOCKET_ERROR;
        }
        ws2_set_nonblocking(s, *argp != 0);
        return 0;
    case DUETOS_FIONREAD:
    case DUETOS_SIOCATMARK:
        if (argp != (DWORD*)0)
            *argp = 0;
        return 0;
    default:
        /* Unknown control code — succeed silently rather than
         * returning SOCKET_ERROR; callers probe for control-code
         * support and bail on anything other than NO_ERROR. */
        return 0;
    }
}

__declspec(dllexport) INT getsockname(SOCKET s, void* addr, INT* cb)
{
    long long rv = ws2_op(10 /* kSockOpGetSock */, (long long)s, (long long)addr, (long long)cb, 0, 0);
    if (rv < 0)
    {
        g_wsa_last_error = wsa_translate_errno(rv);
        return SOCKET_ERROR;
    }
    return 0;
}

__declspec(dllexport) INT getpeername(SOCKET s, void* addr, INT* cb)
{
    long long rv = ws2_op(11 /* kSockOpGetPeer */, (long long)s, (long long)addr, (long long)cb, 0, 0);
    if (rv < 0)
    {
        g_wsa_last_error = wsa_translate_errno(rv);
        return SOCKET_ERROR;
    }
    return 0;
}

/* WSA event objects — backed by real kernel `KEvent` handles via
 * SYS_EVENT_CREATE (30, manual-reset, initially unsignaled), SYS_EVENT_SET
 * (31), SYS_EVENT_RESET (32), and SYS_FILE_CLOSE (22). */
typedef void* WSAEVENT_t;

static void ws2_event_reset(void* handle)
{
    if (handle == (void*)0)
        return;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)32) /* SYS_EVENT_RESET */, "D"((long long)handle)
                     : "memory");
}

static long long ws2_event_create_kernel(int manual_reset, int initial_state)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)30) /* SYS_EVENT_CREATE */, "D"((long long)manual_reset),
                       "S"((long long)initial_state)
                     : "memory");
    return rv;
}

static long long ws2_handle_close_kernel(void* handle)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)22) /* SYS_FILE_CLOSE */, "D"((long long)handle)
                     : "memory");
    return rv;
}

__declspec(dllexport) WSAEVENT_t WSACreateEvent(void)
{
    const long long h = ws2_event_create_kernel(1 /* manual_reset */, 0 /* initial_state */);
    if (h <= 0)
    {
        g_wsa_last_error = 8 /* WSA_NOT_ENOUGH_MEMORY */;
        return (WSAEVENT_t)0;
    }
    return (WSAEVENT_t)(unsigned long long)h;
}

__declspec(dllexport) BOOL WSASetEvent(WSAEVENT_t e)
{
    if (e == (WSAEVENT_t)0)
    {
        g_wsa_last_error = WSAEINVAL;
        return 0;
    }
    ws2_event_set(e);
    return 1;
}

__declspec(dllexport) BOOL WSAResetEvent(WSAEVENT_t e)
{
    if (e == (WSAEVENT_t)0)
    {
        g_wsa_last_error = WSAEINVAL;
        return 0;
    }
    ws2_event_reset(e);
    return 1;
}

/* WSAEventSelect / WSAEnumNetworkEvents / WSAWaitForMultipleEvents
 * — kernel-direct socket event binding (`kSockOpBindEvent = 15`) and
 * event-driven waiting (`kSockOpWaitEvents = 16`).
 *
 * WSAEventSelect registers the `(socket, KEvent, lNetworkEvents)` tuple in the
 * kernel (`sock_iocp`) so `WSAWaitForMultipleEvents` parks directly on the
 * kernel socket wait queues and wakes instantaneously on RX arrival, TX drain,
 * accept enqueue, connect, shutdown, or close — with zero 10 ms polling sleep. */

#define WSA_BINDING_SLOTS 32

typedef struct WsaEventBinding
{
    int in_use;
    SOCKET socket;
    WSAEVENT_t event;
    long lNetworkEvents;
    long pending; /* OR-mask of events currently set; cleared on Enum */
} WsaEventBinding;

static WsaEventBinding g_wsa_bindings[WSA_BINDING_SLOTS];

__declspec(dllexport) BOOL WSACloseEvent(WSAEVENT_t e)
{
    if (e == (WSAEVENT_t)0)
    {
        g_wsa_last_error = WSAEINVAL;
        return 0;
    }
    for (int i = 0; i < WSA_BINDING_SLOTS; ++i)
    {
        if (g_wsa_bindings[i].in_use && g_wsa_bindings[i].event == e)
        {
            (void)ws2_op(15 /* kSockOpBindEvent */, (long long)g_wsa_bindings[i].socket, 0, 0, 0, 0);
            g_wsa_bindings[i].in_use = 0;
        }
    }
    (void)ws2_handle_close_kernel(e);
    return 1;
}

#define WSA_INFINITE 0xFFFFFFFFu
#define WSA_WAIT_TIMEOUT 0x102u
#define WSA_WAIT_FAILED 0xFFFFFFFFu
#define WS2_WSA_INVALID_HANDLE 6     /* winsock2.h: ERROR_INVALID_HANDLE */
#define WS2_WSA_INVALID_PARAMETER 87 /* winsock2.h: ERROR_INVALID_PARAMETER */
#define WSA_WAIT_EVENT_0 0u

typedef struct
{
    long lNetworkEvents;
    int iErrorCode[10]; /* 10 events in WSA: FD_READ..FD_QOS */
} WsaNetworkEvents;

__declspec(dllexport) int WSAEventSelect(SOCKET s, WSAEVENT_t e, long lNetworkEvents)
{
    /* Bind/unbind the kernel KEvent directly in sock_iocp first. */
    if (lNetworkEvents == 0 || e == (WSAEVENT_t)0)
    {
        (void)ws2_op(15 /* kSockOpBindEvent */, (long long)s, 0, 0, 0, 0);
    }
    else
    {
        const long long bind_rv =
            ws2_op(15 /* kSockOpBindEvent */, (long long)s, (long long)e, (long long)lNetworkEvents, 0, 0);
        if (bind_rv < 0)
        {
            g_wsa_last_error = wsa_translate_errno(bind_rv);
            return SOCKET_ERROR;
        }
        /* Win32 contract: WSAEventSelect puts the socket into non-blocking mode. */
        ws2_set_nonblocking(s, 1);
    }

    /* Mirror the subscription in g_wsa_bindings for WSAEnumNetworkEvents. */
    int free_idx = -1;
    for (int i = 0; i < WSA_BINDING_SLOTS; ++i)
    {
        if (g_wsa_bindings[i].in_use && g_wsa_bindings[i].socket == s)
        {
            if (lNetworkEvents == 0)
            {
                g_wsa_bindings[i].in_use = 0;
                return 0;
            }
            g_wsa_bindings[i].event = e;
            g_wsa_bindings[i].lNetworkEvents = lNetworkEvents;
            g_wsa_bindings[i].pending = 0;
            return 0;
        }
        if (!g_wsa_bindings[i].in_use && free_idx < 0)
            free_idx = i;
    }
    if (lNetworkEvents == 0)
        return 0; /* Cancel of a nonexistent binding — succeeds. */
    if (free_idx < 0)
    {
        g_wsa_last_error = 10055; /* WSAENOBUFS */
        return SOCKET_ERROR;
    }
    g_wsa_bindings[free_idx].in_use = 1;
    g_wsa_bindings[free_idx].socket = s;
    g_wsa_bindings[free_idx].event = e;
    g_wsa_bindings[free_idx].lNetworkEvents = lNetworkEvents;
    g_wsa_bindings[free_idx].pending = 0;
    return 0;
}

__declspec(dllexport) int WSAEnumNetworkEvents(SOCKET s, WSAEVENT_t e, void* lpNetworkEvents)
{
    if (lpNetworkEvents == (void*)0)
    {
        g_wsa_last_error = 10014; /* WSAEFAULT */
        return SOCKET_ERROR;
    }
    WsaNetworkEvents* out = (WsaNetworkEvents*)lpNetworkEvents;
    out->lNetworkEvents = 0;
    for (int i = 0; i < 10; ++i)
        out->iErrorCode[i] = 0;
    const long now_ready = ws2_poll_events(s);
    for (int i = 0; i < WSA_BINDING_SLOTS; ++i)
    {
        if (g_wsa_bindings[i].in_use && g_wsa_bindings[i].socket == s)
        {
            g_wsa_bindings[i].pending |= (now_ready & g_wsa_bindings[i].lNetworkEvents);
            out->lNetworkEvents = g_wsa_bindings[i].pending;
            g_wsa_bindings[i].pending = 0;
            break;
        }
    }
    if (e != (WSAEVENT_t)0)
        ws2_event_reset(e);
    return 0;
}

__declspec(dllexport) DWORD WSAWaitForMultipleEvents(DWORD cEvents, const WSAEVENT_t* lphEvents, BOOL fWaitAll,
                                                     DWORD dwTimeout, BOOL fAlertable)
{
    (void)fAlertable;
    if (lphEvents == (const WSAEVENT_t*)0 || cEvents == 0)
    {
        g_wsa_last_error = WSAEINVAL;
        return WSA_WAIT_FAILED;
    }

    /* Kernel-direct event-driven wait (`kSockOpWaitEvents = 16`): parks on
     * SocketPollWaitQueue / TCB WaitQueues / KEvent condvars and wakes
     * immediately on socket activity with zero 10 ms polling sleep. */
    if (cEvents <= 64u)
    {
        const long long rv = ws2_op(16 /* kSockOpWaitEvents */, (long long)lphEvents, (long long)cEvents,
                                    (long long)(fWaitAll ? 1 : 0), (long long)dwTimeout, 0);
        if (rv >= 0)
            return (DWORD)rv;
        /* SockIocpWaitEvents: -1 = the wait was cancelled or failed
         * (KEventWait / wait-queue cancel), -9 = an entry is not a live event handle, -22 =
         * bad count; the documented wait failures are WSA_INVALID_HANDLE
         * and WSA_INVALID_PARAMETER. */
        if (rv == -1)
            g_wsa_last_error = WSAEINTR;
        else if (rv == -9)
            g_wsa_last_error = WS2_WSA_INVALID_HANDLE;
        else if (rv == -22)
            g_wsa_last_error = WS2_WSA_INVALID_PARAMETER;
        else
            g_wsa_last_error = wsa_translate_errno(rv);
        return WSA_WAIT_FAILED;
    }

    /* Fallback for rare >64-event callers (Win32 WSA_MAXIMUM_WAIT_EVENTS is 64). */
    g_wsa_last_error = WSAEINVAL;
    return WSA_WAIT_FAILED;
}

/* ---------------------------------------------------------------------------
 * Wide (UTF-16) winsock surface — the variants ftp.exe / telnet.exe / modern
 * clients import BY NAME (GetAddrInfoW, GetNameInfoW, FreeAddrInfoW,
 * GetHostNameW) plus WSARecv. ftp resolves these at load and calls
 * GetHostNameW early; the addrinfo variants only fire on `open <host>`,
 * which the interactive prompt doesn't need — but the IAT must still bind,
 * so they exist with happy-path-correct narrow-backed implementations.
 * ------------------------------------------------------------------------- */
typedef unsigned short WCHAR;

/* GetHostNameW — UTF-16 host name. Mirrors gethostname's "duetos"
 * sentinel. `namelen` is a character count (Win32 contract). */
__declspec(dllexport) INT GetHostNameW(WCHAR* name, INT namelen)
{
    static const char kHost[] = "duetos";
    if (!name || namelen <= 0)
    {
        g_wsa_last_error = WSAEFAULT;
        return SOCKET_ERROR;
    }
    int i = 0;
    for (; kHost[i] && i + 1 < namelen; ++i)
        name[i] = (WCHAR)kHost[i];
    name[i] = 0;
    return 0;
}

/* Narrow a UTF-16 string into a caller-provided ASCII buffer. Used by
 * GetAddrInfoW to reuse the narrow getaddrinfo path. Non-ASCII code
 * units are truncated to their low byte (the hostnames a winsock client
 * resolves are ASCII in practice). */
static void ws2_w2a(const WCHAR* w, char* a, int cap)
{
    int i = 0;
    if (w)
        for (; i < cap - 1 && w[i] != 0; ++i)
            a[i] = (char)(w[i] & 0xFF);
    a[i] = 0;
}

/* GetAddrInfoW — wide getaddrinfo. The ADDRINFOW struct has the same
 * field layout/sizes as the narrow addrinfo on x64 (ai_canonname is a
 * PWSTR vs PSTR but both are 8-byte pointers), so the narrow
 * getaddrinfo result block is ABI-compatible for the fields a caller
 * reads (ai_family / ai_socktype / ai_protocol / ai_addr / ai_addrlen /
 * ai_next). Canonname is left NULL, matching getaddrinfo. */
__declspec(dllexport) INT GetAddrInfoW(const WCHAR* node, const WCHAR* service, const void* hints, void** result)
{
    char nbuf[256];
    char sbuf[64];
    ws2_w2a(node, nbuf, (int)sizeof(nbuf));
    ws2_w2a(service, sbuf, (int)sizeof(sbuf));
    const char* np = (node != (const WCHAR*)0) ? nbuf : (const char*)0;
    const char* sp = (service != (const WCHAR*)0) ? sbuf : (const char*)0;
    return getaddrinfo(np, sp, hints, result);
}

__declspec(dllexport) void FreeAddrInfoW(void* r)
{
    freeaddrinfo(r);
}

__declspec(dllexport) INT GetNameInfoW(const void* addr, INT addrlen, WCHAR* host, DWORD hostlen, WCHAR* serv,
                                       DWORD servlen, INT flags)
{
    (void)addr;
    (void)addrlen;
    (void)flags;
    if (host && hostlen > 0)
        host[0] = 0;
    if (serv && servlen > 0)
        serv[0] = 0;
    return WSAENETDOWN;
}

/* x64 WSABUF (16 bytes: 4-byte len + 4-byte pad + 8-byte pointer). */
typedef struct
{
    DWORD len;
    char* buf;
} WS2_WSABUF;

/* Win32 OVERLAPPED field offsets on x64. */
#define WS2_OV_OFF_INTERNAL 0
#define WS2_OV_OFF_INTERNAL_HIGH 8
#define WS2_OV_OFF_HEVENT 24
#define WS2_STATUS_PENDING 0x00000103ULL
#define WS2_STATUS_UNSUCCESSFUL 0xC0000001UL

static void ws2_stamp_overlapped(void* ov, unsigned long long status, unsigned long long bytes)
{
    if (ov == (void*)0)
        return;
    unsigned char* p = (unsigned char*)ov;
    __builtin_memcpy(p + WS2_OV_OFF_INTERNAL, &status, sizeof(status));
    __builtin_memcpy(p + WS2_OV_OFF_INTERNAL_HIGH, &bytes, sizeof(bytes));
}

static unsigned long long ws2_overlapped_hevent(const void* ov)
{
    if (ov == (const void*)0)
        return 0ULL;
    unsigned long long ev = 0ULL;
    const unsigned char* p = (const unsigned char*)ov;
    __builtin_memcpy(&ev, p + WS2_OV_OFF_HEVENT, sizeof(ev));
    return ev;
}

static void ws2_complete_overlapped(SOCKET s, void* ov, unsigned long long bytes, unsigned long ntstatus)
{
    if (ov == (void*)0)
        return;
    ws2_stamp_overlapped(ov, (unsigned long long)ntstatus, bytes);
    const unsigned long long hevent = ws2_overlapped_hevent(ov);
    (void)ws2_op(18 /* kSockOpCompleteIocp */, (long long)s, (long long)bytes, (long long)(unsigned long long)ov,
                 (long long)(unsigned long long)ntstatus, (long long)hevent);
}

/* Pending async WSARecv worker: when WSARecv is issued with non-NULL
 * LPWSAOVERLAPPED on a socket with no data yet, the call stamps STATUS_PENDING
 * and returns WSA_IO_PENDING; this worker wakes on a real kernel KEvent (zero
 * polling sleep), executes the blocking kernel recv (as often as SO_RCVTIMEO
 * ends it), stamps OVERLAPPED, and posts the genuine ipc::IocpCompletion
 * packet via kSockOpCompleteIocp. */
#define WS2_OV_PENDING_MAX 16
typedef struct
{
    volatile int state; /* 0 = free, 1 = pending */
    SOCKET s;
    char* buf;
    DWORD len;
    void* ov;
    unsigned closes; /* ws2_close_count(s) when it was posted */
} WS2_OV_OP;

static WS2_OV_OP g_ws2_ov_ops[WS2_OV_PENDING_MAX];
static void* g_ws2_ov_wake_ev = (void*)0;
/* 0 = stopped, 1 = starting, 2 = started. */
static int g_ws2_ov_worker_started = 0;

static void ws2_ov_worker_thread(void* arg)
{
    (void)arg;
    for (;;)
    {
        int did_work = 0;
        for (int i = 0; i < WS2_OV_PENDING_MAX; ++i)
        {
            int expected = 1;
            if (!__atomic_compare_exchange_n(&g_ws2_ov_ops[i].state, &expected, 3, 0, __ATOMIC_ACQ_REL,
                                             __ATOMIC_RELAXED))
                continue;
            const SOCKET s = g_ws2_ov_ops[i].s;
            char* buf = g_ws2_ov_ops[i].buf;
            const DWORD len = g_ws2_ov_ops[i].len;
            void* ov = g_ws2_ov_ops[i].ov;
            const unsigned closes = g_ws2_ov_ops[i].closes;
            __atomic_store_n(&g_ws2_ov_ops[i].state, 0, __ATOMIC_RELEASE);
            did_work = 1;

            const long long rv =
                ws2_overlapped_op(7 /* kSockOpRecvfrom */, s, buf, (long long)len, (void*)0, 0, closes);
            if (rv < 0)
                ws2_complete_overlapped(s, ov, 0ULL, WS2_STATUS_UNSUCCESSFUL);
            else
                ws2_complete_overlapped(s, ov, (unsigned long long)rv, 0UL);
        }
        void* wake_ev = __atomic_load_n(&g_ws2_ov_wake_ev, __ATOMIC_ACQUIRE);
        if (!did_work && wake_ev != (void*)0)
            (void)ws2_event_wait(wake_ev, WSA_INFINITE);
    }
}

static int ws2_ov_enqueue_recv(SOCKET s, char* buf, DWORD len, void* ov)
{
    /* Lock-free one-time KEvent publication: close redundant handle on CAS loss. */
    void* wake_ev = __atomic_load_n(&g_ws2_ov_wake_ev, __ATOMIC_ACQUIRE);
    if (wake_ev == (void*)0)
    {
        const long long evh = ws2_event_create_kernel(0 /* auto_reset */, 0);
        if (evh <= 0)
            return 0;
        void* created = (void*)(unsigned long long)evh;
        void* expected_ev = (void*)0;
        if (__atomic_compare_exchange_n(&g_ws2_ov_wake_ev, &expected_ev, created, 0, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
        {
            wake_ev = created;
        }
        else
        {
            (void)ws2_handle_close_kernel(created);
            wake_ev = expected_ev;
        }
    }
    /* Lock-free one-time worker thread spawn (0 -> 1 -> 2, rollback 1 -> 0 on fail). */
    int wstate = __atomic_load_n(&g_ws2_ov_worker_started, __ATOMIC_ACQUIRE);
    if (wstate != 2)
    {
        int expected_w = 0;
        if (__atomic_compare_exchange_n(&g_ws2_ov_worker_started, &expected_w, 1, 0, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
        {
            long long th = -1;
            __asm__ volatile("int $0x80"
                             : "=a"(th)
                             : "a"((long long)45) /* SYS_THREAD_CREATE */,
                               "D"((long long)(unsigned long long)&ws2_ov_worker_thread), "S"((long long)0),
                               "d"((long long)0)
                             : "memory");
            if (th < 0)
            {
                __atomic_store_n(&g_ws2_ov_worker_started, 0, __ATOMIC_RELEASE);
                return 0;
            }
            __atomic_store_n(&g_ws2_ov_worker_started, 2, __ATOMIC_RELEASE);
        }
        else
        {
            while ((wstate = __atomic_load_n(&g_ws2_ov_worker_started, __ATOMIC_ACQUIRE)) == 1)
                ws2_sleep_ms(0);
            if (wstate != 2)
                return 0;
        }
    }
    /* Reserve a slot atomically (0 -> 2), populate fields, then publish (2 -> 1). */
    for (int i = 0; i < WS2_OV_PENDING_MAX; ++i)
    {
        int expected_slot = 0;
        if (__atomic_compare_exchange_n(&g_ws2_ov_ops[i].state, &expected_slot, 2, 0, __ATOMIC_ACQ_REL,
                                        __ATOMIC_RELAXED))
        {
            g_ws2_ov_ops[i].s = s;
            g_ws2_ov_ops[i].buf = buf;
            g_ws2_ov_ops[i].len = len;
            g_ws2_ov_ops[i].ov = ov;
            g_ws2_ov_ops[i].closes = ws2_close_count(s);
            ws2_stamp_overlapped(ov, WS2_STATUS_PENDING, 0ULL);
            __atomic_store_n(&g_ws2_ov_ops[i].state, 1, __ATOMIC_RELEASE);
            ws2_event_set(wake_ev);
            return 1;
        }
    }
    return 0;
}

/* WSARecv — scatter/overlapped recv with IOCP completion delivery + hEvent
 * signaling. Completes immediately on the fast path when data/EOF is ready;
 * queues async completion (WSA_IO_PENDING) when overlapped on a quiet socket. */
__declspec(dllexport) INT WSARecv(SOCKET s, void* buffers, DWORD buffer_count, DWORD* bytes_recvd, DWORD* flags,
                                  void* overlapped, void* completion)
{
    (void)flags;
    (void)completion;
    if (bytes_recvd != (DWORD*)0)
        *bytes_recvd = 0;
    if (buffers == (void*)0 || buffer_count == 0)
    {
        g_wsa_last_error = WSAEFAULT;
        return SOCKET_ERROR;
    }
    WS2_WSABUF* bufs = (WS2_WSABUF*)buffers;

    if (overlapped != (void*)0)
    {
        const long ev = ws2_poll_events(s);
        if ((ev & (WS2_FD_READ | WS2_FD_CLOSE)) == 0 && ev != 0)
        {
            if (ws2_is_nonblocking(s))
            {
                g_wsa_last_error = WSAEWOULDBLOCK;
                return SOCKET_ERROR;
            }
            if (ws2_ov_enqueue_recv(s, bufs[0].buf, bufs[0].len, overlapped))
            {
                g_wsa_last_error = WSA_IO_PENDING;
                return SOCKET_ERROR;
            }
        }
    }

    DWORD total = 0;
    for (DWORD i = 0; i < buffer_count; ++i)
    {
        if (bufs[i].len == 0)
            continue;
        const INT n = ws2_recv_from(s, bufs[i].buf, (INT)bufs[i].len, (void*)0, (INT*)0, overlapped != (void*)0);
        if (n == SOCKET_ERROR)
        {
            if (total > 0)
                break;
            if (overlapped != (void*)0 && g_wsa_last_error != WSAEWOULDBLOCK)
                ws2_complete_overlapped(s, overlapped, 0ULL, WS2_STATUS_UNSUCCESSFUL);
            return SOCKET_ERROR;
        }
        total += (DWORD)n;
        if ((DWORD)n < bufs[i].len)
            break;
        /* Only drain additional scatter buffers if more bytes are immediately ready. */
        if (i + 1 < buffer_count && (ws2_poll_events(s) & WS2_FD_READ) == 0)
            break;
    }
    if (bytes_recvd != (DWORD*)0)
        *bytes_recvd = total;
    if (overlapped != (void*)0)
        ws2_complete_overlapped(s, overlapped, (unsigned long long)total, 0UL);
    return 0;
}

/* WSASend — gather/overlapped send with IOCP completion delivery + hEvent signaling. */
__declspec(dllexport) INT WSASend(SOCKET s, void* buffers, DWORD buffer_count, DWORD* bytes_sent, DWORD flags,
                                  void* overlapped, void* completion)
{
    (void)flags;
    (void)completion;
    if (bytes_sent != (DWORD*)0)
        *bytes_sent = 0;
    if (buffers == (void*)0 || buffer_count == 0)
    {
        g_wsa_last_error = WSAEFAULT;
        return SOCKET_ERROR;
    }
    WS2_WSABUF* bufs = (WS2_WSABUF*)buffers;
    DWORD total = 0;
    for (DWORD i = 0; i < buffer_count; ++i)
    {
        if (bufs[i].len == 0)
            continue;
        const INT n = ws2_send_to(s, bufs[i].buf, (INT)bufs[i].len, (const void*)0, 0, overlapped != (void*)0);
        if (n == SOCKET_ERROR)
        {
            if (total > 0)
                break;
            if (overlapped != (void*)0 && g_wsa_last_error != WSAEWOULDBLOCK)
                ws2_complete_overlapped(s, overlapped, 0ULL, WS2_STATUS_UNSUCCESSFUL);
            return SOCKET_ERROR;
        }
        total += (DWORD)n;
        if ((DWORD)n < bufs[i].len)
            break;
    }
    if (bytes_sent != (DWORD*)0)
        *bytes_sent = total;
    if (overlapped != (void*)0)
        ws2_complete_overlapped(s, overlapped, (unsigned long long)total, 0UL);
    return 0;
}

/* ---------------------------------------------------------------------------
 * WSAAsyncSelect — message-based async socket notification.
 *
 * Win32 contract: WSAAsyncSelect(s, hWnd, wMsg, lEvent) registers `s` so
 * that whenever one of the FD_* events in `lEvent` fires, the window
 * manager posts message `wMsg` to `hWnd` with:
 *   wParam = the socket handle
 *   lParam = WSAMAKESELECTREPLY(event, error)
 *            (low 16 bits = the single FD_* event, high 16 bits = error)
 *
 * Rules implemented:
 *   - Only ONE async registration per socket. A second call for the same
 *     socket replaces the first (and re-arms its fired state).
 *   - lEvent == 0 cancels the registration for `s`.
 *   - Calling WSAAsyncSelect implicitly puts the socket in non-blocking
 *     mode (g_ws2_nonblock_mask — same state FIONBIO toggles). Cancelling
 *     does NOT restore blocking mode; the app must FIONBIO it back, exactly
 *     as on real Win32.
 *
 * Mechanism: a single per-process helper thread (spawned lazily on the
 * first live registration) polls every registered socket via
 * `kSockOpPollEvents` (SYS_SOCKET_OP op=14) on a short cadence. Each
 * subscribed FD_* bit fires ONCE when it first shows up in the poll mask
 * (latched in `fired`) and posts `wMsg` to the registered HWND through the
 * SAME kernel entry user32's PostMessage uses (SYS_WIN_POST_MSG = 64). One
 * post per distinct event so the caller's WindowProc sees one FD_* per
 * message, matching Winsock's WSAMAKESELECTREPLY contract.
 *
 * Re-arm (Winsock re-enable contract): a fired bit stays latched until the
 * app calls the matching operation —
 *   FD_READ   re-arms on recv / recvfrom (ws2_recv_would_block hook);
 *   FD_ACCEPT re-arms on accept;
 *   FD_WRITE  re-arms when send / sendto fails with WSAEWOULDBLOCK
 *             (ws2_send_would_block hook — MSDN: FD_WRITE only re-fires
 *             after a would-block send);
 *   FD_CONNECT / FD_CLOSE are one-shot and never re-arm.
 * If the condition still holds after the re-arm (data left in the buffer),
 * the next poll cycle posts again — the drain-loop shape Winsock apps are
 * written against.
 *
 * FD_CONNECT has no kSockOpPollEvents producer; connect() is synchronous in
 * the kernel, so the completion message (with the real WSA error in the
 * high word of lParam) is posted directly from the connect() hook via
 * ws2_async_notify_connect.
 * ------------------------------------------------------------------------- */

#define WSAMAKESELECTREPLY(event, error) ((long)(((unsigned)(event)) | (((unsigned)(error)) << 16)))

#define WS2_ASYNC_SLOTS 32

typedef struct WsaAsyncReg
{
    int in_use;
    SOCKET socket;
    void* hwnd;
    unsigned wMsg;
    long eventMask; /* subscribed FD_* bits (armed set) */
    long fired;     /* FD_* bits posted and not yet re-armed */
} WsaAsyncReg;

static WsaAsyncReg g_wsa_async[WS2_ASYNC_SLOTS];
static int g_wsa_async_thread_started = 0;

/* Re-enable `bits` for the socket's async registration so the poller may
 * post them again on the next readiness observation. Called from the recv /
 * send / accept hooks above; a socket without a registration is a no-op. */
static void ws2_async_rearm(SOCKET s, long bits)
{
    for (int i = 0; i < WS2_ASYNC_SLOTS; ++i)
    {
        if (g_wsa_async[i].in_use && g_wsa_async[i].socket == s)
        {
            g_wsa_async[i].fired &= ~bits;
            break;
        }
    }
}

/* closesocket teardown: forget every DLL-side trace of `s` so the next
 * socket the kernel hands out on this pool index starts clean. */
static void ws2_drop_socket_state(SOCKET s)
{
    ws2_set_nonblocking(s, 0);
    for (int i = 0; i < WS2_ASYNC_SLOTS; ++i)
    {
        if (g_wsa_async[i].in_use && g_wsa_async[i].socket == s)
            g_wsa_async[i].in_use = 0;
    }
    for (int i = 0; i < WSA_BINDING_SLOTS; ++i)
    {
        if (g_wsa_bindings[i].in_use && g_wsa_bindings[i].socket == s)
            g_wsa_bindings[i].in_use = 0;
    }
    (void)ws2_op(15 /* kSockOpBindEvent */, (long long)s, 0, 0, 0, 0);
}

/* SYS_WIN_POST_MSG (64): the exact kernel entry user32's PostMessage
 * routes through. rdi = hwnd, rsi = message, rdx = wParam, r10 = lParam.
 * Cross-pid posts are rejected kernel-side; we only ever post to HWNDs the
 * caller registered, which it owns. */
static void ws2_post_message(void* hwnd, unsigned msg, unsigned long long wparam, long lparam)
{
    register long long r10_l __asm__("r10") = (long long)lparam;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)64) /* SYS_WIN_POST_MSG */, "D"((long long)(unsigned long long)hwnd),
                       "S"((long long)msg), "d"((long long)wparam), "r"(r10_l)
                     : "memory");
}

/* Post the FD_CONNECT completion message for `s` if its registration
 * subscribed to it. Fired from the connect() hook (the kernel connect is
 * synchronous; the poll mask has no FD_CONNECT producer). One-shot: the
 * fired latch keeps a re-registration from double-posting. */
static void ws2_async_notify_connect(SOCKET s, int wsa_err)
{
    for (int i = 0; i < WS2_ASYNC_SLOTS; ++i)
    {
        if (!g_wsa_async[i].in_use || g_wsa_async[i].socket != s)
            continue;
        if ((g_wsa_async[i].eventMask & WS2_FD_CONNECT) != 0 && (g_wsa_async[i].fired & WS2_FD_CONNECT) == 0)
        {
            g_wsa_async[i].fired |= WS2_FD_CONNECT;
            ws2_post_message(g_wsa_async[i].hwnd, g_wsa_async[i].wMsg, (unsigned long long)s,
                             WSAMAKESELECTREPLY(WS2_FD_CONNECT, (unsigned)wsa_err));
        }
        break;
    }
}

/* Helper-thread body. Polls every live async registration, posts a message
 * for each subscribed FD_* event on its first observation, sleeps, repeats.
 * Never returns — the kernel reclaims the thread on process exit. */
static void ws2_async_select_thread(void* arg)
{
    (void)arg;
    /* Single FD_* event per iteration, posted individually so each
     * delivered message carries exactly one event in the reply.
     * FD_CONNECT is absent — it's posted by ws2_async_notify_connect. */
    static const long kEventBits[4] = {WS2_FD_READ, WS2_FD_WRITE, WS2_FD_ACCEPT, WS2_FD_CLOSE};
    for (;;)
    {
        for (int i = 0; i < WS2_ASYNC_SLOTS; ++i)
        {
            if (!g_wsa_async[i].in_use)
                continue;
            const long subscribed = g_wsa_async[i].eventMask;
            const long ready = ws2_poll_events(g_wsa_async[i].socket) & subscribed;
            /* Fresh bits = ready bits not currently latched. Latch them so
             * each fires once; the recv / send / accept hooks clear the
             * latch when the app performs the matching re-arm operation. */
            const long fresh = ready & ~g_wsa_async[i].fired;
            for (int b = 0; b < 4; ++b)
            {
                if (fresh & kEventBits[b])
                {
                    ws2_post_message(g_wsa_async[i].hwnd, g_wsa_async[i].wMsg,
                                     (unsigned long long)g_wsa_async[i].socket, WSAMAKESELECTREPLY(kEventBits[b], 0));
                }
            }
            g_wsa_async[i].fired |= fresh;
        }
        ws2_sleep_ms(10);
    }
}

__declspec(dllexport) INT WSAAsyncSelect(SOCKET s, void* hWnd, unsigned wMsg, long lEvent)
{
    /* Find an existing registration for this socket — one per socket. */
    int free_idx = -1;
    for (int i = 0; i < WS2_ASYNC_SLOTS; ++i)
    {
        if (g_wsa_async[i].in_use && g_wsa_async[i].socket == s)
        {
            if (lEvent == 0)
            {
                /* Cancel: drop the registration entirely. */
                g_wsa_async[i].in_use = 0;
                return 0;
            }
            g_wsa_async[i].hwnd = hWnd;
            g_wsa_async[i].wMsg = wMsg;
            g_wsa_async[i].eventMask = lEvent;
            g_wsa_async[i].fired = 0; /* re-arm everything */
            ws2_set_nonblocking(s, 1);
            return 0;
        }
        if (!g_wsa_async[i].in_use && free_idx < 0)
            free_idx = i;
    }

    if (lEvent == 0)
        return 0; /* Cancel of a nonexistent registration — succeeds. */

    if (free_idx < 0)
    {
        g_wsa_last_error = 10055; /* WSAENOBUFS */
        return SOCKET_ERROR;
    }

    /* Spawn the poller lazily on the first live registration BEFORE the
     * slot is published, so a failed spawn leaves no registration behind
     * and the socket's blocking mode untouched. Same SYS_THREAD_CREATE (45)
     * path the CRT's _beginthread uses (rdi = start VA, rsi = arg,
     * rdx = stack_size). The kernel returns a pseudo-handle on success or a
     * negative errno on cap-deny / slot exhaustion. */
    if (!g_wsa_async_thread_started)
    {
        long long h;
        __asm__ volatile("int $0x80"
                         : "=a"(h)
                         : "a"((long long)45) /* SYS_THREAD_CREATE */,
                           "D"((long long)(unsigned long long)&ws2_async_select_thread), "S"((long long)0),
                           "d"((long long)0)
                         : "memory");
        if (h < 0)
        {
            g_wsa_last_error = 10055; /* WSAENOBUFS: no thread to service it */
            return SOCKET_ERROR;
        }
        g_wsa_async_thread_started = 1;
    }

    g_wsa_async[free_idx].socket = s;
    g_wsa_async[free_idx].hwnd = hWnd;
    g_wsa_async[free_idx].wMsg = wMsg;
    g_wsa_async[free_idx].eventMask = lEvent;
    g_wsa_async[free_idx].fired = 0;
    g_wsa_async[free_idx].in_use = 1;

    /* Win32 contract: a successful WSAAsyncSelect puts the socket in
     * non-blocking mode as a side effect. */
    ws2_set_nonblocking(s, 1);
    return 0;
}

/* WSAPoll — poll an array of WSAPOLLFD descriptors using kSockOpPollEvents (14)
 * with a bounded SYS_SLEEP_MS (19) wait loop up to `timeout` ms.
 *
 * WSAPOLLFD (x64 = 16 bytes):
 *   +0  SOCKET fd        (8 bytes on x64)
 *   +8  SHORT  events    (2 bytes)
 *   +10 SHORT  revents   (2 bytes)
 *   +12 padding          (4 bytes)
 */
typedef struct _WSAPOLLFD64
{
    unsigned long long fd;
    short events;
    short revents;
} WSAPOLLFD64;

#define DUET_POLLRDNORM 0x0100
#define DUET_POLLRDBAND 0x0200
#define DUET_POLLIN (DUET_POLLRDNORM | DUET_POLLRDBAND)
#define DUET_POLLWRNORM 0x0010
#define DUET_POLLOUT DUET_POLLWRNORM
#define DUET_POLLERR 0x0001
#define DUET_POLLHUP 0x0002
#define DUET_POLLNVAL 0x0004

__declspec(dllexport) INT WSAPoll(WSAPOLLFD64* fdArray, DWORD fds, INT timeout)
{
    if (fds > 0 && fdArray == (WSAPOLLFD64*)0)
    {
        g_wsa_last_error = WSAEFAULT;
        return SOCKET_ERROR;
    }
    for (DWORD i = 0; i < fds; ++i)
        fdArray[i].revents = 0;

    long long elapsed_ms = 0;
    for (;;)
    {
        INT ready = 0;
        for (DWORD i = 0; i < fds; ++i)
        {
            if (fdArray[i].fd == ~0ULL)
            {
                fdArray[i].revents = 0;
                continue;
            }
            long mask = ws2_poll_events((SOCKET)fdArray[i].fd);
            short rev = 0;
            if ((mask & (0x01L /* FD_READ */ | 0x08L /* FD_ACCEPT */)) != 0 && (fdArray[i].events & DUET_POLLIN) != 0)
            {
                rev |= DUET_POLLRDNORM;
            }
            if ((mask & (0x02L /* FD_WRITE */ | 0x10L /* FD_CONNECT */)) != 0 &&
                (fdArray[i].events & DUET_POLLOUT) != 0)
            {
                rev |= DUET_POLLWRNORM;
            }
            if ((mask & 0x20L /* FD_CLOSE */) != 0)
                rev |= DUET_POLLHUP;
            fdArray[i].revents = rev;
            if (rev != 0)
                ++ready;
        }
        if (ready > 0 || timeout == 0)
            return ready;
        if (timeout > 0 && elapsed_ms >= (long long)timeout)
            return 0;
        long long step =
            (timeout > 0 && (long long)timeout - elapsed_ms < 10LL) ? ((long long)timeout - elapsed_ms) : 10LL;
        long long rv;
        __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)19 /* SYS_SLEEP_MS */), "D"(step) : "memory");
        (void)rv;
        elapsed_ms += step;
    }
}

/* --- Wave 5 Winsock2 ordinal & async/extended helpers (UnityPlayer / Godot4) --- */

__declspec(dllexport) void* gethostbyaddr(const char* addr, INT len, INT type)
{
    (void)addr;
    (void)len;
    (void)type;
    g_wsa_last_error = WSAHOST_NOT_FOUND;
    return (void*)0;
}

static struct
{
    char* p_name;
    char** p_aliases;
    short p_proto;
} g_protoent;
static char g_proto_tcp[] = "tcp";
static char g_proto_udp[] = "udp";
static char* g_proto_aliases[1] = {(char*)0};

__declspec(dllexport) void* getprotobyname(const char* name)
{
    if (!name)
    {
        g_wsa_last_error = WSAEINVAL;
        return (void*)0;
    }
    g_protoent.p_aliases = g_proto_aliases;
    if ((name[0] == 'u' || name[0] == 'U') && (name[1] == 'd' || name[1] == 'D') &&
        (name[2] == 'p' || name[2] == 'P') && name[3] == '\0')
    {
        g_protoent.p_name = g_proto_udp;
        g_protoent.p_proto = 17;
        return &g_protoent;
    }
    g_protoent.p_name = g_proto_tcp;
    g_protoent.p_proto = 6;
    return &g_protoent;
}

__declspec(dllexport) void* getprotobynumber(INT proto)
{
    g_protoent.p_aliases = g_proto_aliases;
    g_protoent.p_name = (proto == 17) ? g_proto_udp : g_proto_tcp;
    g_protoent.p_proto = (short)proto;
    return &g_protoent;
}

__declspec(dllexport) void* getservbyname(const char* name, const char* proto)
{
    (void)name;
    (void)proto;
    g_wsa_last_error = WSAHOST_NOT_FOUND;
    return (void*)0;
}

__declspec(dllexport) void* getservbyport(INT port, const char* proto)
{
    (void)port;
    (void)proto;
    g_wsa_last_error = WSAHOST_NOT_FOUND;
    return (void*)0;
}

__declspec(dllexport) void* WSAAsyncGetHostByName(void* hWnd, unsigned int wMsg, const char* name, char* buf,
                                                  INT buflen)
{
    (void)hWnd;
    (void)wMsg;
    (void)name;
    (void)buf;
    (void)buflen;
    g_wsa_last_error = WSAHOST_NOT_FOUND;
    return (void*)0;
}

__declspec(dllexport) INT WSACancelAsyncRequest(void* hAsyncTaskHandle)
{
    (void)hAsyncTaskHandle;
    return 0;
}

__declspec(dllexport) SOCKET WSASocketA(INT af, INT type, INT protocol, void* lpProtocolInfo, unsigned int g,
                                        DWORD dwFlags)
{
    (void)lpProtocolInfo;
    (void)g;
    (void)dwFlags;
    return socket(af, type, protocol);
}

__declspec(dllexport) SOCKET WSASocketW(INT af, INT type, INT protocol, void* lpProtocolInfo, unsigned int g,
                                        DWORD dwFlags)
{
    (void)lpProtocolInfo;
    (void)g;
    (void)dwFlags;
    return socket(af, type, protocol);
}

__declspec(dllexport) INT WSARecvFrom(SOCKET s, void* lpBuffers, DWORD dwBufferCount, DWORD* lpNumberOfBytesRecvd,
                                      DWORD* lpFlags, void* lpFrom, INT* lpFromlen, void* lpOverlapped,
                                      void* lpCompletionRoutine)
{
    (void)lpFlags;
    (void)lpCompletionRoutine;
    if (lpNumberOfBytesRecvd)
        *lpNumberOfBytesRecvd = 0;
    if (!lpBuffers || dwBufferCount == 0)
    {
        g_wsa_last_error = WSAEFAULT;
        return SOCKET_ERROR;
    }
    WS2_WSABUF* bufs = (WS2_WSABUF*)lpBuffers;
    INT n = ws2_recv_from(s, bufs[0].buf, (INT)bufs[0].len, lpFrom, lpFromlen, lpOverlapped != (void*)0);
    if (n == SOCKET_ERROR)
    {
        if (lpOverlapped != (void*)0 && g_wsa_last_error != WSAEWOULDBLOCK)
            ws2_complete_overlapped(s, lpOverlapped, 0ULL, WS2_STATUS_UNSUCCESSFUL);
        return SOCKET_ERROR;
    }
    if (lpNumberOfBytesRecvd)
        *lpNumberOfBytesRecvd = (DWORD)n;
    if (lpOverlapped != (void*)0)
        ws2_complete_overlapped(s, lpOverlapped, (unsigned long long)(DWORD)n, 0UL);
    return 0;
}

__declspec(dllexport) INT WSASendDisconnect(SOCKET s, void* lpOutboundDisconnectData)
{
    (void)lpOutboundDisconnectData;
    return shutdown(s, 1 /* SD_SEND */);
}

__declspec(dllexport) INT WSAConnect(SOCKET s, const void* name, INT namelen, void* lpCallerData, void* lpCalleeData,
                                     void* lpSQOS, void* lpGQOS)
{
    (void)lpCallerData;
    (void)lpCalleeData;
    (void)lpSQOS;
    (void)lpGQOS;
    return connect(s, name, namelen);
}

__declspec(dllexport) INT GetAddrInfoExW(const unsigned short* pName, const unsigned short* pServiceName,
                                         DWORD dwNameSpace, void* lpNspId, const void* hints, void** ppResult,
                                         void* timeout, void* lpOverlapped, void* lpCompletionRoutine,
                                         void** lpNameHandle)
{
    (void)dwNameSpace;
    (void)lpNspId;
    (void)timeout;
    (void)lpOverlapped;
    (void)lpCompletionRoutine;
    if (lpNameHandle)
        *lpNameHandle = (void*)0;
    return GetAddrInfoW(pName, pServiceName, hints, ppResult);
}

__declspec(dllexport) void FreeAddrInfoExW(void* pAddrInfoEx)
{
    FreeAddrInfoW(pAddrInfoEx);
}

__declspec(dllexport) INT GetAddrInfoExCancel(void** lpHandle)
{
    (void)lpHandle;
    return 0;
}
