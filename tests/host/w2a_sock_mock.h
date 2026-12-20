/* tests/host/w2a_sock_mock.h -- SYS_SOCKET_OP (153) mock shared by the
 * WinHTTP / WinINet host tests. Records every op and every byte sent so a
 * test can prove what went on the wire (or that nothing did), and lets the
 * test inject DNS / socket / connect / send failures and a canned server
 * reply. Op numbers mirror kernel/syscall/syscall.h kSockOp*.
 * Single-threaded test use only; all state is file-static. */
#ifndef DUETOS_W2A_SOCK_MOCK_H
#define DUETOS_W2A_SOCK_MOCK_H

#include <string.h>

#define W2A_SOP_CREATE 1
#define W2A_SOP_CONNECT 3
#define W2A_SOP_SENDTO 6
#define W2A_SOP_RECVFROM 7
#define W2A_SOP_CLOSE 9
#define W2A_SOP_RESOLVE_A 12

typedef struct
{
    int op_count[32];
    /* injected behaviour */
    long long resolve_rc;
    unsigned int resolve_ip_be;
    long long create_rc;
    long long connect_rc;
    /* <0 fails; otherwise the byte count is echoed */
    long long send_rc;
    /* nonzero: each send takes at most this many bytes (kernel stream clamp) */
    unsigned long send_cap;
    const char* reply;
    unsigned long reply_len;
    unsigned long reply_pos;
    /* observations */
    char wire[8192];
    unsigned long wire_len;
    unsigned char last_sockaddr[16];
} W2aSockMock;

static W2aSockMock g_w2a_sock;

static inline void w2a_sock_reset(void)
{
    memset(&g_w2a_sock, 0, sizeof(g_w2a_sock));
    g_w2a_sock.resolve_rc = 0;
    g_w2a_sock.resolve_ip_be = 0x0100007Fu; /* 127.0.0.1 */
    g_w2a_sock.create_rc = 5;
    g_w2a_sock.connect_rc = 0;
    g_w2a_sock.send_rc = 0;
}

static inline void w2a_sock_set_reply(const char* reply)
{
    g_w2a_sock.reply = reply;
    g_w2a_sock.reply_len = (unsigned long)strlen(reply);
    g_w2a_sock.reply_pos = 0;
}

static inline long long w2a_sock_op(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    (void)a1;
    (void)a4;
    (void)a5;
    if (op >= 0 && op < 32)
        ++g_w2a_sock.op_count[op];
    switch (op)
    {
    case W2A_SOP_RESOLVE_A:
        if (g_w2a_sock.resolve_rc == 0)
        {
            /* winhttp passes unsigned int*, wininet unsigned long*; both
             * are at least 4 bytes and zero-initialised by the caller. */
            unsigned int ip = g_w2a_sock.resolve_ip_be;
            memcpy((void*)(unsigned long long)a2, &ip, sizeof(ip));
        }
        return g_w2a_sock.resolve_rc;
    case W2A_SOP_CREATE:
        return g_w2a_sock.create_rc;
    case W2A_SOP_CONNECT:
        memcpy(g_w2a_sock.last_sockaddr, (const void*)(unsigned long long)a2, 16);
        return g_w2a_sock.connect_rc;
    case W2A_SOP_SENDTO:
    {
        if (g_w2a_sock.send_rc < 0)
            return g_w2a_sock.send_rc;
        const char* src = (const char*)(unsigned long long)a2;
        unsigned long n = (unsigned long)a3;
        if (g_w2a_sock.send_cap != 0 && n > g_w2a_sock.send_cap)
            n = g_w2a_sock.send_cap;
        for (unsigned long i = 0; i < n && g_w2a_sock.wire_len + 1 < sizeof(g_w2a_sock.wire); ++i)
            g_w2a_sock.wire[g_w2a_sock.wire_len++] = src[i];
        g_w2a_sock.wire[g_w2a_sock.wire_len] = 0;
        return (long long)n;
    }
    case W2A_SOP_RECVFROM:
    {
        if (!g_w2a_sock.reply)
            return 0;
        unsigned long room = (unsigned long)a3;
        unsigned long left = g_w2a_sock.reply_len - g_w2a_sock.reply_pos;
        unsigned long n = left < room ? left : room;
        memcpy((void*)(unsigned long long)a2, g_w2a_sock.reply + g_w2a_sock.reply_pos, n);
        g_w2a_sock.reply_pos += n;
        return (long long)n;
    }
    case W2A_SOP_CLOSE:
        return 0;
    default:
        return -1;
    }
}

#endif /* DUETOS_W2A_SOCK_MOCK_H */
