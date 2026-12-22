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
#define W2A_SOP_SETOPT 19

#define W2A_SEG_MAX 64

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
    /* segmented reply (used when seg_count > 0): each recv returns at most
     * one segment, and once all are drained recv returns recv_end (0 = the
     * peer closed, negative = the kernel's errno). */
    const char* seg[W2A_SEG_MAX];
    int seg_count;
    int seg_idx;
    unsigned long seg_off;
    long long recv_end;
    /* observations */
    int setopt_count;
    long long setopt_name[16];
    long long setopt_value[16];
    char wire[8192];
    unsigned long wire_len;
    unsigned char last_sockaddr[16];
    /* runs once, inside the next recv: stands for another thread acting while
     * the call is blocked */
    void (*on_recv)(void);
    void (*on_close)(void); /* the same, inside the next close */
    int stray_closes;       /* close of a socket create never returned */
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

static inline void w2a_sock_add_segment(const char* seg)
{
    if (g_w2a_sock.seg_count < W2A_SEG_MAX)
        g_w2a_sock.seg[g_w2a_sock.seg_count++] = seg;
}

/* Last value set for Winsock option `name`, or -1 when it was never set. */
static inline long long w2a_sock_option(long long name)
{
    long long v = -1;
    for (int i = 0; i < g_w2a_sock.setopt_count && i < 16; ++i)
    {
        if (g_w2a_sock.setopt_name[i] == name)
            v = g_w2a_sock.setopt_value[i];
    }
    return v;
}

static inline long long w2a_sock_op(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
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
    case W2A_SOP_SETOPT:
        if (g_w2a_sock.setopt_count < 16)
        {
            g_w2a_sock.setopt_name[g_w2a_sock.setopt_count] = a3;
            g_w2a_sock.setopt_value[g_w2a_sock.setopt_count] = a4;
            ++g_w2a_sock.setopt_count;
        }
        return 0;
    case W2A_SOP_RECVFROM:
    {
        if (g_w2a_sock.on_recv)
        {
            void (*hook)(void) = g_w2a_sock.on_recv;
            g_w2a_sock.on_recv = 0;
            hook();
        }
        if (g_w2a_sock.seg_count > 0)
        {
            if (g_w2a_sock.seg_idx >= g_w2a_sock.seg_count)
                return g_w2a_sock.recv_end;
            const char* seg = g_w2a_sock.seg[g_w2a_sock.seg_idx] + g_w2a_sock.seg_off;
            unsigned long n_seg = (unsigned long)strlen(seg);
            if (n_seg > (unsigned long)a3)
            {
                n_seg = (unsigned long)a3;
                g_w2a_sock.seg_off += n_seg;
            }
            else
            {
                ++g_w2a_sock.seg_idx;
                g_w2a_sock.seg_off = 0;
            }
            memcpy((void*)(unsigned long long)a2, seg, n_seg);
            return (long long)n_seg;
        }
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
        if (a1 != g_w2a_sock.create_rc)
            ++g_w2a_sock.stray_closes;
        if (g_w2a_sock.on_close)
        {
            void (*hook)(void) = g_w2a_sock.on_close;
            g_w2a_sock.on_close = 0;
            hook();
        }
        return 0;
    default:
        return -1;
    }
}

#endif /* DUETOS_W2A_SOCK_MOCK_H */
