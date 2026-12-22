/*
 * winhttp.dll — modern HTTP/1.1 client backed by SYS_SOCKET_OP (153).
 *
 * Drives real DNS resolve + TCP connect + HTTP/1.1 request/response
 * over the kernel socket pool. Failures are reported, never papered
 * over: DNS, socket, connect, send and receive errors make the call
 * return FALSE with the matching ERROR_WINHTTP_* last error, and no
 * response (status code or body) is ever synthesised.
 *
 * There is no TLS client in this DLL. A request opened with
 * WINHTTP_FLAG_SECURE fails in WinHttpSendRequest with
 * ERROR_WINHTTP_SECURE_FAILURE before any socket is created; it is
 * never downgraded to plaintext.
 */
typedef int BOOL;
typedef unsigned int DWORD;
typedef unsigned int SOCKET;
typedef void* HANDLE;
typedef unsigned short wchar_t16;

#include "../common/duet_http_framing.h"

#define WHTTP_INVALID_SOCK (~(SOCKET)0)
#define WHTTP_HANDLE_MAGIC 0x5000u
#define WHTTP_KIND_SESSION 1
#define WHTTP_KIND_CONNECT 2
#define WHTTP_KIND_REQUEST 3
#define WHTTP_POOL_SIZE 6
#define WHTTP_KIND_CLAIMED (-1) /* slot taken, not yet published */

/* Documented WinHttpSetTimeouts initial values. */
#define WHTTP_DEFAULT_SEND_MS 30000
#define WHTTP_DEFAULT_RECEIVE_MS 30000

#define WINHTTP_OPTION_SEND_TIMEOUT 5u
#define WINHTTP_OPTION_RECEIVE_TIMEOUT 6u

/* Winsock setsockopt constants, as the kernel's socket op takes them. */
#define WHTTP_SOL_SOCKET 0xFFFF
#define WHTTP_SO_SNDTIMEO 0x1005
#define WHTTP_SO_RCVTIMEO 0x1006
/* Kernel socket-op errno values that mean a timeout expired. */
#define WHTTP_K_EAGAIN (-11)
#define WHTTP_K_ETIMEDOUT (-110)

#define WINHTTP_FLAG_SECURE 0x00800000u
#define WHTTP_HEADERS_NUL_TERMINATED 0xFFFFFFFFu /* (DWORD)-1L header length */

#define WHTTP_ERROR_INVALID_HANDLE 6u
#define WHTTP_ERROR_INVALID_PARAMETER 87u
#define WHTTP_ERROR_INSUFFICIENT_BUFFER 122u
#define WHTTP_ERROR_TIMEOUT 12002u
#define WHTTP_ERROR_OPERATION_CANCELLED 12017u
#define WHTTP_ERROR_NAME_NOT_RESOLVED 12007u
#define WHTTP_ERROR_INCORRECT_HANDLE_STATE 12019u
#define WHTTP_ERROR_CANNOT_CONNECT 12029u
#define WHTTP_ERROR_CONNECTION_ERROR 12030u
#define WHTTP_ERROR_INVALID_SERVER_RESPONSE 12152u
#define WHTTP_ERROR_SECURE_FAILURE 12175u
#define WHTTP_ERROR_HEADER_SIZE_OVERFLOW 12182u

#ifndef DUETOS_WINHTTP_HOST_TEST
/* Per-thread last-error is kernel-owned (SYS_SETLASTERROR = 10), the same
 * slot kernel32!SetLastError writes; winhttp.dll has no import table. */
static void whttp_set_last_error(DWORD err)
{
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)10), "D"((long long)err) : "memory");
    (void)discard;
}

/* SYS_GETLASTERROR = 9, for the exports that return the error code itself. */
static DWORD whttp_get_last_error(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)9) : "memory");
    return (DWORD)rv;
}

static long long winhttp_sock_op(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    long long rv;
    register long long r10_reg __asm__("r10") = a3;
    register long long r8_reg __asm__("r8") = a4;
    register long long r9_reg __asm__("r9") = a5;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)153 /* SYS_SOCKET_OP */), "D"(op), "S"(a1), "d"(a2), "r"(r10_reg), "r"(r8_reg),
                       "r"(r9_reg)
                     : "memory");
    return rv;
}
#endif /* DUETOS_WINHTTP_HOST_TEST */

typedef struct
{
    int kind; /* first: slot claim and release are atomic on it */
    int parent_slot;
    char host[256];
    unsigned short port;
    char verb[16];
    char path[512];
    char extra_headers[512];
    /* extra_headers[0, added_hdr_len) came from WinHttpAddRequestHeaders and
     * persists across sends; anything after it belongs to the latest
     * WinHttpSendRequest and is dropped before a resend appends its own. */
    unsigned long added_hdr_len;
    SOCKET sock;
    int secure; /* WINHTTP_FLAG_SECURE: needs TLS, which this DLL lacks */
    int sent;
    int received;
    /* 0 = no timeout. Relaxed atomics: one thread may set them while another
     * opens a child handle, which copies them. */
    int send_ms;
    int receive_ms;
    int has_chunked_te;
    DWORD total_body_len;
    DWORD body_sent;
    DWORD error; /* sticky ERROR_WINHTTP_* once the request has failed */
    DWORD status_code;
    duet_http_head head;
    duet_http_body body;
    int rxlen;
    int rxpos;
    /* One recv returns at most 1500 bytes (the kernel's stage buffer); a larger
     * buffer only pushes the image past its 64 KiB preferred-base window. */
    unsigned char rxbuf[2048];
} WinHttpSlot;

static WinHttpSlot g_whttp_pool[WHTTP_POOL_SIZE];
/* Bumped when a slot is freed. A call that was blocked in recv compares it to
 * learn that another thread closed its handle, and then leaves the slot (free,
 * or already another handle's) alone. */
// GAP: covers the recv return path only - a recv copy into a reused slot, a close between the check and the slot writes, and failed connects/sends stay open; reference-count slots before relying on cross-thread close
static unsigned int g_whttp_generation[WHTTP_POOL_SIZE];

static unsigned int whttp_generation(const WinHttpSlot* slot)
{
    return __atomic_load_n(&g_whttp_generation[slot - g_whttp_pool], __ATOMIC_ACQUIRE);
}

static void whttp_zero(void* p, unsigned long n)
{
    unsigned char* b = (unsigned char*)p;
    for (unsigned long i = 0; i < n; ++i)
        b[i] = 0;
}

static void whttp_w2a(char* dst, unsigned long cap, const wchar_t16* src)
{
    if (!dst || cap == 0)
        return;
    unsigned long i = 0;
    if (src)
    {
        for (; i + 1 < cap && src[i] != 0; ++i)
            dst[i] = (char)(src[i] <= 0x7Fu ? src[i] : '?');
    }
    dst[i] = '\0';
}

/* Counted variant for caller header buffers: reads at most `count` wide
 * chars (or up to the NUL when count is (DWORD)-1L), never past either,
 * and never more than cap-1. */
static int whttp_w2a_n(char* dst, unsigned long cap, const wchar_t16* src, DWORD count)
{
    if (!dst || cap == 0)
        return 0;
    unsigned long i = 0;
    if (src)
    {
        const unsigned long limit = (count == WHTTP_HEADERS_NUL_TERMINATED) ? (cap - 1) : (unsigned long)count;
        for (; i + 1 < cap && i < limit && src[i] != 0; ++i)
            dst[i] = (char)(src[i] <= 0x7Fu ? src[i] : '?');
    }
    dst[i] = '\0';
    /* 0 when dst filled up with source chars left over: a clipped header
     * block can cut a Content-Length line short, so callers refuse it. */
    return !(src && i == cap - 1 && (count == WHTTP_HEADERS_NUL_TERMINATED || i < count) && src[i] != 0);
}

/* Record a request failure: sticky on the slot and in the thread's last
 * error. Always returns FALSE so callers can `return whttp_fail(...)`. */
static BOOL whttp_fail(WinHttpSlot* req, DWORD err)
{
    if (req)
        req->error = err;
    whttp_set_last_error(err);
    return 0;
}

static HANDLE whttp_make_handle(int kind, int slot)
{
    return (HANDLE)(unsigned long long)(WHTTP_HANDLE_MAGIC | ((unsigned)kind << 8) | (unsigned)(slot & 0xFF));
}

static int whttp_decode_handle(HANDLE h, int want_kind)
{
    unsigned long long v = (unsigned long long)h;
    if (v == 0 || v > 0xFFFFu || (v & 0xF000u) != WHTTP_HANDLE_MAGIC)
        return -1;
    int kind = (int)((v >> 8) & 0xFu);
    int slot = (int)(v & 0xFFu);
    if (kind == 0) /* what a free slot holds */
        return -1;
    /* Acquire: pairs with whttp_publish_slot, so the fields it set are visible. */
    if (slot < 0 || slot >= WHTTP_POOL_SIZE || __atomic_load_n(&g_whttp_pool[slot].kind, __ATOMIC_ACQUIRE) != kind)
        return -1;
    if (want_kind != 0 && kind != want_kind)
        return -1;
    return slot;
}

/* Claim a free slot with a compare-exchange so two threads cannot take the
 * same one. No handle names it until whttp_publish_slot. */
static int whttp_alloc_slot(void)
{
    for (int i = 0; i < WHTTP_POOL_SIZE; ++i)
    {
        WinHttpSlot* slot = &g_whttp_pool[i];
        int expected = 0;
        if (!__atomic_compare_exchange_n(&slot->kind, &expected, WHTTP_KIND_CLAIMED, 0, __ATOMIC_ACQUIRE,
                                         __ATOMIC_RELAXED))
            continue;
        whttp_zero((unsigned char*)slot + sizeof(slot->kind), sizeof(*slot) - sizeof(slot->kind));
        slot->parent_slot = -1;
        slot->sock = WHTTP_INVALID_SOCK;
        __atomic_store_n(&slot->send_ms, WHTTP_DEFAULT_SEND_MS, __ATOMIC_RELAXED);
        __atomic_store_n(&slot->receive_ms, WHTTP_DEFAULT_RECEIVE_MS, __ATOMIC_RELAXED);
        return i;
    }
    return -1;
}

/* All fields are set: make the claimed slot a live handle. */
static HANDLE whttp_publish_slot(int kind, int slot)
{
    __atomic_store_n(&g_whttp_pool[slot].kind, kind, __ATOMIC_RELEASE);
    return whttp_make_handle(kind, slot);
}

/* A CR or LF in a request-line or Host component would let the caller's
 * data add headers or a second request. */
static int whttp_has_line_break(const wchar_t16* s)
{
    for (; s && *s; ++s)
    {
        if (*s == '\r' || *s == '\n')
            return 1;
    }
    return 0;
}

static void whttp_close_socket(WinHttpSlot* req)
{
    if (req->sock != WHTTP_INVALID_SOCK)
    {
        winhttp_sock_op(9 /* kSockOpClose */, (long long)req->sock, 0, 0, 0, 0);
        req->sock = WHTTP_INVALID_SOCK;
    }
}

static void whttp_inherit_timeouts(WinHttpSlot* child, const WinHttpSlot* parent)
{
    __atomic_store_n(&child->send_ms, __atomic_load_n(&parent->send_ms, __ATOMIC_RELAXED), __ATOMIC_RELAXED);
    __atomic_store_n(&child->receive_ms, __atomic_load_n(&parent->receive_ms, __ATOMIC_RELAXED), __ATOMIC_RELAXED);
}

static void whttp_apply_timeouts(const WinHttpSlot* req)
{
    if (req->sock == WHTTP_INVALID_SOCK)
        return;
    winhttp_sock_op(19 /* kSockOpSetOpt */, (long long)req->sock, WHTTP_SOL_SOCKET, WHTTP_SO_SNDTIMEO,
                    __atomic_load_n(&req->send_ms, __ATOMIC_RELAXED), 0);
    winhttp_sock_op(19 /* kSockOpSetOpt */, (long long)req->sock, WHTTP_SOL_SOCKET, WHTTP_SO_RCVTIMEO,
                    __atomic_load_n(&req->receive_ms, __ATOMIC_RELAXED), 0);
}

/* Map a failed socket call (0 = the peer closed early) to a WinHTTP error. */
static DWORD whttp_io_error(long long rv)
{
    return (rv == WHTTP_K_ETIMEDOUT || rv == WHTTP_K_EAGAIN) ? WHTTP_ERROR_TIMEOUT : WHTTP_ERROR_CONNECTION_ERROR;
}

static int whttp_parse_ipv4(const char* s, unsigned int* out_be)
{
    unsigned char oct[4];
    int idx = 0;
    const char* p = s;
    while (idx < 4)
    {
        if (*p < '0' || *p > '9')
            return 0;
        unsigned val = 0;
        while (*p >= '0' && *p <= '9')
        {
            val = val * 10u + (unsigned)(*p - '0');
            if (val > 255u)
                return 0;
            ++p;
        }
        oct[idx++] = (unsigned char)val;
        if (idx < 4)
        {
            if (*p != '.')
                return 0;
            ++p;
        }
    }
    if (*p != '\0')
        return 0;
    *out_be = (unsigned int)oct[0] | ((unsigned int)oct[1] << 8) | ((unsigned int)oct[2] << 16) |
              ((unsigned int)oct[3] << 24);
    return 1;
}

/* Returns 1 when all of s fit, 0 when it was clipped. */
static int whttp_append(char* dst, unsigned long cap, unsigned long* pos, const char* s)
{
    while (s && *s && *pos + 1 < cap)
        dst[(*pos)++] = *s++;
    if (*pos < cap)
        dst[*pos] = '\0';
    return !(s && *s);
}

/* Append one caller header block and terminate it with CRLF, so blocks
 * from separate calls never run together into one header line. The block
 * is taken whole or not at all: returns 0 and leaves dst / *pos unchanged
 * when it does not fit. */
static int whttp_append_header_block(char* dst, unsigned long cap, unsigned long* pos, const char* s)
{
    if (!s || !*s)
        return 1;
    unsigned long n = 0;
    while (s[n])
        ++n;
    const unsigned long need = n + (s[n - 1] != '\n' ? 2u : 0u);
    if (*pos + need + 1 > cap)
        return 0;
    whttp_append(dst, cap, pos, s);
    if (dst[*pos - 1] != '\n')
        whttp_append(dst, cap, pos, "\r\n");
    return 1;
}

__declspec(dllexport) HANDLE WinHttpOpen(const wchar_t16* agent, DWORD accessType, const wchar_t16* proxy,
                                         const wchar_t16* bypass, DWORD flags)
{
    (void)agent;
    (void)accessType;
    (void)proxy;
    (void)bypass;
    (void)flags;
    int s = whttp_alloc_slot();
    return s >= 0 ? whttp_publish_slot(WHTTP_KIND_SESSION, s) : (HANDLE)0;
}

__declspec(dllexport) HANDLE WinHttpConnect(HANDLE h, const wchar_t16* server, unsigned short port, DWORD rsv)
{
    (void)rsv;
    if (whttp_has_line_break(server))
    {
        whttp_set_last_error(WHTTP_ERROR_INVALID_PARAMETER);
        return (HANDLE)0;
    }
    int ps = whttp_decode_handle(h, WHTTP_KIND_SESSION);
    int s = whttp_alloc_slot();
    if (s < 0)
        return (HANDLE)0;
    g_whttp_pool[s].parent_slot = ps;
    if (ps >= 0)
    {
        whttp_inherit_timeouts(&g_whttp_pool[s], &g_whttp_pool[ps]);
    }
    whttp_w2a(g_whttp_pool[s].host, sizeof(g_whttp_pool[s].host), server);
    g_whttp_pool[s].port = port ? port : 80u;
    return whttp_publish_slot(WHTTP_KIND_CONNECT, s);
}

__declspec(dllexport) HANDLE WinHttpOpenRequest(HANDLE h, const wchar_t16* verb, const wchar_t16* obj,
                                                const wchar_t16* ver, const wchar_t16* ref, const wchar_t16** types,
                                                DWORD flags)
{
    (void)ver;
    (void)ref;
    (void)types;
    if (whttp_has_line_break(verb) || whttp_has_line_break(obj))
    {
        whttp_set_last_error(WHTTP_ERROR_INVALID_PARAMETER);
        return (HANDLE)0;
    }
    int cs = whttp_decode_handle(h, WHTTP_KIND_CONNECT);
    int s = whttp_alloc_slot();
    if (s < 0)
        return (HANDLE)0;
    WinHttpSlot* req = &g_whttp_pool[s];
    req->parent_slot = cs;
    req->secure = (flags & WINHTTP_FLAG_SECURE) != 0;
    if (cs >= 0)
    {
        for (unsigned long i = 0; i < sizeof(req->host); ++i)
            req->host[i] = g_whttp_pool[cs].host[i];
        req->port = g_whttp_pool[cs].port;
        whttp_inherit_timeouts(req, &g_whttp_pool[cs]);
    }
    if (verb && verb[0])
        whttp_w2a(req->verb, sizeof(req->verb), verb);
    else
    {
        req->verb[0] = 'G';
        req->verb[1] = 'E';
        req->verb[2] = 'T';
        req->verb[3] = '\0';
    }
    if (obj && obj[0])
        whttp_w2a(req->path, sizeof(req->path), obj);
    else
    {
        req->path[0] = '/';
        req->path[1] = '\0';
    }
    return whttp_publish_slot(WHTTP_KIND_REQUEST, s);
}

/* The kernel clamps each stream send (1500 bytes) and returns the count sent:
 * loop until every byte is out; a zero or failed send is a failure. Returns 0
 * or the ERROR_WINHTTP_* code. */
static DWORD whttp_send_all(long long sock, const void* buf, unsigned long long len)
{
    const char* p = (const char*)buf;
    unsigned long long off = 0;
    while (off < len)
    {
        long long n = winhttp_sock_op(6 /* kSockOpSendto */, sock, (long long)(p + off), (long long)(len - off), 0, 0);
        if (n <= 0)
            return whttp_io_error(n);
        off += (unsigned long long)n;
    }
    return 0;
}

static int whttp_has_header_ci(const char* headers, const char* name)
{
    if (!headers || !name || !name[0])
        return 0;
    const char* line = headers;
    while (*line)
    {
        while (*line == ' ' || *line == '\t')
            ++line;
        unsigned long i = 0;
        while (name[i] != '\0')
        {
            char a = line[i];
            char b = name[i];
            if (a == '\0' || a == '\r' || a == '\n')
                break;
            if (a >= 'A' && a <= 'Z')
                a = (char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z')
                b = (char)(b - 'A' + 'a');
            if (a != b)
                break;
            ++i;
        }
        if (name[i] == '\0' && line[i] == ':')
            return 1;
        while (*line && *line != '\n')
            ++line;
        if (*line == '\n')
            ++line;
    }
    return 0;
}

static int whttp_append_u32(char* dst, unsigned long cap, unsigned long* pos, DWORD val)
{
    char tmp[16];
    int n = 0;
    if (val == 0u)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (val > 0u)
        {
            tmp[n++] = (char)('0' + (val % 10u));
            val /= 10u;
        }
    }
    if (*pos + (unsigned long)n + 1u > cap)
        return 0;
    while (n > 0)
        dst[(*pos)++] = tmp[--n];
    dst[*pos] = '\0';
    return 1;
}

__declspec(dllexport) BOOL WinHttpSendRequest(HANDLE h, const wchar_t16* hdrs, DWORD hlen, void* opt, DWORD ol,
                                              DWORD total, unsigned long long ctx)
{
    (void)ctx;
    int s = whttp_decode_handle(h, WHTTP_KIND_REQUEST);
    if (s < 0)
        return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INVALID_HANDLE);
    if ((ol > 0u && opt == (void*)0) || (total > 0u && ol > total))
        return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INVALID_PARAMETER);
    const DWORD effective_total = (total > 0u) ? total : ol;
    WinHttpSlot* req = &g_whttp_pool[s];
    /* A resend (e.g. after an auth challenge) starts from a clean
     * response state; a previous failure must not stick to it. */
    whttp_close_socket(req);
    req->error = 0;
    req->received = 0;
    req->status_code = 0;
    req->rxlen = 0;
    req->rxpos = 0;
    req->total_body_len = 0;
    req->body_sent = 0;
    req->has_chunked_te = 0;
    req->sent = 1;
    req->extra_headers[req->added_hdr_len] = '\0';
    if (hdrs && hlen != 0)
    {
        /* Caller headers are taken whole or the send is refused before any
         * socket exists (not sticky): a clipped block can cut a
         * Content-Length line short and the body would then be misframed. */
        char add[sizeof(req->extra_headers)];
        unsigned long pos = req->added_hdr_len;
        if (!whttp_w2a_n(add, sizeof(add), hdrs, hlen) ||
            !whttp_append_header_block(req->extra_headers, sizeof(req->extra_headers), &pos, add))
        {
            req->extra_headers[req->added_hdr_len] = '\0';
            req->sent = 0;
            return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INSUFFICIENT_BUFFER);
        }
    }

    /* GAP: no userland TLS client - revisit when an SChannel/TLS provider
     * exists. Until then refuse rather than send plaintext. */
    if (req->secure)
        return whttp_fail(req, WHTTP_ERROR_SECURE_FAILURE);

    const int has_cl = whttp_has_header_ci(req->extra_headers, "Content-Length");
    const int has_te = whttp_has_header_ci(req->extra_headers, "Transfer-Encoding");
    req->has_chunked_te = has_te;

    /* verb, path, host and extra_headers are bounded by the slot sizes, so
     * the block fits; a clipped block is still refused rather than sent with
     * the body behind it. */
    char wire[1536];
    unsigned long pos = 0;
    int fit = whttp_append(wire, sizeof(wire), &pos, req->verb);
    fit &= whttp_append(wire, sizeof(wire), &pos, " ");
    fit &= whttp_append(wire, sizeof(wire), &pos, req->path[0] == '/' ? req->path : "/");
    fit &= whttp_append(wire, sizeof(wire), &pos, " HTTP/1.1\r\nHost: ");
    fit &= whttp_append(wire, sizeof(wire), &pos, req->host);
    fit &= whttp_append(wire, sizeof(wire), &pos, "\r\nConnection: close\r\nUser-Agent: DuetOS-WinHTTP/1.0\r\n");
    if (effective_total > 0u && !has_cl && !has_te)
    {
        fit &= whttp_append(wire, sizeof(wire), &pos, "Content-Length: ");
        fit &= whttp_append_u32(wire, sizeof(wire), &pos, effective_total);
        fit &= whttp_append(wire, sizeof(wire), &pos, "\r\n");
    }
    if (req->extra_headers[0])
    {
        fit &= whttp_append(wire, sizeof(wire), &pos, req->extra_headers);
        if (pos >= 1 && wire[pos - 1] != '\n')
            fit &= whttp_append(wire, sizeof(wire), &pos, "\r\n");
    }
    fit &= whttp_append(wire, sizeof(wire), &pos, "\r\n");
    if (!fit)
        return whttp_fail(req, WHTTP_ERROR_INSUFFICIENT_BUFFER);

    unsigned int ip_be = 0;
    DWORD resolve_err = WHTTP_ERROR_NAME_NOT_RESOLVED;
    int resolved = whttp_parse_ipv4(req->host, &ip_be);
    if (!resolved && req->host[0] != '\0')
    {
        long long r = winhttp_sock_op(12 /* kSockOpResolveA */, (long long)req->host, (long long)&ip_be, 0, 0, 0);
        if (r == 0 && ip_be != 0)
            resolved = 1;
        else if (r == WHTTP_K_ETIMEDOUT)
            resolve_err = WHTTP_ERROR_TIMEOUT; /* nothing is known about the name */
    }
    if (!resolved)
        return whttp_fail(req, resolve_err);
    long long sock = winhttp_sock_op(1 /* kSockOpCreate */, 2 /* AF_INET */, 1 /* SOCK_STREAM */, 0, 0, 0);
    if (sock < 0)
        return whttp_fail(req, WHTTP_ERROR_CANNOT_CONNECT);
    req->sock = (SOCKET)sock;
    whttp_apply_timeouts(req);
    unsigned char sa[16];
    whttp_zero(sa, sizeof(sa));
    sa[0] = 2; /* AF_INET */
    sa[2] = (unsigned char)((req->port >> 8) & 0xFFu);
    sa[3] = (unsigned char)(req->port & 0xFFu);
    sa[4] = (unsigned char)(ip_be & 0xFFu);
    sa[5] = (unsigned char)((ip_be >> 8) & 0xFFu);
    sa[6] = (unsigned char)((ip_be >> 16) & 0xFFu);
    sa[7] = (unsigned char)((ip_be >> 24) & 0xFFu);
    if (winhttp_sock_op(3 /* kSockOpConnect */, sock, (long long)sa, 16, 0, 0) < 0)
    {
        whttp_close_socket(req);
        return whttp_fail(req, WHTTP_ERROR_CANNOT_CONNECT);
    }

    DWORD send_err = whttp_send_all(sock, wire, (unsigned long long)pos);
    if (send_err == 0 && opt && ol > 0)
        send_err = whttp_send_all(sock, opt, ol);
    if (send_err != 0)
    {
        whttp_close_socket(req);
        return whttp_fail(req, send_err);
    }
    req->total_body_len = effective_total;
    req->body_sent = ol;
    return 1;
}

__declspec(dllexport) BOOL WinHttpReceiveResponse(HANDLE h, void* rsv)
{
    (void)rsv;
    int s = whttp_decode_handle(h, WHTTP_KIND_REQUEST);
    if (s < 0)
        return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INVALID_HANDLE);
    WinHttpSlot* req = &g_whttp_pool[s];
    if (req->error)
        return whttp_fail(req, req->error);
    if (req->received)
        return 1;
    if (!req->sent || req->sock == WHTTP_INVALID_SOCK)
        return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INCORRECT_HANDLE_STATE);
    /* A server may split the head anywhere: read until the blank line. */
    duet_http_head_init(&req->head);
    req->rxlen = 0;
    req->rxpos = 0;
    DWORD err = 0;
    const unsigned int generation = whttp_generation(req);
    for (;;)
    {
        long long got = winhttp_sock_op(7 /* kSockOpRecvfrom */, (long long)req->sock, (long long)req->rxbuf,
                                        sizeof(req->rxbuf), 0, 0);
        if (whttp_generation(req) != generation)
            return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_OPERATION_CANCELLED);
        if (got <= 0)
        {
            err = whttp_io_error(got);
            break;
        }
        if (got > (long long)sizeof(req->rxbuf))
            got = (long long)sizeof(req->rxbuf);
        unsigned long used = 0;
        const int r = duet_http_head_feed(&req->head, req->rxbuf, (unsigned long)got, &used);
        if (r == DUET_HTTP_MORE)
            continue;
        if (r == DUET_HTTP_DONE)
        {
            req->rxlen = (int)got;
            req->rxpos = (int)used;
        }
        else
            err = (r == DUET_HTTP_TOO_LARGE) ? WHTTP_ERROR_HEADER_SIZE_OVERFLOW : WHTTP_ERROR_INVALID_SERVER_RESPONSE;
        break;
    }
    if (err != 0)
    {
        whttp_close_socket(req);
        return whttp_fail(req, err);
    }
    const int head_request = req->verb[0] == 'H' && req->verb[1] == 'E' && req->verb[2] == 'A' && req->verb[3] == 'D' &&
                             req->verb[4] == '\0';
    duet_http_body_init(&req->body, &req->head, head_request);
    req->status_code = req->head.status;
    req->received = 1;
    return 1;
}

/* Refill the drained receive buffer. 1 = bytes to decode, 0 = the body is
 * complete, -1 = failed (error recorded). */
static int whttp_fill(WinHttpSlot* req)
{
    if (req->body.done)
        return 0;
    if (req->sock == WHTTP_INVALID_SOCK)
    {
        whttp_fail(req, WHTTP_ERROR_CONNECTION_ERROR);
        return -1;
    }
    const unsigned int generation = whttp_generation(req);
    long long got =
        winhttp_sock_op(7 /* kSockOpRecvfrom */, (long long)req->sock, (long long)req->rxbuf, sizeof(req->rxbuf), 0, 0);
    if (whttp_generation(req) != generation)
    {
        whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_OPERATION_CANCELLED);
        return -1;
    }
    if (got > 0)
    {
        req->rxpos = 0;
        req->rxlen = got > (long long)sizeof(req->rxbuf) ? (int)sizeof(req->rxbuf) : (int)got;
        return 1;
    }
    if (got == 0 && duet_http_body_close_is_end(&req->body))
    {
        req->body.done = 1;
        return 0;
    }
    /* A reset, a timeout, or a close before the declared end: the download
     * is incomplete and must not look finished. */
    whttp_close_socket(req);
    whttp_fail(req, whttp_io_error(got));
    return -1;
}

__declspec(dllexport) BOOL WinHttpReadData(HANDLE h, void* buf, DWORD cb, DWORD* read)
{
    if (read)
        *read = 0;
    if (buf == (void*)0 || cb == 0)
        return 1;
    int s = whttp_decode_handle(h, WHTTP_KIND_REQUEST);
    if (s < 0)
        return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INVALID_HANDLE);
    WinHttpSlot* req = &g_whttp_pool[s];
    if (req->error)
        return whttp_fail(req, req->error);
    if (!req->received && !WinHttpReceiveResponse(h, (void*)0))
        return 0;
    for (;;)
    {
        if (req->rxpos < req->rxlen)
        {
            unsigned long used = 0;
            const unsigned long n =
                duet_http_body_decode(&req->body, req->rxbuf + req->rxpos, (unsigned long)(req->rxlen - req->rxpos),
                                      (unsigned char*)buf, cb, &used);
            req->rxpos += (int)used;
            if (n > 0)
            {
                if (read)
                    *read = (DWORD)n;
                return 1;
            }
            if (req->body.bad)
                return whttp_fail(req, WHTTP_ERROR_INVALID_SERVER_RESPONSE);
        }
        const int r = whttp_fill(req);
        if (r <= 0)
            return r == 0;
    }
}

__declspec(dllexport) BOOL WinHttpCloseHandle(HANDLE h)
{
    int s = whttp_decode_handle(h, 0);
    if (s >= 0)
    {
        WinHttpSlot* slot = &g_whttp_pool[s];
        /* Of two threads that close one handle, one gets the slot. The other
         * must not close the socket again, nor free the slot once it is
         * someone else's. */
        int kind = (int)(((unsigned long long)h >> 8) & 0xFu);
        if (!__atomic_compare_exchange_n(&slot->kind, &kind, WHTTP_KIND_CLAIMED, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return 1;
        /* Before the close: that is what wakes a thread blocked in recv. */
        __atomic_add_fetch(&g_whttp_generation[s], 1, __ATOMIC_RELEASE);
        whttp_close_socket(slot);
        whttp_zero((unsigned char*)slot + sizeof(slot->kind), sizeof(*slot) - sizeof(slot->kind));
        slot->sock = WHTTP_INVALID_SOCK; /* zero is a real socket index */
        __atomic_store_n(&slot->kind, 0, __ATOMIC_RELEASE);
    }
    return 1;
}

/* Blocks until body bytes are buffered; 0 available means the response is
 * complete, never merely that the buffer ran dry. */
__declspec(dllexport) BOOL WinHttpQueryDataAvailable(HANDLE h, DWORD* avail)
{
    if (avail)
        *avail = 0;
    int s = whttp_decode_handle(h, WHTTP_KIND_REQUEST);
    if (s < 0)
        return 0;
    WinHttpSlot* req = &g_whttp_pool[s];
    if (req->error)
        return whttp_fail(req, req->error);
    if (!req->received && !WinHttpReceiveResponse(h, (void*)0))
        return 0;
    for (;;)
    {
        if (req->rxpos < req->rxlen)
        {
            duet_http_body peek = req->body;
            unsigned long used = 0;
            const unsigned long left = (unsigned long)(req->rxlen - req->rxpos);
            const unsigned long n =
                duet_http_body_decode(&peek, req->rxbuf + req->rxpos, left, (unsigned char*)0, left, &used);
            if (n > 0)
            {
                if (avail)
                    *avail = (DWORD)n;
                return 1;
            }
            /* Framing only: consume it and look further. */
            req->body = peek;
            req->rxpos += (int)used;
            if (req->body.bad)
                return whttp_fail(req, WHTTP_ERROR_INVALID_SERVER_RESPONSE);
        }
        const int r = whttp_fill(req);
        if (r <= 0)
            return r == 0;
    }
}

__declspec(dllexport) BOOL WinHttpQueryHeaders(HANDLE h, DWORD info_level, const wchar_t16* name, void* buf, DWORD* len,
                                               DWORD* idx)
{
    (void)name;
    if (idx)
        *idx = 0;
    int s = whttp_decode_handle(h, WHTTP_KIND_REQUEST);
    if (s < 0 || !len)
        return 0;
    WinHttpSlot* req = &g_whttp_pool[s];
    DWORD base_level = info_level & 0xFFFFu;
    if (base_level == 19u /* WINHTTP_QUERY_STATUS_CODE */)
    {
        /* Only a parsed response has a status; never invent one. */
        if (!req->received || req->status_code == 0)
            return whttp_fail((WinHttpSlot*)0, req->error ? req->error : WHTTP_ERROR_INCORRECT_HANDLE_STATE);
        if ((info_level & 0x20000000u /* WINHTTP_QUERY_FLAG_NUMBER */) != 0)
        {
            if (buf && *len >= 4u)
            {
                *(DWORD*)buf = req->status_code;
                *len = 4u;
                return 1;
            }
            *len = 4u;
            return 0;
        }
        DWORD sc = req->status_code;
        wchar_t16 digits[4];
        digits[0] = (wchar_t16)('0' + (sc / 100u) % 10u);
        digits[1] = (wchar_t16)('0' + (sc / 10u) % 10u);
        digits[2] = (wchar_t16)('0' + (sc % 10u));
        digits[3] = 0;
        if (buf && *len >= 8u)
        {
            wchar_t16* w = (wchar_t16*)buf;
            for (int i = 0; i < 4; ++i)
                w[i] = digits[i];
            *len = 6u;
            return 1;
        }
        *len = 8u;
        return 0;
    }
    *len = 0;
    return 0;
}

__declspec(dllexport) BOOL WinHttpAddRequestHeaders(HANDLE h, const wchar_t16* hdrs, DWORD len, DWORD modifiers)
{
    (void)modifiers;
    int s = whttp_decode_handle(h, WHTTP_KIND_REQUEST);
    if (s >= 0 && hdrs && len != 0)
    {
        WinHttpSlot* req = &g_whttp_pool[s];
        char add[sizeof(req->extra_headers)];
        unsigned long pos = req->added_hdr_len;
        req->extra_headers[pos] = '\0';
        /* Taken whole or not at all; nothing is stored on failure. */
        if (!whttp_w2a_n(add, sizeof(add), hdrs, len) ||
            !whttp_append_header_block(req->extra_headers, sizeof(req->extra_headers), &pos, add))
            return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INSUFFICIENT_BUFFER);
        req->added_hdr_len = pos;
    }
    return 1;
}

__declspec(dllexport) BOOL WinHttpSetOption(HANDLE h, DWORD opt, const void* val, DWORD len)
{
    if (opt != WINHTTP_OPTION_SEND_TIMEOUT && opt != WINHTTP_OPTION_RECEIVE_TIMEOUT)
        return 1;
    int s = whttp_decode_handle(h, 0);
    if (s < 0)
        return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INVALID_HANDLE);
    if (val == (const void*)0 || len < sizeof(DWORD))
        return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INVALID_PARAMETER);
    /* 0 and 0xFFFFFFFF both mean no timeout. */
    const DWORD ms = *(const DWORD*)val;
    const int clamped = ms == 0xFFFFFFFFu ? 0 : ms > 0x7FFFFFFFu ? 0x7FFFFFFF : (int)ms;
    WinHttpSlot* slot = &g_whttp_pool[s];
    if (opt == WINHTTP_OPTION_SEND_TIMEOUT)
        __atomic_store_n(&slot->send_ms, clamped, __ATOMIC_RELAXED);
    else
        __atomic_store_n(&slot->receive_ms, clamped, __ATOMIC_RELAXED);
    whttp_apply_timeouts(slot);
    return 1;
}

__declspec(dllexport) BOOL WinHttpQueryOption(HANDLE h, DWORD opt, void* val, DWORD* len)
{
    (void)h;
    (void)opt;
    (void)val;
    if (len)
        *len = 0;
    return 0;
}

__declspec(dllexport) BOOL WinHttpSetTimeouts(HANDLE h, int resolve, int connect, int send, int receive)
{
    int s = whttp_decode_handle(h, 0);
    if (s < 0)
        return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INVALID_HANDLE);
    /* 0 and -1 mean no timeout; other negatives are errors. */
    if (resolve < -1 || connect < -1 || send < -1 || receive < -1)
        return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INVALID_PARAMETER);
    // GAP: resolve and connect timeouts are accepted but the kernel uses its own fixed limits (3 s / 10 s) - add a per-socket connect timeout when a caller needs a different one
    WinHttpSlot* slot = &g_whttp_pool[s];
    __atomic_store_n(&slot->send_ms, send > 0 ? send : 0, __ATOMIC_RELAXED);
    __atomic_store_n(&slot->receive_ms, receive > 0 ? receive : 0, __ATOMIC_RELAXED);
    whttp_apply_timeouts(slot);
    return 1;
}

__declspec(dllexport) BOOL WinHttpSetStatusCallback(HANDLE h, void* cb, DWORD flags, unsigned long long rsv)
{
    (void)h;
    (void)cb;
    (void)flags;
    (void)rsv;
    return 1;
}

__declspec(dllexport) BOOL WinHttpCheckPlatform(void)
{
    return 1;
}

/* URL_COMPONENTS layout (Win32):
 *   +0   DWORD dwStructSize
 *   +8   LPWSTR lpszScheme
 *   +16  DWORD  dwSchemeLength
 *   +20  INTERNET_SCHEME nScheme
 *   +24  LPWSTR lpszHostName
 *   +32  DWORD  dwHostNameLength
 *   +36  WORD   nPort
 *   +40  LPWSTR lpszUserName
 *   +48  DWORD  dwUserNameLength
 *   +56  LPWSTR lpszPassword
 *   +64  DWORD  dwPasswordLength
 *   +72  LPWSTR lpszUrlPath
 *   +80  DWORD  dwUrlPathLength
 *   +88  LPWSTR lpszExtraInfo
 *   +96  DWORD  dwExtraInfoLength
 *
 * For each (lpsz, dwLen) pair the documented protocol is:
 *   - if lpsz is NULL: caller wants the lengths only.
 *   - if lpsz is non-NULL && dwLen == 0: lpsz is a NUL-terminated
 *     output buffer; we set lpsz to point at the URL substring and
 *     write the length to dwLen.
 * v0 implements "pointer-into-URL" for both modes (real WinHTTP
 * also uses this protocol — the URL string must remain live until
 * the components are consumed).
 */
__declspec(dllexport) BOOL WinHttpCrackUrl(const wchar_t16* url, DWORD len, DWORD flags, void* components)
{
    (void)flags;
    if (!url || !components)
        return 0;
    if (len == 0)
        for (len = 0; url[len]; ++len)
            ;
    DWORD i = 0;
    /* Scheme: chars up to ':' followed by "//". */
    DWORD scheme_off = 0;
    DWORD scheme_len = 0;
    int n_scheme = 0; /* INTERNET_SCHEME_HTTP = 1, HTTPS = 2, FTP = 3, FILE = 6 */
    DWORD port_default = 80;
    while (i < len && url[i] != ':')
        ++i;
    if (i + 2 < len && url[i] == ':' && url[i + 1] == '/' && url[i + 2] == '/')
    {
        scheme_len = i;
        /* Sniff scheme name. */
        if (scheme_len == 4 && (url[0] == 'h' || url[0] == 'H'))
        {
            n_scheme = 1; /* http */
            port_default = 80;
        }
        else if (scheme_len == 5 && (url[0] == 'h' || url[0] == 'H'))
        {
            n_scheme = 2; /* https */
            port_default = 443;
        }
        else if (scheme_len == 3 && (url[0] == 'f' || url[0] == 'F') && (url[1] == 't' || url[1] == 'T'))
        {
            n_scheme = 3; /* ftp */
            port_default = 21;
        }
        else if (scheme_len == 4 && (url[0] == 'f' || url[0] == 'F'))
        {
            n_scheme = 6; /* file */
            port_default = 0;
        }
        i += 3;
    }
    else
    {
        i = 0;
    }
    /* Optional userinfo: chars up to '@', stop at '/' or '?' or '#'. */
    DWORD user_off = 0, user_len = 0;
    DWORD pass_off = 0, pass_len = 0;
    DWORD scan = i;
    DWORD at_pos = (DWORD)-1;
    while (scan < len && url[scan] != '/' && url[scan] != '?' && url[scan] != '#')
    {
        if (url[scan] == '@')
            at_pos = scan;
        ++scan;
    }
    if (at_pos != (DWORD)-1)
    {
        DWORD colon = (DWORD)-1;
        for (DWORD j = i; j < at_pos; ++j)
        {
            if (url[j] == ':')
            {
                colon = j;
                break;
            }
        }
        if (colon != (DWORD)-1)
        {
            user_off = i;
            user_len = colon - i;
            pass_off = colon + 1;
            pass_len = at_pos - colon - 1;
        }
        else
        {
            user_off = i;
            user_len = at_pos - i;
        }
        i = at_pos + 1;
    }
    /* Host: up to ':' (port), '/' (path), '?' (query), '#' (frag), or end. */
    DWORD host_off = i;
    while (i < len && url[i] != ':' && url[i] != '/' && url[i] != '?' && url[i] != '#')
        ++i;
    DWORD host_len = i - host_off;
    /* Optional port. */
    unsigned short port = (unsigned short)port_default;
    if (i < len && url[i] == ':')
    {
        ++i;
        unsigned int p = 0;
        while (i < len && url[i] >= '0' && url[i] <= '9')
        {
            p = p * 10 + (unsigned int)(url[i] - '0');
            ++i;
        }
        if (p > 0xFFFF)
            p = 0xFFFF;
        port = (unsigned short)p;
    }
    /* Path: up to '?' or '#' or end. */
    DWORD path_off = i;
    while (i < len && url[i] != '?' && url[i] != '#')
        ++i;
    DWORD path_len = i - path_off;
    /* Extra: '?...' or '#...' to end. */
    DWORD extra_off = i;
    DWORD extra_len = len - i;
    /* Write into URL_COMPONENTS. */
    unsigned char* c = (unsigned char*)components;
    /* Helper to write a (ptr, len) pair, honouring the "pointer-into-URL"
     * convention. The component is written iff the structure carried a
     * non-NULL pointer or a non-zero length pre-call. */
    typedef struct
    {
        unsigned char ptr_off;
        unsigned char len_off;
    } Field;
    Field fields[] = {
        {8, 16}, {24, 32}, {40, 48}, {56, 64}, {72, 80}, {88, 96},
    };
    DWORD offs[] = {scheme_off, host_off, user_off, pass_off, path_off, extra_off};
    DWORD lens[] = {scheme_len, host_len, user_len, pass_len, path_len, extra_len};
    for (int f = 0; f < 6; ++f)
    {
        const wchar_t16** pp = (const wchar_t16**)(c + fields[f].ptr_off);
        DWORD* pl = (DWORD*)(c + fields[f].len_off);
        if (*pp == (const wchar_t16*)0 && *pl == 0)
            continue; /* component not requested */
        *pp = (const wchar_t16*)(url + offs[f]);
        *pl = lens[f];
    }
    /* nPort at +36 (WORD). */
    *(unsigned short*)(c + 36) = port;
    /* nScheme at +20 (INTERNET_SCHEME = enum, int-sized). */
    *(int*)(c + 20) = n_scheme;
    return 1;
}

/* WinHttpQueryAuthSchemes — auth-mechanism probe. v0 reports
 * "no auth schemes" so callers fall through to anonymous. */
__declspec(dllexport) BOOL WinHttpQueryAuthSchemes(HANDLE h, DWORD* supported, DWORD* first, DWORD* target)
{
    (void)h;
    if (supported)
        *supported = 0;
    if (first)
        *first = 0;
    if (target)
        *target = 0;
    return 0;
}

__declspec(dllexport) BOOL WinHttpSetCredentials(HANDLE h, DWORD auth_targets, DWORD auth_scheme, const wchar_t16* user,
                                                 const wchar_t16* pass, void* p_auth_params)
{
    (void)h;
    (void)auth_targets;
    (void)auth_scheme;
    (void)user;
    (void)pass;
    (void)p_auth_params;
    return 1;
}

__declspec(dllexport) BOOL WinHttpDetectAutoProxyConfigUrl(DWORD detect_flags, wchar_t16** url)
{
    (void)detect_flags;
    if (url)
        *url = (wchar_t16*)0;
    return 0;
}

__declspec(dllexport) BOOL WinHttpGetIEProxyConfigForCurrentUser(void* config)
{
    if (config)
    {
        unsigned char* p = (unsigned char*)config;
        for (int i = 0; i < 32; ++i)
            p[i] = 0;
    }
    return 1;
}

__declspec(dllexport) BOOL WinHttpGetProxyForUrl(HANDLE session, const wchar_t16* url, void* p_auto_proxy_options,
                                                 void* p_proxy_info)
{
    (void)session;
    (void)url;
    (void)p_auto_proxy_options;
    if (p_proxy_info)
    {
        unsigned char* p = (unsigned char*)p_proxy_info;
        for (int i = 0; i < 24; ++i)
            p[i] = 0;
    }
    return 0;
}

__declspec(dllexport) BOOL WinHttpGetDefaultProxyConfiguration(void* p_proxy_info)
{
    if (p_proxy_info)
    {
        unsigned char* p = (unsigned char*)p_proxy_info;
        for (int i = 0; i < 24; ++i)
            p[i] = 0;
    }
    return 1;
}

__declspec(dllexport) BOOL WinHttpSetDefaultProxyConfiguration(void* p_proxy_info)
{
    (void)p_proxy_info;
    return 1;
}

__declspec(dllexport) BOOL WinHttpResetAutoProxy(HANDLE session, DWORD flags)
{
    (void)session;
    (void)flags;
    return 1;
}

/* WinHttpCreateUrl — assemble URL from components. v0 reports
 * 0-length / failure. */
__declspec(dllexport) BOOL WinHttpCreateUrl(void* components, DWORD flags, wchar_t16* url, DWORD* url_len)
{
    (void)components;
    (void)flags;
    if (url && url_len && *url_len > 0)
        url[0] = 0;
    if (url_len)
        *url_len = 0;
    return 0;
}

/* WinHttpTimeFromSystemTime / WinHttpTimeToSystemTime — RFC 1123
 * date conversion. SYSTEMTIME is 8 WORDs (Year, Month [1-12],
 * DayOfWeek [0=Sun], Day, Hour, Minute, Second, Milliseconds).
 * The HTTP-date string is fixed-width "Wkd, DD Mon YYYY HH:MM:SS GMT"
 * = 29 chars + NUL. The output buffer must accommodate at least
 * WINHTTP_TIME_FORMAT_BUFSIZE (= 62 bytes / 31 wchars per docs). */
static const char* k_dow_short[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
static const char* k_mon_short[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};

static int month_index(const char* name)
{
    for (int m = 0; m < 12; ++m)
    {
        if (name[0] == k_mon_short[m][0] && name[1] == k_mon_short[m][1] && name[2] == k_mon_short[m][2])
            return m + 1;
    }
    return 0;
}

__declspec(dllexport) BOOL WinHttpTimeFromSystemTime(const void* time_st, wchar_t16* http_time)
{
    if (!time_st || !http_time)
        return 0;
    const unsigned short* st = (const unsigned short*)time_st;
    unsigned short year = st[0];
    unsigned short month = st[1];
    unsigned short dow = st[2];
    unsigned short day = st[3];
    unsigned short hour = st[4];
    unsigned short min = st[5];
    unsigned short sec = st[6];
    if (month < 1 || month > 12 || dow > 6)
        return 0;
    char buf[32];
    const char* dow_s = k_dow_short[dow];
    const char* mon_s = k_mon_short[month - 1];
    int p = 0;
    buf[p++] = dow_s[0];
    buf[p++] = dow_s[1];
    buf[p++] = dow_s[2];
    buf[p++] = ',';
    buf[p++] = ' ';
    buf[p++] = '0' + (day / 10);
    buf[p++] = '0' + (day % 10);
    buf[p++] = ' ';
    buf[p++] = mon_s[0];
    buf[p++] = mon_s[1];
    buf[p++] = mon_s[2];
    buf[p++] = ' ';
    buf[p++] = '0' + (year / 1000) % 10;
    buf[p++] = '0' + (year / 100) % 10;
    buf[p++] = '0' + (year / 10) % 10;
    buf[p++] = '0' + year % 10;
    buf[p++] = ' ';
    buf[p++] = '0' + (hour / 10) % 10;
    buf[p++] = '0' + hour % 10;
    buf[p++] = ':';
    buf[p++] = '0' + (min / 10) % 10;
    buf[p++] = '0' + min % 10;
    buf[p++] = ':';
    buf[p++] = '0' + (sec / 10) % 10;
    buf[p++] = '0' + sec % 10;
    buf[p++] = ' ';
    buf[p++] = 'G';
    buf[p++] = 'M';
    buf[p++] = 'T';
    buf[p] = 0;
    for (int i = 0; i <= p; ++i)
        http_time[i] = (wchar_t16)(unsigned char)buf[i];
    return 1;
}

__declspec(dllexport) BOOL WinHttpTimeToSystemTime(const wchar_t16* http_time, void* time_st)
{
    if (!http_time || !time_st)
        return 0;
    unsigned short* st = (unsigned short*)time_st;
    for (int i = 0; i < 8; ++i)
        st[i] = 0;
    /* Skip leading day-of-week + ',' + space.  Tolerate either
     * "Wkd, " or "Weekday, " or no day-of-week at all (date-first). */
    int i = 0;
    while (http_time[i] && http_time[i] != ',')
        ++i;
    if (http_time[i] == ',')
    {
        ++i;
        while (http_time[i] == ' ')
            ++i;
    }
    else
    {
        i = 0;
    }
    /* DD or D-of-month, 1-2 digits */
    if (http_time[i] < '0' || http_time[i] > '9')
        return 0;
    unsigned short day = (unsigned short)(http_time[i++] - '0');
    if (http_time[i] >= '0' && http_time[i] <= '9')
        day = (unsigned short)(day * 10 + (http_time[i++] - '0'));
    while (http_time[i] == ' ' || http_time[i] == '-')
        ++i;
    /* Mon */
    char mon_buf[3];
    if (!http_time[i] || !http_time[i + 1] || !http_time[i + 2])
        return 0;
    mon_buf[0] = (char)http_time[i];
    mon_buf[1] = (char)http_time[i + 1];
    mon_buf[2] = (char)http_time[i + 2];
    int m = month_index(mon_buf);
    if (m == 0)
        return 0;
    i += 3;
    while (http_time[i] == ' ' || http_time[i] == '-')
        ++i;
    /* YYYY (or YY — interpret as 1900+YY for [70, 99], 2000+YY otherwise) */
    if (http_time[i] < '0' || http_time[i] > '9')
        return 0;
    unsigned int year = 0;
    int year_digits = 0;
    while (http_time[i] >= '0' && http_time[i] <= '9' && year_digits < 4)
    {
        year = year * 10 + (unsigned int)(http_time[i++] - '0');
        ++year_digits;
    }
    if (year_digits == 2)
        year += (year >= 70) ? 1900 : 2000;
    while (http_time[i] == ' ')
        ++i;
    /* HH:MM:SS */
    if (http_time[i] < '0' || http_time[i] > '9')
        return 0;
    unsigned short hh = (unsigned short)(http_time[i++] - '0');
    if (http_time[i] >= '0' && http_time[i] <= '9')
        hh = (unsigned short)(hh * 10 + (http_time[i++] - '0'));
    if (http_time[i] != ':')
        return 0;
    ++i;
    unsigned short mm = (unsigned short)(http_time[i++] - '0');
    if (http_time[i] >= '0' && http_time[i] <= '9')
        mm = (unsigned short)(mm * 10 + (http_time[i++] - '0'));
    if (http_time[i] != ':')
        return 0;
    ++i;
    unsigned short ss = (unsigned short)(http_time[i++] - '0');
    if (http_time[i] >= '0' && http_time[i] <= '9')
        ss = (unsigned short)(ss * 10 + (http_time[i++] - '0'));
    st[0] = (unsigned short)year;
    st[1] = (unsigned short)m;
    /* DayOfWeek — recompute via Zeller's congruence so the field
     * is correct even when the input omitted the leading "Wkd,". */
    {
        int Y = (int)year;
        int M = m;
        int D = day;
        if (M < 3)
        {
            M += 12;
            Y -= 1;
        }
        int K = Y % 100;
        int J = Y / 100;
        int h = (D + (13 * (M + 1)) / 5 + K + K / 4 + J / 4 + 5 * J) % 7;
        /* Zeller's h: 0=Sat,1=Sun,2=Mon,...,6=Fri. SYSTEMTIME wants 0=Sun. */
        int dow = (h + 6) % 7;
        st[2] = (unsigned short)dow;
    }
    st[3] = day;
    st[4] = hh;
    st[5] = mm;
    st[6] = ss;
    st[7] = 0;
    return 1;
}

/* WinHttpReadDataEx — extended read variant. */
__declspec(dllexport) DWORD WinHttpReadDataEx(HANDLE h, void* buf, DWORD cb, DWORD* read, unsigned long long flags,
                                              DWORD prop_buf_size, const void* prop_buf)
{
    (void)flags;
    (void)prop_buf_size;
    (void)prop_buf;
    /* The result is a Win32 error code, ERROR_SUCCESS (0) included. */
    return WinHttpReadData(h, buf, cb, read) ? 0 : whttp_get_last_error();
}

/* WinHttpWriteData — transmit streamed request-body bytes on the live request
 * socket, enforcing handle state, declared Content-Length bounds, and real
 * socket I/O errors. */
__declspec(dllexport) BOOL WinHttpWriteData(HANDLE h, const void* buf, DWORD cb, DWORD* written)
{
    if (written)
        *written = 0u;
    int s = whttp_decode_handle(h, WHTTP_KIND_REQUEST);
    if (s < 0)
        return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INVALID_HANDLE);
    WinHttpSlot* req = &g_whttp_pool[s];
    if (req->error)
        return whttp_fail(req, req->error);
    if (!req->sent || req->received || req->sock == WHTTP_INVALID_SOCK)
        return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INCORRECT_HANDLE_STATE);
    if (cb == 0u)
        return 1;
    if (buf == (const void*)0)
        return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INVALID_PARAMETER);
    if (!req->has_chunked_te && (req->body_sent > req->total_body_len || cb > req->total_body_len - req->body_sent))
        return whttp_fail((WinHttpSlot*)0, WHTTP_ERROR_INVALID_PARAMETER);
    const DWORD send_err = whttp_send_all((long long)req->sock, buf, (unsigned long long)cb);
    if (send_err != 0)
    {
        whttp_close_socket(req);
        return whttp_fail(req, send_err);
    }
    req->body_sent += cb;
    if (written)
        *written = cb;
    return 1;
}

__declspec(dllexport) BOOL WinHttpQueryDataAvailable2(HANDLE h, DWORD* avail)
{
    (void)h;
    if (avail)
        *avail = 0;
    return 1;
}

/* WinHttpWebSocketCompleteUpgrade etc. — WebSocket support. v0
 * has no WS layer; report failure. */
__declspec(dllexport) HANDLE WinHttpWebSocketCompleteUpgrade(HANDLE h, unsigned long long ctx)
{
    (void)h;
    (void)ctx;
    return (HANDLE)0;
}

__declspec(dllexport) DWORD WinHttpWebSocketSend(HANDLE h, int buf_type, void* buf, DWORD cb)
{
    (void)h;
    (void)buf_type;
    (void)buf;
    (void)cb;
    return 0xC0000002UL;
}

__declspec(dllexport) DWORD WinHttpWebSocketReceive(HANDLE h, void* buf, DWORD cb, DWORD* read, int* buf_type)
{
    (void)h;
    (void)buf;
    (void)cb;
    if (read)
        *read = 0;
    if (buf_type)
        *buf_type = 0;
    return 0xC0000002UL;
}

__declspec(dllexport) DWORD WinHttpWebSocketClose(HANDLE h, unsigned short status, void* reason, DWORD reason_len)
{
    (void)h;
    (void)status;
    (void)reason;
    (void)reason_len;
    return 0;
}

__declspec(dllexport) DWORD WinHttpWebSocketShutdown(HANDLE h, unsigned short status, void* reason, DWORD reason_len)
{
    (void)h;
    (void)status;
    (void)reason;
    (void)reason_len;
    return 0;
}
