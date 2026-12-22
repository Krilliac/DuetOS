/* tests/host/w2a_chunk_limits.h -- how much chunked framing a WinHTTP or
 * WinINet read accepts between two body bytes (duet_http_framing.h). A
 * server that sends framing without end must not keep the call from
 * returning: every receive gets data, so no receive timeout ends it.
 * Shared by test_dp_win32_winhttp.c and test_dp_win32_wininet.c, which
 * provide expect_body and expect_read_error before including it.
 * Single-threaded test use only; all state is file-static. */
#ifndef DUETOS_W2A_CHUNK_LIMITS_H
#define DUETOS_W2A_CHUNK_LIMITS_H

#include "w2a_sock_mock.h"

#define CHUNK_LINE_LIMIT 4096u     /* DUET_HTTP_MAX_CHUNK_LINE_BYTES */
#define CHUNK_TRAILER_LIMIT 65536u /* DUET_HTTP_MAX_HEAD_BYTES */
#define CHUNK_HEAD "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"

static char g_chunk_fill[CHUNK_TRAILER_LIMIT + 64];

/* `pattern` repeated until there are n bytes of it. */
static const char* chunk_fill(const char* pattern, unsigned long n)
{
    const unsigned long len = (unsigned long)strlen(pattern);
    for (unsigned long i = 0; i < n; ++i)
        g_chunk_fill[i] = pattern[i % len];
    g_chunk_fill[n] = 0;
    return g_chunk_fill;
}

/* The response "x": before, n bytes of filler, after. */
static void chunk_reply(const char* before, const char* pattern, unsigned long n, const char* after)
{
    w2a_sock_reset();
    w2a_sock_add_segment(CHUNK_HEAD);
    if (before[0] != 0) /* an empty segment would read as a close */
        w2a_sock_add_segment(before);
    w2a_sock_add_segment(chunk_fill(pattern, n));
    w2a_sock_add_segment(after);
    g_w2a_sock.recv_end = -110;
}

static const struct
{
    const char* before;
    const char* pattern;
    const char* after;
    unsigned long limit;
    unsigned long fixed; /* framing bytes around the filler that count too */
} kChunkFraming[] = {
    {"1;", "a", "\r\nx\r\n0\r\n\r\n", CHUNK_LINE_LIMIT, 4},          /* extension */
    {"", "0", "1\r\nx\r\n0\r\n\r\n", CHUNK_LINE_LIMIT, 3},           /* leading zeros */
    {"1", " ", "\r\nx\r\n0\r\n\r\n", CHUNK_LINE_LIMIT, 3},           /* blanks after the size */
    {"1", "\r", "\nx\r\n0\r\n\r\n", CHUNK_LINE_LIMIT, 2},            /* CRs before the LF */
    {"1\r\nx", "\r", "\n0\r\n\r\n", CHUNK_LINE_LIMIT, 4},            /* CRs after the data */
    {"1\r\nx\r\n0\r\n", "a: b\r\n", "\r\n", CHUNK_TRAILER_LIMIT, 2}, /* trailer lines */
    {"1\r\nx\r\n0\r\n", "a", "\r\n\r\n", CHUNK_TRAILER_LIMIT, 4},    /* one trailer line */
};

/* query_until_error: ask for the available size, read what there is, repeat;
 * expect the query itself to report the bad framing. */
static void test_chunk_framing_limits(void (*query_until_error)(void))
{
    for (unsigned i = 0; i < sizeof(kChunkFraming) / sizeof(kChunkFraming[0]); ++i)
    {
        const int before_failures = g_w2a_failures;
        unsigned long room = kChunkFraming[i].limit - kChunkFraming[i].fixed;
        room -= room % (unsigned long)strlen(kChunkFraming[i].pattern); /* whole lines only */
        chunk_reply(kChunkFraming[i].before, kChunkFraming[i].pattern, room, kChunkFraming[i].after);
        expect_body("x");
        room += (unsigned long)strlen(kChunkFraming[i].pattern);
        chunk_reply(kChunkFraming[i].before, kChunkFraming[i].pattern, room, kChunkFraming[i].after);
        expect_read_error(12152u); /* ERROR_WINHTTP / ERROR_HTTP _INVALID_SERVER_RESPONSE */
        chunk_reply(kChunkFraming[i].before, kChunkFraming[i].pattern, room, kChunkFraming[i].after);
        query_until_error();
        if (g_w2a_failures != before_failures)
            printf("  chunk framing case %u\n", i);
    }

    /* The limit is per chunk: many short extensions are fine. */
    w2a_sock_reset();
    w2a_sock_add_segment(CHUNK_HEAD);
    char want[52] = {0};
    static char line[300];
    memcpy(line, "1;", 2);
    memset(line + 2, 'a', 200);
    memcpy(line + 202, "\r\nx\r\n", 6);
    for (unsigned i = 0; i < 50; ++i)
    {
        w2a_sock_add_segment(line);
        want[i] = 'x';
    }
    w2a_sock_add_segment("0\r\n\r\n");
    expect_body(want);
}

#endif /* DUETOS_W2A_CHUNK_LIMITS_H */
