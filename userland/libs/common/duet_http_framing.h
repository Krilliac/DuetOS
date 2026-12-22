#pragma once

/*
 * HTTP/1.x response framing shared by winhttp.dll and wininet.dll
 * (RFC 9112 section 6 and 7). Freestanding: no libc, no allocation.
 *
 * duet_http_head consumes the status line and header block however the
 * server splits it. duet_http_body says where the entity ends and strips
 * chunked framing, so a connection that drops early can be told apart
 * from a finished response.
 *
 * Both types are plain values owned by the caller's handle slot; neither
 * keeps a pointer into the input. One thread per handle at a time.
 */

/* Whole head, interim 1xx blocks included (WinHTTP's documented default
 * for WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE). */
#define DUET_HTTP_MAX_HEAD_BYTES 65536u
/* Chunked framing between two pieces of data: the CRLF after a chunk and the
 * next size line with its extension. The trailer may be as long as a head.
 * Framing never ends a read by itself and the receive timeout starts again
 * with every packet, so without a limit a server that keeps sending it would
 * keep the caller in one read forever. */
#define DUET_HTTP_MAX_CHUNK_LINE_BYTES 4096u
/* Kept per header line. Only the status line, Content-Length and
 * Transfer-Encoding are interpreted, and all three are short. */
#define DUET_HTTP_LINE_CAP 128u

#define DUET_HTTP_MORE 0
#define DUET_HTTP_DONE 1
#define DUET_HTTP_BAD 2
#define DUET_HTTP_TOO_LARGE 3

#define DUET_HTTP_BODY_CLOSE 0 /* ends when the peer closes */
#define DUET_HTTP_BODY_LENGTH 1
#define DUET_HTTP_BODY_CHUNKED 2

#define DUET_HTTP_CHUNK_SIZE 0
#define DUET_HTTP_CHUNK_DATA 1
#define DUET_HTTP_CHUNK_DATA_END 2
#define DUET_HTTP_CHUNK_TRAILER 3

typedef struct
{
    unsigned long head_bytes;  /* bytes consumed so far */
    unsigned long block_start; /* offset of the final status line in them */
    unsigned long line_len;
    unsigned long long length; /* Content-Length, when has_length */
    unsigned int status;
    int line_no;
    int has_length;
    int chunked;
    char line[DUET_HTTP_LINE_CAP];
} duet_http_head;

typedef struct
{
    unsigned long long remaining; /* bytes left of the entity or of the chunk */
    unsigned long trailer_len;    /* of the current trailer line */
    unsigned long framing_bytes;  /* since the last data byte or the last chunk's size line */
    int mode;
    int done;
    int bad; /* malformed chunk framing */
    int chunk_state;
    int digits;
    int ext;
} duet_http_body;

static inline void duet_http_head_init(duet_http_head* h)
{
    h->head_bytes = 0;
    h->block_start = 0;
    h->line_len = 0;
    h->length = 0;
    h->status = 0;
    h->line_no = 0;
    h->has_length = 0;
    h->chunked = 0;
}

static inline char duet_http_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

/* 1 when line[0, len) starts with the lower-case string `prefix`. */
static inline int duet_http_prefix(const char* line, unsigned long len, const char* prefix)
{
    unsigned long i = 0;
    for (; prefix[i] != 0; ++i)
    {
        if (i >= len || duet_http_lower(line[i]) != prefix[i])
            return 0;
    }
    return 1;
}

static inline int duet_http_status_line(duet_http_head* h, unsigned long len)
{
    unsigned long i = 0;
    if (!duet_http_prefix(h->line, len, "http/"))
        return 0;
    while (i < len && h->line[i] != ' ')
        ++i;
    while (i < len && h->line[i] == ' ')
        ++i;
    if (i + 3 > len || h->line[i] < '1' || h->line[i] > '5' || h->line[i + 1] < '0' || h->line[i + 1] > '9' ||
        h->line[i + 2] < '0' || h->line[i + 2] > '9')
        return 0;
    h->status = (unsigned int)((h->line[i] - '0') * 100 + (h->line[i + 1] - '0') * 10 + (h->line[i + 2] - '0'));
    return 1;
}

/* A Content-Length that is not one plain number, overflows, or disagrees
 * with an earlier one leaves the body's end unknown: refuse it. */
static inline int duet_http_content_length(duet_http_head* h, unsigned long i, unsigned long len, int clipped)
{
    unsigned long long value = 0;
    int digits = 0;
    while (i < len && (h->line[i] == ' ' || h->line[i] == '\t'))
        ++i;
    for (; i < len && h->line[i] >= '0' && h->line[i] <= '9'; ++i, ++digits)
    {
        const unsigned long long d = (unsigned long long)(h->line[i] - '0');
        if (value > (~0ULL - d) / 10u)
            return 0;
        value = value * 10u + d;
    }
    while (i < len && (h->line[i] == ' ' || h->line[i] == '\t'))
        ++i;
    if (digits == 0 || i != len || clipped || (h->has_length && h->length != value))
        return 0;
    h->has_length = 1;
    h->length = value;
    return 1;
}

static inline int duet_http_head_line(duet_http_head* h)
{
    const int clipped = h->line_len > DUET_HTTP_LINE_CAP;
    unsigned long len = clipped ? DUET_HTTP_LINE_CAP : h->line_len;
    if (!clipped && len > 0 && h->line[len - 1] == '\r')
        --len;
    h->line_len = 0;
    if (h->line_no++ == 0)
        return duet_http_status_line(h, len) ? DUET_HTTP_MORE : DUET_HTTP_BAD;
    if (len == 0)
    {
        /* An interim response (100 Continue and friends) is followed by the
         * real one; 101 switches protocols and is final. */
        if (h->status < 200 && h->status != 101)
        {
            h->block_start = h->head_bytes;
            h->line_no = 0;
            h->status = 0;
            h->has_length = 0;
            h->chunked = 0;
            return DUET_HTTP_MORE;
        }
        return DUET_HTTP_DONE;
    }
    if (duet_http_prefix(h->line, len, "content-length:"))
        return duet_http_content_length(h, 15, len, clipped) ? DUET_HTTP_MORE : DUET_HTTP_BAD;
    if (duet_http_prefix(h->line, len, "transfer-encoding:"))
    {
        for (unsigned long i = 18; i + 7 <= len; ++i)
        {
            if (duet_http_prefix(h->line + i, len - i, "chunked"))
                h->chunked = 1;
        }
    }
    return DUET_HTTP_MORE;
}

/* Feed the next n received bytes. *used is how many belonged to the head;
 * anything after it is body. Returns DUET_HTTP_MORE until the blank line. */
static inline int duet_http_head_feed(duet_http_head* h, const unsigned char* in, unsigned long n, unsigned long* used)
{
    unsigned long i = 0;
    while (i < n)
    {
        const char c = (char)in[i++];
        if (++h->head_bytes > DUET_HTTP_MAX_HEAD_BYTES)
        {
            *used = i;
            return DUET_HTTP_TOO_LARGE;
        }
        if (c != '\n')
        {
            /* Fail on a non-HTTP peer at once instead of waiting for a line. */
            if (h->line_no == 0 && h->line_len < 5 && duet_http_lower(c) != "http/"[h->line_len])
            {
                *used = i;
                return DUET_HTTP_BAD;
            }
            if (h->line_len < DUET_HTTP_LINE_CAP)
                h->line[h->line_len] = c;
            ++h->line_len;
            continue;
        }
        const int r = duet_http_head_line(h);
        if (r != DUET_HTTP_MORE)
        {
            *used = i;
            return r;
        }
    }
    *used = i;
    return DUET_HTTP_MORE;
}

static inline void duet_http_body_init(duet_http_body* b, const duet_http_head* h, int head_request)
{
    b->remaining = 0;
    b->trailer_len = 0;
    b->framing_bytes = 0;
    b->mode = DUET_HTTP_BODY_CLOSE;
    b->done = 0;
    b->bad = 0;
    b->chunk_state = DUET_HTTP_CHUNK_SIZE;
    b->digits = 0;
    b->ext = 0;
    if (head_request || h->status < 200 || h->status == 204 || h->status == 304)
    {
        b->mode = DUET_HTTP_BODY_LENGTH;
        b->done = 1;
        return;
    }
    if (h->chunked) /* overrides any Content-Length */
        b->mode = DUET_HTTP_BODY_CHUNKED;
    else if (h->has_length)
    {
        b->mode = DUET_HTTP_BODY_LENGTH;
        b->remaining = h->length;
        b->done = h->length == 0;
    }
}

/* 1 when an orderly close by the peer at this point completes the entity. */
static inline int duet_http_body_close_is_end(const duet_http_body* b)
{
    return b->done || b->mode == DUET_HTTP_BODY_CLOSE ||
           (b->mode == DUET_HTTP_BODY_CHUNKED && b->chunk_state == DUET_HTTP_CHUNK_TRAILER);
}

/* One byte of chunk framing (size line, the CRLF after data, trailer). */
static inline void duet_http_chunk_byte(duet_http_body* b, char c)
{
    const int trailer = b->chunk_state == DUET_HTTP_CHUNK_TRAILER;
    if (++b->framing_bytes > (trailer ? DUET_HTTP_MAX_HEAD_BYTES : DUET_HTTP_MAX_CHUNK_LINE_BYTES))
    {
        b->bad = 1;
        return;
    }
    if (b->chunk_state == DUET_HTTP_CHUNK_SIZE)
    {
        if (c == '\n')
        {
            if (b->digits == 0)
                b->bad = 1;
            else
                b->chunk_state = b->remaining ? DUET_HTTP_CHUNK_DATA : DUET_HTTP_CHUNK_TRAILER;
            b->digits = 0;
            b->ext = 0;
            b->framing_bytes = 0;
            return;
        }
        if (b->ext || c == '\r' || c == ' ' || c == '\t')
            return;
        if (c == ';')
        {
            b->ext = 1;
            return;
        }
        const char l = duet_http_lower(c);
        const int d = (l >= '0' && l <= '9') ? l - '0' : (l >= 'a' && l <= 'f') ? l - 'a' + 10 : -1;
        if (d < 0 || b->remaining > (~0ULL >> 4))
        {
            b->bad = 1;
            return;
        }
        b->remaining = (b->remaining << 4) | (unsigned long long)d;
        ++b->digits;
        return;
    }
    if (b->chunk_state == DUET_HTTP_CHUNK_DATA_END)
    {
        if (c == '\n')
            b->chunk_state = DUET_HTTP_CHUNK_SIZE;
        else if (c != '\r')
            b->bad = 1;
        return;
    }
    if (c == '\n')
    {
        if (b->trailer_len == 0)
            b->done = 1;
        b->trailer_len = 0;
    }
    else if (c != '\r')
        ++b->trailer_len;
}

/* Decode up to cap entity bytes from in[0, n). Returns the number produced;
 * *used is the input consumed, which can exceed it (framing) or fall short
 * (cap reached, or the entity ended). out may be NULL to only count, and may
 * equal in (output never runs ahead of input). */
static inline unsigned long duet_http_body_decode(duet_http_body* b, const unsigned char* in, unsigned long n,
                                                  unsigned char* out, unsigned long cap, unsigned long* used)
{
    unsigned long i = 0;
    unsigned long produced = 0;
    while (i < n && !b->done && !b->bad)
    {
        if (b->mode == DUET_HTTP_BODY_CHUNKED && b->chunk_state != DUET_HTTP_CHUNK_DATA)
        {
            duet_http_chunk_byte(b, (char)in[i++]);
            continue;
        }
        unsigned long take = n - i;
        if (take > cap - produced)
            take = cap - produced;
        if (b->mode != DUET_HTTP_BODY_CLOSE && (unsigned long long)take > b->remaining)
            take = (unsigned long)b->remaining;
        if (take == 0)
            break;
        if (out)
        {
            for (unsigned long k = 0; k < take; ++k)
                out[produced + k] = in[i + k];
        }
        i += take;
        produced += take;
        if (b->mode == DUET_HTTP_BODY_CLOSE)
            continue;
        b->remaining -= take;
        if (b->remaining == 0)
        {
            if (b->mode == DUET_HTTP_BODY_LENGTH)
                b->done = 1;
            else
                b->chunk_state = DUET_HTTP_CHUNK_DATA_END;
        }
    }
    *used = i;
    return produced;
}
