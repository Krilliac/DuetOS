/*
 * userland/libs/common/duet_image_decode.h
 *
 * BMP and PNG decoding for freestanding DLLs. Input is an untrusted file: no
 * field is used before it is checked against the buffer, sizes are computed in
 * 64 bits, and the picture is limited to DUET_IMG_MAX_PIXELS before anything
 * is allocated for it. Fuzzed by tests/fuzz/fuzz_win_image.cpp.
 *
 * The includer defines DUET_IMG_ALLOC(n) and DUET_IMG_FREE(p) before including
 * this. The result is a w * h array of straight-alpha 0xAARRGGBB, owned by the
 * caller. No global state; any thread.
 *
 * DEFLATE (RFC 1951) and PNG (ISO/IEC 15948) are written from the
 * specifications.
 */

#ifndef DUETOS_COMMON_DUET_IMAGE_DECODE_H
#define DUETOS_COMMON_DUET_IMAGE_DECODE_H

typedef unsigned char duet_img_u8;
typedef unsigned int duet_img_u32;
typedef unsigned long long duet_img_u64;

#define DUET_IMG_OK 0
#define DUET_IMG_BAD 1         /* damaged, or not a picture */
#define DUET_IMG_UNSUPPORTED 2 /* a known format or feature this decoder lacks */
#define DUET_IMG_NOMEM 3
#define DUET_IMG_MAX_PIXELS (16u * 1024u * 1024u)
#define DUET_IMG_MAX_SIDE 65535u

/* ---- DEFLATE ----------------------------------------------------------- */

typedef struct
{
    const duet_img_u8* src;
    duet_img_u32 len;
    duet_img_u32 pos;
    duet_img_u32 bits; /* low `have` bits are unread input */
    duet_img_u32 have;
    int bad; /* ran past the end */
} DuetInflate;

/* Canonical Huffman code: how many codes each length has, and the symbols in code order. */
typedef struct
{
    unsigned short count[16];
    unsigned short symbol[288];
} DuetHuffman;

static duet_img_u32 duet_inflate_bits(DuetInflate* s, duet_img_u32 n)
{
    while (s->have < n)
    {
        if (s->pos >= s->len)
        {
            s->bad = 1;
            return 0;
        }
        s->bits |= (duet_img_u32)s->src[s->pos++] << s->have;
        s->have += 8;
    }
    const duet_img_u32 v = s->bits & ((1u << n) - 1u);
    s->bits >>= n;
    s->have -= n;
    return v;
}

/* Build the code from its lengths. 0 when the lengths claim more codes than exist. */
static int duet_huffman_build(DuetHuffman* h, const duet_img_u8* lengths, duet_img_u32 n)
{
    unsigned short offset[16];
    for (int i = 0; i < 16; ++i)
        h->count[i] = 0;
    for (duet_img_u32 i = 0; i < n; ++i)
        ++h->count[lengths[i]];
    h->count[0] = 0;
    int left = 1;
    offset[0] = offset[1] = 0;
    for (int i = 1; i < 16; ++i)
    {
        left = (left << 1) - (int)h->count[i];
        if (left < 0)
            return 0;
        if (i < 15)
            offset[i + 1] = (unsigned short)(offset[i] + h->count[i]);
    }
    for (duet_img_u32 i = 0; i < n; ++i)
        if (lengths[i])
            h->symbol[offset[lengths[i]]++] = (unsigned short)i;
    return 1;
}

/* Next symbol, or -1 for a code that is not in the table. */
static int duet_huffman_next(DuetInflate* s, const DuetHuffman* h)
{
    int code = 0, first = 0, index = 0;
    for (int len = 1; len < 16; ++len)
    {
        code |= (int)duet_inflate_bits(s, 1);
        if (s->bad)
            return -1;
        const int count = h->count[len];
        if (code - first < count)
            return h->symbol[index + (code - first)];
        index += count;
        first = (first + count) << 1;
        code <<= 1;
    }
    return -1;
}

/* Read the two codes of a dynamic block. */
static int duet_inflate_dynamic(DuetInflate* s, DuetHuffman* lit, DuetHuffman* dist)
{
    static const duet_img_u8 order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    duet_img_u8 lengths[320];
    const duet_img_u32 nlit = duet_inflate_bits(s, 5) + 257, ndist = duet_inflate_bits(s, 5) + 1;
    const duet_img_u32 ncode = duet_inflate_bits(s, 4) + 4;
    if (s->bad || nlit > 286 || ndist > 30)
        return 0;
    for (duet_img_u32 i = 0; i < 19; ++i)
        lengths[order[i]] = i < ncode ? (duet_img_u8)duet_inflate_bits(s, 3) : 0;
    if (s->bad || !duet_huffman_build(lit, lengths, 19))
        return 0;
    for (duet_img_u32 i = 0; i < nlit + ndist;)
    {
        const int sym = duet_huffman_next(s, lit);
        if (sym < 0 || sym > 18)
            return 0;
        if (sym < 16)
        {
            lengths[i++] = (duet_img_u8)sym;
            continue;
        }
        duet_img_u8 value = 0;
        duet_img_u32 repeat;
        if (sym == 16)
        {
            if (i == 0)
                return 0;
            value = lengths[i - 1];
            repeat = 3 + duet_inflate_bits(s, 2);
        }
        else
        {
            repeat = sym == 17 ? 3 + duet_inflate_bits(s, 3) : 11 + duet_inflate_bits(s, 7);
        }
        if (s->bad || repeat > nlit + ndist - i)
            return 0;
        while (repeat--)
            lengths[i++] = value;
    }
    return duet_huffman_build(lit, lengths, nlit) && duet_huffman_build(dist, lengths + nlit, ndist);
}

static void duet_inflate_fixed(DuetHuffman* lit, DuetHuffman* dist)
{
    duet_img_u8 lengths[288];
    for (int i = 0; i < 288; ++i)
        lengths[i] = i < 144 ? 8 : (i < 256 ? 9 : (i < 280 ? 7 : 8));
    (void)duet_huffman_build(lit, lengths, 288);
    for (int i = 0; i < 30; ++i)
        lengths[i] = 5;
    (void)duet_huffman_build(dist, lengths, 30);
}

/* Inflate a zlib stream (RFC 1950) into exactly `want` bytes. 1 only when all of them were produced. */
static int duet_zlib_inflate(const duet_img_u8* src, duet_img_u32 len, duet_img_u8* dst, duet_img_u32 want)
{
    static const unsigned short len_base[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                                31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    static const duet_img_u8 len_extra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                              2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    static const unsigned short dist_base[30] = {1,    2,    3,    4,    5,    7,    9,    13,    17,    25,
                                                 33,   49,   65,   97,   129,  193,  257,  385,   513,   769,
                                                 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
    if (len < 2 || (src[0] & 15u) != 8u || (src[1] & 0x20u) || ((duet_img_u32)src[0] * 256u + src[1]) % 31u)
        return 0;
    DuetInflate s = {src, len, 2, 0, 0, 0};
    DuetHuffman lit, dist;
    duet_img_u32 out = 0;
    int last = 0;
    while (!last && out < want)
    {
        last = (int)duet_inflate_bits(&s, 1);
        const duet_img_u32 type = duet_inflate_bits(&s, 2);
        if (s.bad || type == 3)
            return 0;
        if (type == 0)
        {
            s.bits = s.have = 0; /* a stored block starts on a byte */
            if (s.len - s.pos < 4)
                return 0;
            const duet_img_u8* p = s.src + s.pos;
            duet_img_u32 n = (duet_img_u32)p[0] | ((duet_img_u32)p[1] << 8);
            if ((n ^ 0xFFFFu) != ((duet_img_u32)p[2] | ((duet_img_u32)p[3] << 8)) || n > s.len - s.pos - 4)
                return 0;
            s.pos += 4 + n;
            for (p += 4; n && out < want; --n)
                dst[out++] = *p++;
            continue;
        }
        if (type == 1)
            duet_inflate_fixed(&lit, &dist);
        else if (!duet_inflate_dynamic(&s, &lit, &dist))
            return 0;
        while (out < want)
        {
            int sym = duet_huffman_next(&s, &lit);
            if (sym < 0)
                return 0;
            if (sym < 256)
            {
                dst[out++] = (duet_img_u8)sym;
                continue;
            }
            if (sym == 256)
                break;
            sym -= 257;
            if (sym > 28)
                return 0;
            duet_img_u32 n = len_base[sym] + duet_inflate_bits(&s, len_extra[sym]);
            sym = duet_huffman_next(&s, &dist);
            if (sym < 0 || sym > 29)
                return 0;
            const duet_img_u32 extra = sym < 4 ? 0u : (duet_img_u32)(sym / 2 - 1);
            const duet_img_u32 back = dist_base[sym] + duet_inflate_bits(&s, extra);
            if (s.bad || back > out)
                return 0;
            for (; n && out < want; --n, ++out)
                dst[out] = dst[out - back];
        }
    }
    return out == want;
}

/* ---- PNG --------------------------------------------------------------- */

static duet_img_u32 duet_img_be32(const duet_img_u8* p)
{
    return ((duet_img_u32)p[0] << 24) | ((duet_img_u32)p[1] << 16) | ((duet_img_u32)p[2] << 8) | p[3];
}

typedef struct
{
    duet_img_u32 w, h;
    duet_img_u32 depth;    /* bits per sample */
    duet_img_u32 type;     /* PNG colour type */
    duet_img_u32 channels; /* samples per pixel */
    const duet_img_u8* plte;
    duet_img_u32 plte_n; /* entries */
    const duet_img_u8* trns;
    duet_img_u32 trns_len;
} DuetPng;

/* Sample i of a scanline, at its own depth. */
static duet_img_u32 duet_png_sample(const duet_img_u8* row, duet_img_u32 i, duet_img_u32 depth)
{
    if (depth == 8)
        return row[i];
    if (depth == 16)
        return ((duet_img_u32)row[i * 2] << 8) | row[i * 2 + 1];
    const duet_img_u32 bit = i * depth;
    return ((duet_img_u32)row[bit >> 3] >> (8 - depth - (bit & 7))) & ((1u << depth) - 1u);
}

/* Pixel x of a scanline as ARGB. */
static duet_img_u32 duet_png_pixel(const DuetPng* p, const duet_img_u8* row, duet_img_u32 x)
{
    duet_img_u32 s[4] = {0, 0, 0, 0};
    for (duet_img_u32 c = 0; c < p->channels; ++c)
        s[c] = duet_png_sample(row, x * p->channels + c, p->depth);
    if (p->type == 3)
    {
        if (s[0] >= p->plte_n)
            return 0xFF000000u; /* out of the palette: black, like libpng */
        const duet_img_u8* e = p->plte + s[0] * 3;
        const duet_img_u32 a = s[0] < p->trns_len ? p->trns[s[0]] : 255u;
        return (a << 24) | ((duet_img_u32)e[0] << 16) | ((duet_img_u32)e[1] << 8) | e[2];
    }
    duet_img_u32 a = 255u;
    const int grey = (p->type & 2u) == 0;
    if ((p->type & 4u) == 0 && p->trns_len >= (grey ? 2u : 6u))
    {
        /* tRNS names one colour that is fully transparent, at the file's own depth. */
        int same = 1;
        for (duet_img_u32 c = 0; c < p->channels; ++c)
            same &= s[c] == (((duet_img_u32)p->trns[c * 2] << 8) | p->trns[c * 2 + 1]);
        a = same ? 0u : 255u;
    }
    const duet_img_u32 max = (1u << p->depth) - 1u;
    for (duet_img_u32 c = 0; c < p->channels; ++c)
        s[c] = p->depth == 16 ? s[c] >> 8 : s[c] * 255u / max;
    if (p->type & 4u)
        a = s[p->channels - 1];
    return grey ? (a << 24) | (s[0] * 0x010101u) : (a << 24) | (s[0] << 16) | (s[1] << 8) | s[2];
}

/* Undo the filter of one scanline in place; prev is the line above, or NULL. */
static int duet_png_unfilter(duet_img_u8 filter, duet_img_u8* row, const duet_img_u8* prev, duet_img_u32 n,
                             duet_img_u32 bpp)
{
    if (filter > 4)
        return 0;
    for (duet_img_u32 i = 0; filter && i < n; ++i)
    {
        const int a = i >= bpp ? row[i - bpp] : 0, b = prev ? prev[i] : 0;
        const int c = (prev && i >= bpp) ? prev[i - bpp] : 0;
        int add = 0;
        if (filter == 1)
            add = a;
        else if (filter == 2)
            add = b;
        else if (filter == 3)
            add = (a + b) / 2;
        else
        {
            const int pa = b > c ? b - c : c - b, pb = a > c ? a - c : c - a;
            const int pc = a + b - 2 * c < 0 ? 2 * c - a - b : a + b - 2 * c;
            add = (pa <= pb && pa <= pc) ? a : (pb <= pc ? b : c);
        }
        row[i] = (duet_img_u8)(row[i] + add);
    }
    return 1;
}

/* Origin and step of the passes: Adam7, and one plain pass at index 7. */
static const duet_img_u8 kDuetPngPass[8][4] = {{0, 0, 8, 8}, {4, 0, 8, 8}, {0, 4, 4, 8}, {2, 0, 4, 4},
                                               {0, 2, 2, 4}, {1, 0, 2, 2}, {0, 1, 1, 2}, {0, 0, 1, 1}};

static int duet_png_decode(const duet_img_u8* d, duet_img_u32 len, duet_img_u32** out, duet_img_u32* w, duet_img_u32* h)
{
    static const duet_img_u8 channels_of[7] = {1, 0, 3, 1, 2, 0, 4};
    DuetPng p = {};
    if (len < 33 || duet_img_be32(d + 8) != 13 || duet_img_be32(d + 12) != 0x49484452u /* IHDR */)
        return DUET_IMG_BAD;
    p.w = duet_img_be32(d + 16);
    p.h = duet_img_be32(d + 20);
    p.depth = d[24];
    p.type = d[25];
    const duet_img_u32 interlace = d[28];
    if (p.w == 0 || p.h == 0 || d[26] != 0 || d[27] != 0 || interlace > 1 || p.type > 6)
        return DUET_IMG_BAD;
    p.channels = channels_of[p.type];
    const int small_depth = p.depth == 1 || p.depth == 2 || p.depth == 4;
    if (p.channels == 0 ||
        (p.depth != 8 && !(p.depth == 16 && p.type != 3) && !(small_depth && (p.type == 0 || p.type == 3))))
        return DUET_IMG_BAD;
    if (p.w > DUET_IMG_MAX_SIDE || p.h > DUET_IMG_MAX_SIDE || (duet_img_u64)p.w * p.h > DUET_IMG_MAX_PIXELS)
        return DUET_IMG_NOMEM;

    /* Chunk walk. The compressed data may be split over any number of IDATs; join them. */
    duet_img_u8* packed = (duet_img_u8*)DUET_IMG_ALLOC(len);
    if (!packed)
        return DUET_IMG_NOMEM;
    duet_img_u32 packed_len = 0;
    for (duet_img_u32 pos = 33; len - pos >= 12;)
    {
        const duet_img_u32 n = duet_img_be32(d + pos), type = duet_img_be32(d + pos + 4);
        const duet_img_u8* body = d + pos + 8;
        if (n > len - pos - 12 || type == 0x49454E44u /* IEND */)
            break;
        if (type == 0x504C5445u /* PLTE */)
        {
            p.plte = body;
            p.plte_n = n / 3 > 256 ? 256 : n / 3;
        }
        else if (type == 0x74524E53u /* tRNS */)
        {
            p.trns = body;
            p.trns_len = n;
        }
        else if (type == 0x49444154u /* IDAT */)
        {
            for (duet_img_u32 i = 0; i < n; ++i)
                packed[packed_len++] = body[i];
        }
        pos += 12 + n;
    }

    const duet_img_u32 bits = p.depth * p.channels;
    const duet_img_u32 first = interlace ? 0 : 7, last = interlace ? 6 : 7;
    duet_img_u64 raw_len = 0;
    for (duet_img_u32 k = first; k <= last; ++k)
    {
        const duet_img_u8* s = kDuetPngPass[k];
        const duet_img_u64 pw = (p.w + s[2] - 1u - s[0]) / s[2], ph = (p.h + s[3] - 1u - s[1]) / s[3];
        if (pw && ph)
            raw_len += ph * (1 + (pw * bits + 7) / 8);
    }
    int st = DUET_IMG_NOMEM; /* raw_len <= 16 Mi pixels * 8 bytes + one filter byte per line: fits 32 bits */
    duet_img_u8* raw = (duet_img_u8*)DUET_IMG_ALLOC(raw_len);
    duet_img_u32* px = raw ? (duet_img_u32*)DUET_IMG_ALLOC((duet_img_u64)p.w * p.h * 4u) : (duet_img_u32*)0;
    if (px)
    {
        st = (p.type == 3 && !p.plte) || !duet_zlib_inflate(packed, packed_len, raw, (duet_img_u32)raw_len)
                 ? DUET_IMG_BAD
                 : DUET_IMG_OK;
        duet_img_u8* line = raw;
        for (duet_img_u32 k = first; st == DUET_IMG_OK && k <= last; ++k)
        {
            const duet_img_u8* s = kDuetPngPass[k];
            const duet_img_u32 pw = (p.w + s[2] - 1u - s[0]) / s[2], ph = (p.h + s[3] - 1u - s[1]) / s[3];
            const duet_img_u32 stride = (pw * bits + 7) / 8;
            const duet_img_u8* prev = (const duet_img_u8*)0;
            for (duet_img_u32 y = 0; pw && y < ph && st == DUET_IMG_OK; ++y, line += 1 + stride)
            {
                if (!duet_png_unfilter(line[0], line + 1, prev, stride, bits < 8 ? 1 : bits / 8))
                    st = DUET_IMG_BAD;
                prev = line + 1;
                duet_img_u32* row = px + (duet_img_u64)(s[1] + y * s[3]) * p.w;
                for (duet_img_u32 x = 0; x < pw; ++x)
                    row[s[0] + x * s[2]] = duet_png_pixel(&p, line + 1, x);
            }
        }
    }
    DUET_IMG_FREE(raw);
    DUET_IMG_FREE(packed);
    if (st != DUET_IMG_OK)
    {
        DUET_IMG_FREE(px);
        return st;
    }
    *out = px;
    *w = p.w;
    *h = p.h;
    return DUET_IMG_OK;
}

/* ---- BMP --------------------------------------------------------------- */

static duet_img_u32 duet_img_le32(const duet_img_u8* p)
{
    return p[0] | ((duet_img_u32)p[1] << 8) | ((duet_img_u32)p[2] << 16) | ((duet_img_u32)p[3] << 24);
}

/* The bits of v under mask, scaled to 0..255. An empty mask gives `none`. */
static duet_img_u32 duet_bmp_channel(duet_img_u32 v, duet_img_u32 mask, duet_img_u32 none)
{
    if (mask == 0)
        return none;
    v &= mask;
    while ((mask & 1u) == 0)
    {
        mask >>= 1;
        v >>= 1;
    }
    return (duet_img_u32)((duet_img_u64)v * 255u / mask);
}

static int duet_bmp_decode(const duet_img_u8* d, duet_img_u32 len, duet_img_u32** out, duet_img_u32* w, duet_img_u32* h)
{
    if (len < 54)
        return DUET_IMG_BAD;
    const duet_img_u32 off = duet_img_le32(d + 10), hdr = duet_img_le32(d + 14), bpp = d[28] | (d[29] * 256u);
    const duet_img_u32 comp = duet_img_le32(d + 30), raw_h = duet_img_le32(d + 22);
    // GAP: no OS/2 (12-byte) header and no RLE - revisit when a program ships such a file.
    if (hdr < 40 || hdr > len - 14)
        return hdr == 12 ? DUET_IMG_UNSUPPORTED : DUET_IMG_BAD;
    const int top_down = raw_h >> 31;
    const duet_img_u32 bw = duet_img_le32(d + 18), bh = top_down ? 0u - raw_h : raw_h;
    if (bw == 0 || bh == 0 || (bw >> 31) || (bh >> 31))
        return DUET_IMG_BAD;
    if (bw > DUET_IMG_MAX_SIDE || bh > DUET_IMG_MAX_SIDE || (duet_img_u64)bw * bh > DUET_IMG_MAX_PIXELS)
        return DUET_IMG_NOMEM;
    const int fields = (comp == 3 || comp == 6) && (bpp == 16 || bpp == 32);
    if (comp != 0 && !fields)
        return DUET_IMG_UNSUPPORTED;
    if (bpp != 1 && bpp != 4 && bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32)
        return DUET_IMG_BAD;
    duet_img_u32 mask[4] = {0x00FF0000u, 0x0000FF00u, 0x000000FFu, 0u};
    if (bpp == 16)
        mask[0] = 0x7C00u, mask[1] = 0x03E0u, mask[2] = 0x001Fu;
    if (fields)
    {
        const duet_img_u32 n = (comp == 6 || hdr >= 56) ? 4 : 3;
        if (len < 54 + n * 4)
            return DUET_IMG_BAD;
        for (duet_img_u32 i = 0; i < n; ++i)
            mask[i] = duet_img_le32(d + 54 + i * 4);
    }
    const duet_img_u8* pal = d + 14 + hdr;
    duet_img_u32 pal_n = 0;
    if (bpp <= 8)
    {
        pal_n = duet_img_le32(d + 46);
        pal_n = (pal_n == 0 || pal_n > (1u << bpp)) ? (1u << bpp) : pal_n;
        if (pal_n > (len - 14 - hdr) / 4)
            return DUET_IMG_BAD;
    }
    const duet_img_u32 stride = (bw * bpp + 31) / 32 * 4;
    if (off > len || (duet_img_u64)stride * bh > len - off)
        return DUET_IMG_BAD;
    duet_img_u32* px = (duet_img_u32*)DUET_IMG_ALLOC((duet_img_u64)bw * bh * 4u);
    if (!px)
        return DUET_IMG_NOMEM;
    for (duet_img_u32 y = 0; y < bh; ++y)
    {
        const duet_img_u8* row = d + off + (duet_img_u64)(top_down ? y : bh - 1 - y) * stride;
        duet_img_u32* dst = px + (duet_img_u64)y * bw;
        for (duet_img_u32 x = 0; x < bw; ++x)
        {
            if (bpp <= 8)
            {
                const duet_img_u32 i = duet_png_sample(row, x, bpp);
                dst[x] = 0xFF000000u | (i < pal_n ? duet_img_le32(pal + i * 4) & 0xFFFFFFu : 0u);
            }
            else if (bpp == 24)
            {
                dst[x] = 0xFF000000u | ((duet_img_u32)row[x * 3 + 2] << 16) | ((duet_img_u32)row[x * 3 + 1] << 8) |
                         row[x * 3];
            }
            else
            {
                const duet_img_u32 v =
                    bpp == 16 ? row[x * 2] | ((duet_img_u32)row[x * 2 + 1] << 8) : duet_img_le32(row + x * 4);
                dst[x] = (duet_bmp_channel(v, mask[3], 255u) << 24) | (duet_bmp_channel(v, mask[0], 0u) << 16) |
                         (duet_bmp_channel(v, mask[1], 0u) << 8) | duet_bmp_channel(v, mask[2], 0u);
            }
        }
    }
    *out = px;
    *w = bw;
    *h = bh;
    return DUET_IMG_OK;
}

/* Decode a picture by its signature. On DUET_IMG_OK the caller owns *out. */
// GAP: no JPEG and no GIF - revisit when a program needs them.
static int duet_image_decode(const duet_img_u8* d, duet_img_u32 len, duet_img_u32** out, duet_img_u32* w,
                             duet_img_u32* h)
{
    *out = (duet_img_u32*)0;
    *w = *h = 0;
    if (len >= 8 && duet_img_be32(d) == 0x89504E47u && duet_img_be32(d + 4) == 0x0D0A1A0Au)
        return duet_png_decode(d, len, out, w, h);
    if (len >= 2 && d[0] == 'B' && d[1] == 'M')
        return duet_bmp_decode(d, len, out, w, h);
    return DUET_IMG_UNSUPPORTED;
}

#endif /* DUETOS_COMMON_DUET_IMAGE_DECODE_H */
