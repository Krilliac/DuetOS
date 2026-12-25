/*
 * userland/libs/msi/msi_cab.h - cabinet ([MS-CAB]) reader for the cabinets
 * embedded in a .msi: one self-contained cabinet, stored or MSZIP folders.
 *
 * MSZIP is raw DEFLATE (RFC 1951) per 32 KiB block, each block prefixed "CK",
 * with the previous blocks of the folder as history. kernel/util/deflate is
 * kernel-only and one-shot, so the decoder here is a small puff-style one that
 * writes into the folder buffer and may reach back into it.
 *
 * All sizes and offsets are untrusted and range-checked. Freestanding; the
 * includer defines MSI_ALLOC / MSI_FREE.
 */
#ifndef DUETOS_MSI_CAB_H
#define DUETOS_MSI_CAB_H

#include "msi_util.h"

#define MSI_CAB_MAX_FOLDER (32u * 1024u * 1024u)
#define MSI_CAB_MAX_FOLDERS 64u
/* All unpacking for one cabinet. Files that alternate between folders have them
 * unpacked again and again. */
#define MSI_CAB_MAX_UNPACKED (1024u * 1024u * 1024u)

typedef struct MsiBits
{
    const u8* in;
    u32 len, pos;
    u32 buf, count;
    int bad;
} MsiBits;

typedef struct MsiHuff
{
    u16 count[16];
    u16 symbol[288];
} MsiHuff;

static inline u32 MsiTake(MsiBits* b, u32 need)
{
    while (b->count < need)
    {
        if (b->pos >= b->len)
        {
            b->bad = 1;
            return 0;
        }
        b->buf |= (u32)b->in[b->pos++] << b->count;
        b->count += 8;
    }
    const u32 v = b->buf & ((1u << need) - 1u);
    b->buf >>= need;
    b->count -= need;
    return v;
}

/* Build a canonical Huffman table; 0 for an over-subscribed code. */
static inline int MsiHuffBuild(MsiHuff* h, const u8* lengths, u32 n)
{
    u16 offs[16];
    for (u32 i = 0; i < 16; ++i)
        h->count[i] = 0;
    for (u32 i = 0; i < n; ++i)
        h->count[lengths[i] & 15]++;
    int left = 1;
    for (u32 i = 1; i < 16; ++i)
    {
        left = left * 2 - h->count[i];
        if (left < 0)
            return 0;
    }
    offs[1] = 0;
    for (u32 i = 1; i < 15; ++i)
        offs[i + 1] = (u16)(offs[i] + h->count[i]);
    for (u32 i = 0; i < n; ++i)
        if (lengths[i])
            h->symbol[offs[lengths[i] & 15]++] = (u16)i;
    return 1;
}

static inline int MsiHuffDecode(MsiBits* b, const MsiHuff* h)
{
    int code = 0, first = 0, index = 0;
    for (u32 len = 1; len < 16; ++len)
    {
        code |= (int)MsiTake(b, 1);
        const int count = h->count[len];
        if (code - count < first)
            return h->symbol[index + (code - first)];
        index += count;
        first = (first + count) * 2;
        code *= 2;
    }
    b->bad = 1;
    return -1;
}

static inline int MsiInflateCodes(MsiBits* b, const MsiHuff* lit, const MsiHuff* dist, u8* out, u32* pos, u32 end)
{
    static const u16 kLenBase[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                     31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    static const u8 kLenExtra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                     2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    static const u16 kDistBase[30] = {1,    2,    3,    4,    5,    7,    9,    13,    17,    25,
                                      33,   49,   65,   97,   129,  193,  257,  385,   513,   769,
                                      1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
    for (;;)
    {
        int sym = MsiHuffDecode(b, lit);
        if (b->bad || sym < 0)
            return 0;
        if (sym == 256)
            return 1;
        if (sym < 256)
        {
            if (*pos >= end)
                return 0;
            out[(*pos)++] = (u8)sym;
            continue;
        }
        sym -= 257;
        if (sym >= 29)
            return 0;
        u32 len = kLenBase[sym] + MsiTake(b, kLenExtra[sym]);
        const int d = MsiHuffDecode(b, dist);
        if (b->bad || d < 0 || d >= 30)
            return 0;
        const u32 back = kDistBase[d] + MsiTake(b, d < 4 ? 0u : (u32)(d / 2 - 1));
        if (b->bad || back > *pos || len > end - *pos)
            return 0;
        for (; len > 0; --len, ++*pos)
            out[*pos] = out[*pos - back];
    }
}

static inline int MsiInflateDynamic(MsiBits* b, MsiHuff* lit, MsiHuff* dist)
{
    static const u8 kOrder[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    u8 lengths[320];
    const u32 nlit = MsiTake(b, 5) + 257, ndist = MsiTake(b, 5) + 1, ncode = MsiTake(b, 4) + 4;
    if (b->bad || nlit > 286 || ndist > 30)
        return 0;
    MsiZero(lengths, sizeof(lengths));
    for (u32 i = 0; i < ncode; ++i)
        lengths[kOrder[i]] = (u8)MsiTake(b, 3);
    if (!MsiHuffBuild(lit, lengths, 19))
        return 0;
    u32 i = 0;
    while (i < nlit + ndist)
    {
        const int sym = MsiHuffDecode(b, lit);
        if (b->bad || sym < 0 || sym > 18)
            return 0;
        u32 repeat = 1;
        u8 value = (u8)sym;
        if (sym == 16)
        {
            if (i == 0)
                return 0;
            value = lengths[i - 1];
            repeat = 3 + MsiTake(b, 2);
        }
        else if (sym >= 17)
        {
            value = 0;
            repeat = sym == 17 ? 3 + MsiTake(b, 3) : 11 + MsiTake(b, 7);
        }
        if (b->bad || repeat > nlit + ndist - i)
            return 0;
        while (repeat--)
            lengths[i++] = value;
    }
    u8 dist_lengths[30];
    MsiCopy(dist_lengths, lengths + nlit, ndist);
    return MsiHuffBuild(lit, lengths, nlit) && MsiHuffBuild(dist, dist_lengths, ndist);
}

/* Inflate one DEFLATE stream into out[start..end); it must fill it exactly. */
static inline int MsiInflate(const u8* in, u32 len, u8* out, u32 start, u32 end)
{
    MsiBits b = {in, len, 0, 0, 0, 0};
    MsiHuff lit, dist;
    u32 pos = start, last = 0;
    while (!last)
    {
        last = MsiTake(&b, 1);
        const u32 type = MsiTake(&b, 2);
        if (b.bad || type == 3)
            return 0;
        if (type == 0)
        {
            b.buf = 0;
            b.count = 0;
            if (b.len - b.pos < 4)
                return 0;
            const u32 n = MsiLe16(b.in + b.pos);
            if ((n ^ MsiLe16(b.in + b.pos + 2)) != 0xFFFF)
                return 0;
            b.pos += 4;
            if (n > b.len - b.pos || n > end - pos)
                return 0;
            MsiCopy(out + pos, b.in + b.pos, n);
            b.pos += n;
            pos += n;
            continue;
        }
        if (type == 1)
        {
            u8 lengths[288];
            u32 i = 0;
            for (; i < 144; ++i)
                lengths[i] = 8;
            for (; i < 256; ++i)
                lengths[i] = 9;
            for (; i < 280; ++i)
                lengths[i] = 7;
            for (; i < 288; ++i)
                lengths[i] = 8;
            (void)MsiHuffBuild(&lit, lengths, 288);
            for (i = 0; i < 30; ++i)
                lengths[i] = 5;
            (void)MsiHuffBuild(&dist, lengths, 30);
        }
        else if (!MsiInflateDynamic(&b, &lit, &dist))
        {
            return 0;
        }
        if (!MsiInflateCodes(&b, &lit, &dist, out, &pos, end))
            return 0;
    }
    return pos == end;
}

typedef struct MsiCab
{
    const u8* data; /* not owned */
    u32 len;
    u32 files_off, nfiles, nfolders, folders_off, folder_stride, data_reserve;
    u8* folder; /* the one decompressed folder held, owned */
    u32 folder_index, folder_len;
    u32 unpacked; /* bytes so far, MSI_CAB_MAX_UNPACKED at most */
} MsiCab;

static inline void MsiCabClose(MsiCab* c)
{
    MSI_FREE(c->folder);
    MsiZero(c, sizeof(*c));
}

static inline int MsiCabOpen(MsiCab* c, const u8* data, u32 len)
{
    MsiZero(c, sizeof(*c));
    if (len < 36 || data[0] != 'M' || data[1] != 'S' || data[2] != 'C' || data[3] != 'F' || data[25] != 1)
        return 0;
    const u32 flags = MsiLe16(data + 30);
    if (flags & 3u) /* a cabinet that continues in another one */
        return 0;
    u32 off = 36;
    u32 folder_reserve = 0;
    if (flags & 4u)
    {
        if (len < 40)
            return 0;
        const u32 header_reserve = MsiLe16(data + 36);
        folder_reserve = data[38];
        c->data_reserve = data[39];
        off = 40 + header_reserve;
    }
    c->data = data;
    c->len = len;
    c->files_off = MsiLe32(data + 16);
    c->nfolders = MsiLe16(data + 26);
    c->nfiles = MsiLe16(data + 28);
    c->folders_off = off;
    c->folder_stride = 8 + folder_reserve;
    c->folder_index = 0xFFFFFFFFu;
    return c->nfolders > 0 && c->nfolders <= MSI_CAB_MAX_FOLDERS && c->files_off < len && off <= len &&
           (size_t)c->nfolders * c->folder_stride <= len - off;
}

/* The format's CSUMCompute: XOR of little-endian words, then the 0-3 bytes
 * left over with the first of them highest. */
static inline u32 MsiCabChecksum(const u8* p, u32 n, u32 seed)
{
    for (; n >= 4; n -= 4, p += 4)
        seed ^= MsiLe32(p);
    u32 rest = 0;
    while (n--)
        rest = (rest << 8) | *p++;
    return seed ^ rest;
}

static inline int MsiCabLoadFolder(MsiCab* c, u32 index)
{
    if (c->folder_index == index)
        return 1;
    const u8* f = c->data + c->folders_off + (size_t)index * c->folder_stride;
    const u32 first = MsiLe32(f), blocks = MsiLe16(f + 4), method = MsiLe16(f + 6) & 0x000F;
    if (method > 1)
        return 0;
    /* First pass: bound every block and size the folder. */
    u32 off = first, total = 0;
    for (u32 i = 0; i < blocks; ++i)
    {
        if (off > c->len || c->len - off < 8 + c->data_reserve)
            return 0;
        const u32 packed = MsiLe16(c->data + off + 4), plain = MsiLe16(c->data + off + 6);
        off += 8 + c->data_reserve;
        if (plain == 0 || plain > 32768 || packed > c->len - off || total > MSI_CAB_MAX_FOLDER - plain)
            return 0;
        off += packed;
        total += plain;
    }
    if (total > MSI_CAB_MAX_UNPACKED - c->unpacked)
        return 0;
    c->unpacked += total;
    u8* out = (u8*)MSI_ALLOC((size_t)total + 1);
    if (!out)
        return 0;
    u32 done = 0;
    off = first;
    for (u32 i = 0; i < blocks; ++i)
    {
        const u8* head = c->data + off;
        const u32 sum = MsiLe32(head), packed = MsiLe16(head + 4), plain = MsiLe16(head + 6);
        off += 8 + c->data_reserve;
        const u8* src = c->data + off;
        /* Over the data, then the header from cbData on. 0: not supplied. */
        int ok = sum == 0 || sum == MsiCabChecksum(head + 4, 4 + c->data_reserve, MsiCabChecksum(src, packed, 0));
        if (method == 0)
        {
            ok = ok && packed == plain;
            if (ok)
                MsiCopy(out + done, src, plain);
        }
        else
        {
            ok = ok && packed >= 2 && src[0] == 'C' && src[1] == 'K' &&
                 MsiInflate(src + 2, packed - 2, out, done, done + plain);
        }
        if (!ok)
        {
            MSI_FREE(out);
            return 0;
        }
        off += packed;
        done += plain;
    }
    MSI_FREE(c->folder);
    c->folder = out;
    c->folder_len = total;
    c->folder_index = index;
    return 1;
}

/* Find `name` and point `*out` into the decompressed folder. The pointer stays
 * valid until the next MsiCabExtract or MsiCabClose. */
static inline int MsiCabExtract(MsiCab* c, const char* name, const u8** out, u32* out_len)
{
    u32 off = c->files_off;
    for (u32 i = 0; i < c->nfiles; ++i)
    {
        if (c->len - off < 17)
            return 0;
        const u8* e = c->data + off;
        u32 end = off + 16;
        while (end < c->len && c->data[end])
            ++end;
        if (end >= c->len)
            return 0;
        if (MsiEq((const char*)(e + 16), name))
        {
            const u32 size = MsiLe32(e), at = MsiLe32(e + 4), folder = MsiLe16(e + 8);
            if (folder >= c->nfolders || !MsiCabLoadFolder(c, folder) || at > c->folder_len ||
                size > c->folder_len - at)
                return 0;
            *out = c->folder + at;
            *out_len = size;
            return 1;
        }
        off = end + 1;
    }
    return 0;
}

#endif /* DUETOS_MSI_CAB_H */
