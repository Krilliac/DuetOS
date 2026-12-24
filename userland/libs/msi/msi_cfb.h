/*
 * userland/libs/msi/msi_cfb.h - read-only OLE compound file ([MS-CFB]) reader.
 *
 * The container of a .msi database. Every offset, count and chain link comes
 * from an untrusted file: each sector number is range-checked, each chain is
 * bounded by the sector count (so a cycle ends), and no stream may be larger
 * than the file that holds it.
 *
 * Header-only and freestanding; the includer defines MSI_ALLOC / MSI_FREE.
 * Compiles as C (msi.dll) and C++ (tests/host, tests/fuzz).
 */
#ifndef DUETOS_MSI_CFB_H
#define DUETOS_MSI_CFB_H

#include "msi_util.h"

#define MSI_CFB_END 0xFFFFFFFEu
#define MSI_CFB_NONE 0xFFFFFFFFu
#define MSI_CFB_MAX_BYTES (64u * 1024u * 1024u)

typedef struct MsiCfb
{
    const u8* data; /* not owned; must outlive the reader */
    u32 size;
    u32 ssize;        /* sector size, 512 or 4096 */
    u32 sector_count; /* whole sectors after the header */
    u32* fat;
    u32 fat_count;
    u8* minifat;
    u32 minifat_count;
    u8* dir;
    u32 dir_count;
    u32* walk; /* MsiCfbFind's stack, so that a lookup cannot fail for memory */
    u8* mini;
    u32 mini_size;
} MsiCfb;

static inline const u8* MsiCfbSector(const MsiCfb* c, u32 n)
{
    return n < c->sector_count ? c->data + (size_t)(n + 1) * c->ssize : (const u8*)0;
}

/* Concatenate the FAT chain starting at `start`. `*out` is owned by the caller. */
static inline int MsiCfbReadChain(const MsiCfb* c, u32 start, u8** out, u32* out_len)
{
    u32 count = 0;
    for (u32 s = start; s != MSI_CFB_END; s = c->fat[s])
    {
        if (s >= c->sector_count || s >= c->fat_count || ++count > c->sector_count)
            return 0;
    }
    u8* buf = (u8*)MSI_ALLOC((size_t)count * c->ssize + 1);
    if (!buf)
        return 0;
    u32 s = start;
    for (u32 i = 0; i < count; ++i, s = c->fat[s])
        MsiCopy(buf + (size_t)i * c->ssize, MsiCfbSector(c, s), c->ssize);
    *out = buf;
    *out_len = count * c->ssize;
    return 1;
}

static inline void MsiCfbClose(MsiCfb* c)
{
    MSI_FREE(c->fat);
    MSI_FREE(c->minifat);
    MSI_FREE(c->dir);
    MSI_FREE(c->walk);
    MSI_FREE(c->mini);
    MsiZero(c, sizeof(*c));
}

/* Whether a walk of the root's whole tree ends within the dir_count visits that
 * MsiCfbFind allows itself. With a loop, or branches shared often enough,
 * MsiCfbFind would give up before it reaches a stream and call it absent. */
static inline int MsiCfbTreeIsSound(const MsiCfb* c)
{
    u32* stack = c->walk; /* at most 1 + 2 * dir_count entries */
    u32 depth = 0, visited = 0;
    stack[depth++] = MsiLe32(c->dir + 0x4C); /* root's child */
    while (depth > 0)
    {
        const u32 id = stack[--depth];
        if (id >= c->dir_count)
            continue;
        if (++visited > c->dir_count)
            return 0;
        const u8* e = c->dir + (size_t)id * 128;
        stack[depth++] = MsiLe32(e + 0x44);
        stack[depth++] = MsiLe32(e + 0x48);
    }
    return 1;
}

static inline int MsiCfbLoad(MsiCfb* c)
{
    const u8* h = c->data;
    static const u8 kSignature[8] = {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1};
    if (c->size < 512 || c->size > MSI_CFB_MAX_BYTES)
        return 0;
    for (u32 i = 0; i < 8; ++i)
        if (h[i] != kSignature[i])
            return 0;
    const u32 major = MsiLe16(h + 0x1A);
    const u32 shift = MsiLe16(h + 0x1E);
    if (!((major == 3 && shift == 9) || (major == 4 && shift == 12)) || MsiLe16(h + 0x1C) != 0xFFFE ||
        MsiLe16(h + 0x20) != 6 || MsiLe32(h + 0x38) != 4096)
        return 0;
    c->ssize = 1u << shift;
    if (c->size < 2 * c->ssize)
        return 0;
    c->sector_count = c->size / c->ssize - 1;

    /* The FAT: its sector numbers come from the header array, then the DIFAT chain. */
    const u32 per = c->ssize / 4;
    const u32 nfat = MsiLe32(h + 0x2C);
    if (nfat == 0 || nfat > c->sector_count)
        return 0;
    c->fat = (u32*)MSI_ALLOC((size_t)nfat * c->ssize);
    if (!c->fat)
        return 0;
    u32 difat = MsiLe32(h + 0x44);
    u32 slot = 0, hops = 0;
    const u8* table = h + 0x4C;
    u32 table_entries = 109;
    for (u32 i = 0; i < nfat; ++i, ++slot)
    {
        if (slot == table_entries)
        {
            table = MsiCfbSector(c, difat);
            if (!table || ++hops > c->sector_count)
                return 0;
            table_entries = per - 1;
            difat = MsiLe32(table + (size_t)table_entries * 4);
            slot = 0;
        }
        const u8* sector = MsiCfbSector(c, MsiLe32(table + (size_t)slot * 4));
        if (!sector)
            return 0;
        for (u32 k = 0; k < per; ++k)
            c->fat[i * per + k] = MsiLe32(sector + (size_t)k * 4);
    }
    c->fat_count = nfat * per;

    u32 bytes = 0;
    if (!MsiCfbReadChain(c, MsiLe32(h + 0x30), &c->dir, &bytes) || bytes < 128)
        return 0;
    c->dir_count = bytes / 128;
    c->walk = (u32*)MSI_ALLOC((size_t)c->dir_count * 3 * sizeof(u32));
    if (!c->walk || !MsiCfbTreeIsSound(c))
        return 0;
    if (MsiLe32(h + 0x3C) != MSI_CFB_END)
    {
        if (!MsiCfbReadChain(c, MsiLe32(h + 0x3C), &c->minifat, &bytes))
            return 0;
        c->minifat_count = bytes / 4;
    }
    const u32 mini_start = MsiLe32(c->dir + 0x74);
    if (mini_start != MSI_CFB_END)
    {
        if (!MsiCfbReadChain(c, mini_start, &c->mini, &bytes))
            return 0;
        const u32 declared = MsiLe32(c->dir + 0x78);
        c->mini_size = declared < bytes ? declared : bytes;
    }
    return 1;
}

static inline int MsiCfbOpen(MsiCfb* c, const u8* data, u32 size)
{
    MsiZero(c, sizeof(*c));
    c->data = data;
    c->size = size;
    if (MsiCfbLoad(c))
        return 1;
    MsiCfbClose(c);
    return 0;
}

/* Directory entry of the root storage's stream named `name` (UTF-16), or NONE
 * when there is none. Not reentrant: one reader per thread. */
static inline u32 MsiCfbFind(const MsiCfb* c, const u16* name, u32 len)
{
    u32* stack = c->walk; /* at most 1 + 2 * dir_count entries */
    u32 depth = 0, visited = 0, found = MSI_CFB_NONE;
    stack[depth++] = MsiLe32(c->dir + 0x4C); /* root's child */
    while (depth > 0 && found == MSI_CFB_NONE)
    {
        const u32 id = stack[--depth];
        if (id >= c->dir_count || ++visited > c->dir_count)
            continue;
        const u8* e = c->dir + (size_t)id * 128;
        if (e[0x42] == 2 && MsiLe16(e + 0x40) == (len + 1) * 2 && len < 32)
        {
            u32 i = 0;
            while (i < len && MsiLe16(e + (size_t)i * 2) == name[i])
                ++i;
            if (i == len)
                found = id;
        }
        stack[depth++] = MsiLe32(e + 0x44);
        stack[depth++] = MsiLe32(e + 0x48);
    }
    return found;
}

/* Read a root-level stream. `*out` (NUL-padded by one byte) is caller-owned. */
static inline int MsiCfbReadStream(const MsiCfb* c, const u16* name, u32 name_len, u8** out, u32* out_len)
{
    const u32 id = MsiCfbFind(c, name, name_len);
    if (id == MSI_CFB_NONE)
        return 0;
    const u8* e = c->dir + (size_t)id * 128;
    const u32 size = MsiLe32(e + 0x78);
    const u32 start = MsiLe32(e + 0x74);
    if (size > c->size)
        return 0;
    u8* buf = (u8*)MSI_ALLOC((size_t)size + 1);
    if (!buf)
        return 0;
    const int small = size < 4096;
    const u32 unit = small ? 64u : c->ssize;
    u32 done = 0, s = start;
    while (done < size)
    {
        const u8* src;
        if (small)
        {
            if (s >= c->minifat_count || (size_t)s * 64 + 64 > c->mini_size)
                break;
            src = c->mini + (size_t)s * 64;
        }
        else
        {
            src = MsiCfbSector(c, s);
            if (!src || s >= c->fat_count)
                break;
        }
        const u32 n = size - done < unit ? size - done : unit;
        MsiCopy(buf + done, src, n);
        done += n;
        s = small ? MsiLe32(c->minifat + (size_t)s * 4) : c->fat[s];
    }
    if (done != size)
    {
        MSI_FREE(buf);
        return 0;
    }
    buf[size] = 0;
    *out = buf;
    *out_len = size;
    return 1;
}

#endif /* DUETOS_MSI_CFB_H */
