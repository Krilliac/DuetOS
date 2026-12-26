/*
 * userland/libs/common/duet_version_info.h
 *
 * The version resource of a PE file: finding it in the file, and looking
 * values up in the block (GetFileVersionInfo*, VerQueryValue*). Shared by the
 * 64-bit and the i386 version.dll and by tests/fuzz/fuzz_win_version.cpp.
 *
 * Both the file and the block are untrusted. Every offset is checked against
 * the file size, the section, the resource directory or the enclosing node
 * before it is used, and every loop is bounded by one of those. No
 * allocation, no global state, no libc; every function may run on any thread.
 *
 * A block as handed to the program (duet_ver_buffer_size bytes):
 *   the resource, padded to 4 bytes | "FE2X" | room for the ANSI form of
 * every string, which VerQueryValueA fills in when it is asked for one.
 */

#ifndef DUETOS_COMMON_DUET_VERSION_INFO_H
#define DUETOS_COMMON_DUET_VERSION_INFO_H

typedef unsigned char duet_ver_u8;
typedef unsigned int duet_ver_u32;

#define DUET_VER_OK 0
#define DUET_VER_NONE 1 /* not a PE file, or no usable version resource */

#define DUET_VER_FIXED_SIZE 52u
#define DUET_VER_MAX_SECTIONS 96u
#define DUET_VER_MAX_ENTRIES 4096u

/* Read exactly n bytes at `at`; 1 / 0. The caller never asks beyond the size it gave. */
typedef int (*duet_ver_read_fn)(void* ctx, duet_ver_u32 at, void* dst, duet_ver_u32 n);

typedef struct DuetVerFile
{
    duet_ver_read_fn read;
    void* ctx;
    duet_ver_u32 size;
} DuetVerFile;

static duet_ver_u32 duet_ver_u16at(const duet_ver_u8* p)
{
    return (duet_ver_u32)p[0] | ((duet_ver_u32)p[1] << 8);
}

static duet_ver_u32 duet_ver_u32at(const duet_ver_u8* p)
{
    return duet_ver_u16at(p) | (duet_ver_u16at(p + 2) << 16);
}

static duet_ver_u32 duet_ver_align4(duet_ver_u32 v)
{
    return (v + 3u) & ~3u;
}

static int duet_ver_get(const DuetVerFile* f, duet_ver_u32 at, void* dst, duet_ver_u32 n)
{
    return at <= f->size && n <= f->size - at && f->read(f->ctx, at, dst, n);
}

/* File offset of `n` bytes at `rva`, all inside one section's data; 0 if there is none. */
static duet_ver_u32 duet_ver_rva(const DuetVerFile* f, duet_ver_u32 sections_at, duet_ver_u32 sections,
                                 duet_ver_u32 rva, duet_ver_u32 n)
{
    for (duet_ver_u32 i = 0; i < sections; ++i)
    {
        duet_ver_u8 s[40];
        if (!duet_ver_get(f, sections_at + i * 40u, s, sizeof(s)))
            return 0;
        const duet_ver_u32 va = duet_ver_u32at(s + 12);
        const duet_ver_u32 raw_size = duet_ver_u32at(s + 16);
        const duet_ver_u32 raw_at = duet_ver_u32at(s + 20);
        if (rva < va || rva - va >= raw_size || n > raw_size - (rva - va))
            continue;
        if (raw_at > f->size || raw_size > f->size - raw_at)
            continue;
        return raw_at + (rva - va);
    }
    return 0;
}

/* In the resource directory at `dir` (relative to `base`), the entry with this
 * id, or the first one when id is 0. Returns its offset field, or ~0. */
static duet_ver_u32 duet_ver_entry(const DuetVerFile* f, duet_ver_u32 base, duet_ver_u32 rsrc_size, duet_ver_u32 dir,
                                   duet_ver_u32 id)
{
    duet_ver_u8 b[16];
    if (dir > rsrc_size || rsrc_size - dir < 16u || !duet_ver_get(f, base + dir, b, 16u))
        return ~0u;
    const duet_ver_u32 named = duet_ver_u16at(b + 12);
    const duet_ver_u32 count = named + duet_ver_u16at(b + 14);
    for (duet_ver_u32 i = id ? named : 0u; i < count && i < DUET_VER_MAX_ENTRIES; ++i)
    {
        const duet_ver_u32 at = dir + 16u + i * 8u;
        if (at > rsrc_size || rsrc_size - at < 8u || !duet_ver_get(f, base + at, b, 8u))
            return ~0u;
        if (id == 0u || duet_ver_u32at(b) == id)
            return duet_ver_u32at(b + 4);
    }
    return ~0u;
}

/* Where the version resource lies in the file. Any language will do: the
 * first is the only one in almost every file. */
static int duet_ver_find(const DuetVerFile* f, duet_ver_u32* out_at, duet_ver_u32* out_len)
{
    duet_ver_u8 b[64];
    if (!duet_ver_get(f, 0u, b, 64u) || b[0] != 'M' || b[1] != 'Z')
        return DUET_VER_NONE;
    const duet_ver_u32 pe = duet_ver_u32at(b + 60);
    if (pe > 0x10000000u || !duet_ver_get(f, pe, b, 26u) || duet_ver_u32at(b) != 0x00004550u)
        return DUET_VER_NONE;
    const duet_ver_u32 sections = duet_ver_u16at(b + 6);
    const duet_ver_u32 opt_size = duet_ver_u16at(b + 20);
    const duet_ver_u32 magic = duet_ver_u16at(b + 24);
    if (sections > DUET_VER_MAX_SECTIONS || (magic != 0x10Bu && magic != 0x20Bu))
        return DUET_VER_NONE;
    /* NumberOfRvaAndSizes, then the directories; the third is the resources. */
    const duet_ver_u32 dirs = magic == 0x20Bu ? 108u : 92u;
    if (opt_size < dirs + 28u || !duet_ver_get(f, pe + 24u + dirs, b, 28u) || duet_ver_u32at(b) < 3u)
        return DUET_VER_NONE;
    const duet_ver_u32 rsrc_rva = duet_ver_u32at(b + 20);
    const duet_ver_u32 rsrc_size = duet_ver_u32at(b + 24);
    const duet_ver_u32 sections_at = pe + 24u + opt_size;
    if (rsrc_rva == 0u || rsrc_size < 16u)
        return DUET_VER_NONE;
    const duet_ver_u32 base = duet_ver_rva(f, sections_at, sections, rsrc_rva, rsrc_size);
    if (base == 0u)
        return DUET_VER_NONE;

    /* type 16 (RT_VERSION) -> name 1 -> language -> data */
    const duet_ver_u32 type = duet_ver_entry(f, base, rsrc_size, 0u, 16u);
    if (type == ~0u || !(type >> 31))
        return DUET_VER_NONE;
    const duet_ver_u32 name = duet_ver_entry(f, base, rsrc_size, type & 0x7FFFFFFFu, 1u);
    if (name == ~0u || !(name >> 31))
        return DUET_VER_NONE;
    const duet_ver_u32 leaf = duet_ver_entry(f, base, rsrc_size, name & 0x7FFFFFFFu, 0u);
    if (leaf >> 31 || leaf > rsrc_size || rsrc_size - leaf < 16u || !duet_ver_get(f, base + leaf, b, 16u))
        return DUET_VER_NONE;
    const duet_ver_u32 len = duet_ver_u32at(b + 4);
    /* The block's own length field has 16 bits. */
    if (len < 40u + DUET_VER_FIXED_SIZE || len > 0xFFFFu)
        return DUET_VER_NONE;
    const duet_ver_u32 at = duet_ver_rva(f, sections_at, sections, duet_ver_u32at(b), len);
    if (at == 0u)
        return DUET_VER_NONE;
    *out_at = at;
    *out_len = len;
    return DUET_VER_OK;
}

static duet_ver_u32 duet_ver_buffer_size(duet_ver_u32 len)
{
    return duet_ver_align4(len) * 2u + 4u;
}

/* Copy the resource into the program's buffer. A buffer smaller than
 * duet_ver_buffer_size gets a shorter block: the block's own length always
 * leaves room for the mark and the ANSI strings, so a lookup stays inside
 * `cap`, and the mark it finds is the one written here, never file content. */
static int duet_ver_load(const DuetVerFile* f, void* dst, duet_ver_u32 cap)
{
    duet_ver_u32 at = 0;
    duet_ver_u32 len = 0;
    const int rc = duet_ver_find(f, &at, &len);
    if (rc != DUET_VER_OK)
        return rc;
    duet_ver_u8* out = (duet_ver_u8*)dst;
    const duet_ver_u32 used = cap < duet_ver_buffer_size(len) ? cap : duet_ver_buffer_size(len);
    const duet_ver_u32 room = used < 4u ? 0u : ((used - 4u) / 2u) & ~3u;
    const duet_ver_u32 n = len < room ? len : room;
    if (n < 8u || !duet_ver_get(f, at, out, n))
        return DUET_VER_NONE;
    const duet_ver_u32 total = duet_ver_u16at(out) < n ? duet_ver_u16at(out) : n;
    if (total < 8u)
        return DUET_VER_NONE; /* no node is that short, and the mark would land on the length */
    out[0] = (duet_ver_u8)total;
    out[1] = (duet_ver_u8)(total >> 8);
    for (duet_ver_u32 i = total; i < used; ++i)
        out[i] = 0;
    const duet_ver_u32 mark = duet_ver_align4(total);
    out[mark] = 'F';
    out[mark + 1] = 'E';
    out[mark + 2] = '2';
    out[mark + 3] = 'X';
    return DUET_VER_OK;
}

typedef struct DuetVerNode
{
    duet_ver_u32 key;       /* offsets from the start of the block */
    duet_ver_u32 value;     /* the value's first byte */
    duet_ver_u32 value_len; /* bytes, or UTF-16 units when is_text */
    duet_ver_u32 children;
    duet_ver_u32 end;
    int is_text;
} DuetVerNode;

/* The node at `at`, which must end at or before `end`. 1 / 0. */
static int duet_ver_node(const duet_ver_u8* block, duet_ver_u32 at, duet_ver_u32 end, DuetVerNode* out)
{
    if (at > end || end - at < 8u)
        return 0;
    const duet_ver_u32 len = duet_ver_u16at(block + at);
    if (len < 8u || len > end - at)
        return 0;
    out->end = at + len;
    out->key = at + 6u;
    out->is_text = duet_ver_u16at(block + at + 4u) == 1u;
    out->value_len = duet_ver_u16at(block + at + 2u);
    duet_ver_u32 p = out->key;
    while (p + 2u <= out->end && duet_ver_u16at(block + p) != 0u)
        p += 2u;
    if (p + 2u > out->end)
        return 0; /* the name has no end */
    p = duet_ver_align4(p + 2u);
    out->value = p < out->end ? p : out->end;
    /* Some resource compilers count the bytes of a string, not its units. */
    const duet_ver_u32 room = (out->end - out->value) / (out->is_text ? 2u : 1u);
    if (out->value_len > room)
        out->value_len = room;
    out->children = duet_ver_align4(out->value + out->value_len * (out->is_text ? 2u : 1u));
    return 1;
}

static duet_ver_u32 duet_ver_lower(duet_ver_u32 c)
{
    return (c >= 'A' && c <= 'Z') ? c + 32u : c;
}

/* One character of the caller's path, which is char or UTF-16. */
static duet_ver_u32 duet_ver_path_at(const void* path, int wide, duet_ver_u32 i)
{
    return wide ? ((const unsigned short*)path)[i] : ((const duet_ver_u8*)path)[i];
}

/* VerQueryValue. *out points into the block; *out_len counts bytes, or
 * characters with the final NUL for a string. ansi != 0 returns strings as
 * Latin-1, from the room behind the block. 1 / 0. */
static int duet_ver_query(const void* data, const void* path, int wide, int ansi, void** out, duet_ver_u32* out_len)
{
    duet_ver_u8* block = (duet_ver_u8*)data;
    const duet_ver_u32 total = duet_ver_u16at(block);
    DuetVerNode n;
    if (!duet_ver_node(block, 0u, total, &n))
        return 0;
    int is_root = 1;
    duet_ver_u32 i = 0;
    for (;;)
    {
        while (duet_ver_path_at(path, wide, i) == '\\')
            ++i;
        if (duet_ver_path_at(path, wide, i) == 0u)
            break;
        is_root = 0;
        duet_ver_u32 at = n.children;
        const duet_ver_u32 end = n.end;
        for (;;)
        {
            if (!duet_ver_node(block, at, end, &n))
                return 0;
            /* The name has a NUL inside the node, so k stops there. */
            duet_ver_u32 k = 0;
            duet_ver_u32 want = duet_ver_path_at(path, wide, i);
            while (want != 0u && want != '\\' &&
                   duet_ver_lower(want) == duet_ver_lower(duet_ver_u16at(block + n.key + k * 2u)))
            {
                ++k;
                want = duet_ver_path_at(path, wide, i + k);
            }
            if ((want == 0u || want == '\\') && duet_ver_u16at(block + n.key + k * 2u) == 0u)
            {
                i += k;
                break;
            }
            at = duet_ver_align4(n.end);
        }
    }
    if (is_root && (n.value_len < DUET_VER_FIXED_SIZE || duet_ver_u32at(block + n.value) != 0xFEEF04BDu))
        return 0;
    *out = block + n.value;
    *out_len = n.value_len;
    if (!ansi || !n.is_text)
        return 1;

    const duet_ver_u32 mark = duet_ver_align4(total);
    if (block[mark] != 'F' || block[mark + 1u] != 'E' || block[mark + 2u] != '2' || block[mark + 3u] != 'X')
        return 0; /* not a buffer GetFileVersionInfo has filled: no room for the ANSI form */
    /* Half the offset of the string: every string has its own place, and all fit in half the block. */
    duet_ver_u8* narrow = block + mark + 4u + n.value / 2u;
    for (duet_ver_u32 k = 0; k < n.value_len; ++k)
    {
        const duet_ver_u32 c = duet_ver_u16at(block + n.value + k * 2u);
        narrow[k] = (duet_ver_u8)(c < 0x100u ? c : '?');
    }
    *out = narrow;
    return 1;
}

#endif /* DUETOS_COMMON_DUET_VERSION_INFO_H */
