/*
 * userland/libs/msi/msi_db.h - the Windows Installer database inside a
 * compound file: packed stream names, the string pool, and column-major
 * tables described by _Columns. Layout as implemented by Wine's
 * dlls/msi/table.c (the format has no public specification).
 *
 * String ids and table sizes are untrusted: a bad id sets `corrupt` and reads
 * as "". Freestanding; the includer defines MSI_ALLOC / MSI_FREE.
 */
#ifndef DUETOS_MSI_DB_H
#define DUETOS_MSI_DB_H

#include "msi_cfb.h"

#define MSI_MAX_COLS 32u
#define MSI_MAX_STRINGS 65536u
#define MSI_MAX_TABLES 256u

typedef struct MsiDb
{
    MsiCfb cfb;
    char* text; /* every pool string, NUL-terminated, owned */
    u32* offs;  /* id -> offset into text, owned */
    u32 nstrings;
    u32 ref_size; /* bytes per string reference: 2 or 3 */
    int corrupt;
} MsiDb;

typedef struct MsiTable
{
    u8* data; /* owned */
    u32 rows, ncols;
    u32 name[MSI_MAX_COLS]; /* string ids */
    u32 type[MSI_MAX_COLS];
    u32 width[MSI_MAX_COLS];
    u32 start[MSI_MAX_COLS]; /* byte width of the columns before this one */
} MsiTable;

static inline int MsiMime(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'A' && c <= 'Z')
        return c - 'A' + 10;
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 36;
    return c == '.' ? 62 : c == '_' ? 63 : -1;
}

/* Pack a table or binary-stream name the way the database stores it. */
static inline u32 MsiStreamName(const char* name, int is_table, u16 out[32])
{
    u32 n = 0;
    if (is_table)
        out[n++] = 0x4840;
    for (u32 i = 0; name[i]; ++i)
    {
        if (n >= 31)
            return 0;
        const int a = MsiMime(name[i]);
        if (a < 0)
        {
            out[n++] = (u16)(u8)name[i];
            continue;
        }
        const int b = name[i + 1] ? MsiMime(name[i + 1]) : -1;
        if (b >= 0)
        {
            out[n++] = (u16)(0x3800 + a + b * 64);
            ++i;
        }
        else
        {
            out[n++] = (u16)(0x4800 + a);
        }
    }
    return n;
}

static inline int MsiDbStream(const MsiDb* db, const char* name, int is_table, u8** out, u32* len)
{
    u16 packed[32];
    const u32 n = MsiStreamName(name, is_table, packed);
    return n != 0 && MsiCfbReadStream(&db->cfb, packed, n, out, len);
}

static inline const char* MsiDbString(MsiDb* db, u32 id)
{
    if (id == 0)
        return "";
    if (id >= db->nstrings)
    {
        db->corrupt = 1;
        return "";
    }
    return db->text + db->offs[id];
}

static inline void MsiDbClose(MsiDb* db)
{
    MSI_FREE(db->text);
    MSI_FREE(db->offs);
    MsiCfbClose(&db->cfb);
    MsiZero(db, sizeof(*db));
}

static inline int MsiDbLoadStrings(MsiDb* db, const u8* pool, u32 pool_len, const u8* data, u32 data_len)
{
    if (pool_len < 4)
        return 0;
    db->ref_size = (MsiLe16(pool + 2) & 0x8000) ? 3u : 2u;
    const u32 count = pool_len / 4;
    if (count > MSI_MAX_STRINGS)
        return 0;
    db->offs = (u32*)MSI_ALLOC((size_t)count * sizeof(u32));
    db->text = (char*)MSI_ALLOC((size_t)data_len + count + 1);
    if (!db->offs || !db->text)
        return 0;
    u32 id = 1, used = 0, out = 0;
    db->text[out++] = 0;
    db->offs[0] = 0;
    for (u32 i = 1; i < count; ++id)
    {
        u32 len = MsiLe16(pool + (size_t)i * 4);
        const u32 refs = MsiLe16(pool + (size_t)i * 4 + 2);
        if (len == 0 && refs != 0) /* a string of 64 KiB or more: no table here needs one */
            return 0;
        ++i;
        if (len > data_len - used)
            return 0;
        db->offs[id] = out;
        MsiCopy(db->text + out, data + used, len);
        out += len;
        db->text[out++] = 0;
        used += len;
    }
    db->nstrings = id;
    return 1;
}

static inline int MsiDbOpen(MsiDb* db, const u8* bytes, u32 size)
{
    MsiZero(db, sizeof(*db));
    if (!MsiCfbOpen(&db->cfb, bytes, size))
        return 0;
    u8 *pool = 0, *data = 0;
    u32 pool_len = 0, data_len = 0;
    int ok = MsiDbStream(db, "_StringPool", 1, &pool, &pool_len) &&
             MsiDbStream(db, "_StringData", 1, &data, &data_len) &&
             MsiDbLoadStrings(db, pool, pool_len, data, data_len);
    MSI_FREE(pool);
    MSI_FREE(data);
    if (!ok)
        MsiDbClose(db);
    return ok;
}

static inline u32 MsiReadLe(const u8* p, u32 width)
{
    u32 v = 0;
    for (u32 i = 0; i < width; ++i)
        v |= (u32)p[i] << (8 * i);
    return v;
}

static inline void MsiTableClose(MsiTable* t)
{
    MSI_FREE(t->data);
    MsiZero(t, sizeof(*t));
}

/* Every table id _Tables or _Columns names, without duplicates. 0 when either
 * is unreadable or there are more than MSI_MAX_TABLES. */
static inline int MsiTableIds(MsiDb* db, u32 ids[MSI_MAX_TABLES], u32* count)
{
    *count = 0;
    for (u32 meta = 0; meta < 2; ++meta)
    {
        u8* data = 0;
        u32 len = 0;
        if (!MsiDbStream(db, meta == 0 ? "_Tables" : "_Columns", 1, &data, &len))
            return 0;
        /* Column-major: the table references come first in both. */
        const u32 stride = meta == 0 ? db->ref_size : 2 * db->ref_size + 4;
        int ok = len % stride == 0;
        for (u32 r = 0; ok && r < len / stride; ++r)
        {
            const u32 id = MsiReadLe(data + (size_t)r * db->ref_size, db->ref_size);
            u32 i = 0;
            while (i < *count && ids[i] != id)
                ++i;
            if (i < *count)
                continue;
            ok = *count < MSI_MAX_TABLES;
            if (ok)
                ids[(*count)++] = id;
        }
        MSI_FREE(data);
        if (!ok)
            return 0;
    }
    return 1;
}

/* Whether the table's stream holds anything. A name too long to be stored
 * cannot be checked, so it counts as holding something. */
static inline int MsiTableHasData(const MsiDb* db, const char* table)
{
    u16 packed[32];
    const u32 n = MsiStreamName(table, 1, packed);
    if (n == 0)
        return 1;
    const u32 id = MsiCfbFind(&db->cfb, packed, n);
    return id != MSI_CFB_NONE && MsiLe32(db->cfb.dir + (size_t)id * 128 + 0x78) != 0;
}

/* 1: loaded (possibly no rows). 0: the database has no such table. -1: corrupt. */
static inline int MsiTableOpen(MsiDb* db, const char* table, MsiTable* t)
{
    MsiZero(t, sizeof(*t));
    u8* cols = 0;
    u32 len = 0;
    if (!MsiDbStream(db, "_Columns", 1, &cols, &len))
        return -1;
    const u32 ref = db->ref_size;
    const u32 stride = 2 * ref + 4;
    const u32 n = len / stride;
    int bad = len % stride != 0;
    for (u32 r = 0; !bad && r < n; ++r)
    {
        /* Column-major: all Table refs, then all Numbers, Names, Types. */
        if (!MsiEq(MsiDbString(db, MsiReadLe(cols + (size_t)r * ref, ref)), table))
            continue;
        const u32 number = MsiLe16(cols + (size_t)n * ref + (size_t)r * 2) - 0x8000u;
        const u32 name = MsiReadLe(cols + (size_t)n * (ref + 2) + (size_t)r * ref, ref);
        const u32 type = MsiLe16(cols + (size_t)n * (2 * ref + 2) + (size_t)r * 2) - 0x8000u;
        if (number < 1 || number > MSI_MAX_COLS || t->type[number - 1] != 0)
        {
            bad = 1;
            break;
        }
        t->name[number - 1] = name;
        t->type[number - 1] = type;
        if (number > t->ncols)
            t->ncols = number;
    }
    MSI_FREE(cols);
    if (bad || db->corrupt)
        return -1;
    if (t->ncols == 0)
        return 0;
    u32 row_width = 0;
    for (u32 c = 0; c < t->ncols; ++c)
    {
        const u32 type = t->type[c];
        if (type == 0)
            return -1;
        const u32 binary = (type & ~0x1000u) == 0x0900u;
        t->width[c] = binary ? 2u : (type & 0x0800u) ? ref : ((type & 0xFFu) <= 2 ? 2u : 4u);
        t->start[c] = row_width;
        row_width += t->width[c];
    }
    u16 packed[32];
    const u32 packed_len = MsiStreamName(table, 1, packed);
    if (MsiCfbFind(&db->cfb, packed, packed_len) == MSI_CFB_NONE)
        return 1; /* declared, no rows */
    /* A stream that is there but unreadable must not read as empty. */
    if (!MsiCfbReadStream(&db->cfb, packed, packed_len, &t->data, &len))
        return -1;
    if (len % row_width != 0)
    {
        MsiTableClose(t);
        return -1;
    }
    t->rows = len / row_width;
    return 1;
}

static inline int MsiColumn(MsiDb* db, const MsiTable* t, const char* name)
{
    for (u32 c = 0; c < t->ncols; ++c)
        if (MsiEq(MsiDbString(db, t->name[c]), name))
            return (int)c;
    return -1;
}

static inline u32 MsiCell(const MsiTable* t, u32 row, int col)
{
    if (col < 0 || (u32)col >= t->ncols || row >= t->rows)
        return 0;
    return MsiReadLe(t->data + (size_t)t->start[col] * t->rows + (size_t)row * t->width[col], t->width[col]);
}

/* String cell; "" for null, a missing column or a non-string column. */
static inline const char* MsiStr(MsiDb* db, const MsiTable* t, u32 row, int col)
{
    if (col < 0 || (u32)col >= t->ncols || !(t->type[col] & 0x0800u))
        return "";
    return MsiDbString(db, MsiCell(t, row, col));
}

/* Integer cell; `fallback` for null. */
static inline int MsiInt(const MsiTable* t, u32 row, int col, int fallback)
{
    const u32 raw = MsiCell(t, row, col);
    if (raw == 0 || (t->type[col] & 0x0800u))
        return fallback;
    return t->width[col] == 2 ? (int)raw - 0x8000 : (int)(raw - 0x80000000u);
}

#endif /* DUETOS_MSI_DB_H */
