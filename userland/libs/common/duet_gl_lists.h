#ifndef DUETOS_COMMON_DUET_GL_LISTS_H
#define DUETOS_COMMON_DUET_GL_LISTS_H

/*
 * userland/libs/common/duet_gl_lists.h
 *
 * OpenGL display lists for the two OpenGL DLLs: the recorder, and the table of
 * finished lists. What a recorded command does when it is played is in
 * duet_gl11.h, which calls the exported functions again.
 *
 * A list is one block of 32-bit words. Each command is an operation number, the
 * number of argument words, and those words: floats as their bits, client data
 * (texels, list names) copied, because a program may free it after the call.
 *
 * The including DLL provides DUET_GL_ALLOC(bytes) and DUET_GL_FREE(ptr). The
 * table is guarded by the lock of duet_gl_thread.h; a recorder belongs to one
 * context, and so to one thread.
 */

#include "duet_gl_thread.h"

enum
{
    DUET_GL_OP_BEGIN = 1,
    DUET_GL_OP_END,
    DUET_GL_OP_VERTEX4F,
    DUET_GL_OP_COLOR4F,
    DUET_GL_OP_TEXCOORD2F,
    DUET_GL_OP_ENABLE,
    DUET_GL_OP_DISABLE,
    DUET_GL_OP_BIND_TEXTURE,
    DUET_GL_OP_TEX_ENVI,
    DUET_GL_OP_TEX_PARAMETERI,
    DUET_GL_OP_TEX_IMAGE,
    DUET_GL_OP_TEX_SUB_IMAGE,
    DUET_GL_OP_COPY_TEX_SUB_IMAGE,
    DUET_GL_OP_MATRIX_MODE,
    DUET_GL_OP_LOAD_MATRIXF,
    DUET_GL_OP_MULT_MATRIXF,
    DUET_GL_OP_PUSH_MATRIX,
    DUET_GL_OP_POP_MATRIX,
    DUET_GL_OP_VIEWPORT,
    DUET_GL_OP_SCISSOR,
    DUET_GL_OP_CLEAR,
    DUET_GL_OP_CLEAR_COLOR,
    DUET_GL_OP_CLEAR_DEPTH,
    DUET_GL_OP_CLEAR_STENCIL,
    DUET_GL_OP_BLEND_FUNC,
    DUET_GL_OP_ALPHA_FUNC,
    DUET_GL_OP_DEPTH_FUNC,
    DUET_GL_OP_DEPTH_MASK,
    DUET_GL_OP_DEPTH_RANGE,
    DUET_GL_OP_COLOR_MASK,
    DUET_GL_OP_CULL_FACE,
    DUET_GL_OP_FRONT_FACE,
    DUET_GL_OP_STENCIL_FUNC,
    DUET_GL_OP_STENCIL_OP,
    DUET_GL_OP_STENCIL_MASK,
    DUET_GL_OP_LIST_BASE,
    DUET_GL_OP_CALL_LIST,
    DUET_GL_OP_CALL_LISTS
};

#define DUET_GL_COMPILE 0x1300u
#define DUET_GL_COMPILE_AND_EXECUTE 0x1301u

#define DUET_GL_LIST_MAX_WORDS 0x02000000u /* 128 MiB in one list */
#define DUET_GL_LIST_MAX_NAMES 0x00100000u /* a million lists in one table */
#define DUET_GL_LIST_MAX_NESTING 64

/* A finished list. It never changes; a call in progress keeps it alive after
 * another thread, or the list itself, replaced or deleted it. */
typedef struct
{
    uint32_t refs; /* under the lock */
    uint32_t count;
    uint32_t words[1]; /* count of them */
} DuetGlListBody;

typedef struct
{
    uint32_t name;
    DuetGlListBody* body; /* null: an empty list */
} DuetGlListEntry;

/* Finished lists, sorted by name. */
typedef struct
{
    DuetGlListEntry* at;
    uint32_t count;
    uint32_t cap;
} DuetGlListTable;

/* One context's list state. Zeroed: no list is being made. */
typedef struct
{
    uint32_t name; /* the list being made, 0 = none */
    uint32_t mode;
    uint32_t base; /* glListBase */
    int depth;     /* lists being played, one in the other */
    int failed;    /* a command did not fit in memory: glEndList says so */
    uint32_t cap;  /* words that `body` has room for */
    DuetGlListBody* body;
} DuetGlListState;

static inline uint32_t DuetGlWordOf(float f)
{
    union
    {
        float f;
        uint32_t u;
    } v;
    v.f = f;
    return v.u;
}

static inline float DuetGlFloatOf(uint32_t u)
{
    union
    {
        float f;
        uint32_t u;
    } v;
    v.u = u;
    return v.f;
}

/* Word by word, volatile: the DLLs have no memcpy, and a compiler makes one out
 * of a plain loop. */
static inline void DuetGlCopyWords(void* dst, const void* src, uint32_t words)
{
    volatile uint32_t* d = (volatile uint32_t*)dst;
    const uint32_t* s = (const uint32_t*)src;
    for (uint32_t i = 0; i < words; ++i)
        d[i] = s[i];
}

/* --- Recording --- */

/* Append a command with room for `n` argument words and return that room, or
 * null when nothing is being recorded or memory ran out. */
static uint32_t* DuetGlListAppend(DuetGlListState* st, uint32_t op, uint32_t n)
{
    if (st->name == 0u || st->depth > 0 || st->failed)
        return (uint32_t*)0;
    const uint32_t used = st->body ? st->body->count : 0u;
    if (n > DUET_GL_LIST_MAX_WORDS - 2u || used > DUET_GL_LIST_MAX_WORDS - 2u - n)
    {
        st->failed = 1;
        return (uint32_t*)0;
    }
    const uint32_t need = used + 2u + n;
    if (need > st->cap)
    {
        uint32_t cap = st->cap ? st->cap * 2u : 1000u;
        if (cap < need)
            cap = need;
        DuetGlListBody* body = (DuetGlListBody*)DUET_GL_ALLOC(sizeof(DuetGlListBody) + cap * sizeof(uint32_t));
        if (!body)
        {
            st->failed = 1;
            return (uint32_t*)0;
        }
        body->refs = 1u;
        body->count = used;
        if (st->body)
        {
            DuetGlCopyWords(body->words, st->body->words, used);
            DUET_GL_FREE(st->body);
        }
        st->body = body;
        st->cap = cap;
    }
    uint32_t* w = st->body->words + used;
    w[0] = op;
    w[1] = n;
    st->body->count = need;
    return w + 2;
}

/* 1 while the caller's command goes into a list and is not carried out. */
static inline int DuetGlListOnly(const DuetGlListState* st)
{
    return st->name != 0u && st->depth == 0 && st->mode == DUET_GL_COMPILE;
}

/* Record a command. Returns 1 when that is all the caller has to do. */
static int DuetGlListRecord(DuetGlListState* st, uint32_t op, const uint32_t* args, uint32_t n)
{
    if (st->name == 0u)
        return 0;
    uint32_t* w = DuetGlListAppend(st, op, n);
    if (w)
        DuetGlCopyWords(w, args, n);
    return DuetGlListOnly(st);
}

/* First line of an exported function that lists can hold. The DLL's
 * DuetGlRecordCall(op, args, n) finds the calling thread's recorder. */
#define DUET_GL_RECORD(op, ...)                                                                                        \
    do                                                                                                                 \
    {                                                                                                                  \
        const uint32_t duet_args[] = {__VA_ARGS__};                                                                    \
        if (DuetGlRecordCall(op, duet_args, (uint32_t)(sizeof(duet_args) / sizeof(duet_args[0]))))                     \
            return;                                                                                                    \
    } while (0)

#define DUET_GL_RECORD0(op)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        if (DuetGlRecordCall(op, (const uint32_t*)0, 0u))                                                              \
            return;                                                                                                    \
    } while (0)

static void DuetGlListDiscard(DuetGlListState* st)
{
    DUET_GL_FREE(st->body);
    st->body = (DuetGlListBody*)0;
    st->cap = 0u;
    st->name = 0u;
    st->failed = 0;
}

/* --- The table: every function with the lock held exclusively --- */

/* Index of the first entry whose name is not below `name`. */
static uint32_t DuetGlTableSeek(const DuetGlListTable* t, uint32_t name)
{
    uint32_t lo = 0u;
    uint32_t hi = t->count;
    while (lo < hi)
    {
        const uint32_t mid = lo + (hi - lo) / 2u;
        if (t->at[mid].name < name)
            lo = mid + 1u;
        else
            hi = mid;
    }
    return lo;
}

static DuetGlListEntry* DuetGlTableFind(const DuetGlListTable* t, uint32_t name)
{
    const uint32_t i = DuetGlTableSeek(t, name);
    return (i < t->count && t->at[i].name == name) ? &t->at[i] : (DuetGlListEntry*)0;
}

/* Make room for `n` entries at index `at`, which the caller fills in. */
static int DuetGlTableInsert(DuetGlListTable* t, uint32_t at, uint32_t n)
{
    if (n > DUET_GL_LIST_MAX_NAMES || t->count > DUET_GL_LIST_MAX_NAMES - n)
        return 0;
    if (t->count + n > t->cap)
    {
        uint32_t cap = t->cap ? t->cap * 2u : 256u;
        if (cap < t->count + n)
            cap = t->count + n;
        DuetGlListEntry* grown = (DuetGlListEntry*)DUET_GL_ALLOC(cap * sizeof(DuetGlListEntry));
        if (!grown)
            return 0;
        for (uint32_t i = 0; i < t->count; ++i)
            grown[i] = t->at[i];
        DUET_GL_FREE(t->at);
        t->at = grown;
        t->cap = cap;
    }
    for (uint32_t i = t->count; i > at; --i)
        t->at[i - 1u + n] = t->at[i - 1u];
    t->count += n;
    return 1;
}

static void DuetGlBodyDrop(DuetGlListBody* body)
{
    if (body && --body->refs == 0u)
        DUET_GL_FREE(body);
}

/* `range` new names in a row, each an empty list. Returns the first, or 0. */
static uint32_t DuetGlTableReserve(DuetGlListTable* t, uint32_t range)
{
    /* The usual place is after the last name; else the first gap that fits. */
    uint32_t at = t->count;
    uint32_t first = t->count ? t->at[t->count - 1u].name + 1u : 1u;
    if (first == 0u || range > 0xFFFFFFFFu - first)
    {
        first = 1u;
        for (at = 0u; at < t->count && t->at[at].name - first < range; ++at)
            first = t->at[at].name + 1u;
        if (first == 0u || range > 0xFFFFFFFFu - first)
            return 0u;
    }
    if (!DuetGlTableInsert(t, at, range))
        return 0u;
    for (uint32_t i = 0; i < range; ++i)
    {
        t->at[at + i].name = first + i;
        t->at[at + i].body = (DuetGlListBody*)0;
    }
    return first;
}

/* Put `body` in place of the list `name`. 0 when there is no memory. */
static int DuetGlTableStore(DuetGlListTable* t, uint32_t name, DuetGlListBody* body)
{
    const uint32_t i = DuetGlTableSeek(t, name);
    if (i < t->count && t->at[i].name == name)
    {
        DuetGlBodyDrop(t->at[i].body);
    }
    else
    {
        if (!DuetGlTableInsert(t, i, 1u))
            return 0;
        t->at[i].name = name;
    }
    t->at[i].body = body;
    return 1;
}

/* Delete the lists first, first + 1, ... `range` of them; names that are no
 * lists are skipped. */
static void DuetGlTableDelete(DuetGlListTable* t, uint32_t first, uint32_t range)
{
    const uint32_t from = DuetGlTableSeek(t, first);
    uint32_t to = from;
    while (to < t->count && t->at[to].name - first < range)
        DuetGlBodyDrop(t->at[to++].body);
    for (uint32_t i = to; i < t->count; ++i)
        t->at[from + (i - to)] = t->at[i];
    t->count -= to - from;
}

static inline void DuetGlTableFree(DuetGlListTable* t)
{
    for (uint32_t i = 0; i < t->count; ++i)
        DuetGlBodyDrop(t->at[i].body);
    DUET_GL_FREE(t->at);
    t->at = (DuetGlListEntry*)0;
    t->count = 0u;
    t->cap = 0u;
}

#endif /* DUETOS_COMMON_DUET_GL_LISTS_H */
