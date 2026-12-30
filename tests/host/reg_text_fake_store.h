/* tests/host/reg_text_fake_store.h -- a few registry values behind SYS_REGISTRY's
 * value ops (3 query, 4 set, 7 enumerate, 8 key info), with the kernel's size and
 * status rules (registry.cpp). One key; the store is what both the 32-bit and the
 * 64-bit DLLs would find. */
#ifndef DUETOS_REG_TEXT_FAKE_STORE_H
#define DUETOS_REG_TEXT_FAKE_STORE_H

#include "w2a_c_check.h"

#define FAKE_DATA_MAX 768u /* kSidecarDataMax */

typedef struct
{
    char name[64];
    unsigned type;
    unsigned size;
    unsigned char data[FAKE_DATA_MAX];
} FakeValue;

static FakeValue g_fake[8];
static unsigned g_fake_count = 0;

static FakeValue* fake_find(const char* name)
{
    for (unsigned i = 0; i < g_fake_count; ++i)
        if (strcmp(g_fake[i].name, name) == 0)
            return &g_fake[i];
    return (FakeValue*)0;
}

static void fake_put(const char* name, unsigned type, const void* data, unsigned size)
{
    FakeValue* v = fake_find(name);
    if (!v)
        v = &g_fake[g_fake_count++];
    memset(v, 0, sizeof(*v));
    strcpy(v->name, name);
    v->type = type;
    v->size = size;
    if (size)
        memcpy(v->data, data, size);
}

static int fake_holds(const char* name, const void* data, unsigned size)
{
    const FakeValue* v = fake_find(name);
    return v && v->size == size && memcmp(v->data, data, size) == 0;
}

static unsigned fake_registry(unsigned long long op, unsigned long long a2, unsigned long long a3,
                              unsigned long long a4, unsigned long long a5)
{
    if (op == 3u)
    {
        const FakeValue* v = fake_find((const char*)a2);
        if (!v)
            return 0xC0000034u;
        const unsigned packed[2] = {v->type, v->size};
        if (a5)
            memcpy((void*)a5, packed, sizeof(packed));
        if (!a3)
            return 0;
        if (a4 < v->size)
            return 0xC0000023u;
        memcpy((void*)a3, v->data, v->size);
        return 0;
    }
    if (op == 4u)
    {
        if (a4 > FAKE_DATA_MAX)
            return 0xC000009Au;
        if (a4 && !a3)
            return 0xC000000Du;
        fake_put((const char*)a2, (unsigned)a5, (const void*)a3, (unsigned)a4);
        return 0;
    }
    if (op == 7u)
    {
        if (a2 >= g_fake_count)
            return 0x8000001Au;
        const FakeValue* v = &g_fake[a2];
        const unsigned hdr[4] = {(unsigned)a2, v->type, v->size, (unsigned)strlen(v->name)};
        memset((void*)a3, 0, 32);
        memcpy((void*)a3, hdr, sizeof(hdr));
        strcpy((char*)a3 + 32, v->name);
        return 0;
    }
    if (op == 8u || op == 13u)
    {
        unsigned long long info[16] = {0};
        info[1] = g_fake_count;
        for (unsigned i = 0; i < g_fake_count; ++i)
            if (g_fake[i].size > info[4])
                info[4] = g_fake[i].size;
        memcpy((void*)a2, info, op == 8u ? 40u : 128u);
        return 0;
    }
    return 0;
}

#endif /* DUETOS_REG_TEXT_FAKE_STORE_H */
