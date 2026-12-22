/* kernel32.dll's own PathCanonicalizeW and PathRenameExtensionW, compiled from
 * the shipping kernel32_fs.c: like shlwapi's, they never write past the
 * caller's MAX_PATH buffer. */
#include "w2a_c_check.h"

#include <string.h>

#define __declspec(x)
#define __stdcall
#include "../../userland/libs/kernel32/kernel32_fs.c"
#undef __stdcall
#undef __declspec

#define GUARD 2048

typedef struct
{
    unsigned short dst[260];
    unsigned short canary[GUARD];
} WideBuf;

static unsigned short g_wide[1100];

static const unsigned short* wide(const char* s)
{
    unsigned i = 0;
    for (; s[i] && i + 1u < 1100u; ++i)
        g_wide[i] = (unsigned short)(unsigned char)s[i];
    g_wide[i] = 0;
    return g_wide;
}

static void arm(WideBuf* b, const char* text)
{
    memset(b, 0x5C, sizeof(*b));
    unsigned i = 0;
    for (; text[i]; ++i)
        b->dst[i] = (unsigned short)(unsigned char)text[i];
    b->dst[i] = 0;
}

static int canary_ok(const WideBuf* b)
{
    for (int i = 0; i < GUARD; ++i)
        if (b->canary[i] != 0x5C5C)
            return 0;
    return 1;
}

static int same(const unsigned short* w, const char* s)
{
    unsigned i = 0;
    for (; s[i]; ++i)
        if (w[i] != (unsigned short)(unsigned char)s[i])
            return 0;
    return w[i] == 0;
}

int main(void)
{
    char tail[1001];
    memset(tail, 'n', 1000);
    tail[1000] = 0;
    WideBuf b;

    arm(&b, "");
    W2A_EXPECT(PathCanonicalizeW(b.dst, wide(tail)) == 0);
    W2A_EXPECT(b.dst[0] == 0);
    W2A_EXPECT(canary_ok(&b));

    arm(&b, "");
    W2A_EXPECT(PathCanonicalizeW(b.dst, wide("C:\\a\\..\\b")) == 1);
    W2A_EXPECT(same(b.dst, "C:\\b"));

    /* A trailing separator after the last dot segment belongs to the answer. */
    arm(&b, "");
    W2A_EXPECT(PathCanonicalizeW(b.dst, wide("C:\\a\\b\\..\\")) == 1);
    W2A_EXPECT(same(b.dst, "C:\\a\\"));

    arm(&b, "C:\\a.txt");
    tail[259] = 0;
    W2A_EXPECT(PathRenameExtensionW(b.dst, wide(tail)) == 0);
    W2A_EXPECT(canary_ok(&b));
    W2A_EXPECT(same(b.dst, "C:\\a.txt"));

    arm(&b, "C:\\dir.v1\\file");
    W2A_EXPECT(PathRenameExtensionW(b.dst, wide(".bak")) == 1);
    W2A_EXPECT(same(b.dst, "C:\\dir.v1\\file.bak"));

    return w2a_finish("k32_paths");
}
