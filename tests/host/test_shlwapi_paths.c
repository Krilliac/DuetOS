/* shlwapi path helpers, compiled from the shipping shlwapi.c and shlwapi_32.c:
 * joins never write past MAX_PATH, and the answers match what Windows 11's
 * shlwapi returns for the same inputs, except for the differences listed at the
 * top of duet_path.h (here: the "C:/x.y/z" rows). */
#include "w2a_c_check.h"

#include <string.h>

#define DUETOS_SHLWAPI_HOST_TEST 1

static char g_query_path[260];
static int g_query_calls = 0;

/* "/disk/0/dir" is a directory, "/disk/0/file" a file, nothing else exists. */
static long long shlwapi_sys_query_attributes(const char* kpath, int len, unsigned char* info56)
{
    ++g_query_calls;
    memcpy(g_query_path, kpath, (size_t)len);
    g_query_path[len] = 0;
    memset(info56, 0, 56);
    if (strcmp(g_query_path, "/disk/0/dir") == 0)
    {
        info56[48] = 0x10;
        return 0;
    }
    if (strcmp(g_query_path, "/disk/0/file") == 0)
    {
        info56[48] = 0x80;
        return 0;
    }
    return (long long)0xC0000034u;
}

/* One key "App" under HKCU with a child "Sub" and a grandchild "Leaf". */
static int g_key_alive[3] = {1, 1, 1}; /* App, Sub, Leaf */
static int g_reg_calls = 0;

static long long shlwapi_sys_registry(long long op, long long a1, long long a2, long long a3, long long a4)
{
    static const char* const kNames[3] = {"App", "Sub", "Leaf"};
    (void)a4;
    ++g_reg_calls;
    if (op == 1) /* open(parent, path, &handle) */
    {
        const char* path = (const char*)(unsigned long long)a2;
        for (int i = 0; i < 3; ++i)
        {
            const int parent_ok = a1 == (i == 0 ? 0x80000001ll : 0x100 + i - 1);
            if (parent_ok && g_key_alive[i] && strcmp(path, kNames[i]) == 0)
            {
                *(long long*)(unsigned long long)a3 = 0x100 + i;
                return 0;
            }
        }
        return (long long)0xC0000034u;
    }
    if (op == 9) /* enumerate(handle, index, stage) */
    {
        const int child = (int)(a1 - 0x100) + 1;
        unsigned char* stage = (unsigned char*)(unsigned long long)a3;
        if (a2 != 0 || child < 1 || child > 2 || !g_key_alive[child])
            return (long long)0x8000001Au;
        *(unsigned int*)(stage + 16) = (unsigned int)strlen(kNames[child]);
        memcpy(stage + 32, kNames[child], strlen(kNames[child]) + 1);
        return 0;
    }
    if (op == 11) /* delete(parent, name) */
    {
        const char* name = (const char*)(unsigned long long)a2;
        for (int i = 0; i < 3; ++i)
        {
            const int parent_ok = a1 == (i == 0 ? 0x80000001ll : 0x100 + i - 1);
            if (parent_ok && g_key_alive[i] && strcmp(name, kNames[i]) == 0)
            {
                if (i < 2 && g_key_alive[i + 1])
                    return (long long)0xC0000121u; /* has subkeys */
                g_key_alive[i] = 0;
                return 0;
            }
        }
        return (long long)0xC0000034u;
    }
    return 0;
}

#define size_t duet_shlwapi_size_t
#define __declspec(x)
#define __stdcall
#include "../../userland/libs/shlwapi/shlwapi.c"
#include "../../userland/libs/shlwapi_32/shlwapi_32.c"
#undef __stdcall
#undef __declspec
#undef size_t

#define GUARD 1100

typedef struct
{
    wchar_t16 dst[260];
    wchar_t16 canary[GUARD];
} WideBuf;

static void arm(WideBuf* b, const char* initial)
{
    memset(b, 0, sizeof(*b));
    for (int i = 0; i < GUARD; ++i)
        b->canary[i] = 0xC5C5u;
    for (int i = 0; initial[i]; ++i)
        b->dst[i] = (wchar_t16)(unsigned char)initial[i];
}

static int canary_ok(const WideBuf* b)
{
    for (int i = 0; i < GUARD; ++i)
        if (b->canary[i] != 0xC5C5u)
            return 0;
    return 1;
}

static const wchar_t16* wide(const char* s)
{
    static wchar_t16 ring[8][1100];
    static int next = 0;
    wchar_t16* out = ring[next++ & 7];
    int i = 0;
    for (; s[i] && i < 1099; ++i)
        out[i] = (wchar_t16)(unsigned char)s[i];
    out[i] = 0;
    return out;
}

static int same(const wchar_t16* got, const char* want)
{
    int i = 0;
    for (; i < 259 && want[i]; ++i)
        if (got[i] != (wchar_t16)(unsigned char)want[i])
            return 0;
    return got[i] == 0;
}

static void test_joins_stay_inside_max_path(void)
{
    char tail[1001];
    memset(tail, 'n', 1000);
    tail[1000] = 0;
    WideBuf b;

    arm(&b, "");
    W2A_EXPECT(PathCombineW(b.dst, wide("C:\\dir"), wide(tail)) == 0);
    W2A_EXPECT(b.dst[0] == 0);
    W2A_EXPECT(canary_ok(&b));

    arm(&b, "C:\\dir");
    W2A_EXPECT(PathAppendW(b.dst, wide(tail)) == 0);
    W2A_EXPECT(canary_ok(&b));

    arm(&b, "");
    W2A_EXPECT(PathCanonicalizeW(b.dst, wide(tail)) == 0);
    W2A_EXPECT(b.dst[0] == 0);
    W2A_EXPECT(canary_ok(&b));

    /* 259 characters plus the terminator fit; one more does not. */
    tail[259] = 0;
    arm(&b, "");
    W2A_EXPECT(PathCombineW(b.dst, 0, wide(tail)) == b.dst);
    W2A_EXPECT(same(b.dst, tail));
    W2A_EXPECT(canary_ok(&b));
    tail[259] = 'n';
    tail[260] = 0;
    arm(&b, "");
    W2A_EXPECT(PathCombineW(b.dst, 0, wide(tail)) == 0);
    W2A_EXPECT(canary_ok(&b));

    struct
    {
        char dst[260];
        char canary[GUARD];
    } n;
    memset(&n, 0, sizeof(n));
    memset(n.canary, 0x5C, sizeof(n.canary));
    strcpy(n.dst, "C:\\dir");
    tail[260] = 'n';
    tail[1000] = 0;
    W2A_EXPECT(PathAppendA(n.dst, tail) == 0);
    for (int i = 0; i < GUARD; ++i)
    {
        if (n.canary[i] != 0x5C)
        {
            W2A_EXPECT(n.canary[i] == 0x5C);
            break;
        }
    }
    strcpy(n.dst, "C:\\dir");
    W2A_EXPECT(PathAppendA(n.dst, "file.txt") == 1);
    W2A_EXPECT(strcmp(n.dst, "C:\\dir\\file.txt") == 0);
    strcpy(n.dst, "C:\\dir\\sub");
    W2A_EXPECT(PathAppendA(n.dst, "..\\") == 1);
    W2A_EXPECT(strcmp(n.dst, "C:\\dir\\") == 0);

    /* The other writers into a MAX_PATH buffer have the same limit. */
    tail[258] = 0;
    arm(&b, tail);
    W2A_EXPECT(PathAddBackslashW(b.dst) != 0);
    W2A_EXPECT(canary_ok(&b));
    tail[258] = 'n';
    tail[259] = 0;
    arm(&b, tail);
    W2A_EXPECT(PathAddBackslashW(b.dst) == 0);
    W2A_EXPECT(canary_ok(&b));
    arm(&b, "C:\\a.txt");
    tail[259] = 'n';
    W2A_EXPECT(PathRenameExtensionW(b.dst, wide(tail)) == 0);
    W2A_EXPECT(canary_ok(&b));
    W2A_EXPECT(same(b.dst, "C:\\a.txt"));
}

static void test_join_answers(void)
{
    static const char* const kCombine[][3] = {
        {"C:\\a\\b", "..\\c", "C:\\a\\c"},
        {"C:\\a\\b", "D:\\x", "D:\\x"},
        {"C:\\a\\b", "\\c", "C:\\c"},
        {"C:\\a", "b\\", "C:\\a\\b\\"},
        {"C:\\a\\", ".", "C:\\a"},
        {"C:\\", "..", "C:\\"},
        {"C:\\a", "\\\\srv\\sh\\f", "\\\\srv\\sh\\f"},
        {"", "x", "x"},
        {"a", "b", "a\\b"},
        {"C:\\a", "", "C:\\a"},
        {"C:", "x", "C:\\x"},
        {"C:\\a\\b", "..\\", "C:\\a\\"},
        {"C:\\a\\b", ".\\", "C:\\a\\b\\"},
        {"C:\\a\\b", "sub\\..\\", "C:\\a\\b\\"},
        {"C:\\a\\b\\c", "..\\..\\", "C:\\a\\"},
        {"C:\\a", "..\\..\\", "C:\\"},
        {"\\\\srv\\", "\\x", "\\\\srv\\x"},
        {"\\\\srv", "\\x", "\\\\srv\\x"},
        {"\\\\srv\\sh\\d", "\\x", "\\\\srv\\sh\\x"},
    };
    static const char* const kAppend[][3] = {
        {"C:\\a", "\\b", "C:\\a\\b"},
        {"C:\\a", "D:\\x", "D:\\x"},
        {"", "b", "b"},
        {"C:\\a", "..\\b", "C:\\b"},
        {"C:\\a", "\\\\srv\\sh", "\\\\srv\\sh"},
        {"C:\\a\\b", "..\\", "C:\\a\\"},
        {"C:\\a\\b", ".\\", "C:\\a\\b\\"},
    };
    static const char* const kCanon[][2] = {
        {"C:\\a\\..", "C:\\"},
        {"C:\\..", "C:\\"},
        {"..\\c", "c"},
        {"a\\..", "\\"},
        {"C:\\a\\.\\b", "C:\\a\\b"},
        {"\\\\srv\\sh\\..\\x", "\\\\srv\\x"},
        {"C:\\a\\b\\..\\..\\..", "C:\\"},
        {"", "\\"},
        {".", "\\"},
        {"C:\\a\\", "C:\\a\\"},
        /* Only a final dot segment without a separator takes one with it. */
        {"C:\\a\\b\\..\\", "C:\\a\\"},
        {"C:\\a\\b\\.\\", "C:\\a\\b\\"},
        {"a\\b\\..\\", "a\\"},
        {"C:\\a\\b\\..\\.", "C:\\a"},
        {"C:\\a\\b\\.\\..", "C:\\a"},
        {"C:\\..\\", "C:\\"},
        {"..\\", "\\"},
    };
    WideBuf b;
    for (unsigned i = 0; i < sizeof(kCombine) / sizeof(kCombine[0]); ++i)
    {
        arm(&b, "");
        const int ok = PathCombineW(b.dst, wide(kCombine[i][0]), wide(kCombine[i][1])) != 0;
        if (!ok || !same(b.dst, kCombine[i][2]))
            fprintf(stderr, "combine row %u\n", i);
        W2A_EXPECT(ok && same(b.dst, kCombine[i][2]));
    }
    for (unsigned i = 0; i < sizeof(kAppend) / sizeof(kAppend[0]); ++i)
    {
        arm(&b, kAppend[i][0]);
        const int ok = PathAppendW(b.dst, wide(kAppend[i][1])) != 0;
        if (!ok || !same(b.dst, kAppend[i][2]))
            fprintf(stderr, "append row %u\n", i);
        W2A_EXPECT(ok && same(b.dst, kAppend[i][2]));
    }
    for (unsigned i = 0; i < sizeof(kCanon) / sizeof(kCanon[0]); ++i)
    {
        arm(&b, "");
        const int ok = PathCanonicalizeW(b.dst, wide(kCanon[i][0])) != 0;
        if (!ok || !same(b.dst, kCanon[i][1]))
            fprintf(stderr, "canon row %u\n", i);
        W2A_EXPECT(ok && same(b.dst, kCanon[i][1]));
    }
}

static void test_split_answers(void)
{
    static const char* const kExt[][2] = {
        {"C:\\dir.v1\\file", ""}, {"a.b c", ""}, {"f.tar.gz", ".gz"},
        {"C:/x.y/z", ""},         {"a. b", ""},  {"C:\\d\\f.txt", ".txt"},
    };
    for (unsigned i = 0; i < sizeof(kExt) / sizeof(kExt[0]); ++i)
    {
        W2A_EXPECT(same(PathFindExtensionW(wide(kExt[i][0])), kExt[i][1]));
        W2A_EXPECT(strcmp(PathFindExtensionA(kExt[i][0]), kExt[i][1]) == 0);
    }

    static const struct
    {
        const char* in;
        int result;
        const char* out;
    } kSpec[] = {
        {"C:\\file", 1, "C:\\"},  {"C:\\", 0, "C:\\"},     {"\\file", 1, "\\"},           {"file", 1, ""},
        {"C:\\a\\b", 1, "C:\\a"}, {"C:\\a\\", 1, "C:\\a"}, {"\\\\srv\\sh", 1, "\\\\srv"}, {"C:file", 1, "C:"},
    };
    WideBuf b;
    for (unsigned i = 0; i < sizeof(kSpec) / sizeof(kSpec[0]); ++i)
    {
        arm(&b, kSpec[i].in);
        const int got = PathRemoveFileSpecW(b.dst);
        if (got != kSpec[i].result || !same(b.dst, kSpec[i].out))
            fprintf(stderr, "filespec row %u\n", i);
        W2A_EXPECT(got == kSpec[i].result && same(b.dst, kSpec[i].out));
    }

    /* PathAddBackslash returns the terminator, not a flag. */
    arm(&b, "C:\\a");
    W2A_EXPECT((size_t)PathAddBackslashW(b.dst) == (size_t)(b.dst + 5));
    arm(&b, "");
    W2A_EXPECT((size_t)PathAddBackslashW(b.dst) == (size_t)b.dst && b.dst[0] == 0);
}

/* The buffer is MAX_PATH: a path the two quotes do not fit stays as it was. */
static void test_quote_stays_inside_max_path(void)
{
    char path[260];
    memset(path, 'n', sizeof(path));
    path[1] = ' ';
    WideBuf b;

    /* 257 characters, two quotes and the terminator fill the buffer exactly. */
    path[257] = 0;
    arm(&b, path);
    W2A_EXPECT(PathQuoteSpacesW(b.dst) == 1);
    W2A_EXPECT(canary_ok(&b));
    W2A_EXPECT(b.dst[0] == '"' && b.dst[258] == '"' && b.dst[259] == 0);

    for (int len = 258; len <= 259; ++len)
    {
        memset(path, 'n', sizeof(path));
        path[1] = ' ';
        path[len] = 0;
        arm(&b, path);
        W2A_EXPECT(PathQuoteSpacesW(b.dst) == 0);
        W2A_EXPECT(canary_ok(&b));
        W2A_EXPECT(same(b.dst, path));
    }
    arm(&b, "C:\\none");
    W2A_EXPECT(PathQuoteSpacesW(b.dst) == 0);
    W2A_EXPECT(same(b.dst, "C:\\none"));
}

/* Rename and remove act on the extension PathFindExtension reports. */
static void test_extension_is_one_answer(void)
{
    static const char* const kRows[][3] = {
        /* in, renamed to ".x", extension removed */
        {"C:\\a.b c", "C:\\a.b c.x", "C:\\a.b c"},
        {"a. b", "a. b.x", "a. b"},
        {"C:\\dir.v1\\file", "C:\\dir.v1\\file.x", "C:\\dir.v1\\file"},
        {"C:/x.y/z", "C:/x.y/z.x", "C:/x.y/z"},
        {"f.tar.gz", "f.tar.x", "f.tar"},
    };
    WideBuf b;
    for (unsigned i = 0; i < sizeof(kRows) / sizeof(kRows[0]); ++i)
    {
        arm(&b, kRows[i][0]);
        const int renamed = PathRenameExtensionW(b.dst, wide(".x"));
        if (!renamed || !same(b.dst, kRows[i][1]))
            fprintf(stderr, "rename row %u\n", i);
        W2A_EXPECT(renamed && same(b.dst, kRows[i][1]));

        arm(&b, kRows[i][0]);
        PathRemoveExtensionW(b.dst);
        if (!same(b.dst, kRows[i][2]))
            fprintf(stderr, "removeW row %u\n", i);
        W2A_EXPECT(same(b.dst, kRows[i][2]));

        char narrow[64];
        strcpy(narrow, kRows[i][0]);
        PathRemoveExtensionA(narrow);
        if (strcmp(narrow, kRows[i][2]) != 0)
            fprintf(stderr, "removeA row %u\n", i);
        W2A_EXPECT(strcmp(narrow, kRows[i][2]) == 0);
    }
}

static void test_directory_and_registry(void)
{
    W2A_EXPECT(PathIsDirectoryW(wide("C:\\dir")) != 0);
    W2A_EXPECT(PathIsDirectoryW(wide("C:\\file")) == 0);
    W2A_EXPECT(PathIsDirectoryW(wide("C:\\nope")) == 0);
    /* U+0144 & 0xFF is 'D': a name the kernel cannot carry names nothing. */
    wchar_t16 alias[] = {'C', ':', '\\', 0x0164u, 'i', 'r', 0};
    g_query_calls = 0;
    W2A_EXPECT(PathIsDirectoryW(alias) == 0);
    W2A_EXPECT(PathFileExistsW(alias) == 0);
    W2A_EXPECT(g_query_calls == 0);
    /* Latin-1 has a byte form, as in kernel32's file calls. */
    wchar_t16 latin[] = {'C', ':', '\\', 0x00E4u, 0};
    W2A_EXPECT(PathFileExistsW(latin) == 0);
    W2A_EXPECT(g_query_calls == 1);
    W2A_EXPECT(strcmp(g_query_path, "/disk/0/\xE4") == 0);

    wchar_t16 bad[] = {0x0141u, 'p', 'p', 0};
    g_reg_calls = 0;
    W2A_EXPECT(SHDeleteKeyW((void*)0x80000001ull, bad) != 0);
    W2A_EXPECT(SHDeleteKeyW((void*)0x80000001ull, wide("")) != 0);
    W2A_EXPECT(g_reg_calls == 0);
    W2A_EXPECT(SHDeleteKeyW((void*)0x80000001ull, wide("Gone")) == 2);
    W2A_EXPECT(SHDeleteKeyW((void*)0x80000001ull, wide("App")) == 0);
    W2A_EXPECT(!g_key_alive[0] && !g_key_alive[1] && !g_key_alive[2]);
}

int main(void)
{
    test_joins_stay_inside_max_path();
    test_join_answers();
    test_split_answers();
    test_quote_stays_inside_max_path();
    test_extension_is_one_answer();
    test_directory_and_registry();
    return w2a_finish("shlwapi_paths");
}
