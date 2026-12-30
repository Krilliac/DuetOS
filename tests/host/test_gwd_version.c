/* g-win-draw: version.dll gave the same made-up block for every file, whether
 * it exists or not (the 32-bit one even answered "DuetOS" to every string).
 * Reads a small PE with a version resource through the shipping DLL source.
 * GWD_VERSION_32 selects the i386 DLL. */
#include "w2a_c_check.h"

#include "gwd_fake_gdi.h"

static unsigned g_last_error;
static long long ver_syscall(long long nr, long long a1, long long a2, long long a3, long long a4)
{
    if (nr == 10)
    {
        g_last_error = (unsigned)a1;
        return 0;
    }
    return fk_syscall(nr, a1, a2, a3, a4, 0, 0);
}

#define DUETOS_VERSION_HOST_TEST 1
#define __declspec(x)
#ifdef GWD_VERSION_32
#define __stdcall
#define TEST_NAME "gwd_version_32"
#include "../../userland/libs/version_32/version_32.c"
typedef WCHAR wchar_t16;
#else
#define TEST_NAME "gwd_version"
#include "../../userland/libs/version/version.c"
#endif
#undef __declspec

/* --- a PE file with one version resource -------------------------- */

enum
{
    kRawAt = 0x400,
    kRva = 0x3000,
    kVersionAt = 0x60, /* inside .rsrc */
};
static unsigned char g_pe[0x800];
static unsigned g_ver_len;

static void w16(unsigned at, unsigned v)
{
    g_pe[at] = (unsigned char)v;
    g_pe[at + 1] = (unsigned char)(v >> 8);
}
static void w32(unsigned at, unsigned v)
{
    w16(at, v & 0xFFFFu);
    w16(at + 2, v >> 16);
}

/* Append a block node; returns its offset. `value` is text when it is not NULL. */
static unsigned node_open(unsigned* at, const char* key, const char* value)
{
    *at = (*at + 3u) & ~3u;
    const unsigned start = *at;
    w16(start + 2, value ? (unsigned)strlen(value) + 1u : 0u);
    w16(start + 4, 1);
    *at += 6;
    for (const char* p = key;; ++p)
    {
        w16(*at, (unsigned char)*p);
        *at += 2;
        if (!*p)
            break;
    }
    *at = (*at + 3u) & ~3u;
    for (const char* p = value; p; ++p)
    {
        w16(*at, (unsigned char)*p);
        *at += 2;
        if (!*p)
            break;
    }
    return start;
}
static void node_close(unsigned start, unsigned at)
{
    w16(start, at - start);
}

static void build_pe(void)
{
    memset(g_pe, 0, sizeof(g_pe));
    g_pe[0] = 'M';
    g_pe[1] = 'Z';
    w32(0x3C, 0x80);
    memcpy(g_pe + 0x80, "PE\0\0", 4);
    w16(0x84, 0x8664);
    w16(0x86, 1);     /* one section */
    w16(0x94, 240);   /* optional header size */
    w16(0x98, 0x20B); /* PE32+ */
    w32(0x98 + 108, 16);
    w32(0x98 + 112 + 16, kRva);
    w32(0x98 + 112 + 20, 0x400);
    const unsigned sec = 0x98 + 240;
    memcpy(g_pe + sec, ".rsrc", 5);
    w32(sec + 8, 0x400);
    w32(sec + 12, kRva);
    w32(sec + 16, 0x400);
    w32(sec + 20, kRawAt);

    /* type 16 -> name 1 -> language 0x409 -> data */
    w16(kRawAt + 14, 1);
    w32(kRawAt + 16, 16);
    w32(kRawAt + 20, 0x80000018u);
    w16(kRawAt + 0x18 + 14, 1);
    w32(kRawAt + 0x18 + 16, 1);
    w32(kRawAt + 0x18 + 20, 0x80000030u);
    w16(kRawAt + 0x30 + 14, 1);
    w32(kRawAt + 0x30 + 16, 0x409);
    w32(kRawAt + 0x30 + 20, 0x48);
    w32(kRawAt + 0x48, kRva + kVersionAt);

    unsigned at = kRawAt + kVersionAt;
    const unsigned root = node_open(&at, "VS_VERSION_INFO", NULL);
    w16(root + 2, 52);
    w16(root + 4, 0);
    w32(at, 0xFEEF04BDu);
    w32(at + 4, 0x10000);
    w32(at + 8, 7u << 16 | 3u);
    w32(at + 12, 2u << 16 | 1u);
    at += 52;
    const unsigned sfi = node_open(&at, "StringFileInfo", NULL);
    const unsigned table = node_open(&at, "040904B0", NULL);
    unsigned s = node_open(&at, "CompanyName", "Acme");
    node_close(s, at);
    s = node_open(&at, "ProductName", "Seven \xA9 Three");
    node_close(s, at);
    node_close(table, at);
    node_close(sfi, at);
    const unsigned vfi = node_open(&at, "VarFileInfo", NULL);
    s = node_open(&at, "Translation", NULL);
    w16(s + 2, 4);
    w16(s + 4, 0);
    w32(at, 0x04B00409u);
    at += 4;
    node_close(s, at);
    node_close(vfi, at);
    node_close(root, at);
    g_ver_len = at - root;
    w32(kRawAt + 0x4C, g_ver_len);
}

static unsigned u32_at(const void* p)
{
    unsigned v;
    memcpy(&v, p, sizeof(v));
    return v;
}

int main(void)
{
    static const wchar_t16 file[] = {'C', ':', '\\', 'p', '\\', 's', 'e', 'v', 'e', 'n', '.', 'e', 'x', 'e', 0};
    static const wchar_t16 root[] = {'\\', 0};
    static const wchar_t16 product[] = {'\\', 'S', 't',  'r', 'i', 'n', 'g', 'F', 'i', 'l', 'e', 'I',  'n',
                                        'f',  'o', '\\', '0', '4', '0', '9', '0', '4', 'b', '0', '\\', 'P',
                                        'r',  'o', 'd',  'u', 'c', 't', 'N', 'a', 'm', 'e', 0};
    setvbuf(stdout, NULL, _IONBF, 0);
    build_pe();
    g_fk_file[0].path = "/disk/0/p/seven.exe";
    g_fk_file[0].bytes = g_pe;
    g_fk_file[0].len = sizeof(g_pe);

    DWORD handle = 5;
    const DWORD size = GetFileVersionInfoSizeW(file, &handle);
    W2A_EXPECT(size >= g_ver_len && handle == 0);
    W2A_EXPECT(GetFileVersionInfoSizeA("C:\\p\\seven.exe", &handle) == size);
    unsigned char* data = (unsigned char*)malloc(size ? size : 1);
    W2A_EXPECT(GetFileVersionInfoW(file, 0, size, data) == 1);

    void* p = NULL;
    unsigned int len = 0;
    W2A_EXPECT(VerQueryValueW(data, root, &p, &len) == 1 && len == 52);
    W2A_EXPECT(p && u32_at(p) == 0xFEEF04BDu && u32_at((char*)p + 8) == 0x00070003u &&
               u32_at((char*)p + 12) == 0x00020001u);

    /* Names compare without case, and the length counts the NUL. */
    W2A_EXPECT(VerQueryValueW(data, product, &p, &len) == 1 && len == 14);
    W2A_EXPECT(p && ((wchar_t16*)p)[0] == 'S' && ((wchar_t16*)p)[6] == 0xA9 && ((wchar_t16*)p)[13] == 0);
    W2A_EXPECT(VerQueryValueA(data, "\\StringFileInfo\\040904B0\\ProductName", &p, &len) == 1 && len == 14);
    W2A_EXPECT(p && strcmp((const char*)p, "Seven \xA9 Three") == 0);
    W2A_EXPECT(VerQueryValueA(data, "\\StringFileInfo\\040904B0\\CompanyName", &p, &len) == 1 && len == 5);
    W2A_EXPECT(p && strcmp((const char*)p, "Acme") == 0);
    W2A_EXPECT(VerQueryValueA(data, "\\VarFileInfo\\Translation", &p, &len) == 1 && len == 4);
    W2A_EXPECT(p && u32_at(p) == 0x04B00409u);
    W2A_EXPECT(VerQueryValueA(data, "\\StringFileInfo\\040904B0\\Comments", &p, &len) == 0);
    W2A_EXPECT(VerQueryValueA(data, "\\StringFileInfo\\040904B0\\Product", &p, &len) == 0);

    /* Each failure has its own code. */
    g_last_error = 0;
    W2A_EXPECT(GetFileVersionInfoSizeA("C:\\p\\none.exe", &handle) == 0 && g_last_error == 2);
    W2A_EXPECT(GetFileVersionInfoA("C:\\p\\none.exe", 0, size, data) == 0);
    g_fk_file[1].path = "/disk/0/p/text.txt";
    g_fk_file[1].bytes = (const unsigned char*)"MZ, but only a text";
    g_fk_file[1].len = 19;
    g_last_error = 0;
    W2A_EXPECT(GetFileVersionInfoSizeA("C:\\p\\text.txt", &handle) == 0 && g_last_error == 1813);

    /* Whatever a file says, nothing outside it or outside the buffer is touched (the sanitizers watch). */
    unsigned char* damaged = (unsigned char*)malloc(sizeof(g_pe));
    g_fk_file[1].bytes = damaged;
    g_fk_file[1].len = sizeof(g_pe);
    for (unsigned i = 0; i < kRawAt + kVersionAt + g_ver_len; ++i)
    {
        for (unsigned k = 0; k < 3; ++k)
        {
            memcpy(damaged, g_pe, sizeof(g_pe));
            damaged[i] = (unsigned char)(k == 0 ? 0xFF : k == 1 ? 0 : damaged[i] + 1);
            const DWORD n = GetFileVersionInfoSizeA("C:\\p\\text.txt", &handle);
            if (n == 0 || n > 0x40000u)
                continue;
            unsigned char* block = (unsigned char*)malloc(n);
            if (GetFileVersionInfoA("C:\\p\\text.txt", 0, n, block))
            {
                (void)VerQueryValueW(block, root, &p, &len);
                if (VerQueryValueW(block, product, &p, &len) && len)
                    W2A_EXPECT((unsigned char*)p + len * 2 <= block + n);
                if (VerQueryValueA(block, "\\StringFileInfo\\040904B0\\ProductName", &p, &len) && len)
                    W2A_EXPECT((unsigned char*)p + len <= block + n);
            }
            free(block);
        }
    }
    /* A buffer that is too small is filled as far as it goes, and says so itself. Both the heap and the
     * file hold the DLL's own mark, "FE2X", where a careless lookup would find it. */
    memcpy(damaged, g_pe, sizeof(g_pe));
    const unsigned behind = (g_ver_len + 3u) & ~3u;
    memcpy(damaged + kRawAt + kVersionAt + behind, "FE2X", 4);
    const unsigned len_at = kRawAt + 0x4C;
    damaged[len_at] = (unsigned char)(behind + 4u);
    damaged[len_at + 1] = (unsigned char)((behind + 4u) >> 8);
    int narrow_found = 0;
    for (unsigned n = 0; n < size; ++n)
    {
        for (int marked = 0; marked < 2; ++marked)
        {
            unsigned char* block = (unsigned char*)malloc(n ? n : 1);
            for (unsigned i = 0; i < n; ++i)
                block[i] = (unsigned char)"FE2X"[i & 3u];
            if (GetFileVersionInfoA(marked ? "C:\\p\\text.txt" : "C:\\p\\seven.exe", 0, n, block))
            {
                (void)VerQueryValueW(block, root, &p, &len);
                if (VerQueryValueW(block, product, &p, &len) && len)
                    W2A_EXPECT((unsigned char*)p + len * 2 <= block + n);
                if (VerQueryValueA(block, "\\StringFileInfo\\040904B0\\CompanyName", &p, &len) && len)
                {
                    W2A_EXPECT((unsigned char*)p + len <= block + n);
                    ++narrow_found;
                }
                if (VerQueryValueA(block, "\\StringFileInfo\\040904B0\\ProductName", &p, &len) && len)
                    W2A_EXPECT((unsigned char*)p + len <= block + n);
            }
            free(block);
        }
    }
    W2A_EXPECT(narrow_found > 0);
    /* A block that says it is empty is no version. */
    memset(damaged + kRawAt + kVersionAt, 0, 2);
    unsigned char* small = (unsigned char*)malloc(size);
    W2A_EXPECT(GetFileVersionInfoA("C:\\p\\text.txt", 0, size, small) == 0);
    free(small);
    free(damaged);
    free(data);
    W2A_EXPECT(g_fk_open_files == 0);
    return w2a_finish(TEST_NAME);
}
