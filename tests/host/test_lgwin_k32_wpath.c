/* LG-win32-userland-libs (triage-E B13): DeleteFileW / MoveFileW / CreateFileW
 * must not narrow UTF-16 with `& 0xFF`. U+0100 became NUL (the path silently
 * ended there) and U+0141 became 'A'. The shared helper refuses any code unit
 * above 0xFF and any over-long path; the three entry points in the shipping
 * sources must use it. kernel32 is x64 int-0x80 code that cannot be linked
 * here, so the helper is exercised directly and the sources are checked for
 * the call (and the absence of the mask). */
#include "w2a_c_check.h"

#include "../../userland/libs/kernel32/kernel32_wpath.h"

#include <stdlib.h>

static void test_helper_semantics(void)
{
    char out[16];
    static const unsigned short ok[] = {'C', ':', '\\', 'a', 0xE9 /* e-acute, Latin-1 */, 0};
    W2A_EXPECT(Win32WidePathToNarrow(ok, out, (int)sizeof(out)) == 5);
    W2A_EXPECT((unsigned char)out[4] == 0xE9u && out[5] == '\0');

    static const unsigned short empty[] = {0};
    W2A_EXPECT(Win32WidePathToNarrow(empty, out, (int)sizeof(out)) == 0 && out[0] == '\0');

    /* U+0100 must fail, not truncate the path at that point. */
    static const unsigned short u0100[] = {'d', 'i', 'r', 0x0100, 'x', 0};
    W2A_EXPECT(Win32WidePathToNarrow(u0100, out, (int)sizeof(out)) == WIN32_WPATH_UNREPRESENTABLE);
    /* U+0141 must not alias to 'A' (0x41). */
    static const unsigned short u0141[] = {0x0141, 0};
    W2A_EXPECT(Win32WidePathToNarrow(u0141, out, (int)sizeof(out)) == WIN32_WPATH_UNREPRESENTABLE);
    /* A surrogate pair (U+1F600) is two units above 0xFF. */
    static const unsigned short pair[] = {0xD83D, 0xDE00, 0};
    W2A_EXPECT(Win32WidePathToNarrow(pair, out, (int)sizeof(out)) == WIN32_WPATH_UNREPRESENTABLE);

    /* capacity includes the NUL: 15 chars fit in 16, 16 do not. */
    unsigned short w15[16], w16[17];
    for (int i = 0; i < 15; ++i)
        w15[i] = 'a';
    w15[15] = 0;
    for (int i = 0; i < 16; ++i)
        w16[i] = 'a';
    w16[16] = 0;
    W2A_EXPECT(Win32WidePathToNarrow(w15, out, 16) == 15);
    W2A_EXPECT(Win32WidePathToNarrow(w16, out, 16) == WIN32_WPATH_TOO_LONG);
    W2A_EXPECT(Win32WidePathToNarrow(w15, out, 0) == WIN32_WPATH_TOO_LONG);
}

static char* slurp(const char* path)
{
    FILE* f = fopen(path, "rb");
    if (!f)
        return (char*)0;
    char* buf = (char*)malloc((size_t)1 << 23);
    size_t n = buf ? fread(buf, 1, ((size_t)1 << 23) - 1, f) : 0;
    fclose(f);
    if (buf)
        buf[n] = 0;
    return buf;
}

/* Copies the text from `needle` to the next "\n}\n" (the function body). */
static int body_of(const char* src, const char* needle, char* body, size_t cap)
{
    const char* s = strstr(src, needle);
    if (!s)
        return 0;
    const char* e = strstr(s, "\n}\n");
    if (!e)
        return 0;
    size_t len = (size_t)(e - s);
    if (len >= cap)
        len = cap - 1;
    memcpy(body, s, len);
    body[len] = 0;
    return 1;
}

static void check_fn(const char* src, const char* sig)
{
    char body[4096];
    W2A_EXPECT(body_of(src, sig, body, sizeof(body)));
    /* kernel32_path.c: Win32WidePathToNarrow plus the last error. */
    W2A_EXPECT(strstr(body, "kernel32_narrow_name(") != (char*)0);
    W2A_EXPECT(strstr(body, "& 0xFF") == (char*)0);
}

/* File-mapping names: the body narrows through the helper and no longer
 * masks name code units (the W^X check's `protect & 0xFFu` is unrelated). */
static void check_mapping_fn(const char* src, const char* sig, const char* old_mask)
{
    char body[8192];
    W2A_EXPECT(body_of(src, sig, body, sizeof(body)));
    W2A_EXPECT(strstr(body, "Win32WidePathToNarrow(name") != (char*)0);
    W2A_EXPECT(strstr(body, old_mask) == (char*)0);
}

static void test_sources_use_the_helper(void)
{
    char* fs = slurp(LGWIN_K32_FS_SRC);
    char* io = slurp(LGWIN_K32_IO_SRC);
    W2A_EXPECT(fs != (char*)0 && io != (char*)0);
    if (fs)
    {
        check_fn(fs, "BOOL DeleteFileW(const wchar_t16* path)");
        check_fn(fs, "BOOL MoveFileW(const wchar_t16* src, const wchar_t16* dst)");
    }
    if (io)
    {
        check_fn(io, "HANDLE CreateFileW(const wchar_t16* lpFileName");
        check_mapping_fn(io, "HANDLE CreateFileMappingW(HANDLE hFile", "name[ni] & 0xFF");
        check_mapping_fn(io, "HANDLE OpenFileMappingW(DWORD desired", "name[i] & 0xFF");
    }
    free(fs);
    free(io);
}

int main(void)
{
    test_helper_semantics();
    test_sources_use_the_helper();
    return w2a_finish("lgwin_k32_wpath");
}
