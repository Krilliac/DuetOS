/* CommandLineToArgvW from the shipping shell32.c (and, with SHELL32_TEST_32,
 * shell32_32.c). Every expected row is what Windows 11's shell32 returns. */
#include "w2a_c_check.h"

#include <stdlib.h>
#include <string.h>

#define DUETOS_SHELL32_HOST_TEST 1

static void* g_block = 0;

/* SYS_HEAP_ALLOC stand-in: exactly the requested size, so ASan sees an overrun. */
static void* shell32_heap_alloc(unsigned long long bytes)
{
    g_block = malloc((size_t)bytes);
    return g_block;
}

static unsigned shell32_exe_path(unsigned short* out, unsigned cap)
{
    static const char kPath[] = "X:\\APPS\\PROG.EXE";
    unsigned i = 0;
    for (; kPath[i] && i + 1u < cap; ++i)
        out[i] = (unsigned short)kPath[i];
    out[i] = 0;
    return i;
}

#define __declspec(x)
#define __stdcall
#ifdef SHELL32_TEST_32
#include "../../userland/libs/shell32_32/shell32_32.c"
#define TEST_NAME "shell32_32_cmdline"
#else
#include "../../userland/libs/shell32/shell32.c"
#define TEST_NAME "shell32_cmdline"
#endif
#undef __stdcall
#undef __declspec

typedef struct
{
    const char* line;
    int argc;
    const char* argv[5];
} Row;

static const Row kRows[] = {
    {"app.exe \"C:\\My Files\\a --delete b.txt\"", 2, {"app.exe", "C:\\My Files\\a --delete b.txt"}},
    {"\"C:\\Program Files\\a.exe\" \"my file.txt\"", 2, {"C:\\Program Files\\a.exe", "my file.txt"}},
    {"p a\\\\\\b d\"e f\"g h", 4, {"p", "a\\\\\\b", "de fg", "h"}},
    {"p a\\\\\\\"b c d", 4, {"p", "a\\\"b", "c", "d"}},          /* 2n+1: literal quote */
    {"p a\\\\\\\\\"b c\" d e", 4, {"p", "a\\\\b c", "d", "e"}}, /* 2n: quote mode */
    {"p \"\" x", 3, {"p", "", "x"}},
    {"  p x", 3, {"", "p", "x"}},
    {"p x  ", 2, {"p", "x"}},
    {"\"a\"b c", 3, {"a", "b", "c"}},
    {"a\"b c\" d", 2, {"a\"b", "c d"}},
    {"p \"\"\"", 2, {"p", "\""}},
    {"p \"a\"\"b\"", 2, {"p", "a\"b"}},
    {"p \"a\"\"\" b", 2, {"p", "a\" b"}},
    {"p a\"\"b", 2, {"p", "ab"}},
    {"p \"\"\"a\"\"\" b", 3, {"p", "\"a\"", "b"}},
    {"p x\\\\", 2, {"p", "x\\\\"}},
    {"\"unterminated a b", 1, {"unterminated a b"}},
    {"p \"unterminated a b", 2, {"p", "unterminated a b"}},
    {"   ", 1, {""}},
    {"\"\" x", 2, {"", "x"}},
    {"p\tq\nr", 2, {"p", "q\nr"}},
    {"p \"a\\\\\" b", 3, {"p", "a\\", "b"}},
    {"p \"\"\"\"\"\" z", 3, {"p", "\"\"", "z"}},
    {"p \"a b\"c\"d e\"", 2, {"p", "a bcd e"}},
    {"", 1, {"X:\\APPS\\PROG.EXE"}},
};

static int same(const unsigned short* got, const char* want)
{
    int i = 0;
    for (; want[i]; ++i)
        if (got[i] != (unsigned short)(unsigned char)want[i])
            return 0;
    return got[i] == 0;
}

int main(void)
{
    for (unsigned r = 0; r < sizeof(kRows) / sizeof(kRows[0]); ++r)
    {
        unsigned short line[128];
        unsigned i = 0;
        for (; kRows[r].line[i]; ++i)
            line[i] = (unsigned short)(unsigned char)kRows[r].line[i];
        line[i] = 0;
        int argc = -1;
        g_block = 0;
        unsigned short** argv = (unsigned short**)CommandLineToArgvW(line, &argc);
        int ok = argv != 0 && argc == kRows[r].argc;
        for (int a = 0; ok && a < argc; ++a)
            ok = same(argv[a], kRows[r].argv[a]);
        ok = ok && argv[argc] == 0;
        /* One heap block, which the caller releases with a single LocalFree. */
        ok = ok && (void*)argv == g_block;
        if (!ok)
            fprintf(stderr, "row %u: %s (argc %d)\n", r, kRows[r].line, argc);
        W2A_EXPECT(ok);
        free(g_block);
    }
    return w2a_finish(TEST_NAME);
}
