/* Hosted test for userland/libc/src/stdio.c number formatting.
 * stdio.c is linked from object library duet_libc_stdio_host, compiled with
 * -Dwrite=duet_stdio_host_write so its output lands in g_out instead of host
 * stdout. */
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

/* Must match userland/libc/include/stdio.h. */
size_t print_fmt(const char* fmt, ...);
size_t print_int(long v);
size_t println(const char* s);
ssize_t duet_stdio_host_write(int fd, const void* buf, size_t len);

static char g_out[512];
static size_t g_len;
static size_t g_cap = sizeof(g_out) - 1u;
static int g_failures;
static int g_writes;

ssize_t duet_stdio_host_write(int fd, const void* buf, size_t len)
{
    ++g_writes;
    if (fd != 1 || g_len + len > g_cap)
        return -1;
    memcpy(g_out + g_len, buf, len);
    g_len += len;
    g_out[g_len] = '\0';
    return (ssize_t)len;
}

static void reset(void)
{
    g_len = 0;
    g_writes = 0;
    g_cap = sizeof(g_out) - 1u;
    g_out[0] = '\0';
}

static void expect(const char* what, size_t ret, const char* want)
{
    if (strcmp(g_out, want) != 0 || ret != strlen(want))
    {
        fprintf(stderr, "FAIL %s: got [%s] (ret %zu), want [%s]\n", what, g_out, ret, want);
        ++g_failures;
    }
}

int main(void)
{
    size_t r;

    reset();
    r = print_fmt("%lu", ULONG_MAX);
    expect("%lu ULONG_MAX", r, "18446744073709551615");

    reset();
    r = print_fmt("%lu", 1ul << 63);
    expect("%lu 2^63", r, "9223372036854775808");

    reset();
    r = print_fmt("n=%lu!", ULONG_MAX);
    expect("mixed literal + %lu", r, "n=18446744073709551615!");

    reset();
    r = print_fmt("%u", 4294967295u);
    expect("%u UINT_MAX", r, "4294967295");

    reset();
    r = print_fmt("%lu", 0ul);
    expect("%lu 0", r, "0");

    reset();
    r = print_fmt("%ld", LONG_MIN);
    expect("%ld LONG_MIN", r, "-9223372036854775808");

    reset();
    r = print_fmt("%d", -42);
    expect("%d -42", r, "-42");

    reset();
    r = print_int(LONG_MIN);
    expect("print_int LONG_MIN", r, "-9223372036854775808");

    reset();
    r = print_int(0);
    expect("print_int 0", r, "0");

    /* The newline goes out with the text, not after it. */
    reset();
    r = println("a line");
    expect("println", r, "a line\n");
    if (g_writes != 1)
    {
        fprintf(stderr, "FAIL println: %d writes, want 1\n", g_writes);
        ++g_failures;
    }

    reset();
    r = println(NULL);
    expect("println NULL", r, "\n");

    /* Regression guard on %lx / %x path after unsigned helper split. */
    reset();
    r = print_fmt("%lx", ULONG_MAX);
    expect("%lx ULONG_MAX", r, "ffffffffffffffff");

    /* Failed write must not be counted in print_fmt's returned byte total. */
    reset();
    g_cap = 2u;
    r = print_fmt("ab%lu", ULONG_MAX);
    expect("write failure excluded", r, "");

    /* Longer than the internal buffer: everything still goes out, in order. */
    {
        char long_arg[400];
        char want[405];
        memset(long_arg, 'a', sizeof(long_arg) - 1u);
        long_arg[sizeof(long_arg) - 1u] = '\0';
        snprintf(want, sizeof(want), "<%s>\n", long_arg);
        reset();
        g_cap = sizeof(g_out) - 1u;
        r = print_fmt("<%s>\n", long_arg);
        expect("longer than the buffer", r, want);
    }

    /* One write per call: each write is a separate serial line fragment, and
     * another process's output can land between two of them. */
    reset();
    r = print_fmt("[x] pid=%d rc=%x %s%c 100%%\n", 7, 0xCAFEu, "ok", '!');
    expect("mixed line", r, "[x] pid=7 rc=cafe ok! 100%\n");
    if (g_writes != 1)
    {
        fprintf(stderr, "FAIL one write per line: got %d writes\n", g_writes);
        ++g_failures;
    }

    if (g_failures == 0)
        printf("[libc-stdio-fmt] PASS\n");
    return g_failures == 0 ? 0 : 1;
}
