/* duet-term's paste: clipboard text is written by any program that was once in
 * front, the terminal's shell runs with the service's authority, and the shell
 * runs a line on CR. So a paste must never submit or send a control key.
 * The shipping duet-term.c runs against a fake kernel; Shift+Insert goes
 * through its real key handler and the bytes queued for the PTY are checked. */
#include "int80_shim.h"
#include "w2a_c_check.h"

#include <stdlib.h>
#include <string.h>

/* From the DuetOS <stdio.h>, which the host's shadows. */
size_t println(const char* s);
size_t print_fmt(const char* f, ...);

#define main duet_term_main
#include "../../userland/native-apps/duet-term/duet-term.c"
#undef main

static const char* g_clip;
static size_t g_clip_len;

long long duet_fake_int80_c(const struct duet_int80_regs* r)
{
    if (r->rax == DUET_SYS_WIN_GET_KEYSTATE)
        return r->rdi == VK_SHIFT ? 0x8000 : 0;
    if (r->rax == DUET_SYS_WIN_CLIP_GET_TEXT)
    {
        /* Like DoWinClipGetText: a text longer than the buffer is cut. */
        const size_t n = g_clip_len < r->rsi ? g_clip_len : r->rsi - 1U;
        memcpy((void*)(uintptr_t)r->rdi, g_clip, n);
        ((char*)(uintptr_t)r->rdi)[n] = '\0';
        return (long long)n;
    }
    return 0;
}

/* libc and PTY calls of the parts this test does not run. */
size_t println(const char* s)
{
    (void)s;
    return 0;
}
size_t print_fmt(const char* f, ...)
{
    (void)f;
    return 0;
}
void duet_sleep_ms(unsigned long ms)
{
    (void)ms;
}
long duet_handle_read(unsigned long h, void* b, size_t n)
{
    return -1;
}
long duet_handle_write(unsigned long h, const void* b, size_t n)
{
    return -1;
}
int duet_process_wait(unsigned long h, unsigned int* code)
{
    return -1;
}
int duet_handle_close(unsigned long h)
{
    return 0;
}
long duet_spawn_ex(const char* p, unsigned long f, const duet_spawn_stdio_t* s, const char* c, unsigned long* o)
{
    return -1;
}
int duet_pty_open_master(unsigned long* m, unsigned* i)
{
    return -1;
}
unsigned long duet_pty_open_slave(unsigned i)
{
    return 0;
}
long duet_pty_ioctl(unsigned long h, unsigned long r, void* a, size_t n)
{
    return -1;
}

static term_t* g_term;

static void expect_paste(int line, int bracketed, const char* clip, size_t clip_len, size_t queued, const char* want,
                         size_t want_len)
{
    term_t* t = g_term;
    memset(t, 0, sizeof(*t));
    t->vt.mode_bracketed_paste = (uint8_t)bracketed;
    t->out_len = queued;
    g_clip = clip;
    g_clip_len = clip_len;
    on_key_down(t, VK_INSERT, 0);
    const size_t got = t->out_len - queued;
    if (got != want_len || memcmp(t->out + queued, want, want_len) != 0)
    {
        printf("%s:%d: FAIL: paste queued %zu bytes, expected %zu:", __FILE__, line, got, want_len);
        for (size_t i = 0; i < got && i < 48; ++i)
            printf(" %02x", t->out[queued + i]);
        printf("\n");
        ++g_w2a_failures;
    }
}
#define PASTE(bracketed, clip, want)                                                                                   \
    expect_paste(__LINE__, bracketed, clip, sizeof(clip) - 1, 0, want, sizeof(want) - 1)

int main(void)
{
    g_term = (term_t*)calloc(1, sizeof(term_t));

    /* Plain mode: nothing the shell acts on, line breaks and tabs become blanks. */
    PASTE(0, "a\nb\x03", "a b");
    PASTE(0, "x\r\nrm y\r", "x rm y ");
    PASTE(0, "a\tb", "a b");
    PASTE(0, "\x1b[A\x7f\x08\x15z", "[Az");
    PASTE(0, "\x03", "");
    {
        char all[255];
        for (int i = 0; i < 255; ++i)
            all[i] = (char)(i + 1);
        memset(g_term, 0, sizeof(*g_term));
        g_clip = all;
        g_clip_len = sizeof(all);
        on_key_down(g_term, VK_INSERT, 0);
        size_t controls = 0;
        for (size_t i = 0; i < g_term->out_len; ++i)
            controls += g_term->out[i] < 0x20 || g_term->out[i] == 0x7F;
        W2A_EXPECT(g_term->out_len > 0x5E);
        W2A_EXPECT(controls == 0);
    }

    /* Bracketed mode: the program asked for line breaks and tabs, no more. */
    PASTE(1, "a\nb\tc\x03", "\x1b[200~a\rb\tc\x1b[201~");
    PASTE(1, "a\r\nb", "\x1b[200~a\rb\x1b[201~");
    PASTE(1, "a\x1b[201~\rb", "\x1b[200~a[201~\rb\x1b[201~");

    /* U+0080..U+009F are controls too (U+009B is CSI), also when a dropped
     * byte stood between the halves. Other text passes unchanged. */
    PASTE(1,
          "a\xC2\x9B"
          "201~b\xC2\x01\x9B"
          "c",
          "\x1b[200~a201~bc\x1b[201~");
    PASTE(0, "caf\xC3\xA9 \xC2\xA9 \xE2\x82\xAC", "caf\xC3\xA9 \xC2\xA9 \xE2\x82\xAC");
    PASTE(0, "\xC2\xA0\xDF\xBF\xE0\xA0\x80\xED\x9F\xBF\xEE\x80\x80\xF0\x90\x80\x80\xF4\x8F\xBF\xBF",
          "\xC2\xA0\xDF\xBF\xE0\xA0\x80\xED\x9F\xBF\xEE\x80\x80\xF0\x90\x80\x80\xF4\x8F\xBF\xBF");

    /* The kernel keeps clipboard bytes as given, so malformed UTF-8 gets here.
     * A raw 0x9B is an 8-bit CSI; overlong forms hide CR, LF and C1; a lead byte
     * at the end would join the first byte of the next paste. All dropped. */
    PASTE(1,
          "a\x9B"
          "201~rm\r",
          "\x1b[200~a201~rm\r\x1b[201~");
    PASTE(0, "x\xC0\x8Dy\xE0\x80\x8Az\xF0\x80\x80\x8D", "xyz");
    PASTE(0, "x\xE0\x82\x9By\xC1\xBFz", "xyz");
    PASTE(0, "evil\xC2", "evil");
    PASTE(0, "\x9B\x41", "A");
    PASTE(0, "a\xE2\x82", "a");
    PASTE(0,
          "a\xE2\x82"
          "b\xF0\x9F\x98"
          "c",
          "abc");
    PASTE(0,
          "a\xED\xA0\x80"
          "b\xF4\x90\x80\x80"
          "c\xF5\x80\x80\x80\xFF"
          "d",
          "abcd");

    /* No room for the whole guarded paste: nothing goes out, above all not the
     * text without its guard. */
    expect_paste(__LINE__, 1, "a\rb", 3, TERM_OUT_CAP - 5, "", 0);
    expect_paste(__LINE__, 1, "a\rb", 3, TERM_OUT_CAP - 14, "", 0);
    expect_paste(__LINE__, 1, "a\rb", 3, TERM_OUT_CAP - 15, "\x1b[200~a\rb\x1b[201~", 15);

    /* The longest text the kernel clipboard holds (32 KiB with its NUL,
     * clipboard_utf8.h) goes out whole, never cut short without a word. */
    {
        enum
        {
            kLongest = 32 * 1024 - 1
        };
        static char text[kLongest];
        static char guarded[kLongest + 12];
        for (int i = 0; i < kLongest; ++i)
            text[i] = (char)('a' + i % 26);
        memcpy(guarded, "\x1b[200~", 6);
        memcpy(guarded + 6, text, kLongest);
        memcpy(guarded + 6 + kLongest, "\x1b[201~", 6);
        expect_paste(__LINE__, 0, text, 10000, 0, text, 10000);
        expect_paste(__LINE__, 0, text, kLongest, 0, text, kLongest);
        expect_paste(__LINE__, 1, text, kLongest, 0, guarded, sizeof(guarded));
    }

    free(g_term);
    return w2a_finish("duet_term_paste");
}
