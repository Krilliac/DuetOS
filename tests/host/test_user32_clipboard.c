/* user32 clipboard exports over a fake kernel that stores UTF-8 text.
 *
 * CF_UNICODETEXT is what programs ask for; before this only CF_TEXT up to
 * 1 KiB existed, IsClipboardFormatAvailable always said no, and a refused
 * read handed out an empty string instead of "nothing". */
#include "int80_shim.h"

#include "../../userland/libs/user32/user32.c"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FMT_TEXT 1
#define FMT_BITMAP 2
#define FMT_OEMTEXT 7
#define FMT_UNICODE 13

static int g_failures;
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                                                        \
            ++g_failures;                                                                                              \
        }                                                                                                              \
    } while (0)

static char g_clip[32768];
static int g_denied;
static int g_sets;
static int g_heap_live;

long long duet_fake_int80_c(const struct duet_int80_regs* r)
{
    switch (r->rax)
    {
    case 11: /* SYS_HEAP_ALLOC */
        ++g_heap_live;
        return (long long)(unsigned long long)malloc((size_t)r->rdi);
    case 12: /* SYS_HEAP_FREE */
        --g_heap_live;
        free((void*)r->rdi);
        return 0;
    case SYS_WIN_CLIP_SET_TEXT:
    {
        const char* s = (const char*)r->rdi;
        if (g_denied || (s && strlen(s) >= sizeof(g_clip)))
            return 0;
        strcpy(g_clip, s ? s : "");
        ++g_sets;
        return 1;
    }
    case SYS_WIN_CLIP_GET_TEXT:
    {
        size_t n = strlen(g_clip);
        if (g_denied)
            return 0;
        if (r->rdi == 0)
            return (long long)n;
        if (r->rsi == 0)
            return 0;
        if (n > r->rsi - 1)
            n = (size_t)r->rsi - 1;
        memcpy((void*)r->rdi, g_clip, n);
        ((char*)r->rdi)[n] = 0;
        return (long long)n;
    }
    default:
        return 0;
    }
}

static size_t wlen(const wchar_t16* s)
{
    size_t n = 0;
    while (s[n])
        ++n;
    return n;
}

int main(void)
{
    /* "caf<e-acute> <euro> <grinning face>\r\n" */
    static const wchar_t16 wide[] = {'c', 'a', 'f', 0xE9, ' ', 0x20AC, ' ', 0xD83D, 0xDE00, '\r', '\n', 0};
    static const char utf8[] = "caf\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x98\x80\r\n";
    const wchar_t16* got;
    const char* text;

    CHECK(OpenClipboard((HANDLE)0) == 1);
    CHECK(EmptyClipboard() == 1);
    CHECK(IsClipboardFormatAvailable(FMT_UNICODE) == 0);
    CHECK(GetClipboardData(FMT_UNICODE) == 0);
    CHECK(SetClipboardData(FMT_UNICODE, (HANDLE)wide) == (HANDLE)wide);
    CHECK(strcmp(g_clip, utf8) == 0);
    /* Programs offer both formats; the poorer ANSI copy must not win. */
    CHECK(SetClipboardData(FMT_TEXT, (HANDLE) "caf? ? ?\r\n") != 0);
    CHECK(strcmp(g_clip, utf8) == 0);
    CHECK(CloseClipboard() == 1);

    CHECK(IsClipboardFormatAvailable(FMT_UNICODE) == 1);
    CHECK(IsClipboardFormatAvailable(FMT_TEXT) == 1);
    CHECK(IsClipboardFormatAvailable(FMT_BITMAP) == 0);
    CHECK(CountClipboardFormats() == 2);
    CHECK(EnumClipboardFormats(0) == FMT_UNICODE);
    CHECK(EnumClipboardFormats(FMT_UNICODE) == FMT_TEXT);
    CHECK(EnumClipboardFormats(FMT_TEXT) == 0);
    got = (const wchar_t16*)GetClipboardData(FMT_UNICODE);
    CHECK(got != 0 && wlen(got) == wlen(wide) && memcmp(got, wide, sizeof(wide)) == 0);
    /* CF_TEXT is code page 1252: e-acute and euro exist there, the emoji does not. */
    text = (const char*)GetClipboardData(FMT_TEXT);
    CHECK(text != 0 && strcmp(text, "caf\xE9 \x80 ??\r\n") == 0);
    CHECK(GetClipboardData(FMT_BITMAP) == 0);

    /* CF_TEXT in, CF_UNICODETEXT out (a new session: the ANSI copy counts again). */
    OpenClipboard((HANDLE)0);
    EmptyClipboard();
    CHECK(SetClipboardData(FMT_TEXT, (HANDLE) "\x80 5\xE9") != 0);
    CHECK(strcmp(g_clip, "\xE2\x82\xAC 5\xC3\xA9") == 0);
    got = (const wchar_t16*)GetClipboardData(FMT_UNICODE);
    CHECK(got != 0 && got[0] == 0x20AC && got[3] == 0xE9 && got[4] == 0);

    /* 10 000 characters, past the old 1 KiB limit. */
    {
        static wchar_t16 big[10001];
        int i;
        for (i = 0; i < 10000; ++i)
            big[i] = (wchar_t16)('a' + i % 26);
        CHECK(SetClipboardData(FMT_UNICODE, (HANDLE)big) != 0);
        got = (const wchar_t16*)GetClipboardData(FMT_UNICODE);
        CHECK(got != 0 && wlen(got) == 10000 && memcmp(got, big, sizeof(big)) == 0);
    }

    /* Too long for the kernel clipboard: refused, not cut silently. */
    {
        static wchar_t16 huge[40001];
        int i;
        for (i = 0; i < 40000; ++i)
            huge[i] = 'z';
        CHECK(SetClipboardData(FMT_UNICODE, (HANDLE)huge) == 0);
        CHECK(strlen(g_clip) == 10000);
    }

    /* A lone surrogate becomes U+FFFD, never broken UTF-8. */
    {
        static const wchar_t16 lone[] = {'x', 0xD83D, 'y', 0};
        CHECK(SetClipboardData(FMT_UNICODE, (HANDLE)lone) != 0);
        CHECK(strcmp(g_clip, "x\xEF\xBF\xBDy") == 0);
    }
    /* Malformed bytes from elsewhere decode without reading past the end. */
    strcpy(g_clip, "a\xE2\x82");
    got = (const wchar_t16*)GetClipboardData(FMT_UNICODE);
    CHECK(got != 0 && got[0] == 'a' && got[1] == 0xFFFD);

    /* Not in the foreground: the kernel says 0 to everything. */
    g_denied = 1;
    CHECK(IsClipboardFormatAvailable(FMT_UNICODE) == 0);
    CHECK(GetClipboardData(FMT_UNICODE) == 0);
    CHECK(GetClipboardData(FMT_TEXT) == 0);
    CHECK(SetClipboardData(FMT_UNICODE, (HANDLE)wide) == 0);
    OpenClipboard((HANDLE)0); /* a new session: the ANSI copy is not redundant */
    CHECK(SetClipboardData(FMT_TEXT, (HANDLE) "x") == 0);
    g_denied = 0;

    /* Conversion buffers are released; only the blocks handed out stay. */
    CHECK(g_heap_live <= 2);

    if (g_failures == 0)
        printf("test_user32_clipboard: PASS\n");
    return g_failures == 0 ? 0 : 1;
}
