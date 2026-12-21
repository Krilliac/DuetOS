/* Deep Pass FIX-dp-win32-libs (gm:s60:01, gm:s60:08):
 *  - gm:s60:01: SetConsoleCursorPosition must reject negative coordinates with
 *    ERROR_INVALID_PARAMETER instead of overflowing console_itoa's `char tmp[8]`
 *    (which causes a stack-buffer-overflow under ASan when `(unsigned)(pos.x + 1)`
 *    wraps to a 10-digit uint32!).
 *  - gm:s60:08: GlobalAddAtomW / GlobalFindAtomW must reject unrepresentable
 *    wide code units (> 0xFF) and over-long names instead of masking `& 0xFF`. */
#include "w2a_c_check.h"

#define DUETOS_K32_LOCALE_HOST_TEST 1

static int g_emit_calls = 0;
static char g_last_emit[64];

static void console_emit_raw(const char* buf, int len)
{
    ++g_emit_calls;
    size_t n = (len > 0 && (size_t)len < sizeof(g_last_emit)) ? (size_t)len : 0u;
    if (n > 0)
        memcpy(g_last_emit, buf, n);
    g_last_emit[n] = '\0';
}

#define __declspec(x)
#include "../../userland/libs/kernel32/kernel32_locale.c"
#undef __declspec

void SetLastError(DWORD err)
{
    g_w2a_last_error = err;
}
DWORD kernel32_console_mode_of(HANDLE h)
{
    (void)h;
    return 0x07u;
}

static void test_cursor_position_bounds_and_no_overflow(void)
{
    g_emit_calls = 0;
    g_w2a_last_error = 0u;

    /* Negative coords wrap `(unsigned)(-100 + 1)` to 4294967197 (10 digits),
     * overflowing `char tmp[8]` in unfixed console_itoa! */
    DUETOS_COORD neg = {-100, -100};
    W2A_EXPECT(SetConsoleCursorPosition((HANDLE)(long long)-11, neg) == 0);
    W2A_EXPECT(g_w2a_last_error == 87u /* ERROR_INVALID_PARAMETER */);
    W2A_EXPECT(g_emit_calls == 0);

    DUETOS_COORD neg1 = {-1, 0};
    g_w2a_last_error = 0u;
    W2A_EXPECT(SetConsoleCursorPosition((HANDLE)(long long)-11, neg1) == 0);
    W2A_EXPECT(g_w2a_last_error == 87u);
    W2A_EXPECT(g_emit_calls == 0);

    DUETOS_COORD ok = {5, 3};
    W2A_EXPECT(SetConsoleCursorPosition((HANDLE)(long long)-11, ok) == 1);
    W2A_EXPECT(g_emit_calls == 1 && strcmp(g_last_emit, "\x1b[4;6H") == 0);
}

static void test_global_atom_w_no_masking_or_truncation(void)
{
    static const wchar_t16 kAscii[] = {'A', 't', 'o', 'm', 'A', 0};
    static const wchar_t16 kAliased[] = {'A', 't', 'o', 'm', 0x0141u, 0}; /* masks to 'A' if & 0xFF! */
    wchar_t16 kTooLong[80];
    for (int i = 0; i < 79; ++i)
        kTooLong[i] = (wchar_t16)'x';
    kTooLong[79] = 0;

    unsigned short a1 = GlobalAddAtomW(kAscii);
    W2A_EXPECT(a1 != 0u);
    W2A_EXPECT(GlobalFindAtomW(kAscii) == a1);

    /* Unrepresentable wide char must NOT alias AtomA. */
    W2A_EXPECT(GlobalFindAtomW(kAliased) == 0u);
    W2A_EXPECT(GlobalAddAtomW(kAliased) == 0u);
    W2A_EXPECT(GlobalAddAtomW(kTooLong) == 0u);
}

int main(void)
{
    test_cursor_position_bounds_and_no_overflow();
    test_global_atom_w_no_masking_or_truncation();
    return w2a_finish("dp_win32_kernel32_locale");
}
