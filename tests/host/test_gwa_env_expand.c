/* ExpandEnvironmentStringsW (userland/libs/kernel32/kernel32_env.c) must give
 * back whole values: it dropped the last character of every variable. */
#include "w2a_c_check.h"

#define DUETOS_K32_ENV_HOST_TEST 1
static unsigned long long k32_env_module_base_by_va(unsigned long long va)
{
    return va;
}
#define __declspec(x)
#define __stdcall
#define asm __asm__
#include "../../userland/libs/kernel32/kernel32_env.c"
#undef asm
#undef __stdcall
#undef __declspec

void SetLastError(DWORD err)
{
    g_w2a_last_error = err;
}
HANDLE GetModuleHandleW(const wchar_t16* name)
{
    (void)name;
    return (HANDLE)0;
}
DWORD GetLastError(void)
{
    return g_w2a_last_error;
}
DWORD GetFileAttributesA(const char* path)
{
    (void)path;
    return 0xFFFFFFFFu;
}

static int same(const wchar_t16* w, const char* a)
{
    int i = 0;
    while (a[i] != 0 && w[i] == (wchar_t16)(unsigned char)a[i])
        ++i;
    return a[i] == 0 && w[i] == 0;
}

int main(void)
{
    static const wchar_t16 name[] = {'G', 'W', 'A', 0};
    static const wchar_t16 value[] = {'h', 'e', 'l', 'l', 'o', 0};
    static const wchar_t16 text[] = {'<', '%', 'G', 'W', 'A', '%', '>', 0};
    static const wchar_t16 one[] = {'x', 0};
    wchar_t16 out[32];

    W2A_EXPECT(SetEnvironmentVariableW(name, value));
    /* 7 characters and the terminator. */
    W2A_EXPECT(ExpandEnvironmentStringsW(text, out, 32u) == 8u);
    W2A_EXPECT(same(out, "<hello>"));
    W2A_EXPECT(SetEnvironmentVariableW(name, one));
    W2A_EXPECT(ExpandEnvironmentStringsW(text, out, 32u) == 4u);
    W2A_EXPECT(same(out, "<x>"));
    return w2a_finish("gwa_env_expand");
}
