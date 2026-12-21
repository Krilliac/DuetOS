/* Deep Pass FIX-dp-win32-libs (gm:s60:08):
 * kernel32!GetModuleHandleW, LoadLibraryExW, GetModuleHandleExW must reject
 * unrepresentable UTF-16 code units (> 0xFF) and over-long names instead of
 * masking with `& 0xFF` or silently truncating. */
#include "w2a_c_check.h"

#define DUETOS_K32_MOD_HOST_TEST 1

static int g_base_calls = 0;
static int g_load_calls = 0;

static unsigned long long sys_dll_base_by_name(const char* name)
{
    ++g_base_calls;
    if (name && name[0] == '\0')
        return 0x140000000ULL;
    if (name && strcmp(name, "kernel32.dll") == 0)
        return 0x7FF800000000ULL;
    return 0ULL;
}

static unsigned long long sys_dll_load_from_path(const char* name)
{
    (void)name;
    ++g_load_calls;
    return 0x7FF900000000ULL;
}

long long kernel32_dll_lifecycle(unsigned long long op, unsigned long long a1, unsigned long long a2,
                                 unsigned long long a3)
{
    (void)a2;
    (void)a3;
    if (op == 5ULL)
        return (long long)a1;
    if (op == 0ULL)
        return 1LL;
    return 0LL;
}

#define __declspec(x)
#include "../../userland/libs/kernel32/kernel32_interlocked.c"
#undef __declspec

void SetLastError(DWORD err)
{
    g_w2a_last_error = err;
}
void EnterCriticalSection(void* cs)
{
    (void)cs;
}
void LeaveCriticalSection(void* cs)
{
    (void)cs;
}
void RtlCaptureContext(void* ctx)
{
    (void)ctx;
}

static void test_wide_module_apis_reject_lossy_and_overlong(void)
{
    static const WCHAR_t kOk[] = {'k', 'e', 'r', 'n', 'e', 'l', '3', '2', '.', 'd', 'l', 'l', 0};
    static const WCHAR_t kAliased[] = {'k', 'e', 'r', 'n', 'e', 'l', '3', '2', '.', 'd', 'l', 0x016Cu, 0};
    static const WCHAR_t kTrunc[] = {'k', 'e', 'r', 'n', 'e', 'l', '3', '2', '.', 'd', 'l', 'l', 0x0100u, 'x', 0};
    WCHAR_t kOver[270];
    for (int i = 0; i < 269; ++i)
        kOver[i] = (WCHAR_t)'a';
    kOver[269] = 0;

    /* Valid wide name & NULL still work. */
    g_base_calls = 0;
    W2A_EXPECT(GetModuleHandleW((const WCHAR_t*)0) == (void*)0x140000000ULL);
    W2A_EXPECT(GetModuleHandleW(kOk) == (void*)0x7FF800000000ULL);

    /* Unrepresentable & over-long names must fail closed with 0 syscalls! */
    g_base_calls = 0;
    g_load_calls = 0;
    W2A_EXPECT(GetModuleHandleW(kAliased) == (void*)0);
    W2A_EXPECT(GetModuleHandleW(kTrunc) == (void*)0);
    W2A_EXPECT(GetModuleHandleW(kOver) == (void*)0);
    W2A_EXPECT(g_base_calls == 0);

    W2A_EXPECT(LoadLibraryExW(kAliased, (void*)0, 0u) == (void*)0);
    W2A_EXPECT(LoadLibraryExW(kTrunc, (void*)0, 0u) == (void*)0);
    W2A_EXPECT(LoadLibraryExW(kOver, (void*)0, 0u) == (void*)0);
    W2A_EXPECT(g_base_calls == 0 && g_load_calls == 0);

    void* hm = (void*)0x1234ULL;
    W2A_EXPECT(GetModuleHandleExW(0u, kAliased, &hm) == 0 && hm == (void*)0);
    hm = (void*)0x1234ULL;
    W2A_EXPECT(GetModuleHandleExW(0u, kOver, &hm) == 0 && hm == (void*)0);
    W2A_EXPECT(g_base_calls == 0);
}

int main(void)
{
    test_wide_module_apis_reject_lossy_and_overlong();
    return w2a_finish("dp_win32_kernel32_mod");
}
