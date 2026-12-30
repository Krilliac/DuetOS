/* Deep Pass FIX-dp-win32-libs (gm:s60:08):
 * kernel32!GetModuleHandleW, LoadLibraryExW, GetModuleHandleExW must reject
 * unrepresentable UTF-16 code units (> 0xFF) and over-long names instead of
 * masking with `& 0xFF` or silently truncating. */
#include "w2a_c_check.h"

#define DUETOS_K32_MOD_HOST_TEST 1

static int g_base_calls = 0;
static int g_load_calls = 0;

static unsigned long long g_other_base = 0; /* a loaded module of the name g_other_name */
static const char* g_other_name = "";
static int g_other_builtin = 0; /* it is the one linked into the kernel */
static char g_load_key[200];

static unsigned long long sys_dll_base_by_name(const char* name)
{
    ++g_base_calls;
    if (name && strncmp(name, "/lib/", 5) == 0)
        return g_other_builtin && strcmp(name + 5, g_other_name) == 0 ? g_other_base : 0ULL;
    if (g_other_base != 0ULL && name && strcmp(name, g_other_name) == 0)
        return g_other_base;
    if (name && name[0] == '\0')
        return 0x140000000ULL;
    if (name && strcmp(name, "kernel32.dll") == 0)
        return 0x7FF800000000ULL;
    return 0ULL;
}

static unsigned long long sys_dll_load_from_path(const char* name)
{
    ++g_load_calls;
    strncpy(g_load_key, name, sizeof(g_load_key) - 1u);
    return 0x7FF900000000ULL;
}

/* A batch of one DLL whose DllMain refuses, when g_dll_entry is set. */
static unsigned long long g_dll_entry = 0;
static unsigned long long g_noted_base = 0;
static char g_noted_path[64];
static int refuse_attach(void* base, unsigned int reason, void* reserved)
{
    (void)base;
    (void)reason;
    (void)reserved;
    return 0;
}

long long kernel32_dll_lifecycle(unsigned long long op, unsigned long long a1, unsigned long long a2,
                                 unsigned long long a3)
{
    (void)a3;
    if (op == 5ULL)
        return (long long)a1;
    if (op == 0ULL)
        return 1LL;
    if (op == 1ULL && g_dll_entry != 0ULL)
    {
        /* K32DllLifecycleEntry: base, entry, batch, flags + TLS count. */
        const unsigned long long entry[4] = {0x7FF900000000ULL, g_dll_entry, 1ULL, 0ULL};
        memcpy((void*)a2, entry, sizeof(entry));
        return 1LL;
    }
    return 0LL;
}

#define __declspec(x)
#include "../../userland/libs/kernel32/kernel32_interlocked.c"
#undef __declspec

void SetLastError(DWORD err)
{
    g_w2a_last_error = err;
}
void kernel32_note_module_path(unsigned long long base, const char* subpath)
{
    if (subpath != (const char*)0)
    {
        g_noted_base = base;
        strncpy(g_noted_path, subpath, sizeof(g_noted_path) - 1u);
    }
    else if (g_noted_base == base)
        g_noted_base = 0;
}
/* The program is X:\app\run.exe; its current directory is D:\. */
DWORD kernel32_resolve_name(const char* name, char kpath[K32_KERNEL_PATH_CAP], int* ends_in_sep)
{
    return duet_resolve_path("D:\\", name, kpath, ends_in_sep);
}
DWORD GetModuleFileNameA(HANDLE module, char* buf, DWORD size)
{
    (void)module;
    strncpy(buf, "X:\\app\\run.exe", size);
    return 14u;
}
static const char* g_other_subpath = ""; /* where g_other_base was loaded from */
int kernel32_module_came_from(unsigned long long base, const char* subpath)
{
    return base != g_other_base || strcmp(g_other_subpath, strchr(subpath, '/') ? subpath : "") == 0;
}
static const char* g_files[1] = {""};
DWORD kernel32_path_attributes(const char* kpath)
{
    return strcmp(kpath, g_files[0]) == 0 ? 0x80u : 0xFFFFFFFFu;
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

/* The path of a DLL is known before its DllMain runs, and forgotten when the
 * load fails: the next module at that address is another one. */
static void test_failed_load_forgets_the_path(void)
{
    W2A_EXPECT(LoadLibraryA("mono\\engine.dll") == (void*)0x7FF900000000ULL);
    W2A_EXPECT(g_noted_base == 0x7FF900000000ULL && strstr(g_noted_path, "engine.dll") != (char*)0);
    g_dll_entry = (unsigned long long)&refuse_attach;
    W2A_EXPECT(LoadLibraryA("mono\\engine.dll") == (void*)0 && g_w2a_last_error == 1114u);
    W2A_EXPECT(g_noted_base == 0);
    g_dll_entry = 0;
}

/* A path says which DLL is meant. The kernel can load one below the EXE's
 * directory or a system DLL; for anything else a name of the same ending must
 * not do. */
static void test_a_path_means_one_dll(void)
{
    static const struct
    {
        const char *name, *key; /* NULL: nothing may be loaded */
    } kCases[] = {
        {"foo.dll", "foo.dll"},
        {"foo", "foo"},
        {"sub\\foo.dll", "sub/foo.dll"},
        {"sub/../foo.dll", "foo.dll"},
        {"X:\\app\\foo.dll", "foo.dll"},
        {"c:/APP/sub/foo.dll", "sub/foo.dll"},
        {"\\\\?\\C:\\app\\sub\\foo.dll", "sub/foo.dll"},
        {"X:\\app\\bin\\..\\sub\\foo.dll", "sub/foo.dll"},
        {"X:\\Windows\\System32\\foo.dll", "/lib/foo.dll"},
        {"C:\\foo.dll", "/lib/foo.dll"},
        {".\\foo.dll", 0},
        {"\\foo.dll", 0},
        {"D:foo.dll", 0},
        {"D:\\app\\foo.dll", 0},
        {"X:\\other\\foo.dll", 0},
        {"X:\\application\\foo.dll", 0},
        {"..\\foo2\\foo.dll", 0},
        {"X:\\Windows\\System32\\drivers\\foo.dll", 0},
        {"\\\\server\\share\\foo.dll", 0},
        {"X:\\app\\foo.dll\\", 0},
        {"X:\\app\\*.dll", 0},
        {"", 0},
    };
    for (unsigned i = 0; i < sizeof(kCases) / sizeof(kCases[0]); ++i)
    {
        g_load_calls = 0;
        g_w2a_last_error = 0;
        g_load_key[0] = '\0';
        const int loaded = LoadLibraryA(kCases[i].name) != (void*)0;
        const int right = kCases[i].key ? loaded && strcmp(g_load_key, kCases[i].key) == 0
                                        : !loaded && g_load_calls == 0 && g_w2a_last_error != 0u;
        if (!right)
            printf("  LoadLibraryA(\"%s\") asked for \"%s\"\n", kCases[i].name, g_load_key);
        W2A_EXPECT(right);
    }

    /* A file in the root of the disk is not the built-in DLL. */
    g_files[0] = "/disk/0/Foo.dll";
    W2A_EXPECT(LoadLibraryA("C:\\Foo.dll") == (void*)0 && g_w2a_last_error == 126u);
    W2A_EXPECT(LoadLibraryA("C:\\System32\\Foo.dll") != (void*)0 && strcmp(g_load_key, "/lib/Foo.dll") == 0);
    g_files[0] = "";

    /* A module of the same name from another directory is another module. */
    g_other_base = 0x7FFA00000000ULL;
    g_other_name = "foo.dll";
    g_other_subpath = "a/foo.dll";
    g_load_calls = 0;
    W2A_EXPECT(LoadLibraryA("X:\\app\\a\\foo.dll") == (void*)g_other_base);
    W2A_EXPECT(LoadLibraryA("foo.dll") == (void*)g_other_base);
    W2A_EXPECT(LoadLibraryA("X:\\app\\b\\foo.dll") == (void*)0 && g_w2a_last_error == 126u);
    W2A_EXPECT(LoadLibraryA("X:\\app\\foo.dll") == (void*)0);
    W2A_EXPECT(GetModuleHandleA("a\\foo.dll") == (void*)g_other_base);
    W2A_EXPECT(GetModuleHandleA("b\\foo.dll") == (void*)0 && g_w2a_last_error == 126u);
    W2A_EXPECT(g_load_calls == 0);

    /* R3-I4: one beside the program is not the one of the system directory. */
    g_other_subpath = "";
    W2A_EXPECT(LoadLibraryA("X:\\app\\foo.dll") == (void*)g_other_base);
    W2A_EXPECT(LoadLibraryA("X:\\Windows\\System32\\foo.dll") == (void*)0 && g_w2a_last_error == 126u);
    g_w2a_last_error = 0;
    W2A_EXPECT(GetModuleHandleA("X:\\Windows\\System32\\foo.dll") == (void*)0 && g_w2a_last_error == 126u);
    W2A_EXPECT(GetModuleHandleA("C:\\foo.dll") == (void*)0);
    W2A_EXPECT(g_load_calls == 0);
    g_other_builtin = 1;
    W2A_EXPECT(LoadLibraryA("X:\\Windows\\System32\\foo.dll") == (void*)g_other_base);
    W2A_EXPECT(GetModuleHandleA("X:\\Windows\\System32\\foo.dll") == (void*)g_other_base);
    W2A_EXPECT(g_load_calls == 0);
    g_other_builtin = 0;
    g_other_base = 0;
}

/* R3-I5: with LOAD_LIBRARY_SEARCH_SYSTEM32 a DLL beside the program does not
 * count, unless the program asks for its directory as well. */
static void test_search_flags(void)
{
    static const struct
    {
        const char* name;
        unsigned flags;
        const char* key; /* NULL: nothing may be loaded */
    } kCases[] = {
        {"foo.dll", 0x800u, "/lib/foo.dll"},
        {"api-ms-win-core-synch-l1-2-0", 0x800u, "/lib/api-ms-win-core-synch-l1-2-0"},
        {"foo.dll", 0x802u, "/lib/foo.dll"},
        {"foo.dll", 0x0u, "foo.dll"},
        {"foo.dll", 0x8u, "foo.dll"},
        {"foo.dll", 0xA00u, "foo.dll"},  /* + APPLICATION_DIR */
        {"foo.dll", 0x1000u, "foo.dll"}, /* DEFAULT_DIRS */
        {"foo.dll", 0x1800u, "foo.dll"},
        {"sub\\foo.dll", 0x800u, 0}, /* System32\sub */
        {"sub\\foo.dll", 0x1000u, "sub/foo.dll"},
        {"X:\\app\\foo.dll", 0x800u, "foo.dll"}, /* a full path says it all */
        {"X:\\Windows\\System32\\foo.dll", 0x800u, "/lib/foo.dll"},
    };
    WCHAR_t wide[64];
    for (unsigned i = 0; i < 2u * sizeof(kCases) / sizeof(kCases[0]); ++i)
    {
        const char* const name = kCases[i / 2u].name;
        const char* const key = kCases[i / 2u].key;
        int n = 0;
        do
            wide[n] = (WCHAR_t)name[n];
        while (name[n++] != '\0');
        g_load_calls = 0;
        g_w2a_last_error = 0;
        const int loaded = (i % 2u ? LoadLibraryExW(wide, (void*)0, kCases[i / 2u].flags)
                                   : LoadLibraryExA(name, (void*)0, kCases[i / 2u].flags)) != (void*)0;
        const int right =
            key ? loaded && strcmp(g_load_key, key) == 0 : !loaded && g_load_calls == 0 && g_w2a_last_error == 126u;
        if (!right)
            printf("  LoadLibraryEx(\"%s\", 0x%X) asked for \"%s\"\n", name, kCases[i / 2u].flags, g_load_key);
        W2A_EXPECT(right);
    }
    /* A bare name that is loaded already is that module, whatever the flags. */
    g_other_base = 0x7FFA00000000ULL;
    g_other_name = "foo.dll";
    W2A_EXPECT(LoadLibraryExA("foo.dll", (void*)0, 0x800u) == (void*)g_other_base);
    g_other_base = 0;
}

int main(void)
{
    test_search_flags();
    test_a_path_means_one_dll();
    test_failed_load_forgets_the_path();
    test_wide_module_apis_reject_lossy_and_overlong();
    return w2a_finish("dp_win32_kernel32_mod");
}
