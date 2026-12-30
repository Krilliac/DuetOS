#include "kernel32_internal.h"
#include "../common/duet_win32_path.h"
#include "../common/pe_module_name.h"

/* ------------------------------------------------------------------
 * Environment variables — per-process userland table.
 *
 * The kernel-hosted env block (GetEnvironmentStringsW via stubs page)
 * gives the fixed boot-time environment. Get/Set/Expand on top of it
 * are kept entirely in user space here so a Set is visible to the
 * matching Get inside the same process. STUB-grade: no inheritance
 * across CreateProcess (we don't have CreateProcess yet anyway).
 * ------------------------------------------------------------------ */

#define DUETOS_ENV_MAX 16
#define DUETOS_ENV_NAME 32
#define DUETOS_ENV_VAL 96

typedef struct
{
    wchar_t16 name[DUETOS_ENV_NAME];
    wchar_t16 val[DUETOS_ENV_VAL];
    int in_use;
} DuetosEnvSlot;

static DuetosEnvSlot g_env_table[DUETOS_ENV_MAX];
static int g_env_seeded = 0;

/* Wide-string copy with explicit length, used by env_seed. Cannot
 * call wstr_copy here — it's defined further down in the file
 * (after GetEnvironmentVariableW); forward-declaring would mean
 * shuffling dozens of unrelated functions. The duplicated three-
 * line walk is cheaper than that churn. */
static void env_seed_one(int slot, const WCHAR_t* name, const wchar_t16* val)
{
    int i = 0;
    while (i < DUETOS_ENV_NAME - 1 && name[i] != 0)
    {
        g_env_table[slot].name[i] = name[i];
        ++i;
    }
    g_env_table[slot].name[i] = 0;
    int j = 0;
    while (j < DUETOS_ENV_VAL - 1 && val[j] != 0)
    {
        g_env_table[slot].val[j] = val[j];
        ++j;
    }
    g_env_table[slot].val[j] = 0;
    g_env_table[slot].in_use = 1;
}

/* Lazy-seed a small set of environment variables on the first
 * Get/Set call in this process. Without this every fresh Win32
 * PE sees a completely empty environment — `getenv("PATH")`,
 * `GetEnvironmentVariableW(L"USERNAME", ...)`, and so on all
 * return 0, even though the kernel-side fixed env block carries
 * sane values. The seed is per-DLL-instance so each PE gets its
 * own writable copy (matches Win32 semantics: SetEnvironmentVariable
 * is process-local). The list mirrors what mini_browser, the smoke
 * tests, and most CLI tools expect to read at startup. */
static void env_seed_defaults(void)
{
    if (g_env_seeded)
        return;
    g_env_seeded = 1;
    /* Each line: slot index, NAME, VALUE. Order doesn't matter —
     * lookup walks all slots until in_use && name match. */
    static const wchar_t16 kPathName[] = {'P', 'A', 'T', 'H', 0};
    static const wchar_t16 kPathVal[] = {'X', ':', '\\', 'S', 'y', 's', 't',  'e',
                                         'm', '3', '2',  ';', 'X', ':', '\\', 0};
    static const wchar_t16 kOsName[] = {'O', 'S', 0};
    static const wchar_t16 kOsVal[] = {'D', 'u', 'e', 't', 'O', 'S', 0};
    static const wchar_t16 kUserName[] = {'U', 'S', 'E', 'R', 'N', 'A', 'M', 'E', 0};
    static const wchar_t16 kUserVal[] = {'u', 's', 'e', 'r', 0};
    static const wchar_t16 kUserDomName[] = {'U', 'S', 'E', 'R', 'D', 'O', 'M', 'A', 'I', 'N', 0};
    static const wchar_t16 kUserDomVal[] = {'D', 'U', 'E', 'T', 'O', 'S', 0};
    static const wchar_t16 kCompName[] = {'C', 'O', 'M', 'P', 'U', 'T', 'E', 'R', 'N', 'A', 'M', 'E', 0};
    static const wchar_t16 kCompVal[] = {'D', 'U', 'E', 'T', 'O', 'S', 0};
    static const wchar_t16 kSysName[] = {'S', 'y', 's', 't', 'e', 'm', 'R', 'o', 'o', 't', 0};
    static const wchar_t16 kSysVal[] = {'X', ':', '\\', 0};
    static const wchar_t16 kWinName[] = {'w', 'i', 'n', 'd', 'i', 'r', 0};
    static const wchar_t16 kTempName[] = {'T', 'E', 'M', 'P', 0};
    static const wchar_t16 kTempVal[] = {'X', ':', '\\', 0};
    static const wchar_t16 kTmpName[] = {'T', 'M', 'P', 0};
    static const wchar_t16 kHomeName[] = {'U', 'S', 'E', 'R', 'P', 'R', 'O', 'F', 'I', 'L', 'E', 0};
    static const wchar_t16 kHomeVal[] = {'X', ':', '\\', 'U', 's', 'e', 'r', 's', '\\', 'u', 's', 'e', 'r', 0};
    static const wchar_t16 kProcArchName[] = {'P', 'R', 'O', 'C', 'E', 'S', 'S', 'O', 'R', '_', 'A', 'R',
                                              'C', 'H', 'I', 'T', 'E', 'C', 'T', 'U', 'R', 'E', 0};
    static const wchar_t16 kProcArchVal[] = {'A', 'M', 'D', '6', '4', 0};
    env_seed_one(0, kPathName, kPathVal);
    env_seed_one(1, kOsName, kOsVal);
    env_seed_one(2, kUserName, kUserVal);
    env_seed_one(3, kUserDomName, kUserDomVal);
    env_seed_one(4, kCompName, kCompVal);
    env_seed_one(5, kSysName, kSysVal);
    env_seed_one(6, kWinName, kSysVal); /* windir == SystemRoot */
    env_seed_one(7, kTempName, kTempVal);
    env_seed_one(8, kTmpName, kTempVal);
    env_seed_one(9, kHomeName, kHomeVal);
    env_seed_one(10, kProcArchName, kProcArchVal);
}

static int wstr_eq_ci(const wchar_t16* a, const wchar_t16* b)
{
    int i = 0;
    for (;;)
    {
        wchar_t16 ca = a[i];
        wchar_t16 cb = b[i];
        if (ca >= 'A' && ca <= 'Z')
            ca = (wchar_t16)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z')
            cb = (wchar_t16)(cb + ('a' - 'A'));
        if (ca != cb)
            return 0;
        if (ca == 0)
            return 1;
        ++i;
    }
}

static int wstr_len(const wchar_t16* s)
{
    int n = 0;
    while (s[n] != 0)
        ++n;
    return n;
}

static void wstr_copy(wchar_t16* dst, const wchar_t16* src, int max)
{
    int i;
    for (i = 0; i < max - 1 && src[i] != 0; ++i)
        dst[i] = src[i];
    dst[i] = 0;
}

__declspec(dllexport) DWORD GetEnvironmentVariableW(const WCHAR_t* name, wchar_t16* buf, DWORD size)
{
    if (name == (const WCHAR_t*)0)
        return 0;
    env_seed_defaults();
    for (int i = 0; i < DUETOS_ENV_MAX; ++i)
    {
        if (!g_env_table[i].in_use)
            continue;
        if (!wstr_eq_ci(g_env_table[i].name, name))
            continue;
        int n = wstr_len(g_env_table[i].val);
        if (buf == (wchar_t16*)0 || size == 0)
            return (DWORD)(n + 1);
        if ((DWORD)n + 1 > size)
        {
            buf[0] = 0;
            return (DWORD)(n + 1);
        }
        wstr_copy(buf, g_env_table[i].val, (int)size);
        return (DWORD)n;
    }
    return 0;
}

__declspec(dllexport) BOOL SetEnvironmentVariableW(const WCHAR_t* name, const wchar_t16* val)
{
    if (name == (const WCHAR_t*)0)
        return 0;
    env_seed_defaults();
    /* val == NULL means "delete" the variable. */
    /* First, find an existing entry to update or delete. */
    for (int i = 0; i < DUETOS_ENV_MAX; ++i)
    {
        if (!g_env_table[i].in_use)
            continue;
        if (!wstr_eq_ci(g_env_table[i].name, name))
            continue;
        if (val == (const WCHAR_t*)0)
        {
            g_env_table[i].in_use = 0;
            return 1;
        }
        wstr_copy(g_env_table[i].val, val, DUETOS_ENV_VAL);
        return 1;
    }
    if (val == (const WCHAR_t*)0)
        return 1; /* Delete of non-existent == success per docs. */
    /* Allocate a free slot. */
    for (int i = 0; i < DUETOS_ENV_MAX; ++i)
    {
        if (g_env_table[i].in_use)
            continue;
        wstr_copy(g_env_table[i].name, name, DUETOS_ENV_NAME);
        wstr_copy(g_env_table[i].val, val, DUETOS_ENV_VAL);
        g_env_table[i].in_use = 1;
        return 1;
    }
    return 0;
}

/* GetCommandLineA / GetCommandLineW — return a stable pointer to
 * the calling process's command-line string.
 *
 * The kernel populates a per-process "proc-env" page (mapped at
 * fixed VA 0x65000000 for every PE that has imports — see
 * kernel/subsystems/win32/proc_env.{h,cpp}). The page carries the
 * program name as both UTF-16LE and ASCII command lines at
 * kProcEnvVa + kProcEnvCmdline{W,A}Off (0x65000300 / 0x65000380).
 *
 * We return those addresses directly. The CRT then sees a real,
 * non-empty command line starting with the program name —
 * matching what the kernel thunk-fallback already returns for
 * any PE that didn't link kernel32.dll's real export.
 *
 * Multi-arg cmdlines arrive when SpawnPeFile gains an argv path;
 * the proc-env layout already reserves enough room. */
#define DUETOS_PROC_ENV_CMDLINE_W_VA 0x0000000065000300ULL
#define DUETOS_PROC_ENV_CMDLINE_A_VA 0x0000000065000380ULL
#define DUETOS_PROC_ENV_ACMDLN_PTR_VA 0x0000000065000520ULL
#define DUETOS_PROC_ENV_WCMDLN_PTR_VA 0x0000000065000528ULL

__declspec(dllexport) const char* GetCommandLineA(void)
{
    const char* p = *(const char* const*)(UINT_PTR)DUETOS_PROC_ENV_ACMDLN_PTR_VA;
    return p != (const char*)0 ? p : (const char*)(UINT_PTR)DUETOS_PROC_ENV_CMDLINE_A_VA;
}

__declspec(dllexport) const wchar_t16* GetCommandLineW(void)
{
    const wchar_t16* p = *(const wchar_t16* const*)(UINT_PTR)DUETOS_PROC_ENV_WCMDLN_PTR_VA;
    return p != (const wchar_t16*)0 ? p : (const wchar_t16*)(UINT_PTR)DUETOS_PROC_ENV_CMDLINE_W_VA;
}

__declspec(dllexport) DWORD GetEnvironmentVariableA(const char* name, char* buf, DWORD size)
{
    if (name == (const char*)0)
        return 0;
    /* Translate name to wchar_t16, look up, then translate back. */
    wchar_t16 wname[DUETOS_ENV_NAME];
    int i;
    for (i = 0; i < DUETOS_ENV_NAME - 1 && name[i] != 0; ++i)
        wname[i] = (wchar_t16)(unsigned char)name[i];
    wname[i] = 0;
    wchar_t16 wval[DUETOS_ENV_VAL];
    DWORD n = GetEnvironmentVariableW(wname, wval, DUETOS_ENV_VAL);
    if (n == 0)
        return 0;
    /* n is wchar count without NUL when buf-fit, with NUL otherwise. */
    if (buf == (char*)0 || size == 0)
        return n;
    DWORD j;
    for (j = 0; j < size - 1 && wval[j] != 0; ++j)
        buf[j] = (char)(unsigned char)wval[j];
    buf[j] = 0;
    return j;
}

__declspec(dllexport) BOOL SetEnvironmentVariableA(const char* name, const char* val)
{
    if (name == (const char*)0)
        return 0;
    wchar_t16 wname[DUETOS_ENV_NAME];
    wchar_t16 wval[DUETOS_ENV_VAL];
    int i;
    for (i = 0; i < DUETOS_ENV_NAME - 1 && name[i] != 0; ++i)
        wname[i] = (wchar_t16)(unsigned char)name[i];
    wname[i] = 0;
    if (val == (const char*)0)
        return SetEnvironmentVariableW(wname, (const WCHAR_t*)0);
    for (i = 0; i < DUETOS_ENV_VAL - 1 && val[i] != 0; ++i)
        wval[i] = (wchar_t16)(unsigned char)val[i];
    wval[i] = 0;
    return SetEnvironmentVariableW(wname, wval);
}

__declspec(dllexport) DWORD ExpandEnvironmentStringsW(const wchar_t16* src, wchar_t16* dst, DWORD size)
{
    /* Scan src and substitute %NAME% references with the matching
     * environment-variable value (case-insensitive lookup via
     * GetEnvironmentVariableW). Unmatched %NAME% (no closing '%'
     * within the env-name buffer cap, or name not in the table)
     * is emitted verbatim, preserving the documented Win32
     * behaviour.
     *
     * Single-pass: we always advance `out` so the return value is
     * the full required size (including NUL) even when the
     * caller's buffer is too small. Writes to dst are gated on
     * `dst != NULL && out + 1 < size` so we never overrun the
     * supplied buffer and always leave one slot for the terminator. */
    if (src == (const WCHAR_t*)0)
        return 0;

    DWORD out = 0; /* chars produced so far (excluding NUL) */
    DWORD i = 0;
    for (;;)
    {
        wchar_t16 c = src[i];
        if (c == 0)
            break;
        if (c == (wchar_t16)'%')
        {
            /* Look ahead for the closing '%'. Cap the search at
             * DUETOS_ENV_NAME-1 so a stray '%' followed by a long
             * run of non-'%' characters doesn't blow our scratch
             * buffer or take a quadratic walk. */
            DWORD name_max = (DWORD)(DUETOS_ENV_NAME - 1);
            DWORD k = 0;
            while (k < name_max && src[i + 1 + k] != 0 && src[i + 1 + k] != (wchar_t16)'%')
                ++k;
            if (k > 0 && src[i + 1 + k] == (wchar_t16)'%')
            {
                wchar_t16 name_buf[DUETOS_ENV_NAME];
                for (DWORD m = 0; m < k; ++m)
                    name_buf[m] = src[i + 1 + m];
                name_buf[k] = 0;

                wchar_t16 val_buf[DUETOS_ENV_VAL];
                DWORD got = GetEnvironmentVariableW(name_buf, val_buf, (DWORD)DUETOS_ENV_VAL);
                if (got > 0 && got < (DWORD)DUETOS_ENV_VAL)
                {
                    /* The value fit, so `got` is its length without the NUL. */
                    const DWORD vlen = got;
                    for (DWORD m = 0; m < vlen; ++m)
                    {
                        if (dst != (wchar_t16*)0 && out + 1 < size)
                            dst[out] = val_buf[m];
                        ++out;
                    }
                    i = i + 1 + k + 1; /* skip past closing '%' */
                    continue;
                }
                /* Unknown variable — emit %NAME% verbatim. */
                if (dst != (wchar_t16*)0 && out + 1 < size)
                    dst[out] = (wchar_t16)'%';
                ++out;
                for (DWORD m = 0; m < k; ++m)
                {
                    if (dst != (wchar_t16*)0 && out + 1 < size)
                        dst[out] = src[i + 1 + m];
                    ++out;
                }
                if (dst != (wchar_t16*)0 && out + 1 < size)
                    dst[out] = (wchar_t16)'%';
                ++out;
                i = i + 1 + k + 1;
                continue;
            }
            /* No closing '%' within range — fall through and emit
             * the bare '%' as a literal character. */
        }
        if (dst != (wchar_t16*)0 && out + 1 < size)
            dst[out] = c;
        ++out;
        ++i;
    }
    if (dst != (wchar_t16*)0 && size > 0)
    {
        DWORD term = (out < size) ? out : (size - 1);
        dst[term] = 0;
    }
    return out + 1; /* total chars required including NUL */
}

/* ------------------------------------------------------------------
 * GetEnvironmentStringsW / FreeEnvironmentStringsW
 *
 * Win32 contract: GetEnvironmentStringsW returns a pointer to a
 * contiguous, double-NUL-terminated block of UTF-16LE
 * "NAME=VALUE\0NAME=VALUE\0...\0" entries. Callers (notably
 * cmd.exe's startup) walk the block AND uppercase it in place via
 * _wcsupr — so the storage MUST be writable. The kernel proc-env
 * env block (0x65000400) is writable but empty; and the
 * apiset/heuristic resolve for this name fell through to the
 * catch-all NO-OP (returning NULL) before this export existed,
 * which made cmd's in-place uppercase deref a NULL pointer and
 * #PF.
 *
 * We back the block with a non-const static in the DLL's writable
 * .data section (IMAGE_SCN_MEM_WRITE -> kPageWritable at load,
 * see kernel/loader/dll_loader.cpp). It is materialised on first
 * call from the seeded per-process env table (the same table
 * Get/SetEnvironmentVariableW maintain), so the strings stay
 * consistent with what GetEnvironmentVariableW reports.
 *
 * FreeEnvironmentStringsW is a no-op (returns TRUE): the block is
 * static storage, not a heap allocation. ------------------------ */

/* Worst case: DUETOS_ENV_MAX entries, each "NAME=VALUE\0" =
 * NAME(31) + '=' + VALUE(95) + NUL = 128 wide chars, plus the
 * final list-terminating NUL. Size generously. */
#define DUETOS_ENV_BLOCK_W (DUETOS_ENV_MAX * (DUETOS_ENV_NAME + 1 + DUETOS_ENV_VAL) + 2)

static wchar_t16 g_env_block_w[DUETOS_ENV_BLOCK_W];

static void env_block_build(void)
{
    env_seed_defaults();
    int o = 0;
    for (int i = 0; i < DUETOS_ENV_MAX; ++i)
    {
        if (!g_env_table[i].in_use)
            continue;
        /* NAME */
        for (int k = 0; g_env_table[i].name[k] != 0 && o < DUETOS_ENV_BLOCK_W - 2; ++k)
            g_env_block_w[o++] = g_env_table[i].name[k];
        if (o < DUETOS_ENV_BLOCK_W - 2)
            g_env_block_w[o++] = (wchar_t16)'=';
        /* VALUE */
        for (int k = 0; g_env_table[i].val[k] != 0 && o < DUETOS_ENV_BLOCK_W - 2; ++k)
            g_env_block_w[o++] = g_env_table[i].val[k];
        /* entry terminator */
        g_env_block_w[o++] = 0;
    }
    /* list terminator (second NUL) */
    g_env_block_w[o++] = 0;
    /* Guarantee a valid empty block even if nothing was seeded. */
    if (o < 2)
    {
        g_env_block_w[0] = 0;
        g_env_block_w[1] = 0;
    }
}

__declspec(dllexport) wchar_t16* GetEnvironmentStringsW(void)
{
    env_block_build();
    return g_env_block_w;
}

/* GetEnvironmentStrings (no W/A suffix) is an alias that, on
 * Windows, returns the ANSI block. cmd and the CRT both reach for
 * the W form; provide a narrow companion for callers that want it. */
static char g_env_block_a[DUETOS_ENV_BLOCK_W];

__declspec(dllexport) char* GetEnvironmentStringsA(void)
{
    env_block_build();
    int i = 0;
    for (; i < DUETOS_ENV_BLOCK_W - 1; ++i)
        g_env_block_a[i] = (char)(unsigned char)g_env_block_w[i];
    g_env_block_a[i] = 0;
    return g_env_block_a;
}

__declspec(dllexport) BOOL FreeEnvironmentStringsW(wchar_t16* block)
{
    (void)block; /* static storage — nothing to free */
    return 1;
}

__declspec(dllexport) BOOL FreeEnvironmentStringsA(char* block)
{
    (void)block;
    return 1;
}

/* ------------------------------------------------------------------
 * GetModuleFileNameW / GetModuleFileNameA
 *
 * Win32: DWORD GetModuleFileNameW(HMODULE hModule, LPWSTR buf,
 * DWORD nSize). hModule==NULL means "the running executable"; any
 * other value must be the base of a loaded module.
 * Writes the module's full path into the caller's (writable)
 * buffer and returns the length in characters (excluding NUL), or
 * nSize (with truncation + ERROR_INSUFFICIENT_BUFFER) if too
 * small.
 *
 * The kernel proc-env page carries the program name as argv[0] at
 * kProcEnvStringOff (0x65000040, ASCII). We synthesise a Windows-
 * shaped absolute path from it: bare names get an "X:\" prefix
 * (matching GetCurrentDirectory's v0 sentinel); names that already
 * look absolute are passed through. cmd uppercases this path in
 * place too — the caller's buffer is its own writable storage, so
 * that is fine. ----------------------------------------------- */
#define DUETOS_PROC_ENV_ARGV0_A_VA 0x0000000065000040ULL

static int modpath_build_a(char* out, int cap)
{
    /* argv[0] (ASCII) lives in the writable proc-env page. */
    const char* argv0 = (const char*)(UINT_PTR)DUETOS_PROC_ENV_ARGV0_A_VA;
    int n = 0;
    /* Does it already carry a drive letter ("X:" / "C:\")? */
    int has_drive = (argv0[0] != 0 && argv0[1] == ':');
    if (!has_drive)
    {
        if (n < cap - 1)
            out[n++] = 'X';
        if (n < cap - 1)
            out[n++] = ':';
        if (n < cap - 1)
            out[n++] = '\\';
    }
    for (int i = 0; argv0[i] != 0 && n < cap - 1; ++i)
        out[n++] = argv0[i];
    /* Fall back to a stable sentinel if argv[0] was empty. */
    if (n == 0 || (!has_drive && n == 3))
    {
        n = 0;
        const char* fallback = "X:\\CMD.EXE";
        for (int i = 0; fallback[i] != 0 && n < cap - 1; ++i)
            out[n++] = fallback[i];
    }
    out[n] = 0;
    return n;
}

/* Load paths of the DLLs a program loaded from a subdirectory: neither the
 * module nor the kernel's image table keeps the directory. Written under the
 * loader lock (kernel32_interlocked.c); a reader checks `base` before and
 * after its copy, so an entry that changes meanwhile counts as absent. */
#define DUETOS_MODPATH_SLOTS 16
typedef struct
{
    unsigned long long base; /* 0 = free */
    char subpath[128];       /* relative to the directory of the EXE */
} DuetosModPath;
static DuetosModPath g_modpath[DUETOS_MODPATH_SLOTS];

void kernel32_note_module_path(unsigned long long base, const char* subpath)
{
    int slot = -1;
    int in_subdir = 0;
    for (int i = 0; i < DUETOS_MODPATH_SLOTS; ++i)
    {
        if (g_modpath[i].base == base)
            __atomic_store_n(&g_modpath[i].base, 0ULL, __ATOMIC_SEQ_CST);
        if (slot < 0 && g_modpath[i].base == 0ULL)
            slot = i;
    }
    for (int i = 0; subpath != (const char*)0 && subpath[i] != 0; ++i)
        in_subdir |= subpath[i] == '/' || subpath[i] == '\\';
    if (!in_subdir || slot < 0 || base == 0ULL)
        return;
    int n = 0;
    for (; subpath[n] != 0 && n < (int)sizeof(g_modpath[0].subpath) - 1; ++n)
        g_modpath[slot].subpath[n] = subpath[n] == '/' ? '\\' : subpath[n];
    g_modpath[slot].subpath[n] = 0;
    __atomic_store_n(&g_modpath[slot].base, base, __ATOMIC_SEQ_CST);
}

int kernel32_module_came_from(unsigned long long base, const char* subpath)
{
    const char* known = "";
    for (int i = 0; i < DUETOS_MODPATH_SLOTS; ++i)
        if (__atomic_load_n(&g_modpath[i].base, __ATOMIC_SEQ_CST) == base)
            known = g_modpath[i].subpath;
    int in_subdir = 0;
    for (int i = 0; subpath[i] != 0; ++i)
        in_subdir |= subpath[i] == '/';
    if (!in_subdir)
        return known[0] == 0;
    int i = 0;
    for (; subpath[i] != 0 && known[i] != 0; ++i)
    {
        const char a = subpath[i] == '/' ? '\\' : subpath[i];
        if (duet_name_upper(a) != duet_name_upper(known[i]))
            return 0;
    }
    return subpath[i] == known[i];
}

#ifndef DUETOS_K32_ENV_HOST_TEST
static unsigned long long k32_env_module_base_by_va(unsigned long long va)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)207) /* SYS_MODULE_BASE_BY_VA */, "D"((long long)va)
                     : "memory");
    return (unsigned long long)rv;
}
#endif

__declspec(dllexport) DWORD GetFileAttributesA(const char* path);
__declspec(dllexport) DWORD GetLastError(void);

/* Full path of a loaded module (NULL = the EXE) into out[cap]. Returns the
 * length, or 0 when `module` is not the base of a loaded module or the module
 * has no name. */
static int modpath_of(HANDLE module, char* out, int cap)
{
    const unsigned long long base = (unsigned long long)(UINT_PTR)module;
    int n = modpath_build_a(out, cap);
    if (base == 0ULL || base == (unsigned long long)(UINT_PTR)GetModuleHandleW((const wchar_t16*)0))
        return n;
    if (k32_env_module_base_by_va(base) != base)
        return 0;

    char leaf[128];
    leaf[0] = 0;
    for (int i = 0; i < DUETOS_MODPATH_SLOTS; ++i)
    {
        if (__atomic_load_n(&g_modpath[i].base, __ATOMIC_SEQ_CST) != base)
            continue;
        for (int k = 0; k < (int)sizeof(leaf); ++k)
            leaf[k] = g_modpath[i].subpath[k];
        leaf[sizeof(leaf) - 1] = 0;
        if (__atomic_load_n(&g_modpath[i].base, __ATOMIC_SEQ_CST) != base)
            leaf[0] = 0;
        break;
    }
    const int in_subdir = leaf[0] != 0;
    if (!in_subdir && duet_pe_module_name((const void*)(UINT_PTR)base, leaf, sizeof(leaf)) == 0u)
        return 0;

    /* The loader looks beside the EXE, and our own DLLs live in the system
     * directory, X:\.
     * GAP: a DLL from a subdirectory that found no free g_modpath slot is named
     * X:\ too, where it is not - revisit when the kernel's image table keeps the
     * load path. */
    const DWORD error = GetLastError();
    while (n > 0 && out[n - 1] != '\\' && out[n - 1] != '/')
        --n;
    for (int pass = 0; pass < 2; ++pass)
    {
        int o = pass == 0 ? n : 3;
        if (pass == 1)
        {
            out[0] = 'X';
            out[1] = ':';
            out[2] = '\\';
        }
        for (int i = 0; leaf[i] != 0; ++i)
        {
            if (o >= cap - 1)
                return 0;
            out[o++] = leaf[i];
        }
        out[o] = 0;
        if (pass == 1 || in_subdir || GetFileAttributesA(out) != 0xFFFFFFFFu)
            return o;
        SetLastError(error); /* the probe's, not the caller's */
    }
    return 0;
}

/* Shared tail of the A and W forms: `path` / `len` of the module, or 0 with
 * the last error set. */
static int modpath_query(HANDLE module, const void* buf, DWORD size, char* path, int cap)
{
    if (buf == (const void*)0 || size == 0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    const int len = modpath_of(module, path, cap);
    if (len == 0)
        SetLastError(126u /* ERROR_MOD_NOT_FOUND */);
    else if ((DWORD)len >= size)
        SetLastError(122u /* ERROR_INSUFFICIENT_BUFFER */);
    return len;
}

__declspec(dllexport) DWORD GetModuleFileNameW(HANDLE hModule, wchar_t16* buf, DWORD nSize)
{
    char path[260];
    const int len = modpath_query(hModule, buf, nSize, path, (int)(sizeof(path)));
    if (len == 0)
        return 0;
    DWORD i = 0;
    for (; i < nSize - 1 && i < (DWORD)len; ++i)
        buf[i] = (wchar_t16)(unsigned char)path[i];
    buf[i] = 0;
    /* On truncation Win32 returns nSize; otherwise the length. */
    return (DWORD)len >= nSize ? nSize : i;
}

__declspec(dllexport) DWORD GetModuleFileNameA(HANDLE hModule, char* buf, DWORD nSize)
{
    char path[260];
    const int len = modpath_query(hModule, buf, nSize, path, (int)(sizeof(path)));
    if (len == 0)
        return 0;
    DWORD i = 0;
    for (; i < nSize - 1 && i < (DWORD)len; ++i)
        buf[i] = path[i];
    buf[i] = 0;
    return (DWORD)len >= nSize ? nSize : i;
}

__declspec(dllexport) DWORD GetLogicalDriveStringsW(DWORD nBufferLength, wchar_t16* lpBuffer)
{
    /* C:\<NUL>X:\<NUL><NUL> -> 8 UTF-16 units total, returns 8 without trailing extra NUL (or 9? Win32 returns chars copied NOT including trailing extra NUL = 8, or 9 needed if too small). */
    static const wchar_t16 kDrives[] = {'C', ':', '\\', 0, 'X', ':', '\\', 0, 0};
    if (lpBuffer == (wchar_t16*)0 || nBufferLength < 9)
        return 9;
    for (DWORD j = 0; j < 9; ++j)
        lpBuffer[j] = kDrives[j];
    return 8;
}

__declspec(dllexport) ULONGLONG GetLargePageMinimum(void)
{
    return 2ULL * 1024ULL * 1024ULL;
}
