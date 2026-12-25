/*
 * userland/libs/advapi32/advapi32.c
 *
 * Freestanding DuetOS advapi32.dll. Upgrades the earlier
 * all-stubs version to a real in-memory registry:
 *
 *   - HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER, HKEY_CLASSES_ROOT,
 *     HKEY_USERS, HKEY_CURRENT_CONFIG — the five standard
 *     predefined HKEY sentinels as Win32 API contract.
 *
 *   - A static tree of well-known keys + values that real-world
 *     PEs frequently query:
 *       HKLM\Software\Microsoft\Windows NT\CurrentVersion
 *         ProductName      = "DuetOS"
 *         CurrentVersion   = "10.0"
 *         CurrentBuild     = "19041"
 *         CurrentBuildNumber = "19041"
 *       HKLM\Software\Microsoft\Windows\CurrentVersion
 *         (same subset — some programs look here instead)
 *       HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings
 *         ProxyEnable      = DWORD 0
 *       HKCU\Volatile Environment
 *         USERNAME         = "user"
 *
 *   - Real RegOpenKeyExA/W, RegQueryValueExA/W, RegCloseKey
 *     walking the static tree. Unknown keys return
 *     ERROR_FILE_NOT_FOUND; open succeeds on any known prefix
 *     and returns a 16-bit integer handle that RegClose then
 *     accepts.
 *
 *   - The Reg* family drives the kernel-owned registry over
 *     SYS_REGISTRY (writes, creates and deletes are real and
 *     persisted by the kernel), not a static tree.
 *
 *   - CryptoAPI hash, HMAC and key objects (MD5 / SHA-1 / SHA-256,
 *     CALG_HMAC, AES-128/256 CBC) come from common/duet_capi_hash.h,
 *     shared with advapi32_32.dll.
 *
 * Remaining non-registry entries (tokens, GetUserName) are
 * unchanged from the earlier stubs-only build. SystemFunction036 /
 * CryptGenRandom draw from the kernel CSPRNG (SYS_RANDOM_BYTES).
 *
 * Build: tools/build/build-advapi32-dll.sh.
 */

#include "../common/duet_security_acl.h"
#include "../common/duet_capi_hash.h"
#include "../common/duet_reg_text.h"

#if defined(__clang__)
#pragma clang attribute push(__attribute__((minsize)), apply_to = function)
#endif

typedef int BOOL;
typedef unsigned int DWORD;
typedef void* HANDLE;
typedef unsigned long long UINT_PTR;
typedef unsigned short wchar_t16;
typedef unsigned long LONG;
typedef unsigned long LSTATUS; /* 32-bit Win32 error code */

#define ERROR_SUCCESS 0UL
#define ERROR_FILE_NOT_FOUND 2UL
#define ERROR_INVALID_HANDLE 6UL
#define ERROR_NOT_ENOUGH_MEMORY 8UL
#define ERROR_INVALID_FUNCTION 1UL
#define ERROR_INVALID_PARAMETER 87UL
#define ERROR_INSUFFICIENT_BUFFER 122UL
#define ERROR_UNSUPPORTED_TYPE 1630UL
#define ERROR_NONE_MAPPED 1332UL
#define ERROR_NO_TOKEN 1008UL
#define ERROR_OPERATION_ABORTED 995UL
#define ERROR_NOT_SUPPORTED 50UL
#define ERROR_MORE_DATA 234UL
#define ERROR_NO_MORE_ITEMS 259UL

/* Per-thread last-error is kernel-owned (SYS_SETLASTERROR = 10),
 * the same slot kernel32!SetLastError writes. advapi32.dll links
 * /nodefaultlib with no import table, so it issues the syscall
 * itself rather than calling across to kernel32 — one source of
 * truth, no second error slot. */
#ifndef DUETOS_ADVAPI32_HOST_TEST
static void adv_set_last_error(DWORD err)
{
    long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long)10), "D"((long)err) : "memory");
}

/* SYS_RANDOM_BYTES (212): fill [buf, buf+len) from the kernel CSPRNG
 * (RDSEED/RDRAND-seeded). Returns the byte count written; a short count
 * means the kernel refused the buffer or faulted part-way. Host tests
 * (DUETOS_ADVAPI32_HOST_TEST) supply their own definitions of both
 * syscall wrappers. */
static long long adv_random_bytes(void* buf, unsigned long long len)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)212), "D"((long long)(unsigned long long)buf), "S"((long long)len)
                     : "memory");
    return rv;
}

/* SYS_COMPAT_QUERY (206): the per-process app-compat policy bits the PE
 * loader baked in from `<exe>.duetcompat` (CompatPolicyBits in
 * kernel/syscall/syscall.h). */
static unsigned long long adv_compat_query_raw(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)206) : "memory");
    return (unsigned long long)rv;
}
#elif !defined(DUETOS_ADVAPI32_HOST_COMPAT)
/* Host tests that do not exercise the compat policy see "no policy". */
static unsigned long long adv_compat_query_raw(void)
{
    return 0;
}
#endif /* DUETOS_ADVAPI32_HOST_TEST */

/* App-compat `ignore_etw`: EventRegister / EventWrite* succeed as no-ops so
 * a binary whose ETW use misbehaves can run. The policy never changes for a
 * process's lifetime, so it is read once; racing first callers all store the
 * same answer. Bit values mirror kernel/syscall/syscall.h. */
#define ADV_COMPAT_BIT_IGNORE_ETW (1ull << 1)
#define ADV_COMPAT_CACHE_PRIMED (1ull << 63)
/* Handle EventRegister hands out under ignore_etw; nonzero so callers that
 * treat 0 as "not registered" still take their registered path. */
#define ADV_ETW_IGNORED_HANDLE 1ull

static unsigned long long g_adv_compat_cache = 0;

static int adv_ignore_etw(void)
{
    unsigned long long bits = g_adv_compat_cache;
    if ((bits & ADV_COMPAT_CACHE_PRIMED) == 0)
    {
        bits = adv_compat_query_raw() | ADV_COMPAT_CACHE_PRIMED;
        g_adv_compat_cache = bits;
    }
    return (bits & ADV_COMPAT_BIT_IGNORE_ETW) != 0;
}

static void* adv_heap_alloc(size_t bytes)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)11), "D"((long long)bytes) : "memory");
    return (void*)rv;
}

static void adv_heap_free(void* ptr)
{
    if (!ptr)
        return;
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)12), "D"((long long)ptr) : "memory");
    (void)discard;
}

static uint64_t adv_now_ns(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)18) : "memory");
    return (uint64_t)rv;
}

static const DuetSecOps k_adv_sec_ops = {adv_heap_alloc, adv_heap_free, adv_now_ns};
static DuetTokenState g_adv_token;
static int g_adv_token_ready = 0;
static DuetEtwState* g_adv_etw = (DuetEtwState*)0;

static DuetTokenState* adv_get_token_state(void)
{
    if (!g_adv_token_ready)
    {
        duet_sec_token_init_from_caps(&g_adv_token, DUET_CAP_BIT_FS_READ | DUET_CAP_BIT_FS_WRITE, 1u);
        g_adv_token_ready = 1;
    }
    return &g_adv_token;
}

static DuetEtwState* adv_get_etw_state(void)
{
    if (!g_adv_etw)
    {
        g_adv_etw = (DuetEtwState*)adv_heap_alloc(sizeof(DuetEtwState));
        if (g_adv_etw)
            duet_etw_init(g_adv_etw);
    }
    return g_adv_etw;
}

/* Standard predefined HKEY values (per Win32 API). Casting a
 * sentinel integer to HKEY matches what Windows hands out and
 * what every Win32 program compares against. */
#define HKEY_CLASSES_ROOT ((HANDLE)(UINT_PTR)0x80000000ULL)
#define HKEY_CURRENT_USER ((HANDLE)(UINT_PTR)0x80000001ULL)
#define HKEY_LOCAL_MACHINE ((HANDLE)(UINT_PTR)0x80000002ULL)
#define HKEY_USERS ((HANDLE)(UINT_PTR)0x80000003ULL)
#define HKEY_CURRENT_CONFIG ((HANDLE)(UINT_PTR)0x80000005ULL)

/* Registry value types. */
#define REG_NONE 0UL
#define REG_SZ 1UL
#define REG_EXPAND_SZ 2UL
#define REG_BINARY 3UL
#define REG_DWORD 4UL
#define REG_MULTI_SZ 7UL
#define REG_QWORD 11UL

/* ------------------------------------------------------------------
 * Unified kernel-backed Win32 registry (SYS_REGISTRY = 130).
 *
 * All Reg* operations route directly through SYS_REGISTRY so advapi32
 * and ntdll share ONE single source of truth (static tree + mutable
 * dynamic keys + sidecar values + REGISTRY.HIV persistence).
 *
 * Op codes (match kernel/subsystems/win32/registry.h):
 *   1 = kOpOpenKey       2 = kOpClose        3 = kOpQueryValue
 *   4 = kOpSetValue      5 = kOpDeleteValue  6 = kOpFlushKey
 *   7 = kOpEnumerateValue 8 = kOpQueryKey    9 = kOpEnumerateKey
 *  10 = kOpCreateKey    11 = kOpDeleteKey   12 = kOpNotifyChangeKey
 * ------------------------------------------------------------------ */

#define ERROR_ACCESS_DENIED 5UL
#define ERROR_REGISTRY_IO_FAILED 1016UL
#define ERROR_KEY_DELETED 1018UL
#define ERROR_GEN_FAILURE 31UL

/* Narrow a registry key or value name. The kernel's names are ASCII, so a unit it
 * cannot carry, or a name that does not fit, is refused (0): masking or cutting would
 * name a different key or value. NULL is the empty name. */
static int reg_w_to_a(const wchar_t16* src, char* dst, DWORD cap)
{
    DWORD i = 0;
    for (; src && src[i]; ++i)
    {
        if (src[i] >= 0x7Fu || i + 1u >= cap)
        {
            dst[0] = 0;
            return 0;
        }
        dst[i] = (char)src[i];
    }
    dst[i] = 0;
    return 1;
}

static unsigned long long adv_norm_hkey(HANDLE hKey)
{
    UINT_PTR v = (UINT_PTR)hKey;
    if ((v >> 32) == 0xFFFFFFFFULL)
        return (unsigned long long)(v & 0xFFFFFFFFULL);
    return (unsigned long long)v;
}

static int adv_is_predefined_hkey(unsigned long long v)
{
    return v == 0x80000000ULL || v == 0x80000001ULL || v == 0x80000002ULL || v == 0x80000003ULL || v == 0x80000005ULL;
}

static LSTATUS adv_ntstatus_to_win32(long long status, LSTATUS invalid_handle_err)
{
    unsigned int st = (unsigned int)status;
    if (st == 0u)
        return ERROR_SUCCESS;
    if (st == 0xC0000034u) /* STATUS_OBJECT_NAME_NOT_FOUND */
        return ERROR_FILE_NOT_FOUND;
    if (st == 0xC0000008u) /* STATUS_INVALID_HANDLE */
        return invalid_handle_err;
    if (st == 0xC0000023u) /* STATUS_BUFFER_TOO_SMALL */
        return ERROR_MORE_DATA;
    if (st == 0x8000001Au) /* STATUS_NO_MORE_ENTRIES */
        return ERROR_NO_MORE_ITEMS;
    if (st == 0xC0000022u) /* STATUS_ACCESS_DENIED */
        return ERROR_ACCESS_DENIED;
    if (st == 0xC000000Du) /* STATUS_INVALID_PARAMETER */
        return ERROR_INVALID_PARAMETER;
    if (st == 0xC000009Au) /* STATUS_INSUFFICIENT_RESOURCES */
        return ERROR_NOT_ENOUGH_MEMORY;
    if (st == 0xC0000120u) /* STATUS_CANCELLED */
        return ERROR_OPERATION_ABORTED;
    if (st == 0xC0000121u) /* STATUS_CANNOT_DELETE: key still has subkeys */
        return ERROR_ACCESS_DENIED;
    if (st == 0xC000017Cu) /* STATUS_KEY_DELETED: handle outlived its key */
        return ERROR_KEY_DELETED;
    if (st == 0xC000014Du) /* STATUS_REGISTRY_IO_FAILED: hive write failed */
        return ERROR_REGISTRY_IO_FAILED;
    /* Never "not found": callers act on that answer. */
    return ERROR_GEN_FAILURE;
}

#ifndef DUETOS_ADVAPI32_REG_HOST_TEST
static long long adv_sys_reg3(long long op, long long a1, long long a2, long long a3)
{
    long long status;
    register long long r10_reg __asm__("r10") = a3;
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)130), /* SYS_REGISTRY */
                       "D"(op), "S"(a1), "d"(a2), "r"(r10_reg)
                     : "memory");
    return status;
}

static long long adv_sys_reg4(long long op, long long a1, long long a2, long long a3, long long a4)
{
    long long status;
    register long long r10_reg __asm__("r10") = a3;
    register long long r8_reg __asm__("r8") = a4;
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)130), /* SYS_REGISTRY */
                       "D"(op), "S"(a1), "d"(a2), "r"(r10_reg), "r"(r8_reg)
                     : "memory");
    return status;
}

static long long adv_sys_reg5(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    long long status;
    register long long r10_reg __asm__("r10") = a3;
    register long long r8_reg __asm__("r8") = a4;
    register long long r9_reg __asm__("r9") = a5;
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)130), /* SYS_REGISTRY */
                       "D"(op), "S"(a1), "d"(a2), "r"(r10_reg), "r"(r8_reg), "r"(r9_reg)
                     : "memory");
    return status;
}
#endif /* !DUETOS_ADVAPI32_REG_HOST_TEST */

/* ------------------------------------------------------------------
 * Registry API (unified over SYS_REGISTRY)
 * ------------------------------------------------------------------ */

__declspec(dllexport) LSTATUS RegOpenKeyExA(HANDLE hKey, const char* subkey, DWORD opts, DWORD access, HANDLE* out)
{
    (void)opts;
    (void)access;
    if (out == (HANDLE*)0)
        return ERROR_FILE_NOT_FOUND;
    *out = (HANDLE)0;
    if (hKey == (HANDLE)0)
        return ERROR_FILE_NOT_FOUND;

    const unsigned long long norm_parent = adv_norm_hkey(hKey);
    const char* path = subkey ? subkey : "";
    if (path[0] == '\0' && adv_is_predefined_hkey(norm_parent))
    {
        *out = (HANDLE)(UINT_PTR)norm_parent;
        return ERROR_SUCCESS;
    }

    long long kh = 0;
    long long st = adv_sys_reg3(1 /* kOpOpenKey */, (long long)norm_parent, (long long)path, (long long)&kh);
    if (st != 0)
        return adv_ntstatus_to_win32(st, ERROR_FILE_NOT_FOUND);
    *out = (HANDLE)(UINT_PTR)kh;
    return ERROR_SUCCESS;
}

__declspec(dllexport) LSTATUS RegOpenKeyExW(HANDLE hKey, const wchar_t16* subkey, DWORD opts, DWORD access, HANDLE* out)
{
    char abuf[256];
    if (!reg_w_to_a(subkey, abuf, sizeof(abuf)))
    {
        if (out)
            *out = (HANDLE)0;
        return ERROR_FILE_NOT_FOUND;
    }
    return RegOpenKeyExA(hKey, abuf, opts, access, out);
}

__declspec(dllexport) LSTATUS RegOpenKeyA(HANDLE hKey, const char* subkey, HANDLE* out)
{
    return RegOpenKeyExA(hKey, subkey, 0, 0, out);
}

__declspec(dllexport) LSTATUS RegOpenKeyW(HANDLE hKey, const wchar_t16* subkey, HANDLE* out)
{
    return RegOpenKeyExW(hKey, subkey, 0, 0, out);
}

__declspec(dllexport) LSTATUS RegCloseKey(HANDLE hKey)
{
    if (hKey == (HANDLE)0)
        return ERROR_SUCCESS;
    const unsigned long long norm = adv_norm_hkey(hKey);
    if (adv_is_predefined_hkey(norm))
        return ERROR_SUCCESS;
    (void)adv_sys_reg3(2 /* kOpClose */, (long long)norm, 0, 0);
    return ERROR_SUCCESS;
}

__declspec(dllexport) LSTATUS RegFlushKey(HANDLE hKey)
{
    /* The kernel saves REGISTRY.HIV on every mutation; the flush op
     * validates the key (open handle or predefined root), retries a save
     * that failed, and reports ERROR_REGISTRY_IO_FAILED if the disk copy
     * still does not match. It writes the root volume, so a process
     * without kCapFsWrite gets ERROR_ACCESS_DENIED. */
    const unsigned long long norm = adv_norm_hkey(hKey);
    const long long st = adv_sys_reg3(6 /* kOpFlushKey */, (long long)norm, 0, 0);
    return adv_ntstatus_to_win32(st, ERROR_INVALID_HANDLE);
}

/* Query one value; text and its size come back in the caller's encoding (`wide`:
 * UTF-16, else Windows-1252, see duet_reg_text.h). `data` is written only when all
 * of the value fits. Out of line, to keep RegGetValueW's frame below a page. */
static __attribute__((noinline)) LSTATUS reg_query_value_sys(HANDLE hKey, const char* name, DWORD* type,
                                                             unsigned char* data, DWORD* cb, int wide)
{
    if (hKey == (HANDLE)0)
        return ERROR_FILE_NOT_FOUND;
    const unsigned long long norm = adv_norm_hkey(hKey);
    unsigned long long packed = 0;
    const DWORD cap = (data != (unsigned char*)0 && cb != (DWORD*)0) ? *cb : 0;
    unsigned char stored[DUET_REG_STORE_MAX];
    long long st = adv_sys_reg5(3 /* kOpQueryValue */, (long long)norm, (long long)(name ? name : ""),
                                (long long)stored, (long long)sizeof(stored), (long long)&packed);
    if (st != 0)
        return adv_ntstatus_to_win32(st, ERROR_FILE_NOT_FOUND);
    const DWORD val_type = (DWORD)(packed & 0xFFFFFFFFULL);
    const DWORD val_size = (DWORD)((packed >> 32) & 0xFFFFFFFFULL);
    const DWORD need = duet_reg_from_store(val_type, stored, val_size, wide, data, cap);
    if (type)
        *type = val_type;
    if (cb)
        *cb = need;
    return (data != (unsigned char*)0 && need > cap) ? ERROR_MORE_DATA : ERROR_SUCCESS;
}

__declspec(dllexport) LSTATUS RegQueryValueExA(HANDLE hKey, const char* name, DWORD* reserved, DWORD* type,
                                               unsigned char* data, DWORD* cb)
{
    (void)reserved;
    return reg_query_value_sys(hKey, name ? name : "", type, data, cb, 0);
}

__declspec(dllexport) LSTATUS RegQueryValueExW(HANDLE hKey, const wchar_t16* name, DWORD* reserved, DWORD* type,
                                               unsigned char* data, DWORD* cb)
{
    (void)reserved;
    char abuf[128];
    if (!reg_w_to_a(name, abuf, sizeof(abuf)))
        return ERROR_FILE_NOT_FOUND;
    return reg_query_value_sys(hKey, abuf, type, data, cb, 1);
}

__declspec(dllexport) LSTATUS RegQueryValueA(HANDLE hKey, const char* subkey, char* value, LONG* cb)
{
    HANDLE target = hKey;
    HANDLE opened = (HANDLE)0;
    if (subkey && subkey[0] != '\0')
    {
        LSTATUS rc = RegOpenKeyExA(hKey, subkey, 0, 0, &opened);
        if (rc != ERROR_SUCCESS)
        {
            if (cb)
                *cb = 0;
            return rc;
        }
        target = opened;
    }
    DWORD dcb = (cb && *cb > 0) ? (DWORD)(*cb) : 0;
    LSTATUS q = RegQueryValueExA(target, "", (DWORD*)0, (DWORD*)0, (unsigned char*)value, &dcb);
    if (opened)
        RegCloseKey(opened);
    if (cb)
        *cb = (q == ERROR_SUCCESS || q == ERROR_MORE_DATA) ? (LONG)dcb : 0;
    return q;
}

__declspec(dllexport) LSTATUS RegQueryValueW(HANDLE hKey, const wchar_t16* subkey, wchar_t16* value, LONG* cb)
{
    char suba[256];
    if (!reg_w_to_a(subkey, suba, sizeof(suba)))
    {
        if (cb)
            *cb = 0;
        return ERROR_FILE_NOT_FOUND;
    }
    HANDLE target = hKey;
    HANDLE opened = (HANDLE)0;
    if (suba[0] != '\0')
    {
        LSTATUS rc = RegOpenKeyExA(hKey, suba, 0, 0, &opened);
        if (rc != ERROR_SUCCESS)
        {
            if (cb)
                *cb = 0;
            return rc;
        }
        target = opened;
    }
    DWORD dcb = (cb && *cb > 0) ? (DWORD)(*cb) : 0;
    LSTATUS q = reg_query_value_sys(target, "", (DWORD*)0, (unsigned char*)value, &dcb, 1);
    if (opened)
        RegCloseKey(opened);
    if (cb)
        *cb = (q == ERROR_SUCCESS || q == ERROR_MORE_DATA) ? (LONG)dcb : 0;
    return q;
}

__declspec(dllexport) LSTATUS RegCreateKeyExA(HANDLE hKey, const char* subkey, DWORD reserved, const char* cls,
                                              DWORD opts, DWORD access, void* sec, HANDLE* out, DWORD* disp)
{
    (void)reserved;
    (void)cls;
    (void)opts;
    (void)access;
    (void)sec;
    if (out == (HANDLE*)0)
        return ERROR_INVALID_PARAMETER;
    *out = (HANDLE)0;
    if (hKey == (HANDLE)0)
        return ERROR_FILE_NOT_FOUND;
    const unsigned long long norm_parent = adv_norm_hkey(hKey);
    const char* path = subkey ? subkey : "";
    if (path[0] == '\0' && adv_is_predefined_hkey(norm_parent))
    {
        *out = (HANDLE)(UINT_PTR)norm_parent;
        if (disp)
            *disp = 2; /* REG_OPENED_EXISTING_KEY */
        return ERROR_SUCCESS;
    }
    long long kh = 0;
    unsigned int disp_val = 0;
    long long st = adv_sys_reg4(10 /* kOpCreateKey */, (long long)norm_parent, (long long)path, (long long)&kh,
                                (long long)(disp ? &disp_val : (unsigned int*)0));
    if (st != 0)
        return adv_ntstatus_to_win32(st, ERROR_FILE_NOT_FOUND);
    *out = (HANDLE)(UINT_PTR)kh;
    if (disp)
        *disp = (DWORD)disp_val;
    return ERROR_SUCCESS;
}

__declspec(dllexport) LSTATUS RegCreateKeyExW(HANDLE hKey, const wchar_t16* subkey, DWORD reserved,
                                              const wchar_t16* cls, DWORD opts, DWORD access, void* sec, HANDLE* out,
                                              DWORD* disp)
{
    (void)cls;
    char abuf[256];
    if (!reg_w_to_a(subkey, abuf, sizeof(abuf)))
    {
        if (out)
            *out = (HANDLE)0;
        return ERROR_INVALID_PARAMETER;
    }
    return RegCreateKeyExA(hKey, abuf, reserved, (const char*)0, opts, access, sec, out, disp);
}

__declspec(dllexport) LSTATUS RegCreateKeyW(HANDLE hKey, const wchar_t16* subkey, HANDLE* out)
{
    return RegCreateKeyExW(hKey, subkey, 0, (const wchar_t16*)0, 0, 0, (void*)0, out, (DWORD*)0);
}

__declspec(dllexport) LSTATUS RegDeleteKeyA(HANDLE hKey, const char* subkey)
{
    if (hKey == (HANDLE)0 || !subkey || subkey[0] == '\0')
        return ERROR_INVALID_PARAMETER;
    const unsigned long long norm_parent = adv_norm_hkey(hKey);
    /* Every failure reaches the caller: a built-in key (ACCESS_DENIED), a
     * key with subkeys (CANNOT_DELETE -> ERROR_ACCESS_DENIED) and an absent
     * key (ERROR_FILE_NOT_FOUND) are not deleted. */
    const long long st = adv_sys_reg3(11 /* kOpDeleteKey */, (long long)norm_parent, (long long)subkey, 0);
    return adv_ntstatus_to_win32(st, ERROR_INVALID_HANDLE);
}

__declspec(dllexport) LSTATUS RegDeleteKeyW(HANDLE hKey, const wchar_t16* subkey)
{
    if (hKey == (HANDLE)0 || !subkey || subkey[0] == 0)
        return ERROR_INVALID_PARAMETER;
    char abuf[256];
    if (!reg_w_to_a(subkey, abuf, sizeof(abuf)))
        return ERROR_INVALID_PARAMETER;
    return RegDeleteKeyA(hKey, abuf);
}

__declspec(dllexport) LSTATUS RegDeleteValueA(HANDLE hKey, const char* name)
{
    if (hKey == (HANDLE)0)
        return ERROR_INVALID_HANDLE;
    const unsigned long long norm = adv_norm_hkey(hKey);
    long long st = adv_sys_reg3(5 /* kOpDeleteValue */, (long long)norm, (long long)(name ? name : ""), 0);
    return adv_ntstatus_to_win32(st, ERROR_INVALID_HANDLE);
}

__declspec(dllexport) LSTATUS RegDeleteValueW(HANDLE hKey, const wchar_t16* name)
{
    char abuf[128];
    if (!reg_w_to_a(name, abuf, sizeof(abuf)))
        return ERROR_FILE_NOT_FOUND;
    return RegDeleteValueA(hKey, abuf);
}

__declspec(dllexport) LSTATUS RegEnumKeyExA(HANDLE hKey, DWORD idx, char* name, DWORD* cb, DWORD* reserved, char* cls,
                                            DWORD* cls_cb, void* last_write)
{
    (void)reserved;
    (void)last_write;
    if (cls_cb)
        *cls_cb = 0;
    if (cls && cls_cb && *cls_cb >= 1)
        cls[0] = 0;
    if (hKey == (HANDLE)0)
        return ERROR_FILE_NOT_FOUND;

    unsigned char stage[192];
    long long st = adv_sys_reg4(9 /* kOpEnumerateKey */, (long long)adv_norm_hkey(hKey), (long long)idx,
                                (long long)stage, (long long)sizeof(stage));
    if (st != 0)
        return adv_ntstatus_to_win32(st, ERROR_FILE_NOT_FOUND);
    DWORD len = *(DWORD*)(stage + 16);
    const char* child = (const char*)(stage + 32);
    DWORD cap = cb ? *cb : 0;
    if (cb)
        *cb = len;
    if (!name || cap < len + 1)
        return ERROR_MORE_DATA;
    for (DWORD i = 0; i <= len; ++i)
        name[i] = child[i];
    return ERROR_SUCCESS;
}

__declspec(dllexport) LSTATUS RegEnumKeyExW(HANDLE hKey, DWORD idx, wchar_t16* name, DWORD* cb, DWORD* reserved,
                                            wchar_t16* cls, DWORD* cls_cb, void* last_write)
{
    (void)reserved;
    (void)last_write;
    if (cls_cb)
        *cls_cb = 0;
    if (cls && cls_cb && *cls_cb >= 1)
        cls[0] = 0;
    if (hKey == (HANDLE)0)
        return ERROR_FILE_NOT_FOUND;

    unsigned char stage[192];
    long long st = adv_sys_reg4(9 /* kOpEnumerateKey */, (long long)adv_norm_hkey(hKey), (long long)idx,
                                (long long)stage, (long long)sizeof(stage));
    if (st != 0)
        return adv_ntstatus_to_win32(st, ERROR_FILE_NOT_FOUND);
    DWORD len = *(DWORD*)(stage + 16);
    const char* child = (const char*)(stage + 32);
    DWORD cap = cb ? *cb : 0;
    if (cb)
        *cb = len;
    if (!name || cap < len + 1)
        return ERROR_MORE_DATA;
    for (DWORD i = 0; i <= len; ++i)
        name[i] = (wchar_t16)(unsigned char)child[i];
    return ERROR_SUCCESS;
}

__declspec(dllexport) LSTATUS RegEnumKeyW(HANDLE hKey, DWORD idx, wchar_t16* name, DWORD cb)
{
    DWORD cb_inout = cb;
    return RegEnumKeyExW(hKey, idx, name, &cb_inout, (DWORD*)0, (wchar_t16*)0, (DWORD*)0, (void*)0);
}

__declspec(dllexport) LSTATUS RegEnumKeyA(HANDLE hKey, DWORD idx, char* name, DWORD cb)
{
    DWORD cb_inout = cb;
    return RegEnumKeyExA(hKey, idx, name, &cb_inout, (DWORD*)0, (char*)0, (DWORD*)0, (void*)0);
}

__declspec(dllexport) LSTATUS RegEnumValueW(HANDLE hKey, DWORD idx, wchar_t16* name, DWORD* name_cb, DWORD* reserved,
                                            DWORD* type, unsigned char* data, DWORD* data_cb)
{
    (void)reserved;
    if (hKey == (HANDLE)0)
        return ERROR_INVALID_HANDLE;
    unsigned char stage[128];
    long long st = adv_sys_reg4(7 /* kOpEnumerateValue */, (long long)adv_norm_hkey(hKey), (long long)idx,
                                (long long)stage, (long long)sizeof(stage));
    if (st != 0)
        return adv_ntstatus_to_win32(st, ERROR_INVALID_HANDLE);
    DWORD vtype = *(DWORD*)(stage + 4);
    DWORD vsize = *(DWORD*)(stage + 8);
    DWORD nchars = *(DWORD*)(stage + 12);
    const char* vname = (const char*)(stage + 32);

    DWORD name_cap = name_cb ? *name_cb : 0;
    if (name_cb)
        *name_cb = nchars;
    if (name)
    {
        if (name_cap < nchars + 1)
            return ERROR_MORE_DATA;
        for (DWORD i = 0; i <= nchars; ++i)
            name[i] = (wchar_t16)(unsigned char)vname[i];
    }
    if (type)
        *type = vtype;
    /* The stored size is not the caller's for text. */
    if (data != (unsigned char*)0 || (data_cb && duet_reg_is_text(vtype)))
        return reg_query_value_sys(hKey, vname, type, data, data_cb, 1);
    if (data_cb)
        *data_cb = vsize;
    return ERROR_SUCCESS;
}

__declspec(dllexport) LSTATUS RegEnumValueA(HANDLE hKey, DWORD idx, char* name, DWORD* name_cb, DWORD* reserved,
                                            DWORD* type, unsigned char* data, DWORD* data_cb)
{
    (void)reserved;
    if (hKey == (HANDLE)0)
        return ERROR_INVALID_HANDLE;
    unsigned char stage[128];
    long long st = adv_sys_reg4(7 /* kOpEnumerateValue */, (long long)adv_norm_hkey(hKey), (long long)idx,
                                (long long)stage, (long long)sizeof(stage));
    if (st != 0)
        return adv_ntstatus_to_win32(st, ERROR_INVALID_HANDLE);
    DWORD vtype = *(DWORD*)(stage + 4);
    DWORD vsize = *(DWORD*)(stage + 8);
    DWORD nchars = *(DWORD*)(stage + 12);
    const char* vname = (const char*)(stage + 32);

    DWORD name_cap = name_cb ? *name_cb : 0;
    if (name_cb)
        *name_cb = nchars;
    if (name)
    {
        if (name_cap < nchars + 1)
            return ERROR_MORE_DATA;
        for (DWORD i = 0; i <= nchars; ++i)
            name[i] = vname[i];
    }
    if (type)
        *type = vtype;
    /* The stored size is not the caller's for text. */
    if (data != (unsigned char*)0 || (data_cb && duet_reg_is_text(vtype)))
        return reg_query_value_sys(hKey, vname, type, data, data_cb, 0);
    if (data_cb)
        *data_cb = vsize;
    return ERROR_SUCCESS;
}

static LSTATUS reg_query_info_common(HANDLE hKey, DWORD* subkeys, DWORD* max_subkey_chars, DWORD* values,
                                     DWORD* max_value_name_chars, DWORD* max_value_data_bytes)
{
    if (hKey == (HANDLE)0)
        return ERROR_INVALID_HANDLE;
    unsigned long long packed[5] = {0, 0, 0, 0, 0};
    long long st =
        adv_sys_reg3(8 /* kOpQueryKey */, (long long)adv_norm_hkey(hKey), (long long)packed, (long long)sizeof(packed));
    if (st != 0)
        return adv_ntstatus_to_win32(st, ERROR_INVALID_HANDLE);
    if (subkeys)
        *subkeys = (DWORD)packed[0];
    if (values)
        *values = (DWORD)packed[1];
    if (max_subkey_chars)
        *max_subkey_chars = (DWORD)packed[2];
    if (max_value_name_chars)
        *max_value_name_chars = (DWORD)packed[3];
    if (max_value_data_bytes)
        *max_value_data_bytes = (DWORD)packed[4];
    return ERROR_SUCCESS;
}

__declspec(dllexport) LSTATUS RegQueryInfoKeyW(HANDLE hKey, wchar_t16* cls, DWORD* cls_cb, DWORD* reserved,
                                               DWORD* subkeys, DWORD* max_subkey, DWORD* max_class, DWORD* values,
                                               DWORD* max_value_name, DWORD* max_value, DWORD* sec_descr,
                                               void* last_write)
{
    (void)reserved;
    (void)last_write;
    if (cls_cb)
        *cls_cb = 0;
    if (cls && cls_cb && *cls_cb >= 1)
        cls[0] = 0;
    if (max_class)
        *max_class = 0;
    if (sec_descr)
        *sec_descr = 0;
    const LSTATUS st = reg_query_info_common(hKey, subkeys, max_subkey, values, max_value_name, max_value);
    /* The kernel reports the stored size. In UTF-16 text takes at most twice that. */
    if (st == ERROR_SUCCESS && max_value)
        *max_value *= 2u;
    return st;
}

__declspec(dllexport) LSTATUS RegQueryInfoKeyA(HANDLE hKey, char* cls, DWORD* cls_cb, DWORD* reserved, DWORD* subkeys,
                                               DWORD* max_subkey, DWORD* max_class, DWORD* values,
                                               DWORD* max_value_name, DWORD* max_value, DWORD* sec_descr,
                                               void* last_write)
{
    (void)reserved;
    (void)last_write;
    if (cls_cb)
        *cls_cb = 0;
    if (cls && cls_cb && *cls_cb >= 1)
        cls[0] = 0;
    if (max_class)
        *max_class = 0;
    if (sec_descr)
        *sec_descr = 0;
    return reg_query_info_common(hKey, subkeys, max_subkey, values, max_value_name, max_value);
}

static LSTATUS reg_set_value_core(HANDLE hKey, const char* name, DWORD type, const unsigned char* data, DWORD cb,
                                  int wide)
{
    if (hKey == (HANDLE)0)
        return ERROR_INVALID_HANDLE;
    unsigned char stored[DUET_REG_STORE_MAX];
    if (data && duet_reg_is_text(type))
    {
        cb = duet_reg_to_store(type, data, cb, wide, stored, (DWORD)sizeof(stored));
        if (cb > (DWORD)sizeof(stored))
            return ERROR_NOT_ENOUGH_MEMORY; /* as the kernel answers for other types */
        data = stored;
    }
    long long st = adv_sys_reg5(4 /* kOpSetValue */, (long long)adv_norm_hkey(hKey), (long long)(name ? name : ""),
                                (long long)data, (long long)cb, (long long)type);
    return adv_ntstatus_to_win32(st, ERROR_INVALID_HANDLE);
}

__declspec(dllexport) LSTATUS RegSetValueW(HANDLE hKey, const wchar_t16* subkey, DWORD type, const wchar_t16* data,
                                           DWORD cb)
{
    HANDLE target = hKey;
    HANDLE created = (HANDLE)0;
    if (subkey && subkey[0] != 0)
    {
        LSTATUS rc = RegCreateKeyExW(hKey, subkey, 0, (const wchar_t16*)0, 0, 0, (void*)0, &created, (DWORD*)0);
        if (rc != ERROR_SUCCESS)
            return rc;
        target = created;
    }
    LSTATUS st = reg_set_value_core(target, "", type, (const unsigned char*)data, cb, 1);
    if (created)
        RegCloseKey(created);
    return st;
}

__declspec(dllexport) LSTATUS RegSetValueExA(HANDLE hKey, const char* name, DWORD reserved, DWORD type,
                                             const unsigned char* data, DWORD cb)
{
    (void)reserved;
    return reg_set_value_core(hKey, name ? name : "", type, data, cb, 0);
}

__declspec(dllexport) LSTATUS RegSetValueExW(HANDLE hKey, const wchar_t16* name, DWORD reserved, DWORD type,
                                             const unsigned char* data, DWORD cb)
{
    (void)reserved;
    char abuf[64];
    if (!reg_w_to_a(name, abuf, sizeof(abuf)))
        return ERROR_INVALID_PARAMETER;
    return reg_set_value_core(hKey, abuf, type, data, cb, 1);
}

/* ------------------------------------------------------------------
 * RegGetValueW / RegDeleteTreeW / RegNotifyChangeKeyValue
 * ------------------------------------------------------------------ */

#define RRF_RT_REG_NONE 0x00000001UL
#define RRF_RT_REG_SZ 0x00000002UL
#define RRF_RT_REG_EXPAND_SZ 0x00000004UL
#define RRF_RT_REG_BINARY 0x00000008UL
#define RRF_RT_REG_DWORD 0x00000010UL
#define RRF_RT_REG_MULTI_SZ 0x00000020UL
#define RRF_RT_REG_QWORD 0x00000040UL
#define RRF_RT_ANY 0x0000FFFFUL
#define RRF_NOEXPAND 0x10000000UL
#define RRF_ZEROONFAILURE 0x20000000UL

static DWORD rrf_bit_for_type(DWORD type)
{
    switch (type)
    {
    case REG_NONE:
        return RRF_RT_REG_NONE;
    case REG_SZ:
        return RRF_RT_REG_SZ;
    case REG_EXPAND_SZ:
        return RRF_RT_REG_EXPAND_SZ;
    case REG_BINARY:
        return RRF_RT_REG_BINARY;
    case REG_DWORD:
        return RRF_RT_REG_DWORD;
    case REG_MULTI_SZ:
        return RRF_RT_REG_MULTI_SZ;
    case REG_QWORD:
        return RRF_RT_REG_QWORD;
    default:
        return 0;
    }
}

typedef struct
{
    const char* name;
    const char* value;
} AdvEnvVar;

static const AdvEnvVar k_adv_env_vars[] = {
    {"SystemRoot", "C:\\Windows"},
    {"WINDIR", "C:\\Windows"},
    {"SystemDrive", "C:"},
    {"COMSPEC", "C:\\Windows\\System32\\cmd.exe"},
    {"TEMP", "C:\\Temp"},
    {"TMP", "C:\\Temp"},
    {"USERNAME", "user"},
    {"USERPROFILE", "C:\\Users\\user"},
    {"COMPUTERNAME", "DUETOS"},
    {"ProgramFiles", "C:\\Program Files"},
    {"APPDATA", "C:\\Users\\user\\AppData\\Roaming"},
};

static wchar_t16 adv_rd_u16_le(const unsigned char* bytes, DWORD char_idx)
{
    const DWORD off = char_idx * 2u;
    return (wchar_t16)((unsigned int)bytes[off] | ((unsigned int)bytes[off + 1u] << 8u));
}

static void adv_wr_u16_le(unsigned char* bytes, DWORD char_idx, wchar_t16 v)
{
    const DWORD off = char_idx * 2u;
    bytes[off] = (unsigned char)(v & 0xFFu);
    bytes[off + 1u] = (unsigned char)((v >> 8u) & 0xFFu);
}

static const char* adv_lookup_env_token_le16(const unsigned char* src_bytes, DWORD start_char, DWORD len)
{
    if (!src_bytes || len == 0u || len >= 64u)
    {
        return (const char*)0;
    }
    char narrow[64];
    for (DWORD i = 0u; i < len; ++i)
    {
        const wchar_t16 ch = adv_rd_u16_le(src_bytes, start_char + i);
        if (ch >= 0x80u)
        {
            return (const char*)0;
        }
        narrow[i] = (char)ch;
    }
    narrow[len] = '\0';
    for (DWORD i = 0u; i < (DWORD)(sizeof(k_adv_env_vars) / sizeof(k_adv_env_vars[0])); ++i)
    {
        if (duet_sec_strieq_a(narrow, k_adv_env_vars[i].name))
        {
            return k_adv_env_vars[i].value;
        }
    }
    return (const char*)0;
}

/* Expand %VAR% environment tokens in a UTF-16LE REG_EXPAND_SZ byte buffer.
 * Unknown %TOKEN% sequences are preserved verbatim per Win32 contract.
 * Returns total byte length written (including NUL terminator). */
static DWORD adv_expand_reg_sz_w(const unsigned char* src_bytes, DWORD src_cb, unsigned char* dst_bytes, DWORD dst_cap)
{
    const DWORD src_chars = src_cb / 2u;
    const DWORD dst_chars_cap = dst_cap / 2u;
    if (dst_chars_cap == 0u)
    {
        return 0u;
    }
    DWORD in_pos = 0u;
    DWORD out_pos = 0u;
    while (in_pos < src_chars)
    {
        const wchar_t16 cur = adv_rd_u16_le(src_bytes, in_pos);
        if (cur == 0u)
        {
            break;
        }
        if (cur == (wchar_t16)'%')
        {
            DWORD close = in_pos + 1u;
            while (close < src_chars)
            {
                const wchar_t16 c = adv_rd_u16_le(src_bytes, close);
                if (c == 0u || c == (wchar_t16)'%')
                {
                    break;
                }
                ++close;
            }
            if (close < src_chars && adv_rd_u16_le(src_bytes, close) == (wchar_t16)'%' && close > in_pos + 1u)
            {
                const char* val = adv_lookup_env_token_le16(src_bytes, in_pos + 1u, close - (in_pos + 1u));
                if (val != (const char*)0)
                {
                    for (DWORD k = 0u; val[k] != '\0' && out_pos + 1u < dst_chars_cap; ++k)
                    {
                        adv_wr_u16_le(dst_bytes, out_pos++, (wchar_t16)(unsigned char)val[k]);
                    }
                    in_pos = close + 1u;
                    continue;
                }
            }
        }
        if (out_pos + 1u < dst_chars_cap)
        {
            adv_wr_u16_le(dst_bytes, out_pos++, cur);
        }
        ++in_pos;
    }
    adv_wr_u16_le(dst_bytes, out_pos++, 0u);
    return out_pos * 2u;
}

static void adv_zero_caller_buf(DWORD dwFlags, void* pvData, DWORD* pcbData)
{
    if ((dwFlags & RRF_ZEROONFAILURE) != 0u && pvData != (void*)0 && pcbData != (DWORD*)0)
    {
        unsigned char* b = (unsigned char*)pvData;
        for (DWORD i = 0u; i < *pcbData; ++i)
        {
            b[i] = 0u;
        }
    }
}

__declspec(dllexport) LSTATUS RegGetValueW(HANDLE hkey, const wchar_t16* lpSubKey, const wchar_t16* lpValue,
                                           DWORD dwFlags, DWORD* pdwType, void* pvData, DWORD* pcbData)
{
    const DWORD wanted = dwFlags & RRF_RT_ANY;
    const int no_expand = (dwFlags & RRF_NOEXPAND) != 0u;
    /* Win32 contract: requesting RRF_RT_REG_EXPAND_SZ without RRF_NOEXPAND
     * (unless RRF_RT_ANY is specified) is invalid because automatic expansion
     * converts REG_EXPAND_SZ to REG_SZ. */
    if (!no_expand && wanted != RRF_RT_ANY && (wanted & RRF_RT_REG_EXPAND_SZ) != 0u)
    {
        adv_zero_caller_buf(dwFlags, pvData, pcbData);
        return ERROR_INVALID_PARAMETER;
    }

    HANDLE key = hkey;
    HANDLE opened = (HANDLE)0;

    if (lpSubKey != (const wchar_t16*)0 && lpSubKey[0] != 0)
    {
        const LSTATUS st = RegOpenKeyExW(hkey, lpSubKey, 0, 0, &opened);
        if (st != ERROR_SUCCESS)
        {
            adv_zero_caller_buf(dwFlags, pvData, pcbData);
            return st;
        }
        key = opened;
    }

    unsigned char scratch[DUET_REG_WIDE_MAX + 2u]; /* and a terminator */
    DWORD scratch_cb = (DWORD)sizeof(scratch);
    DWORD type = REG_NONE;
    LSTATUS st = RegQueryValueExW(key, lpValue, (DWORD*)0, &type, scratch, &scratch_cb);
    if (opened != (HANDLE)0)
    {
        RegCloseKey(opened);
    }
    if (st != ERROR_SUCCESS)
    {
        adv_zero_caller_buf(dwFlags, pvData, pcbData);
        return st;
    }

    unsigned char expanded[2048];
    unsigned char* active_buf = scratch;
    DWORD active_cap = (DWORD)sizeof(scratch);
    DWORD out_cb = scratch_cb;

    if (type == REG_EXPAND_SZ && !no_expand)
    {
        out_cb = adv_expand_reg_sz_w(scratch, scratch_cb, expanded, (DWORD)sizeof(expanded));
        active_buf = expanded;
        active_cap = (DWORD)sizeof(expanded);
        type = REG_SZ;
    }

    if (wanted != 0u && (wanted & rrf_bit_for_type(type)) == 0u)
    {
        adv_zero_caller_buf(dwFlags, pvData, pcbData);
        return ERROR_UNSUPPORTED_TYPE;
    }

    if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ)
    {
        const int terminated = (out_cb >= 2u && active_buf[out_cb - 1u] == 0u && active_buf[out_cb - 2u] == 0u);
        if (!terminated && out_cb + 2u <= active_cap)
        {
            active_buf[out_cb] = 0u;
            active_buf[out_cb + 1u] = 0u;
            out_cb += 2u;
        }
    }

    if (pdwType != (DWORD*)0)
    {
        *pdwType = type;
    }
    if (pcbData == (DWORD*)0)
    {
        return ERROR_SUCCESS;
    }

    const DWORD cap = *pcbData;
    *pcbData = out_cb;
    if (pvData == (void*)0)
    {
        return ERROR_SUCCESS;
    }
    if (cap < out_cb)
    {
        if ((dwFlags & RRF_ZEROONFAILURE) != 0u)
        {
            unsigned char* b = (unsigned char*)pvData;
            for (DWORD i = 0u; i < cap; ++i)
            {
                b[i] = 0u;
            }
        }
        return ERROR_MORE_DATA;
    }
    unsigned char* dst = (unsigned char*)pvData;
    for (DWORD i = 0u; i < out_cb; ++i)
    {
        dst[i] = active_buf[i];
    }
    return ERROR_SUCCESS;
}

/* Delete every subkey of `key`, depth first. The kernel refuses to
 * delete a key that still has subkeys, so children go before parents.
 * Index 0 is re-read after each delete; a child that cannot be deleted
 * (a built-in key) stops the walk with its error instead of looping.
 * Recursion is bounded by the kernel's 128-byte key path. */
static LSTATUS adv_delete_subkeys(HANDLE key)
{
    for (;;)
    {
        char name[128];
        DWORD cb = (DWORD)sizeof(name);
        LSTATUS st = RegEnumKeyExA(key, 0, name, &cb, (DWORD*)0, (char*)0, (DWORD*)0, (void*)0);
        if (st == ERROR_NO_MORE_ITEMS)
            return ERROR_SUCCESS;
        if (st != ERROR_SUCCESS)
            return st;
        HANDLE child = (HANDLE)0;
        st = RegOpenKeyExA(key, name, 0, 0, &child);
        if (st != ERROR_SUCCESS)
            return st;
        st = adv_delete_subkeys(child);
        RegCloseKey(child);
        if (st != ERROR_SUCCESS)
            return st;
        st = RegDeleteKeyA(key, name);
        if (st != ERROR_SUCCESS)
            return st;
    }
}

/* RegDeleteTreeW: with a subkey, delete it and everything below it;
 * without one, delete every subkey and value of hKey but keep hKey. */
__declspec(dllexport) LSTATUS RegDeleteTreeW(HANDLE hKey, const wchar_t16* lpSubKey)
{
    if (lpSubKey != (const wchar_t16*)0 && lpSubKey[0] != 0)
    {
        HANDLE opened = (HANDLE)0;
        LSTATUS st = RegOpenKeyExW(hKey, lpSubKey, 0, 0, &opened);
        if (st != ERROR_SUCCESS)
            return st;
        st = adv_delete_subkeys(opened);
        RegCloseKey(opened);
        if (st != ERROR_SUCCESS)
            return st;
        /* Deleting the key drops its values with it. */
        return RegDeleteKeyW(hKey, lpSubKey);
    }

    const LSTATUS sub = adv_delete_subkeys(hKey);
    if (sub != ERROR_SUCCESS)
        return sub;
    for (;;)
    {
        char vname[64];
        DWORD nlen = (DWORD)sizeof(vname);
        const LSTATUS en = RegEnumValueA(hKey, 0, vname, &nlen, (DWORD*)0, (DWORD*)0, (unsigned char*)0, (DWORD*)0);
        if (en == ERROR_NO_MORE_ITEMS)
            return ERROR_SUCCESS;
        if (en != ERROR_SUCCESS)
            return en;
        const LSTATUS del = RegDeleteValueA(hKey, vname);
        if (del != ERROR_SUCCESS)
            return del;
    }
}

__declspec(dllexport) LSTATUS RegNotifyChangeKeyValue(HANDLE hKey, BOOL bWatchSubtree, DWORD dwNotifyFilter,
                                                      HANDLE hEvent, BOOL fAsynchronous)
{
    if (hKey == (HANDLE)0)
        return ERROR_INVALID_HANDLE;
    if (fAsynchronous && hEvent == (HANDLE)0)
        return ERROR_INVALID_PARAMETER;
    const long long flags = (bWatchSubtree ? 1LL : 0LL) | (fAsynchronous ? 2LL : 0LL);
    const long long st = adv_sys_reg4(12 /* kOpNotifyChangeKey */, (long long)adv_norm_hkey(hKey), flags,
                                      (long long)(unsigned long long)dwNotifyFilter, (long long)(UINT_PTR)hEvent);
    return adv_ntstatus_to_win32(st, ERROR_INVALID_HANDLE);
}

/* ------------------------------------------------------------------
 * Tokens / privileges — pretend success. GetUserName likewise.
 * ------------------------------------------------------------------ */

__declspec(dllexport) BOOL OpenProcessToken(HANDLE hProcess, DWORD access, HANDLE* token)
{
    (void)hProcess;
    (void)access;
    if (token != (HANDLE*)0)
        *token = (HANDLE)0x1000;
    return 1;
}

/* OpenThreadToken — a thread only has a token of its own while it
 * is impersonating. DuetOS never impersonates (RevertToSelf is the
 * only state), so the correct answer is FALSE + ERROR_NO_TOKEN,
 * which is exactly what a Windows thread that is not impersonating
 * returns. Callers written against Win32 respond by falling back
 * to OpenProcessToken, which is the path we want them on. */
__declspec(dllexport) BOOL OpenThreadToken(HANDLE thread, DWORD access, BOOL open_as_self, HANDLE* token)
{
    (void)thread;
    (void)access;
    (void)open_as_self;
    if (token != (HANDLE*)0)
        *token = (HANDLE)0;
    adv_set_last_error(ERROR_NO_TOKEN);
    return 0;
}

/* ------------------------------------------------------------------
 * Privilege names -> LUIDs
 *
 * The LUID lows are the well-known Windows values, and they are the
 * same numbers `kernel/subsystems/win32/token_syscall.cpp`'s
 * LuidLowToCap switches on. A LUID this table does not know maps to
 * kCapNone kernel-side — accepted, no effect.
 *
 * This table exists because the previous implementation returned LUID
 * 1 for EVERY privilege name and AdjustTokenPrivileges returned TRUE
 * without calling the kernel at all. That is not an escalation — the
 * kernel gate is what grants authority, and it refuses to add a cap a
 * process does not hold — but it silently broke the other direction: a
 * process trying to DROP a privilege (ordinary defensive hardening)
 * was told it succeeded while keeping the capability. Mirrors the i386
 * companion in `userland/libs/advapi32_32/advapi32_32_sec.c`, which is
 * the reference for the shape.
 * ------------------------------------------------------------------ */
struct adv_privilege
{
    const char* name;
    unsigned luid_low;
};

static const struct adv_privilege k_adv_privileges[] = {
    {"SeSecurityPrivilege", 8},
    {"SeTakeOwnershipPrivilege", 9},
    {"SeLoadDriverPrivilege", 10},
    {"SeSystemtimePrivilege", 12},
    {"SeIncreaseBasePriorityPrivilege", 14},
    {"SeBackupPrivilege", 17},
    {"SeRestorePrivilege", 18},
    {"SeShutdownPrivilege", 19},
    {"SeDebugPrivilege", 20},
    {"SeChangeNotifyPrivilege", 23},
    {"SeUndockPrivilege", 25},
    {"SeImpersonatePrivilege", 29},
    {"SeCreateGlobalPrivilege", 30},
    {"SeTimeZonePrivilege", 34},
};

static int adv_priv_streq(const char* a, const char* b)
{
    if (a == (const char*)0 || b == (const char*)0)
        return 0;
    while (*a != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == *b;
}

static BOOL adv_lookup_priv(const char* name, long long* luid)
{
    if (luid == (long long*)0 || name == (const char*)0)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    for (unsigned i = 0; i < sizeof(k_adv_privileges) / sizeof(k_adv_privileges[0]); ++i)
    {
        if (adv_priv_streq(name, k_adv_privileges[i].name))
        {
            *luid = (long long)k_adv_privileges[i].luid_low;
            return 1;
        }
    }
    /* Windows fails an unknown privilege name rather than inventing a
     * LUID; a caller that then passes the uninitialised LUID to
     * AdjustTokenPrivileges would otherwise adjust something it never
     * named. */
    adv_set_last_error(ERROR_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL AdjustTokenPrivileges(HANDLE token, BOOL disable_all, void* new_state, DWORD buf_len,
                                                 void* prev_state, DWORD* ret_len)
{
    (void)token; /* SYS_TOKEN_ADJUST acts on the calling process. */
    const unsigned long long prev_cap = prev_state ? (unsigned long long)buf_len : 0ULL;
    const unsigned long long new_ptr = disable_all ? 0ULL : (unsigned long long)(UINT_PTR)new_state;
    unsigned long long new_len = 0ULL;
    if (!disable_all && new_state)
    {
        const uint32_t cnt = duet_sec_rd32((const uint8_t*)new_state);
        if (cnt > 64u)
        {
            adv_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        new_len = 4ULL + (unsigned long long)cnt * 12ULL;
    }
    long long rv;
    register long long r10_prev_state __asm__("r10") = (long long)(UINT_PTR)prev_state;
    register long long r8_prev_cap __asm__("r8") = (long long)prev_cap;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)169), /* SYS_TOKEN_ADJUST */
                       "D"((long long)(disable_all ? 1 : 0)), "S"((long long)new_ptr), "d"((long long)new_len),
                       "r"(r10_prev_state), "r"(r8_prev_cap)
                     : "memory");
    /* What PreviousState holds or would need: its header and one entry per
     * privilege (the kernel reports its four mapped ones for disable-all). */
    const DWORD prev_need = disable_all ? 52u : (DWORD)new_len;
    if (ret_len != (DWORD*)0)
        *ret_len = (prev_state && (rv == 0 || rv == 1 || rv == -2)) ? prev_need : 0u;
    if (rv == -2)
    {
        /* PreviousState too small: the kernel changed nothing. */
        adv_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    if (rv < 0)
    {
        adv_set_last_error(ERROR_NOT_SUPPORTED);
        return 0;
    }
    duet_sec_token_mirror_adjust(adv_get_token_state(), disable_all, new_state, (uint32_t)new_len);
    if (rv == 1)
        adv_set_last_error(1300UL /* ERROR_NOT_ALL_ASSIGNED */);
    return 1;
}

__declspec(dllexport) BOOL LookupPrivilegeValueA(const char* system, const char* name, long long* luid)
{
    (void)system;
    return adv_lookup_priv(name, luid);
}

__declspec(dllexport) BOOL LookupPrivilegeValueW(const wchar_t16* system, const wchar_t16* name, long long* luid)
{
    (void)system;
    /* Privilege names are ASCII by definition, so a narrow copy of the
     * low byte is lossless for every legal input. */
    char narrow[64];
    unsigned i = 0;
    if (name == (const wchar_t16*)0)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    for (; i < sizeof(narrow) - 1 && name[i] != 0; ++i)
        narrow[i] = (char)(name[i] & 0x7F);
    narrow[i] = '\0';
    return adv_lookup_priv(narrow, luid);
}

__declspec(dllexport) BOOL GetUserNameA(char* buffer, DWORD* cb)
{
    static const char name[] = "user";
    DWORD want = sizeof(name);
    if (cb == (DWORD*)0)
        return 0;
    if (buffer == (char*)0 || *cb < want)
    {
        *cb = want;
        return 0;
    }
    for (DWORD i = 0; i < want; ++i)
        buffer[i] = name[i];
    *cb = want;
    return 1;
}

__declspec(dllexport) BOOL GetUserNameW(wchar_t16* buffer, DWORD* cb)
{
    static const char name[] = "user";
    DWORD want = sizeof(name);
    if (cb == (DWORD*)0)
        return 0;
    if (buffer == (wchar_t16*)0 || *cb < want)
    {
        *cb = want;
        return 0;
    }
    for (DWORD i = 0; i < want; ++i)
        buffer[i] = (wchar_t16)(unsigned char)name[i];
    *cb = want;
    return 1;
}

/* The kernel caps one SYS_RANDOM_BYTES call at 1 MiB (kRandomBytesMax). */
#define ADV_RANDOM_CHUNK_MAX (1ULL << 20)

/* Fill buf from the kernel CSPRNG, chunked to the per-call cap. Returns 1
 * only when every byte came from the kernel; any short or negative count
 * fails the whole call. There is deliberately no fallback generator. */
static BOOL adv_csprng_fill(void* buf, DWORD len)
{
    unsigned char* p = (unsigned char*)buf;
    unsigned long long done = 0;
    while (done < (unsigned long long)len)
    {
        const unsigned long long room = (unsigned long long)len - done;
        const unsigned long long chunk = room < ADV_RANDOM_CHUNK_MAX ? room : ADV_RANDOM_CHUNK_MAX;
        const long long got = adv_random_bytes(p + done, chunk);
        if (got < 0 || (unsigned long long)got != chunk)
            return 0;
        done += chunk;
    }
    return 1;
}

/* SystemFunction036 (RtlGenRandom). ucrtbase rand_s and vcruntime take
 * keys and nonces from here, so it must be cryptographically strong: it
 * draws from the kernel CSPRNG (SYS_RANDOM_BYTES) and returns FALSE when
 * the kernel cannot fill the whole buffer. */
__declspec(dllexport) BOOL SystemFunction036(void* buf, DWORD len)
{
    if (len == 0)
        return 1;
    if (!buf)
        return 0;
    return adv_csprng_fill(buf, len);
}

/* SID helpers backed by shared duet_security_acl.h engine. */
__declspec(dllexport) BOOL IsValidSid(void* sid)
{
    return duet_sec_sid_is_valid(sid);
}

__declspec(dllexport) BOOL EqualSid(void* a, void* b)
{
    return duet_sec_sid_equal(a, b);
}

__declspec(dllexport) DWORD GetLengthSid(void* sid)
{
    if (sid == (void*)0)
        return 8;
    return duet_sec_sid_length(sid);
}

/* GetSidLengthRequired — caller-asked size for AllocateAndInitializeSid. */
__declspec(dllexport) DWORD GetSidLengthRequired(unsigned char sub_count)
{
    return (DWORD)(8u + 4u * (unsigned)sub_count);
}

__declspec(dllexport) void* GetSidIdentifierAuthority(void* sid)
{
    if (sid == (void*)0)
        return (void*)0;
    return (void*)((unsigned char*)sid + 2);
}

__declspec(dllexport) unsigned char* GetSidSubAuthorityCount(void* sid)
{
    if (sid == (void*)0)
        return (unsigned char*)0;
    return (unsigned char*)sid + 1;
}

__declspec(dllexport) DWORD* GetSidSubAuthority(void* sid, DWORD n)
{
    if (sid == (void*)0)
        return (DWORD*)0;
    return (DWORD*)((unsigned char*)sid + 8 + 4 * n);
}

__declspec(dllexport) BOOL CopySid(DWORD dst_len, void* dst, void* src)
{
    if (!duet_sec_sid_copy(dst_len, dst, src))
    {
        adv_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) void* FreeSid(void* sid)
{
    adv_heap_free(sid);
    return (void*)0; /* Win32 contract: returns NULL on success. */
}

__declspec(dllexport) BOOL InitializeSid(void* sid, void* auth, unsigned char sub_count)
{
    if (!sid || sub_count > 15)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    unsigned char* b = (unsigned char*)sid;
    b[0] = 1;
    b[1] = sub_count;
    for (int i = 0; i < 6; ++i)
        b[2 + i] = auth ? ((const unsigned char*)auth)[i] : 0;
    return 1;
}

__declspec(dllexport) BOOL AllocateAndInitializeSid(void* auth, unsigned char sub_count, DWORD sa0, DWORD sa1,
                                                    DWORD sa2, DWORD sa3, DWORD sa4, DWORD sa5, DWORD sa6, DWORD sa7,
                                                    void** sid)
{
    if (sid == (void**)0)
        return 0;
    *sid = (void*)0;
    if (sub_count > 15)
        return 0;
    const DWORD bytes = (DWORD)(8u + 4u * (unsigned)sub_count);
    unsigned char* b = (unsigned char*)adv_heap_alloc(bytes);
    if (!b)
        return 0;
    (void)InitializeSid(b, auth, sub_count);
    const DWORD subs[8] = {sa0, sa1, sa2, sa3, sa4, sa5, sa6, sa7};
    for (unsigned ci = 0; ci < (unsigned)sub_count && ci < 8; ++ci)
        duet_sec_wr32(b + 8u + ci * 4u, subs[ci]);
    for (unsigned ci = 8; ci < (unsigned)sub_count; ++ci)
        duet_sec_wr32(b + 8u + ci * 4u, 0u);
    *sid = (void*)b;
    return 1;
}

__declspec(dllexport) BOOL ConvertStringSidToSidA(const char* str, void** sid)
{
    if (!str || !sid)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *sid = (void*)0;
    uint8_t tmp[DUET_SID_MAX_BYTES];
    uint32_t slen = 0;
    if (!duet_sec_parse_sid_a(str, tmp, &slen))
    {
        adv_set_last_error(DUET_ERR_INVALID_SID);
        return 0;
    }
    void* mem = adv_heap_alloc(slen);
    if (!mem)
    {
        adv_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    duet_sec_copy(mem, tmp, slen);
    *sid = mem;
    return 1;
}

__declspec(dllexport) BOOL ConvertStringSidToSidW(const wchar_t16* str, void** sid)
{
    if (!str || !sid)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    char abuf[192];
    duet_sec_w_to_a(str, abuf, (uint32_t)sizeof(abuf));
    return ConvertStringSidToSidA(abuf, sid);
}

__declspec(dllexport) BOOL ConvertSidToStringSidA(void* sid, char** str)
{
    if (!str)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *str = (char*)0;
    char tmp[192];
    if (!duet_sec_format_sid_a(sid, tmp, (uint32_t)sizeof(tmp), 0))
    {
        adv_set_last_error(DUET_ERR_INVALID_SID);
        return 0;
    }
    const uint32_t n = duet_sec_strlen_a(tmp) + 1u;
    char* out = (char*)adv_heap_alloc(n);
    if (!out)
    {
        adv_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    duet_sec_copy(out, tmp, n);
    *str = out;
    return 1;
}

__declspec(dllexport) BOOL ConvertSidToStringSidW(void* sid, wchar_t16** str)
{
    if (!str)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *str = (wchar_t16*)0;
    char tmp[192];
    if (!duet_sec_format_sid_a(sid, tmp, (uint32_t)sizeof(tmp), 0))
    {
        adv_set_last_error(DUET_ERR_INVALID_SID);
        return 0;
    }
    const uint32_t n = duet_sec_strlen_a(tmp) + 1u;
    wchar_t16* out = (wchar_t16*)adv_heap_alloc((size_t)n * sizeof(wchar_t16));
    if (!out)
    {
        adv_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    for (uint32_t i = 0; i < n; ++i)
        out[i] = (wchar_t16)(unsigned char)tmp[i];
    *str = out;
    return 1;
}

/* Defined with the well-known SID table at the end of this file. */
static void sid_emit(unsigned char* buf, unsigned char authority, unsigned char count, const DWORD* subs);

static const DWORD k_local_user_subs[5] = {21, 1, 1, 1, 1000}; /* S-1-5-21-1-1-1-1000 */
#define DUETOS_LOCAL_USER_SID_BYTES (8u + 4u * 5u)
static const char k_local_domain[] = "DUETOS";
static const char k_local_user[] = "user";

__declspec(dllexport) BOOL GetTokenInformation(HANDLE token, DWORD info_class, void* info, DWORD info_len, DWORD* used)
{
    (void)token;
    uint32_t ret_len = 0;
    uint32_t err = 0;
    const int ok = duet_sec_get_token_info(adv_get_token_state(), info_class, info, info_len, &ret_len, &err);
    if (used != (DWORD*)0)
        *used = ret_len;
    if (!ok)
        adv_set_last_error(err);
    return ok;
}

/* SetTokenInformation: enforces kernel-owned authority boundaries.
 * SessionId is queryable; privilege/elevation/integrity mutations cannot
 * escalate beyond the kernel CapSet and are refused with ERROR_ACCESS_DENIED. */
__declspec(dllexport) BOOL SetTokenInformation(HANDLE token, DWORD info_class, void* info, DWORD info_len)
{
    (void)token;
    if (!info)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (info_class == DUET_TOKEN_SESSION_ID && info_len >= 4u)
    {
        adv_get_token_state()->session_id = duet_sec_rd32((const uint8_t*)info);
        return 1;
    }
    adv_set_last_error(ERROR_ACCESS_DENIED);
    return 0;
}

__declspec(dllexport) BOOL CheckTokenMembership(HANDLE token, void* sid, BOOL* is_member)
{
    (void)token;
    int member = 0;
    if (!duet_sec_check_token_membership(adv_get_token_state(), sid, &member))
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *is_member = member ? 1 : 0;
    return 1;
}

__declspec(dllexport) BOOL DuplicateToken(HANDLE token, DWORD level, HANDLE* dup)
{
    (void)token;
    (void)level;
    if (dup)
        *dup = (HANDLE)0;
    return 0;
}

__declspec(dllexport) BOOL DuplicateTokenEx(HANDLE token, DWORD access, void* sa, DWORD level, DWORD type, HANDLE* dup)
{
    (void)token;
    (void)access;
    (void)sa;
    (void)level;
    (void)type;
    if (dup)
        *dup = (HANDLE)0;
    return 0;
}

__declspec(dllexport) BOOL ImpersonateLoggedOnUser(HANDLE token)
{
    (void)token;
    return 1;
}

__declspec(dllexport) BOOL RevertToSelf(void)
{
    return 1;
}

/* ImpersonateSelf — no impersonation tier in v0 (every thread runs
 * as the single owning process's SID). The Win32 contract is
 * "succeed iff the thread can adjust its security context"; with
 * one effective user, the answer is always yes. Tools that probe
 * for impersonation as an anti-cheat / privilege gate (the
 * cap_smoke probe) just need TRUE-on-success. */
__declspec(dllexport) BOOL ImpersonateSelf(int impersonation_level)
{
    (void)impersonation_level;
    return 1;
}

/* OpenThreadToken / OpenProcessToken — return a sentinel token
 * handle that DuplicateToken / RevertToSelf can no-op against.
 * Already covered above via the existing token path; this entry
 * exists so the symbol is exported for callers that import only
 * ImpersonateSelf and not the wider token surface. */

/* Event log: register / report / deregister. v0 doesn't write
 * an event log; ReportEvent is silently dropped, register returns
 * a sentinel handle. */
__declspec(dllexport) HANDLE RegisterEventSourceA(const char* server, const char* name)
{
    (void)server;
    (void)name;
    return (HANDLE)(long long)0xE7E7E7E7;
}
__declspec(dllexport) HANDLE RegisterEventSourceW(const wchar_t16* server, const wchar_t16* name)
{
    (void)server;
    (void)name;
    return (HANDLE)(long long)0xE7E7E7E7;
}
__declspec(dllexport) BOOL DeregisterEventSource(HANDLE h)
{
    (void)h;
    return 1;
}
__declspec(dllexport) BOOL ReportEventA(HANDLE h, unsigned short type, unsigned short cat, DWORD eid, void* sid,
                                        unsigned short num_strings, DWORD data_size, const char** strings, void* data)
{
    (void)h;
    (void)type;
    (void)cat;
    (void)eid;
    (void)sid;
    (void)num_strings;
    (void)data_size;
    (void)strings;
    (void)data;
    return 1;
}
__declspec(dllexport) BOOL ReportEventW(HANDLE h, unsigned short type, unsigned short cat, DWORD eid, void* sid,
                                        unsigned short num_strings, DWORD data_size, const wchar_t16** strings,
                                        void* data)
{
    (void)h;
    (void)type;
    (void)cat;
    (void)eid;
    (void)sid;
    (void)num_strings;
    (void)data_size;
    (void)strings;
    (void)data;
    return 1;
}

/* Service-control dispatcher: a service binary's main calls
 * StartServiceCtrlDispatcher and blocks until the SCM tells it
 * to stop. v0 has no SCM, so we can't block on a real thing —
 * return FALSE so the binary's startup falls through to the
 * "console mode" path that most services keep around for debug. */
__declspec(dllexport) BOOL StartServiceCtrlDispatcherA(const void* table)
{
    (void)table;
    return 0;
}
__declspec(dllexport) BOOL StartServiceCtrlDispatcherW(const void* table)
{
    (void)table;
    return 0;
}

__declspec(dllexport) HANDLE OpenSCManagerA(const char* mach, const char* db, DWORD access)
{
    (void)mach;
    (void)db;
    (void)access;
    return (HANDLE)0;
}
__declspec(dllexport) HANDLE OpenSCManagerW(const wchar_t16* mach, const wchar_t16* db, DWORD access)
{
    (void)mach;
    (void)db;
    (void)access;
    return (HANDLE)(unsigned long long)0xCFE00001ULL; /* sentinel SCM handle */
}
__declspec(dllexport) BOOL CloseServiceHandle(HANDLE h)
{
    (void)h;
    return 1;
}

/* Security descriptor + ACL backed by shared duet_security_acl.h engine. */
typedef DuetSecurityDescriptorAbs DUETOS_SECURITY_DESCRIPTOR;
typedef DuetAclHeader DUETOS_ACL;

__declspec(dllexport) BOOL InitializeSecurityDescriptor(DUETOS_SECURITY_DESCRIPTOR* sd, DWORD revision)
{
    if (!duet_sec_sd_init(sd, revision))
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL IsValidSecurityDescriptor(const DUETOS_SECURITY_DESCRIPTOR* sd)
{
    return duet_sec_sd_is_valid(sd);
}

__declspec(dllexport) BOOL InitializeAcl(DUETOS_ACL* acl, DWORD acl_size, DWORD revision)
{
    if (!duet_sec_acl_init(acl, acl_size, revision))
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL IsValidAcl(const DUETOS_ACL* acl)
{
    return duet_sec_acl_is_valid(acl);
}

__declspec(dllexport) BOOL AddAccessAllowedAce(DUETOS_ACL* acl, DWORD revision, DWORD access_mask, void* sid)
{
    uint32_t err = 0;
    if (!duet_sec_acl_add_ace(acl, revision, DUET_ACCESS_ALLOWED_ACE_TYPE, 0u, access_mask, sid, &err))
    {
        adv_set_last_error(err);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL AddAccessAllowedAceEx(DUETOS_ACL* acl, DWORD revision, DWORD flags, DWORD access_mask,
                                                 void* sid)
{
    uint32_t err = 0;
    if (!duet_sec_acl_add_ace(acl, revision, DUET_ACCESS_ALLOWED_ACE_TYPE, (uint8_t)flags, access_mask, sid, &err))
    {
        adv_set_last_error(err);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL AddAccessDeniedAce(DUETOS_ACL* acl, DWORD revision, DWORD access_mask, void* sid)
{
    uint32_t err = 0;
    if (!duet_sec_acl_add_ace(acl, revision, DUET_ACCESS_DENIED_ACE_TYPE, 0u, access_mask, sid, &err))
    {
        adv_set_last_error(err);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL AddAccessDeniedAceEx(DUETOS_ACL* acl, DWORD revision, DWORD flags, DWORD access_mask,
                                                void* sid)
{
    uint32_t err = 0;
    if (!duet_sec_acl_add_ace(acl, revision, DUET_ACCESS_DENIED_ACE_TYPE, (uint8_t)flags, access_mask, sid, &err))
    {
        adv_set_last_error(err);
        return 0;
    }
    return 1;
}

/* CryptAcquireContextA/W — sentinel CSP handle. Needed by callers
 * that fall through to the legacy CryptoAPI before BCrypt. */
__declspec(dllexport) BOOL CryptAcquireContextA_real(unsigned long long* h, const char* ct, const char* prov,
                                                     DWORD type, DWORD flags)
{
    (void)ct;
    (void)prov;
    (void)type;
    (void)flags;
    if (h)
        *h = 0xC597001ULL;
    return 1;
}

typedef unsigned short adv_wchar_t16;
__declspec(dllexport) BOOL CryptAcquireContextW(unsigned long long* h, const adv_wchar_t16* ct,
                                                const adv_wchar_t16* prov, DWORD type, DWORD flags)
{
    (void)ct;
    (void)prov;
    (void)type;
    (void)flags;
    if (h)
        *h = 0xC597001ULL;
    return 1;
}

/* The verify-context CSP is one shared constant handle with no per-acquire
 * state, so release only validates its arguments.
 * A foreign handle reports ERROR_INVALID_HANDLE, matching CryptCreateHash;
 * the Win32 docs also list NTE_BAD_UID for an invalid hProv, the alternative
 * if a caller is found that tests for it. */
__declspec(dllexport) BOOL CryptReleaseContext_real(unsigned long long h, DWORD flags)
{
    if (h != DUET_CAPI_PROV_HANDLE)
    {
        adv_set_last_error(DUET_CAPI_ERROR_INVALID_HANDLE);
        return 0;
    }
    if (flags != 0)
    {
        adv_set_last_error(DUET_CAPI_NTE_BAD_FLAGS);
        return 0;
    }
    // GAP: no per-acquire reference count; the handle stays usable after release - revisit with key containers.
    return 1;
}

/* CryptGenRandom: kernel CSPRNG via SystemFunction036. On failure the
 * buffer contents are unspecified and the last error is NTE_FAIL. */
#define ADV_NTE_FAIL 0x80090020UL
__declspec(dllexport) BOOL CryptGenRandom(unsigned long long h, DWORD len, unsigned char* buf)
{
    (void)h;
    if (len != 0 && !buf)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!SystemFunction036(buf, len))
    {
        adv_set_last_error((DWORD)ADV_NTE_FAIL);
        return 0;
    }
    return 1;
}

/* ==================================================================
 * Security descriptors, ACLs and account lookup
 *
 * READ THIS BEFORE EXTENDING THE BLOCK.
 *
 * Nothing below is an access-control decision, and none of it may
 * ever become one. DuetOS authority is kernel-owned: a process's
 * rights are its durable capabilities plus unexpired broker
 * leases, masked by a monotonic grant ceiling, and every gate
 * consumes that snapshot inside the kernel. A SECURITY_DESCRIPTOR
 * built here is inert caller-owned memory — the kernel never reads
 * it, so a PE cannot widen its own authority by writing a
 * permissive DACL, and cannot narrow anyone else's by writing a
 * restrictive one. That is why the permissive fallbacks below are
 * safe: they are display and round-trip data, not a policy.
 *
 * The corollary is the rule: if a future slice makes the kernel
 * consult one of these structures, these functions stop being
 * facades and the parsing has to become real first.
 * ================================================================== */

__declspec(dllexport) BOOL SetSecurityDescriptorDacl(DUETOS_SECURITY_DESCRIPTOR* sd, BOOL dacl_present, void* dacl,
                                                     BOOL dacl_defaulted)
{
    if (!duet_sec_sd_set_dacl(sd, dacl_present, dacl, dacl_defaulted))
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL GetSecurityDescriptorDacl(DUETOS_SECURITY_DESCRIPTOR* sd, BOOL* dacl_present, void** dacl,
                                                     BOOL* dacl_defaulted)
{
    if (!duet_sec_sd_get_dacl(sd, dacl_present, dacl, dacl_defaulted))
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL SetSecurityDescriptorOwner(DUETOS_SECURITY_DESCRIPTOR* sd, void* owner, BOOL owner_defaulted)
{
    if (!duet_sec_sd_set_owner(sd, owner, owner_defaulted))
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL GetSecurityDescriptorOwner(const void* sd, void** owner, BOOL* owner_defaulted)
{
    if (!duet_sec_sd_get_owner(sd, owner, owner_defaulted))
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL SetSecurityDescriptorGroup(DUETOS_SECURITY_DESCRIPTOR* sd, void* group, BOOL group_defaulted)
{
    if (!duet_sec_sd_set_group(sd, group, group_defaulted))
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL GetSecurityDescriptorGroup(const void* sd, void** group, BOOL* group_defaulted)
{
    if (!duet_sec_sd_get_group(sd, group, group_defaulted))
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL MakeSelfRelativeSD(const void* abs_sd, void* rel_sd, DWORD* buf_len)
{
    uint32_t err = 0;
    if (!duet_sec_make_self_relative_sd(abs_sd, rel_sd, buf_len, &err))
    {
        adv_set_last_error(err);
        return 0;
    }
    return 1;
}

__declspec(dllexport) void MapGenericMask(DWORD* access_mask, const DuetGenericMapping* gm)
{
    duet_sec_map_generic_mask(access_mask, gm);
}

__declspec(dllexport) BOOL AccessCheck(const void* sd, HANDLE client_token, DWORD desired_access,
                                       const DuetGenericMapping* gm, void* priv_set, DWORD* priv_set_len,
                                       DWORD* granted_access, BOOL* access_status)
{
    (void)client_token;
    if (priv_set && priv_set_len && *priv_set_len >= 8u)
    {
        duet_sec_wr32((uint8_t*)priv_set, 0u);
        duet_sec_wr32((uint8_t*)priv_set + 4u, 0u);
        *priv_set_len = 8u;
    }
    uint32_t err = 0;
    int status = 0;
    if (!duet_sec_access_check(sd, adv_get_token_state(), desired_access, gm, granted_access, &status, &err))
    {
        adv_set_last_error(err);
        return 0;
    }
    *access_status = status ? 1 : 0;
    if (!status)
        adv_set_last_error(err);
    return 1;
}

__declspec(dllexport) BOOL GetAce(DUETOS_ACL* acl, DWORD ace_index, void** ace)
{
    if (!duet_sec_acl_get_ace(acl, ace_index, ace))
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------
 * Well-known SIDs
 *
 * A well-known SID is a constant defined by the Win32 spec, not a
 * fact about the machine, so this table is a real implementation:
 * the bytes it emits are byte-for-byte the SIDs Windows emits. The
 * WELL_KNOWN_SID_TYPE ordinals are the winnt.h enumeration values.
 *
 * IdentifierAuthority is 6 bytes big-endian; every entry here uses
 * a single-byte value, so only the last byte is non-zero.
 * ------------------------------------------------------------------ */
typedef struct
{
    unsigned short type;     /* WELL_KNOWN_SID_TYPE ordinal */
    unsigned char authority; /* low byte of IdentifierAuthority */
    unsigned char sub_count; /* 0..2 for the entries we carry */
    DWORD subs[2];
    const char* account; /* canonical account name */
    const char* alias;   /* optional alternate Win32/SCM alias (NULL if none) */
    const char* domain;  /* canonical domain name */
    DWORD use;           /* SID_NAME_USE */
} DUETOS_WELL_KNOWN_SID;

#define SidTypeUser 1UL
#define SidTypeGroup 2UL
#define SidTypeDomain 3UL
#define SidTypeAlias 4UL
#define SidTypeWellKnownGroup 5UL
#define SidTypeLabel 10UL

static const DUETOS_WELL_KNOWN_SID k_well_known_sids[] = {
    {0, 0, 1, {0, 0}, "NULL SID", (const char*)0, "", SidTypeWellKnownGroup},                     /* S-1-0-0 */
    {1, 1, 1, {0, 0}, "Everyone", "World", "", SidTypeWellKnownGroup},                            /* S-1-1-0 */
    {2, 2, 1, {0, 0}, "LOCAL", (const char*)0, "", SidTypeWellKnownGroup},                        /* S-1-2-0 */
    {3, 3, 1, {0, 0}, "CREATOR OWNER", (const char*)0, "", SidTypeWellKnownGroup},                /* S-1-3-0 */
    {4, 3, 1, {1, 0}, "CREATOR GROUP", (const char*)0, "", SidTypeWellKnownGroup},                /* S-1-3-1 */
    {7, 5, 0, {0, 0}, "NT AUTHORITY", (const char*)0, "", SidTypeDomain},                         /* S-1-5   */
    {9, 5, 1, {2, 0}, "NETWORK", (const char*)0, "NT AUTHORITY", SidTypeWellKnownGroup},          /* S-1-5-2 */
    {10, 5, 1, {3, 0}, "BATCH", (const char*)0, "NT AUTHORITY", SidTypeWellKnownGroup},           /* S-1-5-3 */
    {11, 5, 1, {4, 0}, "INTERACTIVE", (const char*)0, "NT AUTHORITY", SidTypeWellKnownGroup},     /* S-1-5-4 */
    {12, 5, 1, {6, 0}, "SERVICE", (const char*)0, "NT AUTHORITY", SidTypeWellKnownGroup},         /* S-1-5-6 */
    {13, 5, 1, {7, 0}, "ANONYMOUS LOGON", (const char*)0, "NT AUTHORITY", SidTypeWellKnownGroup}, /* S-1-5-7 */
    {16, 5, 1, {10, 0}, "SELF", (const char*)0, "NT AUTHORITY", SidTypeWellKnownGroup},           /* S-1-5-10 */
    {17,
     5,
     1,
     {11, 0},
     "Authenticated Users",
     "AuthenticatedUsers",
     "NT AUTHORITY",
     SidTypeWellKnownGroup},                                                                         /* S-1-5-11 */
    {18, 5, 1, {12, 0}, "RESTRICTED", (const char*)0, "NT AUTHORITY", SidTypeWellKnownGroup},        /* S-1-5-12 */
    {22, 5, 1, {18, 0}, "SYSTEM", "LocalSystem", "NT AUTHORITY", SidTypeWellKnownGroup},             /* S-1-5-18 */
    {23, 5, 1, {19, 0}, "LOCAL SERVICE", "LocalService", "NT AUTHORITY", SidTypeWellKnownGroup},     /* S-1-5-19 */
    {24, 5, 1, {20, 0}, "NETWORK SERVICE", "NetworkService", "NT AUTHORITY", SidTypeWellKnownGroup}, /* S-1-5-20 */
    {26, 5, 2, {32, 544}, "Administrators", (const char*)0, "BUILTIN", SidTypeAlias},                /* S-1-5-32-544 */
    {27, 5, 2, {32, 545}, "Users", (const char*)0, "BUILTIN", SidTypeAlias},                         /* S-1-5-32-545 */
    {28, 5, 2, {32, 546}, "Guests", (const char*)0, "BUILTIN", SidTypeAlias},                        /* S-1-5-32-546 */
    {29, 5, 2, {32, 547}, "Power Users", "PowerUsers", "BUILTIN", SidTypeAlias},                     /* S-1-5-32-547 */
    {33, 5, 2, {32, 551}, "Backup Operators", "BackupOperators", "BUILTIN", SidTypeAlias},           /* S-1-5-32-551 */
    {36, 5, 2, {32, 555}, "Remote Desktop Users", "RemoteDesktopUsers", "BUILTIN", SidTypeAlias},    /* S-1-5-32-555 */
    {66, 16, 1, {4096, 0}, "Low Mandatory Level", (const char*)0, "Mandatory Label", SidTypeLabel},  /* S-1-16-4096 */
    {67, 16, 1, {8192, 0}, "Medium Mandatory Level", (const char*)0, "Mandatory Label", SidTypeLabel}, /* S-1-16-8192 */
    {68, 16, 1, {12288, 0}, "High Mandatory Level", (const char*)0, "Mandatory Label", SidTypeLabel}, /* S-1-16-12288 */
    {69,
     16,
     1,
     {16384, 0},
     "System Mandatory Level",
     (const char*)0,
     "Mandatory Label",
     SidTypeLabel}, /* S-1-16-16384 */
};

#define DUETOS_WELL_KNOWN_SID_COUNT ((DWORD)(sizeof(k_well_known_sids) / sizeof(k_well_known_sids[0])))

typedef struct
{
    unsigned short type; /* domain-relative WELL_KNOWN_SID_TYPE */
    DWORD rid;
    const char* account;
    DWORD use;
} DUETOS_DOMAIN_REL_SID;

static const DWORD k_local_domain_subs[4] = {21, 1, 1, 1}; /* S-1-5-21-1-1-1 */

static const DUETOS_DOMAIN_REL_SID k_domain_rel_sids[] = {
    {38, 500u, "Administrator", SidTypeUser},  /* WinAccountAdministratorSid */
    {39, 501u, "Guest", SidTypeUser},          /* WinAccountGuestSid */
    {41, 512u, "Domain Admins", SidTypeGroup}, /* WinAccountDomainAdminsSid */
    {45, 513u, "Domain Users", SidTypeGroup},  /* WinAccountDomainUsersSid */
    {46, 514u, "Domain Guests", SidTypeGroup}, /* WinAccountDomainGuestsSid */
};

#define DUETOS_DOMAIN_REL_SID_COUNT ((DWORD)(sizeof(k_domain_rel_sids) / sizeof(k_domain_rel_sids[0])))

/* Write a SID with the given authority + sub-authorities into
 * `buf`, which must have room for 8 + 4*count bytes. */
static void sid_emit(unsigned char* buf, unsigned char authority, unsigned char count, const DWORD* subs)
{
    buf[0] = 1; /* SID_REVISION */
    buf[1] = count;
    buf[2] = 0;
    buf[3] = 0;
    buf[4] = 0;
    buf[5] = 0;
    buf[6] = 0;
    buf[7] = authority; /* 6-byte big-endian authority, low byte last */
    for (unsigned char i = 0; i < count; ++i)
    {
        buf[8 + i * 4 + 0] = (unsigned char)((subs[i] >> 0) & 0xFF);
        buf[8 + i * 4 + 1] = (unsigned char)((subs[i] >> 8) & 0xFF);
        buf[8 + i * 4 + 2] = (unsigned char)((subs[i] >> 16) & 0xFF);
        buf[8 + i * 4 + 3] = (unsigned char)((subs[i] >> 24) & 0xFF);
    }
}

static int sid_bytes_equal(const unsigned char* a, const unsigned char* b, DWORD n)
{
    for (DWORD i = 0; i < n; ++i)
    {
        if (a[i] != b[i])
        {
            return 0;
        }
    }
    return 1;
}

/* CreateWellKnownSid — emit machine-independent well-known SIDs and
 * domain-relative SIDs (appending the standard RID onto pDomainSid when
 * supplied, or onto the local DUETOS machine domain S-1-5-21-1-1-1). */
__declspec(dllexport) BOOL CreateWellKnownSid(DWORD WellKnownSidType, void* pDomainSid, void* pSid, DWORD* cbSid)
{
    if (cbSid == (DWORD*)0)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    for (DWORD i = 0; i < DUETOS_WELL_KNOWN_SID_COUNT; ++i)
    {
        if (k_well_known_sids[i].type != (unsigned short)WellKnownSidType)
        {
            continue;
        }
        const DWORD need = 8u + 4u * (DWORD)k_well_known_sids[i].sub_count;
        const DWORD cap = *cbSid;
        *cbSid = need;
        if (pSid == (void*)0 || cap < need)
        {
            adv_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        sid_emit((unsigned char*)pSid, k_well_known_sids[i].authority, k_well_known_sids[i].sub_count,
                 k_well_known_sids[i].subs);
        return 1;
    }
    for (DWORD i = 0; i < DUETOS_DOMAIN_REL_SID_COUNT; ++i)
    {
        if (k_domain_rel_sids[i].type != (unsigned short)WellKnownSidType)
        {
            continue;
        }
        unsigned char dom_buf[DUET_SID_MAX_BYTES];
        const unsigned char* dom = dom_buf;
        unsigned char dom_subs = 4u;
        if (pDomainSid != (void*)0)
        {
            if (!duet_sec_sid_is_valid(pDomainSid))
            {
                adv_set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
            const unsigned char* raw = (const unsigned char*)pDomainSid;
            if (raw[1] >= 15u)
            {
                adv_set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
            dom = raw;
            dom_subs = raw[1];
        }
        else
        {
            sid_emit(dom_buf, 5u, 4u, k_local_domain_subs);
        }
        const DWORD need = 8u + 4u * ((DWORD)dom_subs + 1u);
        const DWORD cap = *cbSid;
        *cbSid = need;
        if (pSid == (void*)0 || cap < need)
        {
            adv_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        unsigned char* out = (unsigned char*)pSid;
        duet_sec_copy(out, dom, 8u + 4u * (DWORD)dom_subs);
        out[1] = (unsigned char)(dom_subs + 1u);
        duet_sec_wr32(out + 8u + 4u * (DWORD)dom_subs, k_domain_rel_sids[i].rid);
        return 1;
    }
    adv_set_last_error(ERROR_INVALID_PARAMETER);
    return 0;
}

/* Copy an ASCII literal into a caller's wide buffer using the
 * Win32 lookup convention: *cch is in/out, and a short buffer
 * fails with ERROR_INSUFFICIENT_BUFFER after reporting the size
 * needed INCLUDING the terminator. */
static BOOL lookup_emit_w(const char* src, wchar_t16* dst, DWORD* cch)
{
    DWORD len = 0;
    while (src[len] != 0)
    {
        ++len;
    }
    if (cch == (DWORD*)0)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const DWORD cap = *cch;
    *cch = len + 1;
    if (dst == (wchar_t16*)0 || cap < len + 1)
    {
        adv_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (DWORD i = 0; i < len; ++i)
    {
        dst[i] = (wchar_t16)(unsigned char)src[i];
    }
    dst[len] = 0;
    *cch = len;
    return 1;
}

static int lookup_span_matches(const wchar_t16* w, DWORD wlen, const char* a)
{
    if (a == (const char*)0)
    {
        return 0;
    }
    DWORD i = 0;
    for (; i < wlen && a[i] != 0; ++i)
    {
        wchar_t16 lw = w[i];
        char la = a[i];
        if (lw >= 'A' && lw <= 'Z')
        {
            lw = (wchar_t16)(lw + ('a' - 'A'));
        }
        if (la >= 'A' && la <= 'Z')
        {
            la = (char)(la + ('a' - 'A'));
        }
        if (lw != (wchar_t16)(unsigned char)la)
        {
            return 0;
        }
    }
    return i == wlen && a[i] == 0;
}

static int lookup_domain_compatible(const wchar_t16* dom, DWORD dom_len, const char* expected_domain)
{
    if (dom_len == 0u)
    {
        return 1;
    }
    if (dom_len == 1u && dom[0] == (wchar_t16)'.')
    {
        return 1;
    }
    if (expected_domain && expected_domain[0] != '\0' && lookup_span_matches(dom, dom_len, expected_domain))
    {
        return 1;
    }
    return 0;
}

/* LookupAccountSidW — SID to (account, domain, use) across the local
 * machine accounts (user + domain-relative built-ins) and the extended
 * well-known SID table; unknown SIDs return ERROR_NONE_MAPPED. */
__declspec(dllexport) BOOL LookupAccountSidW(const wchar_t16* lpSystemName, void* Sid, wchar_t16* Name, DWORD* cchName,
                                             wchar_t16* ReferencedDomainName, DWORD* cchReferencedDomainName,
                                             DWORD* peUse)
{
    (void)lpSystemName;
    if (Sid == (void*)0 || !IsValidSid(Sid))
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const unsigned char* s = (const unsigned char*)Sid;
    const DWORD sid_len = GetLengthSid(Sid);

    const char* account = (const char*)0;
    const char* domain = (const char*)0;
    DWORD use = SidTypeUser;

    /* Local machine accounts (S-1-5-21-1-1-1-<RID>). */
    unsigned char local[DUETOS_LOCAL_USER_SID_BYTES];
    sid_emit(local, 5, 5, k_local_user_subs);
    if (sid_len == sizeof(local) && sid_bytes_equal(s, local, sizeof(local)))
    {
        account = k_local_user;
        domain = k_local_domain;
        use = SidTypeUser;
    }
    else if (sid_len == sizeof(local) && sid_bytes_equal(s, local, 8u + 4u * 4u))
    {
        const DWORD rid = duet_sec_rd32(s + 8u + 4u * 4u);
        for (DWORD i = 0; i < DUETOS_DOMAIN_REL_SID_COUNT; ++i)
        {
            if (k_domain_rel_sids[i].rid == rid)
            {
                account = k_domain_rel_sids[i].account;
                domain = k_local_domain;
                use = k_domain_rel_sids[i].use;
                break;
            }
        }
    }

    if (account == (const char*)0)
    {
        unsigned char wk[8 + 4 * 2];
        for (DWORD i = 0; i < DUETOS_WELL_KNOWN_SID_COUNT; ++i)
        {
            const DWORD n = 8u + 4u * (DWORD)k_well_known_sids[i].sub_count;
            if (sid_len != n)
            {
                continue;
            }
            sid_emit(wk, k_well_known_sids[i].authority, k_well_known_sids[i].sub_count, k_well_known_sids[i].subs);
            if (!sid_bytes_equal(s, wk, n))
            {
                continue;
            }
            account = k_well_known_sids[i].account;
            domain = k_well_known_sids[i].domain;
            use = k_well_known_sids[i].use;
            break;
        }
    }

    if (account == (const char*)0)
    {
        adv_set_last_error(ERROR_NONE_MAPPED);
        return 0;
    }
    if (peUse != (DWORD*)0)
    {
        *peUse = use;
    }
    const BOOL name_ok = lookup_emit_w(account, Name, cchName);
    const BOOL domain_ok = lookup_emit_w(domain, ReferencedDomainName, cchReferencedDomainName);
    return (name_ok && domain_ok) ? 1 : 0;
}

/* LookupAccountNameW — inverse mapping supporting unqualified names,
 * canonical aliases (LocalSystem, AuthenticatedUsers, LocalService,
 * NetworkService, Administrators, Users, Everyone), and DOMAIN\Account
 * / .\Account forms. */
__declspec(dllexport) BOOL LookupAccountNameW(const wchar_t16* lpSystemName, const wchar_t16* lpAccountName, void* Sid,
                                              DWORD* cbSid, wchar_t16* ReferencedDomainName,
                                              DWORD* cchReferencedDomainName, DWORD* peUse)
{
    (void)lpSystemName;
    if (lpAccountName == (const wchar_t16*)0 || cbSid == (DWORD*)0)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }

    /* Split optional "DOMAIN\Account" prefix. */
    const wchar_t16* dom_part = (const wchar_t16*)0;
    DWORD dom_len = 0u;
    const wchar_t16* acct_part = lpAccountName;
    DWORD total_len = 0u;
    DWORD slash_idx = 0xFFFFFFFFu;
    while (lpAccountName[total_len] != 0u)
    {
        if (lpAccountName[total_len] == (wchar_t16)'\\' && slash_idx == 0xFFFFFFFFu)
        {
            slash_idx = total_len;
        }
        ++total_len;
    }
    DWORD acct_len = total_len;
    if (slash_idx != 0xFFFFFFFFu)
    {
        dom_part = lpAccountName;
        dom_len = slash_idx;
        acct_part = lpAccountName + slash_idx + 1u;
        acct_len = total_len - (slash_idx + 1u);
    }

    unsigned char authority = 0u;
    unsigned char count = 0u;
    DWORD subs_storage[5] = {0u, 0u, 0u, 0u, 0u};
    const char* domain = (const char*)0;
    DWORD use = SidTypeUser;
    int matched = 0;

    if (lookup_span_matches(acct_part, acct_len, k_local_user) &&
        lookup_domain_compatible(dom_part, dom_len, k_local_domain))
    {
        authority = 5u;
        count = 5u;
        for (DWORD k = 0u; k < 5u; ++k)
        {
            subs_storage[k] = k_local_user_subs[k];
        }
        domain = k_local_domain;
        use = SidTypeUser;
        matched = 1;
    }

    if (!matched)
    {
        for (DWORD i = 0; i < DUETOS_DOMAIN_REL_SID_COUNT; ++i)
        {
            if (lookup_span_matches(acct_part, acct_len, k_domain_rel_sids[i].account) &&
                lookup_domain_compatible(dom_part, dom_len, k_local_domain))
            {
                authority = 5u;
                count = 5u;
                for (DWORD k = 0u; k < 4u; ++k)
                {
                    subs_storage[k] = k_local_domain_subs[k];
                }
                subs_storage[4] = k_domain_rel_sids[i].rid;
                domain = k_local_domain;
                use = k_domain_rel_sids[i].use;
                matched = 1;
                break;
            }
        }
    }

    if (!matched)
    {
        for (DWORD i = 0; i < DUETOS_WELL_KNOWN_SID_COUNT; ++i)
        {
            const int name_hit = lookup_span_matches(acct_part, acct_len, k_well_known_sids[i].account) ||
                                 lookup_span_matches(acct_part, acct_len, k_well_known_sids[i].alias);
            if (!name_hit)
            {
                continue;
            }
            if (!lookup_domain_compatible(dom_part, dom_len, k_well_known_sids[i].domain))
            {
                continue;
            }
            authority = k_well_known_sids[i].authority;
            count = k_well_known_sids[i].sub_count;
            subs_storage[0] = k_well_known_sids[i].subs[0];
            subs_storage[1] = k_well_known_sids[i].subs[1];
            domain = k_well_known_sids[i].domain;
            use = k_well_known_sids[i].use;
            matched = 1;
            break;
        }
    }

    if (!matched)
    {
        adv_set_last_error(ERROR_NONE_MAPPED);
        return 0;
    }

    const DWORD need = 8u + 4u * (DWORD)count;
    const DWORD cap = *cbSid;
    *cbSid = need;
    if (Sid == (void*)0 || cap < need)
    {
        adv_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    sid_emit((unsigned char*)Sid, authority, count, subs_storage);
    if (peUse != (DWORD*)0)
    {
        *peUse = use;
    }
    return lookup_emit_w(domain, ReferencedDomainName, cchReferencedDomainName);
}

__declspec(dllexport) BOOL ConvertStringSecurityDescriptorToSecurityDescriptorA(const char* StringSecurityDescriptor,
                                                                                DWORD StringSDRevision,
                                                                                void** SecurityDescriptor,
                                                                                DWORD* SecurityDescriptorSize)
{
    uint32_t err = 0;
    const int ok = duet_sec_sddl_to_sd_a(StringSecurityDescriptor, StringSDRevision, SecurityDescriptor,
                                         SecurityDescriptorSize, &k_adv_sec_ops, &err);
    if (!ok)
        adv_set_last_error(err);
    return ok;
}

__declspec(dllexport) BOOL
ConvertStringSecurityDescriptorToSecurityDescriptorW(const wchar_t16* StringSecurityDescriptor, DWORD StringSDRevision,
                                                     void** SecurityDescriptor, DWORD* SecurityDescriptorSize)
{
    if (SecurityDescriptor != (void**)0)
        *SecurityDescriptor = (void*)0;
    if (SecurityDescriptorSize != (DWORD*)0)
        *SecurityDescriptorSize = 0u;
    if (!StringSecurityDescriptor || !SecurityDescriptor || StringSDRevision != 1u)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    uint32_t wlen = 0;
    while (StringSecurityDescriptor[wlen] != 0)
        ++wlen;
    char* abuf = (char*)adv_heap_alloc((size_t)wlen + 1u);
    if (!abuf)
    {
        adv_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    duet_sec_w_to_a(StringSecurityDescriptor, abuf, wlen + 1u);
    const BOOL ok = ConvertStringSecurityDescriptorToSecurityDescriptorA(abuf, StringSDRevision, SecurityDescriptor,
                                                                         SecurityDescriptorSize);
    adv_heap_free(abuf);
    return ok;
}

__declspec(dllexport) BOOL ConvertSecurityDescriptorToStringSecurityDescriptorA(const void* SecurityDescriptor,
                                                                                DWORD RequestedStringSDRevision,
                                                                                DWORD SecurityInformation,
                                                                                char** StringSecurityDescriptor,
                                                                                DWORD* StringSecurityDescriptorLen)
{
    uint32_t err = 0;
    const int ok = duet_sec_sd_to_sddl_a(SecurityDescriptor, RequestedStringSDRevision, SecurityInformation,
                                         StringSecurityDescriptor, StringSecurityDescriptorLen, &k_adv_sec_ops, &err);
    if (!ok)
        adv_set_last_error(err);
    return ok;
}

__declspec(dllexport) BOOL ConvertSecurityDescriptorToStringSecurityDescriptorW(const void* SecurityDescriptor,
                                                                                DWORD RequestedStringSDRevision,
                                                                                DWORD SecurityInformation,
                                                                                wchar_t16** StringSecurityDescriptor,
                                                                                DWORD* StringSecurityDescriptorLen)
{
    if (StringSecurityDescriptor)
        *StringSecurityDescriptor = (wchar_t16*)0;
    if (StringSecurityDescriptorLen)
        *StringSecurityDescriptorLen = 0u;
    if (!StringSecurityDescriptor)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    char* astr = (char*)0;
    uint32_t alen = 0u;
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorA(SecurityDescriptor, RequestedStringSDRevision,
                                                              SecurityInformation, &astr, &alen))
        return 0;
    wchar_t16* wstr = (wchar_t16*)adv_heap_alloc(((size_t)alen + 1u) * sizeof(wchar_t16));
    if (!wstr)
    {
        adv_heap_free(astr);
        adv_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    for (uint32_t i = 0; i <= alen; ++i)
        wstr[i] = (wchar_t16)(unsigned char)astr[i];
    adv_heap_free(astr);
    *StringSecurityDescriptor = wstr;
    if (StringSecurityDescriptorLen)
        *StringSecurityDescriptorLen = alen;
    return 1;
}

__declspec(dllexport) DWORD SetEntriesInAclA(DWORD cCountOfExplicitEntries, void* pListOfExplicitEntries, void* OldAcl,
                                             void** NewAcl)
{
    return duet_sec_set_entries_in_acl_common(cCountOfExplicitEntries, pListOfExplicitEntries, 0, OldAcl, NewAcl,
                                              &k_adv_sec_ops);
}

__declspec(dllexport) DWORD SetEntriesInAclW(DWORD cCountOfExplicitEntries, void* pListOfExplicitEntries, void* OldAcl,
                                             void** NewAcl)
{
    return duet_sec_set_entries_in_acl_common(cCountOfExplicitEntries, pListOfExplicitEntries, 1, OldAcl, NewAcl,
                                              &k_adv_sec_ops);
}

/* ==================================================================
 * In-process ETW provider/session/event ring (real implementation)
 * ================================================================== */

__declspec(dllexport) DWORD EventRegister(const void* provider_id, void* callback, void* context,
                                          unsigned long long* handle)
{
    if (adv_ignore_etw())
    {
        if (handle == (unsigned long long*)0)
            return ERROR_INVALID_PARAMETER;
        *handle = ADV_ETW_IGNORED_HANDLE;
        return ERROR_SUCCESS;
    }
    DuetEtwState* st = adv_get_etw_state();
    if (!st)
        return ERROR_NOT_ENOUGH_MEMORY;
    return duet_etw_register(st, provider_id, (DuetEtwEnableCallback)callback, context, handle);
}

__declspec(dllexport) DWORD EventUnregister(unsigned long long handle)
{
    if (adv_ignore_etw())
        return ERROR_SUCCESS;
    DuetEtwState* st = adv_get_etw_state();
    if (!st)
        return ERROR_INVALID_HANDLE;
    return duet_etw_unregister(st, handle);
}

__declspec(dllexport) BOOL EventEnabled(unsigned long long handle, const void* descriptor)
{
    if (adv_ignore_etw())
        return 0; /* no session ever consumes a dropped event */
    DuetEtwState* st = adv_get_etw_state();
    if (!st)
        return 0;
    return duet_etw_event_enabled(st, handle, (const DuetEtwEventDescriptor*)descriptor);
}

__declspec(dllexport) DWORD EventWriteTransfer(unsigned long long handle, const void* descriptor, const void* activity,
                                               const void* related, DWORD count, void* data)
{
    if (adv_ignore_etw())
        return ERROR_SUCCESS;
    DuetEtwState* st = adv_get_etw_state();
    if (!st)
        return ERROR_INVALID_HANDLE;
    return duet_etw_write_transfer(st, handle, (const DuetEtwEventDescriptor*)descriptor, activity, related, count,
                                   (const DuetEtwDataDescriptor*)data, adv_now_ns);
}

__declspec(dllexport) DWORD EventWrite(unsigned long long handle, const void* descriptor, DWORD count, void* data)
{
    return EventWriteTransfer(handle, descriptor, (const void*)0, (const void*)0, count, data);
}

__declspec(dllexport) DWORD StartTraceW(unsigned long long* session_handle, const wchar_t16* instance_name,
                                        void* properties)
{
    DuetEtwState* st = adv_get_etw_state();
    if (!st)
        return ERROR_NOT_ENOUGH_MEMORY;
    char aname[64];
    duet_sec_w_to_a(instance_name, aname, (uint32_t)sizeof(aname));
    return duet_etw_start_trace_a(st, session_handle, aname, properties);
}

__declspec(dllexport) DWORD ControlTraceW(unsigned long long session_handle, const wchar_t16* instance_name,
                                          void* properties, DWORD control_code)
{
    DuetEtwState* st = adv_get_etw_state();
    if (!st)
        return DUET_ERR_WMI_INSTANCE_NOT_FOUND;
    char aname[64];
    duet_sec_w_to_a(instance_name, aname, (uint32_t)sizeof(aname));
    return duet_etw_control_trace_a(st, session_handle, aname, properties, control_code);
}

__declspec(dllexport) DWORD EnableTraceEx2(unsigned long long trace_handle, const void* provider_id, DWORD control_code,
                                           unsigned char level, unsigned long long match_any_keyword,
                                           unsigned long long match_all_keyword, DWORD timeout, void* enable_params)
{
    (void)timeout;
    (void)enable_params;
    DuetEtwState* st = adv_get_etw_state();
    if (!st)
        return ERROR_INVALID_HANDLE;
    return duet_etw_enable_trace_ex2(st, trace_handle, provider_id, control_code, level, match_any_keyword,
                                     match_all_keyword);
}

/* ==================================================================
 * Classic ETW / WMI trace provider registry backed by in-process
 * `DuetEtwState` (shared with StartTraceW / ControlTraceW /
 * EnableTraceEx2 / EventRegister / EventWrite).
 * ================================================================== */

#define ADV_WMI_MAX_REGS DUET_ETW_MAX_PROVIDERS
#define ADV_ETW_TRAITS_CAP 64u

typedef struct AdvWmiTraceReg
{
    int active;
    unsigned long long reg_handle;
    unsigned long long etw_provider_handle;
    unsigned char control_guid[16];
    DWORD guid_count;
    void* request_address;
    void* request_context;
    DWORD traits_len;
    unsigned char traits[ADV_ETW_TRAITS_CAP];
} AdvWmiTraceReg;

static AdvWmiTraceReg g_adv_wmi_regs[ADV_WMI_MAX_REGS];
static unsigned long long g_adv_next_wmi_handle = 0xE7700001ULL;

static AdvWmiTraceReg* adv_find_wmi_reg(unsigned long long handle)
{
    if (handle == 0ULL)
    {
        return (AdvWmiTraceReg*)0;
    }
    for (DWORD i = 0u; i < ADV_WMI_MAX_REGS; ++i)
    {
        if (g_adv_wmi_regs[i].active && g_adv_wmi_regs[i].reg_handle == handle)
        {
            return &g_adv_wmi_regs[i];
        }
    }
    return (AdvWmiTraceReg*)0;
}

__declspec(dllexport) DWORD RegisterTraceGuidsW(void* RequestAddress, void* RequestContext, const void* ControlGuid,
                                                DWORD GuidCount, void* TraceGuidReg, const wchar_t16* MofImagePath,
                                                const wchar_t16* MofResourceName,
                                                unsigned long long* RegistrationHandle)
{
    (void)MofImagePath;
    (void)MofResourceName;
    if (ControlGuid == (const void*)0 || RegistrationHandle == (unsigned long long*)0)
    {
        return ERROR_INVALID_PARAMETER;
    }
    *RegistrationHandle = 0ULL;

    DuetEtwState* st = adv_get_etw_state();
    if (!st)
    {
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    AdvWmiTraceReg* slot = (AdvWmiTraceReg*)0;
    for (DWORD i = 0u; i < ADV_WMI_MAX_REGS; ++i)
    {
        if (!g_adv_wmi_regs[i].active)
        {
            slot = &g_adv_wmi_regs[i];
            break;
        }
    }
    if (!slot)
    {
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    unsigned long long etw_h = 0ULL;
    const DWORD rc = duet_etw_register(st, ControlGuid, (DuetEtwEnableCallback)0, RequestContext, &etw_h);
    if (rc != ERROR_SUCCESS)
    {
        return rc;
    }

    duet_sec_zero(slot, sizeof(*slot));
    slot->active = 1;
    slot->reg_handle = g_adv_next_wmi_handle++;
    slot->etw_provider_handle = etw_h;
    duet_sec_copy(slot->control_guid, ControlGuid, 16u);
    slot->guid_count = GuidCount;
    slot->request_address = RequestAddress;
    slot->request_context = RequestContext;

    /* TRACE_GUID_REGISTRATION is { LPCGUID Guid; TRACEHANDLE RegHandle; } = 16 bytes on x64. */
    if (TraceGuidReg != (void*)0)
    {
        unsigned char* p = (unsigned char*)TraceGuidReg;
        for (DWORD i = 0u; i < GuidCount; ++i)
        {
            *(unsigned long long*)(p + i * 16u + 8u) = slot->reg_handle;
        }
    }
    *RegistrationHandle = slot->reg_handle;
    return ERROR_SUCCESS;
}

__declspec(dllexport) DWORD UnregisterTraceGuids(unsigned long long RegistrationHandle)
{
    AdvWmiTraceReg* slot = adv_find_wmi_reg(RegistrationHandle);
    if (!slot)
    {
        return ERROR_INVALID_HANDLE;
    }
    DuetEtwState* st = adv_get_etw_state();
    if (st && slot->etw_provider_handle != 0ULL)
    {
        (void)duet_etw_unregister(st, slot->etw_provider_handle);
    }
    duet_sec_zero(slot, sizeof(*slot));
    return ERROR_SUCCESS;
}

/* Query live enable level from active in-process ETW sessions (matching either
 * a session handle directly or a classic RegisterTraceGuidsW handle). */
__declspec(dllexport) unsigned char GetTraceEnableLevel(unsigned long long TraceHandle)
{
    DuetEtwState* st = adv_get_etw_state();
    if (!st || TraceHandle == 0ULL)
    {
        return 0u;
    }
    DuetEtwSession* ses = duet_etw_find_session(st, TraceHandle, (const char*)0);
    if (ses)
    {
        unsigned char max_lvl = 0u;
        for (uint32_t f = 0u; f < DUET_ETW_MAX_FILTERS; ++f)
        {
            if (ses->filters[f].active && ses->filters[f].level > max_lvl)
            {
                max_lvl = ses->filters[f].level;
            }
        }
        return max_lvl;
    }
    AdvWmiTraceReg* reg = adv_find_wmi_reg(TraceHandle);
    if (!reg)
    {
        return 0u;
    }
    unsigned char best = 0u;
    for (uint32_t s = 0u; s < DUET_ETW_MAX_SESSIONS; ++s)
    {
        if (!st->sessions[s].active)
        {
            continue;
        }
        for (uint32_t f = 0u; f < DUET_ETW_MAX_FILTERS; ++f)
        {
            if (st->sessions[s].filters[f].active &&
                duet_sec_memeq(st->sessions[s].filters[f].provider_guid, reg->control_guid, 16u) &&
                st->sessions[s].filters[f].level > best)
            {
                best = st->sessions[s].filters[f].level;
            }
        }
    }
    return best;
}

/* Query live enable flags (low 32 bits of MatchAnyKeyword) from active
 * in-process ETW sessions. */
__declspec(dllexport) DWORD GetTraceEnableFlags(unsigned long long TraceHandle)
{
    DuetEtwState* st = adv_get_etw_state();
    if (!st || TraceHandle == 0ULL)
    {
        return 0u;
    }
    DuetEtwSession* ses = duet_etw_find_session(st, TraceHandle, (const char*)0);
    if (ses)
    {
        DWORD combined = 0u;
        for (uint32_t f = 0u; f < DUET_ETW_MAX_FILTERS; ++f)
        {
            if (ses->filters[f].active)
            {
                combined |= (DWORD)(ses->filters[f].match_any & 0xFFFFFFFFULL);
            }
        }
        return combined;
    }
    AdvWmiTraceReg* reg = adv_find_wmi_reg(TraceHandle);
    if (!reg)
    {
        return 0u;
    }
    DWORD combined = 0u;
    for (uint32_t s = 0u; s < DUET_ETW_MAX_SESSIONS; ++s)
    {
        if (!st->sessions[s].active)
        {
            continue;
        }
        for (uint32_t f = 0u; f < DUET_ETW_MAX_FILTERS; ++f)
        {
            if (st->sessions[s].filters[f].active &&
                duet_sec_memeq(st->sessions[s].filters[f].provider_guid, reg->control_guid, 16u))
            {
                combined |= (DWORD)(st->sessions[s].filters[f].match_any & 0xFFFFFFFFULL);
            }
        }
    }
    return combined;
}

/* Extract the 64-bit HistoricalContext logger handle from WNODE_HEADER (+8)
 * when it references a valid active in-process ETW session. */
__declspec(dllexport) unsigned long long GetTraceLoggerHandle(void* Buffer)
{
    if (Buffer == (void*)0)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return (unsigned long long)-1LL;
    }
    const uint8_t* pb = (const uint8_t*)Buffer;
    const uint32_t buf_sz = duet_sec_rd32(pb);
    if (buf_sz < 48u)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return (unsigned long long)-1LL;
    }
    const unsigned long long h =
        (unsigned long long)duet_sec_rd32(pb + 8u) | ((unsigned long long)duet_sec_rd32(pb + 12u) << 32);
    DuetEtwState* st = adv_get_etw_state();
    if (!st || h == 0ULL || duet_etw_find_session(st, h, (const char*)0) == (DuetEtwSession*)0)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return (unsigned long long)-1LL;
    }
    return h;
}

/* Record a trace message into the matching active in-process ETW session ring
 * without unsafely walking untyped variadic arguments. */
__declspec(dllexport) DWORD TraceMessage(unsigned long long LoggerHandle, DWORD MessageFlags, const void* MessageGuid,
                                         unsigned short MessageNumber, ...)
{
    DuetEtwState* st = adv_get_etw_state();
    if (!st)
    {
        return ERROR_SUCCESS;
    }
    DuetEtwSession* ses = duet_etw_find_session(st, LoggerHandle, (const char*)0);
    if (!ses)
    {
        return ERROR_INVALID_HANDLE;
    }
    DuetEtwEventDescriptor desc;
    duet_sec_zero(&desc, sizeof(desc));
    desc.Id = MessageNumber;
    desc.Opcode = (uint8_t)(MessageFlags & 0xFFu);
    desc.Level = 4u; /* TRACE_LEVEL_INFORMATION */
    if (MessageGuid != (const void*)0)
    {
        for (uint32_t p = 0u; p < DUET_ETW_MAX_PROVIDERS; ++p)
        {
            if (st->providers[p].active && duet_sec_memeq(st->providers[p].guid, MessageGuid, 16u))
            {
                return duet_etw_write_transfer(st, st->providers[p].handle, &desc, (const void*)0, (const void*)0, 0u,
                                               (const DuetEtwDataDescriptor*)0, adv_now_ns);
            }
        }
    }
    return ERROR_SUCCESS;
}

/* Store bounded provider traits (e.g. EventProviderSetTraits) on a live
 * EventRegister or RegisterTraceGuidsW handle. */
__declspec(dllexport) DWORD EventSetInformation(unsigned long long RegHandle, int InformationClass,
                                                void* EventInformation, DWORD InformationLength)
{
    (void)InformationClass;
    if (adv_ignore_etw())
        return ERROR_SUCCESS;
    if (InformationLength > 0u && EventInformation == (void*)0)
    {
        return ERROR_INVALID_PARAMETER;
    }
    DuetEtwState* st = adv_get_etw_state();
    AdvWmiTraceReg* wmi = adv_find_wmi_reg(RegHandle);
    const int is_etw_prov = (st != (DuetEtwState*)0 && duet_etw_find_provider(st, RegHandle) != (DuetEtwProvider*)0);
    if (!wmi && !is_etw_prov)
    {
        return ERROR_INVALID_HANDLE;
    }
    if (wmi && EventInformation != (void*)0 && InformationLength > 0u)
    {
        const DWORD copy_len = (InformationLength < ADV_ETW_TRAITS_CAP) ? InformationLength : ADV_ETW_TRAITS_CAP;
        duet_sec_copy(wmi->traits, EventInformation, copy_len);
        wmi->traits_len = copy_len;
    }
    return ERROR_SUCCESS;
}

__declspec(dllexport) BOOL GetFileSecurityW(const wchar_t16* lpFileName, DWORD RequestedInformation,
                                            void* pSecurityDescriptor, DWORD nLength, DWORD* lpnLengthNeeded)
{
    (void)lpFileName;
    (void)RequestedInformation;
    (void)pSecurityDescriptor;
    (void)nLength;
    if (lpnLengthNeeded != (DWORD*)0)
        *lpnLengthNeeded = 0;
    adv_set_last_error(ERROR_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL SetFileSecurityW(const wchar_t16* lpFileName, DWORD SecurityInformation,
                                            void* pSecurityDescriptor)
{
    (void)lpFileName;
    (void)SecurityInformation;
    (void)pSecurityDescriptor;
    adv_set_last_error(ERROR_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL IsTextUnicode(const void* lpv, int iSize, int* lpiResult)
{
    int req = (lpiResult != (int*)0 && *lpiResult != 0) ? *lpiResult : 0xFFFF;
    int res = 0;
    if (lpv != (const void*)0 && iSize >= 2)
    {
        const unsigned char* b = (const unsigned char*)lpv;
        if ((req & 0x0002) && (iSize % 2 == 0)) /* IS_TEXT_UNICODE_STATS */
        {
            int zero_hi = 0;
            int pairs = iSize / 2;
            if (pairs > 64)
                pairs = 64;
            for (int i = 0; i < pairs; ++i)
            {
                if (b[2 * i] != 0 && b[2 * i + 1] == 0)
                    ++zero_hi;
            }
            if (pairs > 0 && zero_hi * 2 >= pairs)
                res |= 0x0002;
        }
        if ((req & 0x0008) && b[0] == 0xFF && b[1] == 0xFE) /* IS_TEXT_UNICODE_SIGNATURE */
            res |= 0x0008;
    }
    if (lpiResult != (int*)0)
        *lpiResult = res;
    return res != 0 ? 1 : 0;
}

__declspec(dllexport) long LsaOpenPolicy(void* SystemName, void* ObjectAttributes, DWORD DesiredAccess,
                                         void** PolicyHandle)
{
    (void)SystemName;
    (void)ObjectAttributes;
    (void)DesiredAccess;
    if (PolicyHandle != (void**)0)
        *PolicyHandle = (void*)(unsigned long long)0xCFE00010ULL;
    return 0; /* STATUS_SUCCESS */
}

__declspec(dllexport) long LsaAddAccountRights(void* PolicyHandle, void* AccountSid, void* UserRights,
                                               unsigned long CountOfRights)
{
    (void)PolicyHandle;
    (void)AccountSid;
    (void)UserRights;
    (void)CountOfRights;
    return 0; /* STATUS_SUCCESS */
}

__declspec(dllexport) long LsaClose(void* ObjectHandle)
{
    (void)ObjectHandle;
    return 0;
}

__declspec(dllexport) LSTATUS RegDeleteKeyExW(HANDLE hKey, const wchar_t16* lpSubKey, DWORD samDesired, DWORD Reserved)
{
    (void)samDesired;
    (void)Reserved;
    return RegDeleteKeyW(hKey, lpSubKey);
}

__declspec(dllexport) DWORD GetSecurityDescriptorLength(const void* pSecurityDescriptor)
{
    return duet_sec_sd_length(pSecurityDescriptor);
}

__declspec(dllexport) HANDLE OpenServiceW(HANDLE hSCManager, const wchar_t16* lpServiceName, DWORD dwDesiredAccess)
{
    (void)hSCManager;
    (void)lpServiceName;
    (void)dwDesiredAccess;
    adv_set_last_error(ERROR_FILE_NOT_FOUND);
    return (HANDLE)0;
}

__declspec(dllexport) BOOL StartServiceW(HANDLE hService, DWORD dwNumServiceArgs, const wchar_t16** lpServiceArgVectors)
{
    (void)hService;
    (void)dwNumServiceArgs;
    (void)lpServiceArgVectors;
    adv_set_last_error(6); /* ERROR_INVALID_HANDLE */
    return 0;
}

__declspec(dllexport) BOOL QueryServiceStatusEx(HANDLE hService, int InfoLevel, unsigned char* lpBuffer,
                                                DWORD cbBufSize, DWORD* pcbBytesNeeded)
{
    (void)hService;
    (void)InfoLevel;
    (void)lpBuffer;
    (void)cbBufSize;
    if (pcbBytesNeeded != (DWORD*)0)
        *pcbBytesNeeded = 36;
    adv_set_last_error(6);
    return 0;
}

__declspec(dllexport) BOOL ControlService(HANDLE hService, DWORD dwControl, void* lpServiceStatus)
{
    (void)hService;
    (void)dwControl;
    (void)lpServiceStatus;
    adv_set_last_error(6);
    return 0;
}

/* --- CryptoAPI / Registry fail-closed helpers (UnityPlayer / Python) --- */

__declspec(dllexport) BOOL CryptEnumProvidersW(DWORD dwIndex, DWORD* pdwReserved, DWORD dwFlags, DWORD* pdwProvType,
                                               wchar_t16* pszProvName, DWORD* pcbProvName)
{
    (void)dwIndex;
    (void)pdwReserved;
    (void)dwFlags;
    (void)pdwProvType;
    (void)pszProvName;
    if (pcbProvName)
        *pcbProvName = 0;
    adv_set_last_error(ERROR_NO_MORE_ITEMS);
    return 0;
}

__declspec(dllexport) BOOL CryptExportKey(unsigned long long hKey, unsigned long long hExpKey, DWORD dwBlobType,
                                          DWORD dwFlags, unsigned char* pbData, DWORD* pdwDataLen)
{
    (void)hKey;
    (void)hExpKey;
    (void)dwBlobType;
    (void)dwFlags;
    (void)pbData;
    if (pdwDataLen)
        *pdwDataLen = 0;
    adv_set_last_error(ERROR_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL CryptGetProvParam(unsigned long long hProv, DWORD dwParam, unsigned char* pbData,
                                             DWORD* pdwDataLen, DWORD dwFlags)
{
    (void)hProv;
    (void)dwParam;
    (void)pbData;
    (void)dwFlags;
    if (pdwDataLen)
        *pdwDataLen = 0;
    adv_set_last_error(ERROR_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL CryptGetUserKey(unsigned long long hProv, DWORD dwKeySpec, unsigned long long* phUserKey)
{
    (void)hProv;
    (void)dwKeySpec;
    if (phUserKey)
        *phUserKey = 0;
    adv_set_last_error(ERROR_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL CryptSignHashW(unsigned long long hHash, DWORD dwKeySpec, const wchar_t16* sDescription,
                                          DWORD dwFlags, unsigned char* pbSignature, DWORD* pdwSigLen)
{
    (void)hHash;
    (void)dwKeySpec;
    (void)sDescription;
    (void)dwFlags;
    (void)pbSignature;
    if (pdwSigLen)
        *pdwSigLen = 0;
    adv_set_last_error(ERROR_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) LSTATUS RegConnectRegistryW(const wchar_t16* lpMachineName, HANDLE hKey, HANDLE* phkResult)
{
    (void)lpMachineName;
    (void)hKey;
    if (phkResult)
        *phkResult = (HANDLE)0;
    return ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) LSTATUS RegLoadKeyW(HANDLE hKey, const wchar_t16* lpSubKey, const wchar_t16* lpFile)
{
    (void)hKey;
    (void)lpSubKey;
    (void)lpFile;
    return ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) LSTATUS RegSaveKeyW(HANDLE hKey, const wchar_t16* lpFile, void* lpSecurityAttributes)
{
    (void)hKey;
    (void)lpFile;
    (void)lpSecurityAttributes;
    return ERROR_NOT_SUPPORTED;
}

/* --- Legacy CryptoAPI hash & provider exports (UnityPlayer / Godot4) --- */

__declspec(dllexport) BOOL CryptAcquireContextA(unsigned long long* h, const char* ct, const char* prov, DWORD type,
                                                DWORD flags)
{
    return CryptAcquireContextA_real(h, ct, prov, type, flags);
}

__declspec(dllexport) BOOL CryptReleaseContext(unsigned long long h, DWORD flags)
{
    return CryptReleaseContext_real(h, flags);
}

/* Legacy CryptoAPI hashes: MD5 / SHA-1 / SHA-256 objects from the core
 * shared with advapi32_32.dll (common/duet_capi_hash.h). The exports only
 * validate the provider and turn a core error into SetLastError + FALSE. */
static BOOL adv_capi_result(unsigned int err)
{
    if (err == 0)
        return 1;
    adv_set_last_error((DWORD)err);
    return 0;
}

__declspec(dllexport) BOOL CryptCreateHash(unsigned long long hProv, DWORD algid, unsigned long long hKey,
                                           DWORD dwFlags, unsigned long long* phHash)
{
    if (phHash)
        *phHash = 0;
    if (phHash && hProv != DUET_CAPI_PROV_HANDLE)
        return adv_capi_result(DUET_CAPI_ERROR_INVALID_HANDLE); /* documented CryptCreateHash error */
    return adv_capi_result(duet_capi_create((unsigned int)algid, hKey, (unsigned int)dwFlags, phHash));
}

__declspec(dllexport) BOOL CryptDuplicateHash(unsigned long long hHash, DWORD* pdwReserved, DWORD dwFlags,
                                              unsigned long long* phHash)
{
    return adv_capi_result(duet_capi_duplicate(hHash, pdwReserved != 0, (unsigned int)dwFlags, phHash));
}

__declspec(dllexport) BOOL CryptHashData(unsigned long long hHash, const unsigned char* pbData, DWORD dwDataLen,
                                         DWORD dwFlags)
{
    return adv_capi_result(duet_capi_hash_data(hHash, pbData, (unsigned int)dwDataLen, (unsigned int)dwFlags));
}

__declspec(dllexport) BOOL CryptGetHashParam(unsigned long long hHash, DWORD dwParam, unsigned char* pbData,
                                             DWORD* pdwDataLen, DWORD dwFlags)
{
    if (!pdwDataLen)
        return adv_capi_result(duet_capi_get_param(hHash, (unsigned int)dwParam, pbData, 0, (unsigned int)dwFlags));
    unsigned int len = (unsigned int)*pdwDataLen;
    const unsigned int err = duet_capi_get_param(hHash, (unsigned int)dwParam, pbData, &len, (unsigned int)dwFlags);
    *pdwDataLen = len;
    return adv_capi_result(err);
}

__declspec(dllexport) BOOL CryptDestroyHash(unsigned long long hHash)
{
    return adv_capi_result(duet_capi_destroy(hHash));
}

/* HMAC_INFO as the 64-bit CryptSetHashParam(HP_HMAC_INFO) receives it. */
typedef struct AdvHmacInfo
{
    unsigned int HashAlgid;
    const unsigned char* pbInnerString;
    unsigned int cbInnerString;
    const unsigned char* pbOuterString;
    unsigned int cbOuterString;
} AdvHmacInfo;
_Static_assert(sizeof(AdvHmacInfo) == 40, "64-bit HMAC_INFO layout");

__declspec(dllexport) BOOL CryptSetHashParam(unsigned long long hHash, DWORD dwParam, const unsigned char* pbData,
                                             DWORD dwFlags)
{
    /* Read pbData as an HMAC_INFO only for HP_HMAC_INFO: any other parameter
     * may carry a buffer shorter than the struct. */
    const AdvHmacInfo* info = dwParam == 5u /* HP_HMAC_INFO */ ? (const AdvHmacInfo*)pbData : (const AdvHmacInfo*)0;
    const int pads = info && (info->cbInnerString != 0 || info->cbOuterString != 0);
    return adv_capi_result(duet_capi_set_param(hHash, (unsigned int)dwParam, pbData != 0, info ? info->HashAlgid : 0u,
                                               pads, (unsigned int)dwFlags));
}

/* Symmetric keys: PLAINTEXTKEYBLOB import, AES-128 / AES-256 generate and
 * derive, CBC encrypt / decrypt. RC2 / RC4 / DES keys import (for HMAC) but
 * never encrypt. */
__declspec(dllexport) BOOL CryptImportKey(unsigned long long hProv, const unsigned char* pbData, DWORD dwDataLen,
                                          unsigned long long hPubKey, DWORD dwFlags, unsigned long long* phKey)
{
    if (phKey)
        *phKey = 0;
    if (phKey && hProv != DUET_CAPI_PROV_HANDLE)
        return adv_capi_result(DUET_CAPI_ERROR_INVALID_HANDLE);
    return adv_capi_result(
        duet_capi_import_key(pbData, (unsigned int)dwDataLen, hPubKey, (unsigned int)dwFlags, phKey));
}

__declspec(dllexport) BOOL CryptGenKey(unsigned long long hProv, DWORD Algid, DWORD dwFlags, unsigned long long* phKey)
{
    if (phKey)
        *phKey = 0;
    if (phKey && hProv != DUET_CAPI_PROV_HANDLE)
        return adv_capi_result(DUET_CAPI_ERROR_INVALID_HANDLE);
    unsigned char rnd[32] = {0};
    if (phKey && !adv_csprng_fill(rnd, 32u))
        return adv_capi_result(0x80090020u /* NTE_FAIL: no CSPRNG, no key */);
    const unsigned int err = duet_capi_gen_key((unsigned int)Algid, (unsigned int)dwFlags, rnd, 32u, phKey);
    duet_capi_wipe(rnd, sizeof(rnd));
    return adv_capi_result(err);
}

__declspec(dllexport) BOOL CryptDeriveKey(unsigned long long hProv, DWORD Algid, unsigned long long hBaseData,
                                          DWORD dwFlags, unsigned long long* phKey)
{
    if (phKey)
        *phKey = 0;
    if (phKey && hProv != DUET_CAPI_PROV_HANDLE)
        return adv_capi_result(DUET_CAPI_ERROR_INVALID_HANDLE);
    return adv_capi_result(duet_capi_derive_key((unsigned int)Algid, hBaseData, (unsigned int)dwFlags, phKey));
}

__declspec(dllexport) BOOL CryptDestroyKey(unsigned long long hKey)
{
    if (hKey == 0)
        return adv_capi_result(DUET_CAPI_ERROR_INVALID_PARAMETER);
    return adv_capi_result(duet_capi_destroy_key(hKey));
}

__declspec(dllexport) BOOL CryptSetKeyParam(unsigned long long hKey, DWORD dwParam, const unsigned char* pbData,
                                            DWORD dwFlags)
{
    if (hKey == 0)
        return adv_capi_result(DUET_CAPI_ERROR_INVALID_PARAMETER);
    return adv_capi_result(duet_capi_set_key_param(hKey, (unsigned int)dwParam, pbData, (unsigned int)dwFlags));
}

__declspec(dllexport) BOOL CryptEncrypt(unsigned long long hKey, unsigned long long hHash, BOOL Final, DWORD dwFlags,
                                        unsigned char* pbData, DWORD* pdwDataLen, DWORD dwBufLen)
{
    unsigned int len = pdwDataLen ? (unsigned int)*pdwDataLen : 0u;
    const unsigned int err = duet_capi_cipher(hKey, hHash, Final != 0, (unsigned int)dwFlags, 1, pbData,
                                              pdwDataLen ? &len : 0, (unsigned int)dwBufLen);
    if (pdwDataLen && (err == 0 || err == DUET_CAPI_ERROR_MORE_DATA))
        *pdwDataLen = len;
    return adv_capi_result(err);
}

__declspec(dllexport) BOOL CryptDecrypt(unsigned long long hKey, unsigned long long hHash, BOOL Final, DWORD dwFlags,
                                        unsigned char* pbData, DWORD* pdwDataLen)
{
    unsigned int len = pdwDataLen ? (unsigned int)*pdwDataLen : 0u;
    const unsigned int err =
        duet_capi_cipher(hKey, hHash, Final != 0, (unsigned int)dwFlags, 0, pbData, pdwDataLen ? &len : 0, len);
    if (pdwDataLen && err == 0)
        *pdwDataLen = len;
    return adv_capi_result(err);
}

__declspec(dllexport) BOOL GetCurrentHwProfileA(void* lpHwProfileInfo)
{
    if (!lpHwProfileInfo)
        return 0;
    unsigned char* p = (unsigned char*)lpHwProfileInfo;
    /* HW_PROFILE_INFOA: DWORD dwDockInfo(4) + char szHwProfileGuid[39] + char szHwProfileName[80] = 124B */
    for (int i = 0; i < 124; ++i)
        p[i] = 0;
    *(DWORD*)p = 3u; /* DOCKINFO_DOCKED | DOCKINFO_USER_SUPPLIED */
    static const char kGuid[] = "{D0E50000-0000-0000-0000-000000000001}";
    for (int i = 0; kGuid[i]; ++i)
        p[4 + i] = (unsigned char)kGuid[i];
    static const char kProf[] = "DuetOS";
    for (int i = 0; kProf[i]; ++i)
        p[43 + i] = (unsigned char)kProf[i];
    return 1;
}

#if defined(__clang__)
#pragma clang attribute pop
#endif
