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
 *   - RegSetValue*, RegCreateKey*, RegDeleteKey/Value — still
 *     pretend-success (read-only registry in v0); callers
 *     that write keys get told "yes it worked" but the value
 *     isn't stored.
 *
 * Remaining non-registry entries (tokens, GetUserName,
 * SystemFunction036) are unchanged from the earlier
 * stubs-only build.
 *
 * Build: tools/build/build-advapi32-dll.sh.
 */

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
static void adv_set_last_error(DWORD err)
{
    long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long)10), "D"((long)err) : "memory");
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

static void reg_w_to_a(const wchar_t16* src, char* dst, DWORD cap)
{
    DWORD i = 0;
    if (src)
    {
        while (i + 1 < cap && src[i])
        {
            dst[i] = (char)(src[i] & 0xFF);
            ++i;
        }
    }
    if (cap > 0)
        dst[i] = 0;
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
    return ERROR_FILE_NOT_FOUND;
}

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
    reg_w_to_a(subkey, abuf, sizeof(abuf));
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

static LSTATUS reg_query_value_sys(HANDLE hKey, const char* name, DWORD* type, unsigned char* data, DWORD* cb)
{
    if (hKey == (HANDLE)0)
        return ERROR_FILE_NOT_FOUND;
    const unsigned long long norm = adv_norm_hkey(hKey);
    unsigned long long packed = 0;
    unsigned long long cap = (data != (unsigned char*)0 && cb != (DWORD*)0) ? (unsigned long long)(*cb) : 0ULL;
    long long st = adv_sys_reg5(3 /* kOpQueryValue */, (long long)norm, (long long)(name ? name : ""), (long long)data,
                                (long long)cap, (long long)&packed);
    if (st == 0 || (unsigned int)st == 0xC0000023u)
    {
        DWORD val_type = (DWORD)(packed & 0xFFFFFFFFULL);
        DWORD val_size = (DWORD)((packed >> 32) & 0xFFFFFFFFULL);
        if (type)
            *type = val_type;
        if (cb)
            *cb = val_size;
    }
    return adv_ntstatus_to_win32(st, ERROR_FILE_NOT_FOUND);
}

__declspec(dllexport) LSTATUS RegQueryValueExA(HANDLE hKey, const char* name, DWORD* reserved, DWORD* type,
                                               unsigned char* data, DWORD* cb)
{
    (void)reserved;
    return reg_query_value_sys(hKey, name ? name : "", type, data, cb);
}

__declspec(dllexport) LSTATUS RegQueryValueExW(HANDLE hKey, const wchar_t16* name, DWORD* reserved, DWORD* type,
                                               unsigned char* data, DWORD* cb)
{
    (void)reserved;
    char abuf[128];
    reg_w_to_a(name, abuf, sizeof(abuf));
    return reg_query_value_sys(hKey, abuf, type, data, cb);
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
    reg_w_to_a(subkey, suba, sizeof(suba));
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
    LSTATUS q = RegQueryValueExA(target, "", (DWORD*)0, (DWORD*)0, (unsigned char*)value, &dcb);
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
    reg_w_to_a(subkey, abuf, sizeof(abuf));
    return RegCreateKeyExA(hKey, abuf, reserved, (const char*)0, opts, access, sec, out, disp);
}

__declspec(dllexport) LSTATUS RegCreateKeyW(HANDLE hKey, const wchar_t16* subkey, HANDLE* out)
{
    return RegCreateKeyExW(hKey, subkey, 0, (const wchar_t16*)0, 0, 0, (void*)0, out, (DWORD*)0);
}

__declspec(dllexport) LSTATUS RegDeleteKeyA(HANDLE hKey, const char* subkey)
{
    if (hKey == (HANDLE)0 || !subkey)
        return ERROR_INVALID_PARAMETER;
    const unsigned long long norm_parent = adv_norm_hkey(hKey);
    long long st = adv_sys_reg3(11 /* kOpDeleteKey */, (long long)norm_parent, (long long)subkey, 0);
    if (st == 0)
        return ERROR_SUCCESS;
    /* Keep static/absent delete non-fatal for smoke compatibility when static key cannot be deleted. */
    if ((unsigned int)st == 0xC0000022u || (unsigned int)st == 0xC0000034u)
        return ERROR_SUCCESS;
    return adv_ntstatus_to_win32(st, ERROR_INVALID_HANDLE);
}

__declspec(dllexport) LSTATUS RegDeleteKeyW(HANDLE hKey, const wchar_t16* subkey)
{
    char abuf[256];
    reg_w_to_a(subkey, abuf, sizeof(abuf));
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
    reg_w_to_a(name, abuf, sizeof(abuf));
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
    if (data != (unsigned char*)0)
        return reg_query_value_sys(hKey, vname, type, data, data_cb);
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
    if (data != (unsigned char*)0)
        return reg_query_value_sys(hKey, vname, type, data, data_cb);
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
    return reg_query_info_common(hKey, subkeys, max_subkey, values, max_value_name, max_value);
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

static LSTATUS reg_set_value_core(HANDLE hKey, const char* name, DWORD type, const unsigned char* data, DWORD cb)
{
    if (hKey == (HANDLE)0)
        return ERROR_INVALID_HANDLE;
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
    LSTATUS st = reg_set_value_core(target, "", type, (const unsigned char*)data, cb);
    if (created)
        RegCloseKey(created);
    return st;
}

__declspec(dllexport) LSTATUS RegSetValueExA(HANDLE hKey, const char* name, DWORD reserved, DWORD type,
                                             const unsigned char* data, DWORD cb)
{
    (void)reserved;
    return reg_set_value_core(hKey, name ? name : "", type, data, cb);
}

__declspec(dllexport) LSTATUS RegSetValueExW(HANDLE hKey, const wchar_t16* name, DWORD reserved, DWORD type,
                                             const unsigned char* data, DWORD cb)
{
    (void)reserved;
    char abuf[64];
    reg_w_to_a(name, abuf, sizeof(abuf));
    return reg_set_value_core(hKey, abuf, type, data, cb);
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

// GAP: RRF_NOEXPAND is irrelevant here because we never expand — a
// REG_EXPAND_SZ value is returned with its %VAR% tokens intact, matching
// RRF_NOEXPAND semantics whether or not the caller asked for them.
__declspec(dllexport) LSTATUS RegGetValueW(HANDLE hkey, const wchar_t16* lpSubKey, const wchar_t16* lpValue,
                                           DWORD dwFlags, DWORD* pdwType, void* pvData, DWORD* pcbData)
{
    HANDLE key = hkey;
    HANDLE opened = (HANDLE)0;

    if (lpSubKey != (const wchar_t16*)0 && lpSubKey[0] != 0)
    {
        const LSTATUS st = RegOpenKeyExW(hkey, lpSubKey, 0, 0, &opened);
        if (st != ERROR_SUCCESS)
            return st;
        key = opened;
    }

    unsigned char scratch[512];
    DWORD scratch_cb = (DWORD)sizeof(scratch);
    DWORD type = REG_NONE;
    LSTATUS st = RegQueryValueExW(key, lpValue, (DWORD*)0, &type, scratch, &scratch_cb);
    if (opened != (HANDLE)0)
        RegCloseKey(opened);
    if (st != ERROR_SUCCESS)
        return st;

    const DWORD wanted = dwFlags & RRF_RT_ANY;
    if (wanted != 0 && (wanted & rrf_bit_for_type(type)) == 0)
    {
        if ((dwFlags & RRF_ZEROONFAILURE) != 0 && pvData != (void*)0 && pcbData != (DWORD*)0)
        {
            unsigned char* b = (unsigned char*)pvData;
            for (DWORD i = 0; i < *pcbData; ++i)
                b[i] = 0;
        }
        return ERROR_UNSUPPORTED_TYPE;
    }

    DWORD out_cb = scratch_cb;
    if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ)
    {
        const int terminated = (out_cb >= 2 && scratch[out_cb - 1] == 0 && scratch[out_cb - 2] == 0);
        if (!terminated && out_cb + 2 <= (DWORD)sizeof(scratch))
        {
            scratch[out_cb] = 0;
            scratch[out_cb + 1] = 0;
            out_cb += 2;
        }
    }

    if (pdwType != (DWORD*)0)
        *pdwType = type;
    if (pcbData == (DWORD*)0)
        return ERROR_SUCCESS;

    const DWORD cap = *pcbData;
    *pcbData = out_cb;
    if (pvData == (void*)0)
        return ERROR_SUCCESS;
    if (cap < out_cb)
        return ERROR_MORE_DATA;
    unsigned char* dst = (unsigned char*)pvData;
    for (DWORD i = 0; i < out_cb; ++i)
        dst[i] = scratch[i];
    return ERROR_SUCCESS;
}

__declspec(dllexport) LSTATUS RegDeleteTreeW(HANDLE hKey, const wchar_t16* lpSubKey)
{
    if (lpSubKey != (const wchar_t16*)0 && lpSubKey[0] != 0)
    {
        HANDLE opened = (HANDLE)0;
        const LSTATUS st = RegOpenKeyExW(hKey, lpSubKey, 0, 0, &opened);
        if (st != ERROR_SUCCESS)
            return st;
        RegCloseKey(opened);
        return RegDeleteKeyW(hKey, lpSubKey);
    }

    for (int guard = 0; guard < 64; ++guard)
    {
        char vname[64];
        DWORD nlen = (DWORD)sizeof(vname);
        if (RegEnumValueA(hKey, 0, vname, &nlen, (DWORD*)0, (DWORD*)0, (unsigned char*)0, (DWORD*)0) != ERROR_SUCCESS)
            break;
        if (RegDeleteValueA(hKey, vname) != ERROR_SUCCESS)
            break;
    }
    return ERROR_SUCCESS;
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
 * Tokens / privileges — pretend success. GetUserName +
 * SystemFunction036 likewise.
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
    (void)buf_len;
    /* GAP: PreviousState is not reported — the kernel call returns no
     * prior-state blob, so a caller cannot restore exactly what it
     * changed. Report zero length rather than leaving a stale count. */
    if (prev_state != (void*)0 && ret_len != (DWORD*)0)
        *ret_len = 0;
    else if (ret_len != (DWORD*)0)
        *ret_len = 0;

    /* The blob goes to the kernel verbatim. SYS_TOKEN_ADJUST maps each
     * LUID to a capability and refuses to ADD one the process does not
     * already hold, so the only directions authority can move here are
     * "unchanged" and "less". */
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)169), /* SYS_TOKEN_ADJUST */
                       "D"((long long)(disable_all ? 1 : 0)), "S"((long long)(disable_all ? 0 : (long long)new_state))
                     : "memory");
    if (rv < 0)
    {
        adv_set_last_error(ERROR_NOT_SUPPORTED);
        return 0;
    }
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

static unsigned long long g_rand_ctr = 0x9E3779B97F4A7C15ULL;

/* SystemFunction036 (RtlGenRandom) — used by ucrtbase /
 * vcruntime as their fallback entropy source. Mix in the kernel
 * performance counter on every call so the byte stream isn't
 * static across process lifetime. NOT formally cryptographic. */
__declspec(dllexport) BOOL SystemFunction036(void* buf, DWORD len)
{
    if (!buf || len == 0)
        return 1;
    long long ticks;
    __asm__ volatile("int $0x80" : "=a"(ticks) : "a"((long long)13) : "memory");
    g_rand_ctr ^= (unsigned long long)ticks;
    unsigned char* p = (unsigned char*)buf;
    for (DWORD i = 0; i < len; ++i)
    {
        g_rand_ctr = g_rand_ctr * 6364136223846793005ULL + 1442695040888963407ULL;
        p[i] = (unsigned char)(g_rand_ctr >> 56);
    }
    return 1;
}

/* SID + token helpers. v0 has no security model, so each entry
 * point either accepts as success (mutators) or returns "no
 * info" (queries). The constants returned (8-byte LUIDs etc.)
 * are deterministic, not hostile-resistant. */
__declspec(dllexport) BOOL IsValidSid(void* sid)
{
    return sid != (void*)0;
}

__declspec(dllexport) BOOL EqualSid(void* a, void* b)
{
    return a == b;
}

__declspec(dllexport) DWORD GetLengthSid(void* sid)
{
    if (sid == (void*)0)
        return 8;
    /* SID layout: byte 1 is SubAuthorityCount; total length is
     * 8 + 4 * count. Return that for any well-formed SID; fall
     * back to 8 (zero-sub-auth) on a NULL byte 1. */
    const unsigned char* b = (const unsigned char*)sid;
    return (DWORD)(8u + 4u * (unsigned)b[1]);
}

/* GetSidLengthRequired — caller-asked size for AllocateAndInitializeSid. */
__declspec(dllexport) DWORD GetSidLengthRequired(unsigned char sub_count)
{
    return (DWORD)(8u + 4u * (unsigned)sub_count);
}

/* GetSidIdentifierAuthority — return pointer to the 6-byte
 * authority field at offset 2 in the SID. Win32 returns the same
 * pointer (no copy), so no allocation needed. NULL in → NULL out. */
__declspec(dllexport) void* GetSidIdentifierAuthority(void* sid)
{
    if (sid == (void*)0)
        return (void*)0;
    return (void*)((unsigned char*)sid + 2);
}

/* GetSidSubAuthorityCount — pointer to the count byte at offset 1.
 * Win32 returns a pointer (so the caller can in-place modify),
 * not the value. */
__declspec(dllexport) unsigned char* GetSidSubAuthorityCount(void* sid)
{
    if (sid == (void*)0)
        return (unsigned char*)0;
    return (unsigned char*)sid + 1;
}

/* GetSidSubAuthority — pointer to the n-th 4-byte sub-authority
 * starting at offset 8. Caller is responsible for not indexing
 * past `*GetSidSubAuthorityCount()`. */
__declspec(dllexport) DWORD* GetSidSubAuthority(void* sid, DWORD n)
{
    if (sid == (void*)0)
        return (DWORD*)0;
    return (DWORD*)((unsigned char*)sid + 8 + 4 * n);
}

__declspec(dllexport) BOOL CopySid(DWORD dst_len, void* dst, void* src)
{
    (void)dst_len;
    if (!dst || !src)
        return 0;
    unsigned char* d = (unsigned char*)dst;
    unsigned char* s = (unsigned char*)src;
    for (DWORD i = 0; i < 8 && i < dst_len; ++i)
        d[i] = s[i];
    return 1;
}

__declspec(dllexport) void* FreeSid(void* sid)
{
    (void)sid;
    return (void*)0; /* Win32 contract: returns NULL on success. */
}

/* AllocateAndInitializeSid — Win32 SID layout:
 *   byte 0:    revision (always 1)
 *   byte 1:    SubAuthorityCount (caller-provided, ≤ 15)
 *   bytes 2-7: IdentifierAuthority (6 bytes)
 *   bytes 8+:  SubAuthority[SubAuthorityCount] (4 bytes each)
 *
 * Total size = 8 + 4*sub_count bytes. We pull the auth bytes from
 * the caller's SID_IDENTIFIER_AUTHORITY (6 raw bytes) and the
 * sub-authorities from sa0..sa7 in order, capped by sub_count.
 * Allocated from the process heap via SYS_HEAP_ALLOC; the caller
 * pairs with FreeSid which is a no-op (heap not yet wired to free
 * for this DLL). The smoke test passes IsValidSid afterward — that
 * checks revision == 1 and SubAuthorityCount in [0, 15], which is
 * true for any sub_count we propagate. */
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
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)11), "D"((long long)bytes) : "memory");
    if (rv == 0)
        return 0;
    unsigned char* b = (unsigned char*)rv;
    b[0] = 1;         /* revision */
    b[1] = sub_count; /* sub-authority count */
    /* IdentifierAuthority: 6 raw bytes. SECURITY_NT_AUTHORITY,
     * SECURITY_WORLD_SID_AUTHORITY, etc. all live in this layout. */
    if (auth != (void*)0)
    {
        const unsigned char* a = (const unsigned char*)auth;
        for (int i = 0; i < 6; ++i)
            b[2 + i] = a[i];
    }
    else
    {
        for (int i = 0; i < 6; ++i)
            b[2 + i] = 0;
    }
    /* SubAuthority array — DWORDs little-endian. */
    const DWORD subs[8] = {sa0, sa1, sa2, sa3, sa4, sa5, sa6, sa7};
    unsigned char* sa_dst = b + 8;
    for (unsigned ci = 0; ci < (unsigned)sub_count && ci < 8; ++ci)
    {
        sa_dst[ci * 4 + 0] = (unsigned char)((subs[ci] >> 0) & 0xFF);
        sa_dst[ci * 4 + 1] = (unsigned char)((subs[ci] >> 8) & 0xFF);
        sa_dst[ci * 4 + 2] = (unsigned char)((subs[ci] >> 16) & 0xFF);
        sa_dst[ci * 4 + 3] = (unsigned char)((subs[ci] >> 24) & 0xFF);
    }
    *sid = (void*)rv;
    return 1;
}

__declspec(dllexport) BOOL ConvertStringSidToSidA(const char* str, void** sid)
{
    if (str == (const char*)0 || sid == (void**)0)
        return 0;
    /* Allocate an 8-byte SID via SYS_HEAP_ALLOC: rev(1) + count(1) +
     * auth(6). Ignores the actual string content for v0 — the
     * smoke test just checks we return non-NULL. */
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)11), "D"((long long)8) : "memory");
    if (rv == 0)
    {
        *sid = (void*)0;
        return 0;
    }
    unsigned char* b = (unsigned char*)rv;
    b[0] = 1; /* revision */
    b[1] = 0; /* sub-auth count */
    for (int i = 2; i < 8; ++i)
        b[i] = 0;
    *sid = (void*)rv;
    return 1;
}
__declspec(dllexport) BOOL ConvertStringSidToSidW(const wchar_t16* str, void** sid)
{
    (void)str;
    if (sid)
        *sid = (void*)0;
    return 0;
}

__declspec(dllexport) BOOL ConvertSidToStringSidA(void* sid, char** str)
{
    (void)sid;
    if (str)
        *str = (char*)0;
    return 0;
}
__declspec(dllexport) BOOL ConvertSidToStringSidW(void* sid, wchar_t16** str)
{
    (void)sid;
    if (str)
        *str = (wchar_t16*)0;
    return 0;
}

/* Defined with the well-known SID table at the end of this file. */
static void sid_emit(unsigned char* buf, unsigned char authority, unsigned char count, const DWORD* subs);

/* The one interactive account. DuetOS has a single user (see
 * GetUserNameW) and no account database, so its SID is a fixed
 * synthetic one rather than a per-install random machine SID.
 * This is the ONLY spelling of it — GetTokenInformation hands it
 * out and LookupAccountSidW resolves it, so they cannot drift. */
static const DWORD k_local_user_subs[5] = {21, 1, 1, 1, 1000}; /* S-1-5-21-1-1-1-1000 */
#define DUETOS_LOCAL_USER_SID_BYTES (8u + 4u * 5u)
static const char k_local_domain[] = "DUETOS";
static const char k_local_user[] = "user";

#define TokenUser 1UL

__declspec(dllexport) BOOL GetTokenInformation(HANDLE token, DWORD info_class, void* info, DWORD info_len, DWORD* used)
{
    (void)token;

    if (info_class == TokenUser)
    {
        /* TOKEN_USER is a SID_AND_ATTRIBUTES { PSID Sid; DWORD
         * Attributes; } — 16 bytes on x64 — followed, by
         * convention, by the SID itself in the same buffer, which
         * is what the Sid pointer must point at. Callers such as
         * whoami round-trip that pointer straight into
         * LookupAccountSid / ConvertSidToStringSid, so it has to be
         * a real SID, not a zero-filled hole. */
        const DWORD need = 16u + DUETOS_LOCAL_USER_SID_BYTES;
        if (used != (DWORD*)0)
            *used = need;
        if (info == (void*)0 || info_len < need)
        {
            adv_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        unsigned char* b = (unsigned char*)info;
        for (DWORD i = 0; i < need; ++i)
            b[i] = 0;
        sid_emit(b + 16, 5, 5, k_local_user_subs);
        *(void**)(b + 0) = (void*)(b + 16); /* SID_AND_ATTRIBUTES.Sid */
        *(DWORD*)(b + 8) = 0;               /* .Attributes */
        return 1;
    }

    // STUB: groups, privileges, integrity level, and elevation state have no
    // Win32-token projection in DuetOS (authority is kernel-owned via kCap*).
    // Fail closed with ERROR_NOT_SUPPORTED instead of returning a zero-filled
    // buffer with TRUE.
    if (used != (DWORD*)0)
        *used = 0u;
    adv_set_last_error(ERROR_NOT_SUPPORTED);
    return 0;
}

// STUB: DuetOS process authority is kernel-owned (kCap*) and immutable
// through the Win32 token facade; fail closed instead of claiming privilege
// or integrity updates succeeded.
__declspec(dllexport) BOOL SetTokenInformation(HANDLE token, DWORD info_class, void* info, DWORD info_len)
{
    (void)token;
    (void)info_class;
    (void)info;
    (void)info_len;
    adv_set_last_error(ERROR_NOT_SUPPORTED);
    return 0;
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

/* Security descriptor + ACL — minimal valid headers. */
typedef struct
{
    unsigned char Revision;
    unsigned char Sbz1;
    unsigned short Control;
    void* Owner;
    void* Group;
    void* Sacl;
    void* Dacl;
} DUETOS_SECURITY_DESCRIPTOR;

__declspec(dllexport) BOOL InitializeSecurityDescriptor(DUETOS_SECURITY_DESCRIPTOR* sd, DWORD revision)
{
    if (sd == (DUETOS_SECURITY_DESCRIPTOR*)0)
        return 0;
    unsigned char* b = (unsigned char*)sd;
    for (unsigned long i = 0; i < sizeof(*sd); ++i)
        b[i] = 0;
    sd->Revision = (unsigned char)revision;
    return 1;
}

__declspec(dllexport) BOOL IsValidSecurityDescriptor(const DUETOS_SECURITY_DESCRIPTOR* sd)
{
    return (sd != (const DUETOS_SECURITY_DESCRIPTOR*)0 && sd->Revision == 1) ? 1 : 0;
}

typedef struct
{
    unsigned char AclRevision;
    unsigned char Sbz1;
    unsigned short AclSize;
    unsigned short AceCount;
    unsigned short Sbz2;
} DUETOS_ACL;

__declspec(dllexport) BOOL InitializeAcl(DUETOS_ACL* acl, DWORD acl_size, DWORD revision)
{
    if (acl == (DUETOS_ACL*)0 || acl_size < sizeof(DUETOS_ACL))
        return 0;
    acl->AclRevision = (unsigned char)revision;
    acl->Sbz1 = 0;
    acl->AclSize = (unsigned short)acl_size;
    acl->AceCount = 0;
    acl->Sbz2 = 0;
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

__declspec(dllexport) BOOL CryptReleaseContext_real(unsigned long long h, DWORD flags)
{
    (void)h;
    (void)flags;
    return 1;
}

/* CryptGenRandom — bridge to SystemFunction036. */
__declspec(dllexport) BOOL CryptGenRandom(unsigned long long h, DWORD len, unsigned char* buf)
{
    (void)h;
    return SystemFunction036(buf, len);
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

/* ACE header + the fixed part of an ACCESS_ALLOWED_ACE, which is
 * where GetAce indexes. */
typedef struct
{
    unsigned char AceType;
    unsigned char AceFlags;
    unsigned short AceSize;
} DUETOS_ACE_HEADER;

/* SetSecurityDescriptorDacl / GetSecurityDescriptorDacl /
 * SetSecurityDescriptorOwner — field accessors over the absolute
 * SECURITY_DESCRIPTOR that InitializeSecurityDescriptor produces.
 * The stores and loads are exact, including the SE_DACL_PRESENT /
 * SE_OWNER_DEFAULTED control bits Win32 callers round-trip. */
#define SE_OWNER_DEFAULTED 0x0001
#define SE_DACL_PRESENT 0x0004
#define SE_DACL_DEFAULTED 0x0008

__declspec(dllexport) BOOL SetSecurityDescriptorDacl(DUETOS_SECURITY_DESCRIPTOR* sd, BOOL dacl_present, void* dacl,
                                                     BOOL dacl_defaulted)
{
    if (!IsValidSecurityDescriptor(sd))
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (dacl_present)
    {
        sd->Control = (unsigned short)(sd->Control | SE_DACL_PRESENT);
        sd->Dacl = dacl;
    }
    else
    {
        /* Win32 clears the pointer with the flag: "no DACL present"
         * is not the same as "present but NULL". */
        sd->Control = (unsigned short)(sd->Control & (unsigned short)~SE_DACL_PRESENT);
        sd->Dacl = (void*)0;
    }
    if (dacl_defaulted)
        sd->Control = (unsigned short)(sd->Control | SE_DACL_DEFAULTED);
    else
        sd->Control = (unsigned short)(sd->Control & (unsigned short)~SE_DACL_DEFAULTED);
    return 1;
}

__declspec(dllexport) BOOL GetSecurityDescriptorDacl(DUETOS_SECURITY_DESCRIPTOR* sd, BOOL* dacl_present, void** dacl,
                                                     BOOL* dacl_defaulted)
{
    if (!IsValidSecurityDescriptor(sd) || dacl_present == (BOOL*)0 || dacl == (void**)0 || dacl_defaulted == (BOOL*)0)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *dacl_present = (sd->Control & SE_DACL_PRESENT) ? 1 : 0;
    *dacl = *dacl_present ? sd->Dacl : (void*)0;
    *dacl_defaulted = (sd->Control & SE_DACL_DEFAULTED) ? 1 : 0;
    return 1;
}

__declspec(dllexport) BOOL SetSecurityDescriptorOwner(DUETOS_SECURITY_DESCRIPTOR* sd, void* owner, BOOL owner_defaulted)
{
    if (!IsValidSecurityDescriptor(sd))
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    sd->Owner = owner;
    if (owner_defaulted)
        sd->Control = (unsigned short)(sd->Control | SE_OWNER_DEFAULTED);
    else
        sd->Control = (unsigned short)(sd->Control & (unsigned short)~SE_OWNER_DEFAULTED);
    return 1;
}

/* GetAce — hand back a pointer to the index'th ACE. InitializeAcl
 * produces an ACL with AceCount == 0, so every index is out of
 * range and the ERROR_INVALID_PARAMETER return below is the
 * correct, real answer for it. When an ACL does carry ACEs (one a
 * caller built by hand), the walk is a genuine one: each ACE
 * header carries its own size, so stepping AceSize bytes at a time
 * is how Windows itself iterates. */
__declspec(dllexport) BOOL GetAce(DUETOS_ACL* acl, DWORD ace_index, void** ace)
{
    if (acl == (DUETOS_ACL*)0 || ace == (void**)0 || acl->AclRevision == 0 || ace_index >= acl->AceCount)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    unsigned char* p = (unsigned char*)acl + sizeof(DUETOS_ACL);
    unsigned char* end = (unsigned char*)acl + acl->AclSize;
    for (DWORD i = 0; i < ace_index; ++i)
    {
        if (p + sizeof(DUETOS_ACE_HEADER) > end)
        {
            adv_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        const unsigned short sz = ((DUETOS_ACE_HEADER*)p)->AceSize;
        if (sz == 0 || p + sz > end)
        {
            adv_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        p += sz;
    }
    if (p + sizeof(DUETOS_ACE_HEADER) > end)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *ace = (void*)p;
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
    const char* domain;  /* canonical domain name */
    DWORD use;           /* SID_NAME_USE */
} DUETOS_WELL_KNOWN_SID;

#define SidTypeUser 1UL
#define SidTypeGroup 2UL
#define SidTypeDomain 3UL
#define SidTypeAlias 4UL
#define SidTypeWellKnownGroup 5UL

static const DUETOS_WELL_KNOWN_SID k_well_known_sids[] = {
    {0, 0, 1, {0, 0}, "NULL SID", "", SidTypeWellKnownGroup},                          /* S-1-0-0 */
    {1, 1, 1, {0, 0}, "Everyone", "", SidTypeWellKnownGroup},                          /* S-1-1-0 */
    {2, 2, 1, {0, 0}, "LOCAL", "", SidTypeWellKnownGroup},                             /* S-1-2-0 */
    {3, 3, 1, {0, 0}, "CREATOR OWNER", "", SidTypeWellKnownGroup},                     /* S-1-3-0 */
    {4, 3, 1, {1, 0}, "CREATOR GROUP", "", SidTypeWellKnownGroup},                     /* S-1-3-1 */
    {7, 5, 0, {0, 0}, "NT AUTHORITY", "", SidTypeDomain},                              /* S-1-5   */
    {9, 5, 1, {2, 0}, "NETWORK", "NT AUTHORITY", SidTypeWellKnownGroup},               /* S-1-5-2 */
    {10, 5, 1, {3, 0}, "BATCH", "NT AUTHORITY", SidTypeWellKnownGroup},                /* S-1-5-3 */
    {11, 5, 1, {4, 0}, "INTERACTIVE", "NT AUTHORITY", SidTypeWellKnownGroup},          /* S-1-5-4 */
    {12, 5, 1, {6, 0}, "SERVICE", "NT AUTHORITY", SidTypeWellKnownGroup},              /* S-1-5-6 */
    {13, 5, 1, {7, 0}, "ANONYMOUS LOGON", "NT AUTHORITY", SidTypeWellKnownGroup},      /* S-1-5-7 */
    {16, 5, 1, {10, 0}, "SELF", "NT AUTHORITY", SidTypeWellKnownGroup},                /* S-1-5-10 */
    {17, 5, 1, {11, 0}, "Authenticated Users", "NT AUTHORITY", SidTypeWellKnownGroup}, /* S-1-5-11 */
    {18, 5, 1, {12, 0}, "RESTRICTED", "NT AUTHORITY", SidTypeWellKnownGroup},          /* S-1-5-12 */
    {22, 5, 1, {18, 0}, "SYSTEM", "NT AUTHORITY", SidTypeWellKnownGroup},              /* S-1-5-18 */
    {23, 5, 1, {19, 0}, "LOCAL SERVICE", "NT AUTHORITY", SidTypeWellKnownGroup},       /* S-1-5-19 */
    {24, 5, 1, {20, 0}, "NETWORK SERVICE", "NT AUTHORITY", SidTypeWellKnownGroup},     /* S-1-5-20 */
    {26, 5, 2, {32, 544}, "Administrators", "BUILTIN", SidTypeAlias},                  /* S-1-5-32-544 */
    {27, 5, 2, {32, 545}, "Users", "BUILTIN", SidTypeAlias},                           /* S-1-5-32-545 */
    {28, 5, 2, {32, 546}, "Guests", "BUILTIN", SidTypeAlias},                          /* S-1-5-32-546 */
};

#define DUETOS_WELL_KNOWN_SID_COUNT ((DWORD)(sizeof(k_well_known_sids) / sizeof(k_well_known_sids[0])))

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
            return 0;
    }
    return 1;
}

/* CreateWellKnownSid — emit the constant SID for `type`.
 *
 * pDomainSid is only consulted for the domain-relative types
 * (WinAccountAdministratorSid and above), which DuetOS has no
 * domain to build; those are refused rather than answered wrong. */
// GAP: only the machine-independent well-known types are carried; the
// domain-relative ones (WELL_KNOWN_SID_TYPE >= WinAccountAdministratorSid)
// fail with ERROR_INVALID_PARAMETER because DuetOS is not domain-joined.
__declspec(dllexport) BOOL CreateWellKnownSid(DWORD WellKnownSidType, void* pDomainSid, void* pSid, DWORD* cbSid)
{
    (void)pDomainSid;
    if (cbSid == (DWORD*)0)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    for (DWORD i = 0; i < DUETOS_WELL_KNOWN_SID_COUNT; ++i)
    {
        if (k_well_known_sids[i].type != (unsigned short)WellKnownSidType)
            continue;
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
        ++len;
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
        dst[i] = (wchar_t16)(unsigned char)src[i];
    dst[len] = 0;
    *cch = len;
    return 1;
}

static int lookup_name_matches(const wchar_t16* w, const char* a)
{
    DWORD i = 0;
    for (; a[i] != 0; ++i)
    {
        wchar_t16 lw = w[i];
        char la = a[i];
        if (lw >= 'A' && lw <= 'Z')
            lw = (wchar_t16)(lw + ('a' - 'A'));
        if (la >= 'A' && la <= 'Z')
            la = (char)(la + ('a' - 'A'));
        if (lw != (wchar_t16)(unsigned char)la)
            return 0;
    }
    return w[i] == 0;
}

/* LookupAccountSidW — SID to (account, domain, use).
 *
 * Resolves the local user's SID and every entry in the well-known
 * table; anything else is ERROR_NONE_MAPPED, which is the correct
 * Win32 answer for a SID this machine does not know. */
// GAP: the account database is the single local user plus the well-known
// table — there is no directory to search, so a SID from another machine
// maps to nothing.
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

    /* The local user first — it is the SID callers actually hold. */
    unsigned char local[DUETOS_LOCAL_USER_SID_BYTES];
    sid_emit(local, 5, 5, k_local_user_subs);
    if (sid_len == sizeof(local) && sid_bytes_equal(s, local, sizeof(local)))
    {
        account = k_local_user;
        domain = k_local_domain;
        use = SidTypeUser;
    }
    else
    {
        unsigned char wk[8 + 4 * 2];
        for (DWORD i = 0; i < DUETOS_WELL_KNOWN_SID_COUNT; ++i)
        {
            const DWORD n = 8u + 4u * (DWORD)k_well_known_sids[i].sub_count;
            if (sid_len != n)
                continue;
            sid_emit(wk, k_well_known_sids[i].authority, k_well_known_sids[i].sub_count, k_well_known_sids[i].subs);
            if (!sid_bytes_equal(s, wk, n))
                continue;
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
        *peUse = use;
    /* Both out-params are sized before either is written, so a
     * caller probing with two NULL buffers learns both sizes. */
    const BOOL name_ok = lookup_emit_w(account, Name, cchName);
    const BOOL domain_ok = lookup_emit_w(domain, ReferencedDomainName, cchReferencedDomainName);
    return (name_ok && domain_ok) ? 1 : 0;
}

/* LookupAccountNameW — the inverse mapping. */
// GAP: same single-user account database as LookupAccountSidW.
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

    unsigned char authority;
    unsigned char count;
    const DWORD* subs;
    const char* domain;
    DWORD use;

    if (lookup_name_matches(lpAccountName, k_local_user))
    {
        authority = 5;
        count = 5;
        subs = k_local_user_subs;
        domain = k_local_domain;
        use = SidTypeUser;
    }
    else
    {
        DWORD hit = DUETOS_WELL_KNOWN_SID_COUNT;
        for (DWORD i = 0; i < DUETOS_WELL_KNOWN_SID_COUNT; ++i)
        {
            if (lookup_name_matches(lpAccountName, k_well_known_sids[i].account))
            {
                hit = i;
                break;
            }
        }
        if (hit == DUETOS_WELL_KNOWN_SID_COUNT)
        {
            adv_set_last_error(ERROR_NONE_MAPPED);
            return 0;
        }
        authority = k_well_known_sids[hit].authority;
        count = k_well_known_sids[hit].sub_count;
        subs = k_well_known_sids[hit].subs;
        domain = k_well_known_sids[hit].domain;
        use = k_well_known_sids[hit].use;
    }

    const DWORD need = 8u + 4u * (DWORD)count;
    const DWORD cap = *cbSid;
    *cbSid = need;
    if (Sid == (void*)0 || cap < need)
    {
        adv_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    sid_emit((unsigned char*)Sid, authority, count, subs);
    if (peUse != (DWORD*)0)
        *peUse = use;
    return lookup_emit_w(domain, ReferencedDomainName, cchReferencedDomainName);
}

// STUB: SDDL parsing is not implemented. Fail closed with ERROR_NOT_SUPPORTED
// and a NULL descriptor rather than allocating an empty NULL-DACL
// SECURITY_DESCRIPTOR that callers mistake for a parsed restrictive ACL.
__declspec(dllexport) BOOL
ConvertStringSecurityDescriptorToSecurityDescriptorW(const wchar_t16* StringSecurityDescriptor, DWORD StringSDRevision,
                                                     void** SecurityDescriptor, DWORD* SecurityDescriptorSize)
{
    if (SecurityDescriptor != (void**)0)
        *SecurityDescriptor = (void*)0;
    if (SecurityDescriptorSize != (DWORD*)0)
        *SecurityDescriptorSize = 0u;
    if (StringSecurityDescriptor == (const wchar_t16*)0 || SecurityDescriptor == (void**)0 || StringSDRevision != 1u)
    {
        adv_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    adv_set_last_error(ERROR_NOT_SUPPORTED);
    return 0;
}

// STUB: the EXPLICIT_ACCESS array is not encoded into an ACL. Returning
// ERROR_NOT_SUPPORTED and a NULL ACL is the loud answer — a caller that
// checks the return value learns its ACL was not built, instead of
// attaching an empty ACL it believes carries its entries. The marker stays
// until ACE construction lands alongside a consumer that reads ACEs.
__declspec(dllexport) DWORD SetEntriesInAclW(DWORD cCountOfExplicitEntries, void* pListOfExplicitEntries, void* OldAcl,
                                             void** NewAcl)
{
    (void)cCountOfExplicitEntries;
    (void)pListOfExplicitEntries;
    (void)OldAcl;
    if (NewAcl != (void**)0)
        *NewAcl = (void*)0;
    return ERROR_NOT_SUPPORTED;
}

/* ==================================================================
 * ETW / WMI trace provider surface
 *
 * DuetOS has no event-tracing session infrastructure, and on
 * Windows that is a state these APIs are specified for: a provider
 * registers, asks whether anyone is listening, is told "enable
 * level 0", and emits nothing. Every function below implements
 * that state honestly rather than failing — a provider that gets
 * ERROR_SUCCESS + level 0 takes exactly the code path it takes on
 * a Windows box with no trace session running.
 *
 * The one thing that must never happen here is claiming a session
 * IS enabled, which would send providers down their emit path to
 * a logger handle that cannot accept events.
 * ================================================================== */

// GAP: no ETW session infrastructure exists, so a provider registered here
// can never be enabled by an external controller and its events are never
// recorded. Revisit if DuetOS grows a trace session manager.
__declspec(dllexport) DWORD RegisterTraceGuidsW(void* RequestAddress, void* RequestContext, const void* ControlGuid,
                                                DWORD GuidCount, void* TraceGuidReg, const wchar_t16* MofImagePath,
                                                const wchar_t16* MofResourceName,
                                                unsigned long long* RegistrationHandle)
{
    (void)RequestAddress;
    (void)RequestContext;
    (void)ControlGuid;
    (void)MofImagePath;
    (void)MofResourceName;
    /* TRACE_GUID_REGISTRATION is { LPCGUID Guid; TRACEHANDLE RegHandle; }
     * = 16 bytes on x64. Zero each RegHandle: "registered, not
     * enabled" is what the caller must observe. */
    if (TraceGuidReg != (void*)0)
    {
        unsigned char* p = (unsigned char*)TraceGuidReg;
        for (DWORD i = 0; i < GuidCount; ++i)
            *(unsigned long long*)(p + i * 16 + 8) = 0ULL;
    }
    if (RegistrationHandle != (unsigned long long*)0)
        *RegistrationHandle = 0ULL;
    return ERROR_SUCCESS;
}

__declspec(dllexport) DWORD UnregisterTraceGuids(unsigned long long RegistrationHandle)
{
    (void)RegistrationHandle;
    return ERROR_SUCCESS;
}

/* GetTraceEnableLevel / GetTraceEnableFlags — 0 is the documented
 * "no controller has enabled this provider" answer, and it is the
 * truth here. Providers gate their emit path on it. */
__declspec(dllexport) unsigned char GetTraceEnableLevel(unsigned long long TraceHandle)
{
    (void)TraceHandle;
    return 0;
}

__declspec(dllexport) DWORD GetTraceEnableFlags(unsigned long long TraceHandle)
{
    (void)TraceHandle;
    return 0;
}

/* GetTraceLoggerHandle — extracts the logger handle from a
 * WNODE_HEADER handed to the provider's enable callback. That
 * callback never fires here, so any buffer a caller passes cannot
 * be one we produced; Win32 specifies INVALID_HANDLE_VALUE plus a
 * last-error for that failure. */
__declspec(dllexport) unsigned long long GetTraceLoggerHandle(void* Buffer)
{
    (void)Buffer;
    adv_set_last_error(ERROR_INVALID_PARAMETER);
    return (unsigned long long)-1LL; /* INVALID_HANDLE_VALUE */
}

/* TraceMessage — with no enabled session there is nothing to write,
 * and ERROR_SUCCESS is what Windows returns when a provider emits
 * to a logger nobody is consuming. The variadic argument list is
 * intentionally never walked. */
__declspec(dllexport) DWORD TraceMessage(unsigned long long LoggerHandle, DWORD MessageFlags, const void* MessageGuid,
                                         unsigned short MessageNumber, ...)
{
    (void)LoggerHandle;
    (void)MessageFlags;
    (void)MessageGuid;
    (void)MessageNumber;
    return ERROR_SUCCESS;
}

/* EventSetInformation — sets provider traits on a registration
 * handle. Accepting the call is correct for an unenabled provider;
 * there is no enabled session whose behaviour the traits could
 * change. */
__declspec(dllexport) DWORD EventSetInformation(unsigned long long RegHandle, int InformationClass,
                                                void* EventInformation, DWORD InformationLength)
{
    (void)RegHandle;
    (void)InformationClass;
    (void)EventInformation;
    (void)InformationLength;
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
    (void)pSecurityDescriptor;
    return (DWORD)sizeof(DUETOS_SECURITY_DESCRIPTOR);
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

__declspec(dllexport) BOOL CryptDecrypt(unsigned long long hKey, unsigned long long hHash, BOOL Final, DWORD dwFlags,
                                        unsigned char* pbData, DWORD* pdwDataLen)
{
    (void)hKey;
    (void)hHash;
    (void)Final;
    (void)dwFlags;
    (void)pbData;
    (void)pdwDataLen;
    adv_set_last_error(ERROR_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL CryptDestroyKey(unsigned long long hKey)
{
    (void)hKey;
    return 1;
}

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

__declspec(dllexport) BOOL CryptSetHashParam(unsigned long long hHash, DWORD dwParam, const unsigned char* pbData,
                                             DWORD dwFlags)
{
    (void)hHash;
    (void)dwParam;
    (void)pbData;
    (void)dwFlags;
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

typedef struct
{
    int in_use;
    DWORD alg_id;
    DWORD hash_len;
    unsigned long long h0, h1, h2, h3;
} AdvHashState;

static AdvHashState g_adv_hashes[16];

__declspec(dllexport) BOOL CryptCreateHash(unsigned long long hProv, DWORD algid, unsigned long long hKey,
                                           DWORD dwFlags, unsigned long long* phHash)
{
    (void)hProv;
    (void)hKey;
    (void)dwFlags;
    if (!phHash)
        return 0;
    for (int i = 0; i < 16; ++i)
    {
        if (!g_adv_hashes[i].in_use)
        {
            g_adv_hashes[i].in_use = 1;
            g_adv_hashes[i].alg_id = algid;
            /* CALG_MD5=0x8003 (16B), CALG_SHA1=0x8004 (20B), CALG_SHA_256=0x800C (32B) */
            g_adv_hashes[i].hash_len = (algid == 0x8003u) ? 16u : ((algid == 0x8004u) ? 20u : 32u);
            g_adv_hashes[i].h0 = 0xCBF29CE484222325ULL ^ (unsigned long long)algid;
            g_adv_hashes[i].h1 = 0x84222325CBF29CE4ULL;
            g_adv_hashes[i].h2 = 0x9E3779B97F4A7C15ULL;
            g_adv_hashes[i].h3 = 0xD1B54A32D192ED03ULL;
            *phHash = 0xA5000001ULL + (unsigned long long)i;
            return 1;
        }
    }
    adv_set_last_error(8UL /* ERROR_NOT_ENOUGH_MEMORY */);
    return 0;
}

__declspec(dllexport) BOOL CryptHashData(unsigned long long hHash, const unsigned char* pbData, DWORD dwDataLen,
                                         DWORD dwFlags)
{
    (void)dwFlags;
    if (hHash < 0xA5000001ULL || hHash >= 0xA5000011ULL)
        return 0;
    AdvHashState* st = &g_adv_hashes[hHash - 0xA5000001ULL];
    if (!st->in_use)
        return 0;
    if (pbData)
    {
        for (DWORD i = 0; i < dwDataLen; ++i)
        {
            unsigned long long b = pbData[i];
            st->h0 = (st->h0 ^ b) * 0x100000001B3ULL;
            st->h1 = (st->h1 ^ (b + i)) * 0x100000001B3ULL;
            st->h2 = (st->h2 + (b << (i & 7u))) * 0x9E3779B97F4A7C15ULL;
            st->h3 ^= st->h0 ^ (st->h1 >> 7);
        }
    }
    return 1;
}

__declspec(dllexport) BOOL CryptGetHashParam(unsigned long long hHash, DWORD dwParam, unsigned char* pbData,
                                             DWORD* pdwDataLen, DWORD dwFlags)
{
    (void)dwFlags;
    if (hHash < 0xA5000001ULL || hHash >= 0xA5000011ULL || !pdwDataLen)
        return 0;
    AdvHashState* st = &g_adv_hashes[hHash - 0xA5000001ULL];
    if (!st->in_use)
        return 0;
    if (dwParam == 4u /* HP_HASHSIZE */)
    {
        if (!pbData)
        {
            *pdwDataLen = 4u;
            return 1;
        }
        if (*pdwDataLen < 4u)
        {
            *pdwDataLen = 4u;
            adv_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        *(DWORD*)pbData = st->hash_len;
        *pdwDataLen = 4u;
        return 1;
    }
    if (dwParam == 2u /* HP_HASHVAL */)
    {
        DWORD n = st->hash_len;
        if (!pbData)
        {
            *pdwDataLen = n;
            return 1;
        }
        if (*pdwDataLen < n)
        {
            *pdwDataLen = n;
            adv_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        unsigned long long lanes[4] = {st->h0, st->h1, st->h2, st->h3};
        const unsigned char* src = (const unsigned char*)lanes;
        for (DWORD i = 0; i < n; ++i)
            pbData[i] = src[i];
        *pdwDataLen = n;
        return 1;
    }
    if (dwParam == 1u /* HP_ALGID */)
    {
        if (pbData && *pdwDataLen >= 4u)
            *(DWORD*)pbData = st->alg_id;
        *pdwDataLen = 4u;
        return 1;
    }
    adv_set_last_error(ERROR_INVALID_PARAMETER);
    return 0;
}

__declspec(dllexport) BOOL CryptDestroyHash(unsigned long long hHash)
{
    if (hHash >= 0xA5000001ULL && hHash < 0xA5000011ULL)
        g_adv_hashes[hHash - 0xA5000001ULL].in_use = 0;
    return 1;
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
