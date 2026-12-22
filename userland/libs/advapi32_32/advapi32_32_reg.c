/*
 * userland/libs/advapi32_32/advapi32_32_reg.c
 *
 * The Reg* family of the i386 (PE32) advapi32.dll companion, driven
 * by the kernel-owned Win32 registry over SYS_REGISTRY (130).
 *
 * Before this slice the four registry exports this DLL shipped were
 * constant-returners: RegOpenKeyExA always reported
 * ERROR_FILE_NOT_FOUND, RegQueryValueExA always reported a zero-byte
 * value of type REG_NONE, and RegEnumKeyExA always reported
 * ERROR_NO_MORE_ITEMS. A PE32 that stores its settings in the
 * registry saw an empty, unwritable hive.
 *
 * Design note — why the syscall and not a DLL-local tree:
 * `userland/libs/advapi32/advapi32.c` (the PE32+ sibling) carries its
 * own static registry that the kernel's tree is kept in sync with by
 * hand; registry.h's header comment calls that duplication
 * intentional-but-temporary. CLAUDE.md's "one source of truth per
 * resource" rule points the other way, and the kernel tree is the
 * strictly better one anyway: it is mutable (the sidecar value pool),
 * it persists to REGISTRY.HIV, and its mutation path is cap-gated on
 * kCapFsWrite. So the 32-bit port does not grow a third copy of the
 * tree — it calls the kernel.
 *
 * Two consequences of that choice, both marked at the call sites:
 *
 *  1. The kernel stores REG_SZ payloads as NARROW ASCII (see the
 *     kRegKeys table in kernel/subsystems/win32/registry.cpp:
 *     "DuetOS\0" is 7 bytes, not 14). The W entry points therefore
 *     transcode on BOTH edges — wide in on set, wide out on query —
 *     so an A caller and a W caller each see their own encoding and
 *     the stored form stays uniform.
 *
 *  2. A process may hold at most Process::kWin32RegistryCap == 8 open
 *     keys. RegCloseKey returns slots, so a caller that closes what it
 *     opens is unaffected; one that leaks handles runs out.
 */

#if !defined(DUETOS_WAVE25_HOST_TEST) && !defined(DUETOS_ADVAPI32_32_REG_HOST_TEST)
#include "../common/duet32_syscall.h"
#endif

#ifdef DUETOS_ADVAPI32_32_REG_HOST_TEST
typedef unsigned long long adv32_uarg_t;
#else
typedef unsigned adv32_uarg_t;
#endif

typedef unsigned int DWORD;
typedef int BOOL;
typedef void* HANDLE;
typedef HANDLE HKEY;
typedef long LONG;
typedef unsigned long LSTATUS;
typedef unsigned char BYTE;
typedef unsigned short wchar_t16;

#define SYS_REGISTRY 130

/* Sub-op selectors — mirror
 * duetos::subsystems::win32::registry::kOp* (registry.h). Stable ABI:
 * once a shipped DLL uses one of these the value is locked. */
#define REG_OP_OPEN 1
#define REG_OP_CLOSE 2
#define REG_OP_QUERY_VALUE 3
#define REG_OP_SET_VALUE 4
#define REG_OP_DELETE_VALUE 5
#define REG_OP_FLUSH 6
#define REG_OP_ENUM_VALUE 7
#define REG_OP_QUERY_KEY 8
#define REG_OP_ENUM_KEY 9
#define REG_OP_CREATE_KEY 10
#define REG_OP_DELETE_KEY 11
#define REG_OP_QUERY_KEY_INFO_EX 13
#define REG_OP_SET_KEY_CLASS 14

/* NTSTATUS values SYS_REGISTRY reports (registry.cpp). */
#define NT_SUCCESS_ 0x00000000u
#define NT_OBJECT_NAME_NOT_FOUND 0xC0000034u
#define NT_INVALID_HANDLE 0xC0000008u
#define NT_INVALID_PARAMETER 0xC000000Du
#define NT_BUFFER_TOO_SMALL 0xC0000023u
#define NT_INSUFFICIENT_RESOURCES 0xC000009Au
#define NT_ACCESS_DENIED 0xC0000022u
#define NT_NO_MORE_ENTRIES 0x8000001Au
#define NT_CANNOT_DELETE 0xC0000121u
#define NT_KEY_DELETED 0xC000017Cu
#define NT_REGISTRY_IO_FAILED 0xC000014Du

/* Win32 error codes. */
#define ERROR_SUCCESS 0UL
#define ERROR_FILE_NOT_FOUND 2UL
#define ERROR_ACCESS_DENIED 5UL
#define ERROR_INVALID_HANDLE 6UL
#define ERROR_OUTOFMEMORY 14UL
#define ERROR_INVALID_PARAMETER 87UL
#define ERROR_MORE_DATA 234UL
#define ERROR_NO_MORE_ITEMS 259UL
#define ERROR_UNSUPPORTED_TYPE 1630UL
#define ERROR_REGISTRY_IO_FAILED 1016UL
#define ERROR_KEY_DELETED 1018UL

#define REG_NONE 0u
#define REG_SZ 1u
#define REG_EXPAND_SZ 2u
#define REG_BINARY 3u
#define REG_DWORD 4u
#define REG_MULTI_SZ 7u
#define REG_QWORD 11u

/* RegGetValue RRF_* restriction & behaviour flags. */
#define RRF_RT_REG_NONE 0x00000001u
#define RRF_RT_REG_SZ 0x00000002u
#define RRF_RT_REG_EXPAND_SZ 0x00000004u
#define RRF_RT_REG_BINARY 0x00000008u
#define RRF_RT_REG_DWORD 0x00000010u
#define RRF_RT_REG_MULTI_SZ 0x00000020u
#define RRF_RT_REG_QWORD 0x00000040u
#define RRF_RT_ANY 0x0000FFFFu
#define RRF_NOEXPAND 0x10000000u
#define RRF_ZEROONFAILURE 0x20000000u

/* Registry REGSAM access rights. */
#define REG_KEY_QUERY_VALUE 0x0001u
#define REG_KEY_SET_VALUE 0x0002u
#define REG_KEY_CREATE_SUB_KEY 0x0004u
#define REG_KEY_ENUMERATE_SUB_KEYS 0x0008u
#define REG_KEY_NOTIFY 0x0010u
#define REG_KEY_READ 0x00020019u
#define REG_KEY_WRITE 0x00020006u
#define REG_KEY_ALL_ACCESS 0x000F003Fu
#define REG_DELETE_ACCESS 0x00010000u
#define REG_MAXIMUM_ALLOWED 0x02000000u
#define REG_GENERIC_ALL 0x10000000u
#define REG_GENERIC_WRITE 0x40000000u
#define REG_GENERIC_READ 0x80000000u

/* RegCreateKeyEx disposition out-values. */
#define REG_CREATED_NEW_KEY 1UL
#define REG_OPENED_EXISTING_KEY 2UL

/* Bounded by the kernel's own limits: kSidecarNameMax (64) for value
 * names, and the 256-byte path scratch CopyUserAsciiPath uses. */
#define REG_NAME_MAX 64
#define REG_PATH_MAX 256
/* Key class strings are at most 63 ASCII chars (kernel kRegClassMax). */
#define REG_CLASS_MAX 64
#define REG_HANDLE_RIGHTS_CAP 16

/* ------------------------------------------------------------------
 * Wave 25 pure helpers (RRF_* filtering, %VAR% expansion, REGSAM)
 * ------------------------------------------------------------------ */

static inline DWORD reg_rrf_bit_for_type(DWORD type)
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
        return 0u;
    }
}

/* Win32 contract: requesting RRF_RT_REG_EXPAND_SZ without RRF_NOEXPAND
 * (unless RRF_RT_ANY is specified) is invalid because automatic expansion
 * converts REG_EXPAND_SZ to REG_SZ. */
static inline LSTATUS reg_rrf_validate_flags(DWORD flags)
{
    const DWORD wanted = flags & RRF_RT_ANY;
    const int no_expand = ((flags & RRF_NOEXPAND) != 0u) ? 1 : 0;
    if (!no_expand && wanted != RRF_RT_ANY && (wanted & RRF_RT_REG_EXPAND_SZ) != 0u)
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static inline int reg_rrf_type_allowed(DWORD flags, DWORD actual_type)
{
    const DWORD wanted = flags & RRF_RT_ANY;
    if (wanted == 0u || wanted == RRF_RT_ANY)
        return 1;
    return ((wanted & reg_rrf_bit_for_type(actual_type)) != 0u) ? 1 : 0;
}

static inline int reg_ascii_ieq_n(const char* a, DWORD alen, const char* b)
{
    DWORD i = 0u;
    for (; i < alen && b[i] != '\0'; ++i)
    {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z')
            ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z')
            cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb)
            return 0;
    }
    return (i == alen && b[i] == '\0') ? 1 : 0;
}

static inline const char* reg_lookup_env_a(const char* name, DWORD len)
{
    static const struct
    {
        const char* k;
        const char* v;
    } k_env[] = {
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
    if (!name || len == 0u || len >= 64u)
        return (const char*)0;
    for (unsigned i = 0u; i < (unsigned)(sizeof(k_env) / sizeof(k_env[0])); ++i)
    {
        if (reg_ascii_ieq_n(name, len, k_env[i].k))
            return k_env[i].v;
    }
    return (const char*)0;
}

/* Expand %VAR% tokens in a narrow REG_EXPAND_SZ buffer. Unknown tokens
 * remain verbatim per Win32. Always NUL-terminates dst (truncating if it
 * does not fit); returns the byte length the full expansion needs,
 * including the terminating NUL. A return value greater than dst_cap
 * means dst was truncated and the caller must report ERROR_MORE_DATA. */
static inline DWORD reg_expand_env_a(const char* src, DWORD src_len, char* dst, DWORD dst_cap)
{
    if (!dst || dst_cap == 0u)
        return 0u;
    if (!src)
    {
        dst[0] = '\0';
        return 1u;
    }
    DWORD in_pos = 0u;
    DWORD out_pos = 0u;
    while (in_pos < src_len && src[in_pos] != '\0')
    {
        if (src[in_pos] == '%')
        {
            DWORD close = in_pos + 1u;
            while (close < src_len && src[close] != '\0' && src[close] != '%')
                ++close;
            if (close < src_len && src[close] == '%' && close > in_pos + 1u)
            {
                const char* val = reg_lookup_env_a(src + in_pos + 1u, close - (in_pos + 1u));
                if (val)
                {
                    for (DWORD k = 0u; val[k] != '\0'; ++k)
                    {
                        if (out_pos + 1u < dst_cap)
                            dst[out_pos] = val[k];
                        ++out_pos;
                    }
                    in_pos = close + 1u;
                    continue;
                }
            }
        }
        if (out_pos + 1u < dst_cap)
            dst[out_pos] = src[in_pos];
        ++out_pos;
        ++in_pos;
    }
    /* out_pos now counts every byte the full expansion needs (sans NUL). */
    dst[(out_pos + 1u <= dst_cap) ? out_pos : (dst_cap - 1u)] = '\0';
    return out_pos + 1u;
}

typedef struct
{
    unsigned handle; /* 0 == free slot */
    DWORD granted;
} RegHandleRightsSlot;

typedef struct
{
    RegHandleRightsSlot slots[REG_HANDLE_RIGHTS_CAP];
} RegHandleRightsTable;

static inline DWORD reg_normalize_access(DWORD requested)
{
    if (requested == 0u || (requested & REG_MAXIMUM_ALLOWED) != 0u || (requested & REG_GENERIC_ALL) != 0u)
        return REG_KEY_ALL_ACCESS;
    DWORD granted = requested & 0x001FFFFFu;
    if ((requested & REG_GENERIC_READ) != 0u)
        granted |= REG_KEY_READ;
    if ((requested & REG_GENERIC_WRITE) != 0u)
        granted |= REG_KEY_WRITE;
    return granted;
}

/* Returns 1 when the handle's rights are tracked (or it needs no tracking),
 * 0 when the table is full. Fail closed: a full table never evicts another
 * handle's rights (an evicted handle would read as untracked and pass
 * through to the kernel with full access); the caller must close the new
 * handle and report an error instead. */
static inline int reg_rights_record(RegHandleRightsTable* tbl, unsigned handle, DWORD requested)
{
    if (!tbl || handle == 0u || handle >= 0x80000000u)
        return 1;
    const DWORD granted = reg_normalize_access(requested);
    int free_idx = -1;
    for (int i = 0; i < REG_HANDLE_RIGHTS_CAP; ++i)
    {
        if (tbl->slots[i].handle == handle)
        {
            tbl->slots[i].granted = granted;
            return 1;
        }
        if (free_idx < 0 && tbl->slots[i].handle == 0u)
            free_idx = i;
    }
    if (free_idx < 0)
        return 0;
    tbl->slots[free_idx].handle = handle;
    tbl->slots[free_idx].granted = granted;
    return 1;
}

static inline void reg_rights_remove(RegHandleRightsTable* tbl, unsigned handle)
{
    if (!tbl || handle == 0u)
        return;
    for (int i = 0; i < REG_HANDLE_RIGHTS_CAP; ++i)
    {
        if (tbl->slots[i].handle == handle)
        {
            tbl->slots[i].handle = 0u;
            tbl->slots[i].granted = 0u;
            return;
        }
    }
}

/* Check whether `handle` holds all bits in `required_mask`. Predefined root
 * keys (>= 0x80000000) and untracked handles pass through to the kernel. */
static inline int reg_rights_check(const RegHandleRightsTable* tbl, unsigned handle, DWORD required_mask)
{
    if (!tbl || handle == 0u || handle >= 0x80000000u)
        return 1;
    for (int i = 0; i < REG_HANDLE_RIGHTS_CAP; ++i)
    {
        if (tbl->slots[i].handle == handle)
            return ((tbl->slots[i].granted & required_mask) == required_mask) ? 1 : 0;
    }
    return 1;
}

static inline int reg_rights_can_delete(const RegHandleRightsTable* tbl, unsigned handle)
{
    if (!tbl || handle == 0u || handle >= 0x80000000u)
        return 1;
    for (int i = 0; i < REG_HANDLE_RIGHTS_CAP; ++i)
    {
        if (tbl->slots[i].handle == handle)
        {
            const DWORD g = tbl->slots[i].granted;
            return ((g & (REG_KEY_CREATE_SUB_KEY | REG_KEY_SET_VALUE | REG_DELETE_ACCESS)) != 0u) ? 1 : 0;
        }
    }
    return 1;
}

/* Widen `n` narrow ASCII bytes stored at buf[n .. 2n) into little-endian
 * UTF-16 code units at buf[0 .. 2n), in place. Reading ahead of writing
 * is safe: unit i writes bytes 2i and 2i+1, and the not-yet-read source
 * bytes start at n+i+1 > 2i+1 for every i < n. Used when a text value
 * is too large to stage on the stack. */
static inline void reg_widen_tail_inplace(BYTE* buf, DWORD n)
{
    for (DWORD i = 0u; i < n; ++i)
    {
        const BYTE c = buf[n + i];
        buf[2u * i] = c;
        buf[2u * i + 1u] = 0u;
    }
}

#ifndef DUETOS_WAVE25_HOST_TEST

static RegHandleRightsTable s_reg_rights;

/* ------------------------------------------------------------------
 * Local helpers
 * ------------------------------------------------------------------ */

static LSTATUS reg_status_to_win32(int raw)
{
    switch ((unsigned)raw)
    {
    case NT_SUCCESS_:
        return ERROR_SUCCESS;
    case NT_OBJECT_NAME_NOT_FOUND:
        return ERROR_FILE_NOT_FOUND;
    case NT_INVALID_HANDLE:
        return ERROR_INVALID_HANDLE;
    case NT_BUFFER_TOO_SMALL:
        return ERROR_MORE_DATA;
    case NT_INSUFFICIENT_RESOURCES:
        return ERROR_OUTOFMEMORY;
    case NT_ACCESS_DENIED:
    case NT_CANNOT_DELETE: /* key still has subkeys */
        return ERROR_ACCESS_DENIED;
    case NT_KEY_DELETED:
        return ERROR_KEY_DELETED;
    case NT_REGISTRY_IO_FAILED:
        return ERROR_REGISTRY_IO_FAILED;
    case NT_NO_MORE_ENTRIES:
        return ERROR_NO_MORE_ITEMS;
    default:
        return ERROR_INVALID_PARAMETER;
    }
}

/* Flatten UTF-16 into a bounded ASCII buffer; non-ASCII code units
 * become '?'. Always NUL-terminates. */
/* Class strings only: a class is not a name, so '?' substitution is harmless. Names
 * go through reg_w_to_a_strict. */
static void reg_class_to_a(const wchar_t16* src, char* dst, unsigned cap)
{
    unsigned i = 0;
    for (; i + 1 < cap && src[i] != 0; ++i)
    {
        const wchar_t16 c = src[i];
        dst[i] = (c > 0 && c < 0x7F) ? (char)c : '?';
    }
    dst[i] = '\0';
}

/* Strict UTF-16 -> ASCII narrowing: fails closed on any non-ASCII code unit
 * (>= 0x7F) or buffer truncation rather than substituting '?' or clipping. */
static int reg_w_to_a_strict(const wchar_t16* src, char* dst, unsigned cap)
{
    if (cap == 0)
        return 0;
    if (!src)
    {
        dst[0] = '\0';
        return 1;
    }
    unsigned i = 0;
    for (; src[i] != 0; ++i)
    {
        if (i + 1u >= cap || src[i] >= 0x7Fu)
        {
            dst[0] = '\0';
            return 0;
        }
        dst[i] = (char)src[i];
    }
    dst[i] = '\0';
    return 1;
}

/* Widen `n` ASCII bytes into `dst`, which holds `cap` wchar_t16
 * slots. Returns the number of code units written (excluding any
 * terminator the source carried). */
static unsigned reg_a_to_w(const char* src, unsigned n, wchar_t16* dst, unsigned cap)
{
    unsigned i = 0;
    for (; i < n && i < cap; ++i)
        dst[i] = (wchar_t16)(unsigned char)src[i];
    return i;
}

/* True for the REG_* types whose payload is text and therefore has a
 * different byte length in the A and W worlds. */
static int reg_type_is_text(DWORD type)
{
    return type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ;
}

/* Widest payload the kernel's mutable tier accepts (kSidecarDataMax);
 * also comfortably above every static value it ships. Doubles as the
 * narrow staging buffer size for the W entry points. */
#define REG_DATA_MAX 256

/* i386 CODEGEN TRAP — do not "simplify" the staging buffers below
 * back into `unsigned long long`.
 *
 * SYS_REGISTRY writes several of its out-slots as u64s, so the
 * obvious spelling for a staging local is `unsigned long long`. On
 * i386 that local wants 8-byte alignment, the incoming __stdcall
 * frame only guarantees 4, and clang responds by realigning the stack
 * — which pins EBP as a frame pointer. duet_syscall6 needs EBP: it is
 * the only register left for arg6 once EAX/EBX/ECX/EDX/ESI/EDI are
 * bound. The result is a hard "inline assembly requires more
 * registers than available" at every six-argument call site in the
 * translation unit.
 *
 * Every u64 the kernel writes is therefore staged as a pair of
 * 4-byte-aligned u32s: [0] is the low half, [1] the high half. The
 * kernel copies these slots with CopyToUser (a byte copy), so it has
 * no alignment expectation of its own. */
#define REG_LO 0
#define REG_HI 1

/* ------------------------------------------------------------------
 * Open / close / flush
 * ------------------------------------------------------------------ */

static LSTATUS reg_open(HKEY parent, const char* subkey, HKEY* out)
{
    if (!out)
        return ERROR_INVALID_PARAMETER;
    *out = (HKEY)0;
    unsigned slot[2] = {0, 0};
    const char* path = subkey ? subkey : "";
    const int rv = duet_syscall4(SYS_REGISTRY, REG_OP_OPEN, (unsigned)(unsigned long)parent,
                                 (unsigned)(unsigned long)path, (unsigned)(unsigned long)slot);
    const LSTATUS st = reg_status_to_win32(rv);
    if (st == ERROR_SUCCESS)
    {
        /* Registry handles live in [0x600, 0x608) —
         * Process::kWin32RegistryBase — so the 64-bit slot the kernel
         * writes always fits an i386 HKEY without loss. */
        *out = (HKEY)(unsigned long)slot[REG_LO];
    }
    return st;
}

__declspec(dllexport) LONG __stdcall RegCloseKey(HKEY key);

__declspec(dllexport) LONG __stdcall RegOpenKeyExA(HKEY key, const char* subkey, DWORD opts, DWORD access, HKEY* out)
{
    (void)opts;
    const LSTATUS st = reg_open(key, subkey, out);
    if (st == ERROR_SUCCESS && out && *out)
    {
        if (!reg_rights_record(&s_reg_rights, (unsigned)(unsigned long)*out, access))
        {
            (void)RegCloseKey(*out);
            *out = (HKEY)0;
            return (LONG)ERROR_OUTOFMEMORY;
        }
    }
    return (LONG)st;
}

__declspec(dllexport) LONG __stdcall RegOpenKeyExW(HKEY key, const wchar_t16* subkey, DWORD opts, DWORD access,
                                                   HKEY* out)
{
    char path[REG_PATH_MAX];
    if (!reg_w_to_a_strict(subkey, path, sizeof(path)))
    {
        if (out)
            *out = (HKEY)0;
        return (LONG)ERROR_FILE_NOT_FOUND;
    }
    return RegOpenKeyExA(key, path, opts, access, out);
}

__declspec(dllexport) LONG __stdcall RegOpenKeyA(HKEY key, const char* subkey, HKEY* out)
{
    return RegOpenKeyExA(key, subkey, 0, REG_KEY_ALL_ACCESS, out);
}

__declspec(dllexport) LONG __stdcall RegOpenKeyW(HKEY key, const wchar_t16* subkey, HKEY* out)
{
    return RegOpenKeyExW(key, subkey, 0, REG_KEY_ALL_ACCESS, out);
}

__declspec(dllexport) LONG __stdcall RegCloseKey(HKEY key)
{
    /* Closing a predefined root is a Win32 no-op success — those are
     * sentinels, not slots, and the kernel reports
     * STATUS_INVALID_HANDLE for them. */
    const unsigned raw = (unsigned)(unsigned long)key;
    if (raw >= 0x80000000u)
        return (LONG)ERROR_SUCCESS;
    reg_rights_remove(&s_reg_rights, raw);
    return (LONG)reg_status_to_win32(duet_syscall2(SYS_REGISTRY, REG_OP_CLOSE, raw));
}

__declspec(dllexport) LONG __stdcall RegFlushKey(HKEY key)
{
    /* The kernel saves REGISTRY.HIV on every mutation; the flush op
     * validates the key (open handle or predefined root), retries a save
     * that failed, and reports ERROR_REGISTRY_IO_FAILED if the disk copy
     * still does not match. */
    const unsigned raw = (unsigned)(unsigned long)key;
    return (LONG)reg_status_to_win32(duet_syscall2(SYS_REGISTRY, REG_OP_FLUSH, raw));
}

/* ------------------------------------------------------------------
 * Value query
 * ------------------------------------------------------------------ */

/* Raw query against the kernel tree. `cap` is the byte capacity of
 * `buf` (which may be null for a size-only probe). On any status that
 * carries metadata the kernel writes a packed u64 whose low half is
 * the REG_* type and whose high half is the byte count the value
 * actually needs; both are surfaced through the out params. */
static LSTATUS reg_query_raw(HKEY key, const char* name, DWORD* type_out, BYTE* buf, DWORD cap, DWORD* need_out)
{
    unsigned packed[2] = {0, 0};
    const int rv = duet_syscall6(SYS_REGISTRY, REG_OP_QUERY_VALUE, (unsigned)(unsigned long)key,
                                 (unsigned)(unsigned long)(name ? name : ""), (unsigned)(unsigned long)buf, cap,
                                 (unsigned)(unsigned long)packed);
    const LSTATUS st = reg_status_to_win32(rv);
    if (st == ERROR_SUCCESS || st == ERROR_MORE_DATA)
    {
        if (type_out)
            *type_out = (DWORD)packed[REG_LO];
        if (need_out)
            *need_out = (DWORD)packed[REG_HI];
    }
    return st;
}

__declspec(dllexport) LONG __stdcall RegQueryValueExA(HKEY key, const char* name, DWORD* reserved, DWORD* type,
                                                      BYTE* data, DWORD* cb)
{
    (void)reserved;
    const DWORD cap = (cb && data) ? *cb : 0;
    DWORD need = 0;
    DWORD local_type = REG_NONE;
    const LSTATUS st = reg_query_raw(key, name, &local_type, data, cap, &need);
    if (st == ERROR_SUCCESS || st == ERROR_MORE_DATA)
    {
        if (type)
            *type = local_type;
        if (cb)
            *cb = need;
    }
    return (LONG)st;
}

__declspec(dllexport) LONG __stdcall RegQueryValueExW(HKEY key, const wchar_t16* name, DWORD* reserved, DWORD* type,
                                                      BYTE* data, DWORD* cb)
{
    (void)reserved;
    char aname[REG_NAME_MAX];
    if (!reg_w_to_a_strict(name, aname, sizeof(aname)))
        return (LONG)ERROR_FILE_NOT_FOUND;

    /* Stage through a narrow buffer: the kernel's payloads are ASCII
     * (see the file header), so a text value has to be widened before
     * it can satisfy a W caller, and the caller's byte budget is in
     * wide bytes. Non-text types pass straight through. */
    BYTE stage[REG_DATA_MAX];
    DWORD need = 0;
    DWORD local_type = REG_NONE;
    LSTATUS st = reg_query_raw(key, aname, &local_type, stage, (DWORD)sizeof(stage), &need);
    if (st != ERROR_SUCCESS && st != ERROR_MORE_DATA)
        return (LONG)st;
    if (type)
        *type = local_type;

    if (!reg_type_is_text(local_type))
    {
        const DWORD cap = (cb && data) ? *cb : 0;
        if (cb)
            *cb = need;
        if (!data)
            return (LONG)ERROR_SUCCESS;
        if (st == ERROR_MORE_DATA || cap < need)
            return (LONG)ERROR_MORE_DATA;
        for (DWORD i = 0; i < need; ++i)
            data[i] = stage[i];
        return (LONG)ERROR_SUCCESS;
    }

    const DWORD wide_bytes = need * 2u;
    const DWORD cap = (cb && data) ? *cb : 0;
    if (cb)
        *cb = wide_bytes;
    if (!data)
        return (LONG)ERROR_SUCCESS;
    if (cap < wide_bytes)
        return (LONG)ERROR_MORE_DATA;
    if (st == ERROR_MORE_DATA)
    {
        /* The value did not fit the stack stage. The caller's buffer is
         * wide_bytes long, so fetch the narrow bytes straight into its
         * upper half and widen them in place into the whole buffer. */
        DWORD need2 = 0;
        DWORD type2 = REG_NONE;
        BYTE* tail = data + need;
        if (reg_query_raw(key, aname, &type2, tail, need, &need2) != ERROR_SUCCESS || need2 != need)
            return (LONG)ERROR_MORE_DATA;
        reg_widen_tail_inplace(data, need);
        return (LONG)ERROR_SUCCESS;
    }
    (void)reg_a_to_w((const char*)stage, need, (wchar_t16*)data, need);
    return (LONG)ERROR_SUCCESS;
}

static void reg_zero_on_fail(DWORD flags, void* data, const DWORD* cb)
{
    if ((flags & RRF_ZEROONFAILURE) != 0u && data && cb)
    {
        BYTE* b = (BYTE*)data;
        const DWORD n = *cb;
        for (DWORD i = 0u; i < n; ++i)
            b[i] = 0u;
    }
}

/* RegGetValueA / RegGetValueW — open-less convenience query enforcing
 * RRF_RT_* type masks, RRF_NOEXPAND (%VAR% expansion on REG_EXPAND_SZ
 * when unset), and RRF_ZEROONFAILURE. */
static LONG reg_get_value_common(HKEY key, const char* subkey, const char* value, DWORD flags, DWORD* type, void* data,
                                 DWORD* cb, int wide_out)
{
    const LSTATUS flag_st = reg_rrf_validate_flags(flags);
    if (flag_st != ERROR_SUCCESS)
    {
        reg_zero_on_fail(flags, data, cb);
        return (LONG)flag_st;
    }
    HKEY scoped = key;
    int opened = 0;
    if (subkey && subkey[0])
    {
        const LSTATUS st = reg_open(key, subkey, &scoped);
        if (st != ERROR_SUCCESS)
        {
            reg_zero_on_fail(flags, data, cb);
            return (LONG)st;
        }
        opened = 1;
    }

    BYTE stage[REG_DATA_MAX];
    DWORD need = 0u;
    DWORD local_type = REG_NONE;
    const LSTATUS qst = reg_query_raw(scoped, value, &local_type, stage, (DWORD)sizeof(stage), &need);
    if (opened)
        (void)RegCloseKey(scoped);
    if (qst != ERROR_SUCCESS && qst != ERROR_MORE_DATA)
    {
        reg_zero_on_fail(flags, data, cb);
        return (LONG)qst;
    }

    char expanded[REG_DATA_MAX];
    const BYTE* active = stage;
    DWORD active_len = (need <= (DWORD)sizeof(stage)) ? need : (DWORD)sizeof(stage);
    int expand_overflow = 0;
    if (local_type == REG_EXPAND_SZ && (flags & RRF_NOEXPAND) == 0u)
    {
        active_len = reg_expand_env_a((const char*)stage, active_len, expanded, (DWORD)sizeof(expanded));
        active = (const BYTE*)expanded;
        local_type = REG_SZ;
        need = active_len;
        /* The expansion needs more than the staging buffer holds: report
         * the required size and ERROR_MORE_DATA, never a truncated string. */
        if (active_len > (DWORD)sizeof(expanded))
            expand_overflow = 1;
    }

    if (!reg_rrf_type_allowed(flags, local_type))
    {
        reg_zero_on_fail(flags, data, cb);
        return (LONG)ERROR_UNSUPPORTED_TYPE;
    }

    if (type)
        *type = local_type;

    const int is_text = reg_type_is_text(local_type);
    const DWORD out_bytes = (wide_out && is_text) ? (need * 2u) : need;
    if (!cb)
        return (LONG)ERROR_SUCCESS;
    const DWORD cap = *cb;
    *cb = out_bytes;
    if (!data)
        return (LONG)ERROR_SUCCESS;
    if (qst == ERROR_MORE_DATA || expand_overflow || cap < out_bytes)
    {
        if ((flags & RRF_ZEROONFAILURE) != 0u)
        {
            BYTE* b = (BYTE*)data;
            for (DWORD i = 0u; i < cap; ++i)
                b[i] = 0u;
        }
        return (LONG)ERROR_MORE_DATA;
    }
    if (wide_out && is_text)
    {
        (void)reg_a_to_w((const char*)active, active_len, (wchar_t16*)data, active_len);
    }
    else
    {
        BYTE* dst = (BYTE*)data;
        for (DWORD i = 0u; i < active_len; ++i)
            dst[i] = active[i];
    }
    return (LONG)ERROR_SUCCESS;
}

__declspec(dllexport) LONG __stdcall RegGetValueA(HKEY key, const char* subkey, const char* value, DWORD flags,
                                                  DWORD* type, void* data, DWORD* cb)
{
    return reg_get_value_common(key, subkey, value, flags, type, data, cb, 0);
}

__declspec(dllexport) LONG __stdcall RegGetValueW(HKEY key, const wchar_t16* subkey, const wchar_t16* value,
                                                  DWORD flags, DWORD* type, void* data, DWORD* cb)
{
    char path[REG_PATH_MAX];
    char aname[REG_NAME_MAX];
    const char* sub_a = (const char*)0;
    int ok = 1;
    if (subkey && subkey[0])
    {
        ok = reg_w_to_a_strict(subkey, path, sizeof(path));
        sub_a = path;
    }
    if (!ok || !reg_w_to_a_strict(value, aname, sizeof(aname)))
    {
        reg_zero_on_fail(flags, data, cb);
        return (LONG)ERROR_FILE_NOT_FOUND;
    }
    return reg_get_value_common(key, sub_a, aname, flags, type, data, cb, 1);
}

/* ------------------------------------------------------------------
 * Value mutation
 *
 * Both ops are cap-gated kernel-side on kCapFsWrite (registry.cpp
 * DoSetValue / DoDeleteValue) — a sandboxed PE32 that lacks the cap
 * gets STATUS_ACCESS_DENIED, surfaced here as ERROR_ACCESS_DENIED.
 * Nothing on this path can write registry state the calling process
 * is not already cleared for.
 * ------------------------------------------------------------------ */

__declspec(dllexport) LONG __stdcall RegSetValueExA(HKEY key, const char* name, DWORD reserved, DWORD type,
                                                    const BYTE* data, DWORD cb)
{
    (void)reserved;
    const unsigned raw_key = (unsigned)(unsigned long)key;
    if (!reg_rights_check(&s_reg_rights, raw_key, REG_KEY_SET_VALUE))
        return (LONG)ERROR_ACCESS_DENIED;
    return (LONG)reg_status_to_win32(duet_syscall6(
        SYS_REGISTRY, REG_OP_SET_VALUE, (adv32_uarg_t)raw_key, (adv32_uarg_t)(unsigned long)(name ? name : ""),
        (adv32_uarg_t)(unsigned long)data, (adv32_uarg_t)cb, (adv32_uarg_t)type));
}

__declspec(dllexport) LONG __stdcall RegSetValueExW(HKEY key, const wchar_t16* name, DWORD reserved, DWORD type,
                                                    const BYTE* data, DWORD cb)
{
    char aname[REG_NAME_MAX];
    if (!reg_w_to_a_strict(name, aname, sizeof(aname)))
        return (LONG)ERROR_INVALID_PARAMETER;
    if (!reg_type_is_text(type) || !data)
        return RegSetValueExA(key, aname, reserved, type, data, cb);

    /* Reject odd UTF-16 byte lengths, oversized strings, and non-ASCII code
     * units instead of silently truncating or substituting '?'. */
    if ((cb & 1u) != 0u)
        return (LONG)ERROR_INVALID_PARAMETER;
    char narrow[REG_DATA_MAX];
    const DWORD units = cb / 2u;
    if (units > (DWORD)sizeof(narrow))
        return (LONG)ERROR_INVALID_PARAMETER;
    const wchar_t16* w = (const wchar_t16*)data;
    for (DWORD n = 0; n < units; ++n)
    {
        const wchar_t16 c = w[n];
        if (c >= 0x7Fu)
            return (LONG)ERROR_INVALID_PARAMETER;
        narrow[n] = (char)c;
    }
    return RegSetValueExA(key, aname, reserved, type, (const BYTE*)narrow, units);
}

__declspec(dllexport) LONG __stdcall RegDeleteValueA(HKEY key, const char* name)
{
    const unsigned raw_key = (unsigned)(unsigned long)key;
    if (!reg_rights_check(&s_reg_rights, raw_key, REG_KEY_SET_VALUE))
        return (LONG)ERROR_ACCESS_DENIED;
    return (LONG)reg_status_to_win32(
        duet_syscall3(SYS_REGISTRY, REG_OP_DELETE_VALUE, raw_key, (unsigned)(unsigned long)(name ? name : "")));
}

__declspec(dllexport) LONG __stdcall RegDeleteValueW(HKEY key, const wchar_t16* name)
{
    char aname[REG_NAME_MAX];
    if (!reg_w_to_a_strict(name, aname, sizeof(aname)))
        return (LONG)ERROR_FILE_NOT_FOUND;
    return RegDeleteValueA(key, aname);
}

/* ------------------------------------------------------------------
 * Key creation / deletion
 *
 * Backed by SYS_REGISTRY kOpCreateKey (10) / kOpDeleteKey (11), the
 * same ops the PE32+ advapi32 uses. The kernel keeps a bounded pool
 * of MUTABLE dynamic keys on top of its static tree (values written
 * under one live in the sidecar pool and persist to REGISTRY.HIV).
 * Both ops are cap-gated on kCapFsWrite.
 *
 *   kOpCreateKey: rsi=parent, rdx=ASCII subkey path, r10=u64 out
 *                 handle, r8=optional u32 disposition (1 new / 2 old).
 *   kOpDeleteKey: rsi=parent, rdx=ASCII subkey path (0 => delete the
 *                 key the open handle in rsi names).
 *
 * Static-tree keys can be opened through RegCreateKeyEx (disposition
 * REG_OPENED_EXISTING_KEY) but never deleted: RegDeleteKey on one
 * reports ERROR_ACCESS_DENIED, as Win32 does for a protected key.
 * ------------------------------------------------------------------ */

__declspec(dllexport) LONG __stdcall RegCreateKeyExA(HKEY key, const char* subkey, DWORD reserved, char* cls,
                                                     DWORD opts, DWORD access, void* sa, HKEY* out, DWORD* disp)
{
    (void)reserved;
    (void)opts;
    (void)sa;
    if (!out)
        return (LONG)ERROR_INVALID_PARAMETER;
    *out = (HKEY)0;
    if (disp)
        *disp = 0;
    const char* path = subkey ? subkey : "";
    const unsigned raw_parent = (unsigned)(unsigned long)key;
    if (raw_parent == 0)
        return (LONG)ERROR_FILE_NOT_FOUND;
    if (!reg_rights_check(&s_reg_rights, raw_parent, REG_KEY_CREATE_SUB_KEY))
        return (LONG)ERROR_ACCESS_DENIED;
    if (path[0] == '\0' && (raw_parent == 0x80000000u || raw_parent == 0x80000001u || raw_parent == 0x80000002u ||
                            raw_parent == 0x80000003u || raw_parent == 0x80000005u))
    {
        /* "Create" of a predefined root itself is an open of it. */
        *out = key;
        if (disp)
            *disp = REG_OPENED_EXISTING_KEY;
        return (LONG)ERROR_SUCCESS;
    }
    /* The kernel writes the handle as a u64 — stage it as a u32 pair
     * (see the codegen-trap note above) and the disposition as a u32. */
    unsigned slot[2] = {0, 0};
    unsigned disp_val = 0;
    const int rv = duet_syscall5(SYS_REGISTRY, REG_OP_CREATE_KEY, raw_parent, (unsigned)(unsigned long)path,
                                 (unsigned)(unsigned long)slot, (unsigned)(unsigned long)&disp_val);
    const LSTATUS st = reg_status_to_win32(rv);
    if (st != ERROR_SUCCESS)
        return (LONG)st;
    *out = (HKEY)(unsigned long)slot[REG_LO];
    if (!reg_rights_record(&s_reg_rights, slot[REG_LO], access))
    {
        (void)RegCloseKey(*out);
        *out = (HKEY)0;
        return (LONG)ERROR_OUTOFMEMORY;
    }
    if (disp)
        *disp = (DWORD)disp_val;
    /* lpClass is recorded only when this call created the key (Win32
     * ignores it for an existing key). The class is advisory metadata:
     * a refusal (static key, over-long string) leaves the created key in
     * place without a class rather than failing a create that already
     * happened. */
    if (cls && cls[0] != '\0' && disp_val == REG_CREATED_NEW_KEY)
        (void)duet_syscall3(SYS_REGISTRY, REG_OP_SET_KEY_CLASS, slot[REG_LO], (unsigned)(unsigned long)cls);
    return (LONG)ERROR_SUCCESS;
}

__declspec(dllexport) LONG __stdcall RegCreateKeyExW(HKEY key, const wchar_t16* subkey, DWORD reserved, wchar_t16* cls,
                                                     DWORD opts, DWORD access, void* sa, HKEY* out, DWORD* disp)
{
    char path[REG_PATH_MAX];
    if (!reg_w_to_a_strict(subkey, path, sizeof(path)))
    {
        if (out)
            *out = (HKEY)0;
        return (LONG)ERROR_INVALID_PARAMETER;
    }
    char cls_a[REG_CLASS_MAX];
    if (cls)
        reg_class_to_a(cls, cls_a, sizeof(cls_a));
    return RegCreateKeyExA(key, path, reserved, cls ? cls_a : 0, opts, access, sa, out, disp);
}

__declspec(dllexport) LONG __stdcall RegCreateKeyA(HKEY key, const char* subkey, HKEY* out)
{
    return RegCreateKeyExA(key, subkey, 0, 0, 0, REG_KEY_ALL_ACCESS, 0, out, 0);
}

__declspec(dllexport) LONG __stdcall RegCreateKeyW(HKEY key, const wchar_t16* subkey, HKEY* out)
{
    return RegCreateKeyExW(key, subkey, 0, 0, 0, REG_KEY_ALL_ACCESS, 0, out, 0);
}

__declspec(dllexport) LONG __stdcall RegDeleteKeyA(HKEY key, const char* subkey)
{
    /* A NULL/empty subkey would make the kernel delete the key the
     * handle itself names; RegDeleteKey(hKey, "") is refused instead
     * so a stray empty string can never remove the caller's own
     * open key. */
    if (!subkey || subkey[0] == '\0')
        return (LONG)ERROR_INVALID_PARAMETER;
    const unsigned raw_key = (unsigned)(unsigned long)key;
    if (!reg_rights_can_delete(&s_reg_rights, raw_key))
        return (LONG)ERROR_ACCESS_DENIED;
    return (LONG)reg_status_to_win32(
        duet_syscall3(SYS_REGISTRY, REG_OP_DELETE_KEY, raw_key, (unsigned)(unsigned long)subkey));
}

__declspec(dllexport) LONG __stdcall RegDeleteKeyW(HKEY key, const wchar_t16* subkey)
{
    char path[REG_PATH_MAX];
    if (!reg_w_to_a_strict(subkey, path, sizeof(path)))
        return (LONG)ERROR_INVALID_PARAMETER;
    return RegDeleteKeyA(key, path);
}

/* ------------------------------------------------------------------
 * Enumeration
 *
 * Both enumerate ops share one staging shape: a 32-byte header
 * followed by the ASCII name body. Field placement differs between
 * the two (kOpEnumerateKey puts name_chars at +16; kOpEnumerateValue
 * packs type/size/name_chars into the first 16 bytes), so each
 * wrapper decodes its own header. The staging buffer is u64-aligned
 * because the kernel writes it as four u64s.
 * ------------------------------------------------------------------ */

#define REG_ENUM_HDR 32
#define REG_ENUM_BUF (REG_ENUM_HDR + REG_NAME_MAX)
/* kOpEnumerateKey appends the class body after the name's NUL. */
#define REG_ENUM_KEY_BUF (REG_ENUM_BUF + REG_CLASS_MAX)

union reg_enum_stage
{
    unsigned align[REG_ENUM_KEY_BUF / 4];
    unsigned char b[REG_ENUM_KEY_BUF];
};

static DWORD reg_u32_at(const union reg_enum_stage* s, unsigned off)
{
    return (DWORD)s->b[off] | ((DWORD)s->b[off + 1] << 8) | ((DWORD)s->b[off + 2] << 16) | ((DWORD)s->b[off + 3] << 24);
}

/* Copy `chars` ASCII bytes of the staged name into the caller's
 * narrow or wide buffer. `cap_chars` is the caller's capacity in
 * characters INCLUDING the terminator, per the Win32 contract for
 * lpcchName. Returns ERROR_MORE_DATA when it does not fit. */
static LSTATUS reg_emit_name(const char* src, DWORD chars, char* dst_a, wchar_t16* dst_w, DWORD* cap_chars)
{
    const DWORD cap = cap_chars ? *cap_chars : 0;
    if (cap_chars)
        *cap_chars = chars;
    if (!dst_a && !dst_w)
        return ERROR_SUCCESS;
    if (cap < chars + 1u)
        return ERROR_MORE_DATA;
    if (dst_a)
    {
        for (DWORD i = 0; i < chars; ++i)
            dst_a[i] = src[i];
        dst_a[chars] = '\0';
    }
    else
    {
        (void)reg_a_to_w(src, chars, dst_w, chars);
        dst_w[chars] = 0;
    }
    return ERROR_SUCCESS;
}

/* Store a kernel FILETIME (u64 little-endian at `src`) into a caller
 * FILETIME, which is two DWORDs (low, high) and only 4-byte aligned. */
static void reg_store_filetime(void* dst, const unsigned char* src)
{
    if (!dst)
        return;
    DWORD* ft = (DWORD*)dst;
    ft[0] = (DWORD)src[0] | ((DWORD)src[1] << 8) | ((DWORD)src[2] << 16) | ((DWORD)src[3] << 24);
    ft[1] = (DWORD)src[4] | ((DWORD)src[5] << 8) | ((DWORD)src[6] << 16) | ((DWORD)src[7] << 24);
}

/* kOpEnumerateKey header: [8..16) child last-write FILETIME, [16..20)
 * name_chars, [20..24) class_chars; name body at +32 then (when
 * class_chars != 0) the class body after the name's NUL. Name first:
 * a name that does not fit returns ERROR_MORE_DATA before the class
 * is looked at, matching Win32's order. */
static LSTATUS reg_enum_key(HKEY key, DWORD index, char* name_a, wchar_t16* name_w, DWORD* cb, char* cls_a,
                            wchar_t16* cls_w, DWORD* cls_cb, void* last_write)
{
    union reg_enum_stage s;
    for (unsigned i = 0; i < REG_ENUM_KEY_BUF / 4; ++i)
        s.align[i] = 0;
    const int rv = duet_syscall5(SYS_REGISTRY, REG_OP_ENUM_KEY, (unsigned)(unsigned long)key, index,
                                 (unsigned)(unsigned long)&s, (unsigned)REG_ENUM_KEY_BUF);
    const LSTATUS st = reg_status_to_win32(rv);
    if (st != ERROR_SUCCESS)
        return st;
    DWORD chars = reg_u32_at(&s, 16);
    if (chars > REG_NAME_MAX - 1u)
        chars = REG_NAME_MAX - 1u;
    DWORD cls_chars = reg_u32_at(&s, 20);
    if (cls_chars > REG_CLASS_MAX - 1u || REG_ENUM_HDR + chars + 1u + cls_chars + 1u > REG_ENUM_KEY_BUF)
        cls_chars = 0;
    reg_store_filetime(last_write, &s.b[8]);
    const LSTATUS name_st = reg_emit_name((const char*)&s.b[REG_ENUM_HDR], chars, name_a, name_w, cb);
    if (name_st != ERROR_SUCCESS)
        return name_st;
    if (!cls_cb)
        return ERROR_SUCCESS;
    return reg_emit_name((const char*)&s.b[REG_ENUM_HDR + chars + 1u], cls_chars, cls_a, cls_w, cls_cb);
}

__declspec(dllexport) LONG __stdcall RegEnumKeyExA(HKEY key, DWORD index, char* name, DWORD* cb, DWORD* reserved,
                                                   char* cls, DWORD* cls_cb, void* last_write)
{
    /* REG_OP_ENUM_KEY carries the child's class string (set by
     * RegCreateKeyEx lpClass; empty for static keys) and its last-write
     * FILETIME (boot-session scoped: a key not written this boot reports
     * the registry's boot-stable default time). */
    (void)reserved;
    return (LONG)reg_enum_key(key, index, name, 0, cb, cls, 0, cls ? cls_cb : 0, last_write);
}

__declspec(dllexport) LONG __stdcall RegEnumKeyExW(HKEY key, DWORD index, wchar_t16* name, DWORD* cb, DWORD* reserved,
                                                   wchar_t16* cls, DWORD* cls_cb, void* last_write)
{
    (void)reserved;
    return (LONG)reg_enum_key(key, index, 0, name, cb, 0, cls, cls ? cls_cb : 0, last_write);
}

__declspec(dllexport) LONG __stdcall RegEnumKeyA(HKEY key, DWORD index, char* name, DWORD cb)
{
    DWORD n = cb;
    return (LONG)reg_enum_key(key, index, name, 0, &n, 0, 0, 0, 0);
}

__declspec(dllexport) LONG __stdcall RegEnumKeyW(HKEY key, DWORD index, wchar_t16* name, DWORD cb)
{
    DWORD n = cb;
    return (LONG)reg_enum_key(key, index, 0, name, &n, 0, 0, 0, 0);
}

/* RegEnumValue — the kernel's enumerate op reports name / type / size
 * but not the payload, so a caller that asked for data gets it from a
 * follow-up query by the enumerated name. That is exactly one extra
 * syscall per iteration and keeps the value bytes on the same
 * A-vs-W transcode path RegQueryValueEx already owns. */
static LSTATUS reg_enum_value(HKEY key, DWORD index, char* name_a, wchar_t16* name_w, DWORD* name_cb, DWORD* type,
                              BYTE* data, DWORD* data_cb)
{
    union reg_enum_stage s;
    for (unsigned i = 0; i < REG_ENUM_BUF / 4; ++i)
        s.align[i] = 0;
    const int rv = duet_syscall5(SYS_REGISTRY, REG_OP_ENUM_VALUE, (unsigned)(unsigned long)key, index,
                                 (unsigned)(unsigned long)&s, (unsigned)REG_ENUM_BUF);
    const LSTATUS st = reg_status_to_win32(rv);
    if (st != ERROR_SUCCESS)
        return st;
    const DWORD stored_type = reg_u32_at(&s, 4);
    DWORD chars = reg_u32_at(&s, 12);
    if (chars > REG_NAME_MAX - 1u)
        chars = REG_NAME_MAX - 1u;
    char ascii_name[REG_NAME_MAX];
    for (DWORD i = 0; i < chars; ++i)
        ascii_name[i] = (char)s.b[REG_ENUM_HDR + i];
    ascii_name[chars] = '\0';

    if (type)
        *type = stored_type;
    if (data || data_cb)
    {
        /* Route the payload through the caller's own width so text
         * values land in the encoding that caller expects. `wide` is
         * decided by which name buffer the entry point handed down,
         * which is exactly the A-vs-W distinction. */
        if (name_w)
        {
            wchar_t16 wname[REG_NAME_MAX];
            (void)reg_a_to_w(ascii_name, chars, wname, chars);
            wname[chars] = 0;
            (void)RegQueryValueExW(key, wname, 0, type, data, data_cb);
        }
        else
        {
            (void)RegQueryValueExA(key, ascii_name, 0, type, data, data_cb);
        }
    }
    return reg_emit_name(ascii_name, chars, name_a, name_w, name_cb);
}

__declspec(dllexport) LONG __stdcall RegEnumValueA(HKEY key, DWORD index, char* name, DWORD* name_cb, DWORD* reserved,
                                                   DWORD* type, BYTE* data, DWORD* data_cb)
{
    (void)reserved;
    return (LONG)reg_enum_value(key, index, name, 0, name_cb, type, data, data_cb);
}

__declspec(dllexport) LONG __stdcall RegEnumValueW(HKEY key, DWORD index, wchar_t16* name, DWORD* name_cb,
                                                   DWORD* reserved, DWORD* type, BYTE* data, DWORD* data_cb)
{
    (void)reserved;
    return (LONG)reg_enum_value(key, index, 0, name, name_cb, type, data, data_cb);
}

/* RegQueryInfoKey through REG_OP_QUERY_KEY_INFO_EX: the five counters
 * plus the key's class string, the longest subkey class and the
 * last-write FILETIME (boot-session scoped, see RegEnumKeyEx).
 * `sd_bytes` reports 0: the key tree carries no security descriptors
 * (key access is gated by the caller's capabilities, not per-key ACLs).
 * max_value_len is in the STORED (narrow) byte count; a W caller
 * sizing a text buffer should double it. 128-byte record, staged as
 * u32s (see the codegen-trap note above). */
static LSTATUS reg_query_info_ex(HKEY key, char* cls_a, wchar_t16* cls_w, DWORD* cls_cb, DWORD* subkeys,
                                 DWORD* max_subkey_len, DWORD* max_cls_len, DWORD* values, DWORD* max_value_name,
                                 DWORD* max_value_len, DWORD* sd_bytes, void* last_write)
{
    unsigned packed[32];
    for (unsigned i = 0; i < 32u; ++i)
        packed[i] = 0;
    const int rv = duet_syscall4(SYS_REGISTRY, REG_OP_QUERY_KEY_INFO_EX, (unsigned)(unsigned long)key,
                                 (unsigned)(unsigned long)packed, (unsigned)sizeof(packed));
    const LSTATUS st = reg_status_to_win32(rv);
    if (st != ERROR_SUCCESS)
        return st;
    if (subkeys)
        *subkeys = (DWORD)packed[0];
    if (values)
        *values = (DWORD)packed[2];
    if (max_subkey_len)
        *max_subkey_len = (DWORD)packed[4];
    if (max_value_name)
        *max_value_name = (DWORD)packed[6];
    if (max_value_len)
        *max_value_len = (DWORD)packed[8];
    if (max_cls_len)
        *max_cls_len = (DWORD)packed[13];
    if (sd_bytes)
        *sd_bytes = 0;
    reg_store_filetime(last_write, (const unsigned char*)&packed[10]);
    DWORD cls_chars = (DWORD)packed[12];
    if (cls_chars > REG_CLASS_MAX - 1u)
        cls_chars = REG_CLASS_MAX - 1u;
    if (!cls_cb)
        return ERROR_SUCCESS;
    return reg_emit_name((const char*)&packed[16], cls_chars, cls_a, cls_w, cls_cb);
}

__declspec(dllexport) LONG __stdcall RegQueryInfoKeyA(HKEY key, char* cls, DWORD* cls_cb, DWORD* reserved,
                                                      DWORD* subkeys, DWORD* max_subkey_len, DWORD* max_cls_len,
                                                      DWORD* values, DWORD* max_value_name, DWORD* max_value_len,
                                                      DWORD* sd_bytes, void* last_write)
{
    (void)reserved;
    return (LONG)reg_query_info_ex(key, cls, 0, cls ? cls_cb : 0, subkeys, max_subkey_len, max_cls_len, values,
                                   max_value_name, max_value_len, sd_bytes, last_write);
}

__declspec(dllexport) LONG __stdcall RegQueryInfoKeyW(HKEY key, wchar_t16* cls, DWORD* cls_cb, DWORD* reserved,
                                                      DWORD* subkeys, DWORD* max_subkey_len, DWORD* max_cls_len,
                                                      DWORD* values, DWORD* max_value_name, DWORD* max_value_len,
                                                      DWORD* sd_bytes, void* last_write)
{
    (void)reserved;
    return (LONG)reg_query_info_ex(key, 0, cls, cls ? cls_cb : 0, subkeys, max_subkey_len, max_cls_len, values,
                                   max_value_name, max_value_len, sd_bytes, last_write);
}
#endif /* !DUETOS_WAVE25_HOST_TEST */
