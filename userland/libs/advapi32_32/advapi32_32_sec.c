/*
 * userland/libs/advapi32_32/advapi32_32_sec.c
 *
 * The token / privilege / SID / ACL / SDDL / AccessCheck / ETW tier of the
 * i386 (PE32) advapi32.dll companion, backed by ../common/duet_security_acl.h.
 *
 * SECURITY CONTRACT:
 *   - Auth and privilege are KERNEL-owned. AdjustTokenPrivileges forwards the
 *     caller's TOKEN_PRIVILEGES blob verbatim to SYS_TOKEN_ADJUST (169), which
 *     refuses to add caps the process does not hold and genuinely drops/disables
 *     mapped caps.
 *   - TokenInformation and CheckTokenMembership derive from the process's real
 *     capability snapshot (non-elevated by default; never claims Administrators
 *     membership or elevated status unless the kernel cap mask grants it).
 *   - SID/ACL/SD/SDDL/AccessCheck operate over real Windows binary structures.
 *   - ETW maintains an in-process provider/session registry and bounded
 *     timestamped event ring allocated lazily on the process heap.
 */

#include "../common/duet32_syscall.h"
#include "../common/duet_security_acl.h"

typedef unsigned int DWORD;
typedef int BOOL;
typedef void* HANDLE;
typedef unsigned char BYTE;
typedef unsigned short wchar_t16;

#define SYS_SETLASTERROR 10
#define SYS_HEAP_ALLOC 11
#define SYS_HEAP_FREE 12
#define SYS_PERF_COUNTER 13
#define SYS_TOKEN_ADJUST 169

#define ERROR_SUCCESS 0UL
#define ERROR_ACCESS_DENIED 5UL
#define ERROR_INVALID_HANDLE 6UL
#define ERROR_NOT_ENOUGH_MEMORY 8UL
#define ERROR_NOT_SUPPORTED 50UL
#define ERROR_INVALID_PARAMETER 87UL
#define ERROR_INSUFFICIENT_BUFFER 122UL
#define ERROR_NOT_ALL_ASSIGNED 1300UL

static void* sec32_alloc(size_t bytes)
{
    int rv = duet_syscall1(SYS_HEAP_ALLOC, (unsigned)bytes);
    return (void*)(uintptr_t)(unsigned)rv;
}

static void sec32_free(void* ptr)
{
    if (!ptr)
        return;
    (void)duet_syscall1(SYS_HEAP_FREE, (unsigned)(uintptr_t)ptr);
}

static uint64_t sec32_clock(void)
{
    return (uint64_t)(unsigned)duet_syscall0(SYS_PERF_COUNTER);
}

static const DuetSecOps k_sec32_ops = {sec32_alloc, sec32_free, sec32_clock};
static DuetTokenState g_sec32_token;
static int g_sec32_token_ready = 0;
static DuetEtwState* g_sec32_etw = (DuetEtwState*)0;

static DuetTokenState* sec32_get_token(void)
{
    if (!g_sec32_token_ready)
    {
        duet_sec_token_init_from_caps(&g_sec32_token, DUET_CAP_BIT_FS_READ | DUET_CAP_BIT_FS_WRITE, 1u);
        g_sec32_token_ready = 1;
    }
    return &g_sec32_token;
}

static DuetEtwState* sec32_get_etw(void)
{
    if (!g_sec32_etw)
    {
        g_sec32_etw = (DuetEtwState*)sec32_alloc(sizeof(DuetEtwState));
        if (g_sec32_etw)
            duet_etw_init(g_sec32_etw);
    }
    return g_sec32_etw;
}

/* ------------------------------------------------------------------
 * Privilege names -> LUIDs
 * ------------------------------------------------------------------ */

struct sec_privilege
{
    const char* name;
    unsigned luid_low;
};

static const struct sec_privilege k_privileges[] = {
    {"SeIncreaseBasePriorityPrivilege", 14},
    {"SeBackupPrivilege", 17},
    {"SeRestorePrivilege", 18},
    {"SeDebugPrivilege", 20},
    {"SeShutdownPrivilege", 19},
    {"SeChangeNotifyPrivilege", 23},
    {"SeSecurityPrivilege", 8},
    {"SeTakeOwnershipPrivilege", 9},
    {"SeLoadDriverPrivilege", 10},
    {"SeSystemtimePrivilege", 12},
    {"SeTimeZonePrivilege", 34},
    {"SeUndockPrivilege", 25},
    {"SeImpersonatePrivilege", 29},
    {"SeCreateGlobalPrivilege", 30},
};

static int sec_streq_a(const char* a, const char* b)
{
    if (!a || !b)
        return 0;
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == *b;
}

__declspec(dllexport) BOOL __stdcall LookupPrivilegeValueA(const char* system, const char* name, void* luid)
{
    (void)system;
    if (!luid)
        return 0;
    for (unsigned i = 0; i < sizeof(k_privileges) / sizeof(k_privileges[0]); ++i)
    {
        if (sec_streq_a(k_privileges[i].name, name))
        {
            ((DWORD*)luid)[0] = k_privileges[i].luid_low;
            ((DWORD*)luid)[1] = 0;
            return 1;
        }
    }
    return 0;
}

__declspec(dllexport) BOOL __stdcall LookupPrivilegeValueW(const wchar_t16* system, const wchar_t16* name, void* luid)
{
    (void)system;
    char aname[64];
    duet_sec_w_to_a(name, aname, (uint32_t)sizeof(aname));
    return LookupPrivilegeValueA(0, aname, luid);
}

/* ------------------------------------------------------------------
 * Process & thread token handles (bound to current-process CapSet)
 * ------------------------------------------------------------------ */

#define SEC_TOKEN_HANDLE ((HANDLE)0x1000)

__declspec(dllexport) BOOL __stdcall OpenProcessToken(HANDLE process, DWORD access, HANDLE* token)
{
    (void)access;
    if (!token)
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_INVALID_PARAMETER);
        return 0;
    }
    *token = (HANDLE)0;
    if (process != (HANDLE)(unsigned long)0xFFFFFFFFu)
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_NOT_SUPPORTED);
        return 0;
    }
    (void)sec32_get_token();
    *token = SEC_TOKEN_HANDLE;
    return 1;
}

__declspec(dllexport) BOOL __stdcall OpenThreadToken(HANDLE thread, DWORD access, BOOL self, HANDLE* token)
{
    (void)access;
    (void)self;
    if (!token)
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_INVALID_PARAMETER);
        return 0;
    }
    *token = (HANDLE)0;
    if (thread != (HANDLE)(unsigned long)0xFFFFFFFEu)
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_NOT_SUPPORTED);
        return 0;
    }
    (void)sec32_get_token();
    *token = SEC_TOKEN_HANDLE;
    return 1;
}

__declspec(dllexport) BOOL __stdcall AdjustTokenPrivileges(HANDLE token, BOOL disable_all, void* new_state,
                                                           DWORD buf_len, void* prev_state, DWORD* ret_len)
{
    (void)token;
    const unsigned prev_cap = prev_state ? buf_len : 0u;
    unsigned new_len = 0u;
    if (!disable_all && new_state)
    {
        const uint32_t cnt = duet_sec_rd32((const uint8_t*)new_state);
        if (cnt > 64u)
        {
            (void)duet_syscall1(SYS_SETLASTERROR, ERROR_INVALID_PARAMETER);
            return 0;
        }
        new_len = 4u + cnt * 12u;
    }
    const int rv =
        duet_syscall5(SYS_TOKEN_ADJUST, disable_all ? 1u : 0u, disable_all ? 0u : (unsigned)(uintptr_t)new_state,
                      new_len, (unsigned)(uintptr_t)prev_state, prev_cap);
    /* What PreviousState holds or would need: its header and one entry per
     * privilege (the kernel reports its four mapped ones for disable-all).
     * -2 is "PreviousState too small": the kernel changed nothing. */
    if (ret_len)
        *ret_len = (prev_state && (rv == 0 || rv == 1 || rv == -2)) ? (disable_all ? 52u : new_len) : 0u;
    if (rv < 0)
    {
        (void)duet_syscall1(SYS_SETLASTERROR, rv == -2 ? ERROR_INSUFFICIENT_BUFFER : ERROR_NOT_SUPPORTED);
        return 0;
    }
    DuetTokenState* tok = sec32_get_token();
    if (disable_all)
    {
        tok->cap_mask &=
            ~(DUET_CAP_BIT_DEBUG | DUET_CAP_BIT_FS_READ | DUET_CAP_BIT_FS_WRITE | DUET_CAP_BIT_SCHED_PRIORITY);
        tok->integrity_rid = 0x1000u;
    }
    else if (new_state && new_len >= 4u)
    {
        const uint32_t cnt = duet_sec_rd32((const uint8_t*)new_state);
        const uint8_t* p = (const uint8_t*)new_state + 4u;
        for (uint32_t i = 0; i < cnt && 4u + (i + 1u) * 12u <= new_len; ++i)
        {
            const uint32_t luid_low = duet_sec_rd32(p + i * 12u);
            const uint32_t attrs = duet_sec_rd32(p + i * 12u + 8u);
            if (attrs == 0u || (attrs & DUET_SE_PRIVILEGE_REMOVED) != 0u)
            {
                if (luid_low == 14u)
                    tok->cap_mask &= ~DUET_CAP_BIT_SCHED_PRIORITY;
                else if (luid_low == 17u)
                    tok->cap_mask &= ~DUET_CAP_BIT_FS_READ;
                else if (luid_low == 18u)
                    tok->cap_mask &= ~DUET_CAP_BIT_FS_WRITE;
                else if (luid_low == 20u)
                    tok->cap_mask &= ~DUET_CAP_BIT_DEBUG;
            }
        }
    }
    if (rv == 1)
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_NOT_ALL_ASSIGNED);
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetTokenInformation(HANDLE token, DWORD info_class, void* info, DWORD info_len,
                                                         DWORD* used)
{
    (void)token;
    uint32_t ret_len = 0u;
    uint32_t err = 0u;
    const int ok = duet_sec_get_token_info(sec32_get_token(), info_class, info, info_len, &ret_len, &err);
    if (used)
        *used = ret_len;
    if (!ok)
        (void)duet_syscall1(SYS_SETLASTERROR, err);
    return ok;
}

__declspec(dllexport) BOOL __stdcall CheckTokenMembership(HANDLE token, void* sid, BOOL* is_member)
{
    (void)token;
    if (!is_member)
        return 0;
    int member = 0;
    if (!duet_sec_check_token_membership(sec32_get_token(), sid, &member))
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_INVALID_PARAMETER);
        return 0;
    }
    *is_member = member ? 1 : 0;
    return 1;
}

/* ------------------------------------------------------------------
 * SIDs
 * ------------------------------------------------------------------ */

__declspec(dllexport) DWORD __stdcall GetSidLengthRequired(BYTE sub_count)
{
    return (DWORD)(8u + 4u * (unsigned)sub_count);
}

__declspec(dllexport) DWORD __stdcall GetLengthSid(void* sid)
{
    if (!sid)
        return 8u;
    return duet_sec_sid_length(sid);
}

__declspec(dllexport) BOOL __stdcall IsValidSid(void* sid)
{
    return duet_sec_sid_is_valid(sid);
}

__declspec(dllexport) BOOL __stdcall EqualSid(void* a, void* b)
{
    return duet_sec_sid_equal(a, b);
}

__declspec(dllexport) void* __stdcall GetSidIdentifierAuthority(void* sid)
{
    return sid ? (void*)((BYTE*)sid + 2) : (void*)0;
}

__declspec(dllexport) BYTE* __stdcall GetSidSubAuthorityCount(void* sid)
{
    return sid ? ((BYTE*)sid + 1) : (BYTE*)0;
}

__declspec(dllexport) DWORD* __stdcall GetSidSubAuthority(void* sid, DWORD index)
{
    if (!sid)
        return (DWORD*)0;
    return (DWORD*)((BYTE*)sid + 8 + 4u * index);
}

__declspec(dllexport) BOOL __stdcall InitializeSid(void* sid, void* auth, BYTE sub_count)
{
    if (!sid || sub_count > 15)
        return 0;
    BYTE* b = (BYTE*)sid;
    b[0] = 1;
    b[1] = sub_count;
    for (int i = 0; i < 6; ++i)
        b[2 + i] = auth ? ((const BYTE*)auth)[i] : 0;
    return 1;
}

__declspec(dllexport) BOOL __stdcall AllocateAndInitializeSid(void* auth, BYTE sub_count, DWORD sa0, DWORD sa1,
                                                              DWORD sa2, DWORD sa3, DWORD sa4, DWORD sa5, DWORD sa6,
                                                              DWORD sa7, void** sid)
{
    if (!sid)
        return 0;
    *sid = (void*)0;
    if (sub_count > 15)
        return 0;
    const DWORD bytes = (DWORD)(8u + 4u * (unsigned)sub_count);
    BYTE* b = (BYTE*)sec32_alloc(bytes);
    if (!b)
        return 0;
    (void)InitializeSid(b, auth, sub_count);
    const DWORD subs[8] = {sa0, sa1, sa2, sa3, sa4, sa5, sa6, sa7};
    for (unsigned i = 0; i < (unsigned)sub_count && i < 8; ++i)
        duet_sec_wr32(b + 8u + 4u * i, subs[i]);
    for (unsigned i = 8; i < (unsigned)sub_count; ++i)
        duet_sec_wr32(b + 8u + 4u * i, 0u);
    *sid = (void*)b;
    return 1;
}

__declspec(dllexport) void* __stdcall FreeSid(void* sid)
{
    sec32_free(sid);
    return (void*)0;
}

/* ------------------------------------------------------------------
 * ACL / Security Descriptor / SDDL / AccessCheck
 * ------------------------------------------------------------------ */

__declspec(dllexport) BOOL __stdcall InitializeAcl(void* acl, DWORD acl_size, DWORD revision)
{
    if (!duet_sec_acl_init(acl, acl_size, revision))
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall AddAccessAllowedAce(void* acl, DWORD revision, DWORD mask, void* sid)
{
    uint32_t err = 0;
    if (!duet_sec_acl_add_ace(acl, revision, DUET_ACCESS_ALLOWED_ACE_TYPE, 0u, mask, sid, &err))
    {
        (void)duet_syscall1(SYS_SETLASTERROR, err);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall AddAccessDeniedAce(void* acl, DWORD revision, DWORD mask, void* sid)
{
    uint32_t err = 0;
    if (!duet_sec_acl_add_ace(acl, revision, DUET_ACCESS_DENIED_ACE_TYPE, 0u, mask, sid, &err))
    {
        (void)duet_syscall1(SYS_SETLASTERROR, err);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetAce(void* acl, DWORD ace_index, void** ace)
{
    if (!duet_sec_acl_get_ace(acl, ace_index, ace))
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) DWORD __stdcall SetEntriesInAclA(DWORD count, void* entries, void* old_acl, void** new_acl)
{
    return duet_sec_set_entries_in_acl_common(count, entries, 0, old_acl, new_acl, &k_sec32_ops);
}

__declspec(dllexport) DWORD __stdcall SetEntriesInAclW(DWORD count, void* entries, void* old_acl, void** new_acl)
{
    return duet_sec_set_entries_in_acl_common(count, entries, 1, old_acl, new_acl, &k_sec32_ops);
}

__declspec(dllexport) BOOL __stdcall InitializeSecurityDescriptor(void* sd, DWORD revision)
{
    if (!duet_sec_sd_init(sd, revision))
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall IsValidSecurityDescriptor(const void* sd)
{
    return duet_sec_sd_is_valid(sd);
}

__declspec(dllexport) BOOL __stdcall SetSecurityDescriptorDacl(void* sd, BOOL present, void* dacl, BOOL defaulted)
{
    if (!duet_sec_sd_set_dacl(sd, present, dacl, defaulted))
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetSecurityDescriptorDacl(const void* sd, BOOL* present, void** dacl,
                                                               BOOL* defaulted)
{
    if (!duet_sec_sd_get_dacl(sd, present, dacl, defaulted))
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall SetSecurityDescriptorOwner(void* sd, void* owner, BOOL defaulted)
{
    if (!duet_sec_sd_set_owner(sd, owner, defaulted))
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall SetSecurityDescriptorGroup(void* sd, void* group, BOOL defaulted)
{
    if (!duet_sec_sd_set_group(sd, group, defaulted))
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall MakeSelfRelativeSD(const void* abs_sd, void* rel_sd, DWORD* buf_len)
{
    uint32_t err = 0;
    if (!duet_sec_make_self_relative_sd(abs_sd, rel_sd, buf_len, &err))
    {
        (void)duet_syscall1(SYS_SETLASTERROR, err);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall ConvertStringSecurityDescriptorToSecurityDescriptorA(const char* sddl, DWORD rev,
                                                                                          void** sd, DWORD* sd_size)
{
    uint32_t err = 0;
    const int ok = duet_sec_sddl_to_sd_a(sddl, rev, sd, sd_size, &k_sec32_ops, &err);
    if (!ok)
        (void)duet_syscall1(SYS_SETLASTERROR, err);
    return ok;
}

__declspec(dllexport) BOOL __stdcall ConvertStringSecurityDescriptorToSecurityDescriptorW(const wchar_t16* sddl,
                                                                                          DWORD rev, void** sd,
                                                                                          DWORD* sd_size)
{
    if (sd)
        *sd = (void*)0;
    if (sd_size)
        *sd_size = 0u;
    if (!sddl || !sd || rev != 1u)
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_INVALID_PARAMETER);
        return 0;
    }
    uint32_t wlen = 0;
    while (sddl[wlen] != 0)
        ++wlen;
    char* abuf = (char*)sec32_alloc((size_t)wlen + 1u);
    if (!abuf)
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    duet_sec_w_to_a(sddl, abuf, wlen + 1u);
    const BOOL ok = ConvertStringSecurityDescriptorToSecurityDescriptorA(abuf, rev, sd, sd_size);
    sec32_free(abuf);
    return ok;
}

__declspec(dllexport) BOOL __stdcall ConvertSecurityDescriptorToStringSecurityDescriptorA(const void* sd, DWORD rev,
                                                                                          DWORD sec_info, char** str,
                                                                                          DWORD* str_len)
{
    uint32_t err = 0;
    const int ok = duet_sec_sd_to_sddl_a(sd, rev, sec_info, str, str_len, &k_sec32_ops, &err);
    if (!ok)
        (void)duet_syscall1(SYS_SETLASTERROR, err);
    return ok;
}

__declspec(dllexport) BOOL __stdcall ConvertSecurityDescriptorToStringSecurityDescriptorW(const void* sd, DWORD rev,
                                                                                          DWORD sec_info,
                                                                                          wchar_t16** str,
                                                                                          DWORD* str_len)
{
    if (str)
        *str = (wchar_t16*)0;
    if (str_len)
        *str_len = 0u;
    if (!str)
    {
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_INVALID_PARAMETER);
        return 0;
    }
    char* astr = (char*)0;
    uint32_t alen = 0u;
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, rev, sec_info, &astr, &alen))
        return 0;
    wchar_t16* wstr = (wchar_t16*)sec32_alloc(((size_t)alen + 1u) * sizeof(wchar_t16));
    if (!wstr)
    {
        sec32_free(astr);
        (void)duet_syscall1(SYS_SETLASTERROR, ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    for (uint32_t i = 0; i <= alen; ++i)
        wstr[i] = (wchar_t16)(unsigned char)astr[i];
    sec32_free(astr);
    *str = wstr;
    if (str_len)
        *str_len = alen;
    return 1;
}

__declspec(dllexport) BOOL __stdcall AccessCheck(const void* sd, HANDLE token, DWORD desired,
                                                 const DuetGenericMapping* gm, void* priv_set, DWORD* priv_len,
                                                 DWORD* granted, BOOL* status)
{
    (void)token;
    if (priv_set && priv_len && *priv_len >= 8u)
    {
        duet_sec_wr32((uint8_t*)priv_set, 0u);
        duet_sec_wr32((uint8_t*)priv_set + 4u, 0u);
        *priv_len = 8u;
    }
    uint32_t err = 0;
    int st = 0;
    if (!duet_sec_access_check(sd, sec32_get_token(), desired, gm, granted, &st, &err))
    {
        (void)duet_syscall1(SYS_SETLASTERROR, err);
        return 0;
    }
    *status = st ? 1 : 0;
    if (!st)
        (void)duet_syscall1(SYS_SETLASTERROR, err);
    return 1;
}

/* ------------------------------------------------------------------
 * ETW — in-process provider/session registry + bounded event ring
 * ------------------------------------------------------------------ */

/* App-compat `ignore_etw` (SYS_COMPAT_QUERY = 206, bit 1 of
 * CompatPolicyBits in kernel/syscall/syscall.h): EventRegister /
 * EventWrite* succeed as no-ops. Mirrors advapi32.c. The policy never
 * changes for a process's lifetime, so it is read once; racing first
 * callers all store the same answer. */
#define SEC32_COMPAT_BIT_IGNORE_ETW (1u << 1)
#define SEC32_COMPAT_CACHE_PRIMED (1u << 31)
/* Nonzero, so callers that treat 0 as "not registered" stay on their
 * registered path. */
#define SEC32_ETW_IGNORED_HANDLE 1ull

static unsigned g_sec32_compat_cache = 0;

#ifndef DUETOS_ADVAPI32_32_SEC_HOST_TEST
static unsigned sec32_compat_query_raw(void)
{
    return (unsigned)duet_syscall0(206 /* SYS_COMPAT_QUERY */);
}
#endif /* host tests (tests/host/test_w3a_advapi32_32_ignore_etw.c) supply a recorder */

static int sec32_ignore_etw(void)
{
    unsigned bits = g_sec32_compat_cache;
    if ((bits & SEC32_COMPAT_CACHE_PRIMED) == 0)
    {
        bits = sec32_compat_query_raw() | SEC32_COMPAT_CACHE_PRIMED;
        g_sec32_compat_cache = bits;
    }
    return (bits & SEC32_COMPAT_BIT_IGNORE_ETW) != 0;
}

__declspec(dllexport) DWORD __stdcall EventRegister(const void* provider_id, void* callback, void* context,
                                                    unsigned long long* handle)
{
    if (sec32_ignore_etw())
    {
        if (handle == (unsigned long long*)0)
            return ERROR_INVALID_PARAMETER;
        *handle = SEC32_ETW_IGNORED_HANDLE;
        return ERROR_SUCCESS;
    }
    DuetEtwState* st = sec32_get_etw();
    if (!st)
        return ERROR_NOT_ENOUGH_MEMORY;
    return duet_etw_register(st, provider_id, (DuetEtwEnableCallback)callback, context, handle);
}

__declspec(dllexport) DWORD __stdcall EventUnregister(unsigned long long handle)
{
    if (sec32_ignore_etw())
        return ERROR_SUCCESS;
    DuetEtwState* st = sec32_get_etw();
    if (!st)
        return ERROR_INVALID_HANDLE;
    return duet_etw_unregister(st, handle);
}

__declspec(dllexport) DWORD __stdcall EventWriteTransfer(unsigned long long handle, const void* descriptor,
                                                         const void* activity, const void* related, DWORD count,
                                                         void* data)
{
    if (sec32_ignore_etw())
        return ERROR_SUCCESS;
    DuetEtwState* st = sec32_get_etw();
    if (!st)
        return ERROR_INVALID_HANDLE;
    return duet_etw_write_transfer(st, handle, (const DuetEtwEventDescriptor*)descriptor, activity, related, count,
                                   (const DuetEtwDataDescriptor*)data, sec32_clock);
}

__declspec(dllexport) DWORD __stdcall EventWrite(unsigned long long handle, const void* descriptor, DWORD count,
                                                 void* data)
{
    return EventWriteTransfer(handle, descriptor, (const void*)0, (const void*)0, count, data);
}

__declspec(dllexport) BOOL __stdcall EventEnabled(unsigned long long handle, const void* descriptor)
{
    if (sec32_ignore_etw())
        return 0; /* no session ever consumes a dropped event */
    DuetEtwState* st = sec32_get_etw();
    if (!st)
        return 0;
    return duet_etw_event_enabled(st, handle, (const DuetEtwEventDescriptor*)descriptor);
}

__declspec(dllexport) DWORD __stdcall StartTraceW(unsigned long long* session_handle, const wchar_t16* instance_name,
                                                  void* properties)
{
    DuetEtwState* st = sec32_get_etw();
    if (!st)
        return ERROR_NOT_ENOUGH_MEMORY;
    char aname[64];
    duet_sec_w_to_a(instance_name, aname, (uint32_t)sizeof(aname));
    return duet_etw_start_trace_a(st, session_handle, aname, properties);
}

__declspec(dllexport) DWORD __stdcall ControlTraceW(unsigned long long session_handle, const wchar_t16* instance_name,
                                                    void* properties, DWORD control_code)
{
    DuetEtwState* st = sec32_get_etw();
    if (!st)
        return DUET_ERR_WMI_INSTANCE_NOT_FOUND;
    char aname[64];
    duet_sec_w_to_a(instance_name, aname, (uint32_t)sizeof(aname));
    return duet_etw_control_trace_a(st, session_handle, aname, properties, control_code);
}

__declspec(dllexport) DWORD __stdcall EnableTraceEx2(unsigned long long trace_handle, const void* provider_id,
                                                     DWORD control_code, BYTE level,
                                                     unsigned long long match_any_keyword,
                                                     unsigned long long match_all_keyword, DWORD timeout,
                                                     void* enable_params)
{
    (void)timeout;
    (void)enable_params;
    DuetEtwState* st = sec32_get_etw();
    if (!st)
        return ERROR_INVALID_HANDLE;
    return duet_etw_enable_trace_ex2(st, trace_handle, provider_id, control_code, level, match_any_keyword,
                                     match_all_keyword);
}
