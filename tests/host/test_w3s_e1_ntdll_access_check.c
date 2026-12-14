/* E-S17: ntdll NtAccessCheck / NtCheckTokenMembership / NtPrivilegeCheck
 * used to grant everything (AccessStatus TRUE, GrantedAccess = Desired,
 * IsMember TRUE, Result TRUE), and NtSetInformationToken /
 * NtAdjustGroupsToken reported a token reduction that never happened.
 * This test includes the shipping ntdll_facades.c and checks each call
 * against the shared security engine's token view (non-elevated user,
 * Everyone/Users/Authenticated Users/Interactive, SeChangeNotify +
 * SeBackup + SeRestore). The int-0x80 wrappers elsewhere in the TU are
 * compiled but never reached. */
#include "w2a_c_check.h"

/* Included here as well so the test also compiles against the old TU
 * (which did not include the engine) for the RED run. */
#include "../../userland/libs/common/duet_security_acl.h"

#define __declspec(x)
#include "../../userland/libs/ntdll/ntdll_facades.c"
#undef __declspec

/* Defined in other ntdll TUs; the wait / IOCP paths that reference them
 * are not exercised here. */
NTSTATUS NtQuerySystemTime(long long* SystemTime)
{
    *SystemTime = 0;
    return NTSTATUS_SUCCESS;
}

NTSTATUS NtWaitForSingleObject(HANDLE h, BOOL bAlertable, const long long* timeout100ns)
{
    (void)h;
    (void)bAlertable;
    (void)timeout100ns;
    return NTSTATUS_UNSUCCESSFUL;
}

#define T_STATUS_ACCESS_DENIED 0xC0000022UL
#define T_STATUS_NOT_IMPLEMENTED 0xC0000002UL
#define T_STATUS_BUFFER_TOO_SMALL 0xC0000023UL
#define T_STATUS_INVALID_SID 0xC0000078UL
#define T_STATUS_INVALID_SECURITY_DESCR 0xC0000079UL

static const unsigned char kEveryone[12] = {1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0};               /* S-1-1-0 */
static const unsigned char kAdmins[16] = {1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0}; /* S-1-5-32-544 */

typedef struct
{
    unsigned char type; /* 0 allow, 1 deny */
    unsigned int mask;
    const unsigned char* sid;
    unsigned int sid_len;
} TestAce;

static void put16(unsigned char* p, unsigned int v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
}

static void put32(unsigned char* p, unsigned int v)
{
    put16(p, v & 0xFFFFu);
    put16(p + 2, v >> 16);
}

static unsigned int get32(const unsigned char* p)
{
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8) | ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}

/* Self-relative SD (SE_DACL_PRESENT | SE_SELF_RELATIVE). with_dacl == 0
 * leaves OffsetDacl 0: a present-but-NULL DACL. */
static void build_sd(unsigned char* buf, int with_dacl, const TestAce* aces, unsigned int ace_count)
{
    memset(buf, 0, 256);
    buf[0] = 1;
    put16(buf + 2, 0x8004u);
    if (!with_dacl)
        return;
    put32(buf + 16, 20u);
    unsigned char* acl = buf + 20;
    unsigned int off = 8;
    for (unsigned int i = 0; i < ace_count; ++i)
    {
        unsigned char* a = acl + off;
        const unsigned int size = 8u + aces[i].sid_len;
        a[0] = aces[i].type;
        a[1] = 0;
        put16(a + 2, size);
        put32(a + 4, aces[i].mask);
        memcpy(a + 8, aces[i].sid, aces[i].sid_len);
        off += size;
    }
    acl[0] = 2;
    put16(acl + 2, off);
    put16(acl + 4, ace_count);
}

static const DuetGenericMapping kFileMapping = {0x120089u, 0x120116u, 0x1200A0u, 0x1F01FFu};

static NTSTATUS check(const unsigned char* sd, ULONG desired, ULONG* granted, NTSTATUS* status)
{
    *granted = 0xDEADu;
    *status = 0xDEADu;
    return NtAccessCheck((void*)sd, (HANDLE)0xA00, desired, (void*)&kFileMapping, 0, 0, granted, status);
}

static void test_access_check(void)
{
    unsigned char sd[256];
    ULONG granted;
    NTSTATUS status;

    build_sd(sd, 1, 0, 0); /* empty DACL denies everything */
    W2A_EXPECT(check(sd, 0x1u, &granted, &status) == NTSTATUS_SUCCESS);
    W2A_EXPECT(status == T_STATUS_ACCESS_DENIED);
    W2A_EXPECT(granted == 0);

    const TestAce read_only[] = {{0, 0x120089u, kEveryone, sizeof(kEveryone)}};
    build_sd(sd, 1, read_only, 1);
    W2A_EXPECT(check(sd, 0x1u, &granted, &status) == NTSTATUS_SUCCESS);
    W2A_EXPECT(status == NTSTATUS_SUCCESS);
    W2A_EXPECT(granted == 0x1u);
    W2A_EXPECT(check(sd, 0x2u, &granted, &status) == NTSTATUS_SUCCESS); /* FILE_WRITE_DATA not allowed */
    W2A_EXPECT(status == T_STATUS_ACCESS_DENIED);
    W2A_EXPECT(granted == 0);

    const TestAce deny_first[] = {{1, 0x1u, kEveryone, sizeof(kEveryone)},
                                  {0, 0x1F01FFu, kEveryone, sizeof(kEveryone)}};
    build_sd(sd, 1, deny_first, 2);
    W2A_EXPECT(check(sd, 0x1u, &granted, &status) == NTSTATUS_SUCCESS);
    W2A_EXPECT(status == T_STATUS_ACCESS_DENIED);

    const TestAce admins_only[] = {{0, 0x1F01FFu, kAdmins, sizeof(kAdmins)}};
    build_sd(sd, 1, admins_only, 1); /* token is not elevated */
    W2A_EXPECT(check(sd, 0x1u, &granted, &status) == NTSTATUS_SUCCESS);
    W2A_EXPECT(status == T_STATUS_ACCESS_DENIED);

    build_sd(sd, 0, 0, 0); /* NULL DACL grants */
    W2A_EXPECT(check(sd, 0x3u, &granted, &status) == NTSTATUS_SUCCESS);
    W2A_EXPECT(status == NTSTATUS_SUCCESS);
    W2A_EXPECT(granted == 0x3u);

    sd[0] = 9; /* bad revision */
    W2A_EXPECT(check(sd, 0x1u, &granted, &status) == T_STATUS_INVALID_SECURITY_DESCR);
    W2A_EXPECT(status == T_STATUS_ACCESS_DENIED);
    W2A_EXPECT(granted == 0);
    W2A_EXPECT(NtAccessCheck(0, (HANDLE)0xA00, 1u, (void*)&kFileMapping, 0, 0, &granted, &status) ==
               T_STATUS_INVALID_SECURITY_DESCR);
}

static void test_access_check_privilege_set(void)
{
    unsigned char sd[256];
    const TestAce read_only[] = {{0, 0x120089u, kEveryone, sizeof(kEveryone)}};
    build_sd(sd, 1, read_only, 1);
    unsigned char privs[20];
    ULONG plen = 4;
    ULONG granted = 0;
    NTSTATUS status = 0;
    W2A_EXPECT(NtAccessCheck(sd, (HANDLE)0xA00, 1u, (void*)&kFileMapping, privs, &plen, &granted, &status) ==
               T_STATUS_BUFFER_TOO_SMALL);
    W2A_EXPECT(plen == 8);
    memset(privs, 0xAA, sizeof(privs));
    plen = sizeof(privs);
    W2A_EXPECT(NtAccessCheck(sd, (HANDLE)0xA00, 1u, (void*)&kFileMapping, privs, &plen, &granted, &status) ==
               NTSTATUS_SUCCESS);
    W2A_EXPECT(status == NTSTATUS_SUCCESS);
    W2A_EXPECT(plen == 8);
    W2A_EXPECT(get32(privs) == 0 && get32(privs + 4) == 0);
}

static void test_token_membership(void)
{
    BOOL member = 7;
    W2A_EXPECT(NtCheckTokenMembership((HANDLE)0, (void*)kEveryone, &member) == NTSTATUS_SUCCESS);
    W2A_EXPECT(member == 1);
    member = 7;
    W2A_EXPECT(NtCheckTokenMembership((HANDLE)0, (void*)kAdmins, &member) == NTSTATUS_SUCCESS);
    W2A_EXPECT(member == 0);
    unsigned char bad_sid[12] = {3, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0};
    member = 7;
    W2A_EXPECT(NtCheckTokenMembership((HANDLE)0, bad_sid, &member) == T_STATUS_INVALID_SID);
    W2A_EXPECT(member == 0);
}

/* PRIVILEGE_SET with up to 3 LUID_AND_ATTRIBUTES. */
static void build_privs(unsigned char* buf, unsigned int control, const unsigned int* luids, unsigned int n)
{
    memset(buf, 0, 8 + 3 * 12);
    put32(buf, n);
    put32(buf + 4, control);
    for (unsigned int i = 0; i < n; ++i)
        put32(buf + 8 + i * 12, luids[i]);
}

static void test_privilege_check(void)
{
    unsigned char set[8 + 3 * 12];
    BOOL result = 7;

    const unsigned int change_notify[] = {23u};
    build_privs(set, 0, change_notify, 1);
    W2A_EXPECT(NtPrivilegeCheck((HANDLE)0xA00, set, &result) == NTSTATUS_SUCCESS);
    W2A_EXPECT(result == 1);
    W2A_EXPECT((get32(set + 16) & 0x80000000u) != 0);

    const unsigned int debug[] = {20u}; /* SeDebugPrivilege: not held */
    build_privs(set, 0, debug, 1);
    W2A_EXPECT(NtPrivilegeCheck((HANDLE)0xA00, set, &result) == NTSTATUS_SUCCESS);
    W2A_EXPECT(result == 0);
    W2A_EXPECT((get32(set + 16) & 0x80000000u) == 0);

    const unsigned int mixed[] = {23u, 20u};
    build_privs(set, 1, mixed, 2); /* PRIVILEGE_SET_ALL_NECESSARY */
    W2A_EXPECT(NtPrivilegeCheck((HANDLE)0xA00, set, &result) == NTSTATUS_SUCCESS);
    W2A_EXPECT(result == 0);
    build_privs(set, 0, mixed, 2); /* any one suffices */
    W2A_EXPECT(NtPrivilegeCheck((HANDLE)0xA00, set, &result) == NTSTATUS_SUCCESS);
    W2A_EXPECT(result == 1);
    W2A_EXPECT((get32(set + 16) & 0x80000000u) != 0);
    W2A_EXPECT((get32(set + 28) & 0x80000000u) == 0);

    build_privs(set, 0, change_notify, 1);
    put32(set + 12, 1u); /* forged LUID HighPart */
    W2A_EXPECT(NtPrivilegeCheck((HANDLE)0xA00, set, &result) == NTSTATUS_SUCCESS);
    W2A_EXPECT(result == 0);

    put32(set, 100000u); /* absurd PrivilegeCount */
    W2A_EXPECT(NtPrivilegeCheck((HANDLE)0xA00, set, &result) == NTSTATUS_INVALID_PARAMETER);
    W2A_EXPECT(result == 0);
}

static void test_token_writes_fail(void)
{
    unsigned char info[16] = {0};
    W2A_EXPECT(NtSetInformationToken((HANDLE)0xA00, 25u, info, sizeof(info)) == T_STATUS_NOT_IMPLEMENTED);
    ULONG ret = 99;
    W2A_EXPECT(NtAdjustGroupsToken((HANDLE)0xA00, 0, info, sizeof(info), 0, &ret) == T_STATUS_NOT_IMPLEMENTED);
    W2A_EXPECT(ret == 0);
}

int main(void)
{
    test_access_check();
    test_access_check_privilege_set();
    test_token_membership();
    test_privilege_check();
    test_token_writes_fail();
    return w2a_finish("w3s_e1_ntdll_access_check");
}
