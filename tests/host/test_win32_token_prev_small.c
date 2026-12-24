/* AdjustTokenPrivileges with a PreviousState buffer that is too small, in both
 * advapi32 DLLs: the kernel answers -2 and has changed nothing. The caller must
 * see FALSE, ERROR_INSUFFICIENT_BUFFER and the length to come back with, and the
 * DLL's own copy of the token must not change either. Built once per DLL
 * (TOKEN_TEST_32 = the i386 one); every int $0x80 is trapped. */
#define _GNU_SOURCE
#include "dp_win32_int80_trap.h"
#include "w2a_c_check.h"

#define __declspec(x)
#define __stdcall
#ifdef TOKEN_TEST_32
#include "../../userland/libs/advapi32_32/advapi32_32_sec.c"
#define TOKEN_STATE() sec32_get_token()
#define LAST_ERROR_ARG() ((long long)g_int80_last_rbx)
#else
#include "../../userland/libs/advapi32/advapi32.c"
#define TOKEN_STATE() adv_get_token_state()
#define LAST_ERROR_ARG() ((long long)g_int80_last_rdi)
#endif
#undef __declspec

/* Attributes of one privilege in TokenPrivileges, -1 when it is not listed. */
static int listed_attributes(unsigned int luid)
{
    static unsigned int info[1 + 3 * 8];
    DWORD used = 0;
    if (!GetTokenInformation((HANDLE)0x1000, 3 /* TokenPrivileges */, info, sizeof(info), &used))
        return -2;
    for (unsigned int i = 0; i < info[0]; ++i)
        if (info[1 + 3 * i] == luid)
            return (int)info[3 + 3 * i];
    return -1;
}

int main(void)
{
    /* TOKEN_PRIVILEGES with one entry: disable SeBackupPrivilege (17). */
    static unsigned int one[4] = {1u, 17u, 0u, 0u};
    static unsigned int prev[13];
    DWORD need = 0;
    const unsigned long long caps = TOKEN_STATE()->cap_mask;
    const unsigned int integrity = TOKEN_STATE()->integrity_rid;
    W2A_EXPECT((caps & DUET_CAP_BIT_FS_READ) != 0);
    W2A_EXPECT(dp_int80_trap_install() == 0);

    g_int80_reply = -2;
    W2A_EXPECT(AdjustTokenPrivileges((HANDLE)0x1000, 0, one, 4, prev, &need) == 0);
    W2A_EXPECT(g_int80_returned == 2);
    W2A_EXPECT(g_int80_returned_nr == 10 /* SYS_SETLASTERROR */);
    W2A_EXPECT(LAST_ERROR_ARG() == 122 /* ERROR_INSUFFICIENT_BUFFER */);
    W2A_EXPECT(need == 16u);

    /* Disable all: the kernel reports its four mapped privileges. */
    g_int80_returned = 0;
    g_int80_returned_nr = -1;
    W2A_EXPECT(AdjustTokenPrivileges((HANDLE)0x1000, 1, (void*)0, 4, prev, &need) == 0);
    W2A_EXPECT(g_int80_returned == 2);
    W2A_EXPECT(g_int80_returned_nr == 10);
    W2A_EXPECT(LAST_ERROR_ARG() == 122);
    W2A_EXPECT(need == 52u);
    W2A_EXPECT(TOKEN_STATE()->cap_mask == caps);
    W2A_EXPECT(TOKEN_STATE()->integrity_rid == integrity);

    /* Any other refusal is an error too, never a bare FALSE. */
    g_int80_reply = -1;
    g_int80_returned = 0;
    W2A_EXPECT(AdjustTokenPrivileges((HANDLE)0x1000, 0, one, 52, prev, &need) == 0);
    W2A_EXPECT(g_int80_returned == 2);
    W2A_EXPECT(LAST_ERROR_ARG() == 50 /* ERROR_NOT_SUPPORTED */);
    W2A_EXPECT(need == 0u);

    /* Some of the privileges could not be changed: TRUE, and the last error says so. */
    static unsigned int unknown[4] = {1u, 14u, 0u, 2u};
    g_int80_reply = 1;
    g_int80_returned = 0;
    W2A_EXPECT(AdjustTokenPrivileges((HANDLE)0x1000, 0, unknown, 52, prev, &need) == 1);
    W2A_EXPECT(g_int80_returned == 2);
    W2A_EXPECT(LAST_ERROR_ARG() == 1300 /* ERROR_NOT_ALL_ASSIGNED */);

    /* More entries than a request may have: refused before the kernel is asked. */
    static unsigned int many[4] = {65u, 17u, 0u, 0u};
    g_int80_returned = 0;
    W2A_EXPECT(AdjustTokenPrivileges((HANDLE)0x1000, 0, many, 52, prev, &need) == 0);
    W2A_EXPECT(g_int80_returned == 1);
    W2A_EXPECT(LAST_ERROR_ARG() == 87 /* ERROR_INVALID_PARAMETER */);

    /* Success changes the DLL's copy as well. */
    g_int80_reply = 0;
    g_int80_returned = 0;
    W2A_EXPECT(AdjustTokenPrivileges((HANDLE)0x1000, 0, one, 52, prev, &need) == 1);
    W2A_EXPECT(need == 16u);
    /* SeBackup off is a state of the privilege: the file capability stays, and
     * TokenPrivileges goes on listing it, without SE_PRIVILEGE_ENABLED. */
    W2A_EXPECT(TOKEN_STATE()->cap_mask == caps);
    W2A_EXPECT(listed_attributes(17u) == 0);
    W2A_EXPECT(listed_attributes(18u) == 2);
    static unsigned int backup_on[4] = {1u, 17u, 0u, 2u};
    W2A_EXPECT(AdjustTokenPrivileges((HANDLE)0x1000, 0, backup_on, 0, (void*)0, (DWORD*)0) == 1);
    W2A_EXPECT(listed_attributes(17u) == 2);

    W2A_EXPECT(AdjustTokenPrivileges((HANDLE)0x1000, 1, (void*)0, 0, (void*)0, (DWORD*)0) == 1);
    W2A_EXPECT(TOKEN_STATE()->cap_mask == caps);
    W2A_EXPECT(listed_attributes(17u) == 0);
    W2A_EXPECT(listed_attributes(18u) == 0);

    /* SE_PRIVILEGE_REMOVED takes it off the token for good. */
    static unsigned int removed[4] = {1u, 17u, 0u, 4u};
    W2A_EXPECT(AdjustTokenPrivileges((HANDLE)0x1000, 0, removed, 0, (void*)0, (DWORD*)0) == 1);
    W2A_EXPECT(TOKEN_STATE()->cap_mask == (caps & ~(unsigned long long)DUET_CAP_BIT_FS_READ));
    W2A_EXPECT(listed_attributes(17u) == -1);
    W2A_EXPECT(AdjustTokenPrivileges((HANDLE)0x1000, 0, backup_on, 0, (void*)0, (DWORD*)0) == 1);
    W2A_EXPECT(listed_attributes(17u) == -1);
#ifdef TOKEN_TEST_32
    return w2a_finish("win32_token_prev_small_32");
#else
    return w2a_finish("win32_token_prev_small");
#endif
}
