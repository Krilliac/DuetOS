/*
 * security_smoke — exercise security-descriptor / SID APIs.
 *
 *   InitializeSecurityDescriptor
 *   IsValidSecurityDescriptor
 *   AllocateAndInitializeSid
 *   IsValidSid
 *   FreeSid
 *   InitializeAcl
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[security_smoke] starting\r\n");

    SECURITY_DESCRIPTOR sd = {0};
    BOOL ok = InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SmokeOut("[security_smoke] InitializeSecurityDescriptor = ");
    SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");

    BOOL valid = IsValidSecurityDescriptor(&sd);
    SmokeOut("[security_smoke] IsValidSecurityDescriptor = ");
    SmokeExpect(valid, "PASS\r\n", "FAIL\r\n");

    /* AllocateAndInitializeSid + IsValidSid + FreeSid. */
    {
        SID_IDENTIFIER_AUTHORITY auth = SECURITY_NT_AUTHORITY;
        PSID sid = NULL;
        BOOL a = AllocateAndInitializeSid(&auth, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &sid);
        SmokeOut("[security_smoke] AllocateAndInitializeSid = ");
        SmokeExpect(a && sid != NULL, "PASS\r\n", "FAIL\r\n");

        if (sid != NULL)
        {
            BOOL v = IsValidSid(sid);
            SmokeOut("[security_smoke] IsValidSid             = ");
            SmokeExpect(v, "PASS\r\n", "FAIL\r\n");
            FreeSid(sid);
        }
    }

    /* InitializeAcl. */
    {
        unsigned char acl_buf[64] = {0};
        BOOL ok = InitializeAcl((PACL)acl_buf, sizeof(acl_buf), ACL_REVISION);
        SmokeOut("[security_smoke] InitializeAcl         = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[security_smoke] done\r\n");
    SmokeFinish("ring3-security-smoke");
}
