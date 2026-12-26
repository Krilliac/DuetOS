#ifndef DUETOS_USERLAND_SECURITY_ACL_H
#define DUETOS_USERLAND_SECURITY_ACL_H

/*
 * userland/libs/common/duet_security_acl.h
 *
 * Freestanding Win32 Security Engine shared by advapi32.dll (x64),
 * advapi32_32 (i386), and host C++23 ASan/UBSan + MSVC tests:
 *   - Binary SID validation, parsing, formatting, and well-known SDDL aliases
 *   - Binary ACL / ACCESS_ALLOWED_ACE / ACCESS_DENIED_ACE manipulation &
 *     SetEntriesInAclW/A (canonical deny-before-allow ordering)
 *   - Absolute & Self-Relative SECURITY_DESCRIPTOR manipulation + MakeSelfRelativeSD
 *   - SDDL parser & serializer (O:, G:, D:, S:, flags, rights, aliases & S-1-...)
 *   - Canonical Windows DACL AccessCheck + MapGenericMask
 *   - Capability-backed TokenInformation (User/Groups/Privileges/Elevation/
 *     ElevationType/IntegrityLevel/DefaultDacl/SessionId) & CheckTokenMembership
 *   - In-process ETW provider/session registry and bounded timestamped event ring
 *
 * Pure C99/C11 freestanding (no libc). Uses caller-supplied alloc/free/clock
 * callbacks so the DLLs stay tiny in .bss and host tests run cleanly under ASan.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

#if defined(__clang__)
#define DUET_SEC_FN static __attribute__((noinline, minsize, unused))
#elif defined(__GNUC__)
#define DUET_SEC_FN static __attribute__((noinline, unused))
#else
#define DUET_SEC_FN static inline
#endif

/* Win32 error codes used by the security engine. */
#define DUET_ERR_SUCCESS 0u
#define DUET_ERR_ACCESS_DENIED 5u
#define DUET_ERR_INVALID_HANDLE 6u
#define DUET_ERR_NOT_ENOUGH_MEMORY 8u
#define DUET_ERR_NOT_SUPPORTED 50u
#define DUET_ERR_INVALID_PARAMETER 87u
#define DUET_ERR_INSUFFICIENT_BUFFER 122u
#define DUET_ERR_INVALID_ACL 1336u
#define DUET_ERR_INVALID_SID 1337u
#define DUET_ERR_INVALID_SECURITY_DESCR 1338u
#define DUET_ERR_NO_SUCH_LOGON_SESSION 1312u
#define DUET_ERR_WMI_INSTANCE_NOT_FOUND 4201u

/* SID / ACL / SD constants. */
#define DUET_SID_REVISION 1u
#define DUET_SID_MAX_SUB_AUTHORITIES 15u
#define DUET_SID_MAX_BYTES 68u

#define DUET_ACL_REVISION 2u
#define DUET_ACL_REVISION_DS 4u
#define DUET_SD_REVISION 1u
#define DUET_SDDL_REVISION_1 1u

/* ACE types & flags. */
#define DUET_ACCESS_ALLOWED_ACE_TYPE 0u
#define DUET_ACCESS_DENIED_ACE_TYPE 1u
#define DUET_SYSTEM_AUDIT_ACE_TYPE 2u
#define DUET_SYSTEM_MANDATORY_LABEL_ACE_TYPE 0x11u

#define DUET_OBJECT_INHERIT_ACE 0x01u
#define DUET_CONTAINER_INHERIT_ACE 0x02u
#define DUET_NO_PROPAGATE_INHERIT_ACE 0x04u
#define DUET_INHERIT_ONLY_ACE 0x08u
#define DUET_INHERITED_ACE 0x10u
#define DUET_SUCCESSFUL_ACCESS_ACE_FLAG 0x40u
#define DUET_FAILED_ACCESS_ACE_FLAG 0x80u

/* SECURITY_DESCRIPTOR control bits. */
#define DUET_SE_OWNER_DEFAULTED 0x0001u
#define DUET_SE_GROUP_DEFAULTED 0x0002u
#define DUET_SE_DACL_PRESENT 0x0004u
#define DUET_SE_DACL_DEFAULTED 0x0008u
#define DUET_SE_SACL_PRESENT 0x0010u
#define DUET_SE_SACL_DEFAULTED 0x0020u
#define DUET_SE_DACL_AUTO_INHERIT_REQ 0x0100u
#define DUET_SE_SACL_AUTO_INHERIT_REQ 0x0200u
#define DUET_SE_DACL_AUTO_INHERITED 0x0400u
#define DUET_SE_SACL_AUTO_INHERITED 0x0800u
#define DUET_SE_DACL_PROTECTED 0x1000u
#define DUET_SE_SACL_PROTECTED 0x2000u
#define DUET_SE_SELF_RELATIVE 0x8000u

/* SECURITY_INFORMATION bits. */
#define DUET_OWNER_SECURITY_INFORMATION 0x00000001u
#define DUET_GROUP_SECURITY_INFORMATION 0x00000002u
#define DUET_DACL_SECURITY_INFORMATION 0x00000004u
#define DUET_SACL_SECURITY_INFORMATION 0x00000008u
#define DUET_LABEL_SECURITY_INFORMATION 0x00000010u

/* Generic & special access masks. */
#define DUET_GENERIC_READ 0x80000000u
#define DUET_GENERIC_WRITE 0x40000000u
#define DUET_GENERIC_EXECUTE 0x20000000u
#define DUET_GENERIC_ALL 0x10000000u
#define DUET_MAXIMUM_ALLOWED 0x02000000u

/* EXPLICIT_ACCESS modes and TRUSTEE forms. */
#define DUET_NOT_USED_ACCESS 0u
#define DUET_GRANT_ACCESS 1u
#define DUET_SET_ACCESS 2u
#define DUET_DENY_ACCESS 3u
#define DUET_REVOKE_ACCESS 4u

#define DUET_TRUSTEE_IS_SID 0u
#define DUET_TRUSTEE_IS_NAME 1u

/* Token info classes. */
#define DUET_TOKEN_USER 1u
#define DUET_TOKEN_GROUPS 2u
#define DUET_TOKEN_PRIVILEGES 3u
#define DUET_TOKEN_OWNER 4u
#define DUET_TOKEN_PRIMARY_GROUP 5u
#define DUET_TOKEN_DEFAULT_DACL 6u
#define DUET_TOKEN_SESSION_ID 12u
#define DUET_TOKEN_ELEVATION_TYPE 18u
#define DUET_TOKEN_ELEVATION 20u
#define DUET_TOKEN_INTEGRITY_LEVEL 25u

/* Group & privilege attributes. */
#define DUET_SE_GROUP_MANDATORY 0x00000001u
#define DUET_SE_GROUP_ENABLED_BY_DEFAULT 0x00000002u
#define DUET_SE_GROUP_ENABLED 0x00000004u
#define DUET_SE_GROUP_OWNER 0x00000008u
#define DUET_SE_GROUP_USE_FOR_DENY_ONLY 0x00000010u
#define DUET_SE_GROUP_INTEGRITY 0x00000020u
#define DUET_SE_GROUP_INTEGRITY_ENABLED 0x00000040u

#define DUET_SE_PRIVILEGE_ENABLED_BY_DEFAULT 0x00000001u
#define DUET_SE_PRIVILEGE_ENABLED 0x00000002u
#define DUET_SE_PRIVILEGE_REMOVED 0x00000004u

/* DuetOS capability projection bits for TokenInformation. */
#define DUET_CAP_BIT_FS_READ (1ULL << 0)
#define DUET_CAP_BIT_FS_WRITE (1ULL << 1)
#define DUET_CAP_BIT_DEBUG (1ULL << 2)
#define DUET_CAP_BIT_SCHED_PRIORITY (1ULL << 3)
#define DUET_CAP_BIT_ADMIN (1ULL << 4)

/* ETW control codes. */
#define DUET_ETW_CONTROL_QUERY 0u
#define DUET_ETW_CONTROL_STOP 1u
#define DUET_ETW_CONTROL_UPDATE 2u
#define DUET_ETW_CONTROL_FLUSH 3u

#define DUET_ETW_ENABLE_DISABLE 0u
#define DUET_ETW_ENABLE_ENABLE 1u
#define DUET_ETW_ENABLE_CAPTURE_STATE 2u

    typedef void* (*DuetSecAllocFn)(size_t bytes);
    typedef void (*DuetSecFreeFn)(void* ptr);
    typedef uint64_t (*DuetSecClockFn)(void);

    typedef struct DuetSecOps
    {
        DuetSecAllocFn alloc_fn;
        DuetSecFreeFn free_fn;
        DuetSecClockFn clock_fn;
    } DuetSecOps;

    typedef struct DuetAclHeader
    {
        uint8_t AclRevision;
        uint8_t Sbz1;
        uint16_t AclSize;
        uint16_t AceCount;
        uint16_t Sbz2;
    } DuetAclHeader;

    typedef struct DuetAceHeader
    {
        uint8_t AceType;
        uint8_t AceFlags;
        uint16_t AceSize;
    } DuetAceHeader;

    typedef struct DuetSecurityDescriptorAbs
    {
        uint8_t Revision;
        uint8_t Sbz1;
        uint16_t Control;
        void* Owner;
        void* Group;
        void* Sacl;
        void* Dacl;
    } DuetSecurityDescriptorAbs;

    typedef struct DuetSecurityDescriptorRel
    {
        uint8_t Revision;
        uint8_t Sbz1;
        uint16_t Control;
        uint32_t Owner;
        uint32_t Group;
        uint32_t Sacl;
        uint32_t Dacl;
    } DuetSecurityDescriptorRel;

    typedef struct DuetGenericMapping
    {
        uint32_t GenericRead;
        uint32_t GenericWrite;
        uint32_t GenericExecute;
        uint32_t GenericAll;
    } DuetGenericMapping;

    typedef struct DuetTrusteeA
    {
        struct DuetTrusteeA* pMultipleTrustee;
        uint32_t MultipleTrusteeOperation;
        uint32_t TrusteeForm;
        uint32_t TrusteeType;
        char* ptstrName;
    } DuetTrusteeA;

    typedef struct DuetTrusteeW
    {
        struct DuetTrusteeW* pMultipleTrustee;
        uint32_t MultipleTrusteeOperation;
        uint32_t TrusteeForm;
        uint32_t TrusteeType;
        uint16_t* ptstrName;
    } DuetTrusteeW;

    typedef struct DuetExplicitAccessA
    {
        uint32_t grfAccessPermissions;
        uint32_t grfAccessMode;
        uint32_t grfInheritance;
        DuetTrusteeA Trustee;
    } DuetExplicitAccessA;

    typedef struct DuetExplicitAccessW
    {
        uint32_t grfAccessPermissions;
        uint32_t grfAccessMode;
        uint32_t grfInheritance;
        DuetTrusteeW Trustee;
    } DuetExplicitAccessW;

    typedef struct DuetSidAndAttributes
    {
        void* Sid;
        uint32_t Attributes;
    } DuetSidAndAttributes;

    typedef struct DuetLuidAndAttributes
    {
        uint32_t LowPart;
        int32_t HighPart;
        uint32_t Attributes;
    } DuetLuidAndAttributes;

    typedef struct DuetTokenGroupEntry
    {
        uint8_t sid[DUET_SID_MAX_BYTES];
        uint32_t sid_len;
        uint32_t attributes;
    } DuetTokenGroupEntry;

#define DUET_TOKEN_MAX_GROUPS 8u

    typedef struct DuetTokenState
    {
        uint8_t user_sid[DUET_SID_MAX_BYTES];
        uint32_t user_sid_len;
        DuetTokenGroupEntry groups[DUET_TOKEN_MAX_GROUPS];
        uint32_t group_count;
        uint64_t cap_mask;
        uint64_t priv_off; /* DUET_CAP_BIT_FS_READ / _WRITE: SeBackup / SeRestore is held but switched off */
        uint32_t session_id;
        uint32_t integrity_rid;
        uint32_t elevated;
        uint32_t elevation_type; /* 1=Default, 2=Full, 3=Limited */
    } DuetTokenState;

    /* ------------------------------------------------------------------
 * Byte / string utilities (freestanding, zero libc)
 * ------------------------------------------------------------------ */

    DUET_SEC_FN void duet_sec_zero(void* dst, size_t n)
    {
        uint8_t* p = (uint8_t*)dst;
        for (size_t i = 0; i < n; ++i)
            p[i] = 0;
    }

    DUET_SEC_FN void duet_sec_copy(void* dst, const void* src, size_t n)
    {
        uint8_t* d = (uint8_t*)dst;
        const uint8_t* s = (const uint8_t*)src;
        for (size_t i = 0; i < n; ++i)
            d[i] = s[i];
    }

    DUET_SEC_FN int duet_sec_memeq(const void* a, const void* b, size_t n)
    {
        const uint8_t* pa = (const uint8_t*)a;
        const uint8_t* pb = (const uint8_t*)b;
        for (size_t i = 0; i < n; ++i)
        {
            if (pa[i] != pb[i])
                return 0;
        }
        return 1;
    }

    DUET_SEC_FN uint16_t duet_sec_rd16(const uint8_t* p)
    {
        return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
    }

    DUET_SEC_FN uint32_t duet_sec_rd32(const uint8_t* p)
    {
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    }

    DUET_SEC_FN void duet_sec_wr16(uint8_t* p, uint16_t v)
    {
        p[0] = (uint8_t)(v & 0xFFu);
        p[1] = (uint8_t)((v >> 8) & 0xFFu);
    }

    DUET_SEC_FN void duet_sec_wr32(uint8_t* p, uint32_t v)
    {
        p[0] = (uint8_t)(v & 0xFFu);
        p[1] = (uint8_t)((v >> 8) & 0xFFu);
        p[2] = (uint8_t)((v >> 16) & 0xFFu);
        p[3] = (uint8_t)((v >> 24) & 0xFFu);
    }

    DUET_SEC_FN char duet_sec_upper(char c)
    {
        return (c >= 'a' && c <= 'z') ? (char)(c - ('a' - 'A')) : c;
    }

    DUET_SEC_FN uint32_t duet_sec_strlen_a(const char* s)
    {
        uint32_t n = 0;
        if (!s)
            return 0;
        while (s[n] != '\0')
            ++n;
        return n;
    }

    DUET_SEC_FN int duet_sec_strieq_a(const char* a, const char* b)
    {
        if (!a || !b)
            return 0;
        while (*a && *b)
        {
            if (duet_sec_upper(*a) != duet_sec_upper(*b))
                return 0;
            ++a;
            ++b;
        }
        return *a == *b;
    }

    DUET_SEC_FN void duet_sec_w_to_a(const uint16_t* src, char* dst, uint32_t cap)
    {
        if (cap == 0)
            return;
        uint32_t i = 0;
        if (src)
        {
            while (i + 1 < cap && src[i] != 0)
            {
                dst[i] = (src[i] < 0x80u) ? (char)src[i] : '?';
                ++i;
            }
        }
        dst[i] = '\0';
    }

    /* ------------------------------------------------------------------
 * Binary SID primitives + Well-known SDDL aliases
 * ------------------------------------------------------------------ */

    DUET_SEC_FN int duet_sec_sid_is_valid(const void* sid)
    {
        if (!sid)
            return 0;
        const uint8_t* b = (const uint8_t*)sid;
        return (b[0] == DUET_SID_REVISION && b[1] <= DUET_SID_MAX_SUB_AUTHORITIES) ? 1 : 0;
    }

    DUET_SEC_FN uint32_t duet_sec_sid_length(const void* sid)
    {
        if (!sid)
            return 0;
        const uint8_t* b = (const uint8_t*)sid;
        if (b[1] > DUET_SID_MAX_SUB_AUTHORITIES)
            return 0;
        return 8u + 4u * (uint32_t)b[1];
    }

    DUET_SEC_FN int duet_sec_sid_equal(const void* a, const void* b)
    {
        if (!duet_sec_sid_is_valid(a) || !duet_sec_sid_is_valid(b))
            return 0;
        const uint32_t la = duet_sec_sid_length(a);
        const uint32_t lb = duet_sec_sid_length(b);
        if (la != lb)
            return 0;
        return duet_sec_memeq(a, b, la);
    }

    DUET_SEC_FN int duet_sec_sid_copy(uint32_t dst_len, void* dst, const void* src)
    {
        if (!dst || !duet_sec_sid_is_valid(src))
            return 0;
        const uint32_t len = duet_sec_sid_length(src);
        if (dst_len < len)
            return 0;
        duet_sec_copy(dst, src, len);
        return 1;
    }

    DUET_SEC_FN void duet_sec_sid_emit(uint8_t* dst, uint64_t authority, uint8_t sub_count, const uint32_t* subs)
    {
        dst[0] = DUET_SID_REVISION;
        dst[1] = sub_count;
        dst[2] = (uint8_t)((authority >> 40) & 0xFFu);
        dst[3] = (uint8_t)((authority >> 32) & 0xFFu);
        dst[4] = (uint8_t)((authority >> 24) & 0xFFu);
        dst[5] = (uint8_t)((authority >> 16) & 0xFFu);
        dst[6] = (uint8_t)((authority >> 8) & 0xFFu);
        dst[7] = (uint8_t)(authority & 0xFFu);
        for (uint8_t i = 0; i < sub_count; ++i)
            duet_sec_wr32(dst + 8u + 4u * (uint32_t)i, subs ? subs[i] : 0u);
    }

#define DUET_SDDL_ALIAS_SUBS 6u

    typedef struct DuetSddlAlias
    {
        char code[2];
        uint8_t authority;
        uint8_t sub_count;
        uint32_t subs[DUET_SDDL_ALIAS_SUBS];
    } DuetSddlAlias;

    /* Microsoft Learn "SID Strings"; RIDs as in winnt.h. LA / LG sit on the
     * local machine SID S-1-5-21-1-1-1 that the token code reports.
     * GAP: domain-relative groups (DA, DU, DG, DD, DC, CA, SA, EA, PA, RO, CN,
     * AP, KA, EK, RS) are refused - there is no domain to take a SID from. */
    static const DuetSddlAlias k_duet_sddl_aliases[] = {
        {{'W', 'D'}, 1, 1, {0u}},                      /* Everyone */
        {{'C', 'O'}, 3, 1, {0u}},                      /* CREATOR OWNER */
        {{'C', 'G'}, 3, 1, {1u}},                      /* CREATOR GROUP */
        {{'O', 'W'}, 3, 1, {4u}},                      /* OWNER RIGHTS */
        {{'N', 'U'}, 5, 1, {2u}},                      /* NETWORK */
        {{'I', 'U'}, 5, 1, {4u}},                      /* INTERACTIVE */
        {{'S', 'U'}, 5, 1, {6u}},                      /* SERVICE */
        {{'A', 'N'}, 5, 1, {7u}},                      /* ANONYMOUS */
        {{'E', 'D'}, 5, 1, {9u}},                      /* Enterprise DCs */
        {{'P', 'S'}, 5, 1, {10u}},                     /* SELF */
        {{'A', 'U'}, 5, 1, {11u}},                     /* Authenticated Users */
        {{'R', 'C'}, 5, 1, {12u}},                     /* Restricted Code */
        {{'S', 'Y'}, 5, 1, {18u}},                     /* LOCAL SYSTEM */
        {{'L', 'S'}, 5, 1, {19u}},                     /* LOCAL SERVICE */
        {{'N', 'S'}, 5, 1, {20u}},                     /* NETWORK SERVICE */
        {{'W', 'R'}, 5, 1, {33u}},                     /* Write Restricted Code */
        {{'B', 'A'}, 5, 2, {32u, 544u}},               /* BUILTIN Administrators */
        {{'B', 'U'}, 5, 2, {32u, 545u}},               /* BUILTIN Users */
        {{'B', 'G'}, 5, 2, {32u, 546u}},               /* BUILTIN Guests */
        {{'P', 'U'}, 5, 2, {32u, 547u}},               /* BUILTIN Power Users */
        {{'A', 'O'}, 5, 2, {32u, 548u}},               /* BUILTIN Account Operators */
        {{'S', 'O'}, 5, 2, {32u, 549u}},               /* BUILTIN Server Operators */
        {{'P', 'O'}, 5, 2, {32u, 550u}},               /* BUILTIN Print Operators */
        {{'B', 'O'}, 5, 2, {32u, 551u}},               /* BUILTIN Backup Operators */
        {{'R', 'E'}, 5, 2, {32u, 552u}},               /* BUILTIN Replicator */
        {{'R', 'U'}, 5, 2, {32u, 554u}},               /* BUILTIN Pre-2000 Compatible Access */
        {{'R', 'D'}, 5, 2, {32u, 555u}},               /* BUILTIN Remote Desktop Users */
        {{'N', 'O'}, 5, 2, {32u, 556u}},               /* BUILTIN Network Configuration Operators */
        {{'M', 'U'}, 5, 2, {32u, 558u}},               /* BUILTIN Performance Monitor Users */
        {{'L', 'U'}, 5, 2, {32u, 559u}},               /* BUILTIN Performance Log Users */
        {{'I', 'S'}, 5, 2, {32u, 568u}},               /* BUILTIN IIS_IUSRS */
        {{'C', 'Y'}, 5, 2, {32u, 569u}},               /* BUILTIN Cryptographic Operators */
        {{'E', 'R'}, 5, 2, {32u, 573u}},               /* BUILTIN Event Log Readers */
        {{'C', 'D'}, 5, 2, {32u, 574u}},               /* BUILTIN Certificate Service DCOM Access */
        {{'R', 'A'}, 5, 2, {32u, 575u}},               /* BUILTIN RDS Remote Access Servers */
        {{'E', 'S'}, 5, 2, {32u, 576u}},               /* BUILTIN RDS Endpoint Servers */
        {{'M', 'S'}, 5, 2, {32u, 577u}},               /* BUILTIN RDS Management Servers */
        {{'H', 'A'}, 5, 2, {32u, 578u}},               /* BUILTIN Hyper-V Administrators */
        {{'A', 'A'}, 5, 2, {32u, 579u}},               /* BUILTIN Access Control Assistance Operators */
        {{'R', 'M'}, 5, 2, {32u, 580u}},               /* BUILTIN Remote Management Users */
        {{'H', 'O'}, 5, 2, {32u, 584u}},               /* BUILTIN User Mode Hardware Operators */
        {{'S', 'H'}, 5, 2, {32u, 585u}},               /* BUILTIN OpenSSH Users */
        {{'A', 'G'}, 5, 2, {32u, 586u}},               /* BUILTIN Agent Users (Windows 11 26200) */
        {{'L', 'A'}, 5, 5, {21u, 1u, 1u, 1u, 500u}},   /* local Administrator */
        {{'L', 'G'}, 5, 5, {21u, 1u, 1u, 1u, 501u}},   /* local Guest */
        {{'U', 'D'}, 5, 6, {84u, 0u, 0u, 0u, 0u, 0u}}, /* User Mode Drivers */
        {{'A', 'C'}, 15, 2, {2u, 1u}},                 /* All application packages */
        {{'L', 'W'}, 16, 1, {4096u}},                  /* Low integrity */
        {{'M', 'E'}, 16, 1, {8192u}},                  /* Medium integrity */
        {{'M', 'P'}, 16, 1, {8448u}},                  /* Medium Plus integrity */
        {{'H', 'I'}, 16, 1, {12288u}},                 /* High integrity */
        {{'S', 'I'}, 16, 1, {16384u}},                 /* System integrity */
        {{'A', 'S'}, 18, 1, {1u}},                     /* Authentication authority asserted */
        {{'S', 'S'}, 18, 1, {2u}},                     /* Service asserted */
    };

#define DUET_SDDL_ALIAS_COUNT (sizeof(k_duet_sddl_aliases) / sizeof(k_duet_sddl_aliases[0]))

    DUET_SEC_FN int duet_sec_sid_from_alias_a(const char* s, uint32_t len, uint8_t out_sid[DUET_SID_MAX_BYTES],
                                              uint32_t* out_len)
    {
        if (len != 2 || !s)
            return 0;
        const char c0 = duet_sec_upper(s[0]);
        const char c1 = duet_sec_upper(s[1]);
        for (size_t i = 0; i < DUET_SDDL_ALIAS_COUNT; ++i)
        {
            if (k_duet_sddl_aliases[i].code[0] == c0 && k_duet_sddl_aliases[i].code[1] == c1)
            {
                duet_sec_sid_emit(out_sid, (uint64_t)k_duet_sddl_aliases[i].authority, k_duet_sddl_aliases[i].sub_count,
                                  k_duet_sddl_aliases[i].subs);
                if (out_len)
                    *out_len = 8u + 4u * (uint32_t)k_duet_sddl_aliases[i].sub_count;
                return 1;
            }
        }
        return 0;
    }

    DUET_SEC_FN int duet_sec_sid_to_alias_a(const void* sid, char out_alias[3])
    {
        if (!duet_sec_sid_is_valid(sid))
            return 0;
        const uint8_t* b = (const uint8_t*)sid;
        if (b[2] != 0 || b[3] != 0 || b[4] != 0 || b[5] != 0 || b[6] != 0)
            return 0;
        const uint8_t auth = b[7];
        const uint8_t cnt = b[1];
        if (cnt < 1 || cnt > DUET_SDDL_ALIAS_SUBS)
            return 0;
        for (size_t i = 0; i < DUET_SDDL_ALIAS_COUNT; ++i)
        {
            if (k_duet_sddl_aliases[i].authority != auth || k_duet_sddl_aliases[i].sub_count != cnt)
                continue;
            uint8_t k = 0;
            while (k < cnt && k_duet_sddl_aliases[i].subs[k] == duet_sec_rd32(b + 8 + 4u * (uint32_t)k))
                ++k;
            if (k == cnt)
            {
                out_alias[0] = k_duet_sddl_aliases[i].code[0];
                out_alias[1] = k_duet_sddl_aliases[i].code[1];
                out_alias[2] = '\0';
                return 1;
            }
        }
        return 0;
    }

    DUET_SEC_FN int duet_sec_parse_u64_span(const char* s, uint32_t len, uint64_t* out)
    {
        if (!s || len == 0 || !out)
            return 0;
        uint64_t val = 0;
        if (len > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
        {
            for (uint32_t i = 2; i < len; ++i)
            {
                char c = s[i];
                uint64_t d;
                if (c >= '0' && c <= '9')
                    d = (uint64_t)(c - '0');
                else if (c >= 'a' && c <= 'f')
                    d = (uint64_t)(c - 'a' + 10);
                else if (c >= 'A' && c <= 'F')
                    d = (uint64_t)(c - 'A' + 10);
                else
                    return 0;
                if (val > (UINT64_MAX >> 4))
                    return 0;
                val = (val << 4) | d;
            }
            *out = val;
            return 1;
        }
        for (uint32_t i = 0; i < len; ++i)
        {
            if (s[i] < '0' || s[i] > '9')
                return 0;
            const uint64_t d = (uint64_t)(s[i] - '0');
            if (val > 0x1999999999999999ULL || (val == 0x1999999999999999ULL && d > 5ULL))
                return 0;
            val = (val << 3) + (val << 1) + d;
        }
        *out = val;
        return 1;
    }

    DUET_SEC_FN int duet_sec_parse_sid_span_a(const char* s, uint32_t len, uint8_t out_sid[DUET_SID_MAX_BYTES],
                                              uint32_t* out_len)
    {
        if (!s || len == 0)
            return 0;
        if (len == 2 && duet_sec_sid_from_alias_a(s, len, out_sid, out_len))
            return 1;
        /* Literal S-1-<auth>(-<subauth>)* */
        if (len < 5 || (s[0] != 'S' && s[0] != 's') || s[1] != '-' || s[2] != '1' || s[3] != '-')
            return 0;
        uint32_t pos = 4;
        uint32_t seg_start = pos;
        while (pos < len && s[pos] != '-')
            ++pos;
        uint64_t auth = 0;
        if (!duet_sec_parse_u64_span(s + seg_start, pos - seg_start, &auth) || auth > 0xFFFFFFFFFFFFULL)
            return 0;
        uint32_t subs[DUET_SID_MAX_SUB_AUTHORITIES];
        uint8_t sub_count = 0;
        while (pos < len)
        {
            if (s[pos] != '-')
                return 0;
            ++pos;
            if (pos >= len || sub_count >= DUET_SID_MAX_SUB_AUTHORITIES)
                return 0;
            seg_start = pos;
            while (pos < len && s[pos] != '-')
                ++pos;
            uint64_t sv = 0;
            if (!duet_sec_parse_u64_span(s + seg_start, pos - seg_start, &sv) || sv > 0xFFFFFFFFULL)
                return 0;
            subs[sub_count++] = (uint32_t)sv;
        }
        duet_sec_sid_emit(out_sid, auth, sub_count, subs);
        if (out_len)
            *out_len = 8u + 4u * (uint32_t)sub_count;
        return 1;
    }

    DUET_SEC_FN int duet_sec_parse_sid_a(const char* s, uint8_t out_sid[DUET_SID_MAX_BYTES], uint32_t* out_len)
    {
        return duet_sec_parse_sid_span_a(s, duet_sec_strlen_a(s), out_sid, out_len);
    }

    typedef struct DuetStrBuf
    {
        char* data;
        uint32_t len;
        uint32_t cap;
        int overflow;
    } DuetStrBuf;

    DUET_SEC_FN void duet_sb_putc(DuetStrBuf* sb, char c)
    {
        if (sb->len + 1u < sb->cap)
        {
            if (sb->data)
                sb->data[sb->len] = c;
        }
        else
        {
            sb->overflow = 1;
        }
        ++sb->len;
    }

    DUET_SEC_FN void duet_sb_puts(DuetStrBuf* sb, const char* s)
    {
        while (*s)
            duet_sb_putc(sb, *s++);
    }

    DUET_SEC_FN void duet_sb_put_u32_dec(DuetStrBuf* sb, uint32_t v)
    {
        char tmp[12];
        int n = 0;
        if (v == 0u)
        {
            duet_sb_putc(sb, '0');
            return;
        }
        while (v > 0u && n < 12)
        {
            tmp[n++] = (char)('0' + (v % 10u));
            v /= 10u;
        }
        while (n > 0)
            duet_sb_putc(sb, tmp[--n]);
    }

    DUET_SEC_FN void duet_sb_put_hex32(DuetStrBuf* sb, uint32_t v)
    {
        static const char kHex[] = "0123456789abcdef";
        duet_sb_puts(sb, "0x");
        int started = 0;
        for (int shift = 28; shift >= 0; shift -= 4)
        {
            const uint32_t nib = (v >> shift) & 0xFu;
            if (nib != 0 || started || shift == 0)
            {
                duet_sb_putc(sb, kHex[nib]);
                started = 1;
            }
        }
    }

    DUET_SEC_FN void duet_sec_sb_put_sid(DuetStrBuf* sb, const void* sid, int prefer_alias)
    {
        if (!duet_sec_sid_is_valid(sid))
            return;
        if (prefer_alias)
        {
            char alias[3];
            if (duet_sec_sid_to_alias_a(sid, alias))
            {
                duet_sb_puts(sb, alias);
                return;
            }
        }
        const uint8_t* b = (const uint8_t*)sid;
        const uint64_t auth = ((uint64_t)b[2] << 40) | ((uint64_t)b[3] << 32) | ((uint64_t)b[4] << 24) |
                              ((uint64_t)b[5] << 16) | ((uint64_t)b[6] << 8) | (uint64_t)b[7];
        duet_sb_puts(sb, "S-1-");
        if (auth > 0xFFFFFFFFULL)
        {
            static const char kHex[] = "0123456789abcdef";
            duet_sb_puts(sb, "0x");
            int started = 0;
            for (int shift = 44; shift >= 0; shift -= 4)
            {
                const uint32_t nib = (uint32_t)((auth >> shift) & 0xFu);
                if (nib != 0 || started || shift == 0)
                {
                    duet_sb_putc(sb, kHex[nib]);
                    started = 1;
                }
            }
        }
        else
        {
            duet_sb_put_u32_dec(sb, (uint32_t)auth);
        }
        for (uint8_t i = 0; i < b[1]; ++i)
        {
            duet_sb_putc(sb, '-');
            duet_sb_put_u32_dec(sb, duet_sec_rd32(b + 8u + 4u * (uint32_t)i));
        }
    }

    DUET_SEC_FN int duet_sec_format_sid_a(const void* sid, char* out, uint32_t cap, int prefer_alias)
    {
        if (!duet_sec_sid_is_valid(sid) || !out || cap == 0)
            return 0;
        DuetStrBuf sb = {out, 0, cap, 0};
        duet_sec_sb_put_sid(&sb, sid, prefer_alias);
        if (sb.overflow)
            return 0;
        out[sb.len] = '\0';
        return 1;
    }

    /* ------------------------------------------------------------------
 * Binary ACL / ACE manipulation + SetEntriesInAcl
 * ------------------------------------------------------------------ */

    DUET_SEC_FN int duet_sec_acl_init(void* acl, uint32_t acl_size, uint32_t revision)
    {
        if (!acl || acl_size < 8u || acl_size > 0xFFFCu)
            return 0;
        if (revision != DUET_ACL_REVISION && revision != DUET_ACL_REVISION_DS)
            return 0;
        const uint32_t aligned_size = acl_size & ~3u;
        uint8_t* b = (uint8_t*)acl;
        b[0] = (uint8_t)revision;
        b[1] = 0;
        duet_sec_wr16(b + 2, (uint16_t)aligned_size);
        duet_sec_wr16(b + 4, 0u);
        duet_sec_wr16(b + 6, 0u);
        return 1;
    }

    DUET_SEC_FN int duet_sec_acl_is_valid(const void* acl)
    {
        if (!acl)
            return 0;
        const uint8_t* b = (const uint8_t*)acl;
        if (b[0] < DUET_ACL_REVISION || b[0] > DUET_ACL_REVISION_DS)
            return 0;
        const uint32_t total = duet_sec_rd16(b + 2);
        const uint32_t count = duet_sec_rd16(b + 4);
        if (total < 8u)
            return 0;
        uint32_t off = 8u;
        for (uint32_t i = 0; i < count; ++i)
        {
            if (off + 4u > total)
                return 0;
            const uint32_t ace_sz = duet_sec_rd16(b + off + 2u);
            if (ace_sz < 8u || off + ace_sz > total)
                return 0;
            const uint8_t ace_type = b[off];
            if (ace_type == DUET_ACCESS_ALLOWED_ACE_TYPE || ace_type == DUET_ACCESS_DENIED_ACE_TYPE ||
                ace_type == DUET_SYSTEM_AUDIT_ACE_TYPE || ace_type == DUET_SYSTEM_MANDATORY_LABEL_ACE_TYPE)
            {
                if (ace_sz < 16u || !duet_sec_sid_is_valid(b + off + 8u) ||
                    8u + duet_sec_sid_length(b + off + 8u) > ace_sz)
                    return 0;
            }
            off += ace_sz;
        }
        return 1;
    }

    DUET_SEC_FN uint32_t duet_sec_acl_used_bytes(const void* acl)
    {
        if (!duet_sec_acl_is_valid(acl))
            return 0;
        const uint8_t* b = (const uint8_t*)acl;
        const uint32_t count = duet_sec_rd16(b + 4);
        uint32_t off = 8u;
        for (uint32_t i = 0; i < count; ++i)
            off += duet_sec_rd16(b + off + 2u);
        return off;
    }

    DUET_SEC_FN int duet_sec_acl_get_ace(const void* acl, uint32_t ace_index, void** out_ace)
    {
        if (!acl || !out_ace || !duet_sec_acl_is_valid(acl))
            return 0;
        const uint8_t* b = (const uint8_t*)acl;
        const uint32_t count = duet_sec_rd16(b + 4);
        if (ace_index >= count)
            return 0;
        uint32_t off = 8u;
        for (uint32_t i = 0; i < ace_index; ++i)
            off += duet_sec_rd16(b + off + 2u);
        *out_ace = (void*)((uint8_t*)acl + off);
        return 1;
    }

    DUET_SEC_FN int duet_sec_acl_add_ace(void* acl, uint32_t revision, uint8_t ace_type, uint8_t ace_flags,
                                         uint32_t access_mask, const void* sid, uint32_t* out_err)
    {
        if (!acl || !duet_sec_acl_is_valid(acl) || !duet_sec_sid_is_valid(sid))
        {
            if (out_err)
                *out_err = DUET_ERR_INVALID_PARAMETER;
            return 0;
        }
        if (revision != DUET_ACL_REVISION && revision != DUET_ACL_REVISION_DS)
        {
            if (out_err)
                *out_err = DUET_ERR_INVALID_PARAMETER;
            return 0;
        }
        uint8_t* b = (uint8_t*)acl;
        const uint32_t cap = duet_sec_rd16(b + 2);
        const uint32_t count = duet_sec_rd16(b + 4);
        const uint32_t used = duet_sec_acl_used_bytes(acl);
        const uint32_t sid_len = duet_sec_sid_length(sid);
        const uint32_t ace_sz = 8u + sid_len;
        if (used + ace_sz > cap)
        {
            if (out_err)
                *out_err = DUET_ERR_INSUFFICIENT_BUFFER;
            return 0;
        }
        uint8_t* dst = b + used;
        dst[0] = ace_type;
        dst[1] = ace_flags;
        duet_sec_wr16(dst + 2, (uint16_t)ace_sz);
        duet_sec_wr32(dst + 4, access_mask);
        duet_sec_copy(dst + 8, sid, sid_len);
        if (revision > b[0])
            b[0] = (uint8_t)revision;
        duet_sec_wr16(b + 4, (uint16_t)(count + 1u));
        if (out_err)
            *out_err = DUET_ERR_SUCCESS;
        return 1;
    }

    /* Resolve trustee name/SID into binary SID bytes. */
    DUET_SEC_FN int duet_sec_resolve_trustee_name_a(const char* name, uint8_t out_sid[DUET_SID_MAX_BYTES],
                                                    uint32_t* out_len)
    {
        if (!name || name[0] == '\0')
            return 0;
        if (duet_sec_parse_sid_a(name, out_sid, out_len))
            return 1;
        /* Strip optional "DOMAIN\\" prefix so both "SYSTEM" and "NT AUTHORITY\\SYSTEM" match. */
        const char* base = name;
        for (const char* p = name; *p; ++p)
        {
            if (*p == '\\')
                base = p + 1;
        }
        static const struct
        {
            const char* name;
            char alias[2];
        } kNames[] = {
            {"Everyone", {'W', 'D'}},
            {"WORLD", {'W', 'D'}},
            {"SYSTEM", {'S', 'Y'}},
            {"Administrators", {'B', 'A'}},
            {"Users", {'B', 'U'}},
            {"Guests", {'B', 'G'}},
            {"Authenticated Users", {'A', 'U'}},
            {"INTERACTIVE", {'I', 'U'}},
            {"CREATOR OWNER", {'C', 'O'}},
        };
        for (size_t i = 0; i < sizeof(kNames) / sizeof(kNames[0]); ++i)
        {
            if (duet_sec_strieq_a(base, kNames[i].name))
                return duet_sec_sid_from_alias_a(kNames[i].alias, 2, out_sid, out_len);
        }
        if (duet_sec_strieq_a(base, "user") || duet_sec_strieq_a(base, "CURRENT_USER"))
        {
            const uint32_t subs[5] = {21u, 1u, 1u, 1u, 1000u};
            duet_sec_sid_emit(out_sid, 5ULL, 5u, subs);
            if (out_len)
                *out_len = 28u;
            return 1;
        }
        return 0;
    }

    typedef struct DuetResolvedAce
    {
        uint8_t type;
        uint8_t flags;
        uint32_t mask;
        uint8_t sid[DUET_SID_MAX_BYTES];
        uint32_t sid_len;
        /* Set for an old entry that is not one of the four "mask + SID" types:
         * its bytes go into the new ACL unchanged. Points into the old ACL. */
        const uint8_t* raw;
        uint32_t raw_len;
    } DuetResolvedAce;

    /* Object ACEs carry a flags word and up to two GUIDs before the SID:
     * types 5..8 and their callback forms 11, 12, 15 and 16. */
    DUET_SEC_FN int duet_sec_ace_is_object(uint8_t type)
    {
        return (type >= 5u && type <= 8u) || type == 11u || type == 12u || type == 15u || type == 16u;
    }

    DUET_SEC_FN int duet_sec_ace_is_deny(uint8_t type)
    {
        return type == DUET_ACCESS_DENIED_ACE_TYPE || type == 6u || type == 10u || type == 12u;
    }

    /* The trustee SID inside a preserved ACE of `size` bytes, or null when the
     * type carries none where it is known to be, or the ACE is too short. */
    DUET_SEC_FN const uint8_t* duet_sec_ace_raw_sid(const uint8_t* ace, uint32_t size, uint32_t* out_len)
    {
        const uint8_t type = ace[0];
        uint32_t off = 8u;
        const int is_plain = type == DUET_ACCESS_ALLOWED_ACE_TYPE || type == DUET_ACCESS_DENIED_ACE_TYPE ||
                             type == DUET_SYSTEM_AUDIT_ACE_TYPE || type == DUET_SYSTEM_MANDATORY_LABEL_ACE_TYPE;
        if (duet_sec_ace_is_object(type))
        {
            if (size < 12u)
                return (const uint8_t*)0;
            const uint32_t object_flags = duet_sec_rd32(ace + 8u);
            off = 12u + ((object_flags & 1u) != 0 ? 16u : 0u) + ((object_flags & 2u) != 0 ? 16u : 0u);
        }
        else if (!is_plain && type != 9u && type != 10u && type != 13u && type != 14u)
        {
            return (const uint8_t*)0; /* plain and callback types; others keep their own layout */
        }
        if (off + 8u > size || !duet_sec_sid_is_valid(ace + off))
            return (const uint8_t*)0;
        const uint32_t len = duet_sec_sid_length(ace + off);
        if (len == 0 || off + len > size)
            return (const uint8_t*)0;
        *out_len = len;
        return ace + off;
    }

    /* Append a whole ACE (`size` bytes, taken from its own AceSize). */
    DUET_SEC_FN int duet_sec_acl_append_raw(void* acl, const uint8_t* ace, uint32_t size)
    {
        uint8_t* b = (uint8_t*)acl;
        const uint32_t used = duet_sec_acl_used_bytes(acl);
        if (used == 0 || used + size > duet_sec_rd16(b + 2))
            return 0;
        duet_sec_copy(b + used, ace, size);
        duet_sec_wr16(b + 4, (uint16_t)(duet_sec_rd16(b + 4) + 1u));
        return 1;
    }

    DUET_SEC_FN uint32_t duet_sec_set_entries_in_acl_common(uint32_t count, const void* entries, int is_wide,
                                                            const void* old_acl, void** new_acl, const DuetSecOps* ops)
    {
        if (!new_acl || !ops || !ops->alloc_fn)
            return DUET_ERR_INVALID_PARAMETER;
        *new_acl = (void*)0;
        if (count > 0 && !entries)
            return DUET_ERR_INVALID_PARAMETER;
        if (old_acl && !duet_sec_acl_is_valid(old_acl))
            return DUET_ERR_INVALID_ACL;

        /* Collect resulting ACEs in canonical order:
     * 1) Explicit DENY ACEs (new + kept old)
     * 2) Explicit ALLOW ACEs (new + kept old)
     * 3) Inherited ACEs (kept old) */
        uint32_t old_count = old_acl ? duet_sec_rd16((const uint8_t*)old_acl + 4u) : 0u;
        if (count > 4096u || old_count > 4096u)
            return DUET_ERR_INVALID_PARAMETER;
        const uint32_t max_aces = old_count + count;
        DuetResolvedAce* list =
            (DuetResolvedAce*)ops->alloc_fn((max_aces > 0 ? (size_t)max_aces : 1u) * sizeof(DuetResolvedAce));
        if (!list)
            return DUET_ERR_NOT_ENOUGH_MEMORY;

        uint32_t list_n = 0;
        /* Copy existing ACEs from OldAcl. */
        for (uint32_t i = 0; i < old_count; ++i)
        {
            void* ace_ptr = (void*)0;
            if (!duet_sec_acl_get_ace(old_acl, i, &ace_ptr))
            {
                if (ops->free_fn)
                    ops->free_fn(list);
                return DUET_ERR_INVALID_ACL;
            }
            const uint8_t* a = (const uint8_t*)ace_ptr;
            DuetResolvedAce r;
            duet_sec_zero(&r, sizeof(r));
            r.type = a[0];
            r.flags = a[1];
            /* An old ACE is written back as it is, up to its AceSize; the
             * SID is read only to find the entries of a trustee. */
            r.raw = a;
            r.raw_len = duet_sec_rd16(a + 2u);
            uint32_t old_sid_len = 0;
            const uint8_t* old_sid = duet_sec_ace_raw_sid(a, r.raw_len, &old_sid_len);
            if (old_sid && old_sid_len <= DUET_SID_MAX_BYTES)
            {
                r.sid_len = old_sid_len;
                duet_sec_copy(r.sid, old_sid, old_sid_len);
            }
            list[list_n++] = r;
        }

        /* Apply each EXPLICIT_ACCESS entry. */
        for (uint32_t i = 0; i < count; ++i)
        {
            uint32_t perms = 0;
            uint32_t mode = 0;
            uint32_t inherit = 0;
            uint32_t form = 0;
            const void* name_or_sid = (const void*)0;
            if (is_wide)
            {
                const DuetExplicitAccessW* ea = &((const DuetExplicitAccessW*)entries)[i];
                perms = ea->grfAccessPermissions;
                mode = ea->grfAccessMode;
                inherit = ea->grfInheritance;
                form = ea->Trustee.TrusteeForm;
                name_or_sid = (const void*)ea->Trustee.ptstrName;
            }
            else
            {
                const DuetExplicitAccessA* ea = &((const DuetExplicitAccessA*)entries)[i];
                perms = ea->grfAccessPermissions;
                mode = ea->grfAccessMode;
                inherit = ea->grfInheritance;
                form = ea->Trustee.TrusteeForm;
                name_or_sid = (const void*)ea->Trustee.ptstrName;
            }
            if (mode == DUET_NOT_USED_ACCESS)
                continue;

            uint8_t sid_buf[DUET_SID_MAX_BYTES];
            uint32_t sid_len = 0;
            int ok = 0;
            if (form == DUET_TRUSTEE_IS_SID)
            {
                if (duet_sec_sid_is_valid(name_or_sid))
                {
                    sid_len = duet_sec_sid_length(name_or_sid);
                    duet_sec_copy(sid_buf, name_or_sid, sid_len);
                    ok = 1;
                }
            }
            else if (form == DUET_TRUSTEE_IS_NAME)
            {
                char abuf[128];
                if (is_wide)
                    duet_sec_w_to_a((const uint16_t*)name_or_sid, abuf, (uint32_t)sizeof(abuf));
                else
                {
                    const char* src = (const char*)name_or_sid;
                    uint32_t k = 0;
                    if (src)
                    {
                        while (k + 1 < sizeof(abuf) && src[k])
                        {
                            abuf[k] = src[k];
                            ++k;
                        }
                    }
                    abuf[k] = '\0';
                }
                ok = duet_sec_resolve_trustee_name_a(abuf, sid_buf, &sid_len);
            }
            if (!ok)
            {
                if (ops->free_fn)
                    ops->free_fn(list);
                return DUET_ERR_INVALID_SID;
            }

            /* SET_ACCESS and REVOKE_ACCESS strip prior non-inherited entries for this trustee. */
            if (mode == DUET_SET_ACCESS || mode == DUET_REVOKE_ACCESS)
            {
                uint32_t w = 0;
                for (uint32_t k = 0; k < list_n; ++k)
                {
                    const int same_sid = (list[k].sid_len == sid_len && duet_sec_memeq(list[k].sid, sid_buf, sid_len));
                    if (same_sid && ((list[k].flags & DUET_INHERITED_ACE) == 0))
                        continue;
                    list[w++] = list[k];
                }
                list_n = w;
            }
            if (mode == DUET_REVOKE_ACCESS)
                continue;

            if (mode == DUET_GRANT_ACCESS || mode == DUET_SET_ACCESS || mode == DUET_DENY_ACCESS)
            {
                DuetResolvedAce r;
                duet_sec_zero(&r, sizeof(r));
                r.type = (mode == DUET_DENY_ACCESS) ? (uint8_t)DUET_ACCESS_DENIED_ACE_TYPE
                                                    : (uint8_t)DUET_ACCESS_ALLOWED_ACE_TYPE;
                r.flags = (uint8_t)(inherit & 0x1Fu);
                r.mask = perms;
                r.sid_len = sid_len;
                duet_sec_copy(r.sid, sid_buf, sid_len);
                list[list_n++] = r;
            }
        }

        /* Compute required ACL byte size. */
        uint32_t total_bytes = 8u;
        uint32_t revision = old_acl ? ((const uint8_t*)old_acl)[0] : DUET_ACL_REVISION;
        for (uint32_t i = 0; i < list_n; ++i)
        {
            total_bytes += list[i].raw ? list[i].raw_len : 8u + list[i].sid_len;
            if (list[i].raw && duet_sec_ace_is_object(list[i].type))
                revision = DUET_ACL_REVISION_DS;
        }
        total_bytes = (total_bytes + 3u) & ~3u;
        if (revision != DUET_ACL_REVISION)
            revision = DUET_ACL_REVISION_DS;
        if (total_bytes > 0xFFFCu)
        {
            if (ops->free_fn)
                ops->free_fn(list);
            return DUET_ERR_NOT_ENOUGH_MEMORY;
        }

        void* acl_mem = ops->alloc_fn(total_bytes);
        if (!acl_mem)
        {
            if (ops->free_fn)
                ops->free_fn(list);
            return DUET_ERR_NOT_ENOUGH_MEMORY;
        }
        int written = duet_sec_acl_init(acl_mem, total_bytes, revision);

        /* Emit in canonical Windows order:
     * phase 0: explicit DENY
     * phase 1: explicit ALLOW (and other explicit)
     * phase 2: inherited DENY
     * phase 3: inherited ALLOW */
        for (int phase = 0; phase < 4; ++phase)
        {
            for (uint32_t i = 0; i < list_n; ++i)
            {
                const int is_inh = (list[i].flags & DUET_INHERITED_ACE) != 0;
                const int is_deny = duet_sec_ace_is_deny(list[i].type);
                int bucket = (is_inh ? 2 : 0) + (is_deny ? 0 : 1);
                if (bucket != phase || !written)
                    continue;
                if (list[i].raw)
                    written = duet_sec_acl_append_raw(acl_mem, list[i].raw, list[i].raw_len);
                else
                    written = duet_sec_acl_add_ace(acl_mem, revision, list[i].type, list[i].flags, list[i].mask,
                                                   list[i].sid, (uint32_t*)0);
            }
        }

        if (ops->free_fn)
            ops->free_fn(list);
        if (!written)
        {
            if (ops->free_fn)
                ops->free_fn(acl_mem);
            return DUET_ERR_INVALID_ACL;
        }
        *new_acl = acl_mem;
        return DUET_ERR_SUCCESS;
    }

    /* ------------------------------------------------------------------
 * Security Descriptor (Absolute & Self-Relative)
 * ------------------------------------------------------------------ */

    DUET_SEC_FN int duet_sec_sd_init(void* sd, uint32_t revision)
    {
        if (!sd || revision != DUET_SD_REVISION)
            return 0;
        DuetSecurityDescriptorAbs* s = (DuetSecurityDescriptorAbs*)sd;
        duet_sec_zero(s, sizeof(*s));
        s->Revision = (uint8_t)revision;
        return 1;
    }

    DUET_SEC_FN void duet_sec_sd_get_ptrs(const void* sd, const void** owner, const void** group, const void** sacl,
                                          const void** dacl)
    {
        const uint8_t* base = (const uint8_t*)sd;
        const uint16_t ctrl = duet_sec_rd16(base + 2u);
        if ((ctrl & DUET_SE_SELF_RELATIVE) != 0)
        {
            const uint32_t off_o = duet_sec_rd32(base + 4u);
            const uint32_t off_g = duet_sec_rd32(base + 8u);
            const uint32_t off_s = duet_sec_rd32(base + 12u);
            const uint32_t off_d = duet_sec_rd32(base + 16u);
            if (owner)
                *owner = off_o ? (const void*)(base + off_o) : (const void*)0;
            if (group)
                *group = off_g ? (const void*)(base + off_g) : (const void*)0;
            if (sacl)
                *sacl = off_s ? (const void*)(base + off_s) : (const void*)0;
            if (dacl)
                *dacl = off_d ? (const void*)(base + off_d) : (const void*)0;
        }
        else
        {
            const DuetSecurityDescriptorAbs* a = (const DuetSecurityDescriptorAbs*)sd;
            if (owner)
                *owner = a->Owner;
            if (group)
                *group = a->Group;
            if (sacl)
                *sacl = a->Sacl;
            if (dacl)
                *dacl = a->Dacl;
        }
    }

    DUET_SEC_FN int duet_sec_sd_is_valid(const void* sd)
    {
        if (!sd)
            return 0;
        const uint8_t* base = (const uint8_t*)sd;
        if (base[0] != DUET_SD_REVISION)
            return 0;
        const void* owner = (const void*)0;
        const void* group = (const void*)0;
        const void* sacl = (const void*)0;
        const void* dacl = (const void*)0;
        duet_sec_sd_get_ptrs(sd, &owner, &group, &sacl, &dacl);
        if (owner && !duet_sec_sid_is_valid(owner))
            return 0;
        if (group && !duet_sec_sid_is_valid(group))
            return 0;
        if (sacl && !duet_sec_acl_is_valid(sacl))
            return 0;
        if (dacl && !duet_sec_acl_is_valid(dacl))
            return 0;
        return 1;
    }

    DUET_SEC_FN uint32_t duet_sec_sd_length(const void* sd)
    {
        if (!duet_sec_sd_is_valid(sd))
            return 0;
        const uint8_t* base = (const uint8_t*)sd;
        const uint16_t ctrl = duet_sec_rd16(base + 2u);
        if ((ctrl & DUET_SE_SELF_RELATIVE) != 0)
        {
            uint32_t end = (uint32_t)sizeof(DuetSecurityDescriptorRel);
            const uint32_t off_o = duet_sec_rd32(base + 4u);
            const uint32_t off_g = duet_sec_rd32(base + 8u);
            const uint32_t off_s = duet_sec_rd32(base + 12u);
            const uint32_t off_d = duet_sec_rd32(base + 16u);
            if (off_o)
            {
                const uint32_t e = off_o + duet_sec_sid_length(base + off_o);
                if (e > end)
                    end = e;
            }
            if (off_g)
            {
                const uint32_t e = off_g + duet_sec_sid_length(base + off_g);
                if (e > end)
                    end = e;
            }
            if (off_s)
            {
                const uint32_t e = off_s + duet_sec_rd16(base + off_s + 2u);
                if (e > end)
                    end = e;
            }
            if (off_d)
            {
                const uint32_t e = off_d + duet_sec_rd16(base + off_d + 2u);
                if (e > end)
                    end = e;
            }
            return (end + 3u) & ~3u;
        }
        const void* owner = (const void*)0;
        const void* group = (const void*)0;
        const void* sacl = (const void*)0;
        const void* dacl = (const void*)0;
        duet_sec_sd_get_ptrs(sd, &owner, &group, &sacl, &dacl);
        uint32_t sz = (uint32_t)sizeof(DuetSecurityDescriptorRel);
        if (owner)
            sz += (duet_sec_sid_length(owner) + 3u) & ~3u;
        if (group)
            sz += (duet_sec_sid_length(group) + 3u) & ~3u;
        if (sacl)
            sz += ((uint32_t)duet_sec_rd16((const uint8_t*)sacl + 2u) + 3u) & ~3u;
        if (dacl)
            sz += ((uint32_t)duet_sec_rd16((const uint8_t*)dacl + 2u) + 3u) & ~3u;
        return sz;
    }

    DUET_SEC_FN int duet_sec_sd_set_dacl(void* sd, int dacl_present, void* dacl, int dacl_defaulted)
    {
        if (!duet_sec_sd_is_valid(sd))
            return 0;
        DuetSecurityDescriptorAbs* s = (DuetSecurityDescriptorAbs*)sd;
        if ((s->Control & DUET_SE_SELF_RELATIVE) != 0)
            return 0;
        if (dacl_present)
        {
            if (dacl && !duet_sec_acl_is_valid(dacl))
                return 0;
            s->Control = (uint16_t)(s->Control | DUET_SE_DACL_PRESENT);
            s->Dacl = dacl;
        }
        else
        {
            s->Control = (uint16_t)(s->Control & (uint16_t)(~DUET_SE_DACL_PRESENT & 0xFFFFu));
            s->Dacl = (void*)0;
        }
        if (dacl_defaulted)
            s->Control = (uint16_t)(s->Control | DUET_SE_DACL_DEFAULTED);
        else
            s->Control = (uint16_t)(s->Control & (uint16_t)(~DUET_SE_DACL_DEFAULTED & 0xFFFFu));
        return 1;
    }

    DUET_SEC_FN int duet_sec_sd_get_dacl(const void* sd, int* dacl_present, void** dacl, int* dacl_defaulted)
    {
        if (!duet_sec_sd_is_valid(sd) || !dacl_present || !dacl || !dacl_defaulted)
            return 0;
        const uint16_t ctrl = duet_sec_rd16((const uint8_t*)sd + 2u);
        const void* d = (const void*)0;
        duet_sec_sd_get_ptrs(sd, (const void**)0, (const void**)0, (const void**)0, &d);
        *dacl_present = (ctrl & DUET_SE_DACL_PRESENT) ? 1 : 0;
        *dacl = *dacl_present ? (void*)d : (void*)0;
        *dacl_defaulted = (ctrl & DUET_SE_DACL_DEFAULTED) ? 1 : 0;
        return 1;
    }

    DUET_SEC_FN int duet_sec_sd_set_owner(void* sd, void* owner, int owner_defaulted)
    {
        if (!duet_sec_sd_is_valid(sd))
            return 0;
        DuetSecurityDescriptorAbs* s = (DuetSecurityDescriptorAbs*)sd;
        if ((s->Control & DUET_SE_SELF_RELATIVE) != 0)
            return 0;
        if (owner && !duet_sec_sid_is_valid(owner))
            return 0;
        s->Owner = owner;
        if (owner_defaulted)
            s->Control = (uint16_t)(s->Control | DUET_SE_OWNER_DEFAULTED);
        else
            s->Control = (uint16_t)(s->Control & (uint16_t)(~DUET_SE_OWNER_DEFAULTED & 0xFFFFu));
        return 1;
    }

    DUET_SEC_FN int duet_sec_sd_get_owner(const void* sd, void** owner, int* owner_defaulted)
    {
        if (!duet_sec_sd_is_valid(sd) || !owner || !owner_defaulted)
            return 0;
        const uint16_t ctrl = duet_sec_rd16((const uint8_t*)sd + 2u);
        const void* o = (const void*)0;
        duet_sec_sd_get_ptrs(sd, &o, (const void**)0, (const void**)0, (const void**)0);
        *owner = (void*)o;
        *owner_defaulted = (ctrl & DUET_SE_OWNER_DEFAULTED) ? 1 : 0;
        return 1;
    }

    DUET_SEC_FN int duet_sec_sd_set_group(void* sd, void* group, int group_defaulted)
    {
        if (!duet_sec_sd_is_valid(sd))
            return 0;
        DuetSecurityDescriptorAbs* s = (DuetSecurityDescriptorAbs*)sd;
        if ((s->Control & DUET_SE_SELF_RELATIVE) != 0)
            return 0;
        if (group && !duet_sec_sid_is_valid(group))
            return 0;
        s->Group = group;
        if (group_defaulted)
            s->Control = (uint16_t)(s->Control | DUET_SE_GROUP_DEFAULTED);
        else
            s->Control = (uint16_t)(s->Control & (uint16_t)(~DUET_SE_GROUP_DEFAULTED & 0xFFFFu));
        return 1;
    }

    DUET_SEC_FN int duet_sec_sd_get_group(const void* sd, void** group, int* group_defaulted)
    {
        if (!duet_sec_sd_is_valid(sd) || !group || !group_defaulted)
            return 0;
        const uint16_t ctrl = duet_sec_rd16((const uint8_t*)sd + 2u);
        const void* g = (const void*)0;
        duet_sec_sd_get_ptrs(sd, (const void**)0, &g, (const void**)0, (const void**)0);
        *group = (void*)g;
        *group_defaulted = (ctrl & DUET_SE_GROUP_DEFAULTED) ? 1 : 0;
        return 1;
    }

    DUET_SEC_FN int duet_sec_make_self_relative_sd(const void* abs_sd, void* rel_sd, uint32_t* buf_len,
                                                   uint32_t* out_err)
    {
        if (!duet_sec_sd_is_valid(abs_sd) || !buf_len)
        {
            if (out_err)
                *out_err = DUET_ERR_INVALID_PARAMETER;
            return 0;
        }
        const void* owner = (const void*)0;
        const void* group = (const void*)0;
        const void* sacl = (const void*)0;
        const void* dacl = (const void*)0;
        duet_sec_sd_get_ptrs(abs_sd, &owner, &group, &sacl, &dacl);

        const uint32_t owner_len = owner ? duet_sec_sid_length(owner) : 0u;
        const uint32_t group_len = group ? duet_sec_sid_length(group) : 0u;
        const uint32_t sacl_len = sacl ? duet_sec_acl_used_bytes(sacl) : 0u;
        const uint32_t dacl_len = dacl ? duet_sec_acl_used_bytes(dacl) : 0u;

        const uint32_t off_hdr = (uint32_t)sizeof(DuetSecurityDescriptorRel);
        uint32_t cur = off_hdr;
        const uint32_t off_o = owner_len ? cur : 0u;
        cur += (owner_len + 3u) & ~3u;
        const uint32_t off_g = group_len ? cur : 0u;
        cur += (group_len + 3u) & ~3u;
        const uint32_t off_s = sacl_len ? cur : 0u;
        cur += (sacl_len + 3u) & ~3u;
        const uint32_t off_d = dacl_len ? cur : 0u;
        cur += (dacl_len + 3u) & ~3u;

        const uint32_t cap = *buf_len;
        *buf_len = cur;
        if (!rel_sd || cap < cur)
        {
            if (out_err)
                *out_err = DUET_ERR_INSUFFICIENT_BUFFER;
            return 0;
        }

        uint8_t* dst = (uint8_t*)rel_sd;
        duet_sec_zero(dst, cur);
        const uint16_t ctrl = (uint16_t)(duet_sec_rd16((const uint8_t*)abs_sd + 2u) | DUET_SE_SELF_RELATIVE);
        dst[0] = DUET_SD_REVISION;
        dst[1] = 0;
        duet_sec_wr16(dst + 2u, ctrl);
        duet_sec_wr32(dst + 4u, off_o);
        duet_sec_wr32(dst + 8u, off_g);
        duet_sec_wr32(dst + 12u, off_s);
        duet_sec_wr32(dst + 16u, off_d);

        if (off_o)
            duet_sec_copy(dst + off_o, owner, owner_len);
        if (off_g)
            duet_sec_copy(dst + off_g, group, group_len);
        if (off_s)
        {
            duet_sec_copy(dst + off_s, sacl, sacl_len);
            duet_sec_wr16(dst + off_s + 2u, (uint16_t)sacl_len);
        }
        if (off_d)
        {
            duet_sec_copy(dst + off_d, dacl, dacl_len);
            duet_sec_wr16(dst + off_d + 2u, (uint16_t)dacl_len);
        }
        if (out_err)
            *out_err = DUET_ERR_SUCCESS;
        return 1;
    }

    /* ------------------------------------------------------------------
 * SDDL Parser & Serializer
 * ------------------------------------------------------------------ */

    typedef struct DuetSddlRight
    {
        char code[2];
        uint32_t mask;
    } DuetSddlRight;

    static const DuetSddlRight k_duet_sddl_rights[] = {
        {{'G', 'A'}, 0x10000000u}, /* GENERIC_ALL */
        {{'G', 'R'}, 0x80000000u}, /* GENERIC_READ */
        {{'G', 'W'}, 0x40000000u}, /* GENERIC_WRITE */
        {{'G', 'X'}, 0x20000000u}, /* GENERIC_EXECUTE */
        {{'R', 'C'}, 0x00020000u}, /* READ_CONTROL */
        {{'S', 'D'}, 0x00010000u}, /* DELETE */
        {{'W', 'D'}, 0x00040000u}, /* WRITE_DAC */
        {{'W', 'O'}, 0x00080000u}, /* WRITE_OWNER */
        {{'F', 'A'}, 0x001F01FFu}, /* FILE_ALL_ACCESS */
        {{'F', 'R'}, 0x00120089u}, /* FILE_GENERIC_READ */
        {{'F', 'W'}, 0x00120116u}, /* FILE_GENERIC_WRITE */
        {{'F', 'X'}, 0x001200A0u}, /* FILE_GENERIC_EXECUTE */
        {{'K', 'A'}, 0x000F003Fu}, /* KEY_ALL_ACCESS */
        {{'K', 'R'}, 0x00020019u}, /* KEY_READ */
        {{'K', 'W'}, 0x00020006u}, /* KEY_WRITE */
        {{'K', 'X'}, 0x00020019u}, /* KEY_EXECUTE */
        {{'C', 'C'}, 0x00000001u}, /* ADS_RIGHT_DS_CREATE_CHILD */
        {{'D', 'C'}, 0x00000002u}, /* ADS_RIGHT_DS_DELETE_CHILD */
        {{'L', 'C'}, 0x00000004u}, /* ADS_RIGHT_ACTRL_DS_LIST */
        {{'S', 'W'}, 0x00000008u}, /* ADS_RIGHT_DS_SELF */
        {{'R', 'P'}, 0x00000010u}, /* ADS_RIGHT_DS_READ_PROP */
        {{'W', 'P'}, 0x00000020u}, /* ADS_RIGHT_DS_WRITE_PROP */
        {{'D', 'T'}, 0x00000040u}, /* ADS_RIGHT_DS_DELETE_TREE */
        {{'L', 'O'}, 0x00000080u}, /* ADS_RIGHT_DS_LIST_OBJECT */
        {{'C', 'R'}, 0x00000100u}, /* ADS_RIGHT_DS_CONTROL_ACCESS */
        {{'N', 'W'}, 0x00000001u}, /* SYSTEM_MANDATORY_LABEL_NO_WRITE_UP */
        {{'N', 'R'}, 0x00000002u}, /* SYSTEM_MANDATORY_LABEL_NO_READ_UP */
        {{'N', 'X'}, 0x00000004u}, /* SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP */
    };

#define DUET_SDDL_RIGHT_COUNT (sizeof(k_duet_sddl_rights) / sizeof(k_duet_sddl_rights[0]))

    DUET_SEC_FN int duet_sec_parse_sddl_rights(const char* s, uint32_t len, uint32_t* out_mask)
    {
        if (!out_mask)
            return 0;
        *out_mask = 0;
        if (len == 0)
            return 1;
        if (len > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
        {
            uint64_t v = 0;
            if (!duet_sec_parse_u64_span(s, len, &v) || v > 0xFFFFFFFFULL)
                return 0;
            *out_mask = (uint32_t)v;
            return 1;
        }
        if ((len & 1u) != 0)
            return 0;
        uint32_t mask = 0;
        for (uint32_t i = 0; i < len; i += 2)
        {
            const char c0 = duet_sec_upper(s[i]);
            const char c1 = duet_sec_upper(s[i + 1]);
            int found = 0;
            for (size_t k = 0; k < DUET_SDDL_RIGHT_COUNT; ++k)
            {
                if (k_duet_sddl_rights[k].code[0] == c0 && k_duet_sddl_rights[k].code[1] == c1)
                {
                    mask |= k_duet_sddl_rights[k].mask;
                    found = 1;
                    break;
                }
            }
            if (!found)
                return 0;
        }
        *out_mask = mask;
        return 1;
    }

    static const struct
    {
        char code[2];
        uint8_t bit;
    } k_duet_ace_flags[] = {
        {{'O', 'I'}, DUET_OBJECT_INHERIT_ACE},
        {{'C', 'I'}, DUET_CONTAINER_INHERIT_ACE},
        {{'N', 'P'}, DUET_NO_PROPAGATE_INHERIT_ACE},
        {{'I', 'O'}, DUET_INHERIT_ONLY_ACE},
        {{'I', 'D'}, DUET_INHERITED_ACE},
        {{'S', 'A'}, DUET_SUCCESSFUL_ACCESS_ACE_FLAG},
        {{'F', 'A'}, DUET_FAILED_ACCESS_ACE_FLAG},
    };

    DUET_SEC_FN int duet_sec_parse_sddl_ace_flags(const char* s, uint32_t len, uint8_t* out_flags)
    {
        if (!out_flags)
            return 0;
        *out_flags = 0;
        if (len == 0)
            return 1;
        if ((len & 1u) != 0)
            return 0;
        uint8_t flags = 0;
        for (uint32_t i = 0; i < len; i += 2)
        {
            const char c0 = duet_sec_upper(s[i]);
            const char c1 = duet_sec_upper(s[i + 1]);
            int hit = 0;
            for (size_t k = 0; k < sizeof(k_duet_ace_flags) / sizeof(k_duet_ace_flags[0]); ++k)
            {
                if (k_duet_ace_flags[k].code[0] == c0 && k_duet_ace_flags[k].code[1] == c1)
                {
                    flags |= k_duet_ace_flags[k].bit;
                    hit = 1;
                    break;
                }
            }
            if (!hit)
                return 0;
        }
        *out_flags = flags;
        return 1;
    }

    DUET_SEC_FN int duet_sec_parse_sddl_acl(const char* s, uint32_t* io_pos, uint32_t len, int is_sacl,
                                            uint16_t* io_ctrl, void** out_acl, const DuetSecOps* ops)
    {
        uint32_t p = *io_pos;
        if (is_sacl)
            *io_ctrl = (uint16_t)(*io_ctrl | DUET_SE_SACL_PRESENT);
        else
            *io_ctrl = (uint16_t)(*io_ctrl | DUET_SE_DACL_PRESENT);

        /* Check NO_ACCESS_CONTROL (NULL DACL). */
        static const char kNoAc[] = "NO_ACCESS_CONTROL";
        if (p + 17u <= len)
        {
            int match = 1;
            for (uint32_t k = 0; k < 17u; ++k)
            {
                if (duet_sec_upper(s[p + k]) != kNoAc[k])
                {
                    match = 0;
                    break;
                }
            }
            if (match)
            {
                *io_pos = p + 17u;
                *out_acl = (void*)0;
                return 1;
            }
        }

        /* Parse ACL flags: P, AR, AI before first '(' or next section. */
        while (p < len && s[p] != '(' && !(p + 1 < len && s[p + 1] == ':'))
        {
            const char c0 = duet_sec_upper(s[p]);
            if (c0 == 'P')
            {
                *io_ctrl = (uint16_t)(*io_ctrl | (is_sacl ? DUET_SE_SACL_PROTECTED : DUET_SE_DACL_PROTECTED));
                ++p;
            }
            else if (c0 == 'A' && p + 1 < len && duet_sec_upper(s[p + 1]) == 'R')
            {
                *io_ctrl =
                    (uint16_t)(*io_ctrl | (is_sacl ? DUET_SE_SACL_AUTO_INHERIT_REQ : DUET_SE_DACL_AUTO_INHERIT_REQ));
                p += 2;
            }
            else if (c0 == 'A' && p + 1 < len && duet_sec_upper(s[p + 1]) == 'I')
            {
                *io_ctrl = (uint16_t)(*io_ctrl | (is_sacl ? DUET_SE_SACL_AUTO_INHERITED : DUET_SE_DACL_AUTO_INHERITED));
                p += 2;
            }
            else
            {
                return 0;
            }
        }

        /* First pass: count ACEs and compute size. Second pass: emit. */
        const uint32_t aces_start = p;
        uint32_t acl_bytes = 8u;
        for (int pass = 0; pass < 2; ++pass)
        {
            void* acl_mem = (void*)0;
            if (pass == 1)
            {
                acl_mem = ops->alloc_fn(acl_bytes);
                if (!acl_mem)
                    return 0;
                if (!duet_sec_acl_init(acl_mem, acl_bytes, DUET_ACL_REVISION))
                {
                    if (ops->free_fn)
                        ops->free_fn(acl_mem);
                    return 0;
                }
                *out_acl = acl_mem;
            }
            p = aces_start;
            while (p < len && s[p] == '(')
            {
                ++p;
                const uint32_t body_start = p;
                while (p < len && s[p] != ')')
                    ++p;
                if (p >= len || s[p] != ')')
                    return 0;
                const uint32_t body_end = p;
                ++p; /* skip ')' */

                /* Split into 6 semicolon-separated fields:
             * 0:type ; 1:flags ; 2:rights ; 3:obj_guid ; 4:inh_guid ; 5:sid */
                uint32_t f_start[6];
                uint32_t f_len[6];
                uint32_t fi = 0;
                uint32_t cur = body_start;
                for (uint32_t q = body_start; q <= body_end; ++q)
                {
                    if (q == body_end || s[q] == ';')
                    {
                        if (fi >= 6)
                            return 0;
                        f_start[fi] = cur;
                        f_len[fi] = q - cur;
                        ++fi;
                        cur = q + 1u;
                    }
                }
                if (fi != 6)
                    return 0;

                uint8_t ace_type = 0;
                if (f_len[0] == 1 && duet_sec_upper(s[f_start[0]]) == 'A')
                    ace_type = DUET_ACCESS_ALLOWED_ACE_TYPE;
                else if (f_len[0] == 1 && duet_sec_upper(s[f_start[0]]) == 'D')
                    ace_type = DUET_ACCESS_DENIED_ACE_TYPE;
                else if (f_len[0] == 2 && duet_sec_upper(s[f_start[0]]) == 'A' &&
                         duet_sec_upper(s[f_start[0] + 1]) == 'U')
                    ace_type = DUET_SYSTEM_AUDIT_ACE_TYPE;
                else if (f_len[0] == 2 && duet_sec_upper(s[f_start[0]]) == 'M' &&
                         duet_sec_upper(s[f_start[0] + 1]) == 'L')
                    ace_type = DUET_SYSTEM_MANDATORY_LABEL_ACE_TYPE;
                else
                    return 0;

                uint8_t ace_flags = 0;
                if (!duet_sec_parse_sddl_ace_flags(s + f_start[1], f_len[1], &ace_flags))
                    return 0;

                uint32_t ace_mask = 0;
                if (!duet_sec_parse_sddl_rights(s + f_start[2], f_len[2], &ace_mask))
                    return 0;

                uint8_t sid_buf[DUET_SID_MAX_BYTES];
                uint32_t sid_len = 0;
                if (!duet_sec_parse_sid_span_a(s + f_start[5], f_len[5], sid_buf, &sid_len))
                    return 0;

                if (pass == 0)
                {
                    const uint32_t ace_sz = 8u + sid_len;
                    if (ace_sz > 0xFFFCu - acl_bytes)
                        return 0;
                    acl_bytes += ace_sz;
                }
                else
                {
                    if (!duet_sec_acl_add_ace(acl_mem, DUET_ACL_REVISION, ace_type, ace_flags, ace_mask, sid_buf,
                                              (uint32_t*)0))
                        return 0;
                }
            }
        }
        *io_pos = p;
        return 1;
    }

    DUET_SEC_FN int duet_sec_sddl_to_sd_a(const char* sddl, uint32_t rev, void** out_sd, uint32_t* out_size,
                                          const DuetSecOps* ops, uint32_t* out_err)
    {
        if (out_sd)
            *out_sd = (void*)0;
        if (out_size)
            *out_size = 0;
        if (!sddl || !out_sd || rev != DUET_SDDL_REVISION_1 || !ops || !ops->alloc_fn)
        {
            if (out_err)
                *out_err = DUET_ERR_INVALID_PARAMETER;
            return 0;
        }

        DuetSecurityDescriptorAbs abs_sd;
        duet_sec_sd_init(&abs_sd, DUET_SD_REVISION);

        uint8_t owner_buf[DUET_SID_MAX_BYTES];
        uint8_t group_buf[DUET_SID_MAX_BYTES];
        int has_owner = 0;
        int has_group = 0;
        void* dacl_mem = (void*)0;
        void* sacl_mem = (void*)0;

        const uint32_t len = duet_sec_strlen_a(sddl);
        uint32_t p = 0;
        int parse_ok = 1;
        while (p < len && parse_ok)
        {
            if (p + 1 >= len || sddl[p + 1] != ':')
            {
                parse_ok = 0;
                break;
            }
            const char sec = duet_sec_upper(sddl[p]);
            p += 2;
            if (sec == 'O' || sec == 'G')
            {
                const uint32_t start = p;
                while (p < len && !(p + 1 < len && sddl[p + 1] == ':'))
                    ++p;
                uint32_t sid_len = 0;
                if (sec == 'O')
                {
                    if (!duet_sec_parse_sid_span_a(sddl + start, p - start, owner_buf, &sid_len))
                        parse_ok = 0;
                    else
                        has_owner = 1;
                }
                else
                {
                    if (!duet_sec_parse_sid_span_a(sddl + start, p - start, group_buf, &sid_len))
                        parse_ok = 0;
                    else
                        has_group = 1;
                }
            }
            else if (sec == 'D')
            {
                if (dacl_mem && ops->free_fn)
                {
                    ops->free_fn(dacl_mem);
                    dacl_mem = (void*)0;
                }
                parse_ok = duet_sec_parse_sddl_acl(sddl, &p, len, 0, &abs_sd.Control, &dacl_mem, ops);
            }
            else if (sec == 'S')
            {
                if (sacl_mem && ops->free_fn)
                {
                    ops->free_fn(sacl_mem);
                    sacl_mem = (void*)0;
                }
                parse_ok = duet_sec_parse_sddl_acl(sddl, &p, len, 1, &abs_sd.Control, &sacl_mem, ops);
            }
            else
            {
                parse_ok = 0;
            }
        }

        if (!parse_ok)
        {
            if (dacl_mem && ops->free_fn)
                ops->free_fn(dacl_mem);
            if (sacl_mem && ops->free_fn)
                ops->free_fn(sacl_mem);
            if (out_err)
                *out_err = DUET_ERR_INVALID_PARAMETER;
            return 0;
        }

        if (has_owner)
            abs_sd.Owner = owner_buf;
        if (has_group)
            abs_sd.Group = group_buf;
        abs_sd.Dacl = dacl_mem;
        abs_sd.Sacl = sacl_mem;

        uint32_t need = 0;
        (void)duet_sec_make_self_relative_sd(&abs_sd, (void*)0, &need, (uint32_t*)0);
        void* rel_mem = ops->alloc_fn(need);
        if (!rel_mem)
        {
            if (dacl_mem && ops->free_fn)
                ops->free_fn(dacl_mem);
            if (sacl_mem && ops->free_fn)
                ops->free_fn(sacl_mem);
            if (out_err)
                *out_err = DUET_ERR_NOT_ENOUGH_MEMORY;
            return 0;
        }
        uint32_t err = 0;
        const int ok = duet_sec_make_self_relative_sd(&abs_sd, rel_mem, &need, &err);
        if (dacl_mem && ops->free_fn)
            ops->free_fn(dacl_mem);
        if (sacl_mem && ops->free_fn)
            ops->free_fn(sacl_mem);
        if (!ok)
        {
            if (ops->free_fn)
                ops->free_fn(rel_mem);
            if (out_err)
                *out_err = err;
            return 0;
        }
        *out_sd = rel_mem;
        if (out_size)
            *out_size = need;
        if (out_err)
            *out_err = DUET_ERR_SUCCESS;
        return 1;
    }

    DUET_SEC_FN void duet_sec_sb_put_rights(DuetStrBuf* sb, uint32_t mask, uint8_t ace_type)
    {
        if (mask == 0)
            return;
        /* Emit clean SDDL 2-letter mnemonics for exact well-known masks, else hex. */
        if (ace_type == DUET_SYSTEM_MANDATORY_LABEL_ACE_TYPE)
        {
            uint32_t rem = mask;
            if (rem & 1u)
            {
                duet_sb_puts(sb, "NW");
                rem &= ~1u;
            }
            if (rem & 2u)
            {
                duet_sb_puts(sb, "NR");
                rem &= ~2u;
            }
            if (rem & 4u)
            {
                duet_sb_puts(sb, "NX");
                rem &= ~4u;
            }
            if (rem == 0)
                return;
            duet_sb_put_hex32(sb, mask);
            return;
        }
        /* Check exact single-mnemonic match first (GA/GR/GW/GX/FA/FR/FW/FX/KA/KR/KW). */
        for (size_t i = 0; i < 16u; ++i)
        {
            if (k_duet_sddl_rights[i].mask == mask)
            {
                duet_sb_putc(sb, k_duet_sddl_rights[i].code[0]);
                duet_sb_putc(sb, k_duet_sddl_rights[i].code[1]);
                return;
            }
        }
        /* Try composing generic + standard rights if every bit is covered. */
        uint32_t rem = mask;
        char composed[24];
        uint32_t clen = 0;
        static const uint32_t kCompIdx[] = {0, 1, 2, 3, 4, 5, 6, 7};
        for (size_t k = 0; k < sizeof(kCompIdx) / sizeof(kCompIdx[0]); ++k)
        {
            const DuetSddlRight* r = &k_duet_sddl_rights[kCompIdx[k]];
            if ((rem & r->mask) == r->mask && clen + 2 < sizeof(composed))
            {
                composed[clen++] = r->code[0];
                composed[clen++] = r->code[1];
                rem &= ~r->mask;
            }
        }
        if (rem == 0 && clen > 0)
        {
            composed[clen] = '\0';
            duet_sb_puts(sb, composed);
            return;
        }
        duet_sb_put_hex32(sb, mask);
    }

    DUET_SEC_FN void duet_sec_sb_put_acl(DuetStrBuf* sb, char prefix, uint16_t ctrl, const void* acl, int is_sacl)
    {
        duet_sb_putc(sb, prefix);
        duet_sb_putc(sb, ':');
        if (!acl)
        {
            duet_sb_puts(sb, "NO_ACCESS_CONTROL");
            return;
        }
        if (ctrl & (is_sacl ? DUET_SE_SACL_PROTECTED : DUET_SE_DACL_PROTECTED))
            duet_sb_putc(sb, 'P');
        if (ctrl & (is_sacl ? DUET_SE_SACL_AUTO_INHERIT_REQ : DUET_SE_DACL_AUTO_INHERIT_REQ))
            duet_sb_puts(sb, "AR");
        if (ctrl & (is_sacl ? DUET_SE_SACL_AUTO_INHERITED : DUET_SE_DACL_AUTO_INHERITED))
            duet_sb_puts(sb, "AI");

        const uint32_t count = duet_sec_rd16((const uint8_t*)acl + 4u);
        for (uint32_t i = 0; i < count; ++i)
        {
            void* ace_ptr = (void*)0;
            if (!duet_sec_acl_get_ace(acl, i, &ace_ptr))
                break;
            const uint8_t* a = (const uint8_t*)ace_ptr;
            const uint8_t atype = a[0];
            const uint8_t aflags = a[1];
            const uint32_t amask = duet_sec_rd32(a + 4u);
            const void* sid = (const void*)(a + 8u);

            duet_sb_putc(sb, '(');
            if (atype == DUET_ACCESS_ALLOWED_ACE_TYPE)
                duet_sb_putc(sb, 'A');
            else if (atype == DUET_ACCESS_DENIED_ACE_TYPE)
                duet_sb_putc(sb, 'D');
            else if (atype == DUET_SYSTEM_AUDIT_ACE_TYPE)
                duet_sb_puts(sb, "AU");
            else if (atype == DUET_SYSTEM_MANDATORY_LABEL_ACE_TYPE)
                duet_sb_puts(sb, "ML");
            duet_sb_putc(sb, ';');

            for (size_t k = 0; k < sizeof(k_duet_ace_flags) / sizeof(k_duet_ace_flags[0]); ++k)
            {
                if (aflags & k_duet_ace_flags[k].bit)
                {
                    duet_sb_putc(sb, k_duet_ace_flags[k].code[0]);
                    duet_sb_putc(sb, k_duet_ace_flags[k].code[1]);
                }
            }
            duet_sb_putc(sb, ';');

            duet_sec_sb_put_rights(sb, amask, atype);
            duet_sb_puts(sb, ";;;");
            duet_sec_sb_put_sid(sb, sid, 1);
            duet_sb_putc(sb, ')');
        }
    }

    DUET_SEC_FN int duet_sec_sd_to_sddl_a(const void* sd, uint32_t rev, uint32_t sec_info, char** out_str,
                                          uint32_t* out_len, const DuetSecOps* ops, uint32_t* out_err)
    {
        if (out_str)
            *out_str = (char*)0;
        if (out_len)
            *out_len = 0;
        if (!duet_sec_sd_is_valid(sd) || rev != DUET_SDDL_REVISION_1 || !out_str || !ops || !ops->alloc_fn)
        {
            if (out_err)
                *out_err = DUET_ERR_INVALID_PARAMETER;
            return 0;
        }
        const uint16_t ctrl = duet_sec_rd16((const uint8_t*)sd + 2u);
        const void* owner = (const void*)0;
        const void* group = (const void*)0;
        const void* sacl = (const void*)0;
        const void* dacl = (const void*)0;
        duet_sec_sd_get_ptrs(sd, &owner, &group, &sacl, &dacl);

        /* Measure pass (cap = 0), then emit pass. */
        DuetStrBuf sb = {(char*)0, 0, 0, 0};
        for (int pass = 0; pass < 2; ++pass)
        {
            if (pass == 1)
            {
                const uint32_t need = sb.len + 1u;
                char* buf = (char*)ops->alloc_fn(need);
                if (!buf)
                {
                    if (out_err)
                        *out_err = DUET_ERR_NOT_ENOUGH_MEMORY;
                    return 0;
                }
                sb.data = buf;
                sb.len = 0;
                sb.cap = need;
                sb.overflow = 0;
            }
            if ((sec_info & DUET_OWNER_SECURITY_INFORMATION) && owner)
            {
                duet_sb_puts(&sb, "O:");
                duet_sec_sb_put_sid(&sb, owner, 1);
            }
            if ((sec_info & DUET_GROUP_SECURITY_INFORMATION) && group)
            {
                duet_sb_puts(&sb, "G:");
                duet_sec_sb_put_sid(&sb, group, 1);
            }
            if ((sec_info & DUET_DACL_SECURITY_INFORMATION) && (ctrl & DUET_SE_DACL_PRESENT))
            {
                duet_sec_sb_put_acl(&sb, 'D', ctrl, dacl, 0);
            }
            if ((sec_info & (DUET_SACL_SECURITY_INFORMATION | DUET_LABEL_SECURITY_INFORMATION)) &&
                (ctrl & DUET_SE_SACL_PRESENT))
            {
                duet_sec_sb_put_acl(&sb, 'S', ctrl, sacl, 1);
            }
        }
        sb.data[sb.len] = '\0';
        *out_str = sb.data;
        if (out_len)
            *out_len = sb.len;
        if (out_err)
            *out_err = DUET_ERR_SUCCESS;
        return 1;
    }

    /* ------------------------------------------------------------------
 * Capability-backed Token State & GetTokenInformation / AccessCheck
 * ------------------------------------------------------------------ */

    /* Mirror a successful SYS_TOKEN_ADJUST into the DLL's own token view.
     * new_state is ignored for disable_all; new_len covers its entries. As in the
     * kernel (token_syscall.h), SeBackup and SeRestore switch off and on without
     * touching the file capabilities; only SE_PRIVILEGE_REMOVED takes them. */
    DUET_SEC_FN void duet_sec_token_mirror_adjust(DuetTokenState* tok, int disable_all, const void* new_state,
                                                  uint32_t new_len)
    {
        const uint64_t own_flags = DUET_CAP_BIT_FS_READ | DUET_CAP_BIT_FS_WRITE;
        if (disable_all)
        {
            tok->cap_mask &= ~(DUET_CAP_BIT_DEBUG | DUET_CAP_BIT_SCHED_PRIORITY);
            tok->priv_off |= own_flags;
            tok->integrity_rid = 0x1000u;
            return;
        }
        if (!new_state || new_len < 4u)
            return;
        const uint32_t cnt = duet_sec_rd32((const uint8_t*)new_state);
        const uint8_t* p = (const uint8_t*)new_state + 4u;
        for (uint32_t i = 0; i < cnt && 4ULL + (i + 1ULL) * 12ULL <= new_len; ++i)
        {
            const uint32_t luid_low = duet_sec_rd32(p + i * 12u);
            const uint32_t attrs = duet_sec_rd32(p + i * 12u + 8u);
            const uint64_t bit = luid_low == 14u   ? DUET_CAP_BIT_SCHED_PRIORITY
                                 : luid_low == 17u ? DUET_CAP_BIT_FS_READ
                                 : luid_low == 18u ? DUET_CAP_BIT_FS_WRITE
                                 : luid_low == 20u ? DUET_CAP_BIT_DEBUG
                                                   : 0ULL;
            if ((attrs & DUET_SE_PRIVILEGE_REMOVED) != 0u)
                tok->cap_mask &= ~bit;
            else if (attrs != 0u)
                tok->priv_off &= ~bit;
            else if ((bit & own_flags) != 0ULL)
                tok->priv_off |= bit;
            else
                tok->cap_mask &= ~bit;
        }
    }

    DUET_SEC_FN void duet_sec_token_init_from_caps(DuetTokenState* tok, uint64_t cap_mask, uint32_t session_id)
    {
        duet_sec_zero(tok, sizeof(*tok));
        const uint32_t user_subs[5] = {21u, 1u, 1u, 1u, 1000u};
        duet_sec_sid_emit(tok->user_sid, 5ULL, 5u, user_subs);
        tok->user_sid_len = 28u;
        tok->cap_mask = cap_mask;
        tok->session_id = session_id;
        tok->elevated = ((cap_mask & DUET_CAP_BIT_ADMIN) != 0ULL) ? 1u : 0u;
        tok->elevation_type = tok->elevated ? 2u /* Full */ : 1u /* Default */;
        if (tok->elevated)
            tok->integrity_rid = 0x3000u; /* High */
        else if ((cap_mask & (DUET_CAP_BIT_FS_WRITE | DUET_CAP_BIT_FS_READ)) != 0ULL)
            tok->integrity_rid = 0x2000u; /* Medium */
        else
            tok->integrity_rid = 0x1000u; /* Low (sandboxed) */

        static const char kDefGroups[4][2] = {{'W', 'D'}, {'B', 'U'}, {'A', 'U'}, {'I', 'U'}};
        uint32_t g = 0;
        const uint32_t std_attr = DUET_SE_GROUP_MANDATORY | DUET_SE_GROUP_ENABLED_BY_DEFAULT | DUET_SE_GROUP_ENABLED;
        for (uint32_t i = 0; i < 4u; ++i)
        {
            duet_sec_sid_from_alias_a(kDefGroups[i], 2, tok->groups[g].sid, &tok->groups[g].sid_len);
            tok->groups[g].attributes = std_attr;
            ++g;
        }
        if (tok->elevated)
        {
            duet_sec_sid_from_alias_a("BA", 2, tok->groups[g].sid, &tok->groups[g].sid_len);
            tok->groups[g].attributes = std_attr | DUET_SE_GROUP_OWNER;
            ++g;
        }
        tok->group_count = g;
    }

    DUET_SEC_FN int duet_sec_token_matches_sid(const DuetTokenState* tok, const void* sid, int is_deny_ace)
    {
        if (!tok || !duet_sec_sid_is_valid(sid))
            return 0;
        if (duet_sec_sid_equal(tok->user_sid, sid))
            return 1;
        for (uint32_t i = 0; i < tok->group_count; ++i)
        {
            const uint32_t attr = tok->groups[i].attributes;
            const int active = is_deny_ace ? ((attr & (DUET_SE_GROUP_ENABLED | DUET_SE_GROUP_USE_FOR_DENY_ONLY)) != 0u)
                                           : ((attr & DUET_SE_GROUP_ENABLED) != 0u);
            if (active && duet_sec_sid_equal(tok->groups[i].sid, sid))
                return 1;
        }
        return 0;
    }

    DUET_SEC_FN int duet_sec_check_token_membership(const DuetTokenState* tok, const void* sid, int* is_member)
    {
        if (!tok || !duet_sec_sid_is_valid(sid) || !is_member)
            return 0;
        *is_member = duet_sec_token_matches_sid(tok, sid, 0);
        return 1;
    }

    DUET_SEC_FN int duet_sec_get_token_info(const DuetTokenState* tok, uint32_t info_class, void* info,
                                            uint32_t info_len, uint32_t* return_len, uint32_t* out_err)
    {
        if (!tok)
        {
            if (out_err)
                *out_err = DUET_ERR_INVALID_HANDLE;
            return 0;
        }
        const uint32_t sa_sz = (uint32_t)sizeof(DuetSidAndAttributes);
        const uint32_t ptr_align = (uint32_t)sizeof(void*);

        if (info_class == DUET_TOKEN_USER)
        {
            const uint32_t need = sa_sz + tok->user_sid_len;
            if (return_len)
                *return_len = need;
            if (!info || info_len < need)
            {
                if (out_err)
                    *out_err = DUET_ERR_INSUFFICIENT_BUFFER;
                return 0;
            }
            uint8_t* b = (uint8_t*)info;
            duet_sec_zero(b, need);
            duet_sec_copy(b + sa_sz, tok->user_sid, tok->user_sid_len);
            DuetSidAndAttributes* sa = (DuetSidAndAttributes*)b;
            sa->Sid = (void*)(b + sa_sz);
            sa->Attributes = 0u;
            if (out_err)
                *out_err = DUET_ERR_SUCCESS;
            return 1;
        }

        if (info_class == DUET_TOKEN_GROUPS)
        {
            /* TOKEN_GROUPS: DWORD GroupCount; (pad to ptr_align) + SID_AND_ATTRIBUTES[GroupCount] + SIDs */
            const uint32_t arr_off = ptr_align;
            const uint32_t sids_off = arr_off + tok->group_count * sa_sz;
            uint32_t sids_bytes = 0;
            for (uint32_t i = 0; i < tok->group_count; ++i)
                sids_bytes += tok->groups[i].sid_len;
            const uint32_t need = sids_off + sids_bytes;
            if (return_len)
                *return_len = need;
            if (!info || info_len < need)
            {
                if (out_err)
                    *out_err = DUET_ERR_INSUFFICIENT_BUFFER;
                return 0;
            }
            uint8_t* b = (uint8_t*)info;
            duet_sec_zero(b, need);
            duet_sec_wr32(b, tok->group_count);
            DuetSidAndAttributes* arr = (DuetSidAndAttributes*)(b + arr_off);
            uint32_t cur = sids_off;
            for (uint32_t i = 0; i < tok->group_count; ++i)
            {
                duet_sec_copy(b + cur, tok->groups[i].sid, tok->groups[i].sid_len);
                arr[i].Sid = (void*)(b + cur);
                arr[i].Attributes = tok->groups[i].attributes;
                cur += tok->groups[i].sid_len;
            }
            if (out_err)
                *out_err = DUET_ERR_SUCCESS;
            return 1;
        }

        if (info_class == DUET_TOKEN_PRIVILEGES)
        {
            /* Project real kernel capability bits into Win32 LUID_AND_ATTRIBUTES. */
            DuetLuidAndAttributes privs[5];
            uint32_t pcnt = 0;
            /* SeChangeNotifyPrivilege (23) — standard bypass traverse checking. */
            privs[pcnt].LowPart = 23u;
            privs[pcnt].HighPart = 0;
            privs[pcnt].Attributes = DUET_SE_PRIVILEGE_ENABLED_BY_DEFAULT | DUET_SE_PRIVILEGE_ENABLED;
            ++pcnt;
            if (tok->cap_mask & DUET_CAP_BIT_SCHED_PRIORITY)
            {
                privs[pcnt].LowPart = 14u;
                privs[pcnt].HighPart = 0;
                privs[pcnt].Attributes = DUET_SE_PRIVILEGE_ENABLED;
                ++pcnt;
            }
            if (tok->cap_mask & DUET_CAP_BIT_FS_READ)
            {
                privs[pcnt].LowPart = 17u;
                privs[pcnt].HighPart = 0;
                privs[pcnt].Attributes = (tok->priv_off & DUET_CAP_BIT_FS_READ) ? 0u : DUET_SE_PRIVILEGE_ENABLED;
                ++pcnt;
            }
            if (tok->cap_mask & DUET_CAP_BIT_FS_WRITE)
            {
                privs[pcnt].LowPart = 18u;
                privs[pcnt].HighPart = 0;
                privs[pcnt].Attributes = (tok->priv_off & DUET_CAP_BIT_FS_WRITE) ? 0u : DUET_SE_PRIVILEGE_ENABLED;
                ++pcnt;
            }
            if (tok->cap_mask & DUET_CAP_BIT_DEBUG)
            {
                privs[pcnt].LowPart = 20u;
                privs[pcnt].HighPart = 0;
                privs[pcnt].Attributes = DUET_SE_PRIVILEGE_ENABLED;
                ++pcnt;
            }

            const uint32_t need = 4u + pcnt * (uint32_t)sizeof(DuetLuidAndAttributes);
            if (return_len)
                *return_len = need;
            if (!info || info_len < need)
            {
                if (out_err)
                    *out_err = DUET_ERR_INSUFFICIENT_BUFFER;
                return 0;
            }
            uint8_t* b = (uint8_t*)info;
            duet_sec_wr32(b, pcnt);
            duet_sec_copy(b + 4u, privs, pcnt * sizeof(DuetLuidAndAttributes));
            if (out_err)
                *out_err = DUET_ERR_SUCCESS;
            return 1;
        }

        if (info_class == DUET_TOKEN_ELEVATION || info_class == DUET_TOKEN_ELEVATION_TYPE ||
            info_class == DUET_TOKEN_SESSION_ID)
        {
            if (return_len)
                *return_len = 4u;
            if (!info || info_len < 4u)
            {
                if (out_err)
                    *out_err = DUET_ERR_INSUFFICIENT_BUFFER;
                return 0;
            }
            uint32_t val = tok->session_id;
            if (info_class == DUET_TOKEN_ELEVATION)
                val = tok->elevated ? 1u : 0u;
            else if (info_class == DUET_TOKEN_ELEVATION_TYPE)
                val = tok->elevation_type;
            duet_sec_wr32((uint8_t*)info, val);
            if (out_err)
                *out_err = DUET_ERR_SUCCESS;
            return 1;
        }

        if (info_class == DUET_TOKEN_INTEGRITY_LEVEL)
        {
            /* TOKEN_MANDATORY_LABEL = SID_AND_ATTRIBUTES + S-1-16-<rid> (12 bytes). */
            const uint32_t need = sa_sz + 12u;
            if (return_len)
                *return_len = need;
            if (!info || info_len < need)
            {
                if (out_err)
                    *out_err = DUET_ERR_INSUFFICIENT_BUFFER;
                return 0;
            }
            uint8_t* b = (uint8_t*)info;
            duet_sec_zero(b, need);
            duet_sec_sid_emit(b + sa_sz, 16ULL, 1u, &tok->integrity_rid);
            DuetSidAndAttributes* sa = (DuetSidAndAttributes*)b;
            sa->Sid = (void*)(b + sa_sz);
            sa->Attributes = DUET_SE_GROUP_INTEGRITY | DUET_SE_GROUP_INTEGRITY_ENABLED;
            if (out_err)
                *out_err = DUET_ERR_SUCCESS;
            return 1;
        }

        if (info_class == DUET_TOKEN_DEFAULT_DACL)
        {
            /* TOKEN_DEFAULT_DACL = { PACL DefaultDacl; } + inline ACL allowing SY & User GENERIC_ALL. */
            uint8_t sy_sid[DUET_SID_MAX_BYTES];
            uint32_t sy_len = 0;
            duet_sec_sid_from_alias_a("SY", 2, sy_sid, &sy_len);
            const uint32_t acl_sz = 8u + (8u + sy_len) + (8u + tok->user_sid_len);
            const uint32_t need = ptr_align + acl_sz;
            if (return_len)
                *return_len = need;
            if (!info || info_len < need)
            {
                if (out_err)
                    *out_err = DUET_ERR_INSUFFICIENT_BUFFER;
                return 0;
            }
            uint8_t* b = (uint8_t*)info;
            duet_sec_zero(b, need);
            void* acl_ptr = (void*)(b + ptr_align);
            duet_sec_acl_init(acl_ptr, acl_sz, DUET_ACL_REVISION);
            duet_sec_acl_add_ace(acl_ptr, DUET_ACL_REVISION, DUET_ACCESS_ALLOWED_ACE_TYPE, 0u, DUET_GENERIC_ALL, sy_sid,
                                 (uint32_t*)0);
            duet_sec_acl_add_ace(acl_ptr, DUET_ACL_REVISION, DUET_ACCESS_ALLOWED_ACE_TYPE, 0u, DUET_GENERIC_ALL,
                                 tok->user_sid, (uint32_t*)0);
            *(void**)b = acl_ptr;
            if (out_err)
                *out_err = DUET_ERR_SUCCESS;
            return 1;
        }

        if (info_class == DUET_TOKEN_OWNER || info_class == DUET_TOKEN_PRIMARY_GROUP)
        {
            const uint8_t* src_sid = tok->user_sid;
            uint32_t src_len = tok->user_sid_len;
            if (info_class == DUET_TOKEN_PRIMARY_GROUP && tok->group_count > 1u)
            {
                src_sid = tok->groups[1].sid;
                src_len = tok->groups[1].sid_len;
            }
            const uint32_t need = ptr_align + src_len;
            if (return_len)
                *return_len = need;
            if (!info || info_len < need)
            {
                if (out_err)
                    *out_err = DUET_ERR_INSUFFICIENT_BUFFER;
                return 0;
            }
            uint8_t* b = (uint8_t*)info;
            duet_sec_zero(b, need);
            duet_sec_copy(b + ptr_align, src_sid, src_len);
            *(void**)b = (void*)(b + ptr_align);
            if (out_err)
                *out_err = DUET_ERR_SUCCESS;
            return 1;
        }

        if (return_len)
            *return_len = 0u;
        if (out_err)
            *out_err = DUET_ERR_NOT_SUPPORTED;
        return 0;
    }

    DUET_SEC_FN void duet_sec_map_generic_mask(uint32_t* access_mask, const DuetGenericMapping* gm)
    {
        if (!access_mask || !gm)
            return;
        uint32_t m = *access_mask;
        if (m & DUET_GENERIC_READ)
            m |= gm->GenericRead;
        if (m & DUET_GENERIC_WRITE)
            m |= gm->GenericWrite;
        if (m & DUET_GENERIC_EXECUTE)
            m |= gm->GenericExecute;
        if (m & DUET_GENERIC_ALL)
            m |= gm->GenericAll;
        m &= ~(DUET_GENERIC_READ | DUET_GENERIC_WRITE | DUET_GENERIC_EXECUTE | DUET_GENERIC_ALL);
        *access_mask = m;
    }

    DUET_SEC_FN int duet_sec_access_check(const void* sd, const DuetTokenState* tok, uint32_t desired_access,
                                          const DuetGenericMapping* gm, uint32_t* granted_access, int* access_status,
                                          uint32_t* out_err)
    {
        if (!duet_sec_sd_is_valid(sd) || !tok || !gm || !granted_access || !access_status)
        {
            if (out_err)
                *out_err = DUET_ERR_INVALID_PARAMETER;
            return 0;
        }

        *granted_access = 0u;
        *access_status = 0;

        const int max_allowed = ((desired_access & DUET_MAXIMUM_ALLOWED) != 0u);
        uint32_t mapped_desired = desired_access & ~DUET_MAXIMUM_ALLOWED;
        duet_sec_map_generic_mask(&mapped_desired, gm);

        const uint16_t ctrl = duet_sec_rd16((const uint8_t*)sd + 2u);
        const void* dacl = (const void*)0;
        duet_sec_sd_get_ptrs(sd, (const void**)0, (const void**)0, (const void**)0, &dacl);

        /* No DACL present or NULL DACL -> unrestricted access. */
        if ((ctrl & DUET_SE_DACL_PRESENT) == 0u || dacl == (const void*)0)
        {
            *granted_access = max_allowed ? (mapped_desired | gm->GenericAll) : mapped_desired;
            *access_status = 1;
            if (out_err)
                *out_err = DUET_ERR_SUCCESS;
            return 1;
        }

        if (desired_access == 0u)
        {
            *granted_access = 0u;
            *access_status = 1;
            if (out_err)
                *out_err = DUET_ERR_SUCCESS;
            return 1;
        }

        /* Empty DACL (0 ACEs) -> deny all access. */
        const uint32_t ace_count = duet_sec_rd16((const uint8_t*)dacl + 4u);
        if (ace_count == 0u)
        {
            *granted_access = 0u;
            *access_status = 0;
            if (out_err)
                *out_err = DUET_ERR_ACCESS_DENIED;
            return 1;
        }

        uint32_t remaining = mapped_desired;
        uint32_t allowed = 0u;
        uint32_t denied = 0u;

        for (uint32_t i = 0; i < ace_count; ++i)
        {
            void* ace_ptr = (void*)0;
            if (!duet_sec_acl_get_ace(dacl, i, &ace_ptr))
                break;
            const uint8_t* a = (const uint8_t*)ace_ptr;
            const uint8_t atype = a[0];
            const uint8_t aflags = a[1];
            if ((aflags & DUET_INHERIT_ONLY_ACE) != 0u)
                continue;
            if (atype != DUET_ACCESS_ALLOWED_ACE_TYPE && atype != DUET_ACCESS_DENIED_ACE_TYPE)
                continue;
            const int is_deny = (atype == DUET_ACCESS_DENIED_ACE_TYPE);
            if (!duet_sec_token_matches_sid(tok, a + 8u, is_deny))
                continue;

            uint32_t ace_mask = duet_sec_rd32(a + 4u);
            duet_sec_map_generic_mask(&ace_mask, gm);

            if (is_deny)
            {
                if ((remaining & ace_mask) != 0u)
                {
                    /* Explicit deny short-circuits immediately. */
                    *granted_access = 0u;
                    *access_status = 0;
                    if (out_err)
                        *out_err = DUET_ERR_ACCESS_DENIED;
                    return 1;
                }
                denied |= ace_mask;
            }
            else
            {
                const uint32_t eff = ace_mask & ~denied;
                allowed |= eff;
                remaining &= ~eff;
                if (!max_allowed && remaining == 0u)
                    break;
            }
        }

        if (max_allowed)
        {
            const uint32_t final_grant = allowed;
            if ((remaining & ~final_grant) != 0u || final_grant == 0u)
            {
                *granted_access = 0u;
                *access_status = 0;
                if (out_err)
                    *out_err = DUET_ERR_ACCESS_DENIED;
                return 1;
            }
            *granted_access = final_grant;
            *access_status = 1;
            if (out_err)
                *out_err = DUET_ERR_SUCCESS;
            return 1;
        }

        if (remaining == 0u)
        {
            *granted_access = mapped_desired;
            *access_status = 1;
            if (out_err)
                *out_err = DUET_ERR_SUCCESS;
        }
        else
        {
            *granted_access = 0u;
            *access_status = 0;
            if (out_err)
                *out_err = DUET_ERR_ACCESS_DENIED;
        }
        return 1;
    }

    /* ------------------------------------------------------------------
 * In-Process ETW Provider / Session / Bounded Event Ring
 * ------------------------------------------------------------------ */

#define DUET_ETW_MAX_PROVIDERS 8u
#define DUET_ETW_MAX_SESSIONS 4u
#define DUET_ETW_MAX_FILTERS 8u
#define DUET_ETW_RING_CAP 32u
#define DUET_ETW_PAYLOAD_CAP 96u

    typedef struct DuetEtwEventDescriptor
    {
        uint16_t Id;
        uint8_t Version;
        uint8_t Channel;
        uint8_t Level;
        uint8_t Opcode;
        uint16_t Task;
        uint64_t Keyword;
    } DuetEtwEventDescriptor;

    typedef struct DuetEtwDataDescriptor
    {
        uint64_t Ptr;
        uint32_t Size;
        uint32_t Reserved;
    } DuetEtwDataDescriptor;

#ifndef DUET_ETW_CALLCONV
#if (defined(_M_IX86) || defined(__i386__)) && defined(_WIN32)
#define DUET_ETW_CALLCONV __stdcall
#else
#define DUET_ETW_CALLCONV
#endif
#endif

    typedef void(DUET_ETW_CALLCONV* DuetEtwEnableCallback)(const void* source_id, uint32_t is_enabled, uint8_t level,
                                                           uint64_t match_any_keyword, uint64_t match_all_keyword,
                                                           void* filter_data, void* callback_context);

    typedef struct DuetEtwRecord
    {
        uint64_t timestamp;
        uint64_t session_handle;
        uint64_t provider_handle;
        uint8_t provider_guid[16];
        uint8_t activity_id[16];
        uint8_t related_activity_id[16];
        DuetEtwEventDescriptor descriptor;
        uint32_t payload_size;
        uint8_t has_activity;
        uint8_t has_related;
        uint8_t payload[DUET_ETW_PAYLOAD_CAP];
    } DuetEtwRecord;

    typedef struct DuetEtwProvider
    {
        uint32_t active;
        uint64_t handle;
        uint8_t guid[16];
        DuetEtwEnableCallback callback;
        void* context;
    } DuetEtwProvider;

    typedef struct DuetEtwProviderFilter
    {
        uint32_t active;
        uint8_t provider_guid[16];
        uint8_t level;
        uint64_t match_any;
        uint64_t match_all;
    } DuetEtwProviderFilter;

    typedef struct DuetEtwSession
    {
        uint32_t active;
        uint64_t handle;
        char name[64];
        DuetEtwProviderFilter filters[DUET_ETW_MAX_FILTERS];
        uint32_t events_written;
        uint32_t events_lost;
        uint32_t ring_head;
        uint32_t ring_count;
        DuetEtwRecord ring[DUET_ETW_RING_CAP];
    } DuetEtwSession;

    typedef struct DuetEtwState
    {
        uint64_t next_provider_handle;
        uint64_t next_session_handle;
        DuetEtwProvider providers[DUET_ETW_MAX_PROVIDERS];
        DuetEtwSession sessions[DUET_ETW_MAX_SESSIONS];
    } DuetEtwState;

    DUET_SEC_FN void duet_etw_init(DuetEtwState* st)
    {
        duet_sec_zero(st, sizeof(*st));
        st->next_provider_handle = 0xE7010001ULL;
        st->next_session_handle = 0x5E550001ULL;
    }

    DUET_SEC_FN DuetEtwProvider* duet_etw_find_provider(DuetEtwState* st, uint64_t handle)
    {
        if (!st || handle == 0ULL)
            return (DuetEtwProvider*)0;
        for (uint32_t i = 0; i < DUET_ETW_MAX_PROVIDERS; ++i)
        {
            if (st->providers[i].active && st->providers[i].handle == handle)
                return &st->providers[i];
        }
        return (DuetEtwProvider*)0;
    }

    DUET_SEC_FN DuetEtwSession* duet_etw_find_session(DuetEtwState* st, uint64_t handle, const char* name)
    {
        if (!st)
            return (DuetEtwSession*)0;
        for (uint32_t i = 0; i < DUET_ETW_MAX_SESSIONS; ++i)
        {
            if (!st->sessions[i].active)
                continue;
            if (handle != 0ULL && st->sessions[i].handle == handle)
                return &st->sessions[i];
            if (handle == 0ULL && name && name[0] != '\0' && duet_sec_strieq_a(st->sessions[i].name, name))
                return &st->sessions[i];
        }
        return (DuetEtwSession*)0;
    }

    DUET_SEC_FN int duet_etw_filter_matches(const DuetEtwProviderFilter* f, const DuetEtwEventDescriptor* desc)
    {
        if (!f || !f->active)
            return 0;
        if (!desc)
            return 1;
        if (f->level != 0u && desc->Level > f->level)
            return 0;
        if (desc->Keyword != 0ULL)
        {
            if (f->match_any != 0ULL && (desc->Keyword & f->match_any) == 0ULL)
                return 0;
            if ((desc->Keyword & f->match_all) != f->match_all)
                return 0;
        }
        return 1;
    }

    DUET_SEC_FN uint32_t duet_etw_register(DuetEtwState* st, const void* provider_id, DuetEtwEnableCallback cb,
                                           void* ctx, uint64_t* out_handle)
    {
        if (!st || !provider_id || !out_handle)
            return DUET_ERR_INVALID_PARAMETER;
        *out_handle = 0ULL;
        for (uint32_t i = 0; i < DUET_ETW_MAX_PROVIDERS; ++i)
        {
            if (!st->providers[i].active)
            {
                st->providers[i].active = 1u;
                st->providers[i].handle = st->next_provider_handle++;
                duet_sec_copy(st->providers[i].guid, provider_id, 16u);
                st->providers[i].callback = cb;
                st->providers[i].context = ctx;
                *out_handle = st->providers[i].handle;
                /* Fire callback if any active session already enabled this provider. */
                if (cb)
                {
                    for (uint32_t s = 0; s < DUET_ETW_MAX_SESSIONS; ++s)
                    {
                        if (!st->sessions[s].active)
                            continue;
                        for (uint32_t f = 0; f < DUET_ETW_MAX_FILTERS; ++f)
                        {
                            if (st->sessions[s].filters[f].active &&
                                duet_sec_memeq(st->sessions[s].filters[f].provider_guid, provider_id, 16u))
                            {
                                cb(provider_id, DUET_ETW_ENABLE_ENABLE, st->sessions[s].filters[f].level,
                                   st->sessions[s].filters[f].match_any, st->sessions[s].filters[f].match_all, (void*)0,
                                   ctx);
                            }
                        }
                    }
                }
                return DUET_ERR_SUCCESS;
            }
        }
        return DUET_ERR_NOT_ENOUGH_MEMORY;
    }

    DUET_SEC_FN uint32_t duet_etw_unregister(DuetEtwState* st, uint64_t handle)
    {
        DuetEtwProvider* p = duet_etw_find_provider(st, handle);
        if (!p)
            return DUET_ERR_INVALID_HANDLE;
        p->active = 0u;
        p->handle = 0ULL;
        p->callback = (DuetEtwEnableCallback)0;
        p->context = (void*)0;
        return DUET_ERR_SUCCESS;
    }

    DUET_SEC_FN uint32_t duet_etw_start_trace_a(DuetEtwState* st, uint64_t* out_session, const char* name, void* props)
    {
        if (!st || !out_session || !name || name[0] == '\0' || !props)
            return DUET_ERR_INVALID_PARAMETER;
        const uint32_t buf_sz = duet_sec_rd32((const uint8_t*)props);
        if (buf_sz < 120u)
            return DUET_ERR_INVALID_PARAMETER;
        if (duet_etw_find_session(st, 0ULL, name) != (DuetEtwSession*)0)
            return 183u; /* ERROR_ALREADY_EXISTS */
        for (uint32_t i = 0; i < DUET_ETW_MAX_SESSIONS; ++i)
        {
            if (!st->sessions[i].active)
            {
                duet_sec_zero(&st->sessions[i], sizeof(st->sessions[i]));
                st->sessions[i].active = 1u;
                st->sessions[i].handle = st->next_session_handle++;
                uint32_t n = 0;
                while (n + 1u < sizeof(st->sessions[i].name) && name[n])
                {
                    st->sessions[i].name[n] = name[n];
                    ++n;
                }
                st->sessions[i].name[n] = '\0';
                *out_session = st->sessions[i].handle;
                /* Write HistoricalContext into WNODE_HEADER (+8). */
                uint8_t* pb = (uint8_t*)props;
                duet_sec_wr32(pb + 8u, (uint32_t)(st->sessions[i].handle & 0xFFFFFFFFULL));
                duet_sec_wr32(pb + 12u, (uint32_t)(st->sessions[i].handle >> 32));
                return DUET_ERR_SUCCESS;
            }
        }
        return DUET_ERR_NOT_ENOUGH_MEMORY;
    }

    DUET_SEC_FN uint32_t duet_etw_control_trace_a(DuetEtwState* st, uint64_t session_handle, const char* name,
                                                  void* props, uint32_t control_code)
    {
        if (!st || !props)
            return DUET_ERR_INVALID_PARAMETER;
        const uint32_t buf_sz = duet_sec_rd32((const uint8_t*)props);
        if (buf_sz < 120u)
            return DUET_ERR_INVALID_PARAMETER;
        DuetEtwSession* ses = duet_etw_find_session(st, session_handle, name);
        if (!ses)
            return DUET_ERR_WMI_INSTANCE_NOT_FOUND;

        /* Populate live telemetry counters into EVENT_TRACE_PROPERTIES:
     * +80 NumberOfBuffers, +84 FreeBuffers, +88 EventsLost, +92 BuffersWritten. */
        uint8_t* pb = (uint8_t*)props;
        duet_sec_wr32(pb + 80u, 1u);
        duet_sec_wr32(pb + 84u, ses->ring_count < DUET_ETW_RING_CAP ? 1u : 0u);
        duet_sec_wr32(pb + 88u, ses->events_lost);
        duet_sec_wr32(pb + 92u, ses->events_written);

        if (control_code == DUET_ETW_CONTROL_STOP)
        {
            /* Notify any registered providers that were enabled on this session. */
            for (uint32_t f = 0; f < DUET_ETW_MAX_FILTERS; ++f)
            {
                if (!ses->filters[f].active)
                    continue;
                for (uint32_t p = 0; p < DUET_ETW_MAX_PROVIDERS; ++p)
                {
                    if (st->providers[p].active && st->providers[p].callback &&
                        duet_sec_memeq(st->providers[p].guid, ses->filters[f].provider_guid, 16u))
                    {
                        st->providers[p].callback(st->providers[p].guid, DUET_ETW_ENABLE_DISABLE, 0u, 0ULL, 0ULL,
                                                  (void*)0, st->providers[p].context);
                    }
                }
            }
            ses->active = 0u;
        }
        else if (control_code != DUET_ETW_CONTROL_QUERY && control_code != DUET_ETW_CONTROL_UPDATE &&
                 control_code != DUET_ETW_CONTROL_FLUSH)
        {
            return DUET_ERR_INVALID_PARAMETER;
        }
        return DUET_ERR_SUCCESS;
    }

    DUET_SEC_FN uint32_t duet_etw_enable_trace_ex2(DuetEtwState* st, uint64_t session_handle, const void* provider_id,
                                                   uint32_t control_code, uint8_t level, uint64_t match_any,
                                                   uint64_t match_all)
    {
        if (!st || !provider_id)
            return DUET_ERR_INVALID_PARAMETER;
        DuetEtwSession* ses = duet_etw_find_session(st, session_handle, (const char*)0);
        if (!ses)
            return DUET_ERR_INVALID_HANDLE;

        int slot = -1;
        for (uint32_t i = 0; i < DUET_ETW_MAX_FILTERS; ++i)
        {
            if (ses->filters[i].active && duet_sec_memeq(ses->filters[i].provider_guid, provider_id, 16u))
            {
                slot = (int)i;
                break;
            }
            if (slot < 0 && !ses->filters[i].active)
                slot = (int)i;
        }
        if (slot < 0)
            return DUET_ERR_NOT_ENOUGH_MEMORY;

        if (control_code == DUET_ETW_ENABLE_DISABLE)
        {
            ses->filters[slot].active = 0u;
        }
        else if (control_code == DUET_ETW_ENABLE_ENABLE || control_code == DUET_ETW_ENABLE_CAPTURE_STATE)
        {
            ses->filters[slot].active = 1u;
            duet_sec_copy(ses->filters[slot].provider_guid, provider_id, 16u);
            ses->filters[slot].level = level;
            ses->filters[slot].match_any = match_any;
            ses->filters[slot].match_all = match_all;
        }
        else
        {
            return DUET_ERR_INVALID_PARAMETER;
        }

        for (uint32_t p = 0; p < DUET_ETW_MAX_PROVIDERS; ++p)
        {
            if (st->providers[p].active && st->providers[p].callback &&
                duet_sec_memeq(st->providers[p].guid, provider_id, 16u))
            {
                st->providers[p].callback(provider_id, control_code, level, match_any, match_all, (void*)0,
                                          st->providers[p].context);
            }
        }
        return DUET_ERR_SUCCESS;
    }

    DUET_SEC_FN int duet_etw_event_enabled(DuetEtwState* st, uint64_t reg_handle, const DuetEtwEventDescriptor* desc)
    {
        DuetEtwProvider* prov = duet_etw_find_provider(st, reg_handle);
        if (!prov)
            return 0;
        for (uint32_t s = 0; s < DUET_ETW_MAX_SESSIONS; ++s)
        {
            if (!st->sessions[s].active)
                continue;
            for (uint32_t f = 0; f < DUET_ETW_MAX_FILTERS; ++f)
            {
                if (st->sessions[s].filters[f].active &&
                    duet_sec_memeq(st->sessions[s].filters[f].provider_guid, prov->guid, 16u) &&
                    duet_etw_filter_matches(&st->sessions[s].filters[f], desc))
                {
                    return 1;
                }
            }
        }
        return 0;
    }

    DUET_SEC_FN uint32_t duet_etw_write_transfer(DuetEtwState* st, uint64_t reg_handle,
                                                 const DuetEtwEventDescriptor* desc, const void* activity,
                                                 const void* related, uint32_t data_count,
                                                 const DuetEtwDataDescriptor* data, DuetSecClockFn clock_fn)
    {
        DuetEtwProvider* prov = duet_etw_find_provider(st, reg_handle);
        if (!prov)
            return DUET_ERR_INVALID_HANDLE;
        if (!desc)
            return DUET_ERR_INVALID_PARAMETER;

        const uint64_t ts = clock_fn ? clock_fn() : 0ULL;
        uint8_t flat[DUET_ETW_PAYLOAD_CAP];
        uint32_t flat_len = 0u;
        if (data && data_count > 0u)
        {
            for (uint32_t i = 0; i < data_count && flat_len < DUET_ETW_PAYLOAD_CAP; ++i)
            {
                if (data[i].Ptr == 0ULL || data[i].Size == 0u)
                    continue;
                uint32_t take = data[i].Size;
                if (take > DUET_ETW_PAYLOAD_CAP - flat_len)
                    take = DUET_ETW_PAYLOAD_CAP - flat_len;
                const uint8_t* src = (const uint8_t*)(uintptr_t)data[i].Ptr;
                duet_sec_copy(flat + flat_len, src, take);
                flat_len += take;
            }
        }

        for (uint32_t s = 0; s < DUET_ETW_MAX_SESSIONS; ++s)
        {
            DuetEtwSession* ses = &st->sessions[s];
            if (!ses->active)
                continue;
            int matched = 0;
            for (uint32_t f = 0; f < DUET_ETW_MAX_FILTERS; ++f)
            {
                if (ses->filters[f].active && duet_sec_memeq(ses->filters[f].provider_guid, prov->guid, 16u) &&
                    duet_etw_filter_matches(&ses->filters[f], desc))
                {
                    matched = 1;
                    break;
                }
            }
            if (!matched)
                continue;

            uint32_t idx;
            if (ses->ring_count < DUET_ETW_RING_CAP)
            {
                idx = (ses->ring_head + ses->ring_count) % DUET_ETW_RING_CAP;
                ++ses->ring_count;
            }
            else
            {
                /* Ring full: overwrite oldest and count lost event. */
                idx = ses->ring_head;
                ses->ring_head = (ses->ring_head + 1u) % DUET_ETW_RING_CAP;
                ++ses->events_lost;
            }
            DuetEtwRecord* rec = &ses->ring[idx];
            duet_sec_zero(rec, sizeof(*rec));
            rec->timestamp = ts;
            rec->session_handle = ses->handle;
            rec->provider_handle = prov->handle;
            duet_sec_copy(rec->provider_guid, prov->guid, 16u);
            if (activity)
            {
                duet_sec_copy(rec->activity_id, activity, 16u);
                rec->has_activity = 1u;
            }
            if (related)
            {
                duet_sec_copy(rec->related_activity_id, related, 16u);
                rec->has_related = 1u;
            }
            rec->descriptor = *desc;
            rec->payload_size = flat_len;
            if (flat_len > 0u)
                duet_sec_copy(rec->payload, flat, flat_len);
            ++ses->events_written;
        }
        return DUET_ERR_SUCCESS;
    }

    DUET_SEC_FN uint32_t duet_etw_buffered_count(DuetEtwState* st, uint64_t session_handle)
    {
        DuetEtwSession* ses = duet_etw_find_session(st, session_handle, (const char*)0);
        return ses ? ses->ring_count : 0u;
    }

    DUET_SEC_FN int duet_etw_drain_event(DuetEtwState* st, uint64_t session_handle, DuetEtwRecord* out_rec)
    {
        if (!out_rec)
            return 0;
        DuetEtwSession* ses = duet_etw_find_session(st, session_handle, (const char*)0);
        if (!ses || ses->ring_count == 0u)
            return 0;
        *out_rec = ses->ring[ses->ring_head];
        ses->ring_head = (ses->ring_head + 1u) % DUET_ETW_RING_CAP;
        --ses->ring_count;
        return 1;
    }

#ifdef __cplusplus
}
#endif

#endif /* DUETOS_USERLAND_SECURITY_ACL_H */
