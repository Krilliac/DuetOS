/* Deep Pass FIX-dp-win32-libs (gm:s62:00):
 * Verifies all 7 PE32 ntdll_32!Nt*Key wrappers against the exact kernel
 * SYS_REGISTRY (130) register and buffer-width ABI in
 * kernel/subsystems/win32/registry.cpp. */
#include "w2a_c_check.h"
#include "nt_object_path_cases.h"

#include <stdint.h>
#include <stdlib.h>

#define DUETOS_NTDLL32_HOST_TEST 1

static int g_reg_bad_abi = 0;
static int g_set_seen = 0;
static char g_set_name[64];
static unsigned int g_set_type = 0;
static unsigned int g_set_size = 0;
static unsigned char g_set_data[64];
static char g_last_open_path[128];
static unsigned long long g_last_open_parent = 0;
static unsigned int g_mock_query_type = 1u; /* REG_SZ */
static unsigned int g_mock_query_size = 3u;
static unsigned char g_mock_query_data[320];
static unsigned int g_mock_enum_dsize = 4u;

static int mock_sys_registry(int nargs, unsigned long long op, unsigned long long a1, unsigned long long a2,
                             unsigned long long a3, unsigned long long a4, unsigned long long a5)
{
    switch (op)
    {
    case 1u: /* kOpOpenKey: rsi=parent, rdx=path, r10=&u64_out */
        if (nargs < 4 || a2 == 0ULL || a3 == 0ULL)
        {
            ++g_reg_bad_abi;
            return (int)0xC000000Du; /* STATUS_INVALID_PARAMETER */
        }
        g_last_open_parent = a1;
        strncpy(g_last_open_path, (const char*)a2, sizeof(g_last_open_path) - 1u);
        g_last_open_path[sizeof(g_last_open_path) - 1u] = '\0';
        {
            uint64_t h = 0x00000605ULL;
            memcpy((void*)a3, &h, sizeof(h));
        }
        return 0;

    case 10u: /* kOpCreateKey: rsi=parent, rdx=path, r10=&u64_out, r8=&u32_disp */
        if (nargs < 4 || a2 == 0ULL || a3 == 0ULL)
        {
            ++g_reg_bad_abi;
            return (int)0xC000000Du;
        }
        {
            uint64_t h = 0x00000606ULL;
            memcpy((void*)a3, &h, sizeof(h));
            if (nargs >= 5 && a4 != 0ULL)
            {
                uint32_t disp = 1u; /* REG_CREATED_NEW_KEY */
                memcpy((void*)a4, &disp, sizeof(disp));
            }
        }
        return 0;

    case 3u: /* kOpQueryValue: rsi=key, rdx=name, r10=buf, r8=cap, r9=&u32[2]{type,size} */
        if (nargs < 6 || a2 == 0ULL || a5 == 0ULL)
        {
            ++g_reg_bad_abi;
            return (int)0xC000000Du;
        }
        {
            uint32_t packed[2] = {g_mock_query_type, g_mock_query_size};
            memcpy((void*)a5, packed, sizeof(packed));
            if (a3 == 0ULL)
                return 0; /* kernel DoQueryValue size-only query */
            if (a4 < (unsigned long long)g_mock_query_size)
                return (int)0xC0000023u; /* STATUS_BUFFER_TOO_SMALL (kernel registry.cpp:1543) */
            if (g_mock_query_size <= sizeof(g_mock_query_data))
                memcpy((void*)a3, g_mock_query_data, g_mock_query_size);
        }
        return 0;

    case 4u: /* kOpSetValue: rsi=key, rdx=name, r10=data, r8=size, r9=type */
        if (nargs < 6 || a2 == 0ULL)
        {
            ++g_reg_bad_abi;
            return (int)0xC000000Du;
        }
        ++g_set_seen;
        strncpy(g_set_name, (const char*)a2, sizeof(g_set_name) - 1u);
        g_set_name[sizeof(g_set_name) - 1u] = '\0';
        g_set_size = (unsigned int)a4;
        g_set_type = (unsigned int)a5;
        if (a3 != 0ULL && g_set_size <= sizeof(g_set_data))
            memcpy(g_set_data, (const void*)a3, g_set_size);
        return 0;

    case 8u: /* kOpQueryKey: rsi=key, rdx=out_va (40B = 5 u64s), r10=buf_cap */
        if (nargs < 4 || a2 == 0ULL || a3 < 40ULL)
        {
            ++g_reg_bad_abi;
            return (int)0xC0000023u; /* STATUS_BUFFER_TOO_SMALL */
        }
        {
            /* Exact kernel layout: [0]=subkeys, [1]=values, [2]=max_subkey,
             * [3]=max_val_name, [4]=max_val_data. */
            uint64_t out[5] = {7ULL, 11ULL, 13ULL, 17ULL, 19ULL};
            memcpy((void*)a2, out, sizeof(out));
        }
        return 0;

    case 9u: /* kOpEnumerateKey: rsi=key, rdx=idx, r10=stage, r8=cap (>=32) */
        if (nargs < 5 || a3 == 0ULL || a4 < 40ULL)
        {
            ++g_reg_bad_abi;
            return (int)0xC000000Du;
        }
        if (a2 != 0ULL)
            return (int)0x8000001Au; /* STATUS_NO_MORE_ENTRIES */
        {
            unsigned char* b = (unsigned char*)a3;
            memset(b, 0, (size_t)a4);
            uint32_t idx = 0u;
            uint64_t lw = 0x1122334455667788ULL;
            uint32_t nchars = 4u;
            memcpy(b + 0, &idx, 4u);
            memcpy(b + 8, &lw, 8u);
            memcpy(b + 16, &nchars, 4u);
            memcpy(b + 32, "SubA", 5u);
        }
        return 0;

    case 7u: /* kOpEnumerateValue: rsi=key, rdx=idx, r10=stage, r8=cap (>=32) */
        if (nargs < 5 || a3 == 0ULL || a4 < 40ULL)
        {
            ++g_reg_bad_abi;
            return (int)0xC000000Du;
        }
        if (a2 != 0ULL)
            return (int)0x8000001Au;
        {
            unsigned char* b = (unsigned char*)a3;
            memset(b, 0, (size_t)a4);
            uint32_t idx = 0u;
            uint32_t vtype = 4u; /* REG_DWORD */
            uint32_t dsize = g_mock_enum_dsize;
            uint32_t nchars = 4u;
            memcpy(b + 0, &idx, 4u);
            memcpy(b + 4, &vtype, 4u);
            memcpy(b + 8, &dsize, 4u);
            memcpy(b + 12, &nchars, 4u);
            memcpy(b + 32, "ValX", 5u);
        }
        return 0;

    case 11u: /* kOpDeleteKey: rsi=handle, rdx=0 */
        return 0;

    default:
        ++g_reg_bad_abi;
        return (int)0xC000000Du;
    }
}

/* Named objects (syscall 185): the last kind, the handle to hand out, and
 * closes. */
static unsigned long long g_named_kind = 0u;
static int g_named_rv = 0;
static int g_named_calls = 0;
static int g_closes = 0;
static char g_named_name[64];

static int fake_named(unsigned nr, unsigned long long kind, unsigned long long name)
{
    if (nr != 185u)
        return 0;
    ++g_named_calls;
    g_named_kind = kind;
    memcpy(g_named_name, (const void*)name, sizeof(g_named_name));
    return g_named_rv;
}

static int duet_syscall0(unsigned nr)
{
    (void)nr;
    return 0;
}
static int duet_syscall1(unsigned nr, unsigned long long a1)
{
    (void)a1;
    g_closes += nr == 22u; /* SYS_FILE_CLOSE */
    return 0;
}
static int duet_syscall2(unsigned nr, unsigned long long a1, unsigned long long a2)
{
    if (nr == 130u)
        return mock_sys_registry(2, a1, a2, 0, 0, 0, 0);
    return 0;
}
static int duet_syscall3(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3)
{
    if (nr == 130u)
        return mock_sys_registry(3, a1, a2, a3, 0, 0, 0);
    return 0;
}
static int g_wait_multi_calls = 0;
static int duet_syscall4(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4)
{
    if (nr == 48u) /* SYS_WAIT_MULTI */
        ++g_wait_multi_calls;
    if (nr == 130u)
        return mock_sys_registry(4, a1, a2, a3, a4, 0, 0);
    return 0;
}
static int duet_syscall5(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4, unsigned long long a5)
{
    if (nr == 130u)
        return mock_sys_registry(5, a1, a2, a3, a4, a5, 0);
    return fake_named(nr, a1, a2);
}
static int duet_syscall6(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4, unsigned long long a5, unsigned long long a6)
{
    if (nr == 130u)
        return mock_sys_registry(6, a1, a2, a3, a4, a5, a6);
    return fake_named(nr, a1, a2);
}

#define __declspec(x)
#define __stdcall
#include "../../userland/libs/ntdll_32/ntdll_32.c"
#undef __stdcall
#undef __declspec

/* Every row of the process and foreign-thread tables waits in the kernel; a
 * slot-only process value and the value after each band do not. */
static void test_ntdll32_wait_covers_whole_handle_bands(void)
{
    const long long poll = 0;
    g_wait_multi_calls = 0;
    W2A_EXPECT(NtWaitForSingleObject((HANDLE)0x1700ULL, 0, &poll) == STATUS_SUCCESS);
    W2A_EXPECT(NtWaitForSingleObject((HANDLE)0x171FULL, 0, &poll) == STATUS_SUCCESS);
    W2A_EXPECT(NtWaitForSingleObject((HANDLE)0x800ULL, 0, &poll) == STATUS_SUCCESS);
    W2A_EXPECT(NtWaitForSingleObject((HANDLE)0x81FULL, 0, &poll) == STATUS_SUCCESS);
    W2A_EXPECT(g_wait_multi_calls == 4);
    (void)NtWaitForSingleObject((HANDLE)0x700ULL, 0, &poll);
    (void)NtWaitForSingleObject((HANDLE)0x1720ULL, 0, &poll);
    (void)NtWaitForSingleObject((HANDLE)0x820ULL, 0, &poll);
    W2A_EXPECT(g_wait_multi_calls == 4);
}

static void test_ntdll32_registry_abi(void)
{
    g_reg_bad_abi = 0;
    g_mock_query_type = 1u; /* REG_SZ */
    g_mock_query_size = 3u;
    memset(g_mock_query_data, 0, sizeof(g_mock_query_data));
    memcpy(g_mock_query_data, "ok", 3u);
    g_mock_enum_dsize = 4u;

    /* 1. NtOpenKey with \Registry\Machine\Software\App */
    static WCHAR kPath[] = {'\\', 'R', 'e', 'g', 'i', 's',  't', 'r', 'y', '\\', 'M', 'a',
                            'c',  'h', 'i', 'n', 'e', '\\', 'S', 'o', 'f', 't',  0};
    UNICODE_STRING32 us = {(WORD)(22u * 2u), (WORD)sizeof(kPath), kPath};
    OBJECT_ATTRIBUTES32 oa;
    memset(&oa, 0, sizeof(oa));
    oa.ObjectName = &us;
    HANDLE hk = (HANDLE)0;
    W2A_EXPECT(NtOpenKey(&hk, 0x20019u, &oa) == STATUS_SUCCESS);
    W2A_EXPECT((unsigned long long)hk == 0x605ULL);
    W2A_EXPECT(g_last_open_parent == 0x80000002ULL);
    W2A_EXPECT(strcmp(g_last_open_path, "Soft") == 0);

    /* 2. NtCreateKey with Disposition */
    HANDLE hc = (HANDLE)0;
    ULONG disp = 0u;
    W2A_EXPECT(NtCreateKey(&hc, 0xF003Fu, &oa, 0u, (UNICODE_STRING32*)0, 0u, &disp) == STATUS_SUCCESS);
    W2A_EXPECT((unsigned long long)hc == 0x606ULL);
    W2A_EXPECT(disp == 1u);

    /* 3. NtSetValueKey (must pass 6 register args, not pointer to local struct!) */
    static WCHAR kVal[] = {'V', 'a', 'l', 'X', 0};
    UNICODE_STRING32 uv = {8u, 10u, kVal};
    unsigned int dw = 0x12345678u;
    g_set_seen = 0;
    W2A_EXPECT(NtSetValueKey(hk, &uv, 0u, 4u, &dw, 4u) == STATUS_SUCCESS);
    W2A_EXPECT(g_set_seen == 1);
    W2A_EXPECT(strcmp(g_set_name, "ValX") == 0 && g_set_type == 4u && g_set_size == 4u);
    W2A_EXPECT(memcmp(g_set_data, &dw, 4u) == 0);

    /* 4. NtQueryValueKey: valid query must populate packed type+size safely without stack OOB. */
    unsigned char qbuf[128];
    ULONG rlen = 0u;
    memset(qbuf, 0, sizeof(qbuf));
    W2A_EXPECT(NtQueryValueKey(hk, &uv, 2u /* KeyValuePartialInformation */, qbuf, sizeof(qbuf), &rlen) ==
               STATUS_SUCCESS);
    {
        const ULONG* h = (const ULONG*)qbuf;
        W2A_EXPECT(h[1] == 1u /* REG_SZ */);
        static const WCHAR kOk[] = {'o', 'k', 0};
        W2A_EXPECT(h[2] == 6u);
        W2A_EXPECT(memcmp(qbuf + 12, kOk, 6u) == 0);
    }

    /* 5. NtQueryKey: must pass buf_cap >= 40 and decode [1]=values, [2]=max_subkey */
    ULONG kinfo[16];
    memset(kinfo, 0, sizeof(kinfo));
    rlen = 0u;
    W2A_EXPECT(NtQueryKey(hk, 2u /* KeyFullInformation */, kinfo, sizeof(kinfo), &rlen) == STATUS_SUCCESS);
    W2A_EXPECT(kinfo[5] == 7u);   /* SubKeys */
    W2A_EXPECT(kinfo[6] == 26u);  /* MaxNameLen = 13 * 2 */
    W2A_EXPECT(kinfo[8] == 11u);  /* Values */
    W2A_EXPECT(kinfo[9] == 34u);  /* MaxValueNameLen = 17 * 2 */
    W2A_EXPECT(kinfo[10] == 38u); /* MaxValueDataLen */

    /* 6. NtEnumerateKey: must parse 32-byte kernel stage header + name at +32 */
    unsigned char ekbuf[128];
    memset(ekbuf, 0, sizeof(ekbuf));
    rlen = 0u;
    W2A_EXPECT(NtEnumerateKey(hk, 0u, 0u /* KeyBasicInformation */, ekbuf, sizeof(ekbuf), &rlen) == STATUS_SUCCESS);
    W2A_EXPECT(*(ULONG*)(ekbuf + 12) == 8u); /* 4 WCHARs */
    {
        const WCHAR* wn = (const WCHAR*)(ekbuf + 16);
        W2A_EXPECT(wn[0] == 'S' && wn[1] == 'u' && wn[2] == 'b' && wn[3] == 'A');
    }

    /* 7. NtEnumerateValueKey: must use 5-arg register ABI and parse stage header */
    unsigned char evbuf[128];
    memset(evbuf, 0, sizeof(evbuf));
    rlen = 0u;
    W2A_EXPECT(NtEnumerateValueKey(hk, 0u, 0u /* KeyValueBasicInformation */, evbuf, sizeof(evbuf), &rlen) ==
               STATUS_SUCCESS);
    {
        const ULONG* eh = (const ULONG*)evbuf;
        W2A_EXPECT(eh[1] == 4u /* REG_DWORD */);
        W2A_EXPECT(eh[2] == 8u /* 4 WCHARs */);
        const WCHAR* wn = (const WCHAR*)(evbuf + 12);
        W2A_EXPECT(wn[0] == 'V' && wn[1] == 'a' && wn[2] == 'l' && wn[3] == 'X');
    }

    /* 8. NULL ValueName->Buffer with Length > 0 must fail closed, not dereference NULL. */
    UNICODE_STRING32 ubad = {4u, 4u, (WCHAR*)0};
    W2A_EXPECT(NtQueryValueKey(hk, &ubad, 2u, qbuf, sizeof(qbuf), &rlen) == STATUS_INVALID_PARAMETER);

    /* 9. NtQueryValueKey size query on >256-byte value: kernel returns STATUS_BUFFER_TOO_SMALL
     * (0xC0000023) with packed={type, 300}; NtQueryValueKey must still populate *ResultLen. */
    g_mock_query_type = 3u; /* REG_BINARY */
    g_mock_query_size = 300u;
    memset(g_mock_query_data, 0xAB, 300u);
    rlen = 0xDEADBEEFu;
    W2A_EXPECT(NtQueryValueKey(hk, &uv, 2u /* KeyValuePartialInformation */, (void*)0, 0u, &rlen) ==
               STATUS_BUFFER_TOO_SMALL);
    W2A_EXPECT(rlen == 12u + 300u);
    rlen = 0xDEADBEEFu;
    W2A_EXPECT(NtQueryValueKey(hk, &uv, 1u /* KeyValueFullInformation */, (void*)0, 0u, &rlen) ==
               STATUS_BUFFER_TOO_SMALL);
    W2A_EXPECT(rlen == ((20u + 8u + 3u) & ~3u) + 300u);

    /* 10. NtEnumerateValueKey (KeyValueFullInformation) TOCTOU value growth:
     * kOpEnumerateValue reports dsize=4, then kOpQueryValue returns live packed[1]=32.
     * Caller passes an exact-sized heap buffer for dsize=4 (data_off + 4). Under ASan,
     * copying 32 bytes overflows the heap buffer; fix must reject with STATUS_BUFFER_TOO_SMALL,
     * update *ResultLen to data_off + 32, and perform zero OOB writes. */
    g_mock_enum_dsize = 4u;
    g_mock_query_type = 3u; /* REG_BINARY */
    g_mock_query_size = 32u;
    memset(g_mock_query_data, 0x5Au, 32u);
    {
        const ULONG data_off = (20u + 8u + 3u) & ~3u; /* 28 */
        const ULONG tight_len = data_off + 4u;
        unsigned char* tight_buf = (unsigned char*)malloc(tight_len);
        W2A_EXPECT(tight_buf != (unsigned char*)0);
        if (tight_buf)
        {
            memset(tight_buf, 0xCC, tight_len);
            rlen = 0u;
            W2A_EXPECT(NtEnumerateValueKey(hk, 0u, 1u /* KeyValueFullInformation */, tight_buf, tight_len, &rlen) ==
                       STATUS_BUFFER_TOO_SMALL);
            W2A_EXPECT(rlen == data_off + 32u);
            free(tight_buf);
        }
    }

    /* 11. Text is UTF-8 in the store and UTF-16 for the caller, in every class. */
    {
        static const WCHAR kText[] = {'a', 0x00E9, 0x65E5, 0};
        static const char kStored[] = "a\xC3\xA9\xE6\x97\xA5";
        W2A_EXPECT(NtSetValueKey(hk, &uv, 0u, 1u, kText, sizeof(kText)) == STATUS_SUCCESS);
        W2A_EXPECT(g_set_size == sizeof(kStored) && memcmp(g_set_data, kStored, sizeof(kStored)) == 0);
        g_mock_query_type = 1u; /* REG_SZ */
        g_mock_query_size = sizeof(kStored);
        memcpy(g_mock_query_data, kStored, sizeof(kStored));
        rlen = 0u;
        W2A_EXPECT(NtQueryValueKey(hk, &uv, 2u, qbuf, sizeof(qbuf), &rlen) == STATUS_SUCCESS);
        W2A_EXPECT(rlen == 12u + sizeof(kText) && memcmp((char*)qbuf + 12, kText, sizeof(kText)) == 0);
        W2A_EXPECT(NtQueryValueKey(hk, &uv, 1u, qbuf, sizeof(qbuf), &rlen) == STATUS_SUCCESS);
        W2A_EXPECT(rlen == 28u + sizeof(kText) && memcmp((char*)qbuf + 28, kText, sizeof(kText)) == 0);
        W2A_EXPECT(NtEnumerateValueKey(hk, 0u, 1u, qbuf, sizeof(qbuf), &rlen) == STATUS_SUCCESS);
        W2A_EXPECT(memcmp((char*)qbuf + rlen - sizeof(kText), kText, sizeof(kText)) == 0);
    }

    W2A_EXPECT(g_reg_bad_abi == 0);
}

static NTSTATUS create_object(int kind, HANDLE* out, OBJECT_ATTRIBUTES32* oa)
{
    if (kind == 0)
        return NtCreateMutant(out, 0u, oa, 0);
    if (kind == 1)
        return NtCreateEvent(out, 0u, oa, 1u, 0);
    return NtCreateSemaphore(out, 0u, oa, 1, 2);
}

/* A name in OBJECT_ATTRIBUTES reaches the kernel's name table. An object that
 * was there is reported, and refused without OBJ_OPENIF (0x80). */
static void test_ntdll32_named_objects(void)
{
    static WCHAR text[] = {'O', 'n', 'e'};
    static const unsigned long long kernel_kind[] = {0u, 1u, 3u};
    UNICODE_STRING32 us = {sizeof(text), sizeof(text), text};
    OBJECT_ATTRIBUTES32 oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &us;
    for (int kind = 0; kind < 3; ++kind)
    {
        HANDLE h = (HANDLE)0;
        oa.Attributes = 0x80u;
        g_named_rv = 0x1201;
        g_named_kind = 99u;
        W2A_EXPECT(create_object(kind, &h, &oa) == STATUS_SUCCESS && h == (HANDLE)0x1201);
        W2A_EXPECT((g_named_kind & 0xFFu) == kernel_kind[kind]);
        g_named_rv = (int)0x80001201u;
        W2A_EXPECT(create_object(kind, &h, &oa) == (NTSTATUS)0x40000000 && h == (HANDLE)0x1201);

        oa.Attributes = 0u;
        h = (HANDLE)0;
        g_closes = 0;
        W2A_EXPECT(create_object(kind, &h, &oa) == (NTSTATUS)0xC0000035 && h == (HANDLE)0 && g_closes == 1);
        g_named_rv = -1;
        W2A_EXPECT(create_object(kind, &h, &oa) == (NTSTATUS)0xC0000022 && h == (HANDLE)0);

        g_named_calls = 0;
        (void)create_object(kind, &h, (OBJECT_ATTRIBUTES32*)0);
        W2A_EXPECT(g_named_calls == 0);
    }
}

/* An absolute NT path meets the Win32 name of the same object. */
static void test_ntdll32_nt_paths(void)
{
    for (unsigned int i = 0; i < sizeof(kNtPaths) / sizeof(kNtPaths[0]); ++i)
    {
        const struct NtPathCase* c = &kNtPaths[i];
        WCHAR text[160];
        UNICODE_STRING32 us;
        us.Length = (unsigned short)(2u * nt_path_widen(c->path, text));
        us.MaximumLength = us.Length;
        us.Buffer = text;
        OBJECT_ATTRIBUTES32 oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        oa.ObjectName = &us;
        for (int kind = 0; kind < 3; ++kind)
        {
            HANDLE h = (HANDLE)0;
            g_named_rv = 0x1201;
            g_named_calls = 0;
            const NTSTATUS status = create_object(kind, &h, &oa);
            W2A_EXPECT((unsigned int)status == c->status);
            W2A_EXPECT(g_named_calls == (c->name != 0));
            if (c->name != 0 && g_named_calls != 0)
                W2A_EXPECT(strcmp(g_named_name, c->name) == 0);
        }
    }
}

int main(void)
{
    test_ntdll32_wait_covers_whole_handle_bands();
    test_ntdll32_registry_abi();
    test_ntdll32_named_objects();
    test_ntdll32_nt_paths();
    return w2a_finish("dp_win32_ntdll_32");
}
