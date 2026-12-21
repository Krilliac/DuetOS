/* Deep Pass FIX-dp-win32-libs (db:s62:00, gm:s62:01):
 * - db:s62:00: ntdll!NtDeleteFile must reject odd UNICODE_STRING.Length,
 *   empty paths, code units > 0xFF, embedded NULs, and paths > 255 bytes
 *   instead of masking with `& 0xFF` or truncating and deleting the wrong file.
 * - gm:s62:01: NtFilterToken, NtImpersonateThread, and
 *   NtImpersonateAnonymousToken must fail closed with STATUS_NOT_IMPLEMENTED
 *   instead of returning STATUS_SUCCESS (and NtFilterToken must clear *out). */
#include "w2a_c_check.h"

#define DUETOS_NTDLL_REG_HOST_TEST 1

static int g_unlink_calls = 0;
static char g_last_unlink[300];
static long long g_last_unlink_len = 0;

static long long ntdll_sys_file_unlink(const char* path, long long len)
{
    ++g_unlink_calls;
    g_last_unlink_len = len;
    size_t n = (len > 0 && (size_t)len < sizeof(g_last_unlink)) ? (size_t)len : 0;
    if (n > 0)
        memcpy(g_last_unlink, path, n);
    g_last_unlink[n] = '\0';
    return 0;
}

#define __declspec(x)
#include "../../userland/libs/ntdll/ntdll_reg.c"
#undef __declspec

extern unsigned int dp_ntdll_filter_token(void* existing, unsigned long flags, void* disable, void* privs,
                                          void* restricted, void** out_tok);
extern unsigned int dp_ntdll_impersonate_thread(void* server, void* client, void* qos);
extern unsigned int dp_ntdll_impersonate_anon(void* thread);

static void reset_unlink(void)
{
    g_unlink_calls = 0;
    g_last_unlink[0] = '\0';
    g_last_unlink_len = 0;
}

static void test_nt_delete_file_validation(void)
{
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    memset(&oa, 0, sizeof(oa));
    oa.ObjectName = &us;

    /* Odd UNICODE_STRING.Length must fail closed. */
    static wchar_t16 kOk[] = {'/', 't', 'm', 'p', '/', 'a', 0};
    us.Length = 11u; /* odd */
    us.MaximumLength = sizeof(kOk);
    us.Buffer = kOk;
    reset_unlink();
    W2A_EXPECT(NtDeleteFile(&oa) != NTSTATUS_SUCCESS);
    W2A_EXPECT(g_unlink_calls == 0);

    /* Non-Latin1 code unit U+0141 must NOT mask to 'A' and unlink. */
    static wchar_t16 kHigh[] = {'/', 't', 'm', 'p', '/', 0x0141u, 0};
    us.Length = 12u;
    us.MaximumLength = sizeof(kHigh);
    us.Buffer = kHigh;
    reset_unlink();
    W2A_EXPECT(NtDeleteFile(&oa) == 0xC0000033u /* STATUS_OBJECT_NAME_INVALID */);
    W2A_EXPECT(g_unlink_calls == 0);

    /* Embedded NUL inside Length must fail closed. */
    static wchar_t16 kEmbNul[] = {'/', 't', 'm', 'p', 0, 'x', 0};
    us.Length = 12u;
    us.MaximumLength = sizeof(kEmbNul);
    us.Buffer = kEmbNul;
    reset_unlink();
    W2A_EXPECT(NtDeleteFile(&oa) == 0xC0000033u);
    W2A_EXPECT(g_unlink_calls == 0);

    /* Over-long path (> 255 code units) must fail closed with STATUS_NAME_TOO_LONG. */
    static wchar_t16 kLong[270];
    kLong[0] = '/';
    for (int i = 1; i < 268; ++i)
        kLong[i] = (wchar_t16)'a';
    kLong[268] = 0;
    us.Length = (unsigned short)(268u * 2u);
    us.MaximumLength = sizeof(kLong);
    us.Buffer = kLong;
    reset_unlink();
    W2A_EXPECT(NtDeleteFile(&oa) == 0xC0000106u /* STATUS_NAME_TOO_LONG */);
    W2A_EXPECT(g_unlink_calls == 0);

    /* Empty path must fail closed. */
    us.Length = 0u;
    us.MaximumLength = 2u;
    us.Buffer = kOk;
    reset_unlink();
    W2A_EXPECT(NtDeleteFile(&oa) != NTSTATUS_SUCCESS);
    W2A_EXPECT(g_unlink_calls == 0);

    /* Valid ASCII path succeeds. */
    us.Length = 12u;
    us.MaximumLength = sizeof(kOk);
    us.Buffer = kOk;
    reset_unlink();
    W2A_EXPECT(NtDeleteFile(&oa) == NTSTATUS_SUCCESS);
    W2A_EXPECT(g_unlink_calls == 1);
    W2A_EXPECT(strcmp(g_last_unlink, "/tmp/a") == 0);
}

static void test_token_facades_fail_closed(void)
{
    void* out_tok = (void*)0xDEADBEEFULL;
    W2A_EXPECT(dp_ntdll_filter_token((void*)1, 0u, (void*)0, (void*)0, (void*)0, &out_tok) ==
               0xC0000002u /* STATUS_NOT_IMPLEMENTED */);
    W2A_EXPECT(out_tok == (void*)0);

    W2A_EXPECT(dp_ntdll_impersonate_thread((void*)1, (void*)2, (void*)0) == 0xC0000002u);
    W2A_EXPECT(dp_ntdll_impersonate_anon((void*)1) == 0xC0000002u);
}

extern unsigned long NtQueryObject(void* h, unsigned long info_class, void* info, unsigned long len,
                                   unsigned long* ret_len);

/* 1 if ObjectTypeInformation succeeds on `handle` and names `want`. */
static int query_type_is(unsigned long long handle, const char* want)
{
    unsigned char buf[64];
    unsigned long len = 0;
    memset(buf, 0, sizeof(buf));
    if (NtQueryObject((void*)handle, 2u, buf, sizeof(buf), &len) != 0)
        return 0;
    const unsigned short* name = (const unsigned short*)(buf + 16);
    size_t i = 0;
    for (; want[i] != '\0'; ++i)
    {
        if (name[i] != (unsigned char)want[i])
            return 0;
    }
    return name[i] == 0;
}

/* The process and foreign-thread tables hold 32 rows each. */
static void test_query_object_covers_every_handle_row(void)
{
    const unsigned long long gen = 3ULL << 12;
    W2A_EXPECT(query_type_is(gen | 0x700ULL, "Process"));
    W2A_EXPECT(query_type_is(gen | 0x708ULL, "Process"));
    W2A_EXPECT(query_type_is(gen | 0x71FULL, "Process"));
    W2A_EXPECT(!query_type_is(gen | 0x720ULL, "Process"));
    W2A_EXPECT(query_type_is(0x800ULL, "Thread"));
    W2A_EXPECT(query_type_is(0x808ULL, "Thread"));
    W2A_EXPECT(query_type_is(0x81FULL, "Thread"));
    W2A_EXPECT(!query_type_is(0x820ULL, "Thread"));
}

int main(void)
{
    test_query_object_covers_every_handle_row();
    test_nt_delete_file_validation();
    test_token_facades_fail_closed();
    return w2a_finish("dp_win32_ntdll");
}
