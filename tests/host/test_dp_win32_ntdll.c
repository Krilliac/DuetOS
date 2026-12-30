/* Deep Pass FIX-dp-win32-libs (db:s62:00, gm:s62:01):
 * - db:s62:00: ntdll!NtDeleteFile must reject odd UNICODE_STRING.Length,
 *   empty paths, code units > 0xFF, embedded NULs, and paths > 255 bytes
 *   instead of masking with `& 0xFF` or truncating and deleting the wrong file.
 * - gm:s62:01: NtFilterToken, NtImpersonateThread, and
 *   NtImpersonateAnonymousToken must fail closed with STATUS_NOT_IMPLEMENTED
 *   instead of returning STATUS_SUCCESS (and NtFilterToken must clear *out). */
#define _GNU_SOURCE 1
#include "dp_win32_int80_trap.h"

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
extern unsigned int dp_ntdll_path_call(int which, void* object_attributes);
extern int dp_ntdll_object_path(void* object_attributes, char path[256]);
extern unsigned int dp_ntdll_create_user_process(void* process_parameters);
extern unsigned int dp_ntdll_adjust_privileges(int disable_all, void* new_state, unsigned long buffer_length,
                                               void* previous_state, unsigned long* return_length);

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

static void set_unicode(void* at, const wchar_t16* text)
{
    unsigned n = 0;
    while (text[n])
        ++n;
    UNICODE_STRING us;
    memset(&us, 0, sizeof(us));
    us.Length = (unsigned short)(n * 2u);
    us.MaximumLength = us.Length;
    us.Buffer = (wchar_t16*)text;
    memcpy(at, &us, sizeof(us));
}

/* A code unit with no byte form fails the call before any syscall; '?' in its
 * place would open, create or start another file. */
static void test_wide_names_are_not_substituted(void)
{
    static const wchar_t16 kPlain[] = {'\\', '?', '?', '\\', 'C', ':', '\\', 'a', '.', 'e', 'x', 'e', 0};
    static const wchar_t16 kNoByte[] = {'\\', '?', '?', '\\', 'C', ':', '\\', 0x0142, '.', 'e', 'x', 'e', 0};
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    memset(&oa, 0, sizeof(oa));
    oa.ObjectName = &us;
    W2A_EXPECT(dp_int80_trap_install() == 0);
    for (int which = 0; which < 3; ++which)
    {
        set_unicode(&us, kPlain);
        g_int80_returned = 0;
        (void)dp_ntdll_path_call(which, &oa);
        W2A_EXPECT(g_int80_returned > 0);
        set_unicode(&us, kNoByte);
        g_int80_returned = 0;
        W2A_EXPECT(dp_ntdll_path_call(which, &oa) == 0xC0000033u);
        W2A_EXPECT(g_int80_returned == 0);
    }

    /* RTL_USER_PROCESS_PARAMETERS: cwd +0x38, image +0x60, command line +0x70. */
    static const unsigned kField[3] = {0x60u, 0x38u, 0x70u};
    _Alignas(8) unsigned char params[0x200];
    memset(params, 0, sizeof(params));
    set_unicode(params + 0x60, kPlain);
    g_int80_returned = 0;
    (void)dp_ntdll_create_user_process(params);
    W2A_EXPECT(g_int80_returned > 0);
    for (int i = 0; i < 3; ++i)
    {
        memset(params, 0, sizeof(params));
        set_unicode(params + 0x60, kPlain);
        set_unicode(params + kField[i], kNoByte);
        g_int80_returned = 0;
        W2A_EXPECT(dp_ntdll_create_user_process(params) == 0xC000000Du);
        W2A_EXPECT(g_int80_returned == 0);
    }
}

/* R3-I2: "\??\C:\x" is the file CreateFile means with "C:\x"; a name without
 * "\??\" is in the kernel's own tree. NT names are complete: nothing in them is
 * worked out, and what has no meaning is refused. */
static void test_file_names(void)
{
    static const struct
    {
        const char *name, *path; /* NULL: refused before any syscall */
    } kCases[] = {
        {"\\??\\C:\\a.txt", "/disk/0/a.txt"},
        {"\\??\\x:\\Dir\\a.txt", "/disk/0/Dir/a.txt"},
        {"\\??\\D:\\a.txt", "/disk/1/a.txt"},
        {"\\DosDevices\\D:\\a.txt", "/disk/1/a.txt"},
        {"\\??\\M:\\a.txt", "/disk/10/a.txt"},
        {"\\??\\C:\\", "/disk/0"},
        {"\\??\\C:\\dir\\", "/disk/0/dir"},
        {"C:\\a.txt", "/disk/0/a.txt"},
        {"/tmp/a", "/tmp/a"},
        {"\\etc\\version", "/etc/version"},
        {"\\??\\C:name", 0},
        {"\\??\\A:\\a.txt", 0},
        {"\\??\\C:\\a\\..\\b", 0},
        {"\\??\\C:\\a*", 0},
        {"\\??\\C:\\a:s", 0},
        {"\\??\\UNC\\server\\share\\a", 0},
        {"\\??\\NUL", 0},
        {"\\??\\", 0},
        {"a.txt", 0},
    };
    for (unsigned i = 0; i < sizeof(kCases) / sizeof(kCases[0]); ++i)
    {
        wchar_t16 wide[64];
        char path[256] = "";
        unsigned n = 0;
        do
            wide[n] = (wchar_t16)(unsigned char)kCases[i].name[n];
        while (kCases[i].name[n++] != '\0');
        UNICODE_STRING us;
        OBJECT_ATTRIBUTES oa;
        memset(&oa, 0, sizeof(oa));
        oa.ObjectName = &us;
        set_unicode(&us, wide);
        const char* const want = kCases[i].path;
        const int found = dp_ntdll_object_path(&oa, path);
        const int right = want ? found && strcmp(path, want) == 0 : !found;
        reset_unlink();
        const int deleted = NtDeleteFile(&oa) == NTSTATUS_SUCCESS && g_unlink_calls == 1;
        const int folder = kCases[i].name[n - 2u] == '\\'; /* not the name of a file */
        const int right_file = want && !folder ? deleted && strcmp(g_last_unlink, want) == 0 : g_unlink_calls == 0;
        if (!right || !right_file)
            printf("  \"%s\": \"%s\", NtDeleteFile \"%s\"\n", kCases[i].name, found ? path : "refused",
                   g_unlink_calls ? g_last_unlink : "refused");
        W2A_EXPECT(right && right_file);

        /* A name relative to a handle is not one relative to the root. */
        oa.RootDirectory = (HANDLE)0x1234;
        reset_unlink();
        W2A_EXPECT(!dp_ntdll_object_path(&oa, path));
        W2A_EXPECT(NtDeleteFile(&oa) != NTSTATUS_SUCCESS && g_unlink_calls == 0);
    }
}

/* R4-N1 and N2: a refused name says why, and only the name of a directory ends
 * in a separator. 0: the call reaches the kernel. */
static void test_refused_file_names(void)
{
    static wchar_t16 too_long[300] = {'\\', '?', '?', '\\', 'C', ':', '\\'};
    for (unsigned i = 7; i < 299u; ++i)
        too_long[i] = 'a';
    static const wchar_t16 kFloppy[] = {'\\', '?', '?', '\\', 'A', ':', '\\', 'a', 0};
    static const wchar_t16 kStar[] = {'\\', '?', '?', '\\', 'C', ':', '\\', '*', 0};
    static const wchar_t16 kFolder[] = {'\\', '?', '?', '\\', 'C', ':', '\\', 'a', '\\', 0};
    const struct
    {
        const wchar_t16* name;
        unsigned int file, attributes, directory;
    } kCases[] = {
        {kFloppy, 0xC000003Au, 0xC000003Au, 0xC000003Au},
        {kStar, 0xC0000033u, 0xC0000033u, 0xC0000033u},
        {too_long, 0xC0000106u, 0xC0000106u, 0xC0000106u},
        {kFolder, 0xC0000033u, 0u, 0u},
    };
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    memset(&oa, 0, sizeof(oa));
    oa.ObjectName = &us;
    W2A_EXPECT(dp_int80_trap_install() == 0);
    for (unsigned i = 0; i < sizeof(kCases) / sizeof(kCases[0]); ++i)
    {
        set_unicode(&us, kCases[i].name);
        for (int which = 0; which < 4; ++which)
        {
            const unsigned int want = which == 2   ? kCases[i].attributes
                                      : which == 3 ? kCases[i].directory
                                                   : kCases[i].file;
            g_int80_returned = 0;
            const unsigned int got = dp_ntdll_path_call(which, &oa);
            W2A_EXPECT(want != 0u ? got == want && g_int80_returned == 0 : g_int80_returned > 0);
        }
    }
    W2A_EXPECT(dp_ntdll_path_call(0, (void*)0) == 0xC000000Du);
    W2A_EXPECT(dp_ntdll_path_call(2, (void*)0) == 0xC000000Du);
}

/* NtAdjustPrivilegesToken: BufferLength is the size of PreviousState. The
 * length of NewState follows from its own PrivilegeCount. SYS_TOKEN_ADJUST
 * takes rdx = NewState bytes, r10 = PreviousState, r8 = its capacity. */
static void test_adjust_privileges_lengths(void)
{
    enum
    {
        kSysTokenAdjust = 169
    };
    _Alignas(4) unsigned int state[1 + 3 * 64];
    unsigned int prev[1 + 3 * 64];
    unsigned long ret = 0;
    memset(state, 0, sizeof(state));
    W2A_EXPECT(dp_int80_trap_install() == 0);

    /* The normal call when the old state is not wanted: no buffer at all. */
    for (unsigned count = 0; count <= 32u; count += (count < 2u ? 1u : 15u))
    {
        state[0] = count;
        g_int80_reply = 0;
        g_int80_returned = 0;
        W2A_EXPECT(dp_ntdll_adjust_privileges(0, state, 0, (void*)0, (unsigned long*)0) == 0u);
        W2A_EXPECT(g_int80_returned == 1);
        W2A_EXPECT(g_int80_returned_nr == kSysTokenAdjust);
        W2A_EXPECT(g_int80_last_rdx == 4 + 12 * (long long)count);
        W2A_EXPECT(g_int80_last_r10 == 0 && g_int80_last_r8 == 0);
    }
    /* A PreviousState buffer larger than the kernel's largest blob is fine. */
    state[0] = 1;
    ret = 0;
    W2A_EXPECT(dp_ntdll_adjust_privileges(0, state, sizeof(prev), prev, &ret) == 0u);
    W2A_EXPECT(g_int80_last_rdx == 16 && g_int80_last_r8 == (long long)sizeof(prev));
    W2A_EXPECT(ret == 16ul);
    /* A buffer without a pointer is not a capacity. */
    W2A_EXPECT(dp_ntdll_adjust_privileges(0, state, 64, (void*)0, (unsigned long*)0) == 0u);
    W2A_EXPECT(g_int80_last_r8 == 0);
    /* Too small: STATUS_BUFFER_TOO_SMALL and the size that is needed. */
    g_int80_reply = -2;
    ret = 0;
    W2A_EXPECT(dp_ntdll_adjust_privileges(0, state, 4, prev, &ret) == 0xC0000023u);
    W2A_EXPECT(ret == 16ul);
    ret = 0;
    W2A_EXPECT(dp_ntdll_adjust_privileges(1, (void*)0, 4, prev, &ret) == 0xC0000023u);
    W2A_EXPECT(ret == 52ul);
    /* Disable-all sends no NewState; a count no token has is refused here. */
    g_int80_reply = 0;
    W2A_EXPECT(dp_ntdll_adjust_privileges(1, state, 0, (void*)0, (unsigned long*)0) == 0u);
    W2A_EXPECT(g_int80_last_rsi == 0 && g_int80_last_rdx == 0);
    state[0] = 65;
    g_int80_returned = 0;
    W2A_EXPECT(dp_ntdll_adjust_privileges(0, state, 0, (void*)0, (unsigned long*)0) == 0xC000000Du);
    W2A_EXPECT(g_int80_returned == 0);
    W2A_EXPECT(dp_ntdll_adjust_privileges(0, (void*)0, 0, (void*)0, (unsigned long*)0) == 0xC000000Du);
    g_int80_reply = -1;
    state[0] = 1;
    W2A_EXPECT(dp_ntdll_adjust_privileges(0, state, 0, (void*)0, (unsigned long*)0) == 0xC000000Du);
    g_int80_reply = 1;
    W2A_EXPECT(dp_ntdll_adjust_privileges(0, state, 0, (void*)0, (unsigned long*)0) == 0x00000106u);
    g_int80_reply = 0;
}

int main(void)
{
    test_file_names();
    test_refused_file_names();
    setvbuf(stdout, (char*)0, _IONBF, 0);
    test_query_object_covers_every_handle_row();
    test_nt_delete_file_validation();
    test_token_facades_fail_closed();
    test_wide_names_are_not_substituted();
    test_adjust_privileges_lengths();
    return w2a_finish("dp_win32_ntdll");
}
