/* The 64-bit ntdll must turn the name in OBJECT_ATTRIBUTES into the name that
 * kernel32 uses for the same object. Compiles the real ntdll.c; the named-object
 * syscall is a fake. The PE32 DLL runs over the same cases in
 * test_dp_win32_ntdll_32.c. */
#include "w2a_c_check.h"
#include "nt_object_path_cases.h"

#include <stdlib.h>

#define DUETOS_NTDLL_HOST_TEST 1

static char g_name[64];
static int g_calls = 0;
static int g_open_only = 0;

static long long ntdll_sys_named_kobj(unsigned int type, const char* name, unsigned long long init, int open_only)
{
    (void)type;
    (void)init;
    ++g_calls;
    g_open_only = open_only;
    memcpy(g_name, name, sizeof(g_name));
    return 0x1201;
}

#define __declspec(x)
#include "../../userland/libs/ntdll/ntdll.c"
#undef __declspec

/* Referenced by functions that this test does not call. */
unsigned int ntdll_run_user_apcs(void)
{
    return 0;
}
void RtlRestoreContext(void* context, void* record)
{
    (void)context;
    (void)record;
    abort();
}

struct UniStr
{
    unsigned short length;
    unsigned short maximum;
    unsigned short* buffer;
};

struct ObjectAttributes
{
    unsigned long length;
    void* root;
    struct UniStr* name;
    unsigned long attributes;
    void* security;
    void* qos;
};

static void expect_asked(const struct NtPathCase* c, int open_only)
{
    W2A_EXPECT(g_calls == (c->name != 0));
    if (c->name != 0 && g_calls != 0)
        W2A_EXPECT(strcmp(g_name, c->name) == 0 && g_open_only == open_only);
    g_calls = 0;
}

int main(void)
{
    for (unsigned int i = 0; i < sizeof(kNtPaths) / sizeof(kNtPaths[0]); ++i)
    {
        const struct NtPathCase* c = &kNtPaths[i];
        unsigned short text[160];
        struct UniStr us;
        us.length = (unsigned short)(2u * nt_path_widen(c->path, text));
        us.maximum = us.length;
        us.buffer = text;
        struct ObjectAttributes oa;
        memset(&oa, 0, sizeof(oa));
        oa.length = sizeof(oa);
        oa.name = &us;

        HANDLE h = (HANDLE)0;
        W2A_EXPECT((unsigned int)NtCreateMutant(&h, 0u, &oa, 0) == c->status);
        expect_asked(c, 0);
        W2A_EXPECT((unsigned int)NtCreateEvent(&h, 0u, &oa, 0u, 0) == c->status);
        expect_asked(c, 0);
        /* An open of a name that nothing can have finds nothing. */
        const unsigned int open_status = c->name != 0 ? 0u : 0xC0000034u;
        W2A_EXPECT((unsigned int)NtOpenMutant(&h, 0u, &oa) == open_status);
        expect_asked(c, 1);
        W2A_EXPECT((unsigned int)NtOpenEvent(&h, 0u, &oa) == open_status);
        expect_asked(c, 1);
    }
    return w2a_finish("ntdll_object_names");
}
