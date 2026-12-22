/* Every x64 userland path that means "this process is dead" must end the whole
 * process (SYS_PROCESS_TERMINATE on self). SYS_EXIT ends only the calling
 * thread, so a multithreaded program would stay alive and a parent waiting on
 * its process handle would never return.
 *
 * The shipping functions run unmodified; dp_win32_int80_trap.h reports the
 * syscall each one issues. */
#define _GNU_SOURCE 1
#include "dp_win32_int80_trap.h"
#include "w2a_c_check.h"

void dp_fatal_vcruntime(int which);
void dp_fatal_msvcp(void);
void dp_fatal_ntdll(int which, unsigned int code);
void dp_fatal_rpcrt4(long code);
int dp_ntdll_wait(unsigned long long handle);
unsigned int dp_ntdll_open_named(int is_event, const unsigned short* name, unsigned chars);

static void expect_process_exit(const char* what, unsigned int code)
{
    const int before = g_w2a_failures;
    W2A_EXPECT(g_int80_nr == DP_SYS_PROCESS_TERMINATE);
    W2A_EXPECT((unsigned int)g_int80_a0 == 0xFFFFFFFFu);
    W2A_EXPECT((unsigned int)g_int80_a1 == code);
    if (g_w2a_failures != before)
        printf("  in %s: syscall %lld rdi=%lld rsi=%lld\n", what, g_int80_nr, g_int80_a0, g_int80_a1);
}

#define EXPECT_FATAL(call, code)                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        g_int80_nr = -1;                                                                                               \
        g_int80_a0 = 0;                                                                                                \
        g_int80_a1 = 0;                                                                                                \
        if (sigsetjmp(g_int80_back, 1) == 0)                                                                           \
            call;                                                                                                      \
        expect_process_exit(#call, code);                                                                              \
    } while (0)

/* The parent's side of the same contract: NtWaitForSingleObject waits in the
 * kernel for every row of the process and foreign-thread tables, and reports a
 * stale handle. A value outside the bands does not reach SYS_WAIT_MULTI. */
static void test_native_wait_covers_whole_handle_bands(void)
{
    static const unsigned long long waited[] = {0x1700ULL, 0x171FULL, 0x800ULL, 0x81FULL};
    static const unsigned long long other[] = {0x700ULL, 0x1720ULL, 0x820ULL};
    for (unsigned i = 0; i < sizeof(waited) / sizeof(waited[0]); ++i)
    {
        g_int80_returned_nr = -1;
        g_int80_reply = 0x102;
        W2A_EXPECT(dp_ntdll_wait(waited[i]) == 0x102);
        W2A_EXPECT(g_int80_returned_nr == 48 /* SYS_WAIT_MULTI */);
        g_int80_reply = -1;
        W2A_EXPECT((unsigned int)dp_ntdll_wait(waited[i]) == 0xC0000008u /* STATUS_INVALID_HANDLE */);
    }
    g_int80_reply = 0;
    for (unsigned i = 0; i < sizeof(other) / sizeof(other[0]); ++i)
    {
        g_int80_returned_nr = -1;
        (void)dp_ntdll_wait(other[i]);
        W2A_EXPECT(g_int80_returned_nr != 48);
    }
}

/* A name with no byte form, or one that does not fit, names no kernel object:
 * masked or cut it would open somebody else's. */
static void test_named_open_does_not_alias(void)
{
    static const unsigned short plain[] = {'A', 'b'};
    static const unsigned short no_byte[] = {0x0141, 'b'};
    static const unsigned short embedded_nul[] = {'A', 0, 'b'};
    unsigned short filled[64];
    for (unsigned i = 0; i < 64; ++i)
        filled[i] = 'n';
    g_int80_reply = 0x200;
    for (int is_event = 0; is_event < 2; ++is_event)
    {
        g_int80_returned = 0;
        W2A_EXPECT(dp_ntdll_open_named(is_event, plain, 2) == 0u);
        W2A_EXPECT(dp_ntdll_open_named(is_event, filled, 63) == 0u);
        W2A_EXPECT(g_int80_returned == 2);
        W2A_EXPECT(g_int80_returned_nr == 185 /* SYS_NAMED_KOBJ_OPEN_OR_CREATE */);
        g_int80_returned = 0;
        W2A_EXPECT(dp_ntdll_open_named(is_event, no_byte, 2) == 0xC0000034u /* STATUS_OBJECT_NAME_NOT_FOUND */);
        W2A_EXPECT(dp_ntdll_open_named(is_event, embedded_nul, 3) == 0xC0000034u);
        W2A_EXPECT(dp_ntdll_open_named(is_event, filled, 64) == 0xC0000034u);
        W2A_EXPECT(g_int80_returned == 0);
    }
    g_int80_reply = 0;
}

int main(void)
{
    setvbuf(stdout, (char*)0, _IONBF, 0);
    W2A_EXPECT(dp_int80_trap_install() == 0);
    if (g_w2a_failures != 0)
        return w2a_finish("dp_win32_fatal_exit");

    for (volatile int which = 0; which < 7; ++which)
        EXPECT_FATAL(dp_fatal_vcruntime(which), 3u);
    EXPECT_FATAL(dp_fatal_msvcp(), 3u);
    for (volatile int which = 0; which < 3; ++which)
        EXPECT_FATAL(dp_fatal_ntdll(which, 0xC0000094u), 0xC0000094u);
    EXPECT_FATAL(dp_fatal_ntdll(3, 0u), 0u);
    EXPECT_FATAL(dp_fatal_rpcrt4(1722), 1722u);
    test_native_wait_covers_whole_handle_bands();
    test_named_open_does_not_alias();
    return w2a_finish("dp_win32_fatal_exit");
}
