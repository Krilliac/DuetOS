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
    return w2a_finish("dp_win32_fatal_exit");
}
