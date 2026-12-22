/* Every PE32 path that ends the program must end the whole process
 * (SYS_PROCESS_TERMINATE on the GetCurrentProcess() handle). SYS_EXIT ends only
 * the calling thread: a program that left a waveOut stream open kept the sound
 * engine's thread, and with it the process, for ever (loader-2-1).
 *
 * The shipping functions run unmodified; dp_win32_int80_trap.h reports the
 * syscall each one issues. FatalAppExitA is in test_dp_win32_kernel32_32.c and
 * the kernel's side in test_pe32_process_exit.cpp. */
#define _GNU_SOURCE 1
#include "dp_win32_int80_trap.h"
#include "w2a_c_check.h"

void pe32_exit_kernel32(unsigned int code);
int pe32_exit_terminate(unsigned long handle, unsigned int code);
void pe32_exit_thread(unsigned int code);
void pe32_exit_msvcrt(int which, int code);
void pe32_exit_ucrtbase(int which, int code);
void pe32_exit_ucrtbase_thread(unsigned int code);
int pe32_exit_ntdll(int zw, unsigned long handle, unsigned int code);
void pe32_exit_vcruntime(int which);

#define SELF 0xFFFFFFFFul

static void expect_exit(const char* what, long long nr, unsigned int b, unsigned int c)
{
    const int before = g_w2a_failures;
    W2A_EXPECT(g_int80_nr == nr);
    W2A_EXPECT(g_int80_b == b);
    if (nr == DP_SYS_PROCESS_TERMINATE)
        W2A_EXPECT(g_int80_c == c);
    if (g_w2a_failures != before)
        printf("  in %s: syscall %lld ebx=0x%x ecx=0x%x\n", what, g_int80_nr, g_int80_b, g_int80_c);
}

#define RUN(call)                                                                                                      \
    do                                                                                                                 \
    {                                                                                                                  \
        g_int80_nr = -1;                                                                                               \
        g_int80_b = g_int80_c = 0;                                                                                     \
        if (sigsetjmp(g_int80_back, 1) == 0)                                                                           \
            call;                                                                                                      \
    } while (0)

#define EXPECT_PROCESS_EXIT(call, code)                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        RUN(call);                                                                                                     \
        expect_exit(#call, DP_SYS_PROCESS_TERMINATE, 0xFFFFFFFFu, code);                                               \
    } while (0)

#define EXPECT_THREAD_EXIT(call, code)                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        RUN(call);                                                                                                     \
        expect_exit(#call, DP_SYS_EXIT, code, 0);                                                                      \
    } while (0)

/* A handle to another process: the call reaches the kernel with that handle
 * and comes back with the kernel's verdict. */
static void test_foreign_handles(void)
{
    volatile int rv;
    g_int80_terminate_returns = 1;
    static const unsigned long handles[] = {0x700ul, 0ul};
    for (volatile unsigned i = 0; i < 2; ++i)
    {
        g_int80_reply = 2; /* two threads signalled */
        rv = -1;
        RUN(rv = pe32_exit_terminate(handles[i], 42));
        W2A_EXPECT(rv == 1);
        W2A_EXPECT(g_int80_nr == DP_SYS_PROCESS_TERMINATE && g_int80_b == handles[i] && g_int80_c == 42);
        rv = -1;
        RUN(rv = pe32_exit_ntdll(0, handles[i], 42));
        W2A_EXPECT(rv == 0 /* STATUS_SUCCESS */);
        W2A_EXPECT(g_int80_nr == DP_SYS_PROCESS_TERMINATE && g_int80_b == handles[i] && g_int80_c == 42);

        g_int80_reply = 0; /* it had ended already */
        rv = -1;
        RUN(rv = pe32_exit_terminate(handles[i], 42));
        W2A_EXPECT(rv == 1);

        g_int80_reply = 0xC0000022ll; /* STATUS_ACCESS_DENIED */
        rv = -1;
        RUN(rv = pe32_exit_terminate(handles[i], 42));
        W2A_EXPECT(rv == 0);
        rv = -1;
        RUN(rv = pe32_exit_ntdll(1, handles[i], 42));
        W2A_EXPECT((unsigned int)rv == 0xC0000022u);
    }
    g_int80_terminate_returns = 0;
    g_int80_reply = 0;
}

int main(void)
{
    setvbuf(stdout, (char*)0, _IONBF, 0);
    W2A_EXPECT(dp_int80_trap_install() == 0);
    if (g_w2a_failures != 0)
        return w2a_finish("pe32_process_exit_dlls");

    static const unsigned int codes[] = {0u, 1u, 0x7FFFFFFFu, 0xFFFFFFFFu};
    for (volatile unsigned i = 0; i < 4; ++i)
    {
        EXPECT_PROCESS_EXIT(pe32_exit_kernel32(codes[i]), codes[i]);
        EXPECT_PROCESS_EXIT((void)pe32_exit_terminate(SELF, codes[i]), codes[i]);
        for (volatile int which = 0; which < 3; ++which)
            EXPECT_PROCESS_EXIT(pe32_exit_msvcrt(which, (int)codes[i]), codes[i]);
        for (volatile int which = 0; which < 2; ++which)
            EXPECT_PROCESS_EXIT(pe32_exit_ucrtbase(which, (int)codes[i]), codes[i]);
        for (volatile int zw = 0; zw < 2; ++zw)
            EXPECT_PROCESS_EXIT((void)pe32_exit_ntdll(zw, SELF, codes[i]), codes[i]);
        EXPECT_THREAD_EXIT(pe32_exit_thread(codes[i]), codes[i]);
        EXPECT_THREAD_EXIT(pe32_exit_ucrtbase_thread(codes[i]), codes[i]);
    }
    EXPECT_PROCESS_EXIT(pe32_exit_msvcrt(3, 0), 3u);
    EXPECT_PROCESS_EXIT(pe32_exit_msvcrt(4, 0), 0xA55E72EDu);
    EXPECT_PROCESS_EXIT(pe32_exit_ucrtbase(2, 0), 3u);
    EXPECT_PROCESS_EXIT(pe32_exit_ucrtbase(3, 0), 3u);
    EXPECT_PROCESS_EXIT(pe32_exit_vcruntime(0), 3u);
    EXPECT_PROCESS_EXIT(pe32_exit_vcruntime(1), 0xC0000409u);
    test_foreign_handles();
    return w2a_finish("pe32_process_exit_dlls");
}
