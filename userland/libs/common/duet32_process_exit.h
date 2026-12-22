#pragma once
/* The end of a PE32 process, the i386 twin of duet_process_exit.h:
 * SYS_PROCESS_TERMINATE (145) on GetCurrentProcess() ends every thread and
 * makes `code` the process exit code. SYS_EXIT ends only the calling thread and
 * is for ExitThread and _endthreadex alone: DLLs start threads of their own
 * (winmm's sound engine), so even a single-threaded program would stay alive. */

#include "duet32_syscall.h"

static inline __attribute__((noreturn)) void duet32_process_exit(unsigned int code)
{
    (void)duet_syscall2(145 /* SYS_PROCESS_TERMINATE */, 0xFFFFFFFFu /* self */, code);
    __asm__ volatile("ud2" ::: "memory");
    __builtin_unreachable();
}
