#pragma once
/*
 * duet_thread_create.h - the size argument of SYS_THREAD_CREATE (45), for the
 * DLLs that start threads: kernel32, ntdll and the C runtimes, in both widths.
 *
 * Bit 31 of the size asks for a thread that starts suspended. The kernel gives
 * a thread 4 MiB of stack at most, so a program's larger size is cut to that
 * here and can never set the bit by itself.
 *
 * The syscall returns a handle. The thread's identifier comes from
 * SYS_WIN32_EXT_OP (240), op 22 (kWin32ExtThreadIdOfHandle).
 */

#define DUET_CREATE_SUSPENDED 0x00000004u /* CreateThread, _beginthreadex */

#define DUET_THREAD_STACK_MAX 0x00400000u
#define DUET_THREAD_START_SUSPENDED 0x80000000u /* kThreadCreateSuspended */

static inline unsigned DuetThreadSizeArg(unsigned long long stack_bytes, int suspended)
{
    const unsigned size = stack_bytes > DUET_THREAD_STACK_MAX ? DUET_THREAD_STACK_MAX : (unsigned)stack_bytes;
    return suspended ? (size | DUET_THREAD_START_SUSPENDED) : size;
}
