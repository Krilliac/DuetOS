/*
 * userland/libs/common/duet_cxx_throw32.h
 *
 * PE32 (i386) `_CxxThrowException`: raise the MSVC C++ exception record
 * (code 0xE06D7363, three parameters: magic, object, ThrowInfo) through the
 * bounded fs:[0] SEH dispatcher, so structured handlers (__try/__except,
 * __try/__finally, RtlUnwind) see a C++ throw the way they do on Windows.
 * An exception nothing handles terminates the process with the exception
 * code, as before.
 *
 * See the GAP marker below: C++ `catch` matching and destructor unwinding are not implemented:
 * __CxxFrameHandler3 reports ExceptionContinueSearch for every frame, so a
 * C++ catch block never runs and a C++ frame's destructors are skipped when
 * an outer SEH handler takes the exception. Implementing the FH3 personality
 * needs MSVC-built PE32 fixtures to verify against.
 *
 * Thread affinity: operates on the calling thread's own SEH chain (fs:[0]);
 * stack-only state, no globals.
 */

#ifndef DUETOS_COMMON_DUET_CXX_THROW32_H
#define DUETOS_COMMON_DUET_CXX_THROW32_H

#include "duet_seh32.h"

// GAP: C++ catch matching and destructor unwinding missing (__CxxFrameHandler3 returns ContinueSearch) - revisit with MSVC-built PE32 fixtures
#define DUET32_CXX_EXCEPTION_CODE 0xE06D7363u
#define DUET32_CXX_EH_MAGIC 0x19930520u

/* Raises the C++ exception; never returns on i386. On the host-test build
 * duet_seh32_terminate records the call and returns, so the function returns
 * only there. */
static inline void duet_cxx_throw32(const void* object, const void* throw_info)
{
    DUET32_EXCEPTION_RECORD rec;
    DUET32_CONTEXT ctx;
    duet_seh32_zero(&rec, sizeof(rec));
    rec.ExceptionCode = DUET32_CXX_EXCEPTION_CODE;
    rec.ExceptionFlags = DUET32_EXCEPTION_NONCONTINUABLE;
    rec.NumberParameters = 3u;
    rec.ExceptionInformation[0] = DUET32_CXX_EH_MAGIC;
    rec.ExceptionInformation[1] = (duet32_u32)(duet32_uintptr)object;
    rec.ExceptionInformation[2] = (duet32_u32)(duet32_uintptr)throw_info;
    duet_seh32_capture_context_inline(&ctx);
    rec.ExceptionAddress = ctx.Eip;
    /* NONCONTINUABLE: the dispatcher can only report UNHANDLED here (a handler
     * that takes the exception unwinds and never returns). */
    (void)duet_seh32_dispatch(&rec, &ctx);
    duet_seh32_terminate(DUET32_CXX_EXCEPTION_CODE);
}

#endif /* DUETOS_COMMON_DUET_CXX_THROW32_H */
