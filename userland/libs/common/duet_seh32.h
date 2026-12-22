/*
 * userland/libs/common/duet_seh32.h
 *
 * Freestanding i386 (PE32) SEH3 + SEH4 frame-handler engine, fs:[0]
 * registration-chain dispatcher, RtlUnwind walker, and 32-bit CONTEXT
 * restore helpers.
 *
 * Shared by ntdll_32, msvcrt_32, vcruntime140_32, kernel32_32 (which
 * link with ZERO .lib import inputs) and by tests/host/test_pe32_seh.cpp
 * (compiled on 64-bit Clang/MSVC under DUETOS_HOST_TEST).
 *
 * Classic i386 SEH3/SEH4 frame layout (relative to EstablisherEbp):
 *   [ebp + 0x00]  Saved caller EBP          (== &reg->Ebp)
 *   [ebp - 0x04]  TryLevel                  (SEH3 none=-1, SEH4 none=-2)
 *   [ebp - 0x08]  ScopeTable / EncodedScope
 *   [ebp - 0x0C]  Handler                   (&_except_handler3 / 4)
 *   [ebp - 0x10]  Next (previous fs:[0])    (== EstablisherFrame)
 *   [ebp - 0x14]  ExceptionPointers*        (written before filter call)
 *   [ebp - 0x18]  SavedEsp
 *
 * Note: EstablisherFrame sits at ebp - 16, so on i386
 *   establisher_ebp = (duet32_uintptr)EstablisherFrame + 16
 *                   = (duet32_uintptr)&reg->Ebp.
 * Core handlers expose *_ex variants taking an explicit `establisher_ebp`
 * so tests and custom frames can parameterize the frame-pointer offset.
 */

#ifndef DUETOS_COMMON_DUET_SEH32_H
#define DUETOS_COMMON_DUET_SEH32_H

#ifdef __cplusplus
#include <cstddef>
#include <cstdint>
#include <cstring>
extern "C"
{
    typedef std::uint8_t duet32_u8;
    typedef std::uint16_t duet32_u16;
    typedef std::uint32_t duet32_u32;
    typedef std::int32_t duet32_i32;
    typedef std::uintptr_t duet32_uintptr;
    typedef std::intptr_t duet32_intptr;
#define DUET32_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#define DUET32_OFFSETOF(type, member) offsetof(type, member)
#else
typedef unsigned char duet32_u8;
typedef unsigned short duet32_u16;
typedef unsigned int duet32_u32;
typedef int duet32_i32;
#if defined(__i386__) || defined(_M_IX86)
typedef unsigned int duet32_uintptr;
typedef int duet32_intptr;
#else
typedef unsigned long long duet32_uintptr;
typedef long long duet32_intptr;
#endif
#define DUET32_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#define DUET32_OFFSETOF(type, member) __builtin_offsetof(type, member)
#endif

#if defined(__i386__) && !defined(DUETOS_HOST_TEST)
#include "duet32_syscall.h"
#define DUET32_TARGET_I386 1
#define DUET32_FASTCALL __attribute__((fastcall))
#else
#define DUET32_TARGET_I386 0
#define DUET32_FASTCALL
#endif

    /* ------------------------------------------------------------------
 * Win32 x86 SEH constants
 * ------------------------------------------------------------------ */

#define DUET32_EXCEPTION_MAXIMUM_PARAMETERS 15u

#define DUET32_EXCEPTION_NONCONTINUABLE 0x00000001u
#define DUET32_EXCEPTION_UNWINDING 0x00000002u
#define DUET32_EXCEPTION_EXIT_UNWIND 0x00000004u
#define DUET32_EXCEPTION_UNWIND_MASK 0x00000006u
#define DUET32_EXCEPTION_TARGET_UNWIND 0x00000020u
#define DUET32_EXCEPTION_COLLIDED_UNWIND 0x00000040u

#define DUET32_STATUS_UNWIND 0xC0000027u
#define DUET32_STATUS_NONCONTINUABLE_EXCEPTION 0xC0000025u
#define DUET32_STATUS_STACK_BUFFER_OVERRUN 0xC0000409u

/* EXCEPTION_DISPOSITION returned by frame handlers */
#define DUET32_DISPOSITION_CONTINUE_EXECUTION 0
#define DUET32_DISPOSITION_CONTINUE_SEARCH 1
#define DUET32_DISPOSITION_NESTED_EXCEPTION 2
#define DUET32_DISPOSITION_COLLIDED_UNWIND 3

/* Values returned by __except filter expressions */
#define DUET32_FILTER_CONTINUE_EXECUTION (-1)
#define DUET32_FILTER_CONTINUE_SEARCH 0
#define DUET32_FILTER_EXECUTE_HANDLER 1

/* Internal return codes for duet_seh32_dispatch */
#define DUET32_DISPATCH_CONTINUE_EXECUTION 0
#define DUET32_DISPATCH_UNHANDLED 1

/* Frame / scope traversal bounds. A 1 MiB stack holds at most 64K of the
 * smallest frames; a damaged chain that loops is noticed as soon as a node
 * repeats within the last DUET32_SEH_LOOP_WINDOW. */
#define DUET32_SEH_MAX_FRAMES 0x10000u
#define DUET32_SEH_LOOP_WINDOW 64u
#define DUET32_SEH_MAX_SCOPES 256u

#define DUET32_EH3_TRYLEVEL_NONE (-1)
#define DUET32_EH4_TRYLEVEL_NONE (-2)
#define DUET32_EH4_NO_COOKIE (-2)

#define DUET32_CONTEXT_I386 0x00010000u
#define DUET32_CONTEXT_CONTROL (DUET32_CONTEXT_I386 | 0x00000001u)
#define DUET32_CONTEXT_INTEGER (DUET32_CONTEXT_I386 | 0x00000002u)
#define DUET32_CONTEXT_SEGMENTS (DUET32_CONTEXT_I386 | 0x00000004u)
#define DUET32_CONTEXT_FLOATING_POINT (DUET32_CONTEXT_I386 | 0x00000008u)
#define DUET32_CONTEXT_EXTENDED_REGISTERS (DUET32_CONTEXT_I386 | 0x00000020u)
#define DUET32_CONTEXT_I386_DEFAULT (DUET32_CONTEXT_CONTROL | DUET32_CONTEXT_INTEGER | DUET32_CONTEXT_SEGMENTS)

    /* ------------------------------------------------------------------
 * Exact 32-bit WinNT wire / ABI structures
 * ------------------------------------------------------------------ */

    typedef struct _DUET32_EXCEPTION_RECORD
    {
        duet32_u32 ExceptionCode;
        duet32_u32 ExceptionFlags;
        duet32_u32 ExceptionRecord;
        duet32_u32 ExceptionAddress;
        duet32_u32 NumberParameters;
        duet32_u32 ExceptionInformation[DUET32_EXCEPTION_MAXIMUM_PARAMETERS];
    } DUET32_EXCEPTION_RECORD;

    DUET32_STATIC_ASSERT(sizeof(DUET32_EXCEPTION_RECORD) == 0x50u, "DUET32_EXCEPTION_RECORD must be 0x50 bytes");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_EXCEPTION_RECORD, ExceptionCode) == 0x00u, "ExceptionCode@0");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_EXCEPTION_RECORD, ExceptionFlags) == 0x04u, "ExceptionFlags@4");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_EXCEPTION_RECORD, ExceptionAddress) == 0x0Cu, "ExceptionAddress@12");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_EXCEPTION_RECORD, NumberParameters) == 0x10u, "NumberParameters@16");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_EXCEPTION_RECORD, ExceptionInformation) == 0x14u,
                         "ExceptionInformation@20");

    typedef struct _DUET32_FLOATING_SAVE_AREA
    {
        duet32_u32 ControlWord;
        duet32_u32 StatusWord;
        duet32_u32 TagWord;
        duet32_u32 ErrorOffset;
        duet32_u32 ErrorSelector;
        duet32_u32 DataOffset;
        duet32_u32 DataSelector;
        duet32_u8 RegisterArea[80];
        duet32_u32 Spare0;
    } DUET32_FLOATING_SAVE_AREA;

    DUET32_STATIC_ASSERT(sizeof(DUET32_FLOATING_SAVE_AREA) == 0x70u, "DUET32_FLOATING_SAVE_AREA must be 0x70 bytes");

    typedef struct _DUET32_CONTEXT
    {
        duet32_u32 ContextFlags;
        duet32_u32 Dr0;
        duet32_u32 Dr1;
        duet32_u32 Dr2;
        duet32_u32 Dr3;
        duet32_u32 Dr6;
        duet32_u32 Dr7;
        DUET32_FLOATING_SAVE_AREA FloatSave;
        duet32_u32 SegGs;
        duet32_u32 SegFs;
        duet32_u32 SegEs;
        duet32_u32 SegDs;
        duet32_u32 Edi;
        duet32_u32 Esi;
        duet32_u32 Ebx;
        duet32_u32 Edx;
        duet32_u32 Ecx;
        duet32_u32 Eax;
        duet32_u32 Ebp;
        duet32_u32 Eip;
        duet32_u32 SegCs;
        duet32_u32 EFlags;
        duet32_u32 Esp;
        duet32_u32 SegSs;
        duet32_u8 ExtendedRegisters[512];
    } DUET32_CONTEXT;

    DUET32_STATIC_ASSERT(sizeof(DUET32_CONTEXT) == 0x2CCu, "DUET32_CONTEXT must be 0x2CC bytes");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, ContextFlags) == 0x00u, "ContextFlags@0");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, FloatSave) == 0x1Cu, "FloatSave@0x1C");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, SegGs) == 0x8Cu, "SegGs@0x8C");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, SegFs) == 0x90u, "SegFs@0x90");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, SegEs) == 0x94u, "SegEs@0x94");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, SegDs) == 0x98u, "SegDs@0x98");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, Edi) == 0x9Cu, "Edi@0x9C");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, Esi) == 0xA0u, "Esi@0xA0");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, Ebx) == 0xA4u, "Ebx@0xA4");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, Edx) == 0xA8u, "Edx@0xA8");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, Ecx) == 0xACu, "Ecx@0xAC");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, Eax) == 0xB0u, "Eax@0xB0");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, Ebp) == 0xB4u, "Ebp@0xB4");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, Eip) == 0xB8u, "Eip@0xB8");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, SegCs) == 0xBCu, "SegCs@0xBC");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, EFlags) == 0xC0u, "EFlags@0xC0");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, Esp) == 0xC4u, "Esp@0xC4");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, SegSs) == 0xC8u, "SegSs@0xC8");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CONTEXT, ExtendedRegisters) == 0xCCu, "ExtendedRegisters@0xCC");

    typedef struct _DUET32_SEH_REGISTRATION32
    {
        duet32_u32 Next;
        duet32_u32 Handler;
    } DUET32_SEH_REGISTRATION32;

    DUET32_STATIC_ASSERT(sizeof(DUET32_SEH_REGISTRATION32) == 8u, "DUET32_SEH_REGISTRATION32 must be 8 bytes");

    typedef struct _DUET32_EH3_SCOPETABLE_RECORD32
    {
        duet32_i32 EnclosingLevel;
        duet32_u32 FilterFunc;
        duet32_u32 HandlerFunc;
    } DUET32_EH3_SCOPETABLE_RECORD32;

    DUET32_STATIC_ASSERT(sizeof(DUET32_EH3_SCOPETABLE_RECORD32) == 12u,
                         "DUET32_EH3_SCOPETABLE_RECORD32 must be 12 bytes");

    typedef struct _DUET32_EH3_REGISTRATION32
    {
        duet32_u32 Next;
        duet32_u32 Handler;
        duet32_u32 ScopeTable;
        duet32_i32 TryLevel;
        duet32_u32 Ebp;
    } DUET32_EH3_REGISTRATION32;

    DUET32_STATIC_ASSERT(sizeof(DUET32_EH3_REGISTRATION32) == 20u, "DUET32_EH3_REGISTRATION32 must be 20 bytes");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_EH3_REGISTRATION32, Ebp) == 16u, "EH3 Ebp at offset 16");

    typedef struct _DUET32_EH4_SCOPETABLE_HEADER
    {
        duet32_i32 GSCookieOffset;
        duet32_i32 GSCookieXOROffset;
        duet32_i32 EHCookieOffset;
        duet32_i32 EHCookieXOROffset;
    } DUET32_EH4_SCOPETABLE_HEADER;

    DUET32_STATIC_ASSERT(sizeof(DUET32_EH4_SCOPETABLE_HEADER) == 16u, "DUET32_EH4_SCOPETABLE_HEADER must be 16 bytes");

    typedef struct _DUET32_EH4_SCOPETABLE_RECORD32
    {
        duet32_i32 EnclosingLevel;
        duet32_u32 FilterFunc;
        duet32_u32 HandlerFunc;
    } DUET32_EH4_SCOPETABLE_RECORD32;

    DUET32_STATIC_ASSERT(sizeof(DUET32_EH4_SCOPETABLE_RECORD32) == 12u,
                         "DUET32_EH4_SCOPETABLE_RECORD32 must be 12 bytes");

    typedef struct _DUET32_EH4_REGISTRATION32
    {
        duet32_u32 Next;
        duet32_u32 Handler;
        duet32_u32 EncodedScopeTable;
        duet32_i32 TryLevel;
        duet32_u32 Ebp;
    } DUET32_EH4_REGISTRATION32;

    DUET32_STATIC_ASSERT(sizeof(DUET32_EH4_REGISTRATION32) == 20u, "DUET32_EH4_REGISTRATION32 must be 20 bytes");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_EH4_REGISTRATION32, Ebp) == 16u, "EH4 Ebp at offset 16");

    /* ------------------------------------------------------------------
 * Runtime registration / scope-table structures (exact 32-bit layout on
 * i386; pointer-sized on 64-bit host tests so synthetic chains never
 * truncate host pointers).
 * ------------------------------------------------------------------ */

    typedef struct _DUET32_EXCEPTION_POINTERS
    {
        DUET32_EXCEPTION_RECORD* ExceptionRecord;
        DUET32_CONTEXT* ContextRecord;
    } DUET32_EXCEPTION_POINTERS;

    typedef int (*DUET32_SEH_HANDLER)(DUET32_EXCEPTION_RECORD* ExceptionRecord, void* EstablisherFrame,
                                      DUET32_CONTEXT* ContextRecord, void* DispatcherContext);

    typedef struct _DUET32_SEH_REGISTRATION
    {
        struct _DUET32_SEH_REGISTRATION* Next;
        DUET32_SEH_HANDLER Handler;
    } DUET32_SEH_REGISTRATION;

    typedef struct _DUET32_EH3_SCOPETABLE_RECORD
    {
        duet32_i32 EnclosingLevel;
        duet32_uintptr FilterFunc;
        duet32_uintptr HandlerFunc;
    } DUET32_EH3_SCOPETABLE_RECORD;

    typedef struct _DUET32_EH3_REGISTRATION
    {
        struct _DUET32_EH3_REGISTRATION* Next;
        DUET32_SEH_HANDLER Handler;
        const DUET32_EH3_SCOPETABLE_RECORD* ScopeTable;
        duet32_i32 TryLevel;
        duet32_uintptr Ebp;
    } DUET32_EH3_REGISTRATION;

    typedef struct _DUET32_EH3_FRAME
    {
        duet32_uintptr SavedEsp;
        DUET32_EXCEPTION_POINTERS* ExceptionPointers;
        DUET32_EH3_REGISTRATION Reg;
    } DUET32_EH3_FRAME;

    typedef struct _DUET32_EH4_SCOPETABLE_RECORD
    {
        duet32_i32 EnclosingLevel;
        duet32_uintptr FilterFunc;
        duet32_uintptr HandlerFunc;
    } DUET32_EH4_SCOPETABLE_RECORD;

    typedef struct _DUET32_EH4_REGISTRATION
    {
        struct _DUET32_EH4_REGISTRATION* Next;
        DUET32_SEH_HANDLER Handler;
        duet32_uintptr EncodedScopeTable;
        duet32_i32 TryLevel;
        duet32_uintptr Ebp;
    } DUET32_EH4_REGISTRATION;

    typedef struct _DUET32_EH4_FRAME
    {
        duet32_u32 GsCookie;
        duet32_u32 EhCookie;
        duet32_uintptr SavedEsp;
        DUET32_EXCEPTION_POINTERS* ExceptionPointers;
        DUET32_EH4_REGISTRATION Reg;
    } DUET32_EH4_FRAME;

#if DUET32_TARGET_I386
    DUET32_STATIC_ASSERT(sizeof(DUET32_SEH_REGISTRATION) == 8u, "i386 SEH_REGISTRATION size");
    DUET32_STATIC_ASSERT(sizeof(DUET32_EH3_SCOPETABLE_RECORD) == 12u, "i386 EH3_SCOPETABLE_RECORD size");
    DUET32_STATIC_ASSERT(sizeof(DUET32_EH3_REGISTRATION) == 20u, "i386 EH3_REGISTRATION size");
    DUET32_STATIC_ASSERT(sizeof(DUET32_EH4_REGISTRATION) == 20u, "i386 EH4_REGISTRATION size");
    DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_EH3_FRAME, Reg) -
                                 DUET32_OFFSETOF(DUET32_EH3_FRAME, ExceptionPointers) ==
                             4u,
                         "i386 ExceptionPointers sits at ebp - 0x14");
#endif

    /* ------------------------------------------------------------------
 * Internal freestanding byte helpers
 * ------------------------------------------------------------------ */

    static inline void duet_seh32_zero(void* dst, duet32_uintptr len)
    {
        duet32_u8* p = (duet32_u8*)dst;
        for (duet32_uintptr i = 0; i < len; ++i)
            p[i] = 0u;
    }

    static inline void duet_seh32_copy(void* dst, const void* src, duet32_uintptr len)
    {
        duet32_u8* d = (duet32_u8*)dst;
        const duet32_u8* s = (const duet32_u8*)src;
        for (duet32_uintptr i = 0; i < len; ++i)
            d[i] = s[i];
    }

    static inline duet32_u32 duet_seh32_read_u32_unaligned(const void* ptr)
    {
        const duet32_u8* p = (const duet32_u8*)ptr;
        return ((duet32_u32)p[0]) | (((duet32_u32)p[1]) << 8u) | (((duet32_u32)p[2]) << 16u) |
               (((duet32_u32)p[3]) << 24u);
    }

    static inline void duet_seh32_seed_fp_control(DUET32_CONTEXT* ctx)
    {
        if (!ctx)
            return;
        ctx->FloatSave.ControlWord = 0x037Fu;
        ctx->FloatSave.TagWord = 0xFFFFu;
        ctx->ExtendedRegisters[0] = 0x7Fu;
        ctx->ExtendedRegisters[1] = 0x03u;
        ctx->ExtendedRegisters[24] = 0x80u;
        ctx->ExtendedRegisters[25] = 0x1Fu;
        ctx->ExtendedRegisters[28] = 0xFFu;
        ctx->ExtendedRegisters[29] = 0xFFu;
    }

    static inline int duet_seh32_is_end_frame(const void* ptr)
    {
        const duet32_uintptr v = (duet32_uintptr)ptr;
        return v == (duet32_uintptr)0 || v == (duet32_uintptr)0xFFFFFFFFu || v == ~(duet32_uintptr)0;
    }

    /* ------------------------------------------------------------------
 * Target vs Host Abstraction (fs:[0], EBP invocation, fastfail, restore)
 * ------------------------------------------------------------------ */

#if DUET32_TARGET_I386

    static inline DUET32_SEH_REGISTRATION* duet_seh32_get_chain_head(void)
    {
        DUET32_SEH_REGISTRATION* head = (DUET32_SEH_REGISTRATION*)0;
        __asm__ volatile("movl %%fs:0, %0" : "=r"(head));
        return head;
    }

    static inline void duet_seh32_set_chain_head(DUET32_SEH_REGISTRATION* head)
    {
        __asm__ volatile("movl %0, %%fs:0" : : "r"(head) : "memory");
    }

    static inline __attribute__((noreturn)) void duet_seh32_fastfail(duet32_u32 code)
    {
        duet_syscall1(0 /* SYS_EXIT */, code);
        __asm__ volatile("ud2" ::: "memory");
        __builtin_unreachable();
    }

    static inline __attribute__((noreturn)) void duet_seh32_terminate(duet32_u32 code)
    {
        duet_syscall1(0 /* SYS_EXIT */, code);
        __asm__ volatile("ud2" ::: "memory");
        __builtin_unreachable();
    }

/*
 * Shared pre-prologue context capture asm snippet for __attribute__((naked))
 * __stdcall DLL entry points on i386 (RtlRaiseException, RtlUnwind,
 * RaiseException). On entry to the snippet:
 *   pushfl; pushl %eax; pushl %ecx; pushl %edx; subl $0x2CC, %esp
 * places `ctx` at (%esp) == %eax, saved edx/ecx/eax/eflags/retaddr at
 * 716/720/724/728/732(%eax), and stack args at 736(%eax)..
 */
#define DUET32_NAKED_CAPTURE_TO_STACK_ASM(seed_sym, caller_esp_off)                                                    \
    "pushfl\n\t"                                                                                                       \
    "pushl %eax\n\t"                                                                                                   \
    "pushl %ecx\n\t"                                                                                                   \
    "pushl %edx\n\t"                                                                                                   \
    "subl $0x2CC, %esp\n\t"                                                                                            \
    "movl %esp, %eax\n\t"                                                                                              \
    "pushl %eax\n\t"                                                                                                   \
    "call " seed_sym "\n\t"                                                                                            \
    "addl $4, %esp\n\t"                                                                                                \
    "movl %esp, %eax\n\t"                                                                                              \
    "movl %edi, 0x9C(%eax)\n\t"                                                                                        \
    "movl %esi, 0xA0(%eax)\n\t"                                                                                        \
    "movl %ebx, 0xA4(%eax)\n\t"                                                                                        \
    "movl 716(%eax), %ecx\n\t"                                                                                         \
    "movl %ecx, 0xA8(%eax)\n\t"                                                                                        \
    "movl 720(%eax), %ecx\n\t"                                                                                         \
    "movl %ecx, 0xAC(%eax)\n\t"                                                                                        \
    "movl 724(%eax), %ecx\n\t"                                                                                         \
    "movl %ecx, 0xB0(%eax)\n\t"                                                                                        \
    "movl %ebp, 0xB4(%eax)\n\t"                                                                                        \
    "movl 732(%eax), %ecx\n\t"                                                                                         \
    "movl %ecx, 0xB8(%eax)\n\t"                                                                                        \
    "movl 728(%eax), %ecx\n\t"                                                                                         \
    "movl %ecx, 0xC0(%eax)\n\t"                                                                                        \
    "leal " #caller_esp_off "(%eax), %ecx\n\t"                                                                         \
    "movl %ecx, 0xC4(%eax)\n\t"                                                                                        \
    "xorl %ecx, %ecx\n\t"                                                                                              \
    "movw %gs, %cx\n\t"                                                                                                \
    "movl %ecx, 0x8C(%eax)\n\t"                                                                                        \
    "movw %fs, %cx\n\t"                                                                                                \
    "movl %ecx, 0x90(%eax)\n\t"                                                                                        \
    "movw %es, %cx\n\t"                                                                                                \
    "movl %ecx, 0x94(%eax)\n\t"                                                                                        \
    "movw %ds, %cx\n\t"                                                                                                \
    "movl %ecx, 0x98(%eax)\n\t"                                                                                        \
    "movw %cs, %cx\n\t"                                                                                                \
    "movl %ecx, 0xBC(%eax)\n\t"                                                                                        \
    "movw %ss, %cx\n\t"                                                                                                \
    "movl %ecx, 0xC8(%eax)\n\t"

    /*
 * Capture a best-effort CONTEXT32 at the caller of an inline C site.
 * Naked entry points (RtlCaptureContext, RtlRaiseException, RaiseException)
 * perform pre-prologue register capture so Eip/Esp/Ebp reflect their caller.
 */
    static inline void duet_seh32_capture_context_inline(DUET32_CONTEXT* ctx)
    {
        duet32_u32 eax_v = 0u, ecx_v = 0u, edx_v = 0u, ebx_v = 0u;
        duet32_u32 esi_v = 0u, edi_v = 0u, ebp_v = 0u, esp_v = 0u;
        duet32_u32 eflags_v = 0u, eip_v = 0u;
        duet32_u16 cs_v = 0u, ss_v = 0u, ds_v = 0u, es_v = 0u, fs_v = 0u, gs_v = 0u;

        duet_seh32_zero(ctx, sizeof(*ctx));
        __asm__ volatile("movl %%eax, %[eax_v]\n\t"
                         "movl %%ecx, %[ecx_v]\n\t"
                         "movl %%edx, %[edx_v]\n\t"
                         "movl %%ebx, %[ebx_v]\n\t"
                         "movl %%esi, %[esi_v]\n\t"
                         "movl %%edi, %[edi_v]\n\t"
                         "movl %%ebp, %[ebp_v]\n\t"
                         "movl %%esp, %[esp_v]\n\t"
                         "pushfl\n\t"
                         "popl %[eflags_v]\n\t"
                         "call 0f\n\t"
                         "0: popl %[eip_v]\n\t"
                         "movw %%cs, %[cs_v]\n\t"
                         "movw %%ss, %[ss_v]\n\t"
                         "movw %%ds, %[ds_v]\n\t"
                         "movw %%es, %[es_v]\n\t"
                         "movw %%fs, %[fs_v]\n\t"
                         "movw %%gs, %[gs_v]"
                         : [eax_v] "=m"(eax_v), [ecx_v] "=m"(ecx_v), [edx_v] "=m"(edx_v), [ebx_v] "=m"(ebx_v),
                           [esi_v] "=m"(esi_v), [edi_v] "=m"(edi_v), [ebp_v] "=m"(ebp_v), [esp_v] "=m"(esp_v),
                           [eflags_v] "=r"(eflags_v), [eip_v] "=r"(eip_v), [cs_v] "=m"(cs_v), [ss_v] "=m"(ss_v),
                           [ds_v] "=m"(ds_v), [es_v] "=m"(es_v), [fs_v] "=m"(fs_v), [gs_v] "=m"(gs_v)
                         :
                         : "memory");

        ctx->ContextFlags = DUET32_CONTEXT_I386_DEFAULT;
        ctx->Eax = eax_v;
        ctx->Ecx = ecx_v;
        ctx->Edx = edx_v;
        ctx->Ebx = ebx_v;
        ctx->Esi = esi_v;
        ctx->Edi = edi_v;
        ctx->Ebp = ebp_v;
        ctx->Esp = esp_v;
        ctx->Eip = eip_v;
        ctx->EFlags = eflags_v;
        ctx->SegCs = (duet32_u32)cs_v;
        ctx->SegSs = (duet32_u32)ss_v;
        ctx->SegDs = (duet32_u32)ds_v;
        ctx->SegEs = (duet32_u32)es_v;
        ctx->SegFs = (duet32_u32)fs_v;
        ctx->SegGs = (duet32_u32)gs_v;
        duet_seh32_seed_fp_control(ctx);
    }

    /*
 * Restore GPRs, EFlags, Esp, and resume at Eip from `ctx`.
 * Handles arbitrary stack overlap between `ctx` / local stack and
 * [target_esp - 16, target_esp) by staging into one of two disjoint
 * 40-byte scratch slots separated by a 24-byte gap.
 * Never reloads %fs so MSR_FS_BASE (TEB32) remains intact in compat mode.
 */
    static inline __attribute__((noreturn)) void duet_seh32_restore_context(const DUET32_CONTEXT* ctx)
    {
        if (!ctx || ctx->Esp < 16u)
            duet_seh32_terminate(0xC000000Du);

        volatile duet32_u32 snap_buf[26];
        const duet32_uintptr target_esp = (duet32_uintptr)ctx->Esp;
        const duet32_uintptr write_lo = target_esp - 16u;
        const duet32_uintptr write_hi = target_esp;
        const duet32_uintptr slot0_lo = (duet32_uintptr)&snap_buf[0];
        const duet32_uintptr slot0_hi = (duet32_uintptr)&snap_buf[10];
        volatile duet32_u32* snap = &snap_buf[0];
        if (slot0_lo < write_hi && write_lo < slot0_hi)
            snap = &snap_buf[16];

        snap[0] = ctx->Eax;
        snap[1] = ctx->Ecx;
        snap[2] = ctx->Edx;
        snap[3] = ctx->Ebx;
        snap[4] = ctx->Ebp;
        snap[5] = ctx->Edi;
        snap[6] = ctx->Esi;
        snap[7] = ctx->Eip;
        snap[8] = ctx->EFlags & ~0x100u;
        snap[9] = ctx->Esp;

        __asm__ volatile("movl 36(%%esi), %%edi\n\t"
                         "movl 28(%%esi), %%eax\n\t"
                         "movl %%eax, -4(%%edi)\n\t"
                         "movl 32(%%esi), %%eax\n\t"
                         "movl %%eax, -8(%%edi)\n\t"
                         "movl 24(%%esi), %%eax\n\t"
                         "movl %%eax, -12(%%edi)\n\t"
                         "movl 20(%%esi), %%eax\n\t"
                         "movl %%eax, -16(%%edi)\n\t"
                         "movl 0(%%esi), %%eax\n\t"
                         "movl 4(%%esi), %%ecx\n\t"
                         "movl 8(%%esi), %%edx\n\t"
                         "movl 12(%%esi), %%ebx\n\t"
                         "movl 16(%%esi), %%ebp\n\t"
                         "leal -16(%%edi), %%esp\n\t"
                         "popl %%edi\n\t"
                         "popl %%esi\n\t"
                         "popfl\n\t"
                         "ret"
                         :
                         : "S"((duet32_uintptr)snap)
                         : "memory");
        __builtin_unreachable();
    }

    /*
 * Invoke an SEH3/SEH4 filter or handler funclet with EBP = establisher_ebp,
 * preserving callee-saved registers.
 */
    static inline int duet_seh32_call_with_ebp(duet32_uintptr fn, duet32_uintptr establisher_ebp)
    {
        duet32_u32 rv = fn;
        duet32_u32 tmp_ebp = establisher_ebp;
        __asm__ volatile("pushl %%ebx\n\t"
                         "pushl %%esi\n\t"
                         "pushl %%edi\n\t"
                         "pushl %%ebp\n\t"
                         "movl %[new_ebp], %%ebp\n\t"
                         "call *%[target]\n\t"
                         "popl %%ebp\n\t"
                         "popl %%edi\n\t"
                         "popl %%esi\n\t"
                         "popl %%ebx"
                         : [target] "+a"(rv), [new_ebp] "+c"(tmp_ebp)
                         :
                         : "edx", "cc", "memory");
        return (int)rv;
    }

    static inline void duet_seh32_call_handler_with_ebp(duet32_uintptr fn, duet32_uintptr establisher_ebp)
    {
        (void)duet_seh32_call_with_ebp(fn, establisher_ebp);
    }

    static inline void duet_seh32_call_cookie_check_fn(void* check_fn, duet32_u32 cookie_val)
    {
        if (!check_fn)
            return;
        typedef void(DUET32_FASTCALL * cookie_fn_t)(duet32_u32);
        ((cookie_fn_t)(duet32_uintptr)check_fn)(cookie_val);
    }

#else /* !DUET32_TARGET_I386 (host tests / non-i386) */

typedef int (*DUET32_HOST_FILTER_FN)(duet32_uintptr establisher_ebp);
typedef void (*DUET32_HOST_HANDLER_FN)(duet32_uintptr establisher_ebp);
typedef void (*DUET32_HOST_COOKIE_CHECK_FN)(duet32_u32 cookie_val);

typedef struct _DUET32_HOST_SEH_ENV
{
    DUET32_SEH_REGISTRATION* head;
    DUET32_EXCEPTION_POINTERS* current_exc_ptrs;
    int fastfail_called;
    duet32_u32 fastfail_code;
    void (*on_fastfail)(duet32_u32 code);
    int terminate_called;
    duet32_u32 terminate_code;
    void (*on_terminate)(duet32_u32 code);
    int restore_called;
    DUET32_CONTEXT last_restored_context;
    void (*on_restore)(const DUET32_CONTEXT* ctx);
} DUET32_HOST_SEH_ENV;

static inline DUET32_HOST_SEH_ENV* duet_seh32_host_env(void)
{
    static DUET32_HOST_SEH_ENV g_env;
    return &g_env;
}

static inline void duet_seh32_host_reset(void)
{
    DUET32_HOST_SEH_ENV* env = duet_seh32_host_env();
    duet_seh32_zero(env, sizeof(*env));
    env->head = (DUET32_SEH_REGISTRATION*)(duet32_uintptr)0xFFFFFFFFu;
}

static inline DUET32_EXCEPTION_POINTERS* duet_seh32_host_exc_ptrs(void)
{
    return duet_seh32_host_env()->current_exc_ptrs;
}

static inline DUET32_SEH_REGISTRATION* duet_seh32_get_chain_head(void)
{
    return duet_seh32_host_env()->head;
}

static inline void duet_seh32_set_chain_head(DUET32_SEH_REGISTRATION* head)
{
    duet_seh32_host_env()->head = head;
}

static inline void duet_seh32_fastfail(duet32_u32 code)
{
    DUET32_HOST_SEH_ENV* env = duet_seh32_host_env();
    env->fastfail_called += 1;
    env->fastfail_code = code;
    if (env->on_fastfail)
        env->on_fastfail(code);
}

static inline void duet_seh32_terminate(duet32_u32 code)
{
    DUET32_HOST_SEH_ENV* env = duet_seh32_host_env();
    env->terminate_called += 1;
    env->terminate_code = code;
    if (env->on_terminate)
        env->on_terminate(code);
}

static inline void duet_seh32_capture_context_inline(DUET32_CONTEXT* ctx)
{
    if (!ctx)
        return;
    duet_seh32_zero(ctx, sizeof(*ctx));
    ctx->ContextFlags = DUET32_CONTEXT_I386_DEFAULT;
    ctx->SegCs = 0x3Bu;
    ctx->SegSs = 0x43u;
    ctx->SegDs = 0x43u;
    ctx->SegEs = 0x43u;
    ctx->SegFs = 0x43u;
    ctx->SegGs = 0x43u;
    duet_seh32_seed_fp_control(ctx);
}

static inline void duet_seh32_restore_context(const DUET32_CONTEXT* ctx)
{
    DUET32_HOST_SEH_ENV* env = duet_seh32_host_env();
    env->restore_called += 1;
    if (ctx)
        duet_seh32_copy(&env->last_restored_context, ctx, sizeof(*ctx));
    if (env->on_restore)
        env->on_restore(ctx);
}

static inline int duet_seh32_call_with_ebp(duet32_uintptr fn, duet32_uintptr establisher_ebp)
{
    DUET32_HOST_FILTER_FN cb = (DUET32_HOST_FILTER_FN)fn;
    return cb ? cb(establisher_ebp) : 0;
}

static inline void duet_seh32_call_handler_with_ebp(duet32_uintptr fn, duet32_uintptr establisher_ebp)
{
    DUET32_HOST_HANDLER_FN cb = (DUET32_HOST_HANDLER_FN)fn;
    if (cb)
        cb(establisher_ebp);
}

static inline void duet_seh32_call_cookie_check_fn(void* check_fn, duet32_u32 cookie_val)
{
    if (!check_fn)
        return;
    DUET32_HOST_COOKIE_CHECK_FN cb = (DUET32_HOST_COOKIE_CHECK_FN)(duet32_uintptr)check_fn;
    cb(cookie_val);
}

#endif /* DUET32_TARGET_I386 */

    /* ------------------------------------------------------------------
 * Establisher EBP & ExceptionPointers slot helpers
 * ------------------------------------------------------------------ */

    static inline duet32_uintptr duet_seh32_establisher_ebp(const DUET32_EH3_REGISTRATION* reg)
    {
        return (duet32_uintptr)((const duet32_u8*)reg + DUET32_OFFSETOF(DUET32_EH3_REGISTRATION, Ebp));
    }

    static inline duet32_uintptr duet_seh32_establisher_ebp4(const DUET32_EH4_REGISTRATION* reg)
    {
        return (duet32_uintptr)((const duet32_u8*)reg + DUET32_OFFSETOF(DUET32_EH4_REGISTRATION, Ebp));
    }

    static inline duet32_uintptr duet_seh32_set_exc_ptrs_slot(duet32_uintptr establisher_ebp,
                                                              DUET32_EXCEPTION_POINTERS* exc_ptrs)
    {
#if DUET32_TARGET_I386
        duet32_uintptr* slot = (duet32_uintptr*)(establisher_ebp - 0x14u);
        duet32_uintptr prev = *slot;
        *slot = (duet32_uintptr)exc_ptrs;
        return prev;
#else
    (void)establisher_ebp;
    DUET32_HOST_SEH_ENV* env = duet_seh32_host_env();
    DUET32_EXCEPTION_POINTERS* prev = env->current_exc_ptrs;
    env->current_exc_ptrs = exc_ptrs;
    return (duet32_uintptr)prev;
#endif
    }

    static inline void duet_seh32_restore_exc_ptrs_slot(duet32_uintptr establisher_ebp, duet32_uintptr prev)
    {
#if DUET32_TARGET_I386
        duet32_uintptr* slot = (duet32_uintptr*)(establisher_ebp - 0x14u);
        *slot = prev;
#else
    (void)establisher_ebp;
    duet_seh32_host_env()->current_exc_ptrs = (DUET32_EXCEPTION_POINTERS*)prev;
#endif
    }

    /* ------------------------------------------------------------------
 * Bounded fs:[0] chain dispatcher & RtlUnwind engine
 * ------------------------------------------------------------------ */

    /* Was `node` one of the last DUET32_SEH_LOOP_WINDOW nodes? Records it. */
    static inline int duet_seh32_chain_loops(duet32_uintptr* window, duet32_u32 step, const void* node)
    {
        const duet32_u32 known = step < DUET32_SEH_LOOP_WINDOW ? step : DUET32_SEH_LOOP_WINDOW;
        for (duet32_u32 i = 0u; i < known; ++i)
        {
            if (window[i] == (duet32_uintptr)node)
                return 1;
        }
        window[step % DUET32_SEH_LOOP_WINDOW] = (duet32_uintptr)node;
        return 0;
    }

    static inline int duet_seh32_walk_handlers(DUET32_SEH_REGISTRATION* cur, DUET32_EXCEPTION_RECORD* rec,
                                               DUET32_CONTEXT* ctx)
    {
        duet32_uintptr window[DUET32_SEH_LOOP_WINDOW];

        for (duet32_u32 step = 0u; step < DUET32_SEH_MAX_FRAMES && !duet_seh32_is_end_frame(cur); ++step)
        {
            if (duet_seh32_chain_loops(window, step, cur))
                return DUET32_DISPATCH_UNHANDLED;

            if (!cur->Handler)
                return DUET32_DISPATCH_UNHANDLED;

            void* disp_ctx = (void*)0;
            int disp = cur->Handler(rec, cur, ctx, &disp_ctx);
            if (disp == DUET32_DISPOSITION_CONTINUE_EXECUTION)
            {
                if ((rec->ExceptionFlags & DUET32_EXCEPTION_NONCONTINUABLE) != 0u)
                    return DUET32_DISPATCH_UNHANDLED;
                return DUET32_DISPATCH_CONTINUE_EXECUTION;
            }
            if (disp == DUET32_DISPOSITION_CONTINUE_SEARCH)
            {
                cur = cur->Next;
                continue;
            }
            if (disp == DUET32_DISPOSITION_NESTED_EXCEPTION)
            {
                if (disp_ctx != (void*)0)
                    cur = ((DUET32_SEH_REGISTRATION*)disp_ctx)->Next;
                else
                    cur = cur->Next;
                continue;
            }
            return DUET32_DISPATCH_UNHANDLED;
        }

        return DUET32_DISPATCH_UNHANDLED;
    }

    static inline int duet_seh32_dispatch_guard(DUET32_EXCEPTION_RECORD* rec, void* frame, DUET32_CONTEXT* ctx,
                                                void* disp)
    {
        (void)rec;
        (void)frame;
        (void)ctx;
        (void)disp;
        return DUET32_DISPOSITION_CONTINUE_SEARCH;
    }

    static inline int duet_seh32_dispatch(DUET32_EXCEPTION_RECORD* rec, DUET32_CONTEXT* ctx)
    {
        if (!rec || !ctx)
            return DUET32_DISPATCH_UNHANDLED;

        /* Windows calls handlers with a node of the dispatcher's own at fs:[0],
         * and the C++ runtime linked into /MT programs relies on it: after
         * RtlUnwind it links that node back in and drops it on the way out
         * (_UnwindNestedFrames, _JumpToContinuation). Without the node it
         * takes the catching function's own node for it and ties that node
         * into a loop. */
        DUET32_SEH_REGISTRATION guard;
        guard.Next = duet_seh32_get_chain_head();
        guard.Handler = &duet_seh32_dispatch_guard;
        duet_seh32_set_chain_head(&guard);

        const int result = duet_seh32_walk_handlers(guard.Next, rec, ctx);

        /* A handler that unwound has already taken the node off. */
        if (duet_seh32_get_chain_head() == &guard)
            duet_seh32_set_chain_head(guard.Next);
        return result;
    }

    static inline void duet_seh32_unwind(void* target_frame, void* target_ip, DUET32_EXCEPTION_RECORD* rec,
                                         duet32_u32 return_value, DUET32_CONTEXT* caller_ctx)
    {
        DUET32_EXCEPTION_RECORD local_rec;
        if (!rec)
        {
            duet_seh32_zero(&local_rec, sizeof(local_rec));
            local_rec.ExceptionCode = DUET32_STATUS_UNWIND;
            local_rec.ExceptionFlags = DUET32_EXCEPTION_UNWINDING;
            local_rec.ExceptionAddress = (duet32_u32)(duet32_uintptr)target_ip;
            rec = &local_rec;
        }
        else
        {
            rec->ExceptionFlags |= DUET32_EXCEPTION_UNWINDING;
        }

        if (!target_frame)
            rec->ExceptionFlags |= DUET32_EXCEPTION_EXIT_UNWIND;

        DUET32_CONTEXT local_ctx;
        DUET32_CONTEXT* ctx = caller_ctx;
        if (!ctx)
        {
            duet_seh32_capture_context_inline(&local_ctx);
            ctx = &local_ctx;
        }

        DUET32_SEH_REGISTRATION* cur = duet_seh32_get_chain_head();
        duet32_uintptr window[DUET32_SEH_LOOP_WINDOW];

        for (duet32_u32 step = 0u;
             step < DUET32_SEH_MAX_FRAMES && !duet_seh32_is_end_frame(cur) && (void*)cur != target_frame; ++step)
        {
            if (duet_seh32_chain_loops(window, step, cur))
                break;

            DUET32_SEH_REGISTRATION* next = cur->Next;
            duet_seh32_set_chain_head(next);

            if (!cur->Handler)
                break;

            void* disp_ctx = (void*)0;
            int disp = cur->Handler(rec, cur, ctx, &disp_ctx);
            if (disp == DUET32_DISPOSITION_COLLIDED_UNWIND && disp_ctx != (void*)0)
                cur = (DUET32_SEH_REGISTRATION*)disp_ctx;
            else
                cur = next;
        }

        ctx->Eax = return_value;
        if (target_ip != (void*)0)
        {
            ctx->Eip = (duet32_u32)(duet32_uintptr)target_ip;
            duet_seh32_restore_context(ctx);
        }
    }

    /* ------------------------------------------------------------------
 * SEH3: _local_unwind2 + _except_handler3
 * ------------------------------------------------------------------ */

    static inline void duet_seh32_local_unwind2(DUET32_EH3_REGISTRATION* reg, duet32_i32 stop_level,
                                                duet32_uintptr establisher_ebp)
    {
        if (!reg || !reg->ScopeTable)
            return;

        const DUET32_EH3_SCOPETABLE_RECORD* scope = reg->ScopeTable;
        duet32_u32 guard = 0u;

        while (reg->TryLevel >= 0 && reg->TryLevel != stop_level && guard < DUET32_SEH_MAX_SCOPES)
        {
            ++guard;
            const duet32_i32 cur = reg->TryLevel;
            const duet32_i32 next = scope[cur].EnclosingLevel;
            const duet32_uintptr filter_fn = scope[cur].FilterFunc;
            const duet32_uintptr handler_fn = scope[cur].HandlerFunc;

            /* Update TryLevel BEFORE invoking the termination handler so a nested
         * exception inside __finally does not re-enter the same block. */
            reg->TryLevel = next;
            if (filter_fn == (duet32_uintptr)0 && handler_fn != (duet32_uintptr)0)
                duet_seh32_call_handler_with_ebp(handler_fn, establisher_ebp);
        }
    }

    static inline int duet_seh32_except_handler3_ex(DUET32_EXCEPTION_RECORD* rec, void* frame, DUET32_CONTEXT* ctx,
                                                    void* disp, duet32_uintptr establisher_ebp)
    {
        (void)disp;
        if (!rec || !frame || !ctx)
            return DUET32_DISPOSITION_CONTINUE_SEARCH;

        DUET32_EH3_REGISTRATION* reg = (DUET32_EH3_REGISTRATION*)frame;
        if (!reg->ScopeTable)
            return DUET32_DISPOSITION_CONTINUE_SEARCH;

        if ((rec->ExceptionFlags & DUET32_EXCEPTION_UNWIND_MASK) != 0u)
        {
            duet_seh32_local_unwind2(reg, DUET32_EH3_TRYLEVEL_NONE, establisher_ebp);
            return DUET32_DISPOSITION_CONTINUE_SEARCH;
        }

        const DUET32_EH3_SCOPETABLE_RECORD* scope = reg->ScopeTable;
        DUET32_EXCEPTION_POINTERS exc_ptrs;
        exc_ptrs.ExceptionRecord = rec;
        exc_ptrs.ContextRecord = ctx;

        duet32_i32 level = reg->TryLevel;
        duet32_u32 guard = 0u;
        while (level >= 0 && guard < DUET32_SEH_MAX_SCOPES)
        {
            ++guard;
            const duet32_uintptr filter_fn = scope[level].FilterFunc;
            const duet32_uintptr handler_fn = scope[level].HandlerFunc;
            const duet32_i32 enclosing = scope[level].EnclosingLevel;

            if (filter_fn != (duet32_uintptr)0)
            {
                const duet32_uintptr prev_slot = duet_seh32_set_exc_ptrs_slot(establisher_ebp, &exc_ptrs);
                const int filt = duet_seh32_call_with_ebp(filter_fn, establisher_ebp);
                duet_seh32_restore_exc_ptrs_slot(establisher_ebp, prev_slot);

                if (filt < 0)
                    return DUET32_DISPOSITION_CONTINUE_EXECUTION;

                if (filt > 0)
                {
                    const duet32_u32 saved_flags = rec->ExceptionFlags;
                    duet_seh32_unwind(frame, (void*)0, rec, rec->ExceptionCode, ctx);
                    rec->ExceptionFlags = saved_flags;

                    duet_seh32_local_unwind2(reg, level, establisher_ebp);
                    reg->TryLevel = enclosing;

                    if (handler_fn != (duet32_uintptr)0)
                        duet_seh32_call_handler_with_ebp(handler_fn, establisher_ebp);

                    /* Real MSVC __except blocks never return; returning 0 stops the
                 * search cleanly for callback-based host unit tests. */
                    return DUET32_DISPOSITION_CONTINUE_EXECUTION;
                }
            }
            level = enclosing;
        }

        return DUET32_DISPOSITION_CONTINUE_SEARCH;
    }

    static inline int duet_seh32_except_handler3(DUET32_EXCEPTION_RECORD* rec, void* frame, DUET32_CONTEXT* ctx,
                                                 void* disp)
    {
        if (!frame)
            return DUET32_DISPOSITION_CONTINUE_SEARCH;
        const DUET32_EH3_REGISTRATION* reg = (const DUET32_EH3_REGISTRATION*)frame;
        return duet_seh32_except_handler3_ex(rec, frame, ctx, disp, duet_seh32_establisher_ebp(reg));
    }

    /* ------------------------------------------------------------------
 * SEH4: cookie validation + _local_unwind4 + _except_handler4_common
 * ------------------------------------------------------------------ */

    static inline int duet_seh32_eh4_validate_one_cookie(const duet32_u32* cookie_ptr, void* check_fn,
                                                         duet32_i32 cookie_offset, duet32_i32 xor_offset,
                                                         duet32_uintptr establisher_ebp)
    {
        if (cookie_offset == DUET32_EH4_NO_COOKIE)
            return 1;
        if (!cookie_ptr)
        {
            duet_seh32_fastfail(DUET32_STATUS_STACK_BUFFER_OVERRUN);
            return 0;
        }

        const duet32_u8* base = (const duet32_u8*)establisher_ebp;
        const duet32_u32 stored = duet_seh32_read_u32_unaligned(base + (duet32_intptr)cookie_offset);
        const duet32_u32 xor_val = (duet32_u32)((duet32_uintptr)(base + (duet32_intptr)xor_offset));
        const duet32_u32 recovered = stored ^ xor_val;

        duet_seh32_call_cookie_check_fn(check_fn, recovered);
        if (recovered != *cookie_ptr)
        {
            duet_seh32_fastfail(DUET32_STATUS_STACK_BUFFER_OVERRUN);
            return 0;
        }
        return 1;
    }

    static inline int duet_seh32_eh4_validate_cookies(const duet32_u32* cookie_ptr, void* check_fn,
                                                      const DUET32_EH4_SCOPETABLE_HEADER* hdr,
                                                      duet32_uintptr establisher_ebp)
    {
        if (!cookie_ptr || !hdr)
        {
            duet_seh32_fastfail(DUET32_STATUS_STACK_BUFFER_OVERRUN);
            return 0;
        }
        if (!duet_seh32_eh4_validate_one_cookie(cookie_ptr, check_fn, hdr->GSCookieOffset, hdr->GSCookieXOROffset,
                                                establisher_ebp))
            return 0;
        if (!duet_seh32_eh4_validate_one_cookie(cookie_ptr, check_fn, hdr->EHCookieOffset, hdr->EHCookieXOROffset,
                                                establisher_ebp))
            return 0;
        return 1;
    }

    static inline const DUET32_EH4_SCOPETABLE_HEADER* duet_seh32_eh4_decode_table(const duet32_u32* cookie_ptr,
                                                                                  const DUET32_EH4_REGISTRATION* reg)
    {
        if (!cookie_ptr || !reg || reg->EncodedScopeTable == (duet32_uintptr)0)
            return (const DUET32_EH4_SCOPETABLE_HEADER*)0;
        const duet32_uintptr decoded = reg->EncodedScopeTable ^ (duet32_uintptr)(*cookie_ptr);
        return (const DUET32_EH4_SCOPETABLE_HEADER*)decoded;
    }

    static inline void duet_seh32_local_unwind4(const duet32_u32* cookie_ptr, void* check_fn,
                                                DUET32_EH4_REGISTRATION* reg, duet32_i32 stop_level,
                                                duet32_uintptr establisher_ebp)
    {
        const DUET32_EH4_SCOPETABLE_HEADER* hdr = duet_seh32_eh4_decode_table(cookie_ptr, reg);
        if (!hdr)
        {
            duet_seh32_fastfail(DUET32_STATUS_STACK_BUFFER_OVERRUN);
            return;
        }
        if (!duet_seh32_eh4_validate_cookies(cookie_ptr, check_fn, hdr, establisher_ebp))
            return;

        const DUET32_EH4_SCOPETABLE_RECORD* records =
            (const DUET32_EH4_SCOPETABLE_RECORD*)((const duet32_u8*)hdr + sizeof(DUET32_EH4_SCOPETABLE_HEADER));
        duet32_u32 guard = 0u;

        while (reg->TryLevel >= 0 && reg->TryLevel != stop_level && guard < DUET32_SEH_MAX_SCOPES)
        {
            ++guard;
            const duet32_i32 cur = reg->TryLevel;
            const duet32_i32 next = records[cur].EnclosingLevel;
            const duet32_uintptr filter_fn = records[cur].FilterFunc;
            const duet32_uintptr handler_fn = records[cur].HandlerFunc;

            reg->TryLevel = next;
            if (filter_fn == (duet32_uintptr)0 && handler_fn != (duet32_uintptr)0)
                duet_seh32_call_handler_with_ebp(handler_fn, establisher_ebp);
        }

        (void)duet_seh32_eh4_validate_cookies(cookie_ptr, check_fn, hdr, establisher_ebp);
    }

    static inline int duet_seh32_except_handler4_common_ex(duet32_u32* cookie_ptr, void* check_fn,
                                                           DUET32_EXCEPTION_RECORD* rec, void* frame,
                                                           DUET32_CONTEXT* ctx, void* disp,
                                                           duet32_uintptr establisher_ebp)
    {
        (void)disp;
        if (!rec || !frame || !ctx)
            return DUET32_DISPOSITION_CONTINUE_SEARCH;

        DUET32_EH4_REGISTRATION* reg = (DUET32_EH4_REGISTRATION*)frame;
        const DUET32_EH4_SCOPETABLE_HEADER* hdr = duet_seh32_eh4_decode_table(cookie_ptr, reg);
        if (!hdr)
        {
            duet_seh32_fastfail(DUET32_STATUS_STACK_BUFFER_OVERRUN);
            return DUET32_DISPOSITION_CONTINUE_SEARCH;
        }
        if (!duet_seh32_eh4_validate_cookies(cookie_ptr, check_fn, hdr, establisher_ebp))
            return DUET32_DISPOSITION_CONTINUE_SEARCH;

        if ((rec->ExceptionFlags & DUET32_EXCEPTION_UNWIND_MASK) != 0u)
        {
            duet_seh32_local_unwind4(cookie_ptr, check_fn, reg, DUET32_EH4_TRYLEVEL_NONE, establisher_ebp);
            return DUET32_DISPOSITION_CONTINUE_SEARCH;
        }

        const DUET32_EH4_SCOPETABLE_RECORD* records =
            (const DUET32_EH4_SCOPETABLE_RECORD*)((const duet32_u8*)hdr + sizeof(DUET32_EH4_SCOPETABLE_HEADER));

        DUET32_EXCEPTION_POINTERS exc_ptrs;
        exc_ptrs.ExceptionRecord = rec;
        exc_ptrs.ContextRecord = ctx;

        duet32_i32 level = reg->TryLevel;
        duet32_u32 guard = 0u;
        while (level >= 0 && guard < DUET32_SEH_MAX_SCOPES)
        {
            ++guard;
            const duet32_uintptr filter_fn = records[level].FilterFunc;
            const duet32_uintptr handler_fn = records[level].HandlerFunc;
            const duet32_i32 enclosing = records[level].EnclosingLevel;

            if (filter_fn != (duet32_uintptr)0)
            {
                const duet32_uintptr prev_slot = duet_seh32_set_exc_ptrs_slot(establisher_ebp, &exc_ptrs);
                const int filt = duet_seh32_call_with_ebp(filter_fn, establisher_ebp);
                duet_seh32_restore_exc_ptrs_slot(establisher_ebp, prev_slot);

                if (filt < 0)
                {
                    if (!duet_seh32_eh4_validate_cookies(cookie_ptr, check_fn, hdr, establisher_ebp))
                        return DUET32_DISPOSITION_CONTINUE_SEARCH;
                    return DUET32_DISPOSITION_CONTINUE_EXECUTION;
                }

                if (filt > 0)
                {
                    const duet32_u32 saved_flags = rec->ExceptionFlags;
                    duet_seh32_unwind(frame, (void*)0, rec, rec->ExceptionCode, ctx);
                    rec->ExceptionFlags = saved_flags;

                    duet_seh32_local_unwind4(cookie_ptr, check_fn, reg, level, establisher_ebp);
                    reg->TryLevel = enclosing;

                    if (!duet_seh32_eh4_validate_cookies(cookie_ptr, check_fn, hdr, establisher_ebp))
                        return DUET32_DISPOSITION_CONTINUE_SEARCH;

                    if (handler_fn != (duet32_uintptr)0)
                        duet_seh32_call_handler_with_ebp(handler_fn, establisher_ebp);

                    return DUET32_DISPOSITION_CONTINUE_EXECUTION;
                }
            }
            level = enclosing;
        }

        (void)duet_seh32_eh4_validate_cookies(cookie_ptr, check_fn, hdr, establisher_ebp);
        return DUET32_DISPOSITION_CONTINUE_SEARCH;
    }

    static inline int duet_seh32_except_handler4_common(duet32_u32* cookie_ptr, void* check_fn,
                                                        DUET32_EXCEPTION_RECORD* rec, void* frame, DUET32_CONTEXT* ctx,
                                                        void* disp)
    {
        if (!frame)
            return DUET32_DISPOSITION_CONTINUE_SEARCH;
        const DUET32_EH4_REGISTRATION* reg = (const DUET32_EH4_REGISTRATION*)frame;
        return duet_seh32_except_handler4_common_ex(cookie_ptr, check_fn, rec, frame, ctx, disp,
                                                    duet_seh32_establisher_ebp4(reg));
    }

#ifdef __cplusplus
}
#endif

#endif /* DUETOS_COMMON_DUET_SEH32_H */
