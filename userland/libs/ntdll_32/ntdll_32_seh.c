/*
 * userland/libs/ntdll_32/ntdll_32_seh.c
 *
 * Freestanding DuetOS ntdll.dll (i386 / PE32) exception dispatcher,
 * context capture/continue, and RtlUnwind implementation.
 */

#include "../common/duet_seh32.h"

typedef int NTSTATUS;
typedef unsigned char BOOLEAN;
typedef void* HANDLE;

#define STATUS_SUCCESS ((NTSTATUS)0x00000000)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)

void __cdecl ntdll32_seed_context(DUET32_CONTEXT* ctx);
void __cdecl ntdll32_ki_user_exception_dispatcher(DUET32_EXCEPTION_RECORD* rec, DUET32_CONTEXT* ctx);
void __cdecl ntdll32_rtl_raise_exception_helper(DUET32_EXCEPTION_RECORD* rec, DUET32_CONTEXT* ctx);
void __cdecl ntdll32_rtl_unwind_helper(void* target_frame, void* target_ip, DUET32_EXCEPTION_RECORD* rec,
                                       void* return_value, DUET32_CONTEXT* ctx);
__declspec(dllexport) NTSTATUS __stdcall NtContinue(DUET32_CONTEXT* ContextRecord, BOOLEAN TestAlert);
__declspec(dllexport) NTSTATUS __stdcall NtRaiseException(DUET32_EXCEPTION_RECORD* ExceptionRecord,
                                                          DUET32_CONTEXT* ContextRecord, BOOLEAN FirstChance);

__attribute__((used)) void __cdecl ntdll32_seed_context(DUET32_CONTEXT* ctx)
{
    if (!ctx)
        return;
    duet_seh32_zero(ctx, sizeof(*ctx));
    ctx->ContextFlags = DUET32_CONTEXT_I386_DEFAULT;
    duet_seh32_seed_fp_control(ctx);
}

__attribute__((used, noreturn)) void __cdecl ntdll32_ki_user_exception_dispatcher(DUET32_EXCEPTION_RECORD* rec,
                                                                                  DUET32_CONTEXT* ctx)
{
    if (!rec || !ctx)
        duet_seh32_terminate(0xC0000005u);

    if (duet_seh32_dispatch(rec, ctx) == DUET32_DISPATCH_CONTINUE_EXECUTION)
    {
        (void)NtContinue(ctx, 0);
    }

    duet_seh32_terminate(rec->ExceptionCode);
}

__attribute__((used)) void __cdecl ntdll32_rtl_raise_exception_helper(DUET32_EXCEPTION_RECORD* rec, DUET32_CONTEXT* ctx)
{
    if (!rec || !ctx)
        return;
    rec->ExceptionAddress = ctx->Eip;
    (void)NtRaiseException(rec, ctx, 1);
}

__attribute__((used)) void __cdecl ntdll32_rtl_unwind_helper(void* target_frame, void* target_ip,
                                                             DUET32_EXCEPTION_RECORD* rec, void* return_value,
                                                             DUET32_CONTEXT* ctx)
{
    duet_seh32_unwind(target_frame, target_ip, rec, (duet32_u32)(duet32_uintptr)return_value, ctx);
}

/*
 * Kernel PE32 exception delivery entry point (Win32DeliverException).
 * Stack on entry (no return address):
 *   [esp + 0] = ExceptionRecord*
 *   [esp + 4] = ContextRecord*
 */
__attribute__((naked)) __declspec(dllexport) void KiUserExceptionDispatcher(void)
{
    __asm__ volatile("movl 4(%esp), %eax\n\t"
                     "movl 0(%esp), %ecx\n\t"
                     "pushl %eax\n\t"
                     "pushl %ecx\n\t"
                     "call _ntdll32_ki_user_exception_dispatcher\n\t"
                     "addl $8, %esp\n\t"
                     "ud2");
}

__declspec(dllexport) NTSTATUS __stdcall NtContinue(DUET32_CONTEXT* ContextRecord, BOOLEAN TestAlert)
{
    (void)TestAlert;
    if (!ContextRecord)
        return STATUS_INVALID_PARAMETER;
    duet_seh32_restore_context(ContextRecord);
}

__declspec(dllexport) NTSTATUS __stdcall NtRaiseException(DUET32_EXCEPTION_RECORD* ExceptionRecord,
                                                          DUET32_CONTEXT* ContextRecord, BOOLEAN FirstChance)
{
    if (!ExceptionRecord || !ContextRecord)
        return STATUS_INVALID_PARAMETER;

    if (FirstChance != 0u)
    {
        if (duet_seh32_dispatch(ExceptionRecord, ContextRecord) == DUET32_DISPATCH_CONTINUE_EXECUTION)
            (void)NtContinue(ContextRecord, 0);
    }

    duet_seh32_terminate(ExceptionRecord->ExceptionCode);
}

__attribute__((naked)) __declspec(dllexport) void __stdcall RtlCaptureContext(DUET32_CONTEXT* ContextRecord)
{
    __asm__ volatile("pushfl\n\t"
                     "pushl %eax\n\t"
                     "pushl %ecx\n\t"
                     "pushl %edx\n\t"
                     "movl 20(%esp), %eax\n\t"
                     "testl %eax, %eax\n\t"
                     "jz 1f\n\t"
                     "pushl %eax\n\t"
                     "call _ntdll32_seed_context\n\t"
                     "addl $4, %esp\n\t"
                     "movl 20(%esp), %eax\n\t"
                     "movl %edi, 0x9C(%eax)\n\t"
                     "movl %esi, 0xA0(%eax)\n\t"
                     "movl %ebx, 0xA4(%eax)\n\t"
                     "movl 0(%esp), %ecx\n\t"
                     "movl %ecx, 0xA8(%eax)\n\t"
                     "movl 4(%esp), %ecx\n\t"
                     "movl %ecx, 0xAC(%eax)\n\t"
                     "movl 8(%esp), %ecx\n\t"
                     "movl %ecx, 0xB0(%eax)\n\t"
                     "movl %ebp, 0xB4(%eax)\n\t"
                     "movl 16(%esp), %ecx\n\t"
                     "movl %ecx, 0xB8(%eax)\n\t"
                     "movl 12(%esp), %ecx\n\t"
                     "movl %ecx, 0xC0(%eax)\n\t"
                     "leal 24(%esp), %ecx\n\t"
                     "movl %ecx, 0xC4(%eax)\n\t"
                     "xorl %ecx, %ecx\n\t"
                     "movw %gs, %cx\n\t"
                     "movl %ecx, 0x8C(%eax)\n\t"
                     "movw %fs, %cx\n\t"
                     "movl %ecx, 0x90(%eax)\n\t"
                     "movw %es, %cx\n\t"
                     "movl %ecx, 0x94(%eax)\n\t"
                     "movw %ds, %cx\n\t"
                     "movl %ecx, 0x98(%eax)\n\t"
                     "movw %cs, %cx\n\t"
                     "movl %ecx, 0xBC(%eax)\n\t"
                     "movw %ss, %cx\n\t"
                     "movl %ecx, 0xC8(%eax)\n\t"
                     "1:\n\t"
                     "popl %edx\n\t"
                     "popl %ecx\n\t"
                     "popl %eax\n\t"
                     "popfl\n\t"
                     "ret $4");
}

__attribute__((naked)) __declspec(dllexport) void __stdcall RtlRaiseException(DUET32_EXCEPTION_RECORD* ExceptionRecord)
{
    __asm__ volatile(
        DUET32_NAKED_CAPTURE_TO_STACK_ASM("_ntdll32_seed_context", 740) "movl 736(%eax), %ecx\n\t"
                                                                        "pushl %eax\n\t"
                                                                        "pushl %ecx\n\t"
                                                                        "call _ntdll32_rtl_raise_exception_helper\n\t"
                                                                        "addl $8, %esp\n\t"
                                                                        "addl $0x2CC, %esp\n\t"
                                                                        "popl %edx\n\t"
                                                                        "popl %ecx\n\t"
                                                                        "popl %eax\n\t"
                                                                        "popfl\n\t"
                                                                        "ret $4");
}

__attribute__((naked))
__declspec(dllexport) void __stdcall RtlUnwind(void* TargetFrame, void* TargetIp,
                                               DUET32_EXCEPTION_RECORD* ExceptionRecord, void* ReturnValue)
{
    __asm__ volatile(
        DUET32_NAKED_CAPTURE_TO_STACK_ASM("_ntdll32_seed_context", 752) "pushl %eax\n\t"
                                                                        "pushl 748(%eax)\n\t"
                                                                        "pushl 744(%eax)\n\t"
                                                                        "pushl 740(%eax)\n\t"
                                                                        "pushl 736(%eax)\n\t"
                                                                        "call _ntdll32_rtl_unwind_helper\n\t"
                                                                        "addl $20, %esp\n\t"
                                                                        "addl $0x2CC, %esp\n\t"
                                                                        "popl %edx\n\t"
                                                                        "popl %ecx\n\t"
                                                                        "popl %eax\n\t"
                                                                        "popfl\n\t"
                                                                        "ret $16");
}
