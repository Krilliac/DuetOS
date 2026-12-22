/* Companion TU isolating ntdll_32.c for test_pe32_process_exit_dlls: its
 * exports become file-static, its `int $0x80` calls stay as shipped. */
#define __declspec(x) static
#define __stdcall
#define __cdecl
#include "../../userland/libs/ntdll_32/ntdll_32.c"
#undef __cdecl
#undef __stdcall
#undef __declspec

int pe32_exit_ntdll(int zw, unsigned long handle, unsigned int code)
{
    return zw ? ZwTerminateProcess((HANDLE)handle, (NTSTATUS)code) : NtTerminateProcess((HANDLE)handle, (NTSTATUS)code);
}
