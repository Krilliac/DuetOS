/* Companion TU isolating kernel32_32_sync.c for test_pe32_process_exit_dlls: its
 * exports become file-static, its `int $0x80` calls stay as shipped. */
#define __declspec(x) static
#define __stdcall
#define __cdecl
#include "../../userland/libs/kernel32_32/kernel32_32_sync.c"
#undef __cdecl
#undef __stdcall
#undef __declspec

void pe32_exit_thread(unsigned int code)
{
    ExitThread(code);
}
