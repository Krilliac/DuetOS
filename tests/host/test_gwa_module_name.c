/* GetModuleFileNameA/W on x64 (userland/libs/kernel32/kernel32_env.c) must
 * name the module it was given, and refuse one that is not loaded. It returned
 * the path of the EXE for every handle. */
#include "w2a_c_check.h"

#include <sys/mman.h>

static unsigned char g_dll[0x2000];
static unsigned char g_exe[0x2000];
static const char* g_present = "";

#define DUETOS_K32_ENV_HOST_TEST 1
static unsigned long long k32_env_module_base_by_va(unsigned long long va)
{
    const unsigned long long d = (unsigned long long)g_dll;
    return va >= d && va < d + sizeof(g_dll) ? d : 0;
}
#define __declspec(x)
#define __stdcall
#define asm __asm__
#include "../../userland/libs/kernel32/kernel32_env.c"
#undef asm
#undef __stdcall
#undef __declspec

void SetLastError(DWORD err)
{
    g_w2a_last_error = err;
}
HANDLE GetModuleHandleW(const wchar_t16* name)
{
    (void)name;
    return (HANDLE)g_exe;
}
DWORD GetLastError(void)
{
    return g_w2a_last_error;
}
DWORD GetFileAttributesA(const char* path)
{
    if (strcmp(path, g_present) == 0)
        return 0x20u;
    g_w2a_last_error = 2u; /* ERROR_FILE_NOT_FOUND */
    return 0xFFFFFFFFu;
}

/* The same lookup in the 32-bit kernel32. */
#define DUET32_PROCENV_VA 0x65000000ul
static HANDLE GetModuleHandleA(const char* name)
{
    (void)name;
    return (HANDLE)g_exe;
}
static int duet_syscall1(unsigned nr, unsigned a1)
{
    return nr == 207u && a1 == (unsigned)(unsigned long)g_dll ? (int)a1 : 0;
}
#include "gwa_module_path32.inc"

static void put32(unsigned char* p, unsigned int v)
{
    memcpy(p, &v, 4);
}

/* A PE32+ image with one section and an export directory that names itself. */
static void build_dll(const char* name)
{
    memset(g_dll, 0, sizeof(g_dll));
    g_dll[0] = 'M';
    g_dll[1] = 'Z';
    put32(g_dll + 0x3C, 0x80);
    memcpy(g_dll + 0x80, "PE\0\0", 4);
    g_dll[0x86] = 1;    /* sections */
    g_dll[0x94] = 0xF0; /* SizeOfOptionalHeader */
    unsigned char* opt = g_dll + 0x98;
    opt[0] = 0x0B;
    opt[1] = 0x02;
    put32(opt + 56, 0x2000);
    put32(opt + 60, 0x400);
    put32(opt + 108, 16);
    put32(opt + 112, 0x1000);
    put32(opt + 116, 0x80);
    unsigned char* sec = opt + 0xF0;
    put32(sec + 8, 0x1000);
    put32(sec + 12, 0x1000);
    put32(sec + 16, 0x1000);
    put32(sec + 20, 0x400);
    put32(g_dll + 0x1000 + 12, 0x1040);
    strcpy((char*)g_dll + 0x1040, name);
}

int main(void)
{
    char* page =
        (char*)mmap((void*)0x65000000, 0x1000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (page != (char*)0x65000000)
        return 1;
    strcpy(page + 0x40, "C:\\game\\play.exe");
    char out[64];
    wchar_t16 w[64];
    build_dll("engine.dll");

    W2A_EXPECT(GetModuleFileNameA((HANDLE)0, out, 64) == 16 && strcmp(out, "C:\\game\\play.exe") == 0);
    W2A_EXPECT(GetModuleFileNameA((HANDLE)g_exe, out, 64) == 16);

    /* One of ours: not beside the EXE. */
    W2A_EXPECT(GetModuleFileNameA((HANDLE)g_dll, out, 64) == 13 && strcmp(out, "X:\\engine.dll") == 0);
    /* The probe beside the EXE failed, the call did not. */
    g_w2a_last_error = 77u;
    W2A_EXPECT(GetModuleFileNameA((HANDLE)g_dll, out, 64) == 13 && g_w2a_last_error == 77u);
    W2A_EXPECT(k32_module_path((HANDLE)g_dll, out, 64) == 13 && strcmp(out, "X:\\engine.dll") == 0);
    W2A_EXPECT(g_w2a_last_error == 77u);
    /* Beside the EXE. */
    g_present = "C:\\game\\engine.dll";
    W2A_EXPECT(GetModuleFileNameA((HANDLE)g_dll, out, 64) == 18 && strcmp(out, g_present) == 0);
    W2A_EXPECT(GetModuleFileNameW((HANDLE)g_dll, w, 64) == 18 && w[8] == 'e' && w[17] == 'l' && w[18] == 0);
    /* Loaded from a subdirectory, then unloaded. */
    kernel32_note_module_path((unsigned long long)g_dll, "Mono/bin/engine.dll");
    W2A_EXPECT(GetModuleFileNameA((HANDLE)g_dll, out, 64) == 27 && strcmp(out, "C:\\game\\Mono\\bin\\engine.dll") == 0);
    kernel32_note_module_path((unsigned long long)g_dll, (const char*)0);
    W2A_EXPECT(GetModuleFileNameA((HANDLE)g_dll, out, 64) == 18);

    /* Truncation: nSize, terminated, ERROR_INSUFFICIENT_BUFFER. */
    g_w2a_last_error = 0;
    W2A_EXPECT(GetModuleFileNameA((HANDLE)g_dll, out, 8) == 8 && strcmp(out, "C:\\game") == 0);
    W2A_EXPECT(g_w2a_last_error == 122u);
    W2A_EXPECT(GetModuleFileNameA((HANDLE)g_dll, out, 18) == 18 && GetModuleFileNameA((HANDLE)g_dll, out, 19) == 18);

    /* Not a module, not its base, and a module without a name. */
    W2A_EXPECT(GetModuleFileNameA((HANDLE)0x1234, out, 64) == 0 && g_w2a_last_error == 126u);
    g_w2a_last_error = 0;
    W2A_EXPECT(GetModuleFileNameW((HANDLE)(g_dll + 0x1000), w, 64) == 0 && g_w2a_last_error == 126u);
    build_dll("..\\x.dll");
    W2A_EXPECT(GetModuleFileNameA((HANDLE)g_dll, out, 64) == 0);
    return w2a_finish("gwa_module_name");
}
