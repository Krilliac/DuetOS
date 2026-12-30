/* userland/libs/kernel32/kernel32_ansi.c: calls that answered TRUE from the
 * thunk table and left the caller's buffer unwritten. */
#include "w2a_c_check.h"

#define __declspec(x)
#define __stdcall
#define asm __asm__
#include "../../userland/libs/kernel32/kernel32_ansi.c"
#undef asm
#undef __stdcall
#undef __declspec

static UINT g_mode = 1u;
static unsigned char g_seen[284];
static const char* g_sem_name = 0;

void SetLastError(DWORD err)
{
    g_w2a_last_error = err;
}
BOOL GetDiskFreeSpaceExW(const wchar_t16* dir, void* avail, void* total, void* free_)
{
    (void)dir;
    *(unsigned long long*)avail = 1;
    *(unsigned long long*)total = 2;
    *(unsigned long long*)free_ = 3;
    return 1;
}
BOOL VerifyVersionInfoW(void* info, DWORD type_mask, unsigned long long cond_mask)
{
    (void)type_mask;
    (void)cond_mask;
    unsigned int size;
    memcpy(&size, info, 4);
    memcpy(g_seen, info, size);
    return 1;
}
BOOL GetComputerNameW(wchar_t16* b, DWORD* n)
{
    static const char name[] = "DUETOS";
    for (int i = 0; i < 7; ++i)
        b[i] = (wchar_t16)name[i];
    *n = 6;
    return 1;
}
char* GetEnvironmentStringsA(void)
{
    static char block[] = "A=1\0";
    return block;
}
UINT GetWindowsDirectoryA(char* out, UINT cb)
{
    if (cb < 4u)
        return 4u;
    strcpy(out, "X:\\");
    return 3u;
}
HANDLE CreateSemaphoreA(void* sec, long initial, long maximum, const char* name)
{
    (void)sec;
    (void)initial;
    (void)maximum;
    g_sem_name = name;
    return (HANDLE)7;
}
UINT GetACP(void)
{
    return 1252u;
}
UINT GetOEMCP(void)
{
    return 437u;
}
BOOL IsValidCodePage(UINT cp)
{
    return cp == 1252u || cp == 437u || cp == 65001u;
}
UINT SetErrorMode(UINT mode)
{
    const UINT old = g_mode;
    g_mode = mode;
    return old;
}
UINT GetErrorMode(void)
{
    return g_mode;
}

int main(void)
{
    unsigned long long d[3] = {0, 0, 0};
    W2A_EXPECT(GetDiskFreeSpaceExA("C:\\", &d[0], &d[1], &d[2]) && d[0] == 1 && d[1] == 2 && d[2] == 3);

    unsigned char cp[24 + 520];
    unsigned int v;
    memset(cp, 0xAB, sizeof(cp));
    W2A_EXPECT(GetCPInfoExA(65001u, 0, cp));
    memcpy(&v, cp, 4);
    W2A_EXPECT(v == 4u);
    memcpy(&v, cp + 20, 4);
    W2A_EXPECT(v == 65001u && strcmp((char*)cp + 24, "65001 (UTF-8)") == 0);
    memset(cp, 0xAB, sizeof(cp));
    W2A_EXPECT(GetCPInfoExW(0u, 0, cp));
    memcpy(&v, cp + 20, 4);
    W2A_EXPECT(v == 1252u && cp[24] == '1' && cp[25] == 0 && cp[26] == '2');
    W2A_EXPECT(!GetCPInfoExA(12345u, 0, cp) && g_w2a_last_error == 87u);
    W2A_EXPECT(!GetCPInfoExW(1252u, 1u, cp) && !GetCPInfoExA(1252u, 0, (void*)0));

    W2A_EXPECT(!SetSystemTime(cp) && g_w2a_last_error == 1314u);
    W2A_EXPECT(!SetSystemTime((void*)0) && g_w2a_last_error == 87u);

    unsigned int ver[39];
    memset(ver, 0, sizeof(ver));
    ver[0] = 156;
    ver[1] = 6;
    ((unsigned char*)ver)[148] = 3; /* wServicePackMajor */
    ((unsigned char*)ver)[154] = 1; /* wProductType */
    W2A_EXPECT(VerifyVersionInfoA(ver, 2u, 0));
    W2A_EXPECT(g_seen[4] == 6 && g_seen[276] == 3 && g_seen[282] == 1);
    ver[0] = 284; /* the size of the wide structure */
    W2A_EXPECT(!VerifyVersionInfoA(ver, 2u, 0) && g_w2a_last_error == 87u);
    W2A_EXPECT(!VerifyVersionInfoA((void*)0, 2u, 0));

    char name[16];
    DWORD n = sizeof(name);
    W2A_EXPECT(GetComputerNameA(name, &n) && n == 6 && strcmp(name, "DUETOS") == 0);
    n = 6;
    W2A_EXPECT(!GetComputerNameA(name, &n) && n == 7 && g_w2a_last_error == 111u);
    W2A_EXPECT(strcmp(GetEnvironmentStrings(), "A=1") == 0);
    W2A_EXPECT(GetSystemWindowsDirectoryA(name, 16) == 3 && strcmp(name, "X:\\") == 0);
    W2A_EXPECT(CreateSemaphoreExA(0, 0, 1, "sem", 0, 0) == (HANDLE)7 && strcmp(g_sem_name, "sem") == 0);

    DWORD old = 99;
    W2A_EXPECT(SetThreadErrorMode(0x8001u, &old) && old == 1 && GetThreadErrorMode() == 0x8001u);
    W2A_EXPECT(!SetThreadErrorMode(4u, &old) && g_w2a_last_error == 87u && GetThreadErrorMode() == 0x8001u);
    unsigned int ideal = 0xFFFFFFFFu;
    W2A_EXPECT(GetThreadIdealProcessorEx((HANDLE)0, &ideal) && ideal == 0);
    W2A_EXPECT(!CancelIoEx((HANDLE)1, 0) && g_w2a_last_error == 1168u);
    g_w2a_last_error = 0;
    W2A_EXPECT(!CancelSynchronousIo((HANDLE)1) && g_w2a_last_error == 1168u);
    return w2a_finish("gwa_kernel32_ansi");
}
