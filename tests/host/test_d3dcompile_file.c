/*
 * tests/host/test_d3dcompile_file.c
 *
 * D3DCompileFromFile reads the file CreateFile would open for the name, or
 * none: a second attempt somewhere else would compile another shader (R3-N2).
 */
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#include "w2a_c_check.h"

#define DUETOS_D3DC47_HOST_TEST 1
static int g_opens = 0;
static char g_path[600];
static long long d3dc_open_path(const char* path, int len)
{
    if (g_opens++ == 0)
        snprintf(g_path, sizeof(g_path), "%.*s", len, path);
    return -1; /* no such file */
}

#define __declspec(x)
#include "../../userland/libs/d3dcompiler_47/d3dcompiler_47.c"
#undef __declspec

int main(void)
{
    static const struct
    {
        const char *name, *path; /* "": refused before any syscall */
    } kCases[] = {
        {"C:\\s\\a.hlsl", "/disk/0/s/a.hlsl"},
        {"d:/a.hlsl", "/disk/1/a.hlsl"},
        {"a.hlsl", "/disk/0/work/a.hlsl"},
        {"..\\a.hlsl", "/disk/0/a.hlsl"},
        {"C:a.hlsl", "/disk/0/work/a.hlsl"},
        {"\\a.hlsl", "/disk/0/a.hlsl"},
        {"/etc/a.hlsl", "/disk/0/etc/a.hlsl"},
        {"\\\\?\\C:\\a.hlsl", "/disk/0/a.hlsl"},
        {"A:\\a.hlsl", ""},
        {"C:\\a*.hlsl", ""},
        {"C:\\s\\", ""},
        {" ", ""},
        {"\x80.hlsl", "/disk/0/work/\x80.hlsl"},
    };
#ifdef DUET_PROCESS_DIRECTORY_SLOT
    strcpy(DUET_PROCESS_DIRECTORY_SLOT, "C:\\work");
#else /* the proc-env page itself */
    char* const page = mmap((void*)0x65000000, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page != (char*)0x65000000)
        return 1;
    strcpy(page + 0x580, "C:\\work");
#endif
    unsigned short wide[600];
    for (unsigned i = 0; i < sizeof(kCases) / sizeof(kCases[0]); ++i)
    {
        unsigned n = 0;
        do
            wide[n] = (unsigned char)kCases[i].name[n];
        while (kCases[i].name[n++] != '\0');
        g_opens = 0;
        g_path[0] = '\0';
        /* HRESULT has 64 bits in this build. */
        const int failed = (int)D3DCompileFromFile(wide, 0, 0, "main", "ps_5_0", 0, 0, 0, 0) < 0;
        const int right =
            failed && g_opens == (kCases[i].path[0] != '\0' ? 1 : 0) && strcmp(g_path, kCases[i].path) == 0;
        if (!right)
            printf("  \"%s\": %d opens, first \"%s\"\n", kCases[i].name, g_opens, g_path);
        W2A_EXPECT(right);
    }
    /* A unit with no byte form, and a name that does not fit, name no file. */
    wide[0] = 0x0141;
    wide[1] = 0;
    g_opens = 0;
    W2A_EXPECT((int)D3DCompileFromFile(wide, 0, 0, "main", "ps_5_0", 0, 0, 0, 0) < 0 && g_opens == 0);
    for (unsigned i = 0; i < 599u; ++i)
        wide[i] = 'a';
    wide[599] = 0;
    W2A_EXPECT((int)D3DCompileFromFile(wide, 0, 0, "main", "ps_5_0", 0, 0, 0, 0) < 0 && g_opens == 0);
    return w2a_finish("d3dcompile_file");
}
