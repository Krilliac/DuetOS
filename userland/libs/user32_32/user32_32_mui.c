/*
 * userland/libs/user32_32/user32_32_mui.c
 *
 * PE32 `.mui` satellite resource loader for i386 user32.dll.
 *
 * Mirrors 64-bit `user32_mui_view()` in `userland/libs/user32/user32.c`,
 * adapted to 32-bit `duet_syscall*` and heap-backed image buffers so
 * `user32_32.dll` adds 0 KiB of static `.bss` (staying well inside its
 * 128 KiB VA slot `0x10060000..0x1007FFFF`) while supporting `.mui`
 * satellites up to 256 KiB.
 */

#include "user32_32_internal.h"
#include "user32_32_mui_paths.h"

#include "../common/pe_resources.h"

#define SYS_HEAP_ALLOC 11
#define SYS_HEAP_FREE 12
#define SYS_FILE_OPEN 20
#define SYS_FILE_READ 21
#define SYS_FILE_CLOSE 22
#define SYS_DLL_BASE_BY_NAME 172

#define USER32_32_PROCENV_VA 0x65000000u
#define USER32_32_MUI_MAX_BYTES (256u * 1024u)

static unsigned char* g_mui32_img = (unsigned char*)0;
static DUET_RES_VIEW g_mui32_view;
static int g_mui32_state = 0; /* 0=untried, 1=loaded, -1=absent */

const void* user32_32_exe_base(void)
{
    static const char kEmpty[1] = {0};
    const unsigned rv = (unsigned)duet_syscall2(SYS_DLL_BASE_BY_NAME, (unsigned)(unsigned long)kEmpty, 0u);
    return (const void*)(unsigned long)rv;
}

int user32_32_is_exe_module(HINSTANCE inst)
{
    if (inst == (HINSTANCE)0)
        return 1;
    const void* exe = user32_32_exe_base();
    return exe != (const void*)0 && (const void*)inst == exe;
}

static int user32_32_try_open_mui_path(const char* path)
{
    unsigned len = 0u;
    while (path[len] != '\0')
        ++len;
    if (len == 0u)
        return 0;

    int h = duet_syscall2(SYS_FILE_OPEN, (unsigned)(unsigned long)path, len);
    if (h < 0)
        return 0;

    unsigned char* raw =
        (unsigned char*)(unsigned long)(unsigned)duet_syscall1(SYS_HEAP_ALLOC, USER32_32_MUI_MAX_BYTES);
    if (raw == (unsigned char*)0)
    {
        (void)duet_syscall1(SYS_FILE_CLOSE, (unsigned)h);
        return 0;
    }

    unsigned total = 0u;
    while (total < USER32_32_MUI_MAX_BYTES)
    {
        int got = duet_syscall3(SYS_FILE_READ, (unsigned)h, (unsigned)(unsigned long)(raw + total),
                                USER32_32_MUI_MAX_BYTES - total);
        if (got <= 0)
            break;
        total += (unsigned)got;
    }
    (void)duet_syscall1(SYS_FILE_CLOSE, (unsigned)h);

    if (total < 0x80u || raw[0] != 'M' || raw[1] != 'Z')
    {
        (void)duet_syscall1(SYS_HEAP_FREE, (unsigned)(unsigned long)raw);
        return 0;
    }

    unsigned int lfanew = duet_res_u32(raw + 0x3Cu);
    if (lfanew + 24u + 96u > total || duet_res_u32(raw + lfanew) != 0x00004550u)
    {
        (void)duet_syscall1(SYS_HEAP_FREE, (unsigned)(unsigned long)raw);
        return 0;
    }

    unsigned int nsec = duet_res_u16(raw + lfanew + 6u);
    unsigned int opt_sz = duet_res_u16(raw + lfanew + 20u);
    unsigned int opt_off = lfanew + 24u;
    if (opt_sz < 96u || opt_off + opt_sz + nsec * 40u > total)
    {
        (void)duet_syscall1(SYS_HEAP_FREE, (unsigned)(unsigned long)raw);
        return 0;
    }

    unsigned int magic = duet_res_u16(raw + opt_off);
    if (magic != 0x010Bu && magic != 0x020Bu)
    {
        (void)duet_syscall1(SYS_HEAP_FREE, (unsigned)(unsigned long)raw);
        return 0;
    }

    unsigned int size_of_image = duet_res_u32(raw + opt_off + 56u);
    unsigned int size_of_headers = duet_res_u32(raw + opt_off + 60u);
    if (size_of_image == 0u || size_of_image > USER32_32_MUI_MAX_BYTES || size_of_headers > total ||
        size_of_headers > size_of_image)
    {
        (void)duet_syscall1(SYS_HEAP_FREE, (unsigned)(unsigned long)raw);
        return 0;
    }

    unsigned char* img = (unsigned char*)(unsigned long)(unsigned)duet_syscall1(SYS_HEAP_ALLOC, size_of_image);
    if (img == (unsigned char*)0)
    {
        (void)duet_syscall1(SYS_HEAP_FREE, (unsigned)(unsigned long)raw);
        return 0;
    }

    for (unsigned int i = 0u; i < size_of_image; ++i)
        img[i] = 0u;
    for (unsigned int i = 0u; i < size_of_headers; ++i)
        img[i] = raw[i];

    unsigned int sec_off = opt_off + opt_sz;
    int sec_ok = 1;
    for (unsigned int s = 0u; s < nsec; ++s)
    {
        const unsigned char* sh = raw + sec_off + s * 40u;
        unsigned int va = duet_res_u32(sh + 12u);
        unsigned int raw_sz = duet_res_u32(sh + 16u);
        unsigned int raw_ptr = duet_res_u32(sh + 20u);
        if (raw_sz == 0u)
            continue;
        if (raw_ptr + raw_sz > total || va + raw_sz > size_of_image)
        {
            sec_ok = 0;
            break;
        }
        for (unsigned int k = 0u; k < raw_sz; ++k)
            img[va + k] = raw[raw_ptr + k];
    }

    (void)duet_syscall1(SYS_HEAP_FREE, (unsigned)(unsigned long)raw);

    if (!sec_ok || !duet_res_init(img, &g_mui32_view))
    {
        (void)duet_syscall1(SYS_HEAP_FREE, (unsigned)(unsigned long)img);
        return 0;
    }

    g_mui32_img = img;
    return 1;
}

int user32_32_mui_view(DUET_RES_VIEW* out_view)
{
    if (!out_view)
        return 0;
    if (g_mui32_state == 1)
    {
        *out_view = g_mui32_view;
        return 1;
    }
    if (g_mui32_state < 0)
        return 0;
    g_mui32_state = -1;

    const char* argv0 = (const char*)(USER32_32_PROCENV_VA + 0x40u);
    const int command_line = argv0[0] == '\0';
    if (command_line)
        argv0 = (const char*)(USER32_32_PROCENV_VA + 0x380u);

    char cands[DUET32_MUI_MAX_CANDIDATES][DUET32_MUI_PATH_CAP];
    const unsigned n = Duet32BuildMuiCandidatePaths(argv0, command_line, cands);
    for (unsigned i = 0u; i < n; ++i)
    {
        if (user32_32_try_open_mui_path(cands[i]))
        {
            g_mui32_state = 1;
            *out_view = g_mui32_view;
            return 1;
        }
    }
    return 0;
}
