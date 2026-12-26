/* user32 monitor geometry: the real screen and the real work area.
 *
 * GetMonitorInfo and EnumDisplayMonitors reported 1024x768 whatever the mode,
 * and the work area never left room for the taskbar. */
#include "int80_shim.h"

#include "../../userland/libs/user32/user32.c"

#include <stdio.h>
#include <string.h>

static int g_failures;
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                                                        \
            ++g_failures;                                                                                              \
        }                                                                                                              \
    } while (0)

/* What the kernel reports: screen size, then the maximised-window area. */
static int g_w, g_h, g_top, g_bottom;
static int g_no_work_area; /* a kernel without the work-area metrics */

long long duet_fake_int80_c(const struct duet_int80_regs* r)
{
    if (r->rax != SYS_WIN_GET_METRIC)
        return 0;
    switch (r->rdi)
    {
    case 0: /* SM_CXSCREEN */
        return g_w;
    case 1: /* SM_CYSCREEN */
        return g_h;
    case 0xD0E0: /* work area, left | top << 16 */
        return g_no_work_area ? 0 : (g_top << 16);
    case 0xD0E1: /* work area, right | bottom << 16 */
        return g_no_work_area ? 0 : (g_w | (g_bottom << 16));
    default:
        return 0;
    }
}

static int g_enum_calls;
static int g_enum_rect[4];
static BOOL enum_cb(void* mon, void* dc, void* rect, long long lparam)
{
    (void)dc;
    CHECK((unsigned long long)mon == 0x9001);
    CHECK(lparam == 42);
    memcpy(g_enum_rect, rect, sizeof(g_enum_rect));
    ++g_enum_calls;
    return 1;
}

static void check_mode(int w, int h, int top, int bottom)
{
    /* Room to spare: the layout under test is 32-bit LONGs. */
    static int info[64];
    const int want[8] = {0, 0, w, h, 0, top, w, bottom};
    const int screen[4] = {0, 0, w, h};
    int work[4] = {-1, -1, -1, -1};
    g_w = w;
    g_h = h;
    g_top = top;
    g_bottom = bottom;

    memset(info, 0x5A, sizeof(info));
    info[0] = 40;
    CHECK(GetMonitorInfoW((void*)0x9001, info) == 1);
    CHECK(memcmp(info + 1, want, sizeof(want)) == 0);
    CHECK(info[9] == 1);           /* MONITORINFOF_PRIMARY */
    CHECK(info[10] == 0x5A5A5A5A); /* nothing past cbSize */

    memset(info, 0x5A, sizeof(info));
    info[0] = 40;
    CHECK(GetMonitorInfoA((void*)0x9001, info) == 1);
    CHECK(memcmp(info + 1, want, sizeof(want)) == 0);
    CHECK(info[10] == 0x5A5A5A5A);

    g_enum_calls = 0;
    CHECK(EnumDisplayMonitors(0, 0, (void*)&enum_cb, 42) == 1);
    CHECK(g_enum_calls == 1 && memcmp(g_enum_rect, screen, sizeof(screen)) == 0);

    CHECK(SystemParametersInfoA(0x0030 /* SPI_GETWORKAREA */, 0, work, 0) == 1);
    CHECK(memcmp(work, want + 4, sizeof(work)) == 0);
}

int main(void)
{
    static int info[64];
    check_mode(1280, 800, 28, 752);
    /* After a mode change the next call sees the new mode. */
    check_mode(1920, 1080, 28, 1032);
    /* Taskbar hidden: the whole screen. */
    check_mode(1280, 800, 0, 800);

    /* An answer that makes no sense falls back to the whole screen. */
    g_no_work_area = 1;
    memset(info, 0, sizeof(info));
    info[0] = 40;
    CHECK(GetMonitorInfoW((void*)0x9001, info) == 1);
    CHECK(info[5] == 0 && info[6] == 0 && info[7] == 1280 && info[8] == 800);

    info[0] = 39;
    CHECK(GetMonitorInfoW((void*)0x9001, info) == 0);

    if (g_failures == 0)
        printf("test_user32_monitor: PASS\n");
    return g_failures == 0 ? 0 : 1;
}
