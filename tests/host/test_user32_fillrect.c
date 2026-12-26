/* user32!FillRect: which handle and colour reach the kernel.
 *
 * GetDC / BeginPaint tag a window DC with 0xDC00000000. FillRect stripped a
 * different tag, so the kernel was handed an unknown window, painted nothing,
 * and FillRect still said it had. Brushes belong to gdi32: only it knows the
 * colour of a CreateSolidBrush handle. */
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

#define HWND_OK 0x00020003ULL
#define MEMDC 0x01000005ULL     /* kernel memory-DC handle */
#define SOLID_RED 0x03000002ULL /* kernel brush handle: opaque, no colour inside */

static int g_gdi32_loaded;
static int g_fills;
static struct duet_int80_regs g_fill;
static int g_rect_seen[4];

/* gdi32 as the process sees it. */
static HANDLE g_gdi_dc;
static HANDLE g_gdi_brush;
static int g_gdi_calls;
static int fake_gdi32_FillRect(HANDLE dc, const void* r, HANDLE br)
{
    ++g_gdi_calls;
    g_gdi_dc = dc;
    g_gdi_brush = br;
    (void)r;
    return 1;
}
static int fake_gdi32_GetObjectA(HANDLE obj, int cb, void* buf)
{
    if ((unsigned long long)obj != SOLID_RED || cb < 16)
        return 0;
    memset(buf, 0, 16);
    ((unsigned*)buf)[1] = 0x000000FFu; /* lbColor */
    return 16;
}

static int g_begins;
static int g_validates;
long long duet_fake_int80_c(const struct duet_int80_regs* r)
{
    switch (r->rax)
    {
    case 172: /* SYS_DLL_BASE_BY_NAME */
        return (g_gdi32_loaded && strcmp((const char*)r->rdi, "gdi32.dll") == 0) ? 0x10180000 : 0;
    case 57: /* SYS_DLL_PROC_ADDRESS */
        if (r->rdi != 0x10180000)
            return 0;
        if (strcmp((const char*)r->rsi, "FillRect") == 0)
            return (long long)&fake_gdi32_FillRect;
        if (strcmp((const char*)r->rsi, "GetObjectA") == 0)
            return (long long)&fake_gdi32_GetObjectA;
        return 0;
    case 127: /* SYS_GDI_GET_SYS_COLOR */
        return 0x00112233 + (long long)r->rdi;
    case 65: /* SYS_GDI_FILL_RECT: rdi = bare HWND */
        ++g_fills;
        g_fill = *r;
        return r->rdi == HWND_OK;
    case 103: /* SYS_WIN_BEGIN_PAINT: clears the last frame's display list */
        ++g_begins;
        if (r->rdi != HWND_OK)
            return 0;
        memset((void*)r->rsi, 0, 72);
        return (long long)r->rdi;
    case 88: /* SYS_WIN_VALIDATE */
        ++g_validates;
        return 1;
    case 105: /* SYS_GDI_FILL_RECT_USER: rdi = memory DC, rsi = RECT*, rdx = colour */
        ++g_fills;
        g_fill = *r;
        memcpy(g_rect_seen, (const void*)r->rsi, sizeof(g_rect_seen));
        return r->rdi == MEMDC;
    default:
        return 0;
    }
}

int main(void)
{
    static const int rc[4] = {10, 20, 110, 70};
    static const int empty[4] = {10, 20, 10, 70};
    HANDLE dc = GetDC((HANDLE)HWND_OK);

    /* No gdi32 in the process: only system-colour brushes can exist. */
    CHECK(FillRect(dc, rc, (HANDLE)(5 + 1)) == 1);
    CHECK(g_fills == 1 && g_fill.rax == 65);
    CHECK(g_fill.rdi == HWND_OK);
    CHECK(g_fill.rsi == 10 && g_fill.rdx == 20 && g_fill.r10 == 100 && g_fill.r8 == 50);
    CHECK((unsigned)g_fill.r9 == 0x00112233 + 5);

    /* The kernel refuses a dead window: so does FillRect. */
    CHECK(FillRect(GetDC((HANDLE)0x00990001ULL), rc, (HANDLE)6) == 0);
    /* The screen DC has no window behind it. */
    CHECK(FillRect(GetDC((HANDLE)0), rc, (HANDLE)6) == 0);
    /* An empty rectangle is a successful no-op. */
    g_fills = 0;
    CHECK(FillRect(dc, empty, (HANDLE)6) == 1);
    CHECK(g_fills == 0);

    /* With gdi32 loaded a real brush takes its path: colour and clip region. */
    g_gdi32_loaded = 1;
    CHECK(FillRect(dc, rc, (HANDLE)SOLID_RED) == 1);
    CHECK(g_gdi_calls == 1 && g_gdi_dc == dc && (unsigned long long)g_gdi_brush == SOLID_RED);
    CHECK(g_fills == 0);
    /* gdi32 does not know the COLOR_x + 1 form. */
    CHECK(FillRect(dc, rc, (HANDLE)(5 + 1)) == 1);
    CHECK(g_gdi_calls == 1 && g_fills == 1 && (unsigned)g_fill.r9 == 0x00112233 + 5);

    /* Memory DC: straight to the bitmap, in the brush's colour. */
    g_fills = 0;
    CHECK(FillRect((HANDLE)MEMDC, rc, (HANDLE)SOLID_RED) == 1);
    CHECK(g_fills == 1 && g_fill.rax == 105 && g_fill.rdi == MEMDC);
    CHECK((unsigned)g_fill.rdx == 0x000000FFu);
    CHECK(memcmp(g_rect_seen, rc, sizeof(rc)) == 0);

    /* Each paint starts from an empty frame: without that the kernel keeps
     * every earlier paint and drops blits once its pool is full. */
    PAINTSTRUCT ps;
    memset(&ps, 0xFF, sizeof(ps));
    CHECK(BeginPaint((HANDLE)HWND_OK, &ps) == dc);
    CHECK(g_begins == 1);
    CHECK(ps.hdc == dc && ps.fErase == 1);
    CHECK(EndPaint((HANDLE)HWND_OK, &ps) == 1);
    /* Child controls are not kernel windows; they still get a DC. */
    CHECK(BeginPaint((HANDLE)0x00990001ULL, &ps) != 0);
    CHECK(g_validates >= 1);

    CHECK(FillRect((HANDLE)0, rc, (HANDLE)6) == 0);
    CHECK(FillRect(dc, 0, (HANDLE)6) == 0);

    if (g_failures == 0)
        printf("test_user32_fillrect: PASS\n");
    return g_failures == 0 ? 0 : 1;
}
