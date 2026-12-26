/* user32 keyboard state when the kernel refuses SYS_WIN_GET_KEYSTATE.
 *
 * A refused call returns a negative error (-13). Cast to SHORT that is
 * 0xFFF3, whose bit 15 reads as "key is down", so every key looked held and
 * no accelerator without Shift+Ctrl+Alt ever matched. The whole shipping
 * user32.c runs here against a fake kernel. */
#include "int80_shim.h"

#include "../../userland/libs/user32/user32.c"

#include <stdio.h>
#include <string.h>

#define DENIED (-13LL)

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

static long long g_key_result[256];
static unsigned long long g_heap[64];
static long long g_cursor_result;
static unsigned g_posts;
static unsigned long long g_post_hwnd, g_post_msg, g_post_wparam;

long long duet_fake_int80_c(const struct duet_int80_regs* r)
{
    switch (r->rax)
    {
    case SYS_WIN_GET_KEYSTATE:
        return g_key_result[r->rdi & 0xFF];
    case SYS_HEAP_ALLOC:
        return r->rdi <= sizeof(g_heap) ? (long long)(unsigned long long)g_heap : 0;
    case SYS_WIN_GET_CURSOR:
    case SYS_WIN_SET_CURSOR:
        return g_cursor_result;
    case SYS_WIN_POST_MSG:
        ++g_posts;
        g_post_hwnd = r->rdi;
        g_post_msg = r->rsi;
        g_post_wparam = r->rdx;
        return 1;
    default:
        return 0;
    }
}

static void all_keys(long long result)
{
    for (int i = 0; i < 256; ++i)
        g_key_result[i] = result;
}

static int press(ACCEL_TABLE* table, unsigned vk)
{
    struct user32_msg_wire m;
    memset(&m, 0, sizeof(m));
    m.message = WM_KEYDOWN;
    m.wParam = vk;
    g_posts = 0;
    return TranslateAcceleratorW((HANDLE)0x1234, (HANDLE)table, &m);
}

int main(void)
{
    /* Resource ACCEL rows: fVirt, key, cmd, padding (little-endian u16). */
    static const unsigned char rows[] = {
        FVIRTKEY | FCONTROL,
        0,
        'S',
        0,
        101,
        0,
        0,
        0, /* Ctrl+S */
        FVIRTKEY,
        0,
        0x74,
        0,
        102,
        0,
        0,
        0, /* F5 */
    };
    ACCEL_TABLE table = {2, rows};

    all_keys(DENIED);
    CHECK(GetKeyState(0x10) == 0);
    CHECK(GetAsyncKeyState(0x10) == 0);
    CHECK(GetKeyState('A') == 0);
    CHECK(press(&table, 0x74) == 1);
    CHECK(g_posts == 1 && g_post_msg == WM_COMMAND && g_post_wparam == ((1u << 16) | 102u) && g_post_hwnd == 0x1234);
    /* Ctrl is not reported down, so plain S must not fire Ctrl+S. */
    CHECK(press(&table, 'S') == 0);
    CHECK(g_posts == 0);

    /* Ctrl known to be down, the other modifiers refused. */
    g_key_result[0x11] = 0x8000;
    CHECK((GetKeyState(0x11) & 0x8000) != 0);
    CHECK(press(&table, 'S') == 1);
    CHECK(g_posts == 1 && g_post_wparam == ((1u << 16) | 101u));

    /* The same through a table built at run time (6-byte ACCEL rows). */
    {
        static const unsigned char accel[] = {
            FVIRTKEY | FCONTROL,
            0xCC,
            'S',
            0,
            101,
            0, /* the padding byte is ignored */
            FVIRTKEY,
            0,
            0x74,
            0,
            102,
            0,
        };
        unsigned char copy[12];
        ACCEL_TABLE* made = (ACCEL_TABLE*)CreateAcceleratorTableW((void*)accel, 2);
        CHECK(made != 0);
        CHECK(press(made, 'S') == 1 && g_post_wparam == ((1u << 16) | 101u));
        CHECK(press(made, 'T') == 0);
        CHECK(CopyAcceleratorTableW(made, 0, 0) == 2);
        CHECK(CopyAcceleratorTableW(made, copy, 2) == 2 && copy[0] == (FVIRTKEY | FCONTROL) && copy[8] == 0x74);
        CHECK(DestroyAcceleratorTable(made) == 1);
        CHECK(CreateAcceleratorTableW((void*)accel, 0) == 0);
    }

    /* A key really held still reads as held, toggle bit included. */
    all_keys(0);
    g_key_result[0x14] = 0x8001;
    CHECK((unsigned short)GetKeyState(0x14) == 0x8001u);

    /* Refused cursor calls must not claim success over an untouched POINT. */
    int pt[2] = {7, 9};
    g_cursor_result = DENIED;
    CHECK(GetCursorPos(pt) == 0);
    CHECK(SetCursorPos(1, 2) == 0);
    g_cursor_result = 1;
    CHECK(GetCursorPos(pt) == 1);

    if (g_failures == 0)
        printf("test_win32_keystate_denied: PASS\n");
    return g_failures == 0 ? 0 : 1;
}
