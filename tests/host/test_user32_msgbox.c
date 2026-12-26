/* user32 modal prompts: only an answer given to the prompt itself counts. */
#include "int80_shim.h"

#include "../../userland/libs/user32/user32.c"

#include <stdio.h>
#include <string.h>

#define PROMPT 0x00050001ULL
#define OTHER 0x00060001ULL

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

/* Scripted thread queue. PAUSE: the queue is empty for one poll. */
#define PAUSE 0xFFFFu
static struct
{
    unsigned long long hwnd;
    unsigned msg;
    unsigned long long wparam;
    unsigned long long lparam;
} g_queue[32];
static int g_head, g_tail;
static int g_quit_posts;
static int g_sleeps;
static char g_painted[4096];

static void queue(unsigned long long hwnd, unsigned msg, unsigned long long wp, unsigned long long lp)
{
    g_queue[g_tail].hwnd = hwnd;
    g_queue[g_tail].msg = msg;
    g_queue[g_tail].wparam = wp;
    g_queue[g_tail].lparam = lp;
    ++g_tail;
}
static void reset(void)
{
    g_head = g_tail = g_quit_posts = g_sleeps = 0;
    g_painted[0] = 0;
}

long long duet_fake_int80_c(const struct duet_int80_regs* r)
{
    switch (r->rax)
    {
    case SYS_WIN_CREATE:
        return PROMPT;
    case SYS_GETPID: /* the thread id: WM_QUIT is posted to the thread */
        return 7;
    case SYS_WIN_GET_METRIC:
        return r->rdi == 0 ? 1280 : (r->rdi == 1 ? 800 : 0);
    case 66: /* SYS_GDI_TEXT_OUT: r10 = text, r8 = length */
        strncat(g_painted, (const char*)r->r10, (size_t)r->r8);
        strcat(g_painted, "|");
        return 1;
    case SYS_WIN_PEEK_MSG:
    {
        struct user32_msg_wire* m = (struct user32_msg_wire*)r->rdi;
        if (g_head == g_tail)
            return 0;
        if (g_queue[g_head].msg == PAUSE)
        {
            ++g_head;
            return 0;
        }
        memset(m, 0, sizeof(*m));
        m->hwnd = (HANDLE)g_queue[g_head].hwnd;
        m->message = g_queue[g_head].msg;
        m->wParam = g_queue[g_head].wparam;
        m->lParam = g_queue[g_head].lparam;
        ++g_head;
        return 1;
    }
    case SYS_WIN_POST_MSG:
        if (r->rsi == WM_QUIT)
            ++g_quit_posts;
        return 1;
    case SYS_WIN_GET_RECT:
    case SYS_WIN_GET_LONG:
        return 0;
    default:
        return 0;
    }
}

/* Client coordinates of a button, as the prompt lays them out. */
static unsigned long long at_button(UINT type, int index)
{
    struct msgbox_btn b[3];
    user32_msgbox_build_buttons(type, 420, 200, b);
    return (unsigned long long)(unsigned)((b[index].x + 5) | ((b[index].y + 5) << 16));
}

int main(void)
{
    const unsigned long long yes = at_button(MB_YESNO, 0);
    const unsigned long long no = at_button(MB_YESNO, 1);

    /* The user clicks in the program's own window, where "Yes" happens to
     * lie in the prompt; then answers the prompt with N. */
    reset();
    queue(OTHER, 0x0201, 0, yes);
    queue(0, PAUSE, 0, 0);
    queue(PROMPT, 0x0100, 'N', 0);
    CHECK(MessageBoxA(0, "Delete everything?", "Confirm", MB_YESNO) == IDNO);

    /* The other window being closed is not an answer either. */
    reset();
    queue(OTHER, WM_CLOSE, 0, 0);
    queue(0, PAUSE, 0, 0);
    queue(PROMPT, 0x0201, 0, yes);
    CHECK(MessageBoxA(0, "Go on?", "Confirm", MB_YESNO) == IDYES);

    reset();
    queue(PROMPT, 0x0201, 0, no);
    CHECK(MessageBoxA(0, "Go on?", "Confirm", MB_YESNO) == IDNO);

    /* The program is quitting: the prompt ends and the program's own message
     * loop still gets to see WM_QUIT. */
    reset();
    queue(0, WM_QUIT, 3, 0);
    CHECK(MessageBoxA(0, "Go on?", "Confirm", MB_YESNO) == IDNO);
    CHECK(g_quit_posts == 1);

    /* MB_DEFBUTTON2: Enter picks the second button. */
    reset();
    queue(PROMPT, 0x0100, 0x0D, 0);
    CHECK(MessageBoxA(0, "Go on?", "Confirm", MB_YESNO | 0x100) == IDNO);

    /* Task dialog: waits without a limit, and Esc is not an answer when it
     * has no Cancel button. Enter after Tab picks No. */
    {
        static const wchar_t16 title[] = {'T', 0};
        static const wchar_t16 question[] = {'D', 'e', 'l', 'e', 't', 'e', '?', 0};
        static const wchar_t16 detail[] = {'F', 'o', 'r', ' ', 'g', 'o', 'o', 'd', 0};
        int pressed = -5;
        reset();
        for (int i = 0; i < 8; ++i)
            queue(0, PAUSE, 0, 0);
        queue(PROMPT, 0x0100, 0x1B, 0);
        queue(PROMPT, WM_CLOSE, 0, 0);
        queue(0, PAUSE, 0, 0);
        queue(PROMPT, 0x0100, 0x09, 0);
        queue(PROMPT, 0x0100, 0x0D, 0);
        CHECK(DuetOsTaskDialog(0, title, question, detail, 0x02 | 0x04, 0, 0, &pressed) == 0);
        CHECK(pressed == IDNO);
        CHECK(strstr(g_painted, "T|Delete?|For good|Yes|No|") == g_painted);

        /* With Cancel, Esc answers it. */
        reset();
        queue(PROMPT, 0x0100, 0x1B, 0);
        CHECK(DuetOsTaskDialog(0, title, question, 0, 0x01 | 0x08, 0, 0, &pressed) == 0 && pressed == IDCANCEL);

        /* The window is gone and nobody answered: failure, no button. */
        reset();
        pressed = -5;
        queue(PROMPT, WM_DESTROY, 0, 0);
        CHECK(DuetOsTaskDialog(0, title, question, 0, 0x02 | 0x04, 0, 0, &pressed) < 0 && pressed == -5);
    }

    if (g_failures == 0)
        printf("test_user32_msgbox: PASS\n");
    return g_failures == 0 ? 0 : 1;
}
