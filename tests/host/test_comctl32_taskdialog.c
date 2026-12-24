/* comctl32 TaskDialog: the question reaches the user and the user's answer
 * reaches the program. It used to show nothing and answer OK.
 *
 * comctl32 finds user32 by walking its export table, so the test maps a tiny
 * PE image whose exports are stubs jumping to the fakes below. */
#include "int80_shim.h"

#include "../../userland/libs/comctl32/comctl32.c"

#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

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

static unsigned char* g_user32;
static int g_shown;
static unsigned g_buttons;
static int g_default, g_cancellable;
static int g_answer;
static long g_show_result;
static char g_title[64], g_main[64], g_content[64];

long long duet_fake_int80_c(const struct duet_int80_regs* r)
{
    if (r->rax == SYS_DLL_BASE_BY_NAME)
        return (long long)g_user32;
    return 0;
}

static void narrow(char* dst, const wchar_t16* src)
{
    int i = 0;
    for (; src && src[i] && i < 63; ++i)
        dst[i] = (char)src[i];
    dst[i] = 0;
}

static int fake_task_dialog(HANDLE owner, const wchar_t16* title, const wchar_t16* main_inst, const wchar_t16* content,
                            unsigned buttons, int default_id, int cancellable, int* pressed)
{
    (void)owner;
    ++g_shown;
    narrow(g_title, title);
    narrow(g_main, main_inst);
    narrow(g_content, content);
    g_buttons = buttons;
    g_default = default_id;
    g_cancellable = cancellable;
    if (g_show_result == 0)
        *pressed = g_answer;
    return (int)g_show_result;
}
static int fake_load_string(HANDLE inst, unsigned id, wchar_t16* buf, int cap)
{
    (void)inst;
    (void)cap;
    if (id != 77)
        return 0;
    buf[0] = 'R';
    buf[1] = 'S';
    buf[2] = 0;
    return 2;
}

static void put32(unsigned at, unsigned v)
{
    memcpy(g_user32 + at, &v, 4);
}

/* MZ + PE32+ headers, an export directory and one jump stub per export. */
static void build_user32(void)
{
    static const char* const names[] = {"DuetOsTaskDialog", "LoadStringW"};
    void* const fns[] = {(void*)&fake_task_dialog, (void*)&fake_load_string};
    unsigned i;
    g_user32 = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memcpy(g_user32, "MZ", 2);
    put32(0x3C, 0x40);
    memcpy(g_user32 + 0x40, "PE\0\0", 4);
    g_user32[0x58] = 0x0B; /* PE32+ */
    g_user32[0x59] = 0x02;
    put32(0x58 + 112, 0x200); /* export directory */
    put32(0x58 + 116, 40);
    put32(0x200 + 24, 2);
    put32(0x200 + 28, 0x240); /* functions */
    put32(0x200 + 32, 0x250); /* names */
    put32(0x200 + 36, 0x260); /* ordinals */
    for (i = 0; i < 2; ++i)
    {
        unsigned char* stub = g_user32 + 0x400 + i * 16;
        put32(0x240 + i * 4, 0x400 + i * 16);
        put32(0x250 + i * 4, 0x300 + i * 32);
        g_user32[0x260 + i * 2] = (unsigned char)i;
        strcpy((char*)g_user32 + 0x300 + i * 32, names[i]);
        stub[0] = 0x48; /* movabs rax, fn; jmp rax */
        stub[1] = 0xB8;
        memcpy(stub + 2, &fns[i], 8);
        stub[10] = 0xFF;
        stub[11] = 0xE0;
    }
}

#define BTN_OK 1
#define BTN_YES 2
#define BTN_NO 4
#define BTN_CANCEL 8

/* TASKDIALOGCONFIG is byte-packed (commctrl.h, pshpack1): 160 bytes on x64. */
static unsigned char g_cfg[160];
static void cfg32(unsigned at, unsigned v)
{
    memcpy(g_cfg + at, &v, 4);
}
static void cfgp(unsigned at, const void* p)
{
    memcpy(g_cfg + at, &p, 8);
}

int main(void)
{
    static const wchar_t16 title[] = {'T', 0};
    static const wchar_t16 question[] = {'D', 'e', 'l', '?', 0};
    static const wchar_t16 detail[] = {'d', 0};
    int button = -5;
    int radio = -5;
    int verify = -5;
    build_user32();

    /* "Delete?" answered No must come back as No. */
    g_answer = 7; /* IDNO */
    CHECK(TaskDialog(0, 0, title, question, detail, BTN_YES | BTN_NO, 0, &button) == 0);
    CHECK(g_shown == 1);
    CHECK(button == 7);
    CHECK(g_buttons == (BTN_YES | BTN_NO));
    CHECK(strcmp(g_title, "T") == 0 && strcmp(g_main, "Del?") == 0 && strcmp(g_content, "d") == 0);

    /* Strings may be resource ids. */
    CHECK(TaskDialog(0, (HANDLE)0x140000000ULL, title, (const wchar_t16*)77, 0, BTN_OK, 0, &button) == 0);
    CHECK(strcmp(g_main, "RS") == 0);

    /* It could not be shown: a failure, never an answer. */
    g_show_result = (long)(int)0x80004005;
    button = -5;
    CHECK(TaskDialog(0, 0, title, question, 0, BTN_YES | BTN_NO, 0, &button) < 0);
    CHECK(button != 1 && button != 6);
    g_show_result = 0;

    /* TaskDialogIndirect with the common buttons. */
    memset(g_cfg, 0, sizeof(g_cfg));
    cfg32(0, 160);
    cfg32(20, 0x0008 | 0x0100); /* TDF_ALLOW_DIALOG_CANCELLATION | TDF_VERIFICATION_FLAG_CHECKED */
    cfg32(24, BTN_YES | BTN_NO);
    cfgp(28, title);
    cfgp(44, question);
    cfgp(52, detail);
    cfg32(72, 7); /* nDefaultButton = IDNO */
    g_answer = 2;
    g_shown = 0;
    CHECK(TaskDialogIndirect(g_cfg, &button, &radio, &verify) == 0);
    CHECK(g_shown == 1 && button == 2 && g_default == 7 && g_cancellable != 0);
    CHECK(verify == 1);
    CHECK(strcmp(g_main, "Del?") == 0);

    /* A callback may veto a button or act on it; it is not called yet, so the
     * program must hear that instead of being overruled without a word. */
    cfgp(140, (const void*)&fake_load_string);
    button = -5;
    g_shown = 0;
    CHECK(TaskDialogIndirect(g_cfg, &button, 0, 0) == (long)(int)0x80004001);
    CHECK(g_shown == 0 && button == 0);
    cfgp(140, 0);

    /* Custom buttons cannot be drawn yet: say so instead of answering. */
    cfg32(60, 2);
    cfgp(64, g_cfg);
    button = -5;
    g_shown = 0;
    CHECK(TaskDialogIndirect(g_cfg, &button, 0, 0) < 0);
    CHECK(g_shown == 0 && button != 1);
    CHECK(TaskDialogIndirect(0, &button, 0, 0) < 0);

    if (g_failures == 0)
        printf("test_comctl32_taskdialog: PASS\n");
    return g_failures == 0 ? 0 : 1;
}
