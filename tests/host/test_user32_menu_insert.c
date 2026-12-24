/* user32 InsertMenu: the new item goes in, nothing falls out. */
#include "int80_shim.h"

#include "../../userland/libs/user32/user32.c"

#include <stdio.h>
#include <string.h>

long long duet_fake_int80_c(const struct duet_int80_regs* r)
{
    (void)r;
    return -1; /* no kernel menu mirror */
}

static int g_failures;

/* Compare the menu with a string holding one id per character. */
static void expect(HANDLE menu, const char* ids, int line)
{
    char got[40] = {0};
    const int n = GetMenuItemCount(menu);
    for (int i = 0; i < n && i < 39; ++i)
        got[i] = (char)GetMenuItemID(menu, i);
    if (strcmp(got, ids) != 0)
    {
        printf("FAIL %s:%d: menu is [%s], expected [%s]\n", __FILE__, line, got, ids);
        ++g_failures;
    }
}
#define EXPECT_MENU(m, ids) expect((m), (ids), __LINE__)

#define BYPOS 0x400u

static HANDLE menu_ab(void)
{
    HANDLE m = CreatePopupMenu();
    AppendMenuA(m, 0, 'A', "a");
    AppendMenuA(m, 0, 'B', "b");
    return m;
}

int main(void)
{
    static const wchar_t16 kX[] = {'x', 0};
    HANDLE m = menu_ab();
    InsertMenuA(m, 0, BYPOS, 'X', "x");
    EXPECT_MENU(m, "XAB");
    InsertMenuA(m, 2, BYPOS, 'Y', "y");
    EXPECT_MENU(m, "XAYB");
    InsertMenuA(m, 0xFFFFFFFFu, BYPOS, 'Z', "z"); /* -1 appends */
    EXPECT_MENU(m, "XAYBZ");

    /* MF_BYCOMMAND (0, the default): before the item with that id. */
    m = menu_ab();
    InsertMenuW(m, 'B', 0, 'X', kX);
    EXPECT_MENU(m, "AXB");
    InsertMenuA(m, 'A', 0, 'Y', "y");
    EXPECT_MENU(m, "YAXB");

    /* A full menu refuses the insert and keeps every item. */
    m = CreatePopupMenu();
    for (int i = 0; i < USER32_MENU_ITEM_CAP; ++i)
        AppendMenuA(m, 0, (unsigned)('0' + i), "i");
    if (InsertMenuA(m, 0, BYPOS, 'X', "x") != 0 || GetMenuItemCount(m) != USER32_MENU_ITEM_CAP ||
        GetMenuItemID(m, 0) != '0' || GetMenuItemID(m, USER32_MENU_ITEM_CAP - 1) != '0' + USER32_MENU_ITEM_CAP - 1)
    {
        printf("FAIL %s:%d: full menu\n", __FILE__, __LINE__);
        ++g_failures;
    }

    if (g_failures == 0)
        printf("test_user32_menu_insert: PASS\n");
    return g_failures == 0 ? 0 : 1;
}
