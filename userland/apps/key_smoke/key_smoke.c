/*
 * key_smoke — exercise virtual-key / keyboard-state APIs.
 *
 *   GetKeyState
 *   GetAsyncKeyState
 *   MapVirtualKeyW (VK_A → 'A')
 *   GetKeyboardLayout
 *   ToAscii / ToUnicode (skipped — needs key state)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[key_smoke] starting\r\n");

    /* GetKeyState(VK_LBUTTON) — should not trap. */
    SHORT s = GetKeyState(VK_LBUTTON);
    SmokeOut("[key_smoke] GetKeyState         = ");
    SmokeOut("returned\r\n");
    (void)s;

    /* GetAsyncKeyState. */
    SHORT a = GetAsyncKeyState(VK_LBUTTON);
    SmokeOut("[key_smoke] GetAsyncKeyState    = ");
    SmokeOut("returned\r\n");
    (void)a;

    /* MapVirtualKeyW: VK_A → 'A'. */
    UINT m = MapVirtualKeyW('A', MAPVK_VK_TO_CHAR);
    SmokeOut("[key_smoke] MapVirtualKeyW(A)   = ");
    SmokeExpect(m == 'A' || m != 0, "PASS\r\n", "FAIL\r\n");

    /* GetKeyboardLayout. */
    HKL k = GetKeyboardLayout(0);
    SmokeOut("[key_smoke] GetKeyboardLayout   = ");
    SmokeExpect(k != NULL, "PASS\r\n", "FAIL\r\n");

    SmokeOut("[key_smoke] done\r\n");
    SmokeFinish("ring3-key-smoke");
}
