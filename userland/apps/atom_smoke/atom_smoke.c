/*
 * atom_smoke — exercise atom-table APIs.
 *
 * Atoms are 16-bit integer aliases for short strings, used by
 * the Win32 windowing system (RegisterClassA stores its class
 * name as an atom). Local + global atom tables exist:
 *   AddAtomA / AddAtomW
 *   FindAtomA / FindAtomW
 *   GetAtomNameA
 *   DeleteAtom
 *   GlobalAddAtomA / GlobalAddAtomW
 *   GlobalFindAtomA
 *   GlobalGetAtomNameA
 *   GlobalDeleteAtom
 */
#include "smoke_common.h"

static int StrEqA(const char* a, const char* b)
{
    int i = 0;
    while (a[i] && b[i])
    {
        if (a[i] != b[i])
            return 0;
        ++i;
    }
    return a[i] == b[i];
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[atom_smoke] starting\r\n");

    /* Global atom table. */
    {
        ATOM a = GlobalAddAtomA("DuetOSTestAtom");
        SmokeOut("[atom_smoke] GlobalAddAtomA      = ");
        SmokeExpect(a != 0, "PASS\r\n", "FAIL\r\n");

        ATOM b = GlobalFindAtomA("DuetOSTestAtom");
        SmokeOut("[atom_smoke] GlobalFindAtomA     = ");
        SmokeExpect(b == a && b != 0, "PASS (matches)\r\n", "FAIL\r\n");

        char buf[32] = {0};
        UINT n = GlobalGetAtomNameA(a, buf, 32);
        SmokeOut("[atom_smoke] GlobalGetAtomNameA  = ");
        SmokeExpect(n > 0 && StrEqA(buf, "DuetOSTestAtom"), "PASS (round-trip)\r\n", "FAIL\r\n");

        ATOM dr = GlobalDeleteAtom(a);
        SmokeOut("[atom_smoke] GlobalDeleteAtom    = ");
        SmokeExpect(dr == 0, "PASS\r\n", "FAIL\r\n");
    }

    /* Local atom table (shares the same backing in many impls). */
    {
        ATOM a = AddAtomA("LocalTestAtom");
        SmokeOut("[atom_smoke] AddAtomA            = ");
        SmokeExpect(a != 0, "PASS\r\n", "FAIL\r\n");

        ATOM b = FindAtomA("LocalTestAtom");
        SmokeOut("[atom_smoke] FindAtomA           = ");
        SmokeExpect(b == a && b != 0, "PASS\r\n", "FAIL\r\n");

        DeleteAtom(a);
    }

    /* FindAtom on a non-existent atom → 0. */
    {
        ATOM a = GlobalFindAtomA("DuetOSDefinitelyMissing");
        SmokeOut("[atom_smoke] GlobalFindAtomA(?)  = ");
        SmokeExpect(a == 0, "PASS (not found)\r\n", "FAIL (false positive)\r\n");
    }

    SmokeOut("[atom_smoke] done\r\n");
    SmokeFinish("ring3-atom-smoke");
}
