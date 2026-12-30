/*
 * stdio_smoke — exercise msvcrt FILE-based I/O.
 *
 * Probes the C-style stdio surface that comes from msvcrt /
 * ucrtbase. Real PEs that link MSVC pull these implicitly:
 *   fopen / fclose / fread / fwrite
 *   fseek / ftell / rewind
 *   fgets / fputs
 *   feof / ferror
 *   sprintf / snprintf  (variadic — separate test)
 *
 * Targets the existing /etc/version ramfs entry — known to
 * exist and have non-zero contents.
 */
#include "smoke_common.h"
#include <stdio.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[stdio_smoke] starting\r\n");

    FILE* f = fopen("\\\\?\\GLOBALROOT\\etc\\version", "rb");
    SmokeOut("[stdio_smoke] fopen(/etc/version) = ");
    if (f == NULL)
    {
        SmokeFail("FAIL\r\n");
        SmokeOut("[stdio_smoke] done\r\n");
        SmokeAbort("ring3-stdio-smoke", "fopen");
    }
    SmokeOut("PASS\r\n");

    /* fread some bytes. */
    char buf[64] = {0};
    size_t got = fread(buf, 1, 32, f);
    SmokeOut("[stdio_smoke] fread (32B)        = ");
    SmokeExpect(got > 0, "PASS\r\n", "FAIL\r\n");

    /* fseek + ftell. */
    int ok = fseek(f, 0, SEEK_END);
    long pos = ftell(f);
    SmokeOut("[stdio_smoke] fseek + ftell      = ");
    SmokeExpect(ok == 0 && pos > 0, "PASS\r\n", "FAIL\r\n");

    /* rewind + ftell. */
    rewind(f);
    long pos0 = ftell(f);
    SmokeOut("[stdio_smoke] rewind + ftell     = ");
    SmokeExpect(pos0 == 0, "PASS\r\n", "FAIL\r\n");

    /* feof — should be FALSE before reading. */
    SmokeOut("[stdio_smoke] feof (start)       = ");
    SmokeExpect(!feof(f), "PASS\r\n", "FAIL\r\n");

    fclose(f);
    SmokeOut("[stdio_smoke] fclose             = returned\r\n");

    /* fopen on missing file. */
    FILE* nf = fopen("\\\\?\\GLOBALROOT\\does_not_exist.txt", "rb");
    SmokeOut("[stdio_smoke] fopen(missing)     = ");
    SmokeExpect(nf == NULL, "PASS (NULL, as expected)\r\n", "FAIL\r\n");
    if (nf)
        fclose(nf);

    SmokeOut("[stdio_smoke] done\r\n");
    SmokeFinish("ring3-stdio-smoke");
}
