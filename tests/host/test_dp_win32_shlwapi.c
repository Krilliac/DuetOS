/* shlwapi!PathFileExistsW asks about the name it was given: one with no byte
 * form, or too long for the kernel, does not exist. Masking U+0142 to 'B' or
 * cutting the name would ask about another file. */
#define _GNU_SOURCE 1
#include "dp_win32_int80_trap.h"
#include "w2a_c_check.h"

#define size_t shlwapi_size_t
#define __declspec(x) static
#include "../../userland/libs/shlwapi/shlwapi.c"
#undef __declspec
#undef size_t

int main(void)
{
    static const unsigned short kPlain[] = {'C', ':', '\\', 'B', '.', 't', 'x', 't', 0};
    static const unsigned short kNoByte[] = {'C', ':', '\\', 0x0142, '.', 't', 'x', 't', 0};
    static unsigned short longer[300];
    for (int i = 0; i < 299; ++i)
        longer[i] = 'a';
    setvbuf(stdout, (char*)0, _IONBF, 0);
    W2A_EXPECT(dp_int80_trap_install() == 0);
    g_int80_reply = 0; /* every asked-for file exists */
    W2A_EXPECT(PathFileExistsW(kPlain) != 0);
    W2A_EXPECT(g_int80_returned > 0);
    g_int80_returned = 0;
    W2A_EXPECT(PathFileExistsW(kNoByte) == 0);
    W2A_EXPECT(PathFileExistsW(longer) == 0);
    W2A_EXPECT(g_int80_returned == 0);
    return w2a_finish("dp_win32_shlwapi");
}
