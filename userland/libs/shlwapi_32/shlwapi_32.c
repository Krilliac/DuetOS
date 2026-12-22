/* shlwapi_32.c — i386 shlwapi.dll v0 stubs. */
typedef int BOOL;

#include "../common/duet_path.h"

/* PathAppendA over the shared bounded join: FALSE (and an empty buffer) when the
 * result does not fit MAX_PATH. Bytes map one to one onto the wide helper. */
__declspec(dllexport) BOOL __stdcall PathAppendA(char* pszPath, const char* lpszMore)
{
    if (!pszPath || !lpszMore)
        return 0;
    duet_wc path[DUET_MAX_PATH];
    duet_wc more[DUET_MAX_PATH];
    unsigned n = 0;
    for (; n < DUET_MAX_PATH && pszPath[n]; ++n)
        path[n] = (unsigned char)pszPath[n];
    unsigned m = 0;
    for (; m < DUET_MAX_PATH && lpszMore[m]; ++m)
        more[m] = (unsigned char)lpszMore[m];
    if (n >= DUET_MAX_PATH || m >= DUET_MAX_PATH)
    {
        pszPath[0] = 0;
        return 0;
    }
    path[n] = 0;
    more[m] = 0;
    const int ok = duet_path_append(path, more);
    for (unsigned i = 0; i < DUET_MAX_PATH; ++i)
    {
        pszPath[i] = (char)path[i];
        if (!path[i])
            break;
    }
    return ok;
}
