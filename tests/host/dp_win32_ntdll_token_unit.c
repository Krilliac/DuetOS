/* Companion TU isolating the path calls of ntdll_token.c for
 * test_dp_win32_ntdll. */
#define __declspec(x) static
#include "../../userland/libs/ntdll/ntdll_token.c"
#undef __declspec

/* which: 0 NtCreateFile(FILE_OPEN_IF), 1 NtOpenFile, 2 NtQueryAttributesFile */
unsigned int dp_ntdll_path_call(int which, void* object_attributes)
{
    HANDLE h = (HANDLE)0;
    unsigned char info[56];
    if (which == 0)
        return (unsigned int)NtCreateFile(&h, 0, object_attributes, (void*)0, (void*)0, 0, 0, 3, 0, (void*)0, 0);
    if (which == 1)
        return (unsigned int)NtOpenFile(&h, 0, object_attributes, (void*)0, 0, 0);
    return (unsigned int)NtQueryAttributesFile(object_attributes, info);
}
