/* Companion TU isolating the path calls of ntdll_token.c for
 * test_dp_win32_ntdll. */
#include <string.h>

#define __declspec(x) static
#include "../../userland/libs/ntdll/ntdll_token.c"
#undef __declspec

/* which: 0 NtCreateFile(FILE_OPEN_IF), 1 NtOpenFile, 2 NtQueryAttributesFile,
 * 3 NtCreateFile with FILE_DIRECTORY_FILE */
unsigned int dp_ntdll_path_call(int which, void* object_attributes)
{
    HANDLE h = (HANDLE)0;
    unsigned char info[56];
    if (which == 0)
        return (unsigned int)NtCreateFile(&h, 0, object_attributes, (void*)0, (void*)0, 0, 0, 3, 0, (void*)0, 0);
    if (which == 3)
        return (unsigned int)NtCreateFile(&h, 0, object_attributes, (void*)0, (void*)0, 0, 0, 1, 1, (void*)0, 0);
    if (which == 1)
        return (unsigned int)NtOpenFile(&h, 0, object_attributes, (void*)0, 0, 0);
    return (unsigned int)NtQueryAttributesFile(object_attributes, info);
}

/* What NtCreateFile, NtOpenFile and Nt*AttributesFile ask the kernel for: 1, or
 * 0 when the name is refused. */
int dp_ntdll_object_path(void* object_attributes, char path[256])
{
    unsigned length = 0;
    int ends_in_sep = 0;
    return ntdll_object_path(object_attributes, path, &length, &ends_in_sep) == NTSTATUS_SUCCESS &&
           length == strlen(path);
}

/* NtAdjustPrivilegesToken as a program calls it. */
unsigned int dp_ntdll_adjust_privileges(int disable_all, void* new_state, unsigned long buffer_length,
                                        void* previous_state, unsigned long* return_length)
{
    ULONG got = return_length != (unsigned long*)0 ? (ULONG)*return_length : 0;
    const unsigned int st =
        (unsigned int)NtAdjustPrivilegesToken((HANDLE)0, disable_all, new_state, (ULONG)buffer_length, previous_state,
                                              return_length != (unsigned long*)0 ? &got : (ULONG*)0);
    if (return_length != (unsigned long*)0)
        *return_length = (unsigned long)got;
    return st;
}
