/*
 * userland/libs/ntdll/ntdll_file_name.h
 *
 * The kernel path of an NT file name, for every call of ntdll that takes one.
 * "\??\C:\x" is "\\?\C:\x" of common/duet_win32_path.h, so CreateFile("C:\\x")
 * and NtCreateFile mean the same file. An NT name is complete: "." and ".." in
 * it are refused, not worked out. "\x" without "\??\" is in the kernel's own
 * tree, the root of its objects. "C:\x" and '/' are taken too; Windows refuses
 * them, and they name no other file here.
 */
#pragma once

#include "../common/duet_win32_path.h"

/* Whether the `chars` units at `name` start with `prefix`, in either case. */
static inline unsigned ntdll_name_prefix(const unsigned short* name, unsigned chars, const char* prefix)
{
    unsigned i = 0;
    for (; prefix[i] != '\0'; ++i)
        if (i >= chars || name[i] > 0x7Fu || duet_name_upper((char)name[i]) != duet_name_upper(prefix[i]))
            return 0;
    return i;
}

/* Returns 0 or the NTSTATUS, before any syscall. *ends_in_sep: only the name of
 * a directory may end like that; the path never does. */
// GAP: a name relative to the handle in RootDirectory is refused - revisit when the kernel opens a file relative to a directory handle.
static inline unsigned ntdll_file_name(const void* root_directory, const unsigned short* name, unsigned length_bytes,
                                       char path[DUET_KERNEL_PATH_CAP], unsigned* path_length, int* ends_in_sep)
{
    static const char kRoot[] = "\\\\?\\GLOBALROOT";
    char full[sizeof(kRoot) + DUET_KERNEL_PATH_CAP];
    unsigned chars = length_bytes / 2u;
    path[0] = '\0';
    *path_length = 0;
    if (root_directory != (const void*)0)
        return 0xC0000002u; /* STATUS_NOT_IMPLEMENTED */
    if (name == (const unsigned short*)0 || chars == 0 || (length_bytes & 1u) != 0u)
        return 0xC0000033u; /* STATUS_OBJECT_NAME_INVALID */
    unsigned prefix = ntdll_name_prefix(name, chars, "\\??\\");
    if (prefix == 0)
        prefix = ntdll_name_prefix(name, chars, "\\\\?\\");
    if (prefix == 0)
        prefix = ntdll_name_prefix(name, chars, "\\DosDevices\\");
    const int on_a_drive = prefix != 0 || (chars >= 2 && name[1] == ':');
    if (!on_a_drive && name[0] != '\\' && name[0] != '/')
        return 0xC000003Bu; /* STATUS_OBJECT_PATH_SYNTAX_BAD */
    unsigned n = 0;
    for (; n < (on_a_drive ? 4u : sizeof(kRoot) - 1u); ++n)
        full[n] = kRoot[n];
    for (unsigned i = prefix; i < chars; ++i)
    {
        if (name[i] == 0 || name[i] > 0xFFu) /* no byte form: anything in its place is another file */
            return 0xC0000033u;
        if (n + 1u >= sizeof(full))
            return 0xC0000106u; /* STATUS_NAME_TOO_LONG */
        full[n++] = name[i] == '/' ? '\\' : (char)(unsigned char)name[i];
    }
    full[n] = '\0';
    switch (duet_kernel_path(full, path, ends_in_sep))
    {
    case 0u:
        break;
    case DUET_PATH_TOO_LONG:
        return 0xC0000106u;
    case DUET_PATH_BAD_NAME:
        return 0xC0000033u;
    default:
        return 0xC000003Au; /* STATUS_OBJECT_PATH_NOT_FOUND */
    }
    while (path[*path_length] != '\0')
        ++*path_length;
    return 0u;
}
