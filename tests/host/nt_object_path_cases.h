/* Object names as native programs pass them to NtCreate* / NtOpen*, and what the
 * kernel's name table must be asked for. Both ntdll DLLs are run over them. */
#pragma once

#define NT_X10 "xxxxxxxxxx"
#define NT_X63 NT_X10 NT_X10 NT_X10 NT_X10 NT_X10 NT_X10 "xxx"

struct NtPathCase
{
    const char* path;
    const char* name;    /* 0: the kernel must not be asked */
    unsigned int status; /* of a create */
};

static const struct NtPathCase kNtPaths[] = {
    {"One", "One", 0u},
    {"Global\\One", "Global\\One", 0u},
    {"\\BaseNamedObjects\\One", "One", 0u},
    {"\\basenamedobjects\\One", "One", 0u},
    {"\\Sessions\\1\\BaseNamedObjects\\One", "One", 0u},
    {"\\BaseNamedObjects\\Global\\One", "Global\\One", 0u},
    {"\\Sessions\\1\\BaseNamedObjects\\Local\\One", "Local\\One", 0u},
    /* The limit of 63 characters is for the name, not for the path. */
    {"\\Sessions\\1\\BaseNamedObjects\\" NT_X63, NT_X63, 0u},
    {"\\Sessions\\1\\BaseNamedObjects\\" NT_X63 "x", 0, 0xC0000033u /* STATUS_OBJECT_NAME_INVALID */},
    {"\\BaseNamedObjects\\", 0, 0xC0000033u},
    {"\\BaseNamedObjects", 0, 0xC000003Au /* STATUS_OBJECT_PATH_NOT_FOUND */},
    {"\\Sessions\\\\BaseNamedObjects\\One", 0, 0xC000003Au},
    {"\\Sessions\\1x\\BaseNamedObjects\\One", 0, 0xC000003Au},
    {"\\Sessions\\1", 0, 0xC000003Au},
    {"\\KernelObjects\\One", 0, 0xC000003Au},
    {"\\BaseNamedObjects\\Dir\\One", 0, 0xC000003Au},
    {"\\", 0, 0xC000003Au},
    /* kernel32 passes U+00FC as the byte 0xFC. */
    {"\\BaseNamedObjects\\Gr\xFC" "n", "Gr\xFC" "n", 0u},
};

/* The path as UTF-16 without a terminator; returns its length in characters. */
static unsigned int nt_path_widen(const char* path, unsigned short* out)
{
    unsigned int n = 0;
    for (; path[n] != 0; ++n)
        out[n] = (unsigned char)path[n];
    return n;
}
