/*
 * tests/host/k32_name_cases.h
 *
 * The name forms for test_k32_names.c: each row gives a name, what
 * GetFullPathName makes of it in three current directories, and the error when
 * DuetOS has no file for it. kpath_of_full() turns a full name into the kernel's.
 */
#pragma once

#include <stdio.h>
#include <string.h>

#define NAME_CWDS 3
static const struct
{
    const char *win, *kpath;
} kNameCwds[NAME_CWDS] = {{"C:\\", "/disk/0"}, {"C:\\work", "/disk/0/work"}, {"D:\\work", "/disk/1/work"}};

typedef struct
{
    const char* name;
    const char* full[NAME_CWDS]; /* a missing one is the same as the first */
    unsigned error;              /* 0, or the Win32 error of every call */
} NameCase;

static const NameCase kNameCases[] = {
    /* The current directory. */
    {"name", {"C:\\name", "C:\\work\\name", "D:\\work\\name"}, 0},
    {".\\name", {"C:\\name", "C:\\work\\name", "D:\\work\\name"}, 0},
    {"./name", {"C:\\name", "C:\\work\\name", "D:\\work\\name"}, 0},
    {".\\sub\\name", {"C:\\sub\\name", "C:\\work\\sub\\name", "D:\\work\\sub\\name"}, 0},
    {"sub\\..\\name", {"C:\\name", "C:\\work\\name", "D:\\work\\name"}, 0},
    {"..\\name", {"C:\\name", "C:\\name", "D:\\name"}, 0},
    {"..\\..\\..\\name", {"C:\\name", "C:\\name", "D:\\name"}, 0},
    {"C:name", {"C:\\name", "C:\\work\\name", "C:\\name"}, 0},
    {"c:sub\\name", {"C:\\sub\\name", "C:\\work\\sub\\name", "C:\\sub\\name"}, 0},
    {"C:..\\name", {"C:\\name", "C:\\name", "C:\\name"}, 0},
    {"C:.\\name", {"C:\\name", "C:\\work\\name", "C:\\name"}, 0},
    {"D:name", {"D:\\name", "D:\\name", "D:\\work\\name"}, 0},
    {"X:name", {"X:\\name"}, 0},
    {"\\name", {"C:\\name", "C:\\name", "D:\\name"}, 0},
    {"\\a\\b", {"C:\\a\\b", "C:\\a\\b", "D:\\a\\b"}, 0},
    {"/a/b", {"C:\\a\\b", "C:\\a\\b", "D:\\a\\b"}, 0},
    {"/tmp/x", {"C:\\tmp\\x", "C:\\tmp\\x", "D:\\tmp\\x"}, 0},
    {"/disk/0/x", {"C:\\disk\\0\\x", "C:\\disk\\0\\x", "D:\\disk\\0\\x"}, 0},
    /* Complete names. */
    {"C:\\name", {"C:\\name"}, 0},
    {"C:\\tmp\\x", {"C:\\tmp\\x"}, 0},
    {"C:/tmp/x", {"C:\\tmp\\x"}, 0},
    {"X:\\tmp\\x", {"X:\\tmp\\x"}, 0},
    {"C:\\etc\\version", {"C:\\etc\\version"}, 0},
    {"C:\\t\\\\keep", {"C:\\t\\keep"}, 0},
    {"C:\\t\\.\\keep", {"C:\\t\\keep"}, 0},
    {"C:\\t\\sub\\..\\keep", {"C:\\t\\keep"}, 0},
    {"C:\\..\\..\\keep", {"C:\\keep"}, 0},
    {"E:\\name", {"E:\\name"}, 0},
    {"Z:\\name", {"Z:\\name"}, 0},
    {"C:\\t\\\xE4.txt", {"C:\\t\\\xE4.txt"}, 0},
    /* Trailing dots, blanks and separators. */
    {"C:\\t\\keep.", {"C:\\t\\keep"}, 0},
    {"C:\\t\\keep ", {"C:\\t\\keep"}, 0},
    {"C:\\t\\keep. . ", {"C:\\t\\keep"}, 0},
    {"C:\\t.\\keep", {"C:\\t\\keep"}, 0},
    {"C:\\t \\keep", {"C:\\t \\keep"}, 0},
    {"C:\\t\\.keep", {"C:\\t\\.keep"}, 0},
    {"keep.", {"C:\\keep", "C:\\work\\keep", "D:\\work\\keep"}, 0},
    {"C:\\t\\keep\\..", {"C:\\t"}, 0},
    {"C:\\t\\keep\\.", {"C:\\t\\keep"}, 0},
    {"C:\\t\\keep\\", {"C:\\t\\keep\\"}, 0},
    {"C:\\t\\keep\\.\\", {"C:\\t\\keep\\"}, 0},
    {"C:\\t\\keep//", {"C:\\t\\keep\\"}, 0},
    /* A last part of blanks and dots goes completely. GetFullPathName answers
     * with the directory, but the name means no entry of it: refused, so that a
     * call does not act on the directory. Blanks alone are no name at all. */
    {" ", {""}, 123},
    {"   ", {""}, 123},
    {"...", {"C:\\", "C:\\work\\", "D:\\work\\"}, 123},
    {". ", {"C:\\", "C:\\work\\", "D:\\work\\"}, 123},
    {" .", {"C:\\", "C:\\work\\", "D:\\work\\"}, 123},
    {".. ", {"C:\\", "C:\\work\\", "D:\\work\\"}, 123},
    {". . .", {"C:\\", "C:\\work\\", "D:\\work\\"}, 123},
    {".\\ ", {"C:\\", "C:\\work\\", "D:\\work\\"}, 123},
    {"C: ", {"C:\\", "C:\\work\\", "C:\\"}, 123},
    {"C:...", {"C:\\", "C:\\work\\", "C:\\"}, 123},
    {"D: ", {"D:\\", "D:\\", "D:\\work\\"}, 123},
    {"\\ ", {"C:\\", "C:\\", "D:\\"}, 123},
    {"/...", {"C:\\", "C:\\", "D:\\"}, 123},
    {"C:\\ ", {"C:\\"}, 123},
    {"C:\\t\\ ", {"C:\\t\\"}, 123},
    {"C:\\t\\...", {"C:\\t\\"}, 123},
    {"C:\\t\\. .", {"C:\\t\\"}, 123},
    {"C:\\t\\keep\\.. ", {"C:\\t\\keep\\"}, 123},
    {"\\\\.\\C:\\t\\ ", {"\\\\.\\C:\\t\\"}, 123},
    {"//?/C:/t/...", {"\\\\?\\C:\\t\\"}, 123},
    {"\\\\.\\GLOBALROOT\\tmp\\ ", {"\\\\.\\GLOBALROOT\\tmp\\"}, 123},
    {"\\\\?\\C:\\t\\ ", {"\\\\?\\C:\\t\\ "}, 0}, /* nothing goes behind this prefix */
    {"\\\\?\\C:\\t\\...", {"\\\\?\\C:\\t\\..."}, 0},
    {"C:\\t\\ \\x", {"C:\\t\\ \\x"}, 0},
    {" \\x", {"C:\\ \\x", "C:\\work\\ \\x", "D:\\work\\ \\x"}, 0},
    {"C:\\t\\...\\x", {"C:\\t\\...\\x"}, 0},
    {"C:", {"C:\\", "C:\\work", "C:\\"}, 0},
    {".", {"C:\\", "C:\\work", "D:\\work"}, 0},
    {"\\", {"C:\\", "C:\\", "D:\\"}, 0},
    /* The long prefix takes the rest as it is. */
    {"\\\\?\\C:\\t\\x", {"\\\\?\\C:\\t\\x"}, 0},
    {"\\\\?\\c:\\t\\x", {"\\\\?\\c:\\t\\x"}, 0},
    {"\\\\?\\C:\\t\\keep.", {"\\\\?\\C:\\t\\keep."}, 0},
    {"\\\\?\\C:\\t\\NUL", {"\\\\?\\C:\\t\\NUL"}, 0},
    {"\\\\?\\X:\\tmp\\x", {"\\\\?\\X:\\tmp\\x"}, 0},
    {"\\\\?\\C:name", {"\\\\?\\C:name"}, 123},
    {"\\\\?\\C:/t/x", {"\\\\?\\C:/t/x"}, 123},
    {"\\\\?\\C:\\t\\..\\x", {"\\\\?\\C:\\t\\..\\x"}, 123},
    {"\\\\?\\C:\\t\\\\x", {"\\\\?\\C:\\t\\\\x"}, 123},
    {"\\\\?\\keep", {"\\\\?\\keep"}, 2},
    {"\\\\?\\UNC\\server\\share", {"\\\\?\\UNC\\server\\share"}, 53},
    {"\\\\?\\unc\\server\\share\\x", {"\\\\?\\unc\\server\\share\\x"}, 53},
    {"//?/C:/t/./x.", {"\\\\?\\C:\\t\\x"}, 0},
    /* The kernel's own tree, by the name Windows has for such a root. */
    {"\\\\?\\GLOBALROOT\\etc\\version", {"\\\\?\\GLOBALROOT\\etc\\version"}, 0},
    {"\\\\?\\GLOBALROOT\\tmp\\..\\x", {"\\\\?\\GLOBALROOT\\tmp\\..\\x"}, 123},
    /* Devices. */
    {"\\\\.\\C:\\t\\x", {"\\\\.\\C:\\t\\x"}, 0},
    {"\\\\.\\C:\\t\\..\\x.", {"\\\\.\\C:\\x"}, 0},
    {"\\\\.\\C:", {"\\\\.\\C:"}, 2},
    {"\\\\.\\PhysicalDrive0", {"\\\\.\\PhysicalDrive0"}, 2},
    {"\\\\.\\UNC\\server\\share\\x", {"\\\\.\\UNC\\server\\share\\x"}, 53},
    {"NUL", {"\\\\.\\NUL"}, 2},
    {"nul.txt", {"\\\\.\\nul"}, 2},
    {"C:\\t\\con", {"\\\\.\\con"}, 2},
    {"C:com1:", {"\\\\.\\com1"}, 2},
    {"sub/LPT9 .log", {"\\\\.\\LPT9"}, 2},
    {"COM\xB9", {"\\\\.\\COM\xB9"}, 2},
    {"C:\\COM0", {"C:\\COM0"}, 0},
    {"C:\\COM10", {"C:\\COM10"}, 0},
    {"C:\\nullify", {"C:\\nullify"}, 0},
    {"C:\\NUL\\x", {"C:\\NUL\\x"}, 0},
    /* Other computers, and drives that DuetOS does not have. */
    {"\\\\server\\share\\x", {"\\\\server\\share\\x"}, 53},
    {"\\\\server\\share\\sub\\..\\x", {"\\\\server\\share\\x"}, 53},
    {"\\\\server\\share\\..\\..\\x", {"\\\\server\\share\\x"}, 53},
    {"//server/share/x", {"\\\\server\\share\\x"}, 53},
    {"\\\\tmp\\x", {"\\\\tmp\\x"}, 53},
    {"\\\\t\\keep", {"\\\\t\\keep"}, 53},
    {"\\\\server", {"\\\\server"}, 53},
    {"A:\\x", {"A:\\x"}, 3},
    {"b:x", {"B:\\x"}, 3},
    /* Characters no file name has. */
    {"C:\\t\\keep\\*", {"C:\\t\\keep\\*"}, 123},
    {"C:\\a*\\b", {"C:\\a*\\b"}, 123},
    {"C:\\*\\", {"C:\\*\\"}, 123},
    {"C:\\t\\a?", {"C:\\t\\a?"}, 123},
    {"*", {"C:\\*", "C:\\work\\*", "D:\\work\\*"}, 123},
    {"\\\\?\\C:\\t\\*", {"\\\\?\\C:\\t\\*"}, 123},
    {"C:\\t\\a:b", {"C:\\t\\a:b"}, 123},
    {"C:\\t\\a|b", {"C:\\t\\a|b"}, 123},
    {"C:\\t\\a\tb", {"C:\\t\\a\tb"}, 123},
};
#define NAME_CASES (sizeof(kNameCases) / sizeof(kNameCases[0]))

static const char* name_case_full(const NameCase* c, int cwd)
{
    return c->full[cwd] ? c->full[cwd] : c->full[0];
}

/* name_case_full where the text is only looked at: something for a name that has
 * no full one. */
static const char* name_case_text(const NameCase* c, int cwd)
{
    const char* const full = name_case_full(c, cwd);
    return full[0] ? full : "C:\\no-name";
}

/* The kernel path of a full name: drive X: is C:, C: is /disk/0, D: /disk/1 and
 * so on. Written apart from the product's code. */
static void kpath_of_full(const char* full, char* out)
{
    const char* p = full;
    if (strncmp(p, "\\\\", 2u) == 0)
        p += 4;
    if (strncmp(p, "GLOBALROOT", 10u) == 0)
    {
        p += 10;
        out[0] = '\0';
    }
    else
    {
        const int letter = p[0] & ~0x20;
        sprintf(out, "/disk/%d", letter == 'X' ? 0 : letter - 'C');
        p += 2;
    }
    strcat(out, p);
    for (char* c = out; *c; ++c)
        if (*c == '\\')
            *c = '/';
    while (out[0] && out[1] && out[strlen(out) - 1u] == '/')
        out[strlen(out) - 1u] = '\0';
}

static int name_ends_in_separator(const char* full)
{
    return full[strlen(full) - 1u] == '\\';
}

/* The last part has a wildcard and no other part has: a pattern for FindFirstFile,
 * a bad name for everybody else. */
static int name_is_pattern(const char* full)
{
    const char* const leaf = strrchr(full, '\\') + 1;
    const char* const wild = strpbrk(strncmp(full, "\\\\?\\", 4u) == 0 ? full + 4 : full, "*?");
    return wild != (const char*)0 && wild >= leaf;
}

static void name_to_wide(const char* in, unsigned short* out)
{
    do
        *out++ = (unsigned char)*in;
    while (*in++);
}

/* Long names: 'q' x length behind each of these. The kernel takes 255 bytes. */
static const struct
{
    const char* prefix;
    const char* full[NAME_CWDS];
} kLongNames[] = {
    {".\\", {"C:\\", "C:\\work\\", "D:\\work\\"}},
    {"", {"C:\\", "C:\\work\\", "D:\\work\\"}},
    {"C:", {"C:\\", "C:\\work\\", "C:\\"}},
    {"C:\\", {"C:\\", "C:\\", "C:\\"}},
    {"\\", {"C:\\", "C:\\", "D:\\"}},
    {"sub\\..\\", {"C:\\", "C:\\work\\", "D:\\work\\"}},
    {"\\\\?\\C:\\", {"\\\\?\\C:\\", "\\\\?\\C:\\", "\\\\?\\C:\\"}},
};
static const int kLongLengths[] = {53,  54,  55,  62,  63,  64,  65,  127,  128,  241,  242, 243,
                                   244, 246, 247, 248, 249, 250, 251, 255,  256,  257,  259, 260,
                                   261, 300, 510, 519, 520, 521, 700, 1022, 1023, 1024, 1500};
#define LONG_NAMES (sizeof(kLongNames) / sizeof(kLongNames[0]))
#define LONG_LENGTHS (sizeof(kLongLengths) / sizeof(kLongLengths[0]))
