/*
 * crt_smoke — exercise msvcrt / ucrtbase C-runtime functions.
 *
 * Probes the C-stdlib functions every PE built with MSVC links
 * against. These are imported from msvcrt.dll / ucrtbase.dll
 * and used everywhere — string ops, memory ops, sort, search:
 *   memcpy / memmove / memset / memcmp
 *   strcmp / strncmp / strlen / strcpy / strncpy / strcat
 *   strchr / strrchr / strstr
 *   qsort / bsearch
 *   atoi / itoa
 *   abs / labs
 *
 * Each call is checked against known reference output. Pure
 * computation tests are followed by checks of the public CRT ABI.
 */
#include "smoke_common.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <time.h>

static int int_cmp(const void* a, const void* b)
{
    int ia = *(const int*)a;
    int ib = *(const int*)b;
    return (ia > ib) - (ia < ib);
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[crt_smoke] starting\r\n");

    /* memcpy / memcmp. */
    {
        char a[8] = "abcdefg";
        char b[8] = {0};
        memcpy(b, a, 8);
        SmokeOut("[crt_smoke] memcpy + memcmp     = ");
        SmokeExpect(memcmp(a, b, 8) == 0, "PASS\r\n", "FAIL\r\n");
    }

    /* memmove with overlap. */
    {
        char buf[10] = "hello";
        memmove(buf + 1, buf, 5);
        SmokeOut("[crt_smoke] memmove(overlap)    = ");
        SmokeExpect(buf[0] == 'h' && buf[1] == 'h' && buf[2] == 'e' && buf[5] == 'o', "PASS\r\n", "FAIL\r\n");
    }

    /* memset. */
    {
        char buf[8];
        memset(buf, 0xAB, 8);
        int ok = 1;
        for (int i = 0; i < 8; ++i)
            if ((unsigned char)buf[i] != 0xAB)
                ok = 0;
        SmokeOut("[crt_smoke] memset(0xAB)        = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    /* strcmp / strncmp / strlen. */
    SmokeOut("[crt_smoke] strlen(\"hello\")     = ");
    SmokeExpect(strlen("hello") == 5, "PASS\r\n", "FAIL\r\n");
    SmokeOut("[crt_smoke] strcmp eq/diff      = ");
    SmokeExpect(strcmp("a", "a") == 0 && strcmp("a", "b") < 0, "PASS\r\n", "FAIL\r\n");
    SmokeOut("[crt_smoke] strncmp 3 chars     = ");
    SmokeExpect(strncmp("hello", "help!", 3) == 0 && strncmp("hello", "help!", 4) != 0, "PASS\r\n", "FAIL\r\n");

    /* strcpy / strcat. */
    {
        char buf[16] = {0};
        strcpy(buf, "hello");
        strcat(buf, " world");
        SmokeOut("[crt_smoke] strcpy + strcat     = ");
        SmokeExpect(strcmp(buf, "hello world") == 0, "PASS\r\n", "FAIL\r\n");
    }

    /* strchr / strrchr / strstr. */
    SmokeOut("[crt_smoke] strchr('l')         = ");
    {
        const char* p = strchr("hello", 'l');
        SmokeExpect(p != NULL && *p == 'l' && (p - "hello") == 2, "PASS\r\n", "FAIL\r\n");
    }
    SmokeOut("[crt_smoke] strrchr('l')        = ");
    {
        const char* p = strrchr("hello", 'l');
        SmokeExpect(p != NULL && (p - "hello") == 3, "PASS\r\n", "FAIL\r\n");
    }
    SmokeOut("[crt_smoke] strstr(\"lo wo\")    = ");
    {
        const char* p = strstr("hello world", "lo wo");
        SmokeExpect(p != NULL && (p - "hello world") == 3, "PASS\r\n", "FAIL\r\n");
    }

    /* atoi / abs. */
    SmokeOut("[crt_smoke] atoi(\"-42\")        = ");
    SmokeExpect(atoi("-42") == -42, "PASS\r\n", "FAIL\r\n");
    SmokeOut("[crt_smoke] abs(-7)             = ");
    SmokeExpect(abs(-7) == 7, "PASS\r\n", "FAIL\r\n");

    /* qsort + bsearch. */
    {
        int arr[6] = {3, 1, 4, 1, 5, 9};
        qsort(arr, 6, sizeof(int), int_cmp);
        int sorted = arr[0] == 1 && arr[1] == 1 && arr[2] == 3 && arr[3] == 4 && arr[4] == 5 && arr[5] == 9;
        SmokeOut("[crt_smoke] qsort               = ");
        SmokeExpect(sorted, "PASS\r\n", "FAIL\r\n");

        int needle = 4;
        int* found = (int*)bsearch(&needle, arr, 6, sizeof(int), int_cmp);
        SmokeOut("[crt_smoke] bsearch(4)          = ");
        SmokeExpect(found != NULL && *found == 4, "PASS\r\n", "FAIL\r\n");
    }

    HMODULE crt = GetModuleHandleA("msvcrt.dll");
    typedef FILE*(__cdecl * IobFunc)(void);
    FILE* iob_base = crt ? (FILE*)(uintptr_t)GetProcAddress(crt, "_iob") : NULL;
    IobFunc get_iob = crt ? (IobFunc)(void (*)(void))GetProcAddress(crt, "__iob_func") : NULL;
    _Static_assert(sizeof(FILE) == 48, "classic x64 MSVCRT FILE stride");
    if (!iob_base || !get_iob || get_iob() != iob_base || _fileno(&iob_base[0]) != 0 || _fileno(&iob_base[1]) != 1 ||
        _fileno(&iob_base[2]) != 2)
    {
        SmokeFail("[crt_smoke] FAIL _iob / __iob_func standard streams\r\n");
        SmokeFinish("ring3-crt-smoke");
    }

    const struct tm date = {.tm_sec = 45,
                            .tm_min = 30,
                            .tm_hour = 15,
                            .tm_mday = 1,
                            .tm_mon = 11,
                            .tm_year = 126,
                            .tm_wday = 2,
                            .tm_yday = 334};
    static const char expected[] = "2026-12-01 15:30:45 Tue Dec % ";
    char formatted[sizeof(expected)];
    memset(formatted, 0x7F, sizeof(formatted));
    if (strftime(formatted, sizeof(formatted), "%Y-%m-%d %H:%M:%S %a %b %% ", &date) != sizeof(expected) - 1 ||
        memcmp(formatted, expected, sizeof(expected)) != 0)
    {
        SmokeFail("[crt_smoke] FAIL strftime length or text\r\n");
        SmokeFinish("ring3-crt-smoke");
    }

    SmokeOut("[crt_smoke] done\r\n");
    SmokeFinish("ring3-crt-smoke");
}
