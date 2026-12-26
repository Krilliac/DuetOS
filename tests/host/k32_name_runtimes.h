/*
 * tests/host/k32_name_runtimes.h
 *
 * The names of k32_name_cases.h through the calls of a C runtime or of the PE32
 * kernel32, which resolve them on their own. The rule is that of
 * test_k32_names.c: the kernel sees the path of the full name, or nothing.
 */
#pragma once

#include "w2a_c_check.h"

#include "k32_name_cases.h"

static char g_name_seen[4][600];
static int g_name_seen_count = 0;

/* For the mocked syscalls: a path the kernel was given. */
static void name_seen(const char* path, unsigned long long len)
{
    if (g_name_seen_count < 4 && len < sizeof(g_name_seen[0]))
    {
        memcpy(g_name_seen[g_name_seen_count], path, (size_t)len);
        g_name_seen[g_name_seen_count][len] = '\0';
    }
    ++g_name_seen_count;
}

typedef struct
{
    const char* label;
    void (*call)(const char* name);
    int directory; /* takes a name that ends in '\' */
    int parent;    /* the kernel sees the directory that holds the name */
    int limit;     /* longest full name, 0 = only the kernel's limit */
} RuntimeCall;

/* `slot` is where the process keeps its current directory, `reset` puts the
 * mocked files back. */
static void check_runtime_names(const RuntimeCall* calls, int count, char* slot, void (*reset)(void))
{
    static char want[2100];
    static char name[2100];
    int wrong = 0;
    int runs = 0;
    for (int c = 0; c < count; ++c)
    {
        for (int cwd = 0; cwd < NAME_CWDS; ++cwd)
        {
            for (unsigned i = 0; i < NAME_CASES + LONG_LENGTHS; ++i)
            {
                static char full[2100];
                int refused = 0;
                if (i < NAME_CASES)
                {
                    strcpy(name, kNameCases[i].name);
                    strcpy(full, name_case_text(&kNameCases[i], cwd));
                    refused = kNameCases[i].error != 0u;
                }
                else
                {
                    const int length = kLongLengths[i - (unsigned)NAME_CASES];
                    memset(want, 'q', (size_t)length);
                    want[length] = '\0';
                    sprintf(name, ".\\%s", want);
                    sprintf(full, "%s%s", kLongNames[0].full[cwd], want);
                }
                if (calls[c].parent && name_is_pattern(full))
                    refused = 0;
                kpath_of_full(full, want);
                refused = refused || strlen(want) > 255u || (!calls[c].directory && name_ends_in_separator(full));
                refused = refused || (calls[c].limit != 0 && strlen(full) > (size_t)calls[c].limit);
                if (calls[c].parent)
                {
                    char* const cut = strrchr(want, '/');
                    refused = refused || strlen(cut + 1) > 63u;
                    cut[cut == want ? 1 : 0] = '\0';
                }
                reset();
                strcpy(slot, kNameCwds[cwd].win);
                g_name_seen_count = 0;
                calls[c].call(name);
                int right = refused ? g_name_seen_count == 0 : g_name_seen_count != 0;
                for (int s = 0; s < g_name_seen_count && s < 4; ++s)
                    right = right && strcmp(g_name_seen[s], want) == 0;
                ++runs;
                if (!right && ++wrong <= 12)
                    printf("  %s(\"%.70s\") in %s: the kernel saw [%.70s] (%d paths), wanted [%.70s]\n", calls[c].label,
                           name, kNameCwds[cwd].win, g_name_seen_count ? g_name_seen[0] : "", g_name_seen_count,
                           refused ? "" : want);
            }
        }
    }
    printf("%d calls, %d wrong\n", runs, wrong);
    W2A_EXPECT(runs > 300 && wrong == 0);
    slot[0] = '\0';
    reset();
}
