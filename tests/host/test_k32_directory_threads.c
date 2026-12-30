/*
 * tests/host/test_k32_directory_threads.c
 *
 * One thread changes the current directory, another one uses it: it has to see
 * a directory that somebody set, never the start of one with the rest of the
 * other, because DeleteFile("x") would delete a third file then. Real threads
 * on the shipping kernel32_path.c, with directories that fit the slot of the
 * proc-env page and such that only kernel32 knows. Also a tsan test.
 */
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "w2a_c_check.h"

unsigned GetCurrentDirectoryA(unsigned, char*);
int SetCurrentDirectoryA(const char*);
unsigned GetFullPathNameA(const char*, unsigned, char*, char**);
unsigned kernel32_resolve_name(const char* name, char kpath[256], int* ends_in_sep);
unsigned kernel32_path_attributes(const char* kpath);

void SetLastError(unsigned error);
void SetLastError(unsigned error)
{
    (void)error;
}
unsigned kernel32_path_attributes(const char* kpath)
{
    (void)kpath;
    return 0x10u; /* every directory exists */
}

#define DIRECTORIES 4
static char g_directory[DIRECTORIES][260];
static char g_kpath[DIRECTORIES][256];
static int g_stop = 0;

static void fill(int i, const char* start, const char* kstart, char with, int length)
{
    strcpy(g_directory[i], start);
    int n = (int)strlen(start);
    while (n < length)
        g_directory[i][n++] = with;
    g_directory[i][n] = '\0';
    sprintf(g_kpath[i], "%s%s\\x", kstart, g_directory[i] + 2);
    for (char* c = g_kpath[i]; *c; ++c)
        if (*c == '\\')
            *c = '/';
}

static void* change_directory(void* first)
{
    unsigned i = (unsigned)(size_t)first;
    while (!__atomic_load_n(&g_stop, __ATOMIC_RELAXED))
        W2A_EXPECT(SetCurrentDirectoryA(g_directory[i++ % DIRECTORIES]) == 1);
    return NULL;
}

static int known(const char (*set)[260], const char* s)
{
    for (int i = 0; i < DIRECTORIES; ++i)
        if (strcmp(set[i], s) == 0)
            return 1;
    return 0;
}

static void* use_directory(void* rounds)
{
    size_t wrong = 0;
    for (size_t r = (size_t)rounds; r != 0; --r)
    {
        char now[260];
        char kpath[256];
        int separator = 0;
        if (GetCurrentDirectoryA(sizeof(now), now) >= sizeof(now) || !known((const char(*)[260])g_directory, now))
            if (++wrong == 1)
                printf("  GetCurrentDirectory: \"%.250s\"\n", now);
        int right = kernel32_resolve_name("x", kpath, &separator) == 0u;
        int found = 0;
        for (int i = 0; right && i < DIRECTORIES; ++i)
            found |= strcmp(g_kpath[i], kpath) == 0;
        if (!found && ++wrong == 1)
            printf("  \"x\" became \"%.250s\"\n", right ? kpath : "an error");
    }
    return (void*)wrong;
}

int main(void)
{
    fill(0, "C:\\work", "/disk/0", 0, 0);
    fill(1, "D:\\data\\backup\\", "/disk/1", 'b', 120);
    fill(2, "C:\\long\\", "/disk/0", 'c', 200);
    fill(3, "E:\\longer\\", "/disk/2", 'e', 240);
    W2A_EXPECT(SetCurrentDirectoryA(g_directory[0]) == 1);

#if defined(__has_feature)
#if __has_feature(thread_sanitizer)
    const size_t rounds = 20000;
#else
    const size_t rounds = 100000;
#endif
#else
    const size_t rounds = 100000;
#endif
    pthread_t writers[2];
    pthread_t readers[2];
    for (size_t i = 0; i < 2; ++i)
        W2A_EXPECT(pthread_create(&writers[i], NULL, change_directory, (void*)i) == 0);
    for (size_t i = 0; i < 2; ++i)
        W2A_EXPECT(pthread_create(&readers[i], NULL, use_directory, (void*)rounds) == 0);
    size_t wrong = 0;
    for (size_t i = 0; i < 2; ++i)
    {
        void* result = NULL;
        W2A_EXPECT(pthread_join(readers[i], &result) == 0);
        wrong += (size_t)result;
    }
    __atomic_store_n(&g_stop, 1, __ATOMIC_RELAXED);
    for (size_t i = 0; i < 2; ++i)
        W2A_EXPECT(pthread_join(writers[i], NULL) == 0);
    printf("%zu reads, %zu of a directory that nobody set\n", rounds * 4u, wrong);
    W2A_EXPECT(wrong == 0u);
    W2A_EXPECT(use_directory((void*)(size_t)1) == NULL); /* and it stays usable */
    return w2a_finish("k32_directory_threads");
}
