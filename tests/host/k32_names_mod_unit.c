/* kernel32_interlocked.c (LoadLibrary) for test_k32_names.c. */
#include <string.h>

#include "k32_names_mock.h"

#define DUETOS_K32_MOD_HOST_TEST 1

static unsigned long long sys_dll_base_by_name(const char* name)
{
    (void)name;
    return 0ULL; /* nothing is loaded yet */
}
static unsigned long long sys_dll_load_from_path(const char* name)
{
    name_log_string(name);
    return 0x7FF900000000ULL;
}
long long kernel32_dll_lifecycle(unsigned long long op, unsigned long long a1, unsigned long long a2,
                                 unsigned long long a3)
{
    (void)a2;
    (void)a3;
    return op == 0ULL ? 1LL : op == 5ULL ? (long long)a1 : 0LL;
}

#define __declspec(x)
#include "../../userland/libs/kernel32/kernel32_interlocked.c"
