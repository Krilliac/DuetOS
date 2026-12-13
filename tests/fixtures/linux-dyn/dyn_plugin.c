/*
 * dyn_plugin.c — tiny shared object dlopen()ed by dyn_main.c.
 *
 * Exports one function with a data relocation (a pointer table, so the
 * loader must apply R_X86_64_RELATIVE) and one with a PLT call into libc
 * (so the loader must resolve R_X86_64_JUMP_SLOT / GLOB_DAT against
 * libc.so). Built by tools/build/build-linux-dyn-test.sh with musl-gcc.
 */
#include <string.h>

/* Non-const and exported: the compiler cannot fold reads of it (it may be
 * interposed), so strlen() below stays a real PLT call and the table keeps its
 * R_X86_64_RELATIVE relocations. */
const char* dyn_plugin_table[] = {"plugin-ok", "second"};

int dyn_plugin_add(int a, int b)
{
    return a + b;
}

int dyn_plugin_strlen_first(void)
{
    return (int)strlen(dyn_plugin_table[0]);
}
