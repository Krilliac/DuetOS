/* tests/host/k32_names_mock.h -- what the three kernel32 sources of
 * test_k32_names.c see instead of the kernel. Every path is logged. */
#pragma once

typedef enum
{
    kNothingExists,
    kDirectoryExists, /* every name is a directory */
    kFileExists,      /* every name is a file */
} NameWorld;

extern NameWorld g_world;
extern int g_log_spawn_directory; /* log the child's directory, not its program */
extern const char* g_listed_name; /* the one entry every directory lists */

void name_log(const char* path, int len); /* one path a syscall was given */
void name_log_string(const char* path);
void name_log_full(const char* full); /* a full Win32 name, as its kernel path */
long long name_query(const char* path, int len, unsigned char* info56);
