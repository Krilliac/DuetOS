/*
 * tests/host/test_k32_names.c
 *
 * Every PE32+ kernel32 call that takes a file or directory name, over every
 * name form of k32_name_cases.h, in three current directories. The shipping
 * sources are linked as they are (k32_names_*_unit.c); only the syscalls are
 * replaced, and those log each path they are given.
 *
 * The rule: the kernel sees the path of GetFullPathName's answer, or the call
 * fails with a Win32 error and the kernel sees nothing. A cut, prefixed or raw
 * name shows up in the log whichever call it came through.
 */
#include <stdlib.h>

#include "w2a_c_check.h"

#include "k32_name_cases.h"
#include "k32_names_mock.h"

typedef unsigned short W;
typedef void* H;
#define BAD_HANDLE ((H)(long long)-1)

int DeleteFileA(const char*);
int DeleteFileW(const W*);
int MoveFileA(const char*, const char*);
int MoveFileW(const W*, const W*);
int MoveFileExA(const char*, const char*, unsigned);
int MoveFileExW(const W*, const W*, unsigned);
int MoveFileWithProgressW(const W*, const W*, void*, void*, unsigned);
int CopyFileA(const char*, const char*, int);
int CopyFileW(const W*, const W*, int);
int CopyFileExW(const W*, const W*, void*, void*, int*, unsigned);
long CopyFile2(const W*, const W*, void*);
int ReplaceFileW(const W*, const W*, const W*, unsigned, void*, void*);
unsigned GetFileAttributesA(const char*);
unsigned GetFileAttributesW(const W*);
int GetFileAttributesExA(const char*, int, void*);
int GetFileAttributesExW(const W*, int, void*);
int SetFileAttributesA(const char*, unsigned);
int SetFileAttributesW(const W*, unsigned);
int CreateDirectoryA(const char*, void*);
int CreateDirectoryW(const W*, void*);
int CreateDirectoryExW(const W*, const W*, void*);
int RemoveDirectoryA(const char*);
int RemoveDirectoryW(const W*);
int SetCurrentDirectoryA(const char*);
int SetCurrentDirectoryW(const W*);
unsigned GetCurrentDirectoryA(unsigned, char*);
H FindFirstFileA(const char*, void*);
H FindFirstFileW(const W*, void*);
H FindFirstFileExA(const char*, int, void*, int, void*, unsigned);
H FindFirstFileExW(const W*, int, void*, int, void*, unsigned);
int CreateProcessA(const char*, char*, void*, void*, int, unsigned, void*, const char*, void*, void*);
int CreateProcessW(const W*, W*, void*, void*, int, unsigned, void*, const W*, void*, void*);
unsigned SearchPathW(const W*, const W*, const W*, unsigned, W*, W**);
unsigned GetLongPathNameW(const W*, W*, unsigned);
unsigned GetShortPathNameW(const W*, W*, unsigned);
unsigned GetFullPathNameA(const char*, unsigned, char*, char**);
unsigned GetFullPathNameW(const W*, unsigned, W*, W**);
unsigned GetTempFileNameA(const char*, const char*, unsigned, char*);
unsigned GetTempFileNameW(const W*, const W*, unsigned, W*);
int GetVolumePathNameW(const W*, W*, unsigned);
H CreateFileA(const char*, unsigned, unsigned, void*, unsigned, unsigned, H);
H CreateFileW(const W*, unsigned, unsigned, void*, unsigned, unsigned, H);
H CreateFile2(const W*, unsigned, unsigned, unsigned, void*);
void* LoadLibraryA(const char*);
void* LoadLibraryW(const W*);
void* LoadLibraryExA(const char*, void*, unsigned);
void* LoadLibraryExW(const W*, void*, unsigned);

/* ---- what the three units and the other kernel32 sources provide --------- */

NameWorld g_world = kNothingExists;
int g_log_spawn_directory = 0;
const char* g_listed_name = "";

/* The second name of a move or a copy; it is not logged. */
#define OTHER "C:\\zz"
#define OTHER_KPATH "/disk/0/zz"
static const W kOtherW[] = {'C', ':', '\\', 'z', 'z', 0};

static char g_seen[8][2100];
static int g_seen_count = 0;

void name_log(const char* path, int len)
{
    if (len == (int)strlen(OTHER_KPATH) && memcmp(path, OTHER_KPATH, (size_t)len) == 0)
        return;
    if (g_seen_count < 8)
    {
        memcpy(g_seen[g_seen_count], path, (size_t)len);
        g_seen[g_seen_count][len] = '\0';
    }
    ++g_seen_count;
}
void name_log_string(const char* path)
{
    name_log(path, (int)strlen(path));
}
void name_log_full(const char* full)
{
    char kpath[2100];
    kpath_of_full(full, kpath);
    name_log_string(kpath);
}
long long name_query(const char* path, int len, unsigned char* info56)
{
    name_log(path, len);
    memset(info56, 0, 56u);
    if (g_world == kNothingExists)
        return -1;
    info56[48] = g_world == kDirectoryExists ? 0x10u : 0x80u;
    return 0;
}

void SetLastError(unsigned error)
{
    g_w2a_last_error = error;
}
unsigned GetLastError(void)
{
    return g_w2a_last_error;
}
void* VirtualAlloc(void* at, unsigned long long size, unsigned type, unsigned protect)
{
    (void)at;
    (void)type;
    (void)protect;
    return calloc(1u, (size_t)size);
}
int VirtualFree(void* at, unsigned long long size, unsigned type)
{
    (void)size;
    (void)type;
    free(at);
    return 1;
}
int NtClose(H handle)
{
    (void)handle;
    return 0;
}
unsigned long long GetTickCount64(void)
{
    return 0ULL;
}
long long kernel32_pipe_state(H h, void* buf, unsigned cap, unsigned out[4])
{
    (void)h;
    (void)buf;
    (void)cap;
    memset(out, 0, 4u * sizeof(out[0]));
    return -1;
}
void Sleep(unsigned ms)
{
    (void)ms;
}
long long kernel32_pipe_ext_op(unsigned long long op, unsigned long long a, unsigned long long b);
long long kernel32_pipe_ext_op(unsigned long long op, unsigned long long a, unsigned long long b)
{
    (void)op;
    (void)a;
    (void)b;
    return 1;
}
unsigned long RtlNtStatusToDosError(int status)
{
    return (unsigned long)(unsigned)status;
}
void kernel32_console_vt_observe(H h, const void* buf, unsigned len)
{
    (void)h;
    (void)buf;
    (void)len;
}
void kernel32_critsec_leave_owned(void* cs)
{
    (void)cs;
}
void EnterCriticalSection(void* cs)
{
    (void)cs;
}
void LeaveCriticalSection(void* cs)
{
    (void)cs;
}
void kernel32_note_module_path(unsigned long long base, const char* subpath)
{
    (void)base;
    (void)subpath;
}
int kernel32_module_came_from(unsigned long long base, const char* subpath)
{
    (void)base;
    (void)subpath;
    return 1;
}
/* The program is C:\work\app.exe. */
unsigned GetModuleFileNameW(H module, W* out, unsigned cap)
{
    (void)module;
    (void)cap;
    name_to_wide("X:\\work\\app.exe", out);
    return 15u;
}
unsigned GetModuleFileNameA(H module, char* out, unsigned cap)
{
    (void)module;
    (void)cap;
    strcpy(out, "X:\\work\\app.exe");
    return 15u;
}
unsigned GetEnvironmentVariableW(const W* name, W* out, unsigned cap)
{
    (void)name;
    (void)out;
    (void)cap;
    return 0u;
}

/* ---- the calls ----------------------------------------------------------- */

static unsigned char g_data[600];

typedef int (*RunFn)(const char* a, const W* w);
#define RUN(fn, expression)                                                                                            \
    static int fn(const char* a, const W* w)                                                                           \
    {                                                                                                                  \
        (void)a;                                                                                                       \
        (void)w;                                                                                                       \
        return (expression);                                                                                           \
    }
#define NONE 0xFFFFFFFFu

RUN(delete_a, DeleteFileA(a))
RUN(delete_w, DeleteFileW(w))
RUN(move_from_a, MoveFileA(a, OTHER))
RUN(move_from_w, MoveFileW(w, kOtherW))
RUN(move_to_a, MoveFileA(OTHER, a))
RUN(move_to_w, MoveFileW(kOtherW, w))
RUN(move_ex_a, MoveFileExA(a, a, 1u))
RUN(move_ex_w, MoveFileExW(w, w, 1u))
RUN(move_progress_w, MoveFileWithProgressW(w, w, 0, 0, 0u))
RUN(copy_from_a, CopyFileA(a, OTHER, 0))
RUN(copy_from_w, CopyFileW(w, kOtherW, 0))
RUN(copy_to_a, CopyFileA(OTHER, a, 0))
RUN(copy_to_w, CopyFileW(kOtherW, w, 0))
RUN(copy_ex_w, CopyFileExW(w, kOtherW, 0, 0, 0, 0u))
RUN(copy_2, CopyFile2(kOtherW, w, 0) == 0)
RUN(attributes_a, GetFileAttributesA(a) != NONE)
RUN(attributes_w, GetFileAttributesW(w) != NONE)
RUN(attributes_ex_a, GetFileAttributesExA(a, 0, g_data))
RUN(attributes_ex_w, GetFileAttributesExW(w, 0, g_data))
RUN(set_attributes_a, SetFileAttributesA(a, 1u))
RUN(set_attributes_w, SetFileAttributesW(w, 1u))
RUN(mkdir_a, CreateDirectoryA(a, 0))
RUN(mkdir_w, CreateDirectoryW(w, 0))
RUN(mkdir_ex_w, CreateDirectoryExW(kOtherW, w, 0))
RUN(rmdir_a, RemoveDirectoryA(a))
RUN(rmdir_w, RemoveDirectoryW(w))
RUN(find_a, FindFirstFileA(a, g_data) != BAD_HANDLE)
RUN(find_w, FindFirstFileW(w, g_data) != BAD_HANDLE)
RUN(find_ex_a, FindFirstFileExA(a, 0, g_data, 0, 0, 0u) != BAD_HANDLE)
RUN(find_ex_w, FindFirstFileExW(w, 0, g_data, 0, 0, 0u) != BAD_HANDLE)
RUN(program_a, CreateProcessA(a, 0, 0, 0, 0, 0u, 0, 0, 0, 0))
RUN(program_w, CreateProcessW(w, 0, 0, 0, 0, 0u, 0, 0, 0, 0))
RUN(long_path_w, GetLongPathNameW(w, (W*)g_data, 1u) != 0u)
RUN(short_path_w, GetShortPathNameW(w, (W*)g_data, 1u) != 0u)
RUN(search_w, SearchPathW(0, w, 0, 0u, 0, 0) != 0u)
RUN(open_a, CreateFileA(a, 0x80000000u, 1u, 0, 3u, 0u, 0) != BAD_HANDLE)
RUN(open_w, CreateFileW(w, 0x80000000u, 1u, 0, 3u, 0u, 0) != BAD_HANDLE)
RUN(open_2, CreateFile2(w, 0x80000000u, 1u, 3u, 0) != BAD_HANDLE)
RUN(create_new_a, CreateFileA(a, 0x40000000u, 0u, 0, 1u, 0u, 0) != BAD_HANDLE)
RUN(create_always_a, CreateFileA(a, 0x40000000u, 0u, 0, 2u, 0u, 0) != BAD_HANDLE)
RUN(create_always_w, CreateFileW(w, 0x40000000u, 0u, 0, 2u, 0u, 0) != BAD_HANDLE)
RUN(open_always_a, CreateFileA(a, 0x40000000u, 0u, 0, 4u, 0u, 0) != BAD_HANDLE)
RUN(open_directory_a, CreateFileA(a, 0x80000000u, 1u, 0, 3u, 0x02000000u, 0) != BAD_HANDLE)
RUN(open_directory_w, CreateFileW(w, 0x80000000u, 1u, 0, 4u, 0x02000000u, 0) != BAD_HANDLE)
RUN(truncate_a, CreateFileA(a, 0x40000000u, 0u, 0, 5u, 0u, 0) != BAD_HANDLE)

/* The directory of a child, in the form in which the child gets it. */
static int directory_a(const char* a, const W* w)
{
    (void)w;
    g_log_spawn_directory = 1;
    const int ok = CreateProcessA(OTHER, 0, 0, 0, 0, 0u, 0, a, 0, 0);
    g_log_spawn_directory = 0;
    return ok;
}
static int directory_w(const char* a, const W* w)
{
    (void)a;
    g_log_spawn_directory = 1;
    const int ok = CreateProcessW(kOtherW, 0, 0, 0, 0, 0u, 0, w, 0, 0);
    g_log_spawn_directory = 0;
    return ok;
}

/* What is current afterwards has to be the directory that was looked up. */
static int chdir_done(int ok)
{
    char now[1100] = "";
    if (ok && GetCurrentDirectoryA(sizeof(now), now) < sizeof(now))
        name_log_full(now);
    return ok;
}
RUN(chdir_a, chdir_done(SetCurrentDirectoryA(a)))
RUN(chdir_w, chdir_done(SetCurrentDirectoryW(w)))

/* GetTempFileName opens nothing: its answer has to be a name in the directory. */
static int temp_done(unsigned id, char* path)
{
    char* const cut = strrchr(path, '\\');
    if (id == 0u || !cut || strcmp(cut, "\\pre0001.tmp") != 0)
        return 0;
    *cut = '\0';
    if (strlen(path) <= 2u || path[strlen(path) - 1u] == ':')
        strcat(path, "\\");
    name_log_full(path);
    return 1;
}
static int temp_a(const char* a, const W* w)
{
    char out[260] = "";
    (void)w;
    return temp_done(GetTempFileNameA(a, "prefix", 1u, out), out);
}
static int temp_w(const char* a, const W* w)
{
    static const W kPrefix[] = {'p', 'r', 'e', 0};
    W out[260] = {0};
    char narrow[260];
    (void)a;
    const unsigned id = GetTempFileNameW(w, kPrefix, 1u, out);
    for (int i = 0; i < 260; ++i)
        narrow[i] = (char)out[i];
    return temp_done(id, narrow);
}

typedef struct
{
    const char* label;
    RunFn run;
    NameWorld world;
    int directory;      /* takes a name that ends in '\' */
    unsigned separator; /* otherwise the error for one */
    int leaf_limit;     /* longest last part, 0 = no limit of its own */
    int full_limit;     /* longest full name, 0 = only the kernel's */
    unsigned limit;     /* the error past it */
    int parent;         /* the kernel sees the directory that holds the name */
    int with_path;      /* only names that are not searched for */
} Entry;

#define FILE_ENTRY(label, run, world)                                                                                  \
    {                                                                                                                  \
        label, run, world, 0, 123u, 0, 0, 206u, 0, 0                                                                   \
    }
#define DIR_ENTRY(label, run, world)                                                                                   \
    {                                                                                                                  \
        label, run, world, 1, 0u, 0, 0, 206u, 0, 0                                                                     \
    }
#define FIND_ENTRY(label, run)                                                                                         \
    {                                                                                                                  \
        label, run, kFileExists, 0, 2u, 63, 0, 206u, 1, 0                                                              \
    }
static const Entry kEntries[] = {
    FILE_ENTRY("DeleteFileA", delete_a, kFileExists),
    FILE_ENTRY("DeleteFileW", delete_w, kFileExists),
    DIR_ENTRY("MoveFileA from", move_from_a, kDirectoryExists),
    DIR_ENTRY("MoveFileW from", move_from_w, kDirectoryExists),
    DIR_ENTRY("MoveFileA to", move_to_a, kDirectoryExists),
    DIR_ENTRY("MoveFileW to", move_to_w, kDirectoryExists),
    DIR_ENTRY("MoveFileExA", move_ex_a, kDirectoryExists),
    DIR_ENTRY("MoveFileExW", move_ex_w, kDirectoryExists),
    DIR_ENTRY("MoveFileWithProgressW", move_progress_w, kDirectoryExists),
    FILE_ENTRY("CopyFileA from", copy_from_a, kFileExists),
    FILE_ENTRY("CopyFileW from", copy_from_w, kFileExists),
    FILE_ENTRY("CopyFileA to", copy_to_a, kFileExists),
    FILE_ENTRY("CopyFileW to", copy_to_w, kFileExists),
    FILE_ENTRY("CopyFileExW from", copy_ex_w, kFileExists),
    FILE_ENTRY("CopyFile2 to", copy_2, kFileExists),
    DIR_ENTRY("GetFileAttributesA", attributes_a, kDirectoryExists),
    DIR_ENTRY("GetFileAttributesW", attributes_w, kDirectoryExists),
    DIR_ENTRY("GetFileAttributesExA", attributes_ex_a, kDirectoryExists),
    DIR_ENTRY("GetFileAttributesExW", attributes_ex_w, kDirectoryExists),
    DIR_ENTRY("SetFileAttributesA", set_attributes_a, kDirectoryExists),
    DIR_ENTRY("SetFileAttributesW", set_attributes_w, kDirectoryExists),
    DIR_ENTRY("RemoveDirectoryA", rmdir_a, kDirectoryExists),
    DIR_ENTRY("RemoveDirectoryW", rmdir_w, kDirectoryExists),
    DIR_ENTRY("GetLongPathNameW", long_path_w, kDirectoryExists),
    DIR_ENTRY("GetShortPathNameW", short_path_w, kDirectoryExists),
    {"SearchPathW", search_w, kDirectoryExists, 1, 0u, 0, 0, 0u, 0, 1},
    /* The child reads its directory from a 128-byte slot. */
    {"CreateProcessA directory", directory_a, kDirectoryExists, 1, 0u, 0, 127, 206u, 0, 0},
    {"CreateProcessW directory", directory_w, kDirectoryExists, 1, 0u, 0, 127, 206u, 0, 0},
    {"SetCurrentDirectoryA", chdir_a, kDirectoryExists, 1, 0u, 0, 0, 206u, 0, 0},
    {"SetCurrentDirectoryW", chdir_w, kDirectoryExists, 1, 0u, 0, 0, 206u, 0, 0},
    /* MAX_PATH - 14, as documented. */
    {"GetTempFileNameA", temp_a, kDirectoryExists, 1, 0u, 0, 246, 111u, 0, 0},
    {"GetTempFileNameW", temp_w, kDirectoryExists, 1, 0u, 0, 246, 111u, 0, 0},
    FIND_ENTRY("FindFirstFileA", find_a),
    FIND_ENTRY("FindFirstFileW", find_w),
    FIND_ENTRY("FindFirstFileExA", find_ex_a),
    FIND_ENTRY("FindFirstFileExW", find_ex_w),
    FILE_ENTRY("CreateProcessA", program_a, kFileExists),
    FILE_ENTRY("CreateProcessW", program_w, kFileExists),
    FILE_ENTRY("CreateFileA open", open_a, kFileExists),
    FILE_ENTRY("CreateFileW open", open_w, kFileExists),
    FILE_ENTRY("CreateFile2 open", open_2, kFileExists),
    FILE_ENTRY("CreateFileA new", create_new_a, kNothingExists),
    FILE_ENTRY("CreateFileA create always", create_always_a, kNothingExists),
    FILE_ENTRY("CreateFileA overwrite", create_always_a, kFileExists),
    FILE_ENTRY("CreateFileW create always", create_always_w, kNothingExists),
    FILE_ENTRY("CreateFileA open always", open_always_a, kNothingExists),
    FILE_ENTRY("CreateFileA truncate", truncate_a, kFileExists),
    DIR_ENTRY("CreateFileA directory", open_directory_a, kDirectoryExists),
    DIR_ENTRY("CreateFileW directory", open_directory_w, kDirectoryExists),
};
#define ENTRIES (sizeof(kEntries) / sizeof(kEntries[0]))

/* CreateDirectory wants a name that is not there; a drive root always is. */
static const Entry kMakeEntries[] = {
    DIR_ENTRY("CreateDirectoryA", mkdir_a, kNothingExists),
    DIR_ENTRY("CreateDirectoryW", mkdir_w, kNothingExists),
    DIR_ENTRY("CreateDirectoryExW", mkdir_ex_w, kNothingExists),
};
#define MAKE_ENTRIES (sizeof(kMakeEntries) / sizeof(kMakeEntries[0]))

static int g_wrong = 0;
static void wrong(const Entry* e, int cwd, const char* name, const char* want, unsigned error, int ok)
{
    static const Entry* last = (const Entry*)0;
    static int shown = 0;
    ++g_wrong;
    if (e != last)
        shown = 0;
    last = e;
    if (++shown > 8)
        return;
    printf("  %s(\"%.70s\") in %s: ok=%d error=%u; wanted ", e->label, name, kNameCwds[cwd].win, ok,
           (unsigned)g_w2a_last_error);
    if (error != 0u)
        printf("error %u", error);
    else
        printf("[%.80s]", want);
    printf(", the kernel saw");
    for (int i = 0; i < g_seen_count && i < 3; ++i)
        printf(" [%.80s]", g_seen[i]);
    printf("%s\n", g_seen_count == 0 ? " nothing" : "");
}

static void enter(int cwd)
{
    g_world = kDirectoryExists;
    if (!SetCurrentDirectoryA(kNameCwds[cwd].win))
        printf("  cannot enter %s\n", kNameCwds[cwd].win), ++g_wrong;
}

/* One call on one name. `want` is the only path the kernel may see; with
 * `error` it may see none, except that a call for a file may look what is there
 * for a name that ends in '\'. An entry whose `limit` is 0 may give any error. */
static void check(const Entry* e, int cwd, const char* name, const char* want, unsigned error, int may_look)
{
    static W wide[2100];
    enter(cwd);
    name_to_wide(name, wide);
    g_world = e->world;
    g_seen_count = 0;
    g_w2a_last_error = 0u;
    const int ok = e->run(name, wide);
    int right;
    if (error != 0u)
        right = !ok && (g_seen_count == 0 || may_look) &&
                (e->limit == 0u ? g_w2a_last_error != 0u : g_w2a_last_error == error);
    else
        right = ok && g_seen_count != 0;
    for (int i = 0; i < g_seen_count && i < 8; ++i)
        right = right && strcmp(g_seen[i], want) == 0;
    if (!right)
        wrong(e, cwd, name, want, error, ok);
}

static int names_a_path(const char* name)
{
    return name[0] == '\\' || name[0] == '/' || name[1] == ':' || strncmp(name, ".\\", 2u) == 0 ||
           strncmp(name, "./", 2u) == 0 || strncmp(name, "..\\", 3u) == 0;
}

static int check_entry(const Entry* e, int make)
{
    static char want[2100];
    static char full[2100];
    static char name[2100];
    int runs = 0;
    for (int cwd = 0; cwd < NAME_CWDS; ++cwd)
    {
        for (unsigned i = 0; i < NAME_CASES + LONG_NAMES * LONG_LENGTHS; ++i)
        {
            unsigned error = 0u;
            if (i < NAME_CASES)
            {
                strcpy(name, kNameCases[i].name);
                strcpy(full, name_case_text(&kNameCases[i], cwd));
                error = kNameCases[i].error;
            }
            else
            {
                const unsigned p = (i - (unsigned)NAME_CASES) / (unsigned)LONG_LENGTHS;
                const int length = kLongLengths[(i - (unsigned)NAME_CASES) % (unsigned)LONG_LENGTHS];
                memset(want, 'q', (size_t)length);
                want[length] = '\0';
                sprintf(name, "%s%s", kLongNames[p].prefix, want);
                sprintf(full, "%s%s", kLongNames[p].full[cwd], want);
            }
            if (e->parent && name_is_pattern(full))
                error = 0u;
            if (e->with_path && !names_a_path(name))
                continue;
            kpath_of_full(full, want);
            const char* const leaf = strrchr(want, '/') + 1;
            const int root = strlen(want) == strlen("/disk/0") && strncmp(want, "/disk/", 6u) == 0;
            if (error == 0u && strlen(want) > 255u)
                error = 206u;
            if (error == 0u && e->full_limit != 0 && strlen(full) > (size_t)e->full_limit)
                error = e->limit;
            const int may_look = error == 0u && !e->directory && name_ends_in_separator(full);
            if (may_look)
                error = e->separator;
            if (error == 0u && e->leaf_limit != 0 && strlen(leaf) > (size_t)e->leaf_limit)
                error = e->limit;
            if (make && root && error == 0u)
                error = 183u; /* ERROR_ALREADY_EXISTS */
            g_listed_name = leaf;
            if (e->parent && error == 0u)
            {
                static char holder[2100];
                strcpy(holder, leaf);
                g_listed_name = holder;
                want[leaf - want - (leaf - want > 1 ? 1 : 0)] = '\0';
            }
            check(e, cwd, name, want, error, may_look);
            ++runs;
        }
    }
    return runs;
}

/* GetFullPathName itself, and that its answer means the same thing again. */
static void test_full_path_names(void)
{
    char out[1100];
    char again[1100];
    W wide[1100];
    W wide_out[1100];
    for (int cwd = 0; cwd < NAME_CWDS; ++cwd)
    {
        enter(cwd);
        for (unsigned i = 0; i < NAME_CASES; ++i)
        {
            const char* const name = kNameCases[i].name;
            const char* const full = name_case_full(&kNameCases[i], cwd);
            out[0] = '\0';
            const unsigned n = GetFullPathNameA(name, sizeof(out), out, 0);
            name_to_wide(name, wide);
            const unsigned wn = GetFullPathNameW(wide, 1100u, wide_out, 0);
            int same = n == strlen(full) && strcmp(out, full) == 0 && wn == n;
            for (unsigned k = 0; same && n != 0u && k <= n; ++k)
                same = wide_out[k] == (unsigned char)full[k];
            if (n == 0u)
                same = same && g_w2a_last_error == kNameCases[i].error;
            else
                same = same && GetFullPathNameA(out, sizeof(again), again, 0) == n && strcmp(again, full) == 0;
            if (!same)
            {
                printf("  GetFullPathName(\"%s\") in %s: \"%s\", wanted \"%s\"\n", name, kNameCwds[cwd].win,
                       n < sizeof(out) ? out : "(long)", full);
                ++g_wrong;
            }
        }
    }
}

/* A current directory that was given with the long prefix. */
static void test_verbatim_directory(void)
{
    static const struct
    {
        const char *name, *kpath;
    } kCases[] = {{"x", "/disk/0/work/x"},
                  {".\\x", "/disk/0/work/x"},
                  {"..\\x", "/disk/0/x"},
                  {"..\\..\\x", "/disk/0/x"},
                  {"\\x", "/disk/0/x"},
                  {"D:x", "/disk/1/x"},
                  {".. ", ""},
                  {" ", ""}};
    for (unsigned i = 0; i < sizeof(kCases) / sizeof(kCases[0]); ++i)
    {
        g_world = kDirectoryExists;
        W2A_EXPECT(SetCurrentDirectoryA("\\\\?\\C:\\work"));
        g_world = kFileExists;
        g_seen_count = 0;
        const int ok = DeleteFileA(kCases[i].name);
        const int refused = kCases[i].kpath[0] == '\0';
        W2A_EXPECT(ok == !refused && (g_seen_count == 0) == refused);
        if (g_seen_count != 0)
            W2A_EXPECT(strcmp(g_seen[0], kCases[i].kpath) == 0);
    }
}

/* LoadLibrary asks the kernel for a name relative to the EXE's directory, here
 * C:\work, or for a bare one, which means the system's DLLs in /lib too. A name
 * with a path loads what it names or nothing. */
static void test_modules(void)
{
    static const struct
    {
        const char* label;
        void* (*a)(const char*, void*, unsigned);
        void* (*w)(const W*, void*, unsigned);
    } kLoads[] = {{"LoadLibraryExA", LoadLibraryExA, 0}, {"LoadLibraryExW", 0, LoadLibraryExW}};
    static W wide[2100];
    char kpath[2100];
    int loaded = 0;
    for (int cwd = 0; cwd < NAME_CWDS; ++cwd)
    {
        for (unsigned i = 0; i < NAME_CASES * 2u; ++i)
        {
            const NameCase* const c = &kNameCases[i / 2u];
            if (!strpbrk(c->name, "\\/:"))
                continue;
            /* "sub\name" is searched for beside the EXE, not in the current directory. */
            const char* const full = name_case_text(c, names_a_path(c->name) ? cwd : 1);
            enter(cwd);
            g_world = kNothingExists;
            g_seen_count = 0;
            name_to_wide(c->name, wide);
            void* const h = kLoads[i % 2u].a ? kLoads[i % 2u].a(c->name, 0, 0u) : kLoads[i % 2u].w(wide, 0, 0u);
            char builtin[300];
            const char* want = (const char*)0;
            if (c->error == 0u && !name_ends_in_separator(full))
            {
                kpath_of_full(full, kpath);
                if (strncmp(kpath, "/disk/0/work/", 13u) == 0)
                    want = kpath + 13;
                else if (strncmp(kpath, "/disk/0/", 8u) == 0 && !strchr(kpath + 8, '/'))
                    want = strcat(strcpy(builtin, "/lib/"), kpath + 8); /* X:\ is where our own DLLs say they are */
            }
            const int asked = h != (void*)0 && g_seen_count > 0 && want && strcmp(g_seen[g_seen_count - 1], want) == 0;
            loaded += asked;
            if (want ? !asked : h != (void*)0)
            {
                printf("  %s(\"%s\") in %s: loaded \"%s\", wanted %s\n", kLoads[i % 2u].label, c->name,
                       kNameCwds[cwd].win, h ? g_seen[g_seen_count - 1] : "nothing", want ? want : "nothing");
                ++g_wrong;
            }
        }
    }
    W2A_EXPECT(loaded > 50);
}

int main(void)
{
    int runs = 0;
    test_full_path_names();
    test_verbatim_directory();
    for (unsigned e = 0; e < ENTRIES; ++e)
        runs += check_entry(&kEntries[e], 0);
    for (unsigned e = 0; e < MAKE_ENTRIES; ++e)
        runs += check_entry(&kMakeEntries[e], 1);
    test_modules();
    printf("%d entries, %d calls, %d wrong\n", (int)(ENTRIES + MAKE_ENTRIES), runs, g_wrong);
    W2A_EXPECT(runs > 40000);
    W2A_EXPECT(g_wrong == 0);
    return w2a_finish("k32_names");
}
