/*
 * pe32_smoke — minimal PE32 (i386) test image.
 *
 * Built with the i686 mingw cross compiler so the resulting PE has
 * Machine=IMAGE_FILE_MACHINE_I386 (0x014C) and OptHdrMagic=PE32 (0x10B).
 *
 * Exercises end-to-end compat-mode execution through EnterUserMode32:
 *   1. Layer-4 import chain (GetStdHandle, WriteConsoleA, GetCurrentProcessId)
 *   2. Real 32-bit CreateThread with a custom dwStackSize (256 KiB > 64 KiB
 *      default), verifying distinct per-thread TEB32 (`fs:[0x18]`), shared
 *      PEB32 (`fs:[0x30]`), ClientId (`fs:[0x20]` / `fs:[0x24]`), demand
 *      stack growth past the 64 KiB default reserve (`fs:[0x08]`),
 *      __stdcall return through the 1-page RX 32-bit exit stub,
 *      WaitForSingleObject, GetExitCodeThread, and CloseHandle.
 *   3. WoW64 parity sweep (after the CreateThread PASS line): mutable
 *      registry (RegCreateKeyExA -> RegSetValueExA -> RegQueryValueExA ->
 *      RegDeleteValueA -> RegDeleteKeyA), real process environment
 *      (Set/GetEnvironmentVariable A+W, GetEnvironmentStringsA, Expand,
 *      delete -> ERROR_ENVVAR_NOT_FOUND) and the 32-bit COM class
 *      registry (CoRegisterClassObject with a real __stdcall
 *      IClassFactory -> CoCreateInstance -> method call -> Release ->
 *      CoRevokeClassObject -> REGDB_E_CLASSNOTREG), and a file mapping
 *      that is used after its file handle was closed. Each area prints
 *      "[pe32] <area> ... PASS", or "[pe32] <area> FAIL <step>" and
 *      exits 1.
 */

typedef void* HANDLE;
typedef unsigned long DWORD;
typedef int BOOL;
typedef DWORD(__stdcall* LPTHREAD_START_ROUTINE)(void*);

#define STD_OUTPUT_HANDLE ((DWORD) - 11)
#define INFINITE 0xFFFFFFFFu
#define WAIT_OBJECT_0 0u
#define PE32_THREAD_PARAM_SENTINEL 0x12345678u
#define PE32_THREAD_EXIT_CODE 0x5A32u
#define PE32_CUSTOM_STACK_BYTES (256u * 1024u)

__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD);
__declspec(dllimport) BOOL __stdcall WriteConsoleA(HANDLE, const void*, DWORD, DWORD*, void*);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) DWORD __stdcall GetCurrentThreadId(void);
__declspec(dllimport) HANDLE __stdcall CreateThread(void*, unsigned, LPTHREAD_START_ROUTINE, void*, DWORD, DWORD*);
__declspec(dllimport) DWORD __stdcall WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL __stdcall GetExitCodeThread(HANDLE, DWORD*);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE);

static void say(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    DWORD len = 0;
    while (s[len] != '\0')
        ++len;
    WriteConsoleA(h, s, len, &n, (void*)0);
}

static DWORD read_fs_u32(unsigned off)
{
    DWORD val = 0;
    __asm__ volatile("movl %%fs:(%1), %0" : "=r"(val) : "r"(off));
    return val;
}

static volatile DWORD g_worker_param = 0;
static volatile DWORD g_worker_teb = 0;
static volatile DWORD g_worker_peb = 0;
static volatile DWORD g_worker_exc = 0;
static volatile DWORD g_worker_pid = 0;
static volatile DWORD g_worker_tid = 0;
static volatile DWORD g_worker_api_tid = 0;
static volatile DWORD g_worker_stack_base = 0;
static volatile DWORD g_worker_limit_before = 0;
static volatile DWORD g_worker_limit_after = 0;
static volatile DWORD g_worker_stack_sum = 0;

/* Step down the worker's stack in 1.5 KiB (< 4 KiB) frames so every growth
 * page fault is strictly adjacent to commit_lo without needing ___chkstk_ms.
 * 56 frames ~= 84 KiB, strictly exceeding the 64 KiB default reserve and
 * proving that dwStackSize = 256 KiB reached DoThreadCreate via rdx. */
__attribute__((noinline)) static DWORD probe_stack_depth(DWORD depth, DWORD acc)
{
    volatile unsigned char buf[1536];
    buf[sizeof(buf) - 1u] = (unsigned char)(depth & 0xFFu);
    buf[0] = (unsigned char)((depth ^ 0x5Au) & 0xFFu);
    acc += (DWORD)buf[0] + (DWORD)buf[sizeof(buf) - 1u];
    if (depth == 0u)
        return acc;
    return probe_stack_depth(depth - 1u, acc);
}

static DWORD __stdcall pe32_worker(void* param)
{
    g_worker_param = (DWORD)(unsigned long)param;
    g_worker_exc = read_fs_u32(0x00u);
    g_worker_stack_base = read_fs_u32(0x04u);
    g_worker_limit_before = read_fs_u32(0x08u);
    g_worker_teb = read_fs_u32(0x18u);
    g_worker_pid = read_fs_u32(0x20u);
    g_worker_tid = read_fs_u32(0x24u);
    g_worker_peb = read_fs_u32(0x30u);
    g_worker_api_tid = GetCurrentThreadId();
    g_worker_stack_sum = probe_stack_depth(56u, 0u);
    g_worker_limit_after = read_fs_u32(0x08u);
    return PE32_THREAD_EXIT_CODE;
}

static void fail_and_exit(const char* msg)
{
    say(msg);
    ExitProcess(1u);
}

/* ------------------------------------------------------------------
 * WoW64 parity sweep — mutable registry, real environment, 32-bit COM.
 *
 * The advapi32 / ole32 entry points are resolved at run time through
 * GetModuleHandleA + GetProcAddress rather than linked: this image is
 * built with `-lkernel32` only (kernel/CMakeLists.txt), and every i386
 * companion DLL is preloaded into every PE32 process regardless of
 * imports, so the dynamic path needs no build-system change and also
 * exercises the preloaded-DLL export lookup.
 *
 * Every COM callback below is __stdcall — on i386 the callee pops the
 * arguments, so a cdecl callback would unbalance the stack on the very
 * first activation.
 * ------------------------------------------------------------------ */

typedef long LONG;
typedef unsigned long ULONG_;
typedef long HRESULT;
typedef unsigned char BYTE;
typedef unsigned short WCHAR;
typedef void* HKEY;
typedef void* FARPROC;

__declspec(dllimport) FARPROC __stdcall GetProcAddress(HANDLE, const char*);
__declspec(dllimport) HANDLE __stdcall GetModuleHandleA(const char*);
__declspec(dllimport) DWORD __stdcall GetModuleFileNameA(HANDLE, char*, DWORD);
__declspec(dllimport) DWORD __stdcall GetModuleFileNameW(HANDLE, unsigned short*, DWORD);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) void __stdcall SetLastError(DWORD);
__declspec(dllimport) BOOL __stdcall SetEnvironmentVariableA(const char*, const char*);
__declspec(dllimport) DWORD __stdcall GetEnvironmentVariableA(const char*, char*, DWORD);
__declspec(dllimport) DWORD __stdcall GetEnvironmentVariableW(const WCHAR*, WCHAR*, DWORD);
__declspec(dllimport) DWORD __stdcall ExpandEnvironmentStringsA(const char*, char*, DWORD);
__declspec(dllimport) char* __stdcall GetEnvironmentStringsA(void);
__declspec(dllimport) BOOL __stdcall FreeEnvironmentStringsA(char*);
__declspec(dllimport) HANDLE __stdcall CreateFileA(const char*, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL __stdcall ReadFile(HANDLE, void*, DWORD, DWORD*, void*);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE, const void*, DWORD, DWORD*, void*);
__declspec(dllimport) BOOL __stdcall DeleteFileA(const char*);
__declspec(dllimport) HANDLE __stdcall CreateFileMappingA(HANDLE, void*, DWORD, DWORD, DWORD, const char*);
__declspec(dllimport) void* __stdcall MapViewOfFile(HANDLE, DWORD, DWORD, DWORD, unsigned long);
__declspec(dllimport) BOOL __stdcall UnmapViewOfFile(const void*);

#define HKEY_CLASSES_ROOT ((HKEY)0x80000000u)
#define HKEY_CURRENT_USER ((HKEY)0x80000001u)
#define KEY_ALL_ACCESS_ 0xF003Fu
#define REG_SZ_ 1u
#define REG_DWORD_ 4u
#define REG_CREATED_NEW_KEY_ 1u
#define REG_OPENED_EXISTING_KEY_ 2u
#define ERR_FILE_NOT_FOUND 2u
#define ERR_ENVVAR_NOT_FOUND 203u

#define HR_E_NOINTERFACE ((HRESULT)0x80004002L)
#define HR_CLASS_E_NOAGGREGATION ((HRESULT)0x80040110L)
#define HR_REGDB_E_CLASSNOTREG ((HRESULT)0x80040154L)
#define HR_CO_E_OBJISREG ((HRESULT)0x800401FCL)
#define HR_CO_S_NOTALLINTERFACES ((HRESULT)0x00080012L)
#define CLSCTX_INPROC_SERVER_ 0x1u
#define REGCLS_MULTIPLEUSE_ 0x1u

typedef struct
{
    DWORD d1;
    unsigned short d2;
    unsigned short d3;
    BYTE d4[8];
} SmokeGuid;

typedef LONG(__stdcall* RegCreateKeyExA_t)(HKEY, const char*, DWORD, char*, DWORD, DWORD, void*, HKEY*, DWORD*);
typedef LONG(__stdcall* RegOpenKeyExA_t)(HKEY, const char*, DWORD, DWORD, HKEY*);
typedef LONG(__stdcall* RegSetValueExA_t)(HKEY, const char*, DWORD, DWORD, const BYTE*, DWORD);
typedef LONG(__stdcall* RegQueryValueExA_t)(HKEY, const char*, DWORD*, DWORD*, BYTE*, DWORD*);
typedef LONG(__stdcall* RegDeleteValueA_t)(HKEY, const char*);
typedef LONG(__stdcall* RegDeleteKeyA_t)(HKEY, const char*);
typedef LONG(__stdcall* RegCloseKey_t)(HKEY);

typedef HRESULT(__stdcall* CoRegisterClassObject_t)(const SmokeGuid*, void*, DWORD, DWORD, DWORD*);
typedef HRESULT(__stdcall* CoRevokeClassObject_t)(DWORD);
typedef HRESULT(__stdcall* CoCreateInstance_t)(const SmokeGuid*, void*, DWORD, const SmokeGuid*, void**);
typedef HRESULT(__stdcall* CoCreateInstanceEx_t)(const SmokeGuid*, void*, DWORD, void*, DWORD, void*);
typedef HRESULT(__stdcall* CoGetClassObject_t)(const SmokeGuid*, DWORD, void*, const SmokeGuid*, void**);

typedef struct
{
    const SmokeGuid* pIID;
    void* pItf;
    HRESULT hr;
} SmokeMultiQi;

typedef struct SmokeVtbl SmokeVtbl;
typedef struct
{
    const SmokeVtbl* vt;
    LONG refs;
} SmokeObj;
struct SmokeVtbl
{
    HRESULT(__stdcall* QueryInterface)(void*, const SmokeGuid*, void**);
    ULONG_(__stdcall* AddRef)(void*);
    ULONG_(__stdcall* Release)(void*);
    LONG(__stdcall* Ping)(void*, LONG);
};

static void fail_step(const char* area, const char* step)
{
    say("[pe32] ");
    say(area);
    say(" FAIL ");
    say(step);
    say("\r\n");
    ExitProcess(1u);
}

static int str_eq(const char* a, const char* b)
{
    DWORD i = 0;
    while (a[i] != '\0' && a[i] == b[i])
        ++i;
    return a[i] == b[i];
}

static DWORD str_len(const char* s)
{
    DWORD n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

static FARPROC need_proc(const char* dll, const char* name)
{
    const HANDLE mod = GetModuleHandleA(dll);
    if (mod == (HANDLE)0)
        fail_step("WoW64", dll);
    const FARPROC fn = GetProcAddress(mod, name);
    if (fn == (FARPROC)0)
        fail_step("WoW64", name);
    return fn;
}

/* ---- 0. Module paths ------------------------------------------- */

/* GetModuleFileName answered every handle with the path of the EXE. */
static void module_name_parity(void)
{
    const HANDLE k32 = GetModuleHandleA("kernel32.dll");
    char exe[260];
    char dll[260];
    unsigned short wide[260];
    if (GetModuleFileNameA((HANDLE)0, exe, sizeof(exe)) == 0)
        fail_step("Module names", "exe");
    if (GetModuleFileNameA(GetModuleHandleA((const char*)0), dll, sizeof(dll)) == 0 || !str_eq(exe, dll))
        fail_step("Module names", "exe-by-handle");
    const DWORD n = GetModuleFileNameA(k32, dll, sizeof(dll));
    if (n != str_len(dll) || n < 13u || dll[n - 13u] != '\\' || str_eq(exe, dll))
        fail_step("Module names", "dll");
    for (DWORD i = 0; i < 12u; ++i)
    {
        if ((dll[n - 12u + i] | 0x20) != ("kernel32.dll"[i] | 0x20))
            fail_step("Module names", "dll-leaf");
    }
    if (GetModuleFileNameW(k32, wide, 260u) != n || wide[n - 1u] != (unsigned short)dll[n - 1u] || wide[n] != 0)
        fail_step("Module names", "wide");
    if (GetModuleFileNameA(k32, dll, 4u) != 4u || dll[3] != '\0' || GetLastError() != 122u)
        fail_step("Module names", "truncation");
    SetLastError(0);
    if (GetModuleFileNameA((HANDLE)0x12340000u, dll, sizeof(dll)) != 0 || GetLastError() != 126u)
        fail_step("Module names", "bad-module");
    say("[pe32] Module names PASS\r\n");
}

/* ---- 1. Mutable registry --------------------------------------- */

#define PARITY_KEY "Software\\DuetOSWow64Parity"

static void registry_parity(void)
{
    const RegCreateKeyExA_t create = (RegCreateKeyExA_t)need_proc("advapi32.dll", "RegCreateKeyExA");
    const RegOpenKeyExA_t open_key = (RegOpenKeyExA_t)need_proc("advapi32.dll", "RegOpenKeyExA");
    const RegSetValueExA_t set_value = (RegSetValueExA_t)need_proc("advapi32.dll", "RegSetValueExA");
    const RegQueryValueExA_t query = (RegQueryValueExA_t)need_proc("advapi32.dll", "RegQueryValueExA");
    const RegDeleteValueA_t del_value = (RegDeleteValueA_t)need_proc("advapi32.dll", "RegDeleteValueA");
    const RegDeleteKeyA_t del_key = (RegDeleteKeyA_t)need_proc("advapi32.dll", "RegDeleteKeyA");
    const RegCloseKey_t close_key = (RegCloseKey_t)need_proc("advapi32.dll", "RegCloseKey");

    /* A previous run that died mid-way would leave the key behind (the
     * kernel persists it) and turn the "new key" disposition below
     * into "existing"; start from a known-absent key. */
    (void)del_key(HKEY_CURRENT_USER, PARITY_KEY);

    HKEY hk = (HKEY)0;
    DWORD disp = 0;
    if (create(HKEY_CURRENT_USER, PARITY_KEY, 0, (char*)0, 0, KEY_ALL_ACCESS_, (void*)0, &hk, &disp) != 0 ||
        hk == (HKEY)0)
        fail_step("Registry", "RegCreateKeyExA");
    if (disp != REG_CREATED_NEW_KEY_)
        fail_step("Registry", "disposition-new");

    HKEY again = (HKEY)0;
    disp = 0;
    if (create(HKEY_CURRENT_USER, PARITY_KEY, 0, (char*)0, 0, KEY_ALL_ACCESS_, (void*)0, &again, &disp) != 0 ||
        again == (HKEY)0)
        fail_step("Registry", "RegCreateKeyExA-again");
    if (disp != REG_OPENED_EXISTING_KEY_)
        fail_step("Registry", "disposition-existing");
    (void)close_key(again);

    static const char kGreeting[] = "hello wow64";
    const DWORD answer = 42u;
    if (set_value(hk, "Greeting", 0, REG_SZ_, (const BYTE*)kGreeting, (DWORD)sizeof(kGreeting)) != 0)
        fail_step("Registry", "RegSetValueExA-sz");
    if (set_value(hk, "Answer", 0, REG_DWORD_, (const BYTE*)&answer, (DWORD)sizeof(answer)) != 0)
        fail_step("Registry", "RegSetValueExA-dword");

    BYTE buf[64];
    DWORD type = 0;
    DWORD cb = (DWORD)sizeof(buf);
    if (query(hk, "Greeting", (DWORD*)0, &type, buf, &cb) != 0)
        fail_step("Registry", "RegQueryValueExA-sz");
    if (type != REG_SZ_ || cb != (DWORD)sizeof(kGreeting) || !str_eq((const char*)buf, kGreeting))
        fail_step("Registry", "sz-roundtrip");
    cb = (DWORD)sizeof(buf);
    if (query(hk, "Answer", (DWORD*)0, &type, buf, &cb) != 0)
        fail_step("Registry", "RegQueryValueExA-dword");
    if (type != REG_DWORD_ || cb != 4u || *(DWORD*)buf != 42u)
        fail_step("Registry", "dword-roundtrip");

    /* A second, independent handle on the same key sees the values. */
    HKEY reopened = (HKEY)0;
    if (open_key(HKEY_CURRENT_USER, PARITY_KEY, 0, KEY_ALL_ACCESS_, &reopened) != 0)
        fail_step("Registry", "RegOpenKeyExA-created");
    cb = (DWORD)sizeof(buf);
    if (query(reopened, "Greeting", (DWORD*)0, &type, buf, &cb) != 0 || !str_eq((const char*)buf, kGreeting))
        fail_step("Registry", "reopen-visible");
    (void)close_key(reopened);

    if (del_value(hk, "Greeting") != 0)
        fail_step("Registry", "RegDeleteValueA");
    cb = (DWORD)sizeof(buf);
    if (query(hk, "Greeting", (DWORD*)0, &type, buf, &cb) != (LONG)ERR_FILE_NOT_FOUND)
        fail_step("Registry", "value-gone");

    (void)close_key(hk);
    if (del_key(HKEY_CURRENT_USER, PARITY_KEY) != 0)
        fail_step("Registry", "RegDeleteKeyA");
    HKEY gone = (HKEY)0;
    if (open_key(HKEY_CURRENT_USER, PARITY_KEY, 0, KEY_ALL_ACCESS_, &gone) != (LONG)ERR_FILE_NOT_FOUND)
        fail_step("Registry", "key-gone");
    if (del_key(HKEY_CURRENT_USER, PARITY_KEY) != (LONG)ERR_FILE_NOT_FOUND)
        fail_step("Registry", "delete-absent");
    say("[pe32] Registry create/set/query/delete PASS\r\n");
}

/* ---- 2. Real process environment ------------------------------- */

/* True when the "NAME=VALUE\0...\0\0" block contains `entry` exactly. */
static int block_has(const char* block, const char* entry)
{
    while (block[0] != '\0')
    {
        if (str_eq(block, entry))
            return 1;
        block += str_len(block) + 1u;
    }
    return 0;
}

static void environment_parity(void)
{
    char buf[64];
    static const WCHAR kWideName[] = {'d', 'u', 'e', 't', 'o', 's', '_', 'p', 'a', 'r', 'i', 't', 'y', 0};
    WCHAR wbuf[16];

    if (!SetEnvironmentVariableA("DUETOS_PARITY", "alpha"))
        fail_step("Environment", "SetEnvironmentVariableA");
    if (GetEnvironmentVariableA("DUETOS_PARITY", buf, (DWORD)sizeof(buf)) != 5u || !str_eq(buf, "alpha"))
        fail_step("Environment", "GetEnvironmentVariableA");

    /* W lookup, lower-cased name: matching is case-insensitive. */
    if (GetEnvironmentVariableW(kWideName, wbuf, 16u) != 5u || wbuf[0] != 'a' || wbuf[4] != 'a' || wbuf[5] != 0)
        fail_step("Environment", "GetEnvironmentVariableW");

    /* Too-small buffer: returns the size needed including the NUL. */
    if (GetEnvironmentVariableA("DUETOS_PARITY", buf, 3u) != 6u)
        fail_step("Environment", "buffer-size");

    if (!SetEnvironmentVariableA("DUETOS_PARITY", "beta"))
        fail_step("Environment", "overwrite");
    if (GetEnvironmentVariableA("DUETOS_PARITY", buf, (DWORD)sizeof(buf)) != 4u || !str_eq(buf, "beta"))
        fail_step("Environment", "overwrite-visible");

    /* Seeded process variables. */
    if (GetEnvironmentVariableA("PATH", buf, (DWORD)sizeof(buf)) == 0u)
        fail_step("Environment", "seed-PATH");
    if (GetEnvironmentVariableA("PROCESSOR_ARCHITECTURE", buf, (DWORD)sizeof(buf)) != 3u || !str_eq(buf, "x86"))
        fail_step("Environment", "seed-arch-x86");

    char* block = GetEnvironmentStringsA();
    if (block == (char*)0 || !block_has(block, "DUETOS_PARITY=beta") || !block_has(block, "PROCESSOR_ARCHITECTURE=x86"))
        fail_step("Environment", "GetEnvironmentStringsA");
    if (!FreeEnvironmentStringsA(block))
        fail_step("Environment", "FreeEnvironmentStringsA");

    char out[64];
    if (ExpandEnvironmentStringsA("v=%DUETOS_PARITY%;%NO_SUCH_VAR_Q%", out, (DWORD)sizeof(out)) != 23u ||
        !str_eq(out, "v=beta;%NO_SUCH_VAR_Q%"))
        fail_step("Environment", "ExpandEnvironmentStringsA");
    if (ExpandEnvironmentStringsA("100% %DUETOS_PARITY%", out, (DWORD)sizeof(out)) != 10u || !str_eq(out, "100% beta"))
        fail_step("Environment", "ExpandEnvironmentStringsA-unmatched-pct");

    if (!SetEnvironmentVariableA("DUETOS_PARITY", (const char*)0))
        fail_step("Environment", "delete");
    if (!SetEnvironmentVariableA("DUETOS_PARITY", (const char*)0))
        fail_step("Environment", "delete-absent");
    SetLastError(0);
    if (GetEnvironmentVariableA("DUETOS_PARITY", buf, (DWORD)sizeof(buf)) != 0u ||
        GetLastError() != ERR_ENVVAR_NOT_FOUND)
        fail_step("Environment", "ERROR_ENVVAR_NOT_FOUND");
    block = GetEnvironmentStringsA();
    if (block == (char*)0 || block_has(block, "DUETOS_PARITY=beta"))
        fail_step("Environment", "deleted-in-block");
    (void)FreeEnvironmentStringsA(block);
    say("[pe32] Environment set/get/strings/delete PASS\r\n");
}

/* ---- 3. 32-bit COM class registry ------------------------------ */

/* {5A32C0DE-0032-4D2E-8F00-00000000C001} / {...A001}: private test ids. */
static const SmokeGuid kClsidSmoke = {
    0x5A32C0DEu, 0x0032u, 0x4D2Eu, {0x8Fu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xC0u, 0x01u}};
static const SmokeGuid kIidSmoke = {
    0x5A32C0DEu, 0x0032u, 0x4D2Eu, {0x8Fu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xA0u, 0x01u}};
static const SmokeGuid kIidBogus = {
    0x5A32C0DEu, 0x0032u, 0x4D2Eu, {0x8Fu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xA0u, 0xFFu}};
static const SmokeGuid kIidUnknown = {
    0x00000000u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
static const SmokeGuid kIidClassFactory = {
    0x00000001u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};

static int guid_eq(const SmokeGuid* a, const SmokeGuid* b)
{
    if (a->d1 != b->d1 || a->d2 != b->d2 || a->d3 != b->d3)
        return 0;
    for (int i = 0; i < 8; ++i)
    {
        if (a->d4[i] != b->d4[i])
            return 0;
    }
    return 1;
}

static SmokeObj g_objs[2];
static int g_obj_count;
static volatile LONG g_obj_released;
static volatile LONG g_ping_calls;

static HRESULT __stdcall obj_qi(void* self, const SmokeGuid* riid, void** ppv)
{
    if (guid_eq(riid, &kIidUnknown) || guid_eq(riid, &kIidSmoke))
    {
        ++((SmokeObj*)self)->refs;
        *ppv = self;
        return 0;
    }
    *ppv = (void*)0;
    return HR_E_NOINTERFACE;
}

static ULONG_ __stdcall obj_addref(void* self)
{
    return (ULONG_)++((SmokeObj*)self)->refs;
}

static ULONG_ __stdcall obj_release(void* self)
{
    const LONG r = --((SmokeObj*)self)->refs;
    if (r == 0)
        ++g_obj_released;
    return (ULONG_)r;
}

static LONG __stdcall obj_ping(void* self, LONG x)
{
    (void)self;
    ++g_ping_calls;
    return x * 2 + 1;
}

static const SmokeVtbl g_obj_vtbl = {obj_qi, obj_addref, obj_release, obj_ping};

typedef struct SmokeFactoryVtbl SmokeFactoryVtbl;
typedef struct
{
    const SmokeFactoryVtbl* vt;
} SmokeFactory;
struct SmokeFactoryVtbl
{
    HRESULT(__stdcall* QueryInterface)(void*, const SmokeGuid*, void**);
    ULONG_(__stdcall* AddRef)(void*);
    ULONG_(__stdcall* Release)(void*);
    HRESULT(__stdcall* CreateInstance)(void*, void*, const SmokeGuid*, void**);
    HRESULT(__stdcall* LockServer)(void*, int);
};

static volatile LONG g_cf_refs = 1; /* the static's own reference */

static HRESULT __stdcall cf_qi(void* self, const SmokeGuid* riid, void** ppv)
{
    if (guid_eq(riid, &kIidUnknown) || guid_eq(riid, &kIidClassFactory))
    {
        ++g_cf_refs;
        *ppv = self;
        return 0;
    }
    *ppv = (void*)0;
    return HR_E_NOINTERFACE;
}

static ULONG_ __stdcall cf_addref(void* self)
{
    (void)self;
    return (ULONG_)++g_cf_refs;
}

static ULONG_ __stdcall cf_release(void* self)
{
    (void)self;
    return (ULONG_)--g_cf_refs;
}

static HRESULT __stdcall cf_create(void* self, void* outer, const SmokeGuid* riid, void** ppv)
{
    (void)self;
    *ppv = (void*)0;
    if (outer != (void*)0)
        return HR_CLASS_E_NOAGGREGATION;
    if (g_obj_count >= 2)
        return (HRESULT)0x8007000EL; /* E_OUTOFMEMORY */
    SmokeObj* o = &g_objs[g_obj_count++];
    o->vt = &g_obj_vtbl;
    o->refs = 1;
    const HRESULT hr = obj_qi(o, riid, ppv);
    (void)obj_release(o); /* drop the creation ref; QI added the caller's */
    if (hr < 0)
        --g_obj_count;
    return hr;
}

static HRESULT __stdcall cf_lock(void* self, int lock)
{
    (void)self;
    (void)lock;
    return 0;
}

static const SmokeFactoryVtbl g_cf_vtbl = {cf_qi, cf_addref, cf_release, cf_create, cf_lock};
static SmokeFactory g_factory = {&g_cf_vtbl};

static void com_parity(void)
{
    const CoRegisterClassObject_t reg = (CoRegisterClassObject_t)need_proc("ole32.dll", "CoRegisterClassObject");
    const CoRevokeClassObject_t revoke = (CoRevokeClassObject_t)need_proc("ole32.dll", "CoRevokeClassObject");
    const CoCreateInstance_t create = (CoCreateInstance_t)need_proc("ole32.dll", "CoCreateInstance");
    const CoGetClassObject_t get_class = (CoGetClassObject_t)need_proc("ole32.dll", "CoGetClassObject");
    const CoCreateInstanceEx_t create_ex = (CoCreateInstanceEx_t)need_proc("ole32.dll", "CoCreateInstanceEx");

    /* Unregistered: the class lookup misses cleanly. */
    void* pv = (void*)1;
    if (create(&kClsidSmoke, (void*)0, CLSCTX_INPROC_SERVER_, &kIidSmoke, &pv) != HR_REGDB_E_CLASSNOTREG ||
        pv != (void*)0)
        fail_step("COM", "unregistered-classnotreg");

    DWORD cookie = 0;
    if (reg(&kClsidSmoke, &g_factory, CLSCTX_INPROC_SERVER_, REGCLS_MULTIPLEUSE_, &cookie) != 0 || cookie == 0u)
        fail_step("COM", "CoRegisterClassObject");
    if (g_cf_refs != 2)
        fail_step("COM", "register-addref");

    DWORD cookie2 = 0;
    if (reg(&kClsidSmoke, &g_factory, CLSCTX_INPROC_SERVER_, REGCLS_MULTIPLEUSE_, &cookie2) != HR_CO_E_OBJISREG)
        fail_step("COM", "duplicate-register");

    /* Activate, and call through the object's __stdcall vtable. */
    pv = (void*)0;
    if (create(&kClsidSmoke, (void*)0, CLSCTX_INPROC_SERVER_, &kIidSmoke, &pv) != 0 || pv == (void*)0)
        fail_step("COM", "CoCreateInstance");
    SmokeObj* obj = (SmokeObj*)pv;
    if (obj->vt->Ping(obj, 20) != 41 || g_ping_calls != 1)
        fail_step("COM", "interface-method");
    void* unk = (void*)0;
    if (obj->vt->QueryInterface(obj, &kIidUnknown, &unk) != 0 || unk != pv || obj->refs != 2)
        fail_step("COM", "QueryInterface");
    if (obj->vt->Release(obj) != 1u)
        fail_step("COM", "Release-1");
    if (obj->vt->Release(obj) != 0u || g_obj_released != 1)
        fail_step("COM", "Release-final");

    /* Interface the class does not implement; aggregation refused. */
    pv = (void*)1;
    if (create(&kClsidSmoke, (void*)0, CLSCTX_INPROC_SERVER_, &kIidBogus, &pv) != HR_E_NOINTERFACE || pv != (void*)0)
        fail_step("COM", "E_NOINTERFACE");
    pv = (void*)1;
    if (create(&kClsidSmoke, (void*)4, CLSCTX_INPROC_SERVER_, &kIidSmoke, &pv) != HR_CLASS_E_NOAGGREGATION ||
        pv != (void*)0)
        fail_step("COM", "CLASS_E_NOAGGREGATION");

    /* CoCreateInstanceEx: one supported + one unsupported interface. */
    SmokeMultiQi mq[2];
    mq[0].pIID = &kIidSmoke;
    mq[0].pItf = (void*)0;
    mq[0].hr = 0;
    mq[1].pIID = &kIidBogus;
    mq[1].pItf = (void*)0;
    mq[1].hr = 0;
    if (create_ex(&kClsidSmoke, (void*)0, CLSCTX_INPROC_SERVER_, (void*)0, 2u, mq) != HR_CO_S_NOTALLINTERFACES ||
        mq[0].hr != 0 || mq[0].pItf == (void*)0 || mq[1].hr != HR_E_NOINTERFACE || mq[1].pItf != (void*)0)
        fail_step("COM", "CoCreateInstanceEx");
    ((SmokeObj*)mq[0].pItf)->vt->Release(mq[0].pItf);

    /* CoGetClassObject hands back the registered factory itself. */
    void* cf = (void*)0;
    const LONG refs_before = g_cf_refs;
    if (get_class(&kClsidSmoke, CLSCTX_INPROC_SERVER_, (void*)0, &kIidClassFactory, &cf) != 0 ||
        cf != (void*)&g_factory || g_cf_refs != refs_before + 1)
        fail_step("COM", "CoGetClassObject");
    (void)g_factory.vt->Release(cf);

    /* Revoke: the registration (and the reference it held) is gone. */
    if (revoke(cookie) != 0)
        fail_step("COM", "CoRevokeClassObject");
    if (g_cf_refs != 1)
        fail_step("COM", "revoke-release");
    if (revoke(cookie) != HR_REGDB_E_CLASSNOTREG)
        fail_step("COM", "double-revoke");
    pv = (void*)1;
    if (create(&kClsidSmoke, (void*)0, CLSCTX_INPROC_SERVER_, &kIidSmoke, &pv) != HR_REGDB_E_CLASSNOTREG ||
        pv != (void*)0)
        fail_step("COM", "revoked-classnotreg");
    say("[pe32] COM class registry PASS\r\n");
}

/* ---- 4. A mapping outlives the file handle --------------------- */

static void file_mapping_parity(void)
{
    static const char kPath[] = "\\\\?\\GLOBALROOT\\tmp\\pe32_smoke_map.tmp";
    char got[4] = {0, 0, 0, 0};
    DWORD n = 0;
    HANDLE f = CreateFileA(kPath, 0xC0000000u /* GENERIC_READ | GENERIC_WRITE */, 0u, (void*)0, 2u /* CREATE_ALWAYS */,
                           0u, (HANDLE)0);
    if (f == (HANDLE)-1 || !WriteFile(f, "AAAA", 4u, &n, (void*)0) || n != 4u)
        fail_step("File mapping", "seed");
    const HANDLE m = CreateFileMappingA(f, (void*)0, 4u /* PAGE_READWRITE */, 0u, 0u, (const char*)0);
    if (m == (HANDLE)0 || !CloseHandle(f))
        fail_step("File mapping", "map");
    char* const view = (char*)MapViewOfFile(m, 2u /* FILE_MAP_WRITE */, 0u, 0u, 0u);
    if (view == (char*)0 || view[0] != 'A' || !CloseHandle(m))
        fail_step("File mapping", "view-after-close");
    view[0] = 'B';
    if (!UnmapViewOfFile(view))
        fail_step("File mapping", "unmap");
    f = CreateFileA(kPath, 0x80000000u, 0u, (void*)0, 3u /* OPEN_EXISTING */, 0u, (HANDLE)0);
    if (f == (HANDLE)-1 || !ReadFile(f, got, 4u, &n, (void*)0) || n != 4u || got[0] != 'B' || got[3] != 'A')
        fail_step("File mapping", "saved");
    (void)CloseHandle(f);
    /* The mapping's own handle is gone too: nothing holds the file. */
    if (!DeleteFileA(kPath))
        fail_step("File mapping", "delete");
    say("[pe32] File mapping after close PASS\r\n");
}

static void wow64_parity(void)
{
    module_name_parity();
    registry_parity();
    environment_parity();
    com_parity();
    file_mapping_parity();
    say("[pe32] WoW64 parity PASS\r\n");
}

void __cdecl mainCRTStartup(void)
{
    say("[pe32] hello from compat mode\r\n");

    const DWORD main_pid = GetCurrentProcessId();
    const DWORD main_tid = GetCurrentThreadId();
    const DWORD main_teb = read_fs_u32(0x18u);
    const DWORD main_peb = read_fs_u32(0x30u);

    DWORD created_tid = 0;
    HANDLE h = CreateThread((void*)0, PE32_CUSTOM_STACK_BYTES, pe32_worker,
                            (void*)(unsigned long)PE32_THREAD_PARAM_SENTINEL, 0u, &created_tid);
    if (h == (HANDLE)0 || created_tid == 0u)
        fail_and_exit("[pe32] CreateThread FAIL create\r\n");

    const DWORD wr = WaitForSingleObject(h, INFINITE);
    if (wr != WAIT_OBJECT_0)
        fail_and_exit("[pe32] CreateThread FAIL wait\r\n");

    DWORD exit_code = 0;
    if (!GetExitCodeThread(h, &exit_code) || exit_code != PE32_THREAD_EXIT_CODE)
        fail_and_exit("[pe32] CreateThread FAIL exitcode\r\n");

    if (!CloseHandle(h))
        fail_and_exit("[pe32] CreateThread FAIL close\r\n");

    if (g_worker_param != PE32_THREAD_PARAM_SENTINEL)
        fail_and_exit("[pe32] CreateThread FAIL param\r\n");

    if (g_worker_exc != 0xFFFFFFFFu || g_worker_teb == 0u || g_worker_teb == main_teb)
        fail_and_exit("[pe32] CreateThread FAIL teb\r\n");

    if (g_worker_peb == 0u || g_worker_peb != main_peb)
        fail_and_exit("[pe32] CreateThread FAIL peb\r\n");

    if (g_worker_pid != main_pid || g_worker_tid == 0u || g_worker_tid != g_worker_api_tid || g_worker_tid == main_tid)
        fail_and_exit("[pe32] CreateThread FAIL clientid\r\n");

    if (g_worker_stack_base <= g_worker_limit_before || g_worker_limit_after >= g_worker_limit_before ||
        (g_worker_stack_base - g_worker_limit_after) < 80u * 1024u || g_worker_stack_sum == 0u)
    {
        fail_and_exit("[pe32] CreateThread FAIL stack\r\n");
    }

    say("[pe32] CreateThread PASS\r\n");
    wow64_parity();
    ExitProcess(main_pid);

    __asm__ volatile("movl $0, %%eax\n\t"    /* SYS_EXIT */
                     "movl $0x32, %%ebx\n\t" /* rc = 0x32 */
                     "int $0x80\n\t"
                     :
                     :
                     : "eax", "ebx", "memory");
}
