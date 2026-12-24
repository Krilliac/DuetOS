/*
 * userland/libs/msi/msi.c - msi.dll: per-user install, enumeration and removal
 * of simple Windows Installer packages.
 *
 * Every effect goes through kernel32 / advapi32, so the kernel's capability
 * gates decide what a caller may do: a process that may not write files gets
 * ERROR_ACCESS_DENIED, and nothing here asks for more. The parsing and the
 * rules live in msi_cfb/db/cab/plan/install.h, which tests/host builds too.
 */
// GAP: no SQL views, transforms, patches, feature selection or custom actions,
// ASCII paths only - revisit when a wanted installer needs one of them.
#include <stddef.h>

typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef unsigned short WCHAR;
typedef int BOOL;
typedef long LSTATUS;
typedef void* HANDLE;

#define IMPORT __declspec(dllimport)
#define EXPORT __declspec(dllexport)

IMPORT HANDLE GetProcessHeap(void);
IMPORT void* HeapAlloc(HANDLE heap, DWORD flags, size_t bytes);
IMPORT BOOL HeapFree(HANDLE heap, DWORD flags, void* mem);
IMPORT DWORD GetLastError(void);
IMPORT BOOL CreateDirectoryA(const char* path, void* sec);
IMPORT BOOL RemoveDirectoryA(const char* path);
IMPORT DWORD GetFileAttributesA(const char* path);
IMPORT HANDLE CreateFileA(const char* path, DWORD access, DWORD share, void* sec, DWORD disposition, DWORD flags,
                          HANDLE tmpl);
IMPORT BOOL ReadFile(HANDLE file, void* buf, DWORD len, DWORD* done, void* overlapped);
IMPORT BOOL WriteFile(HANDLE file, const void* buf, DWORD len, DWORD* done, void* overlapped);
IMPORT DWORD GetFileSize(HANDLE file, DWORD* high);
IMPORT BOOL CloseHandle(HANDLE handle);
IMPORT BOOL DeleteFileA(const char* path);
IMPORT HANDLE GetStdHandle(DWORD which);
IMPORT LSTATUS RegOpenKeyExA(HANDLE key, const char* sub, DWORD opts, DWORD access, HANDLE* out);
IMPORT LSTATUS RegCreateKeyExA(HANDLE key, const char* sub, DWORD reserved, const char* cls, DWORD opts, DWORD access,
                               void* sec, HANDLE* out, DWORD* disposition);
IMPORT LSTATUS RegCloseKey(HANDLE key);
IMPORT LSTATUS RegSetValueExA(HANDLE key, const char* name, DWORD reserved, DWORD type, const unsigned char* data,
                              DWORD len);
IMPORT LSTATUS RegQueryValueExA(HANDLE key, const char* name, DWORD* reserved, DWORD* type, unsigned char* data,
                                DWORD* len);
IMPORT LSTATUS RegDeleteValueA(HANDLE key, const char* name);
IMPORT LSTATUS RegDeleteKeyA(HANDLE key, const char* sub);
IMPORT LSTATUS RegDeleteTreeW(HANDLE key, const WCHAR* sub);
IMPORT LSTATUS RegEnumKeyExA(HANDLE key, DWORD index, char* name, DWORD* len, DWORD* reserved, char* cls,
                             DWORD* cls_len, void* written);
IMPORT LSTATUS RegQueryInfoKeyA(HANDLE key, char* cls, DWORD* cls_len, DWORD* reserved, DWORD* subkeys, DWORD* max_sub,
                                DWORD* max_cls, DWORD* values, DWORD* max_name, DWORD* max_data, DWORD* security,
                                void* written);
IMPORT long SHGetFolderPathA(HANDLE wnd, int folder, HANDLE token, DWORD flags, char* path);

#define MSI_ALLOC(n) HeapAlloc(GetProcessHeap(), 0, (size_t)(n))
#define MSI_FREE(p) msi_free(p)

static void msi_free(void* p)
{
    if (p)
        HeapFree(GetProcessHeap(), 0, p);
}

#include "msi_install.h"

/* The compiler may emit these for aggregate copies; there is no CRT. */
void* memset(void* dst, int c, size_t n)
{
    volatile u8* d = (volatile u8*)dst;
    while (n--)
        *d++ = (u8)c;
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n)
{
    volatile u8* d = (volatile u8*)dst;
    const u8* s = (const u8*)src;
    while (n--)
        *d++ = *s++;
    return dst;
}

#define HKCU ((HANDLE)(size_t)0x80000001ULL)
#define KEY_ALL 0xF003Fu
#define ERROR_SUCCESS 0u
#define ERROR_FILE_NOT_FOUND 2u
#define ERROR_PATH_NOT_FOUND 3u
#define ERROR_ACCESS_DENIED 5u
#define ERROR_SHARING_VIOLATION 32u
#define ERROR_CALL_NOT_IMPLEMENTED 120u
#define ERROR_MORE_DATA 234u
#define ERROR_NO_MORE_ITEMS 259u
#define ERROR_UNKNOWN_PROPERTY 1608u
#define ERROR_BAD_CONFIGURATION 1610u
#define ERROR_INVALID_COMMAND_LINE 1639u
#define INVALID_FILE ((HANDLE)(size_t) - 1)
#define PROFILE_CAP 260u /* SHGetFolderPath may write MAX_PATH characters */
#define INSTALLSTATE_BADCONFIG (-6)
#define INSTALLSTATE_UNKNOWN (-1)
#define INSTALLSTATE_ABSENT 2
#define INSTALLSTATE_DEFAULT 5

static u32 Win32Status(void)
{
    return GetLastError() == 5 ? MSI_ERR_ACCESS_DENIED : MSI_ERR_INSTALL_FAILURE;
}

static u32 HostMakeDir(void* ctx, const char* path)
{
    (void)ctx;
    if (CreateDirectoryA(path, 0) || GetLastError() == 183 /* already exists */)
        return 0;
    return Win32Status();
}

// GAP: kernel32 RemoveDirectory is a stub, so directories stay - when it lands.
static void HostRemoveDir(void* ctx, const char* path)
{
    (void)ctx;
    (void)RemoveDirectoryA(path);
}

/* Only "file not found" and "path not found" say that something is not there. */
static int HostFileExists(void* ctx, const char* path)
{
    (void)ctx;
    if (GetFileAttributesA(path) != 0xFFFFFFFFu)
        return MSI_PRESENT;
    const DWORD error = GetLastError();
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ? MSI_ABSENT : MSI_UNKNOWN;
}

static u32 HostWriteFile(void* ctx, const char* path, const u8* data, u32 len)
{
    (void)ctx;
    HANDLE f = CreateFileA(path, 0x40000000u /* GENERIC_WRITE */, 0, 0, 1 /* CREATE_NEW */, 0x80, 0);
    /* Refused outright, or created and then refused (kernel32 opens a new file a
     * second time): ours to clean up. After any other error it is not. */
    if (f == INVALID_FILE)
        return GetLastError() == 5 ? MSI_ERR_ACCESS_DENIED : MSI_NOT_CREATED;
    u32 done = 0, rc = 0;
    while (done < len && !rc)
    {
        DWORD n = len - done < 65536u ? len - done : 65536u, wrote = 0;
        if (!WriteFile(f, data + done, n, &wrote, 0) || wrote == 0)
            rc = Win32Status();
        done += wrote;
    }
    CloseHandle(f);
    return rc;
}

/* Whole file, bounded by the package cap. `*out` is MSI_ALLOC'd. */
static u32 HostReadFile(void* ctx, const char* path, u8** out, u32* len)
{
    (void)ctx;
    HANDLE f = CreateFileA(path, 0x80000000u /* GENERIC_READ */, 1 /* share read */, 0, 3 /* OPEN_EXISTING */, 0x80, 0);
    if (f == INVALID_FILE)
        return GetLastError() == 5 ? MSI_ERR_ACCESS_DENIED : 1619u /* ERROR_INSTALL_PACKAGE_OPEN_FAILED */;
    DWORD high = 0;
    const DWORD size = GetFileSize(f, &high);
    u32 rc = 1619u;
    u8* buf = (high == 0 && size <= MSI_CFB_MAX_BYTES) ? (u8*)MSI_ALLOC((size_t)size + 1) : 0;
    if (buf)
    {
        u32 done = 0;
        while (done < size)
        {
            DWORD got = 0;
            if (!ReadFile(f, buf + done, size - done < 65536u ? size - done : 65536u, &got, 0) || got == 0)
                break;
            done += got;
        }
        if (done == size)
        {
            *out = buf;
            *len = size;
            rc = 0;
        }
        else
        {
            MSI_FREE(buf);
        }
    }
    CloseHandle(f);
    return rc;
}

static u32 HostDeleteFile(void* ctx, const char* path)
{
    (void)ctx;
    if (DeleteFileA(path))
        return 0;
    const DWORD error = GetLastError();
    /* kernel32 calls most unlink failures "not found": ask the file. A refusal is
     * one whatever the query says. */
    if (error != ERROR_ACCESS_DENIED && error != ERROR_SHARING_VIOLATION && HostFileExists(ctx, path) == MSI_ABSENT)
        return 0;
    return error == ERROR_ACCESS_DENIED ? MSI_ERR_ACCESS_DENIED : MSI_ERR_INSTALL_FAILURE;
}

static u32 RegStatus(LSTATUS rc)
{
    return rc == 0 ? 0u : rc == 5 ? MSI_ERR_ACCESS_DENIED : MSI_ERR_INSTALL_FAILURE;
}

/* advapi32 answers "file not found" for a key or value that is not there, and
 * another error when it could not look (87: the process has no handle left). */
static int RegLookup(LSTATUS rc)
{
    return rc == 0 ? MSI_PRESENT : rc == (LSTATUS)ERROR_FILE_NOT_FOUND ? MSI_ABSENT : MSI_UNKNOWN;
}

static int HostKeyExists(void* ctx, const char* key)
{
    (void)ctx;
    HANDLE h = 0;
    const LSTATUS rc = RegOpenKeyExA(HKCU, key, 0, 0x20019u /* KEY_READ */, &h);
    if (rc == 0)
        RegCloseKey(h);
    return RegLookup(rc);
}

static int HostValueExists(void* ctx, const char* key, const char* name)
{
    (void)ctx;
    HANDLE h = 0;
    DWORD len = 0;
    LSTATUS rc = RegOpenKeyExA(HKCU, key, 0, 0x20019u, &h);
    if (rc != 0)
        return RegLookup(rc);
    rc = RegQueryValueExA(h, name, 0, 0, 0, &len);
    RegCloseKey(h);
    return rc == (LSTATUS)ERROR_MORE_DATA ? MSI_PRESENT : RegLookup(rc);
}

static u32 HostCreateKey(void* ctx, const char* key)
{
    (void)ctx;
    HANDLE h = 0;
    const LSTATUS rc = RegCreateKeyExA(HKCU, key, 0, 0, 0, KEY_ALL, 0, &h, 0);
    if (rc == 0)
        RegCloseKey(h);
    return RegStatus(rc);
}

static u32 HostSetValue(void* ctx, const char* key, const char* name, u32 type, const u8* data, u32 len)
{
    (void)ctx;
    HANDLE h = 0;
    LSTATUS rc = RegOpenKeyExA(HKCU, key, 0, KEY_ALL, &h);
    if (rc != 0)
        return RegStatus(rc);
    rc = RegSetValueExA(h, name, 0, type, data, len);
    RegCloseKey(h);
    return RegStatus(rc);
}

static u32 HostDeleteValue(void* ctx, const char* key, const char* name)
{
    (void)ctx;
    HANDLE h = 0;
    LSTATUS rc = RegOpenKeyExA(HKCU, key, 0, KEY_ALL, &h);
    if (rc == 0)
    {
        rc = RegDeleteValueA(h, name);
        RegCloseKey(h);
    }
    return rc == (LSTATUS)ERROR_FILE_NOT_FOUND ? 0u : RegStatus(rc);
}

static u32 HostDeleteKeyIfEmpty(void* ctx, const char* key)
{
    (void)ctx;
    HANDLE h = 0;
    DWORD subkeys = 1, values = 1;
    LSTATUS rc = RegOpenKeyExA(HKCU, key, 0, KEY_ALL, &h);
    if (rc == 0)
    {
        rc = RegQueryInfoKeyA(h, 0, 0, 0, &subkeys, 0, 0, &values, 0, 0, 0, 0);
        RegCloseKey(h);
    }
    if (rc == 0 && subkeys == 0 && values == 0)
        rc = RegDeleteKeyA(HKCU, key);
    return rc == (LSTATUS)ERROR_FILE_NOT_FOUND ? 0u : RegStatus(rc);
}

static u32 HostDeleteTree(void* ctx, const char* key)
{
    (void)ctx;
    WCHAR wide[128];
    u32 i = 0;
    for (; key[i]; ++i)
    {
        if (i + 1 >= sizeof(wide) / sizeof(wide[0]))
            return MSI_ERR_INSTALL_FAILURE;
        wide[i] = (u8)key[i];
    }
    wide[i] = 0;
    const LSTATUS rc = RegDeleteTreeW(HKCU, wide);
    return rc == (LSTATUS)ERROR_FILE_NOT_FOUND ? 0u : RegStatus(rc);
}

static void HostMessage(void* ctx, const char* text)
{
    (void)ctx;
    HANDLE err = GetStdHandle((DWORD)-12);
    DWORD wrote = 0;
    char line[200] = "msi: ";
    (void)MsiAppend(line, sizeof(line), text);
    (void)MsiAppend(line, sizeof(line), "\r\n");
    (void)WriteFile(err, line, MsiLen(line), &wrote, 0);
}

/* An unknown profile is "", which MsiPlanBuild refuses. */
static void MakeHost(MsiHost* h, char profile[PROFILE_CAP])
{
    profile[0] = 0;
    if (SHGetFolderPathA(0, 0x28 /* CSIDL_PROFILE */, 0, 0, profile) != 0)
        profile[0] = 0;
    h->ctx = 0;
    h->profile = profile;
    h->make_dir = HostMakeDir;
    h->remove_dir = HostRemoveDir;
    h->file_exists = HostFileExists;
    h->write_file = HostWriteFile;
    h->read_file = HostReadFile;
    h->delete_file = HostDeleteFile;
    h->reg_key_exists = HostKeyExists;
    h->reg_value_exists = HostValueExists;
    h->reg_create_key = HostCreateKey;
    h->reg_set = HostSetValue;
    h->reg_delete_value = HostDeleteValue;
    h->reg_delete_key_if_empty = HostDeleteKeyIfEmpty;
    h->reg_delete_tree = HostDeleteTree;
    h->message = HostMessage;
}

/* UTF-16 to bytes; a code unit above 0xFF fails rather than aliasing. */
static int Narrow(const WCHAR* in, char* out, u32 cap)
{
    u32 i = 0;
    for (; in && in[i]; ++i)
    {
        if (i + 1 >= cap || in[i] > 0xFF)
            return 0;
        out[i] = (char)in[i];
    }
    out[i] = 0;
    return 1;
}

/* Copy a result string under the MSI buffer contract (*len in chars). */
static u32 OutString(const char* value, char* a, WCHAR* w, DWORD* len)
{
    const DWORD n = MsiLen(value);
    if (!len)
        return (a || w) ? MSI_ERR_INVALID_PARAMETER : ERROR_SUCCESS;
    const DWORD cap = *len;
    *len = n;
    if (!a && !w)
        return ERROR_SUCCESS;
    if (cap <= n)
        return ERROR_MORE_DATA;
    for (DWORD i = 0; i <= n; ++i)
    {
        if (a)
            a[i] = value[i];
        else
            w[i] = (u8)value[i];
    }
    return ERROR_SUCCESS;
}

/* "" or NULL installs; "REMOVE=ALL" uninstalls; anything else is refused
 * rather than silently ignored. */
static int ParseCommandLine(const char* cmd, int* remove)
{
    *remove = 0;
    while (cmd && *cmd == ' ')
        ++cmd;
    if (!cmd || !*cmd)
        return 1;
    static const char kRemove[] = "REMOVE=ALL";
    u32 i = 0;
    while (kRemove[i] && MsiLower(cmd[i]) == MsiLower(kRemove[i]))
        ++i;
    if (kRemove[i])
        return 0;
    for (cmd += i; *cmd == ' '; ++cmd)
    {
    }
    *remove = 1;
    return *cmd == 0;
}

EXPORT UINT MsiInstallProductA(const char* path, const char* command_line)
{
    int remove = 0;
    if (!path || !path[0])
        return MSI_ERR_INVALID_PARAMETER;
    if (!ParseCommandLine(command_line, &remove))
        return ERROR_INVALID_COMMAND_LINE;
    MsiHost h;
    char profile[PROFILE_CAP];
    MakeHost(&h, profile);
    u8* pkg = 0;
    u32 len = 0;
    u32 rc = HostReadFile(0, path, &pkg, &len);
    if (rc)
        return rc;
    if (!remove)
    {
        rc = MsiInstallPackage(pkg, len, &h);
    }
    else
    {
        MsiPlan* p = (MsiPlan*)MSI_ALLOC(sizeof(MsiPlan));
        if (!p)
        {
            rc = MSI_ERR_OUTOFMEMORY;
        }
        else
        {
            rc = MsiPlanBuild(p, pkg, len, profile, 0) ? MsiUninstallProduct(p->product, &h) : p->status;
            MsiPlanClose(p);
            MSI_FREE(p);
        }
    }
    MSI_FREE(pkg);
    return rc;
}

EXPORT UINT MsiInstallProductW(const WCHAR* path, const WCHAR* command_line)
{
    char apath[MSI_PATH], cmd[256];
    if (!Narrow(path, apath, sizeof(apath)) || !Narrow(command_line, cmd, sizeof(cmd)))
        return MSI_ERR_INVALID_PARAMETER;
    return MsiInstallProductA(apath, cmd);
}

// GAP: only INSTALLSTATE_ABSENT (uninstall), no repair / advertise - when needed.
EXPORT UINT MsiConfigureProductA(const char* product, int level, int state)
{
    (void)level;
    if (!product)
        return MSI_ERR_INVALID_PARAMETER;
    if (state != INSTALLSTATE_ABSENT)
        return ERROR_CALL_NOT_IMPLEMENTED;
    MsiHost h;
    char profile[PROFILE_CAP];
    MakeHost(&h, profile);
    return MsiUninstallProduct(product, &h);
}

EXPORT UINT MsiConfigureProductW(const WCHAR* product, int level, int state)
{
    char code[64];
    if (!product || !Narrow(product, code, sizeof(code)))
        return MSI_ERR_INVALID_PARAMETER;
    return MsiConfigureProductA(code, level, state);
}

/* Value `name` of an msi-installed product's Uninstall entry.
 * ERROR_BAD_CONFIGURATION when it could not be looked up. */
static u32 ProductValue(const char* product, const char* name, char* out, u32 cap)
{
    char key[128] = MSI_UNINSTALL_KEY;
    HANDLE h = 0;
    DWORD type = 0, len = cap - 1, mark = 0, mark_len = sizeof(mark);
    if (!product || !MsiIsGuid(product))
        return MSI_ERR_INVALID_PARAMETER;
    (void)MsiAppend(key, sizeof(key), product);
    LSTATUS st = RegOpenKeyExA(HKCU, key, 0, 0x20019u, &h);
    if (st != 0)
        return RegLookup(st) == MSI_ABSENT ? MSI_ERR_UNKNOWN_PRODUCT : ERROR_BAD_CONFIGURATION;
    u32 rc = MSI_ERR_UNKNOWN_PRODUCT;
    st = RegQueryValueExA(h, "WindowsInstaller", 0, 0, (unsigned char*)&mark, &mark_len);
    if (st == 0 && mark == 1)
    {
        rc = ERROR_UNKNOWN_PROPERTY;
        st = RegQueryValueExA(h, name, 0, &type, (unsigned char*)out, &len);
        if (st == 0 && type == MSI_REG_SZ && len < cap)
        {
            out[len] = 0;
            rc = ERROR_SUCCESS;
        }
    }
    RegCloseKey(h);
    /* A value too big for its buffer was read all the same: not one of ours. */
    return st != (LSTATUS)ERROR_MORE_DATA && RegLookup(st) == MSI_UNKNOWN ? ERROR_BAD_CONFIGURATION : rc;
}

EXPORT UINT MsiEnumProductsA(DWORD index, char* product)
{
    char key[128] = MSI_UNINSTALL_KEY;
    HANDLE h = 0;
    if (!product)
        return MSI_ERR_INVALID_PARAMETER;
    key[MsiLen(key) - 1] = 0;
    LSTATUS st = RegOpenKeyExA(HKCU, key, 0, 0x20019u, &h);
    if (st != 0)
        return RegLookup(st) == MSI_ABSENT ? ERROR_NO_MORE_ITEMS : ERROR_BAD_CONFIGURATION;
    DWORD seen = 0;
    u32 rc = ERROR_NO_MORE_ITEMS;
    for (DWORD i = 0; rc == ERROR_NO_MORE_ITEMS; ++i)
    {
        char name[128], version[64];
        DWORD len = sizeof(name);
        st = RegEnumKeyExA(h, i, name, &len, 0, 0, 0, 0);
        if (st == (LSTATUS)ERROR_NO_MORE_ITEMS)
            break;
        const u32 found =
            st == 0 ? ProductValue(name, "DisplayVersion", version, sizeof(version)) : ERROR_BAD_CONFIGURATION;
        if (found == ERROR_BAD_CONFIGURATION) /* a product would be missing from the list */
            rc = found;
        if (found != ERROR_SUCCESS && found != ERROR_UNKNOWN_PROPERTY)
            continue;
        if (seen++ == index)
        {
            MsiCopy(product, name, 39);
            rc = ERROR_SUCCESS;
        }
    }
    RegCloseKey(h);
    return rc;
}

EXPORT UINT MsiEnumProductsW(DWORD index, WCHAR* product)
{
    char code[39];
    if (!product)
        return MSI_ERR_INVALID_PARAMETER;
    const u32 rc = MsiEnumProductsA(index, code);
    if (rc == ERROR_SUCCESS)
        for (u32 i = 0; i < 39; ++i)
            product[i] = (u8)code[i];
    return rc;
}

static const char* PropertyValueName(const char* property)
{
    static const char* const kMap[][2] = {{"InstalledProductName", "DisplayName"},
                                          {"ProductName", "DisplayName"},
                                          {"VersionString", "DisplayVersion"},
                                          {"Publisher", "Publisher"},
                                          {"LocalPackage", "LocalPackage"}};
    for (u32 i = 0; i < sizeof(kMap) / sizeof(kMap[0]); ++i)
        if (property && MsiEq(property, kMap[i][0]))
            return kMap[i][1];
    return 0;
}

static u32 ProductInfo(const char* product, const char* property, char* a, WCHAR* w, DWORD* len)
{
    char value[MSI_PATH];
    const char* name = PropertyValueName(property);
    if (!name)
        return ERROR_UNKNOWN_PROPERTY;
    const u32 rc = ProductValue(product, name, value, sizeof(value));
    return rc ? rc : OutString(value, a, w, len);
}

EXPORT UINT MsiGetProductInfoA(const char* product, const char* property, char* value, DWORD* len)
{
    return ProductInfo(product, property, value, 0, len);
}

EXPORT UINT MsiGetProductInfoW(const WCHAR* product, const WCHAR* property, WCHAR* value, DWORD* len)
{
    char code[64], name[64];
    if (!product || !property || !Narrow(product, code, sizeof(code)) || !Narrow(property, name, sizeof(name)))
        return MSI_ERR_INVALID_PARAMETER;
    return ProductInfo(code, name, 0, value, len);
}

EXPORT int MsiQueryProductStateA(const char* product)
{
    char version[64];
    const u32 rc = ProductValue(product, "DisplayVersion", version, sizeof(version));
    if (rc == ERROR_BAD_CONFIGURATION)
        return INSTALLSTATE_BADCONFIG;
    return (rc == ERROR_SUCCESS || rc == ERROR_UNKNOWN_PROPERTY) ? INSTALLSTATE_DEFAULT : INSTALLSTATE_UNKNOWN;
}

EXPORT int MsiQueryProductStateW(const WCHAR* product)
{
    char code[64];
    return (product && Narrow(product, code, sizeof(code))) ? MsiQueryProductStateA(code) : INSTALLSTATE_UNKNOWN;
}

/* Handles: a small table of open databases. */
#define MSI_MAX_HANDLES 8u
typedef struct MsiOpen
{
    MsiDb db;
    u8* bytes;
} MsiOpen;
static MsiOpen* g_open[MSI_MAX_HANDLES];

// GAP: read-only and no views, so a caller can only validate a package - with SQL.
EXPORT UINT MsiOpenDatabaseA(const char* path, const char* persist, unsigned long* handle)
{
    if (!path || !handle)
        return MSI_ERR_INVALID_PARAMETER;
    if (persist != 0) /* MSIDBOPEN_READONLY is (LPCTSTR)0 */
        return ERROR_CALL_NOT_IMPLEMENTED;
    MsiOpen* open = (MsiOpen*)MSI_ALLOC(sizeof(MsiOpen));
    u32 len = 0;
    if (!open)
        return MSI_ERR_OUTOFMEMORY;
    MsiZero(open, sizeof(*open));
    u32 rc = HostReadFile(0, path, &open->bytes, &len);
    if (!rc && !MsiDbOpen(&open->db, open->bytes, len))
        rc = MSI_ERR_PACKAGE_INVALID;
    for (u32 i = 0; !rc && i < MSI_MAX_HANDLES; ++i)
    {
        MsiOpen* expected = 0;
        if (__atomic_compare_exchange_n(&g_open[i], &expected, open, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        {
            *handle = i + 1;
            return ERROR_SUCCESS;
        }
    }
    if (!rc)
        MsiDbClose(&open->db);
    MSI_FREE(open->bytes);
    MSI_FREE(open);
    return rc ? rc : MSI_ERR_OUTOFMEMORY;
}

EXPORT UINT MsiOpenDatabaseW(const WCHAR* path, const WCHAR* persist, unsigned long* handle)
{
    char apath[MSI_PATH];
    if (!path || !Narrow(path, apath, sizeof(apath)))
        return MSI_ERR_INVALID_PARAMETER;
    return MsiOpenDatabaseA(apath, (const char*)persist, handle);
}

EXPORT UINT MsiCloseHandle(unsigned long handle)
{
    if (handle == 0)
        return ERROR_SUCCESS;
    MsiOpen* open = handle <= MSI_MAX_HANDLES ? __atomic_exchange_n(&g_open[handle - 1], 0, __ATOMIC_ACQ_REL) : 0;
    if (!open)
        return 6u; /* ERROR_INVALID_HANDLE */
    MsiDbClose(&open->db);
    MSI_FREE(open->bytes);
    MSI_FREE(open);
    return ERROR_SUCCESS;
}

// STUB: there is no installer UI; the level is only remembered and returned.
EXPORT int MsiSetInternalUI(int level, HANDLE* window)
{
    static int current = 2; /* INSTALLUILEVEL_NONE */
    (void)window;
    const int old = current;
    if (level != 0 /* NOCHANGE */)
        current = level;
    return old;
}
