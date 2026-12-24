// msi.dll's binding to kernel32 / advapi32 (userland/libs/msi/msi.c), compiled
// from its source against an in-memory Win32: what a refused or raced create
// makes of an install. tests/host/test_dp_win32_kernel32_{fs,io}.c grade that
// kernel32 reports the errors this fake uses.

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <string>

#include "host_test_helper.h"

// msi.c carries its own copies for the freestanding build.
#define memset msi_memset
#define memcpy msi_memcpy
#undef __declspec
#define __declspec(x)
#include "../../userland/libs/msi/msi.c"
#undef __declspec
#undef memcpy
#undef memset

#include "msi_fixture.h"

namespace
{

const std::string kProfile = "X:\\Users\\duetos";
const std::string kHello = kProfile + "\\AppData\\Local\\Programs\\MsiSmoke\\hello.txt";
const std::string kPackage = "X:\\pkg.msi";

struct Open
{
    std::string path;
    size_t at;
};

std::map<std::string, std::string> g_files;
std::set<std::string> g_dirs;
std::set<std::string> g_keys;
std::map<std::string, std::string> g_values; // "key|name" -> data
DWORD g_error = 0;
bool g_may_write = true;   // kCapFsWrite: files and registry
std::string g_late_file;   // another program creates it right before our CREATE_NEW
std::string g_write_limit; // writes to this file fail after the first byte
std::string g_console;

std::string Parent(const std::string& path)
{
    return path.substr(0, path.rfind('\\'));
}

HANDLE NewHandle(const std::string& path)
{
    return new Open{path, 0};
}

Open& At(HANDLE h)
{
    return *static_cast<Open*>(h);
}

void Reset()
{
    g_files.clear();
    g_files[kPackage] = std::string(reinterpret_cast<const char*>(kMsiFixture_good), sizeof(kMsiFixture_good));
    g_dirs = {"X:"};
    g_keys = {"Software"};
    g_values.clear();
    g_error = 0;
    g_may_write = true;
    g_late_file.clear();
    g_write_limit.clear();
    g_console.clear();
}

} // namespace

HANDLE GetProcessHeap(void)
{
    return nullptr;
}
void* HeapAlloc(HANDLE, DWORD, size_t bytes)
{
    return std::malloc(bytes);
}
BOOL HeapFree(HANDLE, DWORD, void* mem)
{
    std::free(mem);
    return 1;
}
DWORD GetLastError(void)
{
    return g_error;
}
BOOL CreateDirectoryA(const char* path, void*)
{
    if (g_dirs.count(path) != 0)
        g_error = 183;
    else if (!g_may_write)
        g_error = 5;
    else if (g_dirs.count(Parent(path)) == 0)
        g_error = 3;
    else
        return g_dirs.insert(path).second;
    return 0;
}
BOOL RemoveDirectoryA(const char*)
{
    return 0;
}
DWORD GetFileAttributesA(const char* path)
{
    return g_files.count(path) != 0 || g_dirs.count(path) != 0 ? 0x80u : 0xFFFFFFFFu;
}
HANDLE CreateFileA(const char* path, DWORD, DWORD, void*, DWORD disposition, DWORD, HANDLE)
{
    if (disposition == 1 && g_late_file == path)
        g_files[path] = "theirs";
    const bool there = g_files.count(path) != 0;
    if (disposition == 1 ? there : !there)
        g_error = there ? 80 : 2;
    else if (disposition == 1 && !g_may_write)
        g_error = 5;
    else if (disposition == 1 && g_dirs.count(Parent(path)) == 0)
        g_error = 31;
    else
    {
        g_files[path];
        return NewHandle(path);
    }
    return INVALID_FILE;
}
BOOL ReadFile(HANDLE file, void* buf, DWORD len, DWORD* done, void*)
{
    const std::string& data = g_files[At(file).path];
    *done = std::min(len, static_cast<DWORD>(data.size() - At(file).at));
    std::memcpy(buf, data.data() + At(file).at, *done);
    At(file).at += *done;
    return 1;
}
BOOL WriteFile(HANDLE file, const void* buf, DWORD len, DWORD* done, void*)
{
    if (file == nullptr) // GetStdHandle
    {
        g_console.append(static_cast<const char*>(buf), len);
        *done = len;
        return 1;
    }
    std::string& data = g_files[At(file).path];
    *done = At(file).path == g_write_limit ? (data.empty() ? 1 : 0) : len;
    data.append(static_cast<const char*>(buf), *done);
    g_error = 112;
    return *done != 0;
}
DWORD GetFileSize(HANDLE file, DWORD* high)
{
    *high = 0;
    return static_cast<DWORD>(g_files[At(file).path].size());
}
BOOL CloseHandle(HANDLE handle)
{
    delete static_cast<Open*>(handle);
    return 1;
}
BOOL DeleteFileA(const char* path)
{
    if (!g_may_write)
        g_error = 5;
    else if (g_files.erase(path) == 0)
        g_error = 2;
    else
        return 1;
    return 0;
}
HANDLE GetStdHandle(DWORD)
{
    return nullptr;
}
LSTATUS RegOpenKeyExA(HANDLE, const char* sub, DWORD, DWORD, HANDLE* out)
{
    if (g_keys.count(sub) == 0)
        return 2;
    *out = NewHandle(sub);
    return 0;
}
LSTATUS RegCreateKeyExA(HANDLE, const char* sub, DWORD, const char*, DWORD, DWORD, void*, HANDLE* out, DWORD*)
{
    if (!g_may_write)
        return 5;
    for (std::string key = sub; !key.empty(); key = key.find('\\') == std::string::npos ? "" : Parent(key))
        g_keys.insert(key);
    *out = NewHandle(sub);
    return 0;
}
LSTATUS RegCloseKey(HANDLE key)
{
    return CloseHandle(key) ? 0 : 6;
}
LSTATUS RegSetValueExA(HANDLE key, const char* name, DWORD, DWORD, const unsigned char* data, DWORD len)
{
    if (!g_may_write)
        return 5;
    g_values[At(key).path + "|" + name] = std::string(reinterpret_cast<const char*>(data), len);
    return 0;
}
LSTATUS RegQueryValueExA(HANDLE key, const char* name, DWORD*, DWORD*, unsigned char*, DWORD*)
{
    return g_values.count(At(key).path + "|" + name) != 0 ? 0 : 2;
}
LSTATUS RegDeleteValueA(HANDLE key, const char* name)
{
    if (!g_may_write)
        return 5;
    return g_values.erase(At(key).path + "|" + name) != 0 ? 0 : 2;
}
LSTATUS RegDeleteKeyA(HANDLE, const char* sub)
{
    if (!g_may_write)
        return 5;
    return g_keys.erase(sub) != 0 ? 0 : 2;
}
LSTATUS RegDeleteTreeW(HANDLE, const WCHAR* sub)
{
    std::string key;
    for (; *sub != 0; ++sub)
        key += static_cast<char>(*sub);
    if (!g_may_write)
        return 5;
    if (g_keys.count(key) == 0)
        return 2;
    std::erase_if(g_keys, [&](const std::string& k) { return k == key || k.rfind(key + "\\", 0) == 0; });
    std::erase_if(g_values,
                  [&](const auto& v) { return v.first.rfind(key + "|", 0) == 0 || v.first.rfind(key + "\\", 0) == 0; });
    return 0;
}
LSTATUS RegEnumKeyExA(HANDLE, DWORD, char*, DWORD*, DWORD*, char*, DWORD*, void*)
{
    return 259;
}
LSTATUS RegQueryInfoKeyA(HANDLE key, char*, DWORD*, DWORD*, DWORD* subkeys, DWORD*, DWORD*, DWORD* values, DWORD*,
                         DWORD*, DWORD*, void*)
{
    *subkeys = 0;
    *values = 0;
    for (const std::string& other : g_keys)
        *subkeys += Parent(other) == At(key).path && other != At(key).path;
    for (const auto& [name, data] : g_values)
        *values += name.rfind(At(key).path + "|", 0) == 0;
    return 0;
}
long SHGetFolderPathA(HANDLE, int, HANDLE, DWORD, char* path)
{
    std::strcpy(path, kProfile.c_str());
    return 0;
}

int main()
{
    // The fake is good enough for an ordinary install and removal.
    Reset();
    EXPECT_EQ(MsiInstallProductA(kPackage.c_str(), ""), 0u);
    EXPECT_EQ(g_files[kHello], std::string("hello from msi\r\n"));
    EXPECT_EQ(MsiConfigureProductA(MSI_FIXTURE_PRODUCT, 0, INSTALLSTATE_ABSENT), 0u);
    EXPECT_EQ(g_files.size(), 1u);
    EXPECT_TRUE(g_values.empty());

    // What the program added to its own Uninstall entry goes with it.
    const std::string entry = std::string(MSI_UNINSTALL_KEY) + MSI_FIXTURE_PRODUCT;
    EXPECT_EQ(MsiInstallProductA(kPackage.c_str(), ""), 0u);
    g_values[entry + "|EstimatedSize"] = "1234";
    g_keys.insert(entry + "\\Extra");
    EXPECT_EQ(MsiConfigureProductA(MSI_FIXTURE_PRODUCT, 0, INSTALLSTATE_ABSENT), 0u);
    EXPECT_EQ(g_keys.count(entry), 0u);
    EXPECT_EQ(g_keys.count(entry + "\\Extra"), 0u);
    EXPECT_TRUE(g_values.empty());
    EXPECT_EQ(MsiInstallProductA(kPackage.c_str(), ""), 0u);

    // Without the right to write: "access denied" in so many words, whether the
    // first refusal is a directory or, with all directories there, a file.
    const auto dirs = g_dirs;
    for (const bool have_dirs : {false, true})
    {
        Reset();
        if (have_dirs)
            g_dirs = dirs;
        g_may_write = false;
        EXPECT_EQ(MsiInstallProductA(kPackage.c_str(), ""), 5u);
        EXPECT_TRUE(g_console.find("access denied") != std::string::npos);
        EXPECT_EQ(g_files.size(), 1u);
        EXPECT_EQ(g_keys.size(), 1u);
    }

    // CREATE_NEW found another program's file: it stays.
    Reset();
    g_late_file = kHello;
    EXPECT_EQ(MsiInstallProductA(kPackage.c_str(), ""), 1603u);
    EXPECT_EQ(g_files.size(), 2u);
    EXPECT_EQ(g_files[kHello], std::string("theirs"));
    EXPECT_EQ(g_keys.size(), 1u);

    // A file of ours that was cut short goes.
    Reset();
    g_write_limit = kHello;
    EXPECT_EQ(MsiInstallProductA(kPackage.c_str(), ""), 1603u);
    EXPECT_EQ(g_files.size(), 1u);
    EXPECT_EQ(g_keys.size(), 1u);
    return ::duetos_host_test::finish_main("msi_binding");
}
