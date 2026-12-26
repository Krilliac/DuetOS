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
std::map<std::string, DWORD> g_types;        // the same -> type
DWORD g_error = 0;
bool g_may_write = true;   // kCapFsWrite: files and registry
std::string g_late_file;   // another program creates it right before our CREATE_NEW
std::string g_write_limit; // writes to this file fail after the first byte
std::string g_console;
bool g_profile_known = true;
std::string g_locked;      // DeleteFileA refuses this file,
DWORD g_locked_error = 32; // with "sharing violation" or 5, "access denied"
DWORD g_attr_error = 0;    // GetFileAttributesA fails with it although the file is there

// Lookups fail while the file or key may well be there: the kernel's table of 8
// registry handles per process is full, the right to read is gone. Lookup number
// g_fail_at fails, and every later one too when g_fail_all is set.
int g_lookups = 0;
int g_fail_at = -1;
bool g_fail_all = false;

bool LookupFails()
{
    const int n = g_lookups++;
    return g_fail_at >= 0 && (n == g_fail_at || (g_fail_all && n > g_fail_at));
}

void FailLookups(int at, bool all)
{
    g_lookups = 0;
    g_fail_at = at;
    g_fail_all = all;
}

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
    g_types.clear();
    FailLookups(-1, false);
    g_profile_known = true;
    g_locked.clear();
    g_locked_error = 32;
    g_attr_error = 0;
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
BOOL RemoveDirectoryA(const char* path) // an empty one goes, as in kernel32
{
    const std::string below = std::string(path) + "\\";
    for (const auto& dir : g_dirs)
        if (dir.compare(0, below.size(), below) == 0)
            return 0;
    for (const auto& file : g_files)
        if (file.first.compare(0, below.size(), below) == 0)
            return 0;
    return g_dirs.erase(path) != 0;
}
DWORD GetFileAttributesA(const char* path)
{
    if (g_attr_error != 0 || LookupFails())
        g_error = g_attr_error != 0 ? g_attr_error : 5;
    else if (g_files.count(path) == 0 && g_dirs.count(path) == 0)
        g_error = g_dirs.count(Parent(path)) == 0 ? 3 : 2; // as Windows: "path not found" without the folder
    else
        return 0x80u;
    return 0xFFFFFFFFu;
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
    else if (g_locked == path)
        g_error = g_locked_error;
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
    if (LookupFails())
        return 87; // what advapi32 makes of a full handle table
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
LSTATUS RegSetValueExA(HANDLE key, const char* name, DWORD, DWORD type, const unsigned char* data, DWORD len)
{
    if (!g_may_write)
        return 5;
    g_values[At(key).path + "|" + name] = std::string(reinterpret_cast<const char*>(data), len);
    g_types[At(key).path + "|" + name] = type;
    return 0;
}
LSTATUS RegQueryValueExA(HANDLE key, const char* name, DWORD*, DWORD* type, unsigned char* data, DWORD* len)
{
    if (LookupFails())
        return 87;
    const auto value = g_values.find(At(key).path + "|" + name);
    if (value == g_values.end())
        return 2;
    const DWORD cap = *len;
    *len = static_cast<DWORD>(value->second.size());
    if (type != nullptr)
        *type = g_types[value->first];
    if (data == nullptr)
        return 0;
    if (cap < *len)
        return 234;
    std::memcpy(data, value->second.data(), *len);
    return 0;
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
LSTATUS RegEnumKeyExA(HANDLE key, DWORD index, char* name, DWORD* len, DWORD*, char*, DWORD*, void*)
{
    if (LookupFails())
        return 87;
    for (const std::string& other : g_keys)
    {
        if (Parent(other) != At(key).path || other == At(key).path || index-- != 0)
            continue;
        const std::string leaf = other.substr(At(key).path.size() + 1);
        if (*len <= leaf.size())
            return 234;
        *len = static_cast<DWORD>(leaf.size());
        std::strcpy(name, leaf.c_str());
        return 0;
    }
    return 259;
}
LSTATUS RegQueryInfoKeyA(HANDLE key, char*, DWORD*, DWORD*, DWORD* subkeys, DWORD*, DWORD*, DWORD* values, DWORD*,
                         DWORD*, DWORD*, void*)
{
    if (LookupFails())
        return 87;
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
    if (!g_profile_known)
        return -1;
    std::strcpy(path, kProfile.c_str());
    return 0;
}

namespace
{

const std::string kEntry = std::string(MSI_UNINSTALL_KEY) + MSI_FIXTURE_PRODUCT;
const std::string kCache = kProfile + "\\AppData\\Local\\Microsoft\\Installer\\" + MSI_FIXTURE_PRODUCT + ".msi";

struct Snapshot
{
    std::map<std::string, std::string> files, values;
    std::set<std::string> keys;
    bool operator==(const Snapshot&) const = default;
};

Snapshot Now()
{
    return {g_files, g_values, g_keys};
}

void Restore(const Snapshot& state)
{
    Reset();
    g_dirs = {"X:"};
    g_files = state.files;
    g_values = state.values;
    g_keys = state.keys;
}

UINT Install()
{
    return MsiInstallProductA(kPackage.c_str(), "");
}

UINT Remove()
{
    return MsiConfigureProductA(MSI_FIXTURE_PRODUCT, 0, INSTALLSTATE_ABSENT);
}

// The product is installed and the caller holds every registry handle it may
// have. That is not "not installed": nothing goes, and it can be removed later.
void AFailedLookupIsNotAnAbsentProduct()
{
    Reset();
    EXPECT_EQ(Install(), 0u);
    const Snapshot installed = Now();
    EXPECT_EQ(installed.files.count(kCache), 1u);

    FailLookups(0, true);
    const UINT removed = Remove();
    EXPECT_TRUE(removed != 0 && removed != MSI_ERR_UNKNOWN_PRODUCT);
    EXPECT_TRUE(Now() == installed);
    FailLookups(0, true);
    const UINT again = Install();
    EXPECT_TRUE(again != 0);
    EXPECT_TRUE(Now() == installed);

    FailLookups(-1, false);
    EXPECT_EQ(Remove(), 0u);
    EXPECT_EQ(g_files.size(), 1u);
    EXPECT_TRUE(g_values.empty());
}

// The same for every single lookup on the way, failing alone or with all that
// follow, whatever state the product is in: an installed product keeps its
// cached package until it is gone, and once lookups work again it can always be
// removed and installed.
void AnyLookupMayFail()
{
    Reset();
    const Snapshot absent = Now();
    EXPECT_EQ(Install(), 0u);
    const Snapshot installed = Now();
    Snapshot half = installed; // an install that stopped before its last value
    half.values.erase(kEntry + "|WindowsInstaller");
    Snapshot leftover = absent; // and one that stopped before the entry's first value
    leftover.files[kCache] = installed.files.at(kCache);
    leftover.keys = installed.keys;

    int failed = 0;
    for (const Snapshot* state : std::initializer_list<const Snapshot*>{&absent, &installed, &half, &leftover})
    {
        for (const bool install : {true, false})
        {
            for (const bool all : {true, false})
            {
                for (int at = 0;; ++at)
                {
                    Restore(*state);
                    FailLookups(at, all);
                    const UINT rc = install ? Install() : Remove();
                    const bool reached = g_lookups > at;
                    FailLookups(-1, false);
                    if (!reached)
                        break;
                    failed += rc != 0;
                    if (state == &installed && install)
                    {
                        EXPECT_TRUE(rc != 0);
                        EXPECT_TRUE(Now() == installed);
                    }
                    if (state == &installed || state == &half)
                    {
                        EXPECT_TRUE(rc != MSI_ERR_UNKNOWN_PRODUCT);
                        // As long as the entry is there, so is what removes the product.
                        EXPECT_TRUE(g_keys.count(kEntry) == 0 || g_files.count(kCache) != 0);
                    }
                    if (rc == 0)
                        EXPECT_EQ(g_files.count(kHello), install ? size_t{1} : size_t{0});
                    const UINT later = Remove();
                    EXPECT_TRUE(later == 0 || later == MSI_ERR_UNKNOWN_PRODUCT);
                    EXPECT_EQ(g_files.size(), 1u);
                    EXPECT_EQ(g_keys.count(kEntry), 0u);
                    EXPECT_TRUE(g_values.empty());
                    EXPECT_EQ(Install(), 0u);
                }
            }
        }
    }
    EXPECT_TRUE(failed > 100);
}

// No LocalPackage value, but a cached package: the cache goes, and "not
// installed" is the answer, only once the entry was seen to be gone or not ours.
void ACacheWithoutItsMarkNeedsAnAnswerToo()
{
    Reset();
    const Snapshot absent = Now();
    EXPECT_EQ(Install(), 0u);
    Snapshot empty = absent; // none of the product's files and values, only its keys
    empty.files[kCache] = g_files.at(kCache);
    empty.keys = g_keys;
    Snapshot foreign = empty;
    foreign.values[kEntry + "|DisplayName"] = "Other App";

    for (const Snapshot* state : std::initializer_list<const Snapshot*>{&empty, &foreign})
    {
        for (const bool all : {true, false})
        {
            for (int at = 0;; ++at)
            {
                Restore(*state);
                FailLookups(at, all);
                const UINT rc = Remove();
                const bool reached = g_lookups > at;
                FailLookups(-1, false);
                if (!reached)
                    break;
                if (state == &foreign)
                    EXPECT_TRUE(Now() == foreign);
                EXPECT_TRUE(g_keys.count(kEntry) == 0 || g_files.count(kCache) != 0);
                EXPECT_TRUE(rc != 0);
                if (rc == MSI_ERR_UNKNOWN_PRODUCT)
                {
                    EXPECT_EQ(g_keys.count(kEntry), state == &foreign ? size_t{1} : size_t{0});
                    // "Not installed" is the answer once nothing of the run is left.
                    EXPECT_EQ(g_files.count(kCache), state == &foreign ? size_t{1} : size_t{0});
                }
            }
        }
    }

    // Somebody else's entry is never written into, also when the look at it fails.
    for (const bool all : {true, false})
    {
        for (int at = 0;; ++at)
        {
            Restore(foreign);
            FailLookups(at, all);
            const UINT rc = Install();
            const bool reached = g_lookups > at;
            FailLookups(-1, false);
            if (!reached)
                break;
            EXPECT_TRUE(rc != 0);
            EXPECT_TRUE(Now() == foreign);
        }
    }
}

// Listing: a product that could not be looked up is not "unknown", and a list
// that broke off is not at its end.
void ListingReportsWhatItCouldNotRead()
{
    Reset();
    char code[39] = "";
    EXPECT_EQ(MsiEnumProductsA(0, code), 259u); // no Uninstall key at all
    EXPECT_EQ(MsiQueryProductStateA(MSI_FIXTURE_PRODUCT), INSTALLSTATE_UNKNOWN);
    EXPECT_EQ(Install(), 0u);
    EXPECT_EQ(MsiEnumProductsA(0, code), 0u);
    EXPECT_EQ(std::string(code), std::string(MSI_FIXTURE_PRODUCT));
    EXPECT_EQ(MsiEnumProductsA(1, code), 259u);
    EXPECT_EQ(MsiQueryProductStateA(MSI_FIXTURE_PRODUCT), INSTALLSTATE_DEFAULT);

    for (int at = 0;; ++at)
    {
        FailLookups(at, false);
        const UINT listed = MsiEnumProductsA(0, code);
        const bool reached = g_lookups > at;
        if (!reached)
            break;
        EXPECT_EQ(listed, 1610u); // ERROR_BAD_CONFIGURATION
    }
    char name[64];
    for (int at = 0; at < 3; ++at) // the key, the mark, the value
    {
        DWORD len = sizeof(name);
        FailLookups(at, false);
        EXPECT_EQ(MsiGetProductInfoA(MSI_FIXTURE_PRODUCT, "ProductName", name, &len), 1610u);
        FailLookups(at, false);
        EXPECT_EQ(MsiQueryProductStateA(MSI_FIXTURE_PRODUCT), -6); // INSTALLSTATE_BADCONFIG
    }
}

// A file that could be neither deleted nor looked at is still there.
void ARefusedDeleteIsNotAMissingFile()
{
    for (const DWORD refusal : {32u, 5u}) // sharing violation, access denied
    {
        for (const DWORD query : {5u, 2u}) // 2: a lower layer may call any failure that
        {
            Reset();
            EXPECT_EQ(Install(), 0u);
            g_locked = kHello;
            g_locked_error = refusal;
            g_attr_error = query;
            EXPECT_TRUE(Remove() != 0);
            g_attr_error = 0;
            EXPECT_EQ(g_files.count(kHello), 1u);
            EXPECT_EQ(g_files.count(kCache), 1u);
            EXPECT_EQ(g_keys.count(kEntry), 1u);
            g_locked.clear();
            EXPECT_EQ(Remove(), 0u);
            EXPECT_EQ(g_files.size(), 1u);
        }
    }
}

// Without the profile the cached package cannot be found; that says nothing
// about the product.
void AnUnknownProfileIsNotAnAbsentProduct()
{
    Reset();
    EXPECT_EQ(Install(), 0u);
    g_values.erase(kEntry + "|WindowsInstaller"); // an uninstall that stopped part way
    const Snapshot before = Now();
    g_profile_known = false;
    const UINT rc = Remove();
    EXPECT_TRUE(rc != 0 && rc != MSI_ERR_UNKNOWN_PRODUCT);
    EXPECT_TRUE(Now() == before);
    g_profile_known = true;
    EXPECT_EQ(Remove(), 0u);
}

} // namespace

int main()
{
    // The fake is good enough for an ordinary install and removal.
    Reset();
    EXPECT_EQ(MsiInstallProductA(kPackage.c_str(), ""), 0u);
    EXPECT_EQ(g_files[kHello], std::string("hello from msi\r\n"));
    EXPECT_EQ(MsiConfigureProductA(MSI_FIXTURE_PRODUCT, 0, INSTALLSTATE_ABSENT), 0u);
    EXPECT_EQ(g_files.size(), 1u);
    EXPECT_TRUE(g_values.empty());

    // A folder that was there before the install is not the product's to remove,
    // after an uninstall as after a rollback.
    const std::string folder = kProfile + "\\AppData\\Local\\Programs\\MsiSmoke";
    for (const bool rollback : {false, true})
    {
        Reset();
        for (size_t at = folder.find('\\'); at != std::string::npos; at = folder.find('\\', at + 1))
            g_dirs.insert(folder.substr(0, at));
        g_dirs.insert(folder);
        g_write_limit = rollback ? kHello : std::string();
        EXPECT_EQ(MsiInstallProductA(kPackage.c_str(), ""), rollback ? 1603u : 0u);
        if (!rollback)
            EXPECT_EQ(MsiConfigureProductA(MSI_FIXTURE_PRODUCT, 0, INSTALLSTATE_ABSENT), 0u);
        EXPECT_EQ(g_files.size(), 1u);
        EXPECT_EQ(g_dirs.count(folder), 1u);
    }
    Reset();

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

    AFailedLookupIsNotAnAbsentProduct();
    AnyLookupMayFail();
    ACacheWithoutItsMarkNeedsAnAnswerToo();
    ListingReportsWhatItCouldNotRead();
    ARefusedDeleteIsNotAMissingFile();
    AnUnknownProfileIsNotAnAbsentProduct();
    return ::duetos_host_test::finish_main("msi_binding");
}
