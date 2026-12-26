// msi.dll's portable core (userland/libs/msi): compound file, database tables,
// MSZIP cabinet and the install / uninstall engine, run against an in-memory
// filesystem and HKCU. Packages come from tools/build/make-msi-fixture.py.

#include <algorithm>
#include <cstdlib>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "host_test_helper.h"

// Allocations left before one fails; -1 = none fails.
static int g_alloc_fuel = -1;
static void* TestAlloc(size_t n)
{
    if (g_alloc_fuel >= 0 && g_alloc_fuel-- == 0)
        return nullptr;
    return std::malloc(n);
}
#define MSI_ALLOC(n) TestAlloc(n)
#define MSI_FREE(p) std::free(p)
#include "../../userland/libs/msi/msi_install.h"

#include "msi_fixture.h"

namespace
{

const char* const kProfile = "X:\\Users\\duetos";
const char* const kHello = "X:\\Users\\duetos\\AppData\\Local\\Programs\\MsiSmoke\\hello.txt";
const char* const kBig = "X:\\Users\\duetos\\AppData\\Local\\Programs\\MsiSmoke\\data\\big.bin";
const char* const kLink =
    "X:\\Users\\duetos\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\MSI Smoke.lnk";
const std::string kUninstall =
    std::string("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\") + MSI_FIXTURE_PRODUCT;

struct FakeSystem
{
    std::map<std::string, std::string> files;
    // HKCU subkey -> name -> data. A key's parents are always there too.
    std::map<std::string, std::map<std::string, std::string>> keys = {{"Software", {}}};
    // What another program creates while the installer is running (once, after
    // it has started to write, or right after it removed a key tree).
    std::map<std::string, std::string> late_files;
    std::map<std::string, std::map<std::string, std::string>> late_keys;
    bool deny_writes = false;
    bool deny_deletes = false;    // a process without kCapFsWrite
    std::set<std::string> locked; // files held open without FILE_SHARE_DELETE, value names that cannot go
    int fuel = -1;                // changes left before the process dies; -1 = no limit
    std::string last_message;

    // 1: the change happens. 0: the process dies during it. -1: already dead.
    int Step()
    {
        if (fuel < 0)
            return 1;
        if (fuel == 0)
        {
            fuel = -2;
            return 0;
        }
        --fuel;
        return 1;
    }
    bool Dead() const { return fuel == -2; }

    void AddKey(const std::string& key)
    {
        for (size_t at = key.find('\\'); at != std::string::npos; at = key.find('\\', at + 1))
            keys[key.substr(0, at)];
        keys[key];
    }
    void OtherProgramRuns()
    {
        files.insert(late_files.begin(), late_files.end());
        for (const auto& [key, values] : late_keys)
        {
            AddKey(key);
            keys[key].insert(values.begin(), values.end());
        }
        late_files.clear();
        late_keys.clear();
    }
};

FakeSystem& Sys(void* ctx)
{
    return *static_cast<FakeSystem*>(ctx);
}

// Every change goes through here, so a dead process changes nothing more.
bool Alive(void* ctx)
{
    FakeSystem& sys = Sys(ctx);
    return !sys.Dead() && sys.Step() == 1;
}

MsiHost MakeHost(FakeSystem& sys)
{
    MsiHost h{};
    h.ctx = &sys;
    h.profile = kProfile;
    h.make_dir = [](void* c, const char*) -> u32
    {
        if (!Alive(c))
            return MSI_ERR_INSTALL_FAILURE;
        return Sys(c).deny_writes ? MSI_ERR_ACCESS_DENIED : 0u;
    };
    h.file_exists = [](void* c, const char* p) -> int { return Sys(c).files.count(p) != 0; };
    h.write_file = [](void* c, const char* p, const u8* d, u32 n) -> u32
    {
        if (Sys(c).Dead())
            return MSI_ERR_INSTALL_FAILURE;
        if (Sys(c).Step() == 0) // dies half way through the file
        {
            Sys(c).files.emplace(p, std::string(reinterpret_cast<const char*>(d), n / 2));
            return MSI_ERR_INSTALL_FAILURE;
        }
        if (Sys(c).deny_writes)
            return MSI_ERR_ACCESS_DENIED;
        if (Sys(c).files.count(p) != 0) // CREATE_NEW, as msi.dll opens it
            return 80;                  // ERROR_FILE_EXISTS
        Sys(c).files[p] = std::string(reinterpret_cast<const char*>(d), n);
        return 0;
    };
    h.read_file = [](void* c, const char* p, u8** out, u32* len) -> u32
    {
        if (Sys(c).files.count(p) == 0)
            return MSI_ERR_INSTALL_FAILURE;
        const std::string& data = Sys(c).files[p];
        *out = static_cast<u8*>(std::malloc(data.size() + 1));
        std::memcpy(*out, data.data(), data.size());
        *len = static_cast<u32>(data.size());
        return 0;
    };
    h.delete_file = [](void* c, const char* p) -> u32
    {
        if (!Alive(c))
            return MSI_ERR_INSTALL_FAILURE;
        if (Sys(c).files.count(p) == 0)
            return 0;
        if (Sys(c).deny_deletes)
            return MSI_ERR_ACCESS_DENIED;
        if (Sys(c).locked.count(p) != 0)
            return MSI_ERR_INSTALL_FAILURE;
        Sys(c).files.erase(p);
        return 0;
    };
    h.reg_key_exists = [](void* c, const char* k) -> int { return Sys(c).keys.count(k) != 0; };
    h.reg_value_exists = [](void* c, const char* k, const char* n) -> int
    { return Sys(c).keys.count(k) != 0 && Sys(c).keys[k].count(n) != 0; };
    h.reg_create_key = [](void* c, const char* k) -> u32
    {
        if (!Alive(c))
            return MSI_ERR_INSTALL_FAILURE;
        if (Sys(c).deny_writes)
            return MSI_ERR_ACCESS_DENIED;
        Sys(c).AddKey(k);
        Sys(c).OtherProgramRuns();
        return 0;
    };
    h.reg_set = [](void* c, const char* k, const char* n, u32, const u8* d, u32 len) -> u32
    {
        if (!Alive(c) || Sys(c).deny_writes || len > 256) // 256: the kernel's per-value payload cap
            return MSI_ERR_INSTALL_FAILURE;
        Sys(c).keys[k][n] = std::string(reinterpret_cast<const char*>(d), len);
        return 0;
    };
    h.reg_delete_value = [](void* c, const char* k, const char* n) -> u32
    {
        if (!Alive(c))
            return MSI_ERR_INSTALL_FAILURE;
        if (Sys(c).keys.count(k) == 0 || Sys(c).keys[k].count(n) == 0)
            return 0;
        if (Sys(c).deny_deletes)
            return MSI_ERR_ACCESS_DENIED;
        if (Sys(c).locked.count(n) != 0)
            return MSI_ERR_INSTALL_FAILURE;
        Sys(c).keys[k].erase(n);
        return 0;
    };
    h.reg_delete_key_if_empty = [](void* c, const char* k) -> u32
    {
        if (!Alive(c))
            return MSI_ERR_INSTALL_FAILURE;
        auto it = Sys(c).keys.find(k);
        if (it == Sys(c).keys.end() || !it->second.empty())
            return 0;
        const auto next = std::next(it);
        if (next != Sys(c).keys.end() && next->first.rfind(std::string(k) + "\\", 0) == 0) // has a subkey
            return 0;
        if (Sys(c).deny_deletes)
            return MSI_ERR_ACCESS_DENIED;
        Sys(c).keys.erase(it);
        return 0;
    };
    h.reg_delete_tree = [](void* c, const char* k) -> u32
    {
        auto& keys = Sys(c).keys;
        const std::string below = std::string(k) + "\\";
        for (auto it = std::prev(keys.end());; it = std::prev(keys.end())) // subkeys, deepest first
        {
            while (it != keys.begin() && it->first != k && it->first.rfind(below, 0) != 0)
                --it;
            if (it->first != k && it->first.rfind(below, 0) != 0)
            {
                Sys(c).OtherProgramRuns();
                return 0;
            }
            if (!Alive(c))
                return MSI_ERR_INSTALL_FAILURE;
            if (Sys(c).deny_deletes)
                return MSI_ERR_ACCESS_DENIED;
            for (const auto& [name, data] : it->second)
                if (Sys(c).locked.count(name) != 0)
                    return MSI_ERR_INSTALL_FAILURE;
            keys.erase(it);
        }
    };
    h.message = [](void* c, const char* text) { Sys(c).last_message = text; };
    return h;
}

// A product Windows would list: an Uninstall key carrying the installer mark.
bool Listed(FakeSystem& sys)
{
    for (const auto& [key, values] : sys.keys)
        if (key.rfind("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\", 0) == 0 &&
            values.count("WindowsInstaller") != 0)
            return true;
    return false;
}

// Success always means the product is listed afterwards.
u32 InstallBytes(FakeSystem& sys, const u8* pkg, u32 len)
{
    MsiHost h = MakeHost(sys);
    const u32 rc = MsiInstallPackage(pkg, len, &h);
    EXPECT_TRUE(rc != 0 || Listed(sys));
    return rc;
}

template <u32 N> u32 Install(FakeSystem& sys, const unsigned char (&pkg)[N])
{
    return InstallBytes(sys, pkg, N);
}

u32 Uninstall(FakeSystem& sys)
{
    MsiHost h = MakeHost(sys);
    return MsiUninstallProduct(MSI_FIXTURE_PRODUCT, &h);
}

const std::string kCache =
    std::string(kProfile) + "\\AppData\\Local\\Microsoft\\Installer\\" + MSI_FIXTURE_PRODUCT + ".msi";

void GoodPackageInstallsAndUninstalls()
{
    FakeSystem sys;
    EXPECT_EQ(Install(sys, kMsiFixture_good), 0u);
    EXPECT_EQ(sys.files.count(kHello), 1u);
    EXPECT_EQ(sys.files[kHello], std::string("hello from msi\r\n"));
    EXPECT_EQ(sys.files[kBig].size(), static_cast<size_t>(MSI_FIXTURE_BIG_SIZE));
    EXPECT_TRUE(sys.files[kBig].rfind("line 00199 of the big payload\n") == sys.files[kBig].size() - 30);
    EXPECT_EQ(sys.files.count(kLink), 1u);
    EXPECT_EQ(sys.keys["Software\\DuetOSMsiSmoke"]["InstallDir"],
              std::string("X:\\Users\\duetos\\AppData\\Local\\Programs\\MsiSmoke\\", 49));
    EXPECT_EQ(sys.keys["Software\\DuetOSMsiSmoke"]["Answer"], std::string("\x2a\0\0\0", 4));
    EXPECT_EQ(sys.keys[kUninstall]["DisplayName"], std::string("DuetOS MSI Smoke", 17));

    // A second install of the same product is refused and changes nothing.
    EXPECT_EQ(Install(sys, kMsiFixture_good), static_cast<u32>(MSI_ERR_PRODUCT_VERSION));

    MsiHost h = MakeHost(sys);
    EXPECT_EQ(MsiUninstallProduct(MSI_FIXTURE_PRODUCT, &h), 0u);
    EXPECT_TRUE(sys.files.empty());
    EXPECT_EQ(sys.keys.count(kUninstall), 0u);
    EXPECT_EQ(sys.keys.count("Software\\DuetOSMsiSmoke"), 0u);
    EXPECT_EQ(MsiUninstallProduct(MSI_FIXTURE_PRODUCT, &h), static_cast<u32>(MSI_ERR_UNKNOWN_PRODUCT));
}

void StoredCabinetInstalls()
{
    FakeSystem sys;
    EXPECT_EQ(Install(sys, kMsiFixture_stored), 0u);
    EXPECT_EQ(sys.files[kBig].size(), static_cast<size_t>(MSI_FIXTURE_BIG_SIZE));
}

template <u32 N> void ExpectRefused(const unsigned char (&pkg)[N], const char* why)
{
    FakeSystem sys;
    const u32 rc = Install(sys, pkg);
    EXPECT_TRUE(rc != 0);
    EXPECT_TRUE(sys.files.empty());
    EXPECT_TRUE(sys.keys == FakeSystem{}.keys);
    EXPECT_EQ(sys.last_message.find(why) != std::string::npos ? std::string(why) : sys.last_message, std::string(why));
}

void HostilePackagesAreRefused()
{
    ExpectRefused(kMsiFixture_dotdot, "directory name");
    ExpectRefused(kMsiFixture_dotdot_file, "file name");
    ExpectRefused(kMsiFixture_custom, "custom actions");
    ExpectRefused(kMsiFixture_hklm, "machine-wide registry");
    ExpectRefused(kMsiFixture_system, "outside the user's folders");
    ExpectRefused(kMsiFixture_allusers, "all users");
}

// A multi-string piece longer than the value buffer must end the parse, not
// step past the string; a table whose stream cannot be read is not "empty".
void OverlongAndUnreadableTablesAreRefused()
{
    ExpectRefused(kMsiFixture_longmulti, "too long");

    // Exact-size heap copy, so ASan sees a read past the terminator.
    const std::string value = "[~]" + std::string(2048, 'y');
    char* raw = static_cast<char*>(std::malloc(value.size() + 1));
    std::memcpy(raw, value.c_str(), value.size() + 1);
    MsiPlan plan{};
    MsiRegItem item{};
    plan.profile = kProfile;
    EXPECT_EQ(MsiRegData(&plan, raw, &item), 0);
    std::free(item.data);
    std::free(raw);

    u16 name[32];
    const u32 n = MsiStreamName("Registry", 1, name);
    std::vector<u8> bad(kMsiFixture_good, kMsiFixture_good + sizeof(kMsiFixture_good));
    bool patched = false;
    for (size_t at = 512; at + 128 <= bad.size() && !patched; at += 128)
    {
        u32 i = 0;
        while (i < n && MsiLe16(bad.data() + at + i * 2) == name[i])
            ++i;
        if (i != n || MsiLe16(bad.data() + at + 0x40) != (n + 1) * 2)
            continue;
        bad[at + 0x7A] = 0xFF; // stream size far beyond the file
        patched = true;
    }
    EXPECT_TRUE(patched);
    FakeSystem sys;
    MsiHost h = MakeHost(sys);
    EXPECT_TRUE(MsiInstallPackage(bad.data(), static_cast<u32>(bad.size()), &h) != 0);
    EXPECT_TRUE(sys.files.empty());

    // A cache left behind by an earlier failure does not block the install.
    FakeSystem stale;
    stale.files[kCache] = "leftover";
    EXPECT_EQ(Install(stale, kMsiFixture_good), 0u);
}

void FailureRollsBack()
{
    FakeSystem sys;
    EXPECT_EQ(Install(sys, kMsiFixture_bigvalue), static_cast<u32>(MSI_ERR_INSTALL_FAILURE));
    EXPECT_TRUE(sys.last_message.find("folders stay") != std::string::npos); // nothing removes them
    EXPECT_TRUE(sys.files.empty());
    EXPECT_TRUE(sys.keys == FakeSystem{}.keys);

    FakeSystem denied;
    denied.deny_writes = true;
    EXPECT_EQ(Install(denied, kMsiFixture_good), static_cast<u32>(MSI_ERR_ACCESS_DENIED));
    EXPECT_TRUE(denied.files.empty());

    // A file that is already there is not ours to overwrite or to delete.
    FakeSystem busy;
    busy.files[kBig] = "keep me";
    EXPECT_TRUE(Install(busy, kMsiFixture_good) != 0);
    EXPECT_EQ(busy.files.size(), 1u);
    EXPECT_EQ(busy.files[kBig], std::string("keep me"));
}

// Every offset and count in the package comes from the file: truncations and
// single-byte corruptions must end in an error or a clean install, never in an
// out-of-bounds access (ASan / UBSan grade this).
void DamagedPackagesStayInBounds()
{
    // Without checksums, so damaged cabinet data still reaches the decoder.
    const u32 n = sizeof(kMsiFixture_nochecksum);
    unsigned runs = 0;
    for (u32 len = 0; len < n; len += 251, ++runs)
    {
        std::vector<u8> cut(kMsiFixture_nochecksum, kMsiFixture_nochecksum + len);
        FakeSystem sys;
        (void)InstallBytes(sys, cut.data(), len);
    }
    for (u32 pos = 0; pos < n; pos += 7, ++runs)
    {
        for (const u8 value : {u8{0x00}, u8{0xFF}, static_cast<u8>(kMsiFixture_nochecksum[pos] ^ 0x80)})
        {
            std::vector<u8> bad(kMsiFixture_nochecksum, kMsiFixture_nochecksum + n);
            bad[pos] = value;
            FakeSystem sys;
            (void)InstallBytes(sys, bad.data(), n);
            for (const auto& [path, data] : sys.files)
                EXPECT_TRUE(path.rfind(kProfile, 0) == 0 && path.find("..") == std::string::npos);
        }
    }
    EXPECT_TRUE(runs > 1000);
}

// An uninstall that cannot delete everything says so, keeps the product listed
// and finishes when it is run again.
void UninstallThatCannotDeleteFails()
{
    FakeSystem sys;
    EXPECT_EQ(Install(sys, kMsiFixture_good), 0u);
    const auto files = sys.files;
    const auto keys = sys.keys;

    sys.deny_deletes = true; // FsRead only: the cache reads, nothing deletes
    EXPECT_EQ(Uninstall(sys), static_cast<u32>(MSI_ERR_ACCESS_DENIED));
    EXPECT_TRUE(sys.files == files);
    EXPECT_TRUE(sys.keys == keys);
    EXPECT_TRUE(sys.last_message.find("access denied") != std::string::npos);

    sys.deny_deletes = false;
    sys.locked.insert(kHello); // the program is running
    EXPECT_EQ(Uninstall(sys), static_cast<u32>(MSI_ERR_INSTALL_FAILURE));
    EXPECT_EQ(sys.files.count(kHello), 1u);
    EXPECT_EQ(sys.files.count(kCache), 1u);
    EXPECT_TRUE(Listed(sys));

    sys.locked = {"DisplayName"}; // the entry stays recognisable as ours
    EXPECT_EQ(Uninstall(sys), static_cast<u32>(MSI_ERR_INSTALL_FAILURE));
    EXPECT_EQ(sys.files.count(kCache), 1u);

    sys.locked.clear();
    EXPECT_EQ(Uninstall(sys), 0u);
    EXPECT_TRUE(sys.files.empty());
    EXPECT_EQ(sys.keys.count(kUninstall), 0u);
}

// Paths that do not fit refuse the package; they never "install" nothing.
void OverlongPathsAreRefused()
{
    ExpectRefused(kMsiFixture_longlink, "too long");
    ExpectRefused(kMsiFixture_longdir, "too long");
    ExpectRefused(kMsiFixture_longdefault, "too long");
}

void UnsupportedTablesAreRefused()
{
    ExpectRefused(kMsiFixture_table_RemoveFile, "does not support");
    ExpectRefused(kMsiFixture_table_RemoveRegistry, "does not support");
    ExpectRefused(kMsiFixture_table_CreateFolder, "does not support");
    ExpectRefused(kMsiFixture_table_LockPermissions, "does not support");
    ExpectRefused(kMsiFixture_table_MsiLockPermissionsEx, "does not support");
    ExpectRefused(kMsiFixture_table_Font, "does not support");
    ExpectRefused(kMsiFixture_table_MIME, "does not support");
    ExpectRefused(kMsiFixture_table_Verb, "does not support");
    ExpectRefused(kMsiFixture_table_AppId, "does not support");
    ExpectRefused(kMsiFixture_table_MsiServiceConfig, "does not support");
    ExpectRefused(kMsiFixture_table_RemoveIniFile, "does not support");
    ExpectRefused(kMsiFixture_table_ODBCDataSource, "does not support");
    ExpectRefused(kMsiFixture_table_ODBCTranslator, "does not support");
    ExpectRefused(kMsiFixture_table_Complus, "does not support");
    ExpectRefused(kMsiFixture_table_PublishComponent, "does not support");
    ExpectRefused(kMsiFixture_table_MsiEmbeddedUI, "does not support");
    ExpectRefused(kMsiFixture_table_Upgrade, "does not support");
    ExpectRefused(kMsiFixture_table_Condition, "does not support");
    ExpectRefused(kMsiFixture_table_AppSearch, "does not support");
    ExpectRefused(kMsiFixture_table_VendorExtension, "does not support");
    ExpectRefused(kMsiFixture_sourceonly, "run from source");

    FakeSystem sys; // descriptive tables do not refuse anything
    EXPECT_EQ(Install(sys, kMsiFixture_harmless), 0u);
}

// A value that is already there is not ours to overwrite, restore or delete.
void ExistingRegistryValuesSurvive()
{
    FakeSystem sys;
    sys.keys["Software\\DuetOSMsiSmoke"]["InstallDir"] = "user-value";
    const auto before = sys.keys;
    EXPECT_TRUE(Install(sys, kMsiFixture_bigvalue) != 0); // a later row fails too
    EXPECT_TRUE(sys.keys == before);
    EXPECT_TRUE(Install(sys, kMsiFixture_good) != 0);
    EXPECT_TRUE(sys.keys == before);
    EXPECT_TRUE(sys.files.empty());
    EXPECT_TRUE(sys.last_message.find("registry value") != std::string::npos);
}

void MultiStringForms()
{
    ExpectRefused(kMsiFixture_append, "appending");
    ExpectRefused(kMsiFixture_prepend, "appending");

    FakeSystem sys;
    EXPECT_EQ(Install(sys, kMsiFixture_replacemulti), 0u);
    EXPECT_EQ(sys.keys["Software\\DuetOSMsiSmoke"]["List"], std::string("a\0b\0\0", 5));

    // A piece that just fits, directly followed by [~], is whole; one and two
    // characters more are refused.
    for (const size_t extra : {size_t{0}, size_t{1}, size_t{2}})
    {
        const std::string value = "[~]" + std::string(MSI_VALUE - 1 + extra, 'y') + "[~]";
        char* raw = static_cast<char*>(std::malloc(value.size() + 1));
        std::memcpy(raw, value.c_str(), value.size() + 1);
        MsiPlan plan{};
        MsiRegItem item{};
        plan.profile = kProfile;
        EXPECT_EQ(MsiRegData(&plan, raw, &item), extra == 0 ? 1 : 0);
        std::free(item.data);
        std::free(raw);
    }
}

// The same limit without a closing [~]: the piece ends at the terminator, which
// nothing may step over.
void CutPiecesNeverPassTheTerminator()
{
    for (const size_t length : {size_t{MSI_VALUE - 1}, size_t{MSI_VALUE}, size_t{MSI_VALUE + 1}})
    {
        for (const bool first : {true, false})
        {
            const std::string body(length, 'y');
            const std::string value = first ? body + "[~]z" : "a[~]" + body;
            char* raw = static_cast<char*>(std::malloc(value.size() + 1));
            std::memcpy(raw, value.c_str(), value.size() + 1);
            MsiPlan plan{};
            MsiRegItem item{};
            plan.profile = kProfile;
            EXPECT_EQ(MsiRegData(&plan, raw, &item), 0);
            EXPECT_EQ(std::string(plan.error ? plan.error : ""), std::string("a registry value is too long"));
            std::free(item.data);
            std::free(raw);
        }
    }
}

// The cut is refused even where the pieces it would make are short: 2400
// characters that format to 600.
void CutPiecesAreRefusedWhateverTheyFormatTo()
{
    std::string value = "[~]";
    for (int i = 0; i < 600; ++i)
        value += "[\\a]";
    value += "[~]b[~]";
    MsiPlan plan{};
    MsiRegItem item{};
    plan.profile = kProfile;
    EXPECT_EQ(MsiRegData(&plan, value.c_str(), &item), 0);
    EXPECT_EQ(std::string(plan.error ? plan.error : ""), std::string("a registry value is too long"));
    std::free(item.data);
}

// Formatted text msi.dll cannot expand as Windows does refuses the package
// instead of writing a different value.
void FormattedTextIsExactOrRefused()
{
    MsiPlan plan{};
    char out[64];
    EXPECT_EQ(MsiFormat(&plan, "{plain} [\\[]x[\\]] {}", out, sizeof(out)), 1);
    EXPECT_EQ(std::string(out), std::string("{plain} [x] {}"));

    // The second row: Windows Installer sets these itself, so a blank would be wrong.
    for (const char* text : {"[%PATH]", "x{[Unset]}y", "{a [ProductName] b}", "[[Which]]", "a[Unset]b", "[]", "[1]",
                             "[LogonUser]", "[ComputerName]", "[SourceDir]", "[VersionNT]", "[Date]", "[ALLUSERS]"})
    {
        MsiPlan refused{};
        EXPECT_EQ(MsiFormat(&refused, text, out, sizeof(out)), 0);
        EXPECT_EQ(refused.status, static_cast<u32>(MSI_ERR_PACKAGE_REJECTED));
    }
    ExpectRefused(kMsiFixture_runtimeprop, "does not define");
    ExpectRefused(kMsiFixture_optional, "form that is not supported");
}

void KeyRowsDoWhatTheySayOrRefuse()
{
    FakeSystem sys;
    EXPECT_EQ(Install(sys, kMsiFixture_keycreate), 0u);
    EXPECT_EQ(sys.keys.count("Software\\DuetOSMsiSmoke\\Bare"), 1u);
    ExpectRefused(kMsiFixture_keydelete, "registry key on uninstall");
    ExpectRefused(kMsiFixture_keyreplace, "registry key on uninstall");
}

// A cached package decides what an uninstall deletes, so no package may write
// one for another product.
void PackagesCannotPlantACachedPackage()
{
    ExpectRefused(kMsiFixture_cacheplant, "installer's own folder");
}

// Without a profile every destination would land on the current drive's root.
void UnknownProfileIsRefused()
{
    for (const char* profile : {"", "X:", "Users\\duetos"})
    {
        FakeSystem sys;
        MsiHost h = MakeHost(sys);
        h.profile = profile;
        EXPECT_TRUE(MsiInstallPackage(kMsiFixture_good, sizeof(kMsiFixture_good), &h) != 0);
        EXPECT_TRUE(sys.files.empty());
        EXPECT_TRUE(sys.keys == FakeSystem{}.keys);
    }
}

// Any allocation may fail. The install then fails cleanly; it never reports
// success with a table it could not look up treated as absent.
void FailedAllocationsNeverReadAsSuccess()
{
    FakeSystem whole;
    EXPECT_EQ(Install(whole, kMsiFixture_good), 0u);
    int failures = 0;
    bool finished = false;
    for (int n = 0; n < 2000 && !finished; ++n)
    {
        FakeSystem sys, custom;
        g_alloc_fuel = n;
        const u32 rc = Install(sys, kMsiFixture_good);
        finished = g_alloc_fuel >= 0;
        g_alloc_fuel = n;
        const u32 evil = Install(custom, kMsiFixture_custom);
        g_alloc_fuel = -1;
        EXPECT_TRUE(evil != 0);
        EXPECT_TRUE(finished ? rc == 0 : rc != 0);
        EXPECT_TRUE(sys.files == (rc == 0 ? whole.files : FakeSystem{}.files));
        failures += rc != 0;
    }
    EXPECT_TRUE(finished);
    EXPECT_TRUE(failures > 20);
}

// msidbComponentAttributesPermanent: uninstall leaves the component behind, a
// failed install does not.
void PermanentComponentsStay()
{
    FakeSystem sys;
    EXPECT_EQ(Install(sys, kMsiFixture_permanent), 0u);
    EXPECT_EQ(Uninstall(sys), 0u);
    EXPECT_EQ(sys.files.count(kBig), 1u);
    EXPECT_EQ(sys.files.count(kHello), 0u);
    EXPECT_EQ(sys.keys.count("Software\\DuetOSMsiSmoke\\Kept"), 1u);
    EXPECT_EQ(sys.keys.count(kUninstall), 0u);

    // Installing again keeps what was left, changed or not.
    sys.files[kBig] = "the user's data";
    EXPECT_EQ(Install(sys, kMsiFixture_permanent), 0u);
    EXPECT_EQ(sys.files[kBig], std::string("the user's data"));

    FakeSystem failed;
    EXPECT_TRUE(Install(failed, kMsiFixture_permanent_fails) != 0);
    EXPECT_TRUE(failed.files.empty());
    EXPECT_TRUE(failed.keys == FakeSystem{}.keys);

    // A failed install leaves the ones that were there before it.
    FakeSystem before;
    before.files[kBig] = "the user's data";
    before.AddKey("Software\\DuetOSMsiSmoke\\Kept");
    before.keys["Software\\DuetOSMsiSmoke\\Kept"]["Setting"] = "the user's setting";
    const auto files = before.files;
    const auto keys = before.keys;
    EXPECT_EQ(Install(before, kMsiFixture_permanent_fails), static_cast<u32>(MSI_ERR_INSTALL_FAILURE));
    EXPECT_TRUE(before.files == files);
    EXPECT_TRUE(before.keys == keys);
}

// The product code is the package's own claim: an Uninstall entry another
// installer wrote under it is not ours to change, on any path.
void ForeignUninstallEntrySurvives()
{
    for (const bool cache_left : {false, true})
    {
        FakeSystem sys;
        sys.AddKey(kUninstall);
        sys.keys[kUninstall] = {{"DisplayName", "Other App"},
                                {"UninstallString", "other-uninstaller.exe /u"},
                                {"Publisher", "Other"},
                                {"InstallLocation", "X:\\Other"}};
        if (cache_left) // a run that stopped before it wrote its entry
            sys.files[kCache] = std::string(reinterpret_cast<const char*>(kMsiFixture_good), sizeof(kMsiFixture_good));
        const auto keys = sys.keys;
        const auto files = sys.files;
        EXPECT_EQ(Install(sys, kMsiFixture_good), static_cast<u32>(MSI_ERR_INSTALL_FAILURE));
        EXPECT_TRUE(sys.last_message.find("Uninstall entry") != std::string::npos);
        EXPECT_TRUE(Install(sys, kMsiFixture_bigvalue) != 0);
        EXPECT_EQ(Uninstall(sys), static_cast<u32>(MSI_ERR_UNKNOWN_PRODUCT));
        EXPECT_TRUE(sys.keys == keys);
        EXPECT_TRUE(sys.files == files);
        if (cache_left)
            continue;
        // Nor is one that says it came from an installer, whatever our cache holds.
        sys.keys[kUninstall]["WindowsInstaller"] = "\1";
        sys.files[kCache] = std::string(reinterpret_cast<const char*>(kMsiFixture_good), sizeof(kMsiFixture_good));
        const auto marked = sys.keys;
        EXPECT_EQ(Install(sys, kMsiFixture_good), static_cast<u32>(MSI_ERR_PRODUCT_VERSION));
        EXPECT_EQ(Uninstall(sys), static_cast<u32>(MSI_ERR_UNKNOWN_PRODUCT));
        EXPECT_TRUE(sys.keys == marked);
    }
}

// The Uninstall key records what is installed and what is ours, so a package may
// not write there: it could mark another product installed or block its own.
void PackagesCannotWriteUninstallEntries()
{
    const char* const why = "list of installed programs";
    ExpectRefused(kMsiFixture_entry_other, why);
    ExpectRefused(kMsiFixture_entry_other_permanent, why);
    ExpectRefused(kMsiFixture_entry_own_permanent, why);
    ExpectRefused(kMsiFixture_entry_case, why);
    ExpectRefused(kMsiFixture_entry_root, why);
    ExpectRefused(kMsiFixture_entry_property, why);

    FakeSystem sys; // a key that only starts with the same letters
    EXPECT_EQ(Install(sys, kMsiFixture_entry_beside), 0u);
}

// A program may add to its own Uninstall entry (EstimatedSize, a subkey). The
// entry is the product's all the same: it goes, and the product installs again.
void AdditionsToTheEntryGoWithTheProduct()
{
    for (const bool value : {true, false})
    {
        FakeSystem sys;
        EXPECT_EQ(Install(sys, kMsiFixture_good), 0u);
        if (value)
            sys.keys[kUninstall]["EstimatedSize"] = "1234";
        else
            sys.AddKey(kUninstall + "\\Extra\\Deeper");
        const FakeSystem installed = sys;
        EXPECT_EQ(Uninstall(sys), 0u);
        EXPECT_EQ(sys.keys.count(kUninstall), 0u);
        EXPECT_EQ(sys.keys.count(kUninstall + "\\Extra"), 0u);
        EXPECT_TRUE(sys.files.empty());
        EXPECT_EQ(Install(sys, kMsiFixture_good), 0u);

        // Dying at any change on the way still leaves nothing that blocks it.
        for (int n = 0; n < 200; ++n)
        {
            FakeSystem dying = installed;
            dying.fuel = n;
            (void)Uninstall(dying);
            if (!dying.Dead())
                break;
            dying.fuel = -1;
            const u32 again = Install(dying, kMsiFixture_good);
            EXPECT_TRUE(again == 0 || (again == MSI_ERR_PRODUCT_VERSION && Listed(dying)));
        }
    }

    // An entry that is there again right after its removal is not a success.
    FakeSystem back;
    EXPECT_EQ(Install(back, kMsiFixture_good), 0u);
    back.late_keys[kUninstall]["EstimatedSize"] = "1234";
    EXPECT_EQ(Uninstall(back), static_cast<u32>(MSI_ERR_INSTALL_FAILURE));
    EXPECT_EQ(back.keys[kUninstall].size(), 1u);
}

// An uninstall that stops while the entry's tree goes, its subkey already gone:
// the product is no longer listed, so the next install heals it instead of
// answering "already installed".
void AStopInsideTheEntryUnlistsTheProduct()
{
    FakeSystem installed;
    EXPECT_EQ(Install(installed, kMsiFixture_good), 0u);
    installed.AddKey(kUninstall + "\\Extra");
    int inside = 0;
    for (int n = 0; n < 200; ++n)
    {
        FakeSystem dying = installed;
        dying.fuel = n;
        (void)Uninstall(dying);
        if (!dying.Dead())
            break;
        if (dying.keys.count(kUninstall + "\\Extra") != 0 || dying.keys.count(kUninstall) == 0)
            continue;
        ++inside;
        EXPECT_FALSE(Listed(dying));
        dying.fuel = -1;
        EXPECT_EQ(Install(dying, kMsiFixture_good), 0u);
        EXPECT_TRUE(Listed(dying));
    }
    EXPECT_EQ(inside, 1);
}

// Another program creates a destination after the installer looked: the install
// fails and that program's file and value stay as they are.
void LateFilesAndValuesSurvive()
{
    FakeSystem file;
    file.late_files[kBig] = "theirs";
    EXPECT_EQ(Install(file, kMsiFixture_good), static_cast<u32>(MSI_ERR_INSTALL_FAILURE));
    EXPECT_EQ(file.files.size(), 1u);
    EXPECT_EQ(file.files[kBig], std::string("theirs"));
    EXPECT_TRUE(file.keys == FakeSystem{}.keys);

    FakeSystem value;
    value.late_keys["Software\\DuetOSMsiSmoke"]["Answer"] = "theirs";
    EXPECT_EQ(Install(value, kMsiFixture_good), static_cast<u32>(MSI_ERR_INSTALL_FAILURE));
    EXPECT_TRUE(value.files.empty());
    FakeSystem expected;
    expected.keys["Software\\DuetOSMsiSmoke"]["Answer"] = "theirs";
    EXPECT_TRUE(value.keys == expected.keys);
}

// "Could not look" is neither "there" nor "not there": nothing is overwritten,
// skipped or forgotten on a guess.
void UnknownAnswersStopTheRun()
{
    // The entry may still be there after its removal, so the cache stays.
    FakeSystem entry;
    EXPECT_EQ(Install(entry, kMsiFixture_good), 0u);
    MsiHost h = MakeHost(entry);
    h.reg_key_exists = [](void*, const char*) -> int { return MSI_UNKNOWN; };
    EXPECT_EQ(MsiUninstallProduct(MSI_FIXTURE_PRODUCT, &h), static_cast<u32>(MSI_ERR_INSTALL_FAILURE));
    EXPECT_EQ(entry.files.count(kCache), 1u);

    // A permanent component keeps what is there; for that it has to be there.
    // Refused before anything changes: the one step is the look at an empty entry.
    FakeSystem file;
    file.fuel = 1;
    h = MakeHost(file);
    h.file_exists = [](void*, const char* p) -> int { return p == std::string(kBig) ? MSI_UNKNOWN : MSI_ABSENT; };
    EXPECT_TRUE(MsiInstallPackage(kMsiFixture_permanent, sizeof(kMsiFixture_permanent), &h) != 0);
    EXPECT_FALSE(file.Dead());
    EXPECT_TRUE(file.files.empty());
    EXPECT_TRUE(file.keys == FakeSystem{}.keys);
    FakeSystem setting;
    setting.fuel = 1;
    h = MakeHost(setting);
    h.reg_value_exists = [](void*, const char* k, const char*) -> int
    { return k == std::string("Software\\DuetOSMsiSmoke\\Kept") ? MSI_UNKNOWN : MSI_ABSENT; };
    EXPECT_TRUE(MsiInstallPackage(kMsiFixture_permanent, sizeof(kMsiFixture_permanent), &h) != 0);
    EXPECT_FALSE(setting.Dead());
    EXPECT_TRUE(setting.files.empty());
    EXPECT_TRUE(setting.keys == FakeSystem{}.keys);

    // Which parents of the Uninstall entry were there: a rollback prunes the
    // others, so without that answer nothing may start.
    FakeSystem parent;
    parent.fuel = 1;
    h = MakeHost(parent);
    h.reg_key_exists = [](void* c, const char* k) -> int
    {
        if (k == std::string("Software\\Microsoft"))
            return MSI_UNKNOWN;
        return Sys(c).keys.count(k) != 0;
    };
    EXPECT_TRUE(MsiInstallPackage(kMsiFixture_good, sizeof(kMsiFixture_good), &h) != 0);
    EXPECT_FALSE(parent.Dead());
    EXPECT_TRUE(parent.files.empty());
    EXPECT_TRUE(parent.keys == FakeSystem{}.keys);

    // Another program's value appears while the files are written, and the second
    // look at it fails.
    FakeSystem value;
    value.late_keys["Software\\DuetOSMsiSmoke"]["Answer"] = "theirs";
    h = MakeHost(value);
    h.reg_value_exists = [](void* c, const char* k, const char* n) -> int
    { return Sys(c).keys.count(k) != 0 && Sys(c).keys[k].count(n) != 0 ? MSI_UNKNOWN : MSI_ABSENT; };
    EXPECT_TRUE(MsiInstallPackage(kMsiFixture_good, sizeof(kMsiFixture_good), &h) != 0);
    EXPECT_EQ(value.keys["Software\\DuetOSMsiSmoke"]["Answer"], std::string("theirs"));

    // An empty key that was there: a rollback must know that before it can fail.
    FakeSystem key;
    key.AddKey("Software\\DuetOSMsiSmoke");
    const auto before = key.keys;
    h = MakeHost(key);
    h.reg_key_exists = [](void* c, const char* k) -> int
    {
        if (k == std::string("Software\\DuetOSMsiSmoke"))
            return MSI_UNKNOWN;
        return Sys(c).keys.count(k) != 0;
    };
    EXPECT_TRUE(MsiInstallPackage(kMsiFixture_good, sizeof(kMsiFixture_good), &h) != 0);
    EXPECT_TRUE(key.files.empty());
    EXPECT_TRUE(key.keys == before);
}

// Rollback removes exactly the keys the install created, whatever their depth.
// Uninstall removes the package's own keys once they are empty.
void KeysAreRemovedAtAnyDepth()
{
    FakeSystem sys;
    EXPECT_TRUE(Install(sys, kMsiFixture_topkey_fails) != 0);
    EXPECT_TRUE(sys.keys == FakeSystem{}.keys);

    FakeSystem mine; // empty keys that were there stay
    mine.AddKey("MsiSmokeTop");
    mine.AddKey("MsiSmokeDeep\\One");
    mine.AddKey("Software\\DuetOSMsiSmoke");
    const auto before = mine.keys;
    EXPECT_TRUE(Install(mine, kMsiFixture_topkey_fails) != 0);
    EXPECT_TRUE(mine.keys == before);

    FakeSystem whole;
    EXPECT_EQ(Install(whole, kMsiFixture_topkey), 0u);
    EXPECT_EQ(whole.keys.count("MsiSmokeTop"), 1u);
    EXPECT_EQ(Uninstall(whole), 0u);
    EXPECT_EQ(whole.keys.count("MsiSmokeTop"), 0u);
    EXPECT_EQ(whole.keys.count("MsiSmokeDeep\\One\\Two"), 0u);
    EXPECT_EQ(whole.keys.count("MsiSmokeDeep\\One"), 1u); // it may have been there before
}

// A Property row named after a directory moves it, and may leave the profile.
void PropertiesThatMoveDirectoriesAreRefused()
{
    ExpectRefused(kMsiFixture_prop_dir, "directory with a property");
    ExpectRefused(kMsiFixture_prop_target, "directory with a property");
    ExpectRefused(kMsiFixture_prop_folder, "directory with a property");
}

void DamagedCabinetIsRefused()
{
    FakeSystem plain; // a checksum of 0 means "not supplied"
    EXPECT_EQ(Install(plain, kMsiFixture_nochecksum), 0u);

    std::string bytes(reinterpret_cast<const char*>(kMsiFixture_stored), sizeof(kMsiFixture_stored));
    const size_t at = bytes.find("hello from msi");
    EXPECT_TRUE(at != std::string::npos);
    bytes[at] = 'J';
    FakeSystem sys;
    EXPECT_TRUE(InstallBytes(sys, reinterpret_cast<const u8*>(bytes.data()), static_cast<u32>(bytes.size())) != 0);
    EXPECT_TRUE(sys.files.empty());
    EXPECT_TRUE(sys.last_message.find("damaged") != std::string::npos);

    ExpectRefused(kMsiFixture_filesize, "size");
}

void RowsWithoutTheirComponentAreRefused()
{
    ExpectRefused(kMsiFixture_reg_nocomponent, "component that does not exist");
    ExpectRefused(kMsiFixture_link_nocomponent, "component that does not exist");
}

// The [MS-SHLLINK] string at `*at`: a character count, then UTF-16.
std::string LinkString(const std::string& link, size_t* at)
{
    const u8* p = reinterpret_cast<const u8*>(link.data());
    std::string out;
    const u32 n = *at + 2 <= link.size() ? MsiLe16(p + *at) : 0;
    *at += 2;
    for (u32 i = 0; i < n && *at + 2 <= link.size(); ++i, *at += 2)
        out += static_cast<char>(p[*at]);
    return out;
}

void ShortcutsCarryTheirColumns()
{
    FakeSystem sys;
    EXPECT_EQ(Install(sys, kMsiFixture_link_full), 0u);
    const std::string link = sys.files[kLink];
    EXPECT_TRUE(link.size() > 0x4C + 0x314);
    if (link.size() <= 0x4C + 0x314)
        return;
    const u8* p = reinterpret_cast<const u8*>(link.data());
    EXPECT_EQ(MsiLe32(p + 20), 0x80u | 0x200u | 0x04u | 0x10u | 0x20u); // name, working directory, arguments
    EXPECT_EQ(MsiLe32(p + 60), 3u);                                     // SW_SHOWMAXIMIZED
    EXPECT_EQ(MsiLe16(p + 64), 0x0241u);
    size_t at = 0x4C;
    EXPECT_EQ(LinkString(link, &at), std::string("Says hello"));
    EXPECT_EQ(LinkString(link, &at), std::string("X:\\Users\\duetos\\AppData\\Local\\Programs\\MsiSmoke\\data\\"));
    EXPECT_EQ(LinkString(link, &at), std::string("--from-menu"));
    EXPECT_EQ(MsiLe32(p + at), 0x314u);
    EXPECT_EQ(link.size(), at + 0x314 + 4);

    ExpectRefused(kMsiFixture_link_badworkdir, "not supported");
}

// One package per rule that nothing else here would notice missing.
void MalformedPackagesAreRefused()
{
    ExpectRefused(kMsiFixture_dircycle, "outside the user's folders");
    ExpectRefused(kMsiFixture_device, "unsafe file name");
    ExpectRefused(kMsiFixture_trailingdot, "unsafe file name");
    ExpectRefused(kMsiFixture_badkey, "registry key is malformed");
    ExpectRefused(kMsiFixture_condition, "conditional components");
    ExpectRefused(kMsiFixture_samedest, "install the same file");
    ExpectRefused(kMsiFixture_dupvalue, "write the same registry value");
    ExpectRefused(kMsiFixture_badguid, "no valid ProductCode");
    ExpectRefused(kMsiFixture_badpool, "string pool");
    ExpectRefused(kMsiFixture_manyrows, "too many");
    ExpectRefused(kMsiFixture_manyfiles, "too many");
    ExpectRefused(kMsiFixture_manylinks, "too many");
    ExpectRefused(kMsiFixture_hugetotal, "too large");
    ExpectRefused(kMsiFixture_nestedsystem, "outside the user's folders");
    ExpectRefused(kMsiFixture_oddtable, "missing or malformed");
    ExpectRefused(kMsiFixture_longstring, "not a Windows Installer package");
}

void ExpectRefusedBytes(const std::vector<u8>& pkg)
{
    FakeSystem sys;
    EXPECT_TRUE(InstallBytes(sys, pkg.data(), static_cast<u32>(pkg.size())) != 0);
    EXPECT_TRUE(sys.files.empty());
}

// The FAT has room for more sectors than the file holds. A chain that ends in
// such a sector has a valid link and no data.
void ChainsStayInsideTheFile()
{
    std::vector<u8> bad(kMsiFixture_good, kMsiFixture_good + sizeof(kMsiFixture_good));
    const u32 beyond = static_cast<u32>(bad.size() / 512) - 1; // the first sector after the last
    const u32 fat_sector = MsiLe32(bad.data() + 0x4C + beyond / 128 * 4);
    EXPECT_TRUE(beyond / 128 < MsiLe32(bad.data() + 0x2C));
    if (beyond / 128 >= MsiLe32(bad.data() + 0x2C))
        return;
    MsiPut32(bad.data() + 512 * (fat_sector + 1) + beyond % 128 * 4, MSI_CFB_END);
    MsiPut32(bad.data() + 0x30, beyond); // the directory
    ExpectRefusedBytes(bad);
}

// A directory tree that loops: the walk for a name gives up before it reaches
// the entry behind the loop. That must not read as "no CustomAction rows".
void ALoopInTheDirectoryHidesNoTable()
{
    std::vector<u8> bad(kMsiFixture_custom, kMsiFixture_custom + sizeof(kMsiFixture_custom));
    MsiCfb cfb;
    EXPECT_TRUE(MsiCfbOpen(&cfb, bad.data(), static_cast<u32>(bad.size())) != 0);
    u16 name[32];
    const u32 hidden = MsiCfbFind(&cfb, name, MsiStreamName("CustomAction", 1, name));
    EXPECT_TRUE(hidden != MSI_CFB_NONE);
    const std::vector<u8> dir(cfb.dir, cfb.dir + static_cast<size_t>(cfb.dir_count) * 128);
    MsiCfbClose(&cfb);
    if (hidden == MSI_CFB_NONE)
        return;

    // Every other stream in one chain of right siblings; the last one is its own
    // right sibling and has the hidden one on its left.
    std::vector<u32> chain;
    for (u32 id = 1; id * 128 < dir.size(); ++id)
        if (dir[id * 128 + 0x42] == 2 && id != hidden)
            chain.push_back(id);
    const auto raw = [&](u32 id)
    { return std::search(bad.begin() + 512, bad.end(), &dir[id * 128], &dir[id * 128] + 128) - bad.begin(); };
    std::map<u32, size_t> at;
    for (u32 id = 0; id * 128 < dir.size(); ++id)
        at[id] = static_cast<size_t>(raw(id));
    MsiPut32(bad.data() + at[0] + 0x4C, chain.front());
    for (size_t i = 0; i < chain.size(); ++i)
    {
        const bool last = i + 1 == chain.size();
        MsiPut32(bad.data() + at[chain[i]] + 0x44, last ? hidden : MSI_CFB_NONE);
        MsiPut32(bad.data() + at[chain[i]] + 0x48, last ? chain[i] : chain[i + 1]);
    }
    ExpectRefusedBytes(bad);
}

// A cabinet block that claims more bytes than the cabinet has left. The stream
// would decompress all the same, so only the bound can refuse it.
void CabinetBlocksStayInsideTheCabinet()
{
    std::vector<u8> bad(kMsiFixture_nochecksum, kMsiFixture_nochecksum + sizeof(kMsiFixture_nochecksum));
    const char kMagic[] = {'M', 'S', 'C', 'F'};
    const size_t cab = static_cast<size_t>(std::search(bad.begin(), bad.end(), kMagic, kMagic + 4) - bad.begin());
    EXPECT_TRUE(cab + 44 < bad.size());
    if (cab + 44 >= bad.size())
        return;
    size_t block = cab + MsiLe32(bad.data() + cab + 36);
    for (u32 left = MsiLe16(bad.data() + cab + 40); left > 1; --left)
        block += 8 + MsiLe16(bad.data() + block + 4);
    MsiPut16(bad.data() + block + 4, 0xFFFF);
    ExpectRefusedBytes(bad);
}

// Two stored folders with one file each. Only one folder stays unpacked, so a
// package that alternates between them has them unpacked again for every file.
void AlternatingFoldersAreBounded()
{
    std::vector<u8> cab(36 + 2 * 8, 0);
    const char kMagic[] = {'M', 'S', 'C', 'F'};
    std::copy(kMagic, kMagic + 4, cab.begin());
    cab[25] = 1;
    MsiPut16(cab.data() + 26, 2);
    MsiPut16(cab.data() + 28, 2);
    MsiPut32(cab.data() + 16, static_cast<u32>(cab.size()));
    for (u32 i = 0; i < 2; ++i)
    {
        const size_t at = cab.size();
        cab.resize(at + 18, 0);
        MsiPut32(cab.data() + at, 1);
        MsiPut16(cab.data() + at + 8, i);
        cab[at + 16] = static_cast<u8>('A' + i);
    }
    for (u32 i = 0; i < 2; ++i)
    {
        MsiPut32(cab.data() + 36 + i * 8, static_cast<u32>(cab.size()));
        MsiPut16(cab.data() + 36 + i * 8 + 4, 1);
        const size_t at = cab.size();
        cab.resize(at + 9, 0);
        MsiPut16(cab.data() + at + 4, 1);
        MsiPut16(cab.data() + at + 6, 1);
        cab[at + 8] = static_cast<u8>('x' + i);
    }
    MsiCab c;
    EXPECT_TRUE(MsiCabOpen(&c, cab.data(), static_cast<u32>(cab.size())) != 0);
    const u8* out = nullptr;
    u32 len = 0;
    for (u32 round = 0; round < 8; ++round)
    {
        EXPECT_TRUE(MsiCabExtract(&c, "A", &out, &len) != 0 && len == 1 && out[0] == 'x');
        EXPECT_TRUE(MsiCabExtract(&c, "B", &out, &len) != 0 && len == 1 && out[0] == 'y');
    }
    c.unpacked = MSI_CAB_MAX_UNPACKED - 1;
    EXPECT_TRUE(MsiCabExtract(&c, "A", &out, &len) != 0); // exactly the limit
    EXPECT_TRUE(MsiCabExtract(&c, "A", &out, &len) != 0); // still unpacked: free
    EXPECT_TRUE(MsiCabExtract(&c, "B", &out, &len) == 0); // one byte past it
    MsiCabClose(&c);
}

// A cache that describes another product must not decide what goes.
void CacheOfAnotherProductRemovesNothing()
{
    FakeSystem sys;
    EXPECT_EQ(Install(sys, kMsiFixture_good), 0u);
    sys.files[kCache] =
        std::string(reinterpret_cast<const char*>(kMsiFixture_otherproduct), sizeof(kMsiFixture_otherproduct));
    const auto files = sys.files;
    const auto keys = sys.keys;
    EXPECT_TRUE(Uninstall(sys) != 0);
    EXPECT_TRUE(sys.files == files);
    EXPECT_TRUE(sys.keys == keys);
}

// The process dies after `n` changes, for every n. Running the installer again,
// or uninstalling, recovers without the user touching a file.
void InterruptedInstallRecovers()
{
    FakeSystem whole;
    EXPECT_EQ(Install(whole, kMsiFixture_good), 0u);

    int interrupted = 0;
    for (int n = 0; n < 200; ++n)
    {
        FakeSystem sys;
        sys.fuel = n;
        MsiHost h = MakeHost(sys);
        const u32 first = MsiInstallPackage(kMsiFixture_good, sizeof(kMsiFixture_good), &h);
        if (!sys.Dead())
        {
            EXPECT_EQ(first, 0u);
            break;
        }
        ++interrupted;

        FakeSystem removed = sys;
        removed.fuel = -1;
        const u32 rc = Uninstall(removed);
        EXPECT_TRUE(rc == 0 || rc == MSI_ERR_UNKNOWN_PRODUCT);
        EXPECT_TRUE(removed.files.empty()); // not even the cache
        EXPECT_EQ(removed.keys.count(kUninstall), 0u);
        EXPECT_FALSE(Listed(removed));

        sys.fuel = -1;
        const u32 again = Install(sys, kMsiFixture_good);
        // Dying after the last change leaves a finished install.
        EXPECT_TRUE(again == 0 || (again == MSI_ERR_PRODUCT_VERSION && Listed(sys)));
        EXPECT_TRUE(sys.files == whole.files);
        EXPECT_TRUE(sys.keys == whole.keys);
    }
    EXPECT_TRUE(interrupted > 10);

    for (int n = 0; n < 200; ++n)
    {
        FakeSystem sys = whole;
        sys.fuel = n;
        (void)Uninstall(sys);
        if (!sys.Dead())
            break;
        sys.fuel = -1;
        const u32 rc = Uninstall(sys);
        EXPECT_TRUE(rc == 0 || rc == MSI_ERR_UNKNOWN_PRODUCT);
        EXPECT_TRUE(sys.files.empty());
        EXPECT_EQ(sys.keys.count(kUninstall), 0u);
        EXPECT_FALSE(Listed(sys));
        EXPECT_EQ(Install(sys, kMsiFixture_good), 0u);
    }
}

} // namespace

int main()
{
    GoodPackageInstallsAndUninstalls();
    StoredCabinetInstalls();
    HostilePackagesAreRefused();
    OverlongAndUnreadableTablesAreRefused();
    FailureRollsBack();
    UninstallThatCannotDeleteFails();
    OverlongPathsAreRefused();
    UnsupportedTablesAreRefused();
    ExistingRegistryValuesSurvive();
    MultiStringForms();
    CutPiecesNeverPassTheTerminator();
    CutPiecesAreRefusedWhateverTheyFormatTo();
    FormattedTextIsExactOrRefused();
    KeyRowsDoWhatTheySayOrRefuse();
    PackagesCannotPlantACachedPackage();
    UnknownProfileIsRefused();
    FailedAllocationsNeverReadAsSuccess();
    PermanentComponentsStay();
    ForeignUninstallEntrySurvives();
    PackagesCannotWriteUninstallEntries();
    AdditionsToTheEntryGoWithTheProduct();
    AStopInsideTheEntryUnlistsTheProduct();
    LateFilesAndValuesSurvive();
    UnknownAnswersStopTheRun();
    KeysAreRemovedAtAnyDepth();
    PropertiesThatMoveDirectoriesAreRefused();
    DamagedCabinetIsRefused();
    RowsWithoutTheirComponentAreRefused();
    ShortcutsCarryTheirColumns();
    MalformedPackagesAreRefused();
    ChainsStayInsideTheFile();
    ALoopInTheDirectoryHidesNoTable();
    CabinetBlocksStayInsideTheCabinet();
    AlternatingFoldersAreBounded();
    CacheOfAnotherProductRemovesNothing();
    InterruptedInstallRecovers();
    DamagedPackagesStayInBounds();
    return ::duetos_host_test::finish_main("msi_installer");
}
