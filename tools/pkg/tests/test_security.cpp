// Security regression tests for duet-pkg Deep Pass findings gm:s51:00..04.
//
// Uses only existing public APIs so it compiles both before and after the fixes
// for clean RED/GREEN verification.

#include "build/builder.hpp"
#include "install/installer.hpp"
#include "install/uninstaller.hpp"
#include "registry/registry.hpp"
#include "repo/package_manifest.hpp"
#include "repo/repo_manager.hpp"
#include "repo/repo_manifest.hpp"

#include <sodium.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace
{

int g_failures = 0;

#define EXPECT_TRUE(cond, msg)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "FAIL %s:%d: %s - expected true: %s\n", __FILE__, __LINE__, __func__, msg);           \
            ++g_failures;                                                                                              \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

#define EXPECT_FALSE(cond, msg)                                                                                        \
    do                                                                                                                 \
    {                                                                                                                  \
        if ((cond))                                                                                                    \
        {                                                                                                              \
            std::fprintf(stderr, "FAIL %s:%d: %s - expected false: %s\n", __FILE__, __LINE__, __func__, msg);          \
            ++g_failures;                                                                                              \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

#define EXPECT_EQ_STR(actual, expected)                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        const std::string _a{(actual)};                                                                                \
        const std::string _e{(expected)};                                                                              \
        if (_a != _e)                                                                                                  \
        {                                                                                                              \
            std::fprintf(stderr, "FAIL %s:%d: %s - expected '%s' got '%s'\n", __FILE__, __LINE__, __func__,            \
                         _e.c_str(), _a.c_str());                                                                      \
            ++g_failures;                                                                                              \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

[[nodiscard]] std::filesystem::path MakeTempDir(const char* slug)
{
    static std::mt19937_64 rng{std::random_device{}()};
    const auto root = std::filesystem::temp_directory_path() / "duet-pkg-sec";
    std::filesystem::create_directories(root);
    auto d = root / (std::string{slug} + "-" + std::to_string(rng()));
    std::filesystem::create_directories(d);
    return d;
}

[[nodiscard]] bool RunArgv(const std::vector<std::string>& argv)
{
    std::vector<char*> c_argv;
    c_argv.reserve(argv.size() + 1);
    for (const auto& s : argv)
        c_argv.push_back(const_cast<char*>(s.c_str()));
    c_argv.push_back(nullptr);
    pid_t pid = fork();
    if (pid < 0)
        return false;
    if (pid == 0)
    {
        ::execvp(c_argv[0], c_argv.data());
        std::_Exit(127);
    }
    int st = 0;
    if (::waitpid(pid, &st, 0) < 0)
        return false;
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

[[nodiscard]] std::string Base64Encode(const std::uint8_t* data, std::size_t len)
{
    static constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (std::size_t i = 0; i < len; i += 3)
    {
        const std::uint32_t b0 = data[i];
        const std::uint32_t b1 = (i + 1 < len) ? data[i + 1] : 0u;
        const std::uint32_t b2 = (i + 2 < len) ? data[i + 2] : 0u;
        const std::uint32_t n = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(kAlphabet[(n >> 18) & 0x3fu]);
        out.push_back(kAlphabet[(n >> 12) & 0x3fu]);
        out.push_back((i + 1 < len) ? kAlphabet[(n >> 6) & 0x3fu] : '=');
        out.push_back((i + 2 < len) ? kAlphabet[n & 0x3fu] : '=');
    }
    return out;
}

[[nodiscard]] bool WriteEd25519PrivateKeyPem(const std::filesystem::path& path)
{
    static constexpr std::array<std::uint8_t, 16> kHeader = {
        0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    };
    std::array<std::uint8_t, 48> der{};
    for (std::size_t i = 0; i < kHeader.size(); ++i)
        der[i] = kHeader[i];
    randombytes_buf(der.data() + kHeader.size(), 32);
    std::ofstream out{path, std::ios::binary | std::ios::trunc};
    if (!out.is_open())
        return false;
    out << "-----BEGIN PRIVATE KEY-----\n" << Base64Encode(der.data(), der.size()) << "\n-----END PRIVATE KEY-----\n";
    return out.good();
}

// ---------- gm:s51:00: ToolOnPath shell injection ----------

void TestToolOnPathNoShellInjection()
{
    const auto root = MakeTempDir("tool-inj");
    const auto sentinel = root / "pwned";
    duet::repo::RepoManager mgr{root / "cfg"};
    duet::install::InstallPaths paths{root / "pkg", root / "bin", root / "cache", root / "reg"};
    duet::install::Installer installer{paths, mgr};
    duet::build::Builder builder{installer};

    duet::build::Recipe r1;
    r1.name = "safe";
    r1.version = "1.0.0";
    r1.system = duet::build::BuildSystem::Script;
    r1.deps.build = {"nonexistent; touch '" + sentinel.string() + "'"};
    auto rc1 = builder.Build(r1);
    EXPECT_FALSE(rc1.has_value(), "semicolon build dep must fail");
    EXPECT_FALSE(std::filesystem::exists(sentinel), "semicolon build dep must not execute shell");

    duet::build::Recipe r2 = r1;
    r2.deps.build = {"$(touch '" + sentinel.string() + "')"};
    auto rc2 = builder.Build(r2);
    EXPECT_FALSE(rc2.has_value(), "subshell build dep must fail");
    EXPECT_FALSE(std::filesystem::exists(sentinel), "subshell build dep must not execute shell");

    const std::string bad_recipe = "name = \"safe\"\nversion = \"1.0.0\"\n"
                                   "[build]\nsystem = \"script\"\n"
                                   "[deps]\nbuild = [\"cmake; id\"]\n";
    EXPECT_FALSE(duet::build::ParseRecipeFromString(bad_recipe, "<inline>").has_value(),
                 "ParseRecipeFromString must reject shell metachars in deps.build");

    // Empty and relative PATH entries must never probe cwd.
    const auto old_path_c = std::getenv("PATH");
    const std::string old_path = old_path_c ? old_path_c : "";
    const auto old_cwd = std::filesystem::current_path();
    const auto rel_bin = root / "relbin";
    std::filesystem::create_directories(rel_bin);
    {
        std::ofstream f{root / "duet_cwd_tool"};
        f << "#!/bin/sh\n";
    }
    ::chmod((root / "duet_cwd_tool").c_str(), 0755);
    {
        std::ofstream f{rel_bin / "duet_rel_tool"};
        f << "#!/bin/sh\n";
    }
    ::chmod((rel_bin / "duet_rel_tool").c_str(), 0755);
    std::filesystem::current_path(root);
    ::setenv("PATH", ":.:relbin", 1);
    duet::build::Recipe r3 = r1;
    r3.deps.build = {"duet_cwd_tool"};
    auto rc3 = builder.Build(r3);
    EXPECT_TRUE(!rc3.has_value() && rc3.error().message.find("not on PATH") != std::string::npos,
                "empty/dot PATH entry must not match cwd tool");
    r3.deps.build = {"duet_rel_tool"};
    auto rc4 = builder.Build(r3);
    EXPECT_TRUE(!rc4.has_value() && rc4.error().message.find("not on PATH") != std::string::npos,
                "relative PATH entry must not match tool");
    std::filesystem::current_path(old_cwd);
    ::setenv("PATH", old_path.c_str(), 1);

    std::filesystem::remove_all(root);
}

// ---------- gm:s51:01: name/version traversal & remove_all ----------

void TestManifestRejectsTraversal()
{
    EXPECT_FALSE(
        duet::repo::LoadPackageManifestFromString("name = \"../evil\"\nversion = \"1.0.0\"\n", "<t>").has_value(),
        "package manifest rejects ../ name");
    EXPECT_FALSE(duet::repo::LoadPackageManifestFromString("name = \"/abs\"\nversion = \"1.0.0\"\n", "<t>").has_value(),
                 "package manifest rejects /abs name");
    EXPECT_FALSE(
        duet::repo::LoadPackageManifestFromString("name = \"ok\"\nversion = \"../../victim\"\n", "<t>").has_value(),
        "package manifest rejects ../ version");
    EXPECT_FALSE(duet::repo::LoadPackageManifestFromString("name = \"ok\"\nversion = \"-bad\"\n", "<t>").has_value(),
                 "package manifest rejects leading dash version");
    EXPECT_FALSE(duet::repo::LoadPackageManifestFromString(
                     "name = \"ok\"\nversion = \"1.0.0\"\n[install]\nbin = [\"../escape\"]\n", "<t>")
                     .has_value(),
                 "package manifest rejects ../ install.bin");

    const std::string bad_repo_name = "[repo]\nname = \"r\"\n[[packages]]\nname = \"../evil\"\nversion = \"1.0.0\"\n";
    EXPECT_FALSE(duet::repo::LoadRepoManifestFromString(bad_repo_name, "<t>").has_value(),
                 "repo manifest rejects ../ package name");
    const std::string bad_repo_ver = "[repo]\nname = \"r\"\n[[packages]]\nname = \"ok\"\nversion = \"/abs\"\n";
    EXPECT_FALSE(duet::repo::LoadRepoManifestFromString(bad_repo_ver, "<t>").has_value(),
                 "repo manifest rejects /abs package version");
    const std::string bad_repo_url =
        "[repo]\nname = \"r\"\n[[packages]]\nname = \"ok\"\nversion = \"1.0.0\"\nbinary_url = \"../secret.tar.gz\"\n";
    EXPECT_FALSE(duet::repo::LoadRepoManifestFromString(bad_repo_url, "<t>").has_value(),
                 "repo manifest rejects ../ binary_url");
}

void TestInstallLocalRejectsTraversalNameAndVersion()
{
    const auto root = MakeTempDir("local-trav");
    const auto pkg_prefix = root / "pkg";
    const auto victim = root / "victim";
    std::filesystem::create_directories(pkg_prefix);
    std::filesystem::create_directories(victim);
    const auto sentinel = victim / "keep.txt";
    {
        std::ofstream f{sentinel};
        f << "do-not-delete\n";
    }

    const auto tar = root / "bad.tar.gz";
    const std::string py = "import io, tarfile\n"
                           "with tarfile.open(r'" +
                           tar.string() +
                           "', 'w:gz') as tf:\n"
                           "    data = b'name = \"ok\"\\nversion = \"../../victim\"\\n'\n"
                           "    ti = tarfile.TarInfo('manifest.toml')\n"
                           "    ti.size = len(data)\n"
                           "    tf.addfile(ti, io.BytesIO(data))\n";
    EXPECT_TRUE(RunArgv({"python3", "-c", py}), "crafted manifest tarball built");

    duet::repo::RepoManager mgr{root / "cfg"};
    duet::install::InstallPaths paths{pkg_prefix, root / "bin", root / "cache", root / "reg"};
    duet::install::Installer installer{paths, mgr};
    auto rc = installer.InstallLocal(tar);
    EXPECT_FALSE(rc.has_value(), "InstallLocal must reject traversal version");
    EXPECT_TRUE(std::filesystem::exists(sentinel), "victim sentinel must survive InstallLocal");

    std::filesystem::remove_all(root);
}

void TestUninstallerRejectsEscapingInstallPrefix()
{
    const auto root = MakeTempDir("uninst-trav");
    const auto victim = root / "victim";
    std::filesystem::create_directories(victim);
    const auto sentinel = victim / "keep.txt";
    {
        std::ofstream f{sentinel};
        f << "do-not-delete\n";
    }
    duet::install::InstallPaths paths{root / "pkg", root / "bin", root / "cache", root / "reg"};
    duet::registry::Registry reg{paths.registry_root};
    duet::registry::RegistryEntry e;
    e.name = "evil";
    e.version = "1.0.0";
    e.install_prefix = victim.string();
    EXPECT_TRUE(reg.Write(e).has_value(), "write forged registry entry");

    duet::install::Uninstaller un{paths};
    auto rc = un.Remove("evil", true);
    EXPECT_FALSE(rc.has_value(), "Uninstaller::Remove must reject install_prefix outside pkg_prefix");
    EXPECT_TRUE(std::filesystem::exists(sentinel), "victim sentinel must survive Uninstaller::Remove");

    std::filesystem::remove_all(root);
}

// ---------- gm:s51:02: tar traversal, symlinks, hardlinks, leading dash ----------

void TestTarExtractionRejectsUnsafeMembers()
{
    const auto root = MakeTempDir("tar-safe");
    const auto outside = root / "outside";
    std::filesystem::create_directories(outside);
    const auto outside_file = outside / "target.txt";
    {
        std::ofstream f{outside_file};
        f << "untouched\n";
    }
    duet::repo::RepoManager mgr{root / "cfg"};
    duet::install::InstallPaths paths{root / "pkg", root / "bin", root / "cache", root / "reg"};
    duet::install::Installer installer{paths, mgr};

    // 1. Parent traversal member.
    {
        const auto tar = root / "dotdot.tar.gz";
        const std::string py = "import io, tarfile\n"
                               "with tarfile.open('" +
                               tar.string() +
                               "', 'w:gz') as tf:\n"
                               "    b = b'x'\n"
                               "    ti = tarfile.TarInfo('../escape.txt'); ti.size = 1\n"
                               "    tf.addfile(ti, io.BytesIO(b))\n";
        EXPECT_TRUE(RunArgv({"python3", "-c", py}), "dotdot tar built");
        EXPECT_FALSE(installer.InstallLocal(tar).has_value(), "dotdot tar member must be rejected");
    }

    // 2. Absolute member.
    {
        const auto tar = root / "abs.tar.gz";
        const auto abs_target = outside / "abs.txt";
        const std::string py = "import io, tarfile\n"
                               "with tarfile.open('" +
                               tar.string() +
                               "', 'w:gz') as tf:\n"
                               "    b = b'x'\n"
                               "    ti = tarfile.TarInfo('" +
                               abs_target.string() +
                               "'); ti.size = 1\n"
                               "    tf.addfile(ti, io.BytesIO(b))\n";
        EXPECT_TRUE(RunArgv({"python3", "-c", py}), "abs tar built");
        EXPECT_FALSE(installer.InstallLocal(tar).has_value(), "absolute tar member must be rejected");
        EXPECT_FALSE(std::filesystem::exists(abs_target), "absolute target must not be created");
    }

    // 3. Symlink escape + write through symlink.
    {
        const auto tar = root / "sym.tar.gz";
        const auto pwn = outside / "pwn.txt";
        const std::string py = "import io, tarfile\n"
                               "with tarfile.open('" +
                               tar.string() +
                               "', 'w:gz') as tf:\n"
                               "    sl = tarfile.TarInfo('link')\n"
                               "    sl.type = tarfile.SYMTYPE; sl.linkname = '" +
                               outside.string() +
                               "'\n"
                               "    tf.addfile(sl)\n"
                               "    b = b'pwn'\n"
                               "    f = tarfile.TarInfo('link/pwn.txt'); f.size = 3\n"
                               "    tf.addfile(f, io.BytesIO(b))\n";
        EXPECT_TRUE(RunArgv({"python3", "-c", py}), "symlink tar built");
        EXPECT_FALSE(installer.InstallLocal(tar).has_value(), "symlink tar member must be rejected");
        EXPECT_FALSE(std::filesystem::exists(pwn), "file through symlink must not be created");
    }

    // 4. Hardlink member.
    {
        const auto tar = root / "hl.tar.gz";
        const std::string py = "import tarfile\n"
                               "with tarfile.open('" +
                               tar.string() +
                               "', 'w:gz') as tf:\n"
                               "    hl = tarfile.TarInfo('hl')\n"
                               "    hl.type = tarfile.LNKTYPE; hl.linkname = '" +
                               outside_file.string() +
                               "'\n"
                               "    tf.addfile(hl)\n";
        EXPECT_TRUE(RunArgv({"python3", "-c", py}), "hardlink tar built");
        EXPECT_FALSE(installer.InstallLocal(tar).has_value(), "hardlink tar member must be rejected");
    }

    // 5. Valid tarball whose filename starts with '-'.
    {
        const auto tar = root / "-dash.tar.gz";
        const std::string py = "import io, tarfile\n"
                               "with tarfile.open('" +
                               tar.string() +
                               "', 'w:gz') as tf:\n"
                               "    m = b'name = \"dashpkg\"\\nversion = \"1.0.0\"\\n'\n"
                               "    ti = tarfile.TarInfo('./manifest.toml'); ti.size = len(m)\n"
                               "    tf.addfile(ti, io.BytesIO(m))\n";
        EXPECT_TRUE(RunArgv({"python3", "-c", py}), "leading-dash tar built");
        auto rc = installer.InstallLocal(tar);
        EXPECT_TRUE(rc.has_value(), "valid archive starting with '-' should install safely");
    }

    // 6. PAX size= override rejection.
    {
        const auto tar = root / "pax-size.tar.gz";
        const std::string py = "import gzip, io\n"
                               "def hdr(name, typef, size, mode=0o644):\n"
                               "    b = bytearray(512)\n"
                               "    b[0:len(name)] = name.encode()\n"
                               "    b[100:108] = f'{mode:07o}\\x00'.encode()\n"
                               "    b[108:116] = b'0000000\\x00'; b[116:124] = b'0000000\\x00'\n"
                               "    b[124:136] = f'{size:011o}\\x00'.encode()\n"
                               "    b[136:148] = b'00000000000\\x00'; b[148:156] = b'        '\n"
                               "    b[156:157] = typef.encode(); b[257:263] = b'ustar\\x00'; b[263:265] = b'00'\n"
                               "    cs = sum(b); b[148:156] = f'{cs:06o}\\x00 '.encode()\n"
                               "    return bytes(b)\n"
                               "pax = b'12 size=123\\n'\n"
                               "pad = lambda d: d + b'\\x00' * ((512 - len(d) % 512) % 512)\n"
                               "m = b'name = \"px\"\\nversion = \"1.0.0\"\\n'\n"
                               "stream = hdr('PaxHeaders', 'x', len(pax)) + pad(pax) + hdr('manifest.toml', '0', "
                               "len(m)) + pad(m) + b'\\x00'*1024\n"
                               "open('" +
                               tar.string() + "', 'wb').write(gzip.compress(stream))\n";
        EXPECT_TRUE(RunArgv({"python3", "-c", py}), "pax-size tar built");
        EXPECT_FALSE(installer.InstallLocal(tar).has_value(), "PAX size= override must be rejected");
    }

    // 7. Consecutive PAX x headers: second without path= must not clear hostile first path=.
    {
        const auto tar = root / "pax-two-x.tar.gz";
        const std::string py = "import gzip\n"
                               "def hdr(name, typef, size, mode=0o644):\n"
                               "    b = bytearray(512)\n"
                               "    b[0:len(name)] = name.encode()\n"
                               "    b[100:108] = f'{mode:07o}\\x00'.encode()\n"
                               "    b[124:136] = f'{size:011o}\\x00'.encode()\n"
                               "    b[148:156] = b'        '; b[156:157] = typef.encode()\n"
                               "    b[257:263] = b'ustar\\x00'; b[263:265] = b'00'\n"
                               "    cs = sum(b); b[148:156] = f'{cs:06o}\\x00 '.encode()\n"
                               "    return bytes(b)\n"
                               "p1 = b'20 path=../evil.txt\\n'\n"
                               "p2 = b'15 mtime=12345\\n'\n"
                               "pad = lambda d: d + b'\\x00' * ((512 - len(d) % 512) % 512)\n"
                               "m = b'name = \"px2\"\\nversion = \"1.0.0\"\\n'\n"
                               "stream = "
                               "hdr('p1','x',len(p1))+pad(p1)+hdr('p2','x',len(p2))+pad(p2)+hdr('manifest.toml','0',"
                               "len(m))+pad(m)+b'\\x00'*1024\n"
                               "open('" +
                               tar.string() + "', 'wb').write(gzip.compress(stream))\n";
        EXPECT_TRUE(RunArgv({"python3", "-c", py}), "consecutive pax tar built");
        EXPECT_FALSE(installer.InstallLocal(tar).has_value(), "second PAX x header must not clear prior hostile path=");
    }

    // 8. GNU L long-name traversal (>100 bytes).
    {
        const auto tar = root / "gnu-long.tar.gz";
        const std::string py =
            "import gzip\n"
            "def hdr(name, typef, size, mode=0o644):\n"
            "    b = bytearray(512)\n"
            "    b[0:len(name)] = name.encode()\n"
            "    b[100:108] = f'{mode:07o}\\x00'.encode()\n"
            "    b[124:136] = f'{size:011o}\\x00'.encode()\n"
            "    b[148:156] = b'        '; b[156:157] = typef.encode()\n"
            "    b[257:263] = b'ustar\\x00'; b[263:265] = b'00'\n"
            "    cs = sum(b); b[148:156] = f'{cs:06o}\\x00 '.encode()\n"
            "    return bytes(b)\n"
            "lname = (b'a'*110 + b'/../../escape.txt\\x00')\n"
            "pad = lambda d: d + b'\\x00' * ((512 - len(d) % 512) % 512)\n"
            "stream = hdr('././@LongLink','L',len(lname))+pad(lname)+hdr('short','0',1)+pad(b'x')+b'\\x00'*1024\n"
            "open('" +
            tar.string() + "', 'wb').write(gzip.compress(stream))\n";
        EXPECT_TRUE(RunArgv({"python3", "-c", py}), "gnu longname tar built");
        EXPECT_FALSE(installer.InstallLocal(tar).has_value(), "GNU L long-name traversal must be rejected");
    }

    // 9. PAX g global header, device node, and FIFO rejection.
    {
        const auto tar_g = root / "pax-g.tar.gz";
        const auto tar_dev = root / "dev.tar.gz";
        const auto tar_fifo = root / "fifo.tar.gz";
        const std::string py = "import gzip\n"
                               "def mk(path, tf, payload=b''):\n"
                               "    b = bytearray(512)\n"
                               "    b[0:4] = b'item'\n"
                               "    b[100:108] = b'0000644\\x00'\n"
                               "    b[124:136] = f'{len(payload):011o}\\x00'.encode()\n"
                               "    b[148:156] = b'        '; b[156:157] = tf.encode()\n"
                               "    b[257:263] = b'ustar\\x00'; b[263:265] = b'00'\n"
                               "    cs = sum(b); b[148:156] = f'{cs:06o}\\x00 '.encode()\n"
                               "    pad = payload + b'\\x00' * ((512 - len(payload) % 512) % 512)\n"
                               "    open(path, 'wb').write(gzip.compress(bytes(b) + pad + b'\\x00'*1024))\n"
                               "mk('" +
                               tar_g.string() +
                               "', 'g', b'13 mtime=123\\n')\n"
                               "mk('" +
                               tar_dev.string() +
                               "', '3')\n"
                               "mk('" +
                               tar_fifo.string() + "', '6')\n";
        EXPECT_TRUE(RunArgv({"python3", "-c", py}), "g/dev/fifo tars built");
        EXPECT_FALSE(installer.InstallLocal(tar_g).has_value(), "PAX g global header must be rejected");
        EXPECT_FALSE(installer.InstallLocal(tar_dev).has_value(), "char device entry must be rejected");
        EXPECT_FALSE(installer.InstallLocal(tar_fifo).has_value(), "FIFO entry must be rejected");
    }

    // 10. Checksum mismatch, ParseTarUint64 trailing garbage, premature EOF, trailing non-zero bytes.
    {
        const auto tar_cs = root / "bad-cs.tar.gz";
        const auto tar_garb = root / "bad-oct.tar.gz";
        const auto tar_eof = root / "premature-eof.tar.gz";
        const auto tar_trail = root / "bad-trail.tar.gz";
        const std::string py =
            "import gzip\n"
            "def hdr(name, tf, size, mode_raw=b'0000644\\x00', size_raw=None, corrupt_cs=False):\n"
            "    b = bytearray(512)\n"
            "    b[0:len(name)] = name.encode()\n"
            "    b[100:108] = mode_raw\n"
            "    b[124:136] = size_raw if size_raw is not None else f'{size:011o}\\x00'.encode()\n"
            "    b[148:156] = b'        '; b[156:157] = tf.encode()\n"
            "    b[257:263] = b'ustar\\x00'; b[263:265] = b'00'\n"
            "    cs = sum(b) + (1 if corrupt_cs else 0)\n"
            "    b[148:156] = f'{cs:06o}\\x00 '.encode()\n"
            "    return bytes(b)\n"
            "m = b'name = \"ok\"\\nversion = \"1.0.0\"\\n'\n"
            "pad = lambda d: d + b'\\x00' * ((512 - len(d) % 512) % 512)\n"
            "open('" +
            tar_cs.string() +
            "', 'wb').write(gzip.compress(hdr('manifest.toml','0',len(m),corrupt_cs=True)+pad(m)+b'\\x00'*1024))\n"
            "open('" +
            tar_garb.string() +
            "', 'wb').write(gzip.compress(hdr('manifest.toml','0',len(m),mode_raw=b'0000644x')+pad(m)+b'\\x00'*1024))\n"
            "open('" +
            tar_eof.string() +
            "', 'wb').write(gzip.compress(hdr('manifest.toml','0',len(m))+pad(m)))\n"
            "open('" +
            tar_trail.string() +
            "', 'wb').write(gzip.compress(hdr('manifest.toml','0',len(m))+pad(m)+b'\\x00'*1024+b'Z'*512))\n";
        EXPECT_TRUE(RunArgv({"python3", "-c", py}), "corrupt/eof/trail tars built");
        EXPECT_FALSE(installer.InstallLocal(tar_cs).has_value(), "checksum mismatch must be rejected");
        EXPECT_FALSE(installer.InstallLocal(tar_garb).has_value(), "trailing garbage in octal field must be rejected");
        EXPECT_FALSE(installer.InstallLocal(tar_eof).has_value(), "premature EOF without zero blocks must be rejected");
        EXPECT_FALSE(installer.InstallLocal(tar_trail).has_value(),
                     "non-zero trailing bytes after EOF must be rejected");
    }

    // 11. Setuid/setgid/sticky bits stripped (04755 -> 0755, 06666 -> 0644).
    {
        const auto tar = root / "setuid.tar.gz";
        const std::string py =
            "import io, tarfile\n"
            "with tarfile.open('" +
            tar.string() +
            "', 'w:gz') as tf:\n"
            "    m = b'name = \"suidpkg\"\\nversion = \"1.0.0\"\\n[install]\\nbin = [\"bin/suidpkg\"]\\n'\n"
            "    ti = tarfile.TarInfo('manifest.toml'); ti.size = len(m); ti.mode = 0o6666\n"
            "    tf.addfile(ti, io.BytesIO(m))\n"
            "    b = b'#!/bin/sh\\n'\n"
            "    tb = tarfile.TarInfo('bin/suidpkg'); tb.size = len(b); tb.mode = 0o4755\n"
            "    tf.addfile(tb, io.BytesIO(b))\n";
        EXPECT_TRUE(RunArgv({"python3", "-c", py}), "setuid tar built");
        auto rc = installer.InstallLocal(tar);
        EXPECT_TRUE(rc.has_value(), "setuid tar installs with stripped bits");
        struct stat st_bin
        {
        };
        struct stat st_man
        {
        };
        EXPECT_TRUE(::stat((paths.pkg_prefix / "suidpkg" / "1.0.0" / "bin" / "suidpkg").c_str(), &st_bin) == 0,
                    "stat installed bin");
        EXPECT_TRUE((st_bin.st_mode & 07777) == 0755, "exec setuid stripped to 0755");
        EXPECT_TRUE(::stat((paths.pkg_prefix / "suidpkg" / "1.0.0" / "manifest.toml").c_str(), &st_man) == 0,
                    "stat installed manifest");
        EXPECT_TRUE((st_man.st_mode & 07777) == 0644, "non-exec setuid/setgid stripped to 0644");
    }

    std::filesystem::remove_all(root);
}

// ---------- gm:s51:04: TOML injection ----------

void TestTomlSerializationEscaping()
{
    const auto root = MakeTempDir("toml-inj");

    // 1. Registry escaping.
    duet::registry::Registry reg{root / "reg"};
    duet::registry::RegistryEntry e;
    e.name = "injtest";
    e.version = "1.0.0";
    e.installed_from = "repo\"\ninstall_prefix = \"/forged\"\n#";
    e.install_prefix = "/pkg/injtest/1.0.0";
    e.sha256 = "abc\"def\\ghi\tjkl";
    e.deps = {"dep1\"\nfoo = \"bar"};
    EXPECT_TRUE(reg.Write(e).has_value(), "Registry::Write succeeds with special chars");
    auto loaded = reg.Find("injtest");
    EXPECT_TRUE(loaded.has_value(), "Registry::Find parses escaped TOML cleanly");
    if (loaded)
    {
        EXPECT_EQ_STR(loaded->installed_from, e.installed_from);
        EXPECT_EQ_STR(loaded->install_prefix, e.install_prefix);
        EXPECT_EQ_STR(loaded->sha256, e.sha256);
        EXPECT_TRUE(loaded->deps.size() == 1, "deps array count preserved");
        if (loaded->deps.size() == 1)
            EXPECT_EQ_STR(loaded->deps[0], e.deps[0]);
    }

    // 2. RepoManager index escaping.
    duet::repo::RepoManager mgr{root / "cfg"};
    duet::repo::RepoIndexEntry re;
    re.name = "official";
    re.url = "https://example.invalid/\"\n[[repo]]\nname = \"evil\"\ntrust_fingerprint = \"00\"";
    re.trust_fingerprint = std::string(64, 'a');
    re.last_synced = "2026-12-21T00:00:00Z";
    re.package_count = 1;
    EXPECT_TRUE(mgr.SaveIndex({re}).has_value(), "RepoManager::SaveIndex succeeds");
    auto idx = mgr.LoadIndex();
    EXPECT_TRUE(idx.has_value(), "RepoManager::LoadIndex parses escaped TOML cleanly");
    if (idx)
    {
        EXPECT_TRUE(idx->size() == 1, "no injected [[repo]] table");
        if (idx->size() == 1)
            EXPECT_EQ_STR((*idx)[0].url, re.url);
    }

    // 3. duet-pkg-pack traversal rejection & description TOML escaping.
#ifdef DUET_PKG_PACK_BIN
    const auto key = root / "dev.pem";
    const auto bin = root / "hello";
    const auto out = root / "out";
    EXPECT_TRUE(WriteEd25519PrivateKeyPem(key), "write temp ed25519 key");
    {
        std::ofstream f{bin};
        f << "#!/bin/sh\n";
    }
    ::chmod(bin.c_str(), 0755);
    std::filesystem::create_directories(out);

    EXPECT_FALSE(RunArgv({DUET_PKG_PACK_BIN, "create", "--name", "../evil", "--version", "1.0.0", "--bin", bin.string(),
                          "--key", key.string(), "--out-dir", out.string()}),
                 "duet-pkg-pack must reject traversal name");

    const std::string hostile_desc = "hello \"world\"\nname = \"forged\"";
    EXPECT_TRUE(RunArgv({DUET_PKG_PACK_BIN, "create", "--name", "packsec", "--version", "1.0.0", "--bin", bin.string(),
                         "--desc", hostile_desc, "--key", key.string(), "--out-dir", out.string()}),
                "duet-pkg-pack succeeds with hostile description");
    const auto tar = out / "packsec-1.0.0-x86_64.tar.gz";
    duet::install::InstallPaths paths{root / "pkg", root / "bin", root / "cache", root / "reg2"};
    duet::install::Installer installer{paths, mgr};
    auto installed = installer.InstallLocal(tar);
    EXPECT_TRUE(installed.has_value(), "packed tarball with quotes/newline in desc installs cleanly");
    if (installed)
    {
        auto m = duet::repo::LoadPackageManifestFromFile(root / "pkg" / "packsec" / "1.0.0" / "manifest.toml");
        EXPECT_TRUE(m.has_value(), "manifest.toml inside packed tarball parses");
        if (m)
        {
            EXPECT_EQ_STR(m->name, "packsec");
            EXPECT_EQ_STR(m->description, hostile_desc);
        }
    }
#endif

    std::filesystem::remove_all(root);
}

} // namespace

int main()
{
    if (sodium_init() < 0)
    {
        std::fprintf(stderr, "FAIL: sodium_init\n");
        return 1;
    }
    if (std::system("command -v python3 > /dev/null 2>&1") != 0 || std::system("command -v tar > /dev/null 2>&1") != 0)
    {
        std::fprintf(stderr, "SKIP: python3 + tar required\n");
        return 77;
    }
    TestToolOnPathNoShellInjection();
    TestManifestRejectsTraversal();
    TestInstallLocalRejectsTraversalNameAndVersion();
    TestUninstallerRejectsEscapingInstallPrefix();
    TestTarExtractionRejectsUnsafeMembers();
    TestTomlSerializationEscaping();

    if (g_failures == 0)
    {
        std::printf("all security tests passed\n");
        return 0;
    }
    std::fprintf(stderr, "%d security test(s) FAILED\n", g_failures);
    return 1;
}
