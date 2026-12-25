// tests/host/test_duet_pkg_core.cpp
//
// Host regression tests for `userland/native-apps/duet-pkg/duet_pkg_core.h`
// and the real `userland/native-apps/duet-pkg/duet-pkg.c` CLI under an
// in-memory VFS + VM allocator shim:
//   1. FIPS 180-4 SHA-256 KATs (empty, "abc", 56-byte, 112-byte multi-block)
//      and streaming-update parity.
//   2. Strict 64-hex pin parsing (`DuetPkgParseSha256Hex`), constant-time
//      digest comparison (`DuetPkgDigestEqual`), and `DuetPkgVerifyPinned`.
//   3. Live `duet-pkg.c` `verify` and `install` subcommands:
//      - 64 KiB, 64 KiB + 1 byte, and a 5 MiB file (streamed, one buffer).
//      - atomic `<dest>.<task id>.part` -> rename install, cleanup on write/rename error,
//        overlong dest path rejection, tamper rejection without touching `<dest>`.
//      - zero leaked file handles or VM allocations across every path.
//   4. End-to-end `CmdSelftest()` with `/bin/duet-pkg-fixture.toml`.

#include "host_test_helper.h"

#include <cstdarg>
#include <cstdio>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace duet_pkg_host_under_test
{

// Names compare as FAT32 looks them up (kernel/fs/fat32_lookup.cpp): ASCII case,
// repeated and trailing slashes and "." components make no difference.
struct FatPathLess
{
    static std::string Key(const std::string& path)
    {
        std::string key;
        std::string comp;
        for (size_t i = 0u; i <= path.size(); ++i)
        {
            const char c = i < path.size() ? path[i] : '/';
            if (c != '/')
            {
                comp += (c >= 'a' && c <= 'z') ? static_cast<char>(c - 32) : c;
                continue;
            }
            if (!comp.empty() && comp != ".")
                key += "/" + comp;
            comp.clear();
        }
        return key;
    }
    bool operator()(const std::string& a, const std::string& b) const { return Key(a) < Key(b); }
};

struct FakeHandle
{
    std::string path;
    bool writable = false;
    size_t cursor = 0u;
    std::vector<uint8_t> data;
};

struct FakeVfs
{
    std::map<std::string, std::vector<uint8_t>, FatPathLess> files;
    std::map<unsigned long, FakeHandle> handles;
    std::map<void*, unsigned long> vm_allocs;
    unsigned long next_handle = 10UL;
    std::string stdout_log;
    int open_calls = 0;
    int create_calls = 0;
    int rename_calls = 0;
    int unlink_calls = 0;
    int vm_alloc_calls = 0;
    int fail_write_after = -1;
    bool fail_rename = false;
    bool fail_create = false;
    unsigned long ticks = 0UL;          // the kernel's 100 Hz counter
    unsigned long ticks_per_read = 0UL; // how long one read of 4 KiB takes

    void Reset()
    {
        files.clear();
        handles.clear();
        for (auto& kv : vm_allocs)
            delete[] static_cast<uint8_t*>(kv.first);
        vm_allocs.clear();
        next_handle = 10UL;
        stdout_log.clear();
        open_calls = 0;
        create_calls = 0;
        rename_calls = 0;
        unlink_calls = 0;
        vm_alloc_calls = 0;
        fail_write_after = -1;
        fail_rename = false;
        fail_create = false;
        ticks = 0UL;
        ticks_per_read = 0UL;
    }
};

FakeVfs g_vfs;

// Fixture contents matching `tools/pkg/tests/fixtures/package_basic.toml`.
constexpr const char kFixtureBytes[] = "name        = \"neovim\"\n"
                                       "version     = \"0.10.0\"\n"
                                       "arch        = \"x86_64\"\n"
                                       "description = \"Hyperextensible Vim-based text editor\"\n"
                                       "license     = \"Apache-2.0\"\n"
                                       "maintainer  = \"Nathan\"\n"
                                       "source_url  = \"https://github.com/neovim/neovim\"\n"
                                       "deps        = [\"libc\", \"libz\"]\n"
                                       "\n"
                                       "[install]\n"
                                       "bin   = [\"bin/nvim\"]\n"
                                       "lib   = []\n"
                                       "share = [\"share/nvim\"]\n";

static std::string g_fixture_pin_storage;

void puts_str(const char* s)
{
    if (s != nullptr)
        g_vfs.stdout_log += s;
}

void println(const char* s)
{
    if (s != nullptr)
        g_vfs.stdout_log += s;
    g_vfs.stdout_log += '\n';
}

size_t print_fmt(const char* fmt, ...)
{
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    const int n = std::vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    g_vfs.stdout_log += line;
    return n > 0 ? static_cast<size_t>(n) : 0u;
}

unsigned long duet_file_open(const char* path)
{
    ++g_vfs.open_calls;
    if (path == nullptr)
        return 0UL;
    const auto it = g_vfs.files.find(path);
    if (it == g_vfs.files.end())
        return 0UL;
    const unsigned long h = g_vfs.next_handle++;
    FakeHandle fh{};
    fh.path = path;
    fh.writable = false;
    fh.cursor = 0u;
    fh.data = it->second;
    g_vfs.handles[h] = std::move(fh);
    return h;
}

unsigned long duet_file_create(const char* path)
{
    ++g_vfs.create_calls;
    if (g_vfs.fail_create || path == nullptr || path[0] == '\0')
        return 0UL;
    // CREATE_NEW semantics matching kernel DoFileCreate.
    if (g_vfs.files.find(path) != g_vfs.files.end())
        return 0UL;
    g_vfs.files[path] = {};
    const unsigned long h = g_vfs.next_handle++;
    FakeHandle fh{};
    fh.path = path;
    fh.writable = true;
    fh.cursor = 0u;
    g_vfs.handles[h] = std::move(fh);
    return h;
}

long duet_handle_read(unsigned long h, void* buf, size_t len)
{
    const auto it = g_vfs.handles.find(h);
    if (it == g_vfs.handles.end() || buf == nullptr)
        return -1L;
    g_vfs.ticks += g_vfs.ticks_per_read;
    FakeHandle& fh = it->second;
    if (fh.cursor >= fh.data.size())
        return 0L;
    const size_t avail = fh.data.size() - fh.cursor;
    const size_t cap = (len > 4096u) ? 4096u : len;
    const size_t take = (avail < cap) ? avail : cap;
    std::memcpy(buf, fh.data.data() + fh.cursor, take);
    fh.cursor += take;
    return static_cast<long>(take);
}

long duet_handle_write(unsigned long h, const void* buf, size_t len)
{
    const auto it = g_vfs.handles.find(h);
    if (it == g_vfs.handles.end() || !it->second.writable || buf == nullptr)
        return -1L;
    if (g_vfs.fail_write_after == 0)
        return -1L;
    if (g_vfs.fail_write_after > 0)
        --g_vfs.fail_write_after;
    FakeHandle& fh = it->second;
    const size_t chunk = (len > 4096u) ? 4096u : len;
    const auto* src = static_cast<const uint8_t*>(buf);
    fh.data.insert(fh.data.end(), src, src + chunk);
    g_vfs.files[fh.path] = fh.data;
    return static_cast<long>(chunk);
}

int duet_handle_close(unsigned long h)
{
    const auto it = g_vfs.handles.find(h);
    if (it == g_vfs.handles.end())
        return -1;
    g_vfs.handles.erase(it);
    return 0;
}

int duet_file_unlink(const char* path)
{
    ++g_vfs.unlink_calls;
    if (path == nullptr)
        return -1;
    return (g_vfs.files.erase(path) > 0u) ? 0 : -1;
}

int duet_file_rename(const char* src, const char* dst)
{
    ++g_vfs.rename_calls;
    if (g_vfs.fail_rename || src == nullptr || dst == nullptr)
        return -1;
    const auto it = g_vfs.files.find(src);
    if (it == g_vfs.files.end())
        return -1;
    g_vfs.files[dst] = std::move(it->second);
    g_vfs.files.erase(it);
    return 0;
}

unsigned long duet_perf_counter(void)
{
    return g_vfs.ticks;
}

int getpid()
{
    return 7;
}

void* duet_vm_alloc_rw(unsigned long bytes)
{
    ++g_vfs.vm_alloc_calls;
    if (bytes == 0UL)
        return nullptr;
    auto* mem = new uint8_t[static_cast<size_t>(bytes)]();
    g_vfs.vm_allocs[mem] = bytes;
    return mem;
}

int duet_vm_free(void* ptr, unsigned long bytes)
{
    const auto it = g_vfs.vm_allocs.find(ptr);
    if (it == g_vfs.vm_allocs.end() || it->second != bytes)
        return -1;
    delete[] static_cast<uint8_t*>(ptr);
    g_vfs.vm_allocs.erase(it);
    return 0;
}

#define DUETPKG_FIXTURE_PATH "/bin/duet-pkg-fixture.toml"
#define DUETPKG_FIXTURE_PIN (g_fixture_pin_storage.c_str())
#define DUETPKG_HOST_TEST 1
#include "../../userland/native-apps/duet-pkg/duet-pkg.c"
#undef DUETPKG_HOST_TEST
#undef DUETPKG_FIXTURE_PIN
#undef DUETPKG_FIXTURE_PATH

} // namespace duet_pkg_host_under_test

namespace
{

using namespace duet_pkg_host_under_test;

std::string Sha256HexOf(const void* data, size_t len)
{
    uint8_t d[DUETPKG_SHA256_BYTES] = {};
    DuetPkgSha256OneShot(data, len, d);
    char hex[DUETPKG_SHA256_HEX_LEN + 1u] = {};
    DuetPkgDigestToHex(d, hex);
    return std::string(hex);
}

int RunCli(std::vector<std::string> args)
{
    std::vector<char*> argv;
    argv.reserve(args.size());
    for (auto& s : args)
        argv.push_back(s.data());
    return duet_pkg_main(static_cast<int>(argv.size()), argv.data());
}

void TestSha256AndPinParsing()
{
    // NIST KATs: empty, "abc", 56-byte, and 112-byte multi-block.
    EXPECT_EQ(Sha256HexOf("", 0u), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_EQ(Sha256HexOf("abc", 3u), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const char* v56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    EXPECT_EQ(Sha256HexOf(v56, std::strlen(v56)), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    const char* v112 = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                       "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    EXPECT_EQ(Sha256HexOf(v112, std::strlen(v112)), "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");

    // 7-byte streaming parity across multi-block message.
    DuetPkgSha256Ctx ctx{};
    DuetPkgSha256Init(&ctx);
    const size_t total = std::strlen(v112);
    for (size_t off = 0u; off < total; off += 7u)
    {
        const size_t step = (total - off < 7u) ? (total - off) : 7u;
        DuetPkgSha256Update(&ctx, v112 + off, step);
    }
    uint8_t streamed[DUETPKG_SHA256_BYTES] = {};
    DuetPkgSha256Final(&ctx, streamed);
    char streamed_hex[DUETPKG_SHA256_HEX_LEN + 1u] = {};
    DuetPkgDigestToHex(streamed, streamed_hex);
    EXPECT_STREQ(streamed_hex, "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");

    // Strict 64-hex pin parsing.
    uint8_t out[DUETPKG_SHA256_BYTES] = {};
    const char* valid_lo = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const char* valid_hi = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
    EXPECT_EQ(DuetPkgParseSha256Hex(valid_lo, out), 1);
    EXPECT_EQ(out[0], 0xbau);
    EXPECT_EQ(out[31], 0xadu);
    EXPECT_EQ(DuetPkgParseSha256Hex(valid_hi, out), 1);
    EXPECT_EQ(DuetPkgParseSha256Hex(nullptr, out), 0);
    EXPECT_EQ(DuetPkgParseSha256Hex(valid_lo, nullptr), 0);
    EXPECT_EQ(DuetPkgParseSha256Hex("ba7816bf", out), 0);                                                    // short
    EXPECT_EQ(DuetPkgParseSha256Hex((std::string(valid_lo) + "0").c_str(), out), 0);                         // 65 chars
    EXPECT_EQ(DuetPkgParseSha256Hex((std::string("0x") + std::string(valid_lo).substr(2)).c_str(), out), 0); // 0x
    EXPECT_EQ(DuetPkgParseSha256Hex((std::string(" ") + std::string(valid_lo).substr(1)).c_str(), out), 0);  // space
    EXPECT_EQ(DuetPkgParseSha256Hex((std::string("g") + std::string(valid_lo).substr(1)).c_str(), out), 0);  // non-hex
    for (uint8_t b : out)
        EXPECT_EQ(b, 0u); // zeroed on parse failure

    // Constant-time digest comparison and DuetPkgVerifyPinned.
    uint8_t a[DUETPKG_SHA256_BYTES] = {};
    uint8_t b[DUETPKG_SHA256_BYTES] = {};
    EXPECT_EQ(DuetPkgDigestEqual(a, b), 1);
    b[0] = 1u;
    EXPECT_EQ(DuetPkgDigestEqual(a, b), 0);
    b[0] = 0u;
    b[31] = 0x80u;
    EXPECT_EQ(DuetPkgDigestEqual(a, b), 0);

    EXPECT_EQ(DuetPkgVerifyPinned("abc", 3u, valid_lo, out), DUETPKG_VERIFY_OK);
    EXPECT_EQ(DuetPkgVerifyPinned("abd", 3u, valid_lo, out), DUETPKG_VERIFY_HASH_MISMATCH);
    EXPECT_EQ(DuetPkgVerifyPinned("abc", 3u, "short", out), DUETPKG_VERIFY_BAD_PIN);
    EXPECT_EQ(DuetPkgVerifyPinned(nullptr, 1u, valid_lo, out), DUETPKG_VERIFY_BAD_ARG);
    EXPECT_EQ(DuetPkgVerifyPinned("abc", 3u, nullptr, out), DUETPKG_VERIFY_BAD_ARG);
    EXPECT_EQ(DuetPkgVerifyPinned(nullptr, 0u, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", out),
              DUETPKG_VERIFY_OK);
}

bool NoTempLeft()
{
    for (const auto& kv : g_vfs.files)
    {
        if (kv.first.size() >= 5u && kv.first.compare(kv.first.size() - 5u, 5u, ".part") == 0)
            return false;
    }
    return true;
}

void TestCliVerifyInstallAndBoundaries()
{
    g_vfs.Reset();
    const std::vector<uint8_t> fixture(kFixtureBytes, kFixtureBytes + std::strlen(kFixtureBytes));
    g_vfs.files["/bin/duet-pkg-fixture.toml"] = fixture;
    g_fixture_pin_storage = Sha256HexOf(fixture.data(), fixture.size());

    // 1. Selftest exercises NIST KATs, streaming, pin verify, file verify, tamper reject, and local install.
    EXPECT_EQ(RunCli({"duet-pkg"}), 0);
    EXPECT_TRUE(g_vfs.stdout_log.find("[duet-pkg-selftest] PASS (sha256 vectors + streaming parity + pin verify + "
                                      "tamper reject + file verify + local install)") != std::string::npos);
    EXPECT_EQ(g_vfs.handles.size(), 0u);
    EXPECT_EQ(g_vfs.vm_allocs.size(), 0u);
    EXPECT_TRUE(g_vfs.files.find("/tmp/duet-pkg-selftest.toml") == g_vfs.files.end());
    EXPECT_TRUE(g_vfs.files.find("/tmp/duet-pkg-tamper.toml") == g_vfs.files.end());

    // 2. Malformed pin fails BEFORE opening any file or allocating VM memory.
    g_vfs.stdout_log.clear();
    const int opens_before = g_vfs.open_calls;
    const int allocs_before = g_vfs.vm_alloc_calls;
    EXPECT_EQ(RunCli({"duet-pkg", "verify", "/bin/duet-pkg-fixture.toml", "not-a-pin"}), 2);
    EXPECT_EQ(g_vfs.open_calls, opens_before);
    EXPECT_EQ(g_vfs.vm_alloc_calls, allocs_before);

    // 3. Missing file fails cleanly with zero leaks.
    EXPECT_EQ(RunCli({"duet-pkg", "verify", "/bin/no-such-file", g_fixture_pin_storage}), 1);
    EXPECT_EQ(g_vfs.handles.size(), 0u);
    EXPECT_EQ(g_vfs.vm_allocs.size(), 0u);

    // 4. A file of exactly 64 KiB.
    {
        std::vector<uint8_t> exact64k(64u * 1024u, 0x5Au);
        const std::string pin = Sha256HexOf(exact64k.data(), exact64k.size());
        g_vfs.files["/tmp/exact64k.bin"] = exact64k;
        const int before = g_vfs.vm_alloc_calls;
        EXPECT_EQ(RunCli({"duet-pkg", "verify", "/tmp/exact64k.bin", pin}), 0);
        EXPECT_EQ(g_vfs.vm_alloc_calls - before, 1);
        EXPECT_EQ(g_vfs.handles.size(), 0u);
        EXPECT_EQ(g_vfs.vm_allocs.size(), 0u);
    }

    // 5. One byte past the read buffer still verifies, with the one buffer.
    {
        std::vector<uint8_t> over64k(64u * 1024u + 1u, 0xA5u);
        const std::string pin = Sha256HexOf(over64k.data(), over64k.size());
        g_vfs.files["/tmp/over64k.bin"] = over64k;
        const int before = g_vfs.vm_alloc_calls;
        EXPECT_EQ(RunCli({"duet-pkg", "verify", "/tmp/over64k.bin", pin}), 0);
        EXPECT_EQ(g_vfs.vm_alloc_calls - before, 1);
        EXPECT_EQ(g_vfs.handles.size(), 0u);
        EXPECT_EQ(g_vfs.vm_allocs.size(), 0u);
    }

    // 7. Atomic install creates a temp, renames to dest, and leaves none behind.
    {
        EXPECT_EQ(RunCli({"duet-pkg", "install", "/bin/duet-pkg-fixture.toml", g_fixture_pin_storage, "/tmp/out.toml"}),
                  0);
        EXPECT_TRUE(NoTempLeft());
        EXPECT_TRUE(g_vfs.files.find("/tmp/out.toml") != g_vfs.files.end());
        if (g_vfs.files.find("/tmp/out.toml") != g_vfs.files.end())
            EXPECT_EQ(g_vfs.files["/tmp/out.toml"], fixture);
        EXPECT_EQ(g_vfs.handles.size(), 0u);
        EXPECT_EQ(g_vfs.vm_allocs.size(), 0u);
    }

    // 8. Install write error mid-write cleans up the temp and preserves existing `<dest>`.
    {
        const std::vector<uint8_t> original = {'k', 'e', 'e', 'p'};
        g_vfs.files["/tmp/existing.toml"] = original;
        g_vfs.fail_write_after = 0;
        EXPECT_EQ(
            RunCli({"duet-pkg", "install", "/bin/duet-pkg-fixture.toml", g_fixture_pin_storage, "/tmp/existing.toml"}),
            1);
        g_vfs.fail_write_after = -1;
        EXPECT_TRUE(NoTempLeft());
        EXPECT_EQ(g_vfs.files["/tmp/existing.toml"], original);
        EXPECT_EQ(g_vfs.handles.size(), 0u);
        EXPECT_EQ(g_vfs.vm_allocs.size(), 0u);
    }

    // 9. Install rename error cleans up the temp and preserves existing `<dest>`.
    {
        const std::vector<uint8_t> original = {'s', 'a', 'f', 'e'};
        g_vfs.files["/tmp/existing.toml"] = original;
        g_vfs.fail_rename = true;
        EXPECT_EQ(
            RunCli({"duet-pkg", "install", "/bin/duet-pkg-fixture.toml", g_fixture_pin_storage, "/tmp/existing.toml"}),
            1);
        g_vfs.fail_rename = false;
        EXPECT_TRUE(NoTempLeft());
        EXPECT_EQ(g_vfs.files["/tmp/existing.toml"], original);
        EXPECT_EQ(g_vfs.handles.size(), 0u);
        EXPECT_EQ(g_vfs.vm_allocs.size(), 0u);
    }

    // 10. Install refuses destination paths too long for `.part` suffix.
    {
        const std::string long_dest = "/" + std::string(252u, 'p');
        EXPECT_EQ(RunCli({"duet-pkg", "install", "/bin/duet-pkg-fixture.toml", g_fixture_pin_storage, long_dest}), 1);
        EXPECT_EQ(g_vfs.handles.size(), 0u);
        EXPECT_EQ(g_vfs.vm_allocs.size(), 0u);
    }

    // 11. `version`, `help`, `hash` subcommands stay working.
    g_vfs.stdout_log.clear();
    EXPECT_EQ(RunCli({"duet-pkg", "version"}), 0);
    EXPECT_TRUE(g_vfs.stdout_log.find("0.3.0-pinned") != std::string::npos);
    g_vfs.stdout_log.clear();
    EXPECT_EQ(RunCli({"duet-pkg", "hash", "abc"}), 0);
    EXPECT_TRUE(g_vfs.stdout_log.find("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") !=
                std::string::npos);
}

// An install killed mid-write leaves its temp file behind, and CREATE refuses
// an existing path. Retrying (or upgrading) must still work, whether the
// leftover carries this process's PID or not.
void TestLeftoverTempDoesNotBlockInstall()
{
    g_vfs.Reset();
    const std::string payload = "new contents";
    g_vfs.files["/tmp/src"] = std::vector<uint8_t>(payload.begin(), payload.end());
    const std::string pin = Sha256HexOf(payload.data(), payload.size());
    g_vfs.files["/tmp/out"] = {'o', 'l', 'd'};
    g_vfs.files["/tmp/out.part"] = {'t', 'o', 'r', 'n'};
    g_vfs.files["/tmp/out.7.part"] = {'t', 'o', 'r', 'n'};

    EXPECT_EQ(RunCli({"duet-pkg", "install", "/tmp/src", pin, "/tmp/out"}), 0);
    EXPECT_TRUE(g_vfs.files["/tmp/out"] == std::vector<uint8_t>(payload.begin(), payload.end()));
    // Another install's temp (a different name) is never deleted blindly.
    EXPECT_TRUE(g_vfs.files.count("/tmp/out.part") == 1u);
    EXPECT_TRUE(g_vfs.files.count("/tmp/out.7.part") == 0u);
}

// SRC may carry the name this run gives its temp file: a leftover, or a file
// made by hand. Unlinking the "dead leftover" would delete the only copy.
void TestSourceNamedLikeTheTempFileIsKept()
{
    const std::string payload = "the only copy";
    const std::vector<uint8_t> bytes(payload.begin(), payload.end());
    const std::string pin = Sha256HexOf(payload.data(), payload.size());

    // Every spelling here opens the same file on FAT32.
    for (const char* src : {"/disk/0/c.out.7.part", "/disk/0/C.OUT.7.PART", "/disk/0//c.out.7.part",
                            "/disk/0/./c.out.7.part", "/disk/0/c.out.7.part/", "/disk/0/c.out.7.part/."})
    {
        g_vfs.Reset();
        g_vfs.files["/disk/0/c.out.7.part"] = bytes;
        g_vfs.files["/disk/0/c.out"] = {'o', 'l', 'd'};
        EXPECT_EQ(RunCli({"duet-pkg", "install", src, pin, "/disk/0/c.out"}), 1);
        EXPECT_TRUE(g_vfs.files["/disk/0/c.out.7.part"] == bytes);
        EXPECT_TRUE(g_vfs.files["/disk/0/c.out"] == (std::vector<uint8_t>{'o', 'l', 'd'}));
        EXPECT_EQ(g_vfs.unlink_calls, 0);
        EXPECT_EQ(g_vfs.create_calls, 0);
        EXPECT_NE(g_vfs.stdout_log.find("the source has the name of the temporary file"), std::string::npos);
        EXPECT_EQ(g_vfs.handles.size(), 0u);
        EXPECT_EQ(g_vfs.vm_allocs.size(), 0u);
    }

    // DEST in another spelling gives the temp file that spelling too.
    g_vfs.Reset();
    g_vfs.files["/disk/0/c.out.7.part"] = bytes;
    EXPECT_EQ(RunCli({"duet-pkg", "install", "/disk/0/c.out.7.part", pin, "/disk/0//./C.Out"}), 1);
    EXPECT_TRUE(g_vfs.files["/disk/0/c.out.7.part"] == bytes);

    // The longest DEST the tool takes: its temp path is 255 characters.
    g_vfs.Reset();
    const std::string longest = "/" + std::string(247u, 'q');
    g_vfs.files[longest + ".7.part"] = bytes;
    EXPECT_EQ(RunCli({"duet-pkg", "install", longest + ".7.PART", pin, longest}), 1);
    EXPECT_TRUE(g_vfs.files[longest + ".7.part"] == bytes);
    EXPECT_NE(g_vfs.stdout_log.find("the source has the name of the temporary file"), std::string::npos);

    // Names that only look alike install, and the source stays.
    for (const char* src : {"/disk/0/c.out.8.part", "/disk/0/c.out.70.part", "/disk/0/c.out.7.par",
                            "/disk/0/c.out.7.part2", "/disk/0/d/c.out.7.part", "/disk/0/c.out"})
    {
        g_vfs.Reset();
        g_vfs.files[src] = bytes;
        EXPECT_EQ(RunCli({"duet-pkg", "install", src, pin, "/disk/0/c.out"}), 0);
        EXPECT_TRUE(g_vfs.files["/disk/0/c.out"] == bytes);
        EXPECT_TRUE(g_vfs.files[src] == bytes);
    }
}

// Packages are larger than any buffer the tool can hold: the file is hashed
// while it is copied, and only a matching digest publishes the copy.
void TestLargePackageIsStreamed()
{
    g_vfs.Reset();
    std::vector<uint8_t> package(5u * 1024u * 1024u);
    for (size_t i = 0u; i < package.size(); ++i)
        package[i] = static_cast<uint8_t>((i * 31u) ^ (i >> 12u));
    const std::string pin = Sha256HexOf(package.data(), package.size());
    std::string wrong_pin = pin;
    wrong_pin[0] = (wrong_pin[0] == '0') ? '1' : '0';
    g_vfs.files["/tmp/big.pkg"] = package;

    EXPECT_EQ(RunCli({"duet-pkg", "verify", "/tmp/big.pkg", pin}), 0);
    EXPECT_EQ(RunCli({"duet-pkg", "verify", "/tmp/big.pkg", wrong_pin}), 1);

    // Wrong pin: neither the destination nor a temp file is left.
    g_vfs.stdout_log.clear();
    EXPECT_EQ(RunCli({"duet-pkg", "install", "/tmp/big.pkg", wrong_pin, "/tmp/big.out"}), 1);
    EXPECT_NE(g_vfs.stdout_log.find("MISMATCH"), std::string::npos);
    EXPECT_EQ(g_vfs.files.size(), 1u);
    EXPECT_EQ(g_vfs.rename_calls, 0);

    // Wrong pin over an existing file: that file keeps its bytes.
    const std::vector<uint8_t> original = {'k', 'e', 'e', 'p'};
    g_vfs.files["/tmp/big.out"] = original;
    EXPECT_EQ(RunCli({"duet-pkg", "install", "/tmp/big.pkg", wrong_pin, "/tmp/big.out"}), 1);
    EXPECT_TRUE(g_vfs.files["/tmp/big.out"] == original);
    EXPECT_TRUE(NoTempLeft());

    EXPECT_EQ(RunCli({"duet-pkg", "install", "/tmp/big.pkg", pin, "/tmp/big.out"}), 0);
    EXPECT_TRUE(g_vfs.files["/tmp/big.out"] == package);
    EXPECT_TRUE(NoTempLeft());
    EXPECT_EQ(g_vfs.handles.size(), 0u);
    EXPECT_EQ(g_vfs.vm_allocs.size(), 0u);
}

// Every install names its temp file before the first byte, so that someone who
// stops it at any time knows what is left on the disk. A slow copy also says
// how far it is.
void TestSlowCopyReportsProgress()
{
    g_vfs.Reset();
    const std::vector<uint8_t> package(4u * 1024u * 1024u, 0x33u);
    const std::string pin = Sha256HexOf(package.data(), package.size());
    g_vfs.files["/disk/0/big.pkg"] = package;

    EXPECT_EQ(RunCli({"duet-pkg", "install", "/disk/0/big.pkg", pin, "/disk/0/big.out"}), 0);
    EXPECT_EQ(g_vfs.stdout_log.find("MiB"), std::string::npos);
    EXPECT_EQ(g_vfs.stdout_log.find("[duet-pkg] writing /disk/0/big.out.7.part\n"), 0u);

    // 1024 reads of 10 ms: 10 s, a line every 5 s.
    g_vfs.ticks_per_read = 1UL;
    g_vfs.stdout_log.clear();
    EXPECT_EQ(RunCli({"duet-pkg", "install", "/disk/0/big.pkg", pin, "/disk/0/big.out"}), 0);
    const size_t first = g_vfs.stdout_log.find("[duet-pkg] 1 MiB written to /disk/0/big.out.7.part\n");
    EXPECT_NE(first, std::string::npos);
    EXPECT_NE(g_vfs.stdout_log.find("[duet-pkg] 3 MiB written to "), std::string::npos);
    size_t lines = 0u;
    for (size_t at = 0u; (at = g_vfs.stdout_log.find(" MiB ", at)) != std::string::npos; ++at)
        ++lines;
    EXPECT_EQ(lines, 2u);

    g_vfs.stdout_log.clear();
    EXPECT_EQ(RunCli({"duet-pkg", "verify", "/disk/0/big.pkg", pin}), 0);
    EXPECT_NE(g_vfs.stdout_log.find("[duet-pkg] 1 MiB read\n"), std::string::npos);
    EXPECT_EQ(g_vfs.stdout_log.find("writing"), std::string::npos);

    // No temp file, no name.
    g_vfs.stdout_log.clear();
    g_vfs.fail_create = true;
    EXPECT_EQ(RunCli({"duet-pkg", "install", "/disk/0/big.pkg", pin, "/disk/0/new.out"}), 1);
    g_vfs.fail_create = false;
    EXPECT_EQ(g_vfs.stdout_log.find("writing"), std::string::npos);
}

} // namespace

int main()
{
    TestSha256AndPinParsing();
    TestLargePackageIsStreamed();
    TestCliVerifyInstallAndBoundaries();
    TestLeftoverTempDoesNotBlockInstall();
    TestSourceNamedLikeTheTempFileIsKept();
    TestSlowCopyReportsProgress();
    return duetos_host_test::finish_main("duet_pkg_core");
}
