// tests/host/test_pkg_rdp_ops_wave22.cpp
//
// Wave 22 host regression test suite covering:
//   - kernel/fs/pkg_vfs_store.{h,cpp}:
//       * Package name & VFS path validation (`/var/pkg/stage/`, `/var/pkg/db/`).
//       * `PkgVfsStore` + `MakePkgStoreOps` transactional `stage_write`,
//         `commit`, `rollback` (including mid-commit `.bak` restore on upgrade
//         failure), `erase`, and `VerifyPkgFileInStore` SHA-256 tamper checks.
//       * `SavePkgDatabase` / `LoadPkgDatabase` and `SerializePkgDatabase` /
//         `DeserializePkgDatabase` deterministic binary round-trips + fail-closed
//         rejection on CRC-32 tampering, truncation, bad magic, bad version,
//         corrupt payloads, and duplicate entries (with zero DB mutation).
//       * Spinlock-guarded global kernel `PkgDatabase` + `SessionManager` +
//         `RdpServerSession` bridge.
//   - kernel/shell/shell_pkg_rdp.{h,cpp}:
//       * `CmdPkg` (`list`, `info`, `verify`, `pin`, `unpin`, `remove`,
//         `remove --cascade`, `demo-seed`) fail-closed `AuthIsAdmin()` and
//         `kCapPkgInstall` enforcement.
//       * `CmdRdp` (`status`, `init`, `bind`, `lock`, `close`) fail-closed
//         `AuthIsAdmin()`, lock-screen suspension, and `kCapRemoteDesktop` checks.
//   - Boot self-test `duetos::fs::pkg::PkgRdpOpsSelfTest()` PASS output.

#include "host_test_helper.h"

#include "crypto/sha256.h"
#include "crypto_host_shims.h"
#include "fs/pkg_index.h"
#include "fs/pkg_manager.h"
#include "fs/pkg_vfs_store.h"
#include "net/rdp_proto.h"
#include "net/rdp_server.h"
#include "security/session_switch.h"
#include "shell/shell_pkg_rdp.h"
#include "util/crc32.h"

#include <cstddef>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace
{

using namespace duetos;

std::string HexEncode(const u8* data, usize len)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2u);
    for (usize i = 0u; i < len; ++i)
    {
        out.push_back(kHex[(data[i] >> 4u) & 0x0Fu]);
        out.push_back(kHex[data[i] & 0x0Fu]);
    }
    return out;
}

std::string Sha256Hex(const std::string& data)
{
    u8 digest[crypto::kSha256DigestBytes] = {};
    crypto::Sha256Hash(reinterpret_cast<const u8*>(data.data()), static_cast<u32>(data.size()), digest);
    return HexEncode(digest, sizeof(digest));
}

struct MockVfs
{
    std::map<std::string, std::vector<u8>> files;
    std::string fail_write_path;
    std::string fail_remove_path; // RemoveFile of this path reports failure (file stays)
    bool partial_corrupt_on_fail = false;
    bool fail_write_once = false;
    u32 write_calls = 0u;
    u32 remove_calls = 0u;

    bool Exists(const std::string& path) const { return files.find(path) != files.end(); }

    bool HasAnyWithPrefix(const std::string& prefix) const
    {
        for (const auto& kv : files)
        {
            if (kv.first.rfind(prefix, 0u) == 0u)
            {
                return true;
            }
        }
        return false;
    }

    fs::pkg::PkgVfsBackendOps Ops()
    {
        return fs::pkg::PkgVfsBackendOps{
            &WriteFile,
            &ReadFile,
            &RemoveFile,
            this,
        };
    }

    static bool WriteFile(const char* path, const u8* data, u32 len, void* ctx)
    {
        auto* self = static_cast<MockVfs*>(ctx);
        ++self->write_calls;
        if (path == nullptr)
        {
            return false;
        }
        const std::string key(path);
        if (!self->fail_write_path.empty() && key == self->fail_write_path)
        {
            if (self->partial_corrupt_on_fail)
            {
                // Simulate a non-atomic backend that clobbered/truncated target
                // before returning an I/O error.
                self->files[key] = {0xDEu, 0xADu};
            }
            if (self->fail_write_once)
            {
                self->fail_write_path.clear();
                self->partial_corrupt_on_fail = false;
                self->fail_write_once = false;
            }
            return false;
        }
        std::vector<u8> bytes;
        if (len > 0u)
        {
            if (data == nullptr)
            {
                return false;
            }
            bytes.assign(data, data + len);
        }
        self->files[key] = std::move(bytes);
        return true;
    }

    static bool ReadFile(const char* path, u8* out_buf, u32 out_cap, u32* out_len, void* ctx)
    {
        auto* self = static_cast<MockVfs*>(ctx);
        if (path == nullptr || out_len == nullptr)
        {
            return false;
        }
        *out_len = 0u;
        const auto it = self->files.find(std::string(path));
        if (it == self->files.end())
        {
            return false;
        }
        const u32 sz = static_cast<u32>(it->second.size());
        if (sz > out_cap)
        {
            return false;
        }
        if (sz > 0u)
        {
            if (out_buf == nullptr)
            {
                return false;
            }
            std::memcpy(out_buf, it->second.data(), sz);
        }
        *out_len = sz;
        return true;
    }

    static bool RemoveFile(const char* path, void* ctx)
    {
        auto* self = static_cast<MockVfs*>(ctx);
        ++self->remove_calls;
        if (path == nullptr)
        {
            return false;
        }
        if (!self->fail_remove_path.empty() && self->fail_remove_path == path)
        {
            return false;
        }
        return self->files.erase(std::string(path)) > 0u;
    }
};

struct MapPayloadCtx
{
    std::map<std::string, std::string> payloads;
};

bool MapPayloadProvider(const fs::pkg::PkgEntry& entry, const u8** out_data, u32* out_len, void* ctx)
{
    auto* m = static_cast<MapPayloadCtx*>(ctx);
    const std::string key = std::string(entry.name) + "@" + std::to_string(entry.version.major) + "." +
                            std::to_string(entry.version.minor) + "." + std::to_string(entry.version.patch);
    auto it = m->payloads.find(key);
    if (it == m->payloads.end())
    {
        it = m->payloads.find(std::string(entry.name));
    }
    if (it == m->payloads.end())
    {
        return false;
    }
    *out_data = reinterpret_cast<const u8*>(it->second.data());
    *out_len = static_cast<u32>(it->second.size());
    return true;
}

bool ParseTestIndex(const std::string& text, fs::pkg::PkgIndex* out_idx)
{
    static constexpr u8 kKey[16] = {
        0x10u, 0x20u, 0x30u, 0x40u, 0x50u, 0x60u, 0x70u, 0x80u, 0x90u, 0xA0u, 0xB0u, 0xC0u, 0xD0u, 0xE0u, 0xF0u, 0x01u,
    };
    u8 mac[crypto::kSha256DigestBytes] = {};
    if (!fs::pkg::ComputePkgIndexHmac(reinterpret_cast<const u8*>(text.data()), static_cast<u32>(text.size()), kKey,
                                      sizeof(kKey), mac))
    {
        return false;
    }
    return fs::pkg::ParseSignedPkgIndex(reinterpret_cast<const u8*>(text.data()), static_cast<u32>(text.size()), kKey,
                                        sizeof(kKey), mac, out_idx) == fs::pkg::PkgParseStatus::Ok;
}

// ===========================================================================
// 1. Name Validation & Path Formatting
// ===========================================================================
void TestPkgVfsNameAndPaths()
{
    using namespace duetos::fs::pkg;

    EXPECT_TRUE(IsValidPkgVfsName("duet-base"));
    EXPECT_TRUE(IsValidPkgVfsName("libc6"));
    EXPECT_TRUE(IsValidPkgVfsName("pkg_1.2-rc"));

    EXPECT_FALSE(IsValidPkgVfsName(nullptr));
    EXPECT_FALSE(IsValidPkgVfsName(""));
    EXPECT_FALSE(IsValidPkgVfsName("."));
    EXPECT_FALSE(IsValidPkgVfsName(".."));
    EXPECT_FALSE(IsValidPkgVfsName("../etc"));
    EXPECT_FALSE(IsValidPkgVfsName("a/b"));
    EXPECT_FALSE(IsValidPkgVfsName("a\\b"));
    EXPECT_FALSE(IsValidPkgVfsName("Upper"));
    EXPECT_FALSE(IsValidPkgVfsName("-leading-dash"));
    EXPECT_FALSE(IsValidPkgVfsName("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")); // 32 chars >= kMaxPkgNameLen

    char path[kPkgVfsPathMax] = {};
    EXPECT_TRUE(FormatPkgStagePath("duet-base", path, sizeof(path)));
    EXPECT_STREQ(path, "/var/pkg/stage/duet-base");
    EXPECT_TRUE(FormatPkgBackupPath("duet-base", path, sizeof(path)));
    EXPECT_STREQ(path, "/var/pkg/stage/.bak-duet-base");
    EXPECT_TRUE(FormatPkgBackupPath("foo", path, sizeof(path)));
    EXPECT_STREQ(path, "/var/pkg/stage/.bak-foo");
    EXPECT_TRUE(FormatPkgDbPath("duet-base", path, sizeof(path)));
    EXPECT_STREQ(path, "/var/pkg/db/duet-base");

    EXPECT_FALSE(FormatPkgStagePath("../escape", path, sizeof(path)));
    EXPECT_FALSE(FormatPkgDbPath("duet-base", path, 8u));
}

// ===========================================================================
// 2. PkgVfsStore Transactional Install, Upgrade Rollback (.bak), Verify, Erase
// ===========================================================================
void TestPkgVfsStoreTransactionalLifecycle()
{
    using namespace duetos::fs::pkg;
    using namespace duetos::security::session;

    MockVfs vfs{};
    PkgVfsStore store{};
    InitPkgVfsStore(&store, vfs.Ops());
    const PkgStoreOps ops = MakePkgStoreOps(&store);

    SessionManager mgr{};
    InitSessionManager(mgr);
    u32 sid_admin = 0u;
    const u64 caps = kCapPkgInstall | kCapFsWrite | kCapNet;
    EXPECT_EQ(CreateSession(mgr, 0u, 0u, "admin", caps, caps, 1u, &sid_admin), SessionStatus::Ok);

    MapPayloadCtx pctx{};
    pctx.payloads["libc@1.0.0"] = "LIBC-PAYLOAD-V1.0.0";
    pctx.payloads["app@1.0.0"] = "APP-PAYLOAD-V1.0.0";
    pctx.payloads["libc@1.1.0"] = "LIBC-PAYLOAD-V1.1.0-NEW";
    pctx.payloads["app@1.1.0"] = "APP-PAYLOAD-V1.1.0-NEW";

    const std::string idx_v1_text = "pkg libc 1.0.0 " + Sha256Hex(pctx.payloads["libc@1.0.0"]) +
                                    " size=" + std::to_string(pctx.payloads["libc@1.0.0"].size()) + "\n" +
                                    "pkg app 1.0.0 " + Sha256Hex(pctx.payloads["app@1.0.0"]) +
                                    " size=" + std::to_string(pctx.payloads["app@1.0.0"].size()) + " dep=libc:^1.0.0\n";

    static PkgIndex idx_v1{};
    EXPECT_TRUE(ParseTestIndex(idx_v1_text, &idx_v1));

    PkgInstallPlan plan_v1{};
    EXPECT_EQ(PkgPlanInstallSingle(idx_v1, "app", &plan_v1), PkgPlanStatus::Ok);
    EXPECT_EQ(plan_v1.count, 2u);

    static PkgDatabase db{};
    InitPkgDatabase(db);

    // A) Stage failure on second package must roll back stage file for first package cleanly.
    vfs.fail_write_path = "/var/pkg/stage/app";
    EXPECT_EQ(InstallFromPlan(db, mgr, idx_v1, plan_v1, &MapPayloadProvider, &pctx, &ops),
              PkgMgrStatus::StoreStageFailed);
    EXPECT_EQ(CountInstalledPkgs(db), 0u);
    EXPECT_FALSE(vfs.HasAnyWithPrefix("/var/pkg/stage/"));
    EXPECT_FALSE(vfs.HasAnyWithPrefix("/var/pkg/db/"));
    EXPECT_EQ(store.total_rollbacks, 1u);
    vfs.fail_write_path.clear();

    // B) Clean v1.0.0 install commits both files into /var/pkg/db/ and empties /var/pkg/stage/.
    EXPECT_EQ(InstallFromPlan(db, mgr, idx_v1, plan_v1, &MapPayloadProvider, &pctx, &ops), PkgMgrStatus::Ok);
    EXPECT_EQ(CountInstalledPkgs(db), 2u);
    EXPECT_TRUE(vfs.Exists("/var/pkg/db/libc"));
    EXPECT_TRUE(vfs.Exists("/var/pkg/db/app"));
    EXPECT_FALSE(vfs.HasAnyWithPrefix("/var/pkg/stage/"));

    const InstalledPkg* libc_v1 = FindInstalledPkg(db, "libc");
    const InstalledPkg* app_v1 = FindInstalledPkg(db, "app");
    EXPECT_TRUE(libc_v1 != nullptr && VerifyPkgFileInStore(store, *libc_v1));
    EXPECT_TRUE(app_v1 != nullptr && VerifyPkgFileInStore(store, *app_v1));

    // Tamper committed file on VFS -> VerifyPkgFileInStore MUST fail closed.
    vfs.files["/var/pkg/db/app"][0] ^= 0xFFu;
    EXPECT_FALSE(VerifyPkgFileInStore(store, *app_v1));
    vfs.files["/var/pkg/db/app"][0] ^= 0xFFu;
    EXPECT_TRUE(VerifyPkgFileInStore(store, *app_v1));

    // Pin `app` so we verify upgrade preserves pin flag.
    EXPECT_EQ(SetPkgPinned(db, mgr, "app", true), PkgMgrStatus::Ok);

    // C) Mid-commit failure during v1.1.0 multi-package upgrade:
    //    `libc` commits to /var/pkg/db/libc first, then `/var/pkg/db/app` fails!
    //    Rollback MUST restore `/var/pkg/db/libc` to exact v1.0.0 bytes via `.bak`
    //    and leave zero staging/backup debris!
    const std::string idx_v2_text = "pkg libc 1.1.0 " + Sha256Hex(pctx.payloads["libc@1.1.0"]) +
                                    " size=" + std::to_string(pctx.payloads["libc@1.1.0"].size()) + "\n" +
                                    "pkg app 1.1.0 " + Sha256Hex(pctx.payloads["app@1.1.0"]) +
                                    " size=" + std::to_string(pctx.payloads["app@1.1.0"].size()) + " dep=libc:^1.1.0\n";

    static PkgIndex idx_v2{};
    EXPECT_TRUE(ParseTestIndex(idx_v2_text, &idx_v2));

    vfs.fail_write_path = "/var/pkg/db/app";
    EXPECT_EQ(UpgradePackage(db, mgr, idx_v2, "app", &MapPayloadProvider, &pctx, &ops),
              PkgMgrStatus::StoreCommitFailed);
    vfs.fail_write_path.clear();

    // DB and VFS files must BOTH still be exact v1.0.0!
    libc_v1 = FindInstalledPkg(db, "libc");
    app_v1 = FindInstalledPkg(db, "app");
    EXPECT_TRUE(libc_v1 != nullptr && libc_v1->version.minor == 0u);
    EXPECT_TRUE(app_v1 != nullptr && app_v1->version.minor == 0u && app_v1->pinned);
    EXPECT_TRUE(VerifyPkgFileInStore(store, *libc_v1));
    EXPECT_TRUE(VerifyPkgFileInStore(store, *app_v1));
    EXPECT_FALSE(vfs.HasAnyWithPrefix("/var/pkg/stage/"));

    // D) Clean upgrade to v1.1.0 succeeds, preserves pin, verifies new SHA-256.
    EXPECT_EQ(UpgradePackage(db, mgr, idx_v2, "app", &MapPayloadProvider, &pctx, &ops), PkgMgrStatus::Ok);
    const InstalledPkg* libc_v2 = FindInstalledPkg(db, "libc");
    const InstalledPkg* app_v2 = FindInstalledPkg(db, "app");
    EXPECT_TRUE(libc_v2 != nullptr && libc_v2->version.minor == 1u && VerifyPkgFileInStore(store, *libc_v2));
    EXPECT_TRUE(app_v2 != nullptr && app_v2->version.minor == 1u && app_v2->pinned &&
                VerifyPkgFileInStore(store, *app_v2));

    // E) Pinned dependent blocks cascade remove; after unpin, cascade erases both VFS files.
    EXPECT_EQ(RemovePackage(db, mgr, "libc", true, &ops), PkgMgrStatus::Pinned);
    EXPECT_EQ(SetPkgPinned(db, mgr, "app", false), PkgMgrStatus::Ok);
    EXPECT_EQ(RemovePackage(db, mgr, "libc", false, &ops), PkgMgrStatus::HasDependents);
    u32 removed = 0u;
    EXPECT_EQ(RemovePackage(db, mgr, "libc", true, &ops, &removed), PkgMgrStatus::Ok);
    EXPECT_EQ(removed, 2u);
    EXPECT_EQ(CountInstalledPkgs(db), 0u);
    EXPECT_FALSE(vfs.Exists("/var/pkg/db/app"));
    EXPECT_FALSE(vfs.Exists("/var/pkg/db/libc"));
}

// ===========================================================================
// 3. SavePkgDatabase / LoadPkgDatabase Deterministic Binary + CRC-32 Tamper
// ===========================================================================
void TestSaveAndLoadPkgDatabaseCrcAndTamper()
{
    using namespace duetos::fs::pkg;
    using namespace duetos::security::session;

    MockVfs vfs{};
    const PkgVfsBackendOps backend = vfs.Ops();

    SessionManager mgr{};
    InitSessionManager(mgr);
    u32 sid = 0u;
    EXPECT_EQ(CreateSession(mgr, 0u, 0u, "admin", kCapPkgInstall, kCapPkgInstall, 1u, &sid), SessionStatus::Ok);

    MapPayloadCtx pctx{};
    pctx.payloads["core"] = "CORE-DATA-123";
    pctx.payloads["net"] = "NET-DATA-456789";

    const std::string idx_text =
        "pkg core 2.3.4 " + Sha256Hex(pctx.payloads["core"]) + " size=" + std::to_string(pctx.payloads["core"].size()) +
        "\n" + "pkg net 1.0.5 " + Sha256Hex(pctx.payloads["net"]) +
        " size=" + std::to_string(pctx.payloads["net"].size()) + " dep=core:>=2.0.0 conflict=legacy-net:*\n";

    static PkgIndex idx{};
    EXPECT_TRUE(ParseTestIndex(idx_text, &idx));

    PkgInstallPlan plan{};
    EXPECT_EQ(PkgPlanInstallSingle(idx, "net", &plan), PkgPlanStatus::Ok);

    static PkgDatabase src_db{};
    static PkgDatabase dst_db{};
    InitPkgDatabase(src_db);
    InitPkgDatabase(dst_db);

    EXPECT_EQ(InstallFromPlan(src_db, mgr, idx, plan, &MapPayloadProvider, &pctx, nullptr), PkgMgrStatus::Ok);
    EXPECT_EQ(SetPkgPinned(src_db, mgr, "core", true), PkgMgrStatus::Ok);

    // Save + Load round-trip via MockVfs.
    EXPECT_EQ(SavePkgDatabase(src_db, backend), PkgDbIoStatus::Ok);
    EXPECT_TRUE(vfs.Exists(kPkgInstalledDbPath));
    EXPECT_EQ(LoadPkgDatabase(&dst_db, backend), PkgDbIoStatus::Ok);

    EXPECT_EQ(CountInstalledPkgs(dst_db), 2u);
    EXPECT_EQ(dst_db.tx_generation, src_db.tx_generation);

    const InstalledPkg* core_l = FindInstalledPkg(dst_db, "core");
    const InstalledPkg* net_l = FindInstalledPkg(dst_db, "net");
    EXPECT_TRUE(core_l != nullptr);
    EXPECT_TRUE(net_l != nullptr);
    if (core_l != nullptr && net_l != nullptr)
    {
        EXPECT_EQ(core_l->version.major, 2u);
        EXPECT_EQ(core_l->version.minor, 3u);
        EXPECT_EQ(core_l->version.patch, 4u);
        EXPECT_TRUE(core_l->pinned);
        EXPECT_EQ(core_l->refcount, 1u);
        EXPECT_EQ(core_l->payload_size, static_cast<u32>(pctx.payloads["core"].size()));

        EXPECT_EQ(net_l->version.major, 1u);
        EXPECT_EQ(net_l->version.minor, 0u);
        EXPECT_EQ(net_l->version.patch, 5u);
        EXPECT_FALSE(net_l->pinned);
        EXPECT_EQ(net_l->dep_count, 1u);
        EXPECT_STREQ(net_l->deps[0].name, "core");
        EXPECT_EQ(net_l->deps[0].constraint.op, ConstraintOp::GreaterEq);
        EXPECT_EQ(net_l->conflict_count, 1u);
        EXPECT_STREQ(net_l->conflicts[0].name, "legacy-net");
        EXPECT_EQ(net_l->conflicts[0].constraint.op, ConstraintOp::Any);
    }

    // Empty DB round-trip.
    static PkgDatabase empty_in{};
    static PkgDatabase empty_out{};
    InitPkgDatabase(empty_in);
    empty_in.tx_generation = 42ull;
    std::vector<u8> raw(kPkgDbMaxSerializedBytes, u8{0u});
    u32 raw_len = 0u;
    EXPECT_EQ(SerializePkgDatabase(empty_in, raw.data(), static_cast<u32>(raw.size()), &raw_len), PkgDbIoStatus::Ok);
    EXPECT_EQ(raw_len, kPkgDbHeaderBytes + kPkgDbTrailerBytes);
    EXPECT_EQ(DeserializePkgDatabase(raw.data(), raw_len, &empty_out), PkgDbIoStatus::Ok);
    EXPECT_EQ(CountInstalledPkgs(empty_out), 0u);
    EXPECT_EQ(empty_out.tx_generation, 42ull);

    // Serialize populated DB and exercise every fail-closed corruption vector.
    EXPECT_EQ(SerializePkgDatabase(src_db, raw.data(), static_cast<u32>(raw.size()), &raw_len), PkgDbIoStatus::Ok);

    // 1. Truncated header
    EXPECT_EQ(DeserializePkgDatabase(raw.data(), 10u, &dst_db), PkgDbIoStatus::Truncated);
    EXPECT_EQ(CountInstalledPkgs(dst_db), 2u); // untouched!

    // 2. Truncated body
    EXPECT_EQ(DeserializePkgDatabase(raw.data(), raw_len - 4u, &dst_db), PkgDbIoStatus::Truncated);
    EXPECT_EQ(CountInstalledPkgs(dst_db), 2u);

    // 3. Bad magic
    {
        std::vector<u8> bad(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(raw_len));
        bad[0] ^= 0x01u;
        EXPECT_EQ(DeserializePkgDatabase(bad.data(), static_cast<u32>(bad.size()), &dst_db), PkgDbIoStatus::BadMagic);
        EXPECT_EQ(CountInstalledPkgs(dst_db), 2u);
    }

    // 4. Unsupported version
    {
        std::vector<u8> bad(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(raw_len));
        bad[4] = 99u;
        EXPECT_EQ(DeserializePkgDatabase(bad.data(), static_cast<u32>(bad.size()), &dst_db),
                  PkgDbIoStatus::UnsupportedVersion);
        EXPECT_EQ(CountInstalledPkgs(dst_db), 2u);
    }

    // 5. Trailing garbage bytes
    {
        std::vector<u8> bad(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(raw_len));
        bad.push_back(0xAAu);
        EXPECT_EQ(DeserializePkgDatabase(bad.data(), static_cast<u32>(bad.size()), &dst_db),
                  PkgDbIoStatus::CorruptPayload);
        EXPECT_EQ(CountInstalledPkgs(dst_db), 2u);
    }

    // 6. Single-bit flip in tx_generation header -> CrcMismatch
    {
        std::vector<u8> bad(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(raw_len));
        bad[12] ^= 0x80u;
        EXPECT_EQ(DeserializePkgDatabase(bad.data(), static_cast<u32>(bad.size()), &dst_db),
                  PkgDbIoStatus::CrcMismatch);
        EXPECT_EQ(CountInstalledPkgs(dst_db), 2u);
    }

    // 7. Single-bit flip in payload body -> CrcMismatch
    {
        std::vector<u8> bad(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(raw_len));
        bad[kPkgDbHeaderBytes + 4u] ^= 0x04u;
        EXPECT_EQ(DeserializePkgDatabase(bad.data(), static_cast<u32>(bad.size()), &dst_db),
                  PkgDbIoStatus::CrcMismatch);
        EXPECT_EQ(CountInstalledPkgs(dst_db), 2u);
    }

    // 8. Single-bit flip in CRC trailer -> CrcMismatch
    {
        std::vector<u8> bad(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(raw_len));
        bad[raw_len - 1u] ^= 0x01u;
        EXPECT_EQ(DeserializePkgDatabase(bad.data(), static_cast<u32>(bad.size()), &dst_db),
                  PkgDbIoStatus::CrcMismatch);
        EXPECT_EQ(CountInstalledPkgs(dst_db), 2u);
    }

    // 9. Valid CRC-32 over maliciously crafted path-traversal package name ("../x") -> CorruptPayload!
    {
        std::vector<u8> bad(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(raw_len));
        // Entry 0 name starts at kPkgDbHeaderBytes + 1 ("core", len=4).
        bad[kPkgDbHeaderBytes + 1u] = '.';
        bad[kPkgDbHeaderBytes + 2u] = '.';
        bad[kPkgDbHeaderBytes + 3u] = '/';
        bad[kPkgDbHeaderBytes + 4u] = 'x';
        const u32 crc = util::Crc32(bad.data(), static_cast<u64>(raw_len - kPkgDbTrailerBytes));
        bad[raw_len - 4u] = static_cast<u8>(crc & 0xFFu);
        bad[raw_len - 3u] = static_cast<u8>((crc >> 8u) & 0xFFu);
        bad[raw_len - 2u] = static_cast<u8>((crc >> 16u) & 0xFFu);
        bad[raw_len - 1u] = static_cast<u8>((crc >> 24u) & 0xFFu);
        EXPECT_EQ(DeserializePkgDatabase(bad.data(), static_cast<u32>(bad.size()), &dst_db),
                  PkgDbIoStatus::CorruptPayload);
        EXPECT_EQ(CountInstalledPkgs(dst_db), 2u);
    }

    // 10. Tampered DB persisted on VFS fails closed on LoadPkgDatabase.
    vfs.files[kPkgInstalledDbPath][kPkgDbHeaderBytes + 2u] ^= 0x33u;
    EXPECT_EQ(LoadPkgDatabase(&dst_db, backend), PkgDbIoStatus::CrcMismatch);
    EXPECT_EQ(CountInstalledPkgs(dst_db), 2u);

    // 11. Missing DB file fails with BackendReadFailed.
    vfs.files.erase(kPkgInstalledDbPath);
    EXPECT_EQ(LoadPkgDatabase(&dst_db, backend), PkgDbIoStatus::BackendReadFailed);
}

// ===========================================================================
// 4. Shell `CmdPkg` + `CmdRdp` Auth/Capability/Lock Gates & End-to-End Ops
// ===========================================================================
struct ShellCapture
{
    bool is_admin = false;
    std::string output;
    i32 last_exit = 0;
};

ShellCapture* g_active_shell_cap = nullptr;

bool HostIsAdminShim()
{
    return (g_active_shell_cap != nullptr) ? g_active_shell_cap->is_admin : false;
}

void HostOutShim(const char* text, void* ctx)
{
    if (text != nullptr && ctx != nullptr)
    {
        static_cast<ShellCapture*>(ctx)->output += text;
    }
}

// The run of /bin/duet-pkg that `pkg install` / `pkg verify-file` asked for.
struct ToolRun
{
    std::vector<std::string> argv;
    bool writes_files = false;
};
std::vector<ToolRun> g_tool_runs;
i32 g_tool_exit = 0;
} // namespace

namespace duetos::core::shell::internal
{
#include "wave22_tmp_leaf.inc"
#include "wave22_fat_leaf.inc"
#include "wave22_disk_alias_path.inc"

i32 ShellRunDuetPkg(u32 argc, const char* const* argv, bool writes_files)
{
    g_tool_runs.push_back({std::vector<std::string>(argv, argv + argc), writes_files});
    return g_tool_exit;
}
} // namespace duetos::core::shell::internal

namespace
{

void TestShellCmdPkgAndRdpOps()
{
    using namespace duetos::core::shell::internal;
    using namespace duetos::fs::pkg;
    using namespace duetos::net::rdp;
    using namespace duetos::security::session;

    MockVfs vfs{};
    const PkgVfsBackendOps ops = vfs.Ops();
    GlobalPkgRdpOpsReset(&ops, /*seed_default_session=*/true);

    ShellCapture cap{};
    g_active_shell_cap = &cap;
    SetShellPkgRdpHostHooks(&HostIsAdminShim, &HostOutShim, &cap, &cap.last_exit);

    // --- Part A: Non-admin fail-closed checks ---
    cap.is_admin = false;
    cap.output.clear();
    CmdPkg("demo-seed");
    EXPECT_EQ(cap.last_exit, 1);
    EXPECT_NE(cap.output.find("DENIED"), std::string::npos);
    EXPECT_EQ(GlobalPkgCount(), 0u);

    // Installing a file and reading one for its digest are refused the same way.
    const std::string pin(64u, 'a');
    cap.output.clear();
    CmdPkg(("install /tmp/src " + pin + " /tmp/dst").c_str());
    EXPECT_EQ(cap.last_exit, 1);
    EXPECT_NE(cap.output.find("PKG INSTALL: DENIED (admin role required)"), std::string::npos);
    cap.output.clear();
    CmdPkg(("verify-file /tmp/src " + pin).c_str());
    EXPECT_EQ(cap.last_exit, 1);
    EXPECT_NE(cap.output.find("PKG VERIFY-FILE: DENIED (admin role required)"), std::string::npos);
    EXPECT_EQ(g_tool_runs.size(), 0u);

    cap.output.clear();
    CmdPkg("list");
    EXPECT_EQ(cap.last_exit, 0);
    EXPECT_NE(cap.output.find("INSTALLED PACKAGES (0)"), std::string::npos);

    cap.output.clear();
    CmdRdp("init 1280 720");
    EXPECT_EQ(cap.last_exit, 1);
    EXPECT_NE(cap.output.find("DENIED"), std::string::npos);

    cap.output.clear();
    CmdRdp("status");
    EXPECT_EQ(cap.last_exit, 0);
    EXPECT_NE(cap.output.find("RDP SERVER STATUS"), std::string::npos);

    // --- Part B: Admin with session lacking kCapPkgInstall & kCapRemoteDesktop ---
    cap.is_admin = true;
    u32 sid_limited = 0u;
    EXPECT_EQ(GlobalOpsCreateSession(1001u, 1001u, "limited", kCapNet, kCapNet, 2u, &sid_limited), SessionStatus::Ok);
    EXPECT_EQ(GlobalOpsSwitchSession(sid_limited, true), SessionStatus::Ok);

    cap.output.clear();
    CmdPkg("demo-seed");
    EXPECT_EQ(cap.last_exit, 1);
    EXPECT_NE(cap.output.find("DENIED"), std::string::npos);
    EXPECT_EQ(GlobalPkgCount(), 0u);

    cap.output.clear();
    CmdRdp("init 1280 720");
    EXPECT_EQ(cap.last_exit, 1);
    EXPECT_NE(cap.output.find("DENIED"), std::string::npos);

    // An admin line is not enough: the session must hold kCapPkgInstall.
    cap.output.clear();
    CmdPkg(("install /tmp/src " + pin + " /tmp/dst").c_str());
    EXPECT_EQ(cap.last_exit, 1);
    CmdPkg(("verify-file /tmp/src " + pin).c_str());
    EXPECT_EQ(cap.last_exit, 1);
    EXPECT_NE(cap.output.find("PKG INSTALL: DENIED (active unlocked session"), std::string::npos);
    EXPECT_NE(cap.output.find("PKG VERIFY-FILE: DENIED (active unlocked session"), std::string::npos);
    EXPECT_EQ(g_tool_runs.size(), 0u);

    // Even after direct init, `rdp bind <sid_limited>` fails closed with CapDenied!
    EXPECT_EQ(GlobalRdpInit(1280u, 720u), RdpServerStatus::Ok);
    cap.output.clear();
    const std::string bind_limited = "bind " + std::to_string(sid_limited);
    CmdRdp(bind_limited.c_str());
    EXPECT_EQ(cap.last_exit, 1);
    EXPECT_NE(cap.output.find("CapDenied"), std::string::npos);

    // --- Part C: Switch back to admin session (sid=1) with full caps ---
    EXPECT_EQ(GlobalOpsSwitchSession(1u, true), SessionStatus::Ok);

    // `pkg install`: write authority, the words as typed (a quoted path may
    // hold a space), and the tool's exit code as the command's.
    {
        char a0[] = "pkg";
        char a1[] = "install";
        char a2[] = "/disk/0/my package.bin";
        std::string a3 = pin;
        char a4[] = "/disk/0/out.bin";
        char* argv[] = {a0, a1, a2, a3.data(), a4};
        g_tool_exit = 1;
        CmdPkg(5u, argv);
        EXPECT_EQ(cap.last_exit, 1);
        g_tool_exit = 0;
        CmdPkg(5u, argv);
        EXPECT_EQ(cap.last_exit, 0);
        EXPECT_EQ(g_tool_runs.size(), 2u);
        const std::vector<std::string> want = {"duet-pkg", "install", a2, pin, a4};
        EXPECT_TRUE(!g_tool_runs.empty() && g_tool_runs.back().argv == want && g_tool_runs.back().writes_files);

        // A missing destination is a usage error, not a run.
        CmdPkg(4u, argv);
        EXPECT_EQ(cap.last_exit, 2);
        EXPECT_EQ(g_tool_runs.size(), 2u);
    }
    // `pkg verify-file`: no write authority.
    {
        CmdPkg(("verify-file /disk/0/src " + pin).c_str());
        EXPECT_EQ(cap.last_exit, 0);
        const std::vector<std::string> want = {"duet-pkg", "verify", "/disk/0/src", pin};
        EXPECT_EQ(g_tool_runs.size(), 3u);
        EXPECT_TRUE(!g_tool_runs.empty() && g_tool_runs.back().argv == want && !g_tool_runs.back().writes_files);
    }
    // The tool knows only the mount, /disk/0; /fat is a name of this shell.
    // The longest name still arrives whole.
    {
        const std::string leaf(200, 'n');
        CmdPkg(("install /fat/F.TOML " + pin + " /fat/OUT.BIN").c_str());
        const std::vector<std::string> install = {"duet-pkg", "install", "/disk/0/F.TOML", pin, "/disk/0/OUT.BIN"};
        EXPECT_TRUE(g_tool_runs.back().argv == install);
        std::string verb = "verify-file";
        std::string path = "/fat/" + leaf;
        std::string hex = pin;
        char a0[] = "pkg";
        char* argv[] = {a0, verb.data(), path.data(), hex.data()};
        CmdPkg(4u, argv);
        const std::vector<std::string> verify = {"duet-pkg", "verify", "/disk/0/" + leaf, pin};
        EXPECT_TRUE(g_tool_runs.back().argv == verify);
    }
    // The shell's /tmp and the programs' /tmp are two stores: the tool would
    // check or write a file that this shell's ls, cat and rm cannot see.
    {
        const size_t runs = g_tool_runs.size();
        const std::string refused[] = {
            "install /tmp/src " + pin + " /disk/0/out",
            "install /disk/0/src " + pin + " /tmp/out",
            "verify-file /tmp/src " + pin,
            "verify-file /tmp " + pin,
        };
        for (const std::string& line : refused)
        {
            cap.output.clear();
            cap.last_exit = 0;
            CmdPkg(line.c_str());
            EXPECT_EQ(cap.last_exit, 1);
            EXPECT_NE(cap.output.find("/tmp IS NOT THE SHELL'S /tmp"), std::string::npos);
        }
        EXPECT_EQ(g_tool_runs.size(), runs);
        CmdPkg(("verify-file /tmpfile " + pin).c_str());
        EXPECT_EQ(g_tool_runs.size(), runs + 1u);
    }

    cap.output.clear();
    CmdPkg("demo-seed");
    EXPECT_EQ(cap.last_exit, 0);
    EXPECT_EQ(GlobalPkgCount(), 3u);
    EXPECT_TRUE(vfs.Exists("/var/pkg/db/duet-base"));
    EXPECT_TRUE(vfs.Exists("/var/pkg/db/duet-libc"));
    EXPECT_TRUE(vfs.Exists("/var/pkg/db/duet-tools"));
    EXPECT_TRUE(vfs.Exists(kPkgInstalledDbPath));

    cap.output.clear();
    CmdPkg("info duet-tools");
    EXPECT_EQ(cap.last_exit, 0);
    EXPECT_NE(cap.output.find("PACKAGE: duet-tools"), std::string::npos);
    EXPECT_NE(cap.output.find("1.1.0"), std::string::npos);

    cap.output.clear();
    CmdPkg("verify duet-base");
    EXPECT_EQ(cap.last_exit, 0);
    EXPECT_NE(cap.output.find("OK"), std::string::npos);

    // Tamper payload in VFS -> `pkg verify` must detect SHA-256 mismatch!
    vfs.files["/var/pkg/db/duet-base"][0] ^= 0x7Fu;
    cap.output.clear();
    CmdPkg("verify duet-base");
    EXPECT_EQ(cap.last_exit, 1);
    EXPECT_NE(cap.output.find("FAIL"), std::string::npos);
    vfs.files["/var/pkg/db/duet-base"][0] ^= 0x7Fu;

    // Pin -> cascade remove refused -> unpin -> non-cascade refused -> cascade removes all 3.
    cap.output.clear();
    CmdPkg("pin duet-base");
    EXPECT_EQ(cap.last_exit, 0);

    cap.output.clear();
    CmdPkg("remove duet-base --cascade");
    EXPECT_EQ(cap.last_exit, 1);
    EXPECT_NE(cap.output.find("Pinned"), std::string::npos);
    EXPECT_EQ(GlobalPkgCount(), 3u);

    cap.output.clear();
    CmdPkg("unpin duet-base");
    EXPECT_EQ(cap.last_exit, 0);

    cap.output.clear();
    CmdPkg("remove duet-base");
    EXPECT_EQ(cap.last_exit, 1);
    EXPECT_NE(cap.output.find("HasDependents"), std::string::npos);

    // Exercise `(argc, argv)` overload for `pkg remove duet-base --cascade`.
    char arg0[] = "pkg";
    char arg1[] = "remove";
    char arg2[] = "duet-base";
    char arg3[] = "--cascade";
    char* argv_rm[4] = {arg0, arg1, arg2, arg3};
    cap.output.clear();
    CmdPkg(4u, argv_rm);
    EXPECT_EQ(cap.last_exit, 0);
    EXPECT_EQ(GlobalPkgCount(), 0u);
    EXPECT_FALSE(vfs.Exists("/var/pkg/db/duet-base"));

    // --- Part D: RDP init -> bind -> status -> lock -> deny rebind -> close ---
    cap.output.clear();
    CmdRdp("init 1920 1080");
    EXPECT_EQ(cap.last_exit, 0);
    // Initialised is not reachable: the line must not claim the server is "ready".
    EXPECT_NE(cap.output.find("RDP INIT: session initialised 1920x1080 (BGRA32); not listening"), std::string::npos);
    EXPECT_EQ(cap.output.find("ready"), std::string::npos);
    EXPECT_EQ(GlobalRdpStatus().desktop_width, 1920u);
    EXPECT_EQ(GlobalRdpStatus().desktop_height, 1080u);

    // Unverified direct bind fails closed.
    EXPECT_EQ(GlobalRdpBind(1u, false), RdpServerStatus::AuthRequired);

    cap.output.clear();
    CmdRdp("bind 1");
    EXPECT_EQ(cap.last_exit, 0);
    EXPECT_NE(cap.output.find("RDP BOUND: sid=1"), std::string::npos);
    EXPECT_FALSE(GlobalRdpStatus().suspended);
    EXPECT_EQ(GlobalRdpStatus().live_access_status, RdpServerStatus::Ok);

    cap.output.clear();
    CmdRdp("lock");
    EXPECT_EQ(cap.last_exit, 0);
    EXPECT_TRUE(GlobalRdpStatus().suspended);
    EXPECT_EQ(GlobalRdpStatus().live_access_status, RdpServerStatus::AuthRequired);

    // While locked: both `rdp bind 1` and `pkg demo-seed` MUST fail closed!
    // Failed `rdp bind 1` must also clear stale `bound_sid`!
    cap.output.clear();
    CmdRdp("bind 1");
    EXPECT_EQ(cap.last_exit, 1);
    EXPECT_NE(cap.output.find("AuthRequired"), std::string::npos);
    EXPECT_EQ(GlobalRdpStatus().bound_sid, kInvalidSessionId);

    cap.output.clear();
    CmdPkg("demo-seed");
    EXPECT_EQ(cap.last_exit, 1);
    EXPECT_NE(cap.output.find("DENIED"), std::string::npos);

    // Non-admin `rdp unlock` fails closed.
    cap.is_admin = false;
    cap.output.clear();
    CmdRdp("unlock");
    EXPECT_EQ(cap.last_exit, 1);
    EXPECT_NE(cap.output.find("DENIED"), std::string::npos);
    cap.is_admin = true;

    // Admin `rdp unlock` unlocks the foreground session, then `rdp bind 1` resumes!
    cap.output.clear();
    CmdRdp("unlock");
    EXPECT_EQ(cap.last_exit, 0);
    EXPECT_NE(cap.output.find("RDP UNLOCKED"), std::string::npos);
    // Streaming remains suspended until explicit re-bind (auth_generation bumped).
    EXPECT_TRUE(GlobalRdpStatus().suspended);

    cap.output.clear();
    CmdRdp("bind 1");
    EXPECT_EQ(cap.last_exit, 0);
    EXPECT_FALSE(GlobalRdpStatus().suspended);
    EXPECT_EQ(GlobalRdpStatus().bound_sid, 1u);
    EXPECT_EQ(GlobalRdpStatus().live_access_status, RdpServerStatus::Ok);

    // Failed unverified direct bind clears stale `bound_sid` (never stays 1).
    EXPECT_EQ(GlobalRdpBind(1u, false), RdpServerStatus::AuthRequired);
    EXPECT_EQ(GlobalRdpStatus().bound_sid, kInvalidSessionId);

    // Close RDP session via `(argc, argv)` overload.
    char rarg0[] = "rdp";
    char rarg1[] = "close";
    char* rargv[2] = {rarg0, rarg1};
    cap.output.clear();
    CmdRdp(2u, rargv);
    EXPECT_EQ(cap.last_exit, 0);
    EXPECT_EQ(GlobalRdpStatus().state, RdpServerState::Closed);
    EXPECT_EQ(GlobalRdpBind(1u, true), RdpServerStatus::InvalidState);

    // --- Part E: `rdp status` transport line and the `rdp listen` verbs -------------------------
    {
        using duetos::core::shell::internal::RdpListenerShellOps;
        using duetos::core::shell::internal::SetShellRdpListenerOps;
        namespace lst = duetos::net::rdp::listener;
        static lst::ListenerStatus fake_status{};
        static u32 start_calls = 0;
        static u32 stop_calls = 0;
        static lst::StartResult next_result = lst::StartResult::Ok;
        static const RdpListenerShellOps fake_listener_ops = {
            []() { return fake_status; },
            [](u16 port, bool allow_external, u8* out_key)
            {
                ++start_calls;
                if (next_result != lst::StartResult::Ok)
                    return next_result;
                fake_status.available = true;
                fake_status.listening = true;
                fake_status.port = port;
                fake_status.allow_external = allow_external;
                for (u32 i = 0; i < lst::kAccessKeyBytes; ++i)
                    out_key[i] = static_cast<u8>(0xA0u + i);
                return lst::StartResult::Ok;
            },
            []()
            {
                ++stop_calls;
                fake_status.listening = false;
                fake_status.port = 0;
            },
        };

        // No listener registered: the status line says there is no transport.
        cap.is_admin = true;
        SetShellRdpListenerOps(nullptr);
        cap.output.clear();
        CmdRdp("status");
        EXPECT_EQ(cap.last_exit, 0);
        EXPECT_NE(cap.output.find("  transport     : none (TCP listener not available"), std::string::npos);
        cap.output.clear();
        CmdRdp("listen start");
        EXPECT_EQ(cap.last_exit, 1);
        EXPECT_NE(cap.output.find("listener not available"), std::string::npos);

        // Registered but stopped: off by default.
        SetShellRdpListenerOps(&fake_listener_ops);
        cap.output.clear();
        CmdRdp("status");
        EXPECT_NE(cap.output.find("  transport     : off (TCP listener stopped"), std::string::npos);
        EXPECT_NE(cap.output.find("  listener      : accepted=0 served=0 auth_failures=0"), std::string::npos);

        // Opening or closing the listener is admin-only and a refusal calls nothing.
        cap.is_admin = false;
        cap.output.clear();
        CmdRdp("listen start");
        EXPECT_EQ(cap.last_exit, 1);
        EXPECT_NE(cap.output.find("RDP LISTEN: DENIED"), std::string::npos);
        cap.output.clear();
        CmdRdp("listen stop");
        EXPECT_EQ(cap.last_exit, 1);
        EXPECT_EQ(start_calls, 0u);
        EXPECT_EQ(stop_calls, 0u);
        // Status stays readable for a non-admin line and shows no key.
        cap.output.clear();
        CmdRdp("status");
        EXPECT_EQ(cap.last_exit, 0);
        EXPECT_EQ(cap.output.find("access key"), std::string::npos);

        cap.is_admin = true;
        // Argument validation: nothing is started on a bad line.
        for (const char* bad :
             {"listen", "listen start 0", "listen start 70000", "listen start 3390 3391",
              "listen start --external --external", "listen start 3390 --lan", "listen restart", "listen stop now"})
        {
            cap.output.clear();
            CmdRdp(bad);
            EXPECT_EQ(cap.last_exit, 2);
        }
        EXPECT_EQ(start_calls, 0u);

        // Default: port 3389, loopback only; the access key is printed once, as 64 hex digits.
        cap.output.clear();
        CmdRdp("listen start");
        EXPECT_EQ(cap.last_exit, 0);
        EXPECT_EQ(start_calls, 1u);
        EXPECT_EQ(fake_status.port, 3389u);
        EXPECT_FALSE(fake_status.allow_external);
        EXPECT_NE(cap.output.find("RDP LISTEN: tcp/3389 open on loopback only"), std::string::npos);
        EXPECT_NE(cap.output.find("RDP LISTEN: access key a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
                                  "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf\n"),
                  std::string::npos);
        cap.output.clear();
        CmdRdp("status");
        EXPECT_NE(cap.output.find("  transport     : listening tcp/3389 (loopback only, no client; unencrypted, "
                                  "access-key login)"),
                  std::string::npos);
        EXPECT_EQ(cap.output.find("a0a1a2"), std::string::npos); // status never repeats the key

        // Client and lockout state show up on the same line.
        fake_status.client_connected = true;
        fake_status.client_active = true;
        fake_status.locked_out = true;
        fake_status.auth_failures = 5;
        cap.output.clear();
        CmdRdp("status");
        EXPECT_NE(cap.output.find("client active, LOCKED OUT after failed logins"), std::string::npos);
        EXPECT_NE(cap.output.find("auth_failures=5"), std::string::npos);
        fake_status.client_connected = fake_status.client_active = fake_status.locked_out = false;

        cap.output.clear();
        CmdRdp("listen stop");
        EXPECT_EQ(cap.last_exit, 0);
        EXPECT_EQ(stop_calls, 1u);
        cap.output.clear();
        CmdRdp("status");
        EXPECT_NE(cap.output.find("  transport     : off"), std::string::npos);

        // Explicit port and --external, in either order.
        cap.output.clear();
        CmdRdp("listen start --external 3390");
        EXPECT_EQ(cap.last_exit, 0);
        EXPECT_EQ(fake_status.port, 3390u);
        EXPECT_TRUE(fake_status.allow_external);
        EXPECT_NE(cap.output.find("open to EXTERNAL peers (traffic is not encrypted)"), std::string::npos);
        cap.output.clear();
        CmdRdp("status");
        EXPECT_NE(cap.output.find("  transport     : listening tcp/3390 (external peers allowed, no client"),
                  std::string::npos);

        // A refused start reports why and prints no key.
        next_result = lst::StartResult::AlreadyListening;
        cap.output.clear();
        CmdRdp("listen start 3390");
        EXPECT_EQ(cap.last_exit, 1);
        EXPECT_NE(cap.output.find("RDP LISTEN: failed (already listening)"), std::string::npos);
        EXPECT_EQ(cap.output.find("access key"), std::string::npos);
        next_result = lst::StartResult::Ok;
        SetShellRdpListenerOps(nullptr);
    }

    SetShellPkgRdpHostHooks(nullptr, nullptr, nullptr, nullptr);
    g_active_shell_cap = nullptr;
}

// ===========================================================================
// 5. Wave 22 Review Hardening Regressions:
//    - Simultaneous `"foo"` + `"foo.bak"` upgrade (zero backup path collision)
//    - Partial-commit corruption on slot `i` restored cleanly by `VfsRollback`
//    - Staged SHA-256 tamper rejection during `VfsCommit`
//    - `DeserializePkgDatabase` `len = 0xFFFFFFFFu` overflow guard
//    - `SavePkgDatabase` error propagation in global ops
// ===========================================================================
void TestReviewHardeningRegressions()
{
    using namespace duetos::fs::pkg;
    using namespace duetos::security::session;

    // --- 5a: Simultaneous "foo" + "foo.bak" upgrade & partial-commit rollback ---
    {
        MockVfs vfs{};
        static PkgVfsStore store{};
        InitPkgVfsStore(&store, vfs.Ops());
        const PkgStoreOps ops = MakePkgStoreOps(&store);

        SessionManager mgr{};
        InitSessionManager(mgr);
        u32 sid = 0u;
        EXPECT_EQ(CreateSession(mgr, 0u, 0u, "admin", kCapPkgInstall, kCapPkgInstall, 1u, &sid), SessionStatus::Ok);

        MapPayloadCtx pctx{};
        pctx.payloads["foo@1.0.0"] = "FOO-V1-ORIGINAL";
        pctx.payloads["foo.bak@1.0.0"] = "FOO-DOT-BAK-V1-ORIGINAL";
        pctx.payloads["foo@2.0.0"] = "FOO-V2-UPGRADED";
        pctx.payloads["foo.bak@2.0.0"] = "FOO-DOT-BAK-V2-UPGRADED";

        const std::string idx1_text = "pkg foo 1.0.0 " + Sha256Hex(pctx.payloads["foo@1.0.0"]) +
                                      " size=" + std::to_string(pctx.payloads["foo@1.0.0"].size()) + "\n" +
                                      "pkg foo.bak 1.0.0 " + Sha256Hex(pctx.payloads["foo.bak@1.0.0"]) +
                                      " size=" + std::to_string(pctx.payloads["foo.bak@1.0.0"].size()) +
                                      " dep=foo:^1.0.0\n";

        static PkgIndex idx1{};
        static PkgDatabase db{};
        InitPkgDatabase(db);
        EXPECT_TRUE(ParseTestIndex(idx1_text, &idx1));
        PkgInstallPlan plan1{};
        EXPECT_EQ(PkgPlanInstallSingle(idx1, "foo.bak", &plan1), PkgPlanStatus::Ok);
        EXPECT_EQ(InstallFromPlan(db, mgr, idx1, plan1, &MapPayloadProvider, &pctx, &ops), PkgMgrStatus::Ok);
        EXPECT_TRUE(VerifyPkgFileInStore(store, *FindInstalledPkg(db, "foo")));
        EXPECT_TRUE(VerifyPkgFileInStore(store, *FindInstalledPkg(db, "foo.bak")));

        // Upgrade BOTH `foo` and `foo.bak` simultaneously; inject a destructive
        // partial write failure on slot 1 (`/var/pkg/db/foo.bak`) so slot 1
        // itself gets clobbered before returning false. `VfsRollback` MUST
        // restore BOTH `/var/pkg/db/foo.bak` (slot 1) and `/var/pkg/db/foo`
        // (slot 0) from `.bak-foo.bak` and `.bak-foo` with zero collision!
        const std::string idx2_text = "pkg foo 2.0.0 " + Sha256Hex(pctx.payloads["foo@2.0.0"]) +
                                      " size=" + std::to_string(pctx.payloads["foo@2.0.0"].size()) + "\n" +
                                      "pkg foo.bak 2.0.0 " + Sha256Hex(pctx.payloads["foo.bak@2.0.0"]) +
                                      " size=" + std::to_string(pctx.payloads["foo.bak@2.0.0"].size()) +
                                      " dep=foo:^2.0.0\n";

        static PkgIndex idx2{};
        EXPECT_TRUE(ParseTestIndex(idx2_text, &idx2));

        vfs.fail_write_path = "/var/pkg/db/foo.bak";
        vfs.partial_corrupt_on_fail = true;
        vfs.fail_write_once = true; // allow rollback's restore write to succeed!
        EXPECT_EQ(UpgradePackage(db, mgr, idx2, "foo.bak", &MapPayloadProvider, &pctx, &ops),
                  PkgMgrStatus::StoreCommitFailed);

        // Both v1 files MUST be intact and SHA-256 verified!
        EXPECT_TRUE(VerifyPkgFileInStore(store, *FindInstalledPkg(db, "foo")));
        EXPECT_TRUE(VerifyPkgFileInStore(store, *FindInstalledPkg(db, "foo.bak")));
        EXPECT_FALSE(vfs.HasAnyWithPrefix("/var/pkg/stage/"));

        // Now clean simultaneous upgrade of `foo` + `foo.bak` succeeds!
        EXPECT_EQ(UpgradePackage(db, mgr, idx2, "foo.bak", &MapPayloadProvider, &pctx, &ops), PkgMgrStatus::Ok);
        EXPECT_TRUE(VerifyPkgFileInStore(store, *FindInstalledPkg(db, "foo")));
        EXPECT_TRUE(VerifyPkgFileInStore(store, *FindInstalledPkg(db, "foo.bak")));
        EXPECT_FALSE(vfs.HasAnyWithPrefix("/var/pkg/stage/"));
    }

    // --- 5b: Fresh install partial-write failure unlinks orphan db file ---
    {
        MockVfs vfs{};
        static PkgVfsStore store{};
        InitPkgVfsStore(&store, vfs.Ops());
        const PkgStoreOps ops = MakePkgStoreOps(&store);

        SessionManager mgr{};
        InitSessionManager(mgr);
        u32 sid = 0u;
        EXPECT_EQ(CreateSession(mgr, 0u, 0u, "admin", kCapPkgInstall, kCapPkgInstall, 1u, &sid), SessionStatus::Ok);

        MapPayloadCtx pctx{};
        pctx.payloads["fresh"] = "FRESH-PAYLOAD";
        const std::string idx_text = "pkg fresh 1.0.0 " + Sha256Hex(pctx.payloads["fresh"]) +
                                     " size=" + std::to_string(pctx.payloads["fresh"].size()) + "\n";
        static PkgIndex idx{};
        static PkgDatabase db{};
        InitPkgDatabase(db);
        EXPECT_TRUE(ParseTestIndex(idx_text, &idx));
        PkgInstallPlan plan{};
        EXPECT_EQ(PkgPlanInstallSingle(idx, "fresh", &plan), PkgPlanStatus::Ok);

        vfs.fail_write_path = "/var/pkg/db/fresh";
        vfs.partial_corrupt_on_fail = true;
        vfs.fail_write_once = true;
        EXPECT_EQ(InstallFromPlan(db, mgr, idx, plan, &MapPayloadProvider, &pctx, &ops),
                  PkgMgrStatus::StoreCommitFailed);
        EXPECT_FALSE(vfs.Exists("/var/pkg/db/fresh"));
        EXPECT_FALSE(vfs.HasAnyWithPrefix("/var/pkg/stage/"));
    }

    // --- 5c: Staged SHA-256 tamper between stage_write and commit rejected ---
    {
        MockVfs vfs{};
        static PkgVfsStore store{};
        InitPkgVfsStore(&store, vfs.Ops());
        const PkgStoreOps ops = MakePkgStoreOps(&store);

        PkgEntry entry{};
        std::memcpy(entry.name, "tamper", 7u);
        const std::string payload = "CLEAN-STAGE-BYTES";
        entry.payload_size = static_cast<u32>(payload.size());
        crypto::Sha256Hash(reinterpret_cast<const u8*>(payload.data()), entry.payload_size, entry.sha256);
        entry.valid = true;

        EXPECT_TRUE(ops.stage_write(entry, reinterpret_cast<const u8*>(payload.data()), entry.payload_size, ops.ctx));
        // Flip one byte in the staged file (same length!) before commit.
        vfs.files["/var/pkg/stage/tamper"][0] ^= 0xFFu;
        EXPECT_FALSE(ops.commit(ops.ctx));
        ops.rollback(ops.ctx);
        EXPECT_FALSE(vfs.Exists("/var/pkg/db/tamper"));
        EXPECT_FALSE(vfs.HasAnyWithPrefix("/var/pkg/stage/"));
    }

    // --- 5d: DeserializePkgDatabase len = UINT32_MAX overflow rejection ---
    {
        static PkgDatabase db{};
        InitPkgDatabase(db);
        const u8 tiny[32] = {};
        EXPECT_EQ(DeserializePkgDatabase(tiny, 0xFFFFFFFFu, &db), PkgDbIoStatus::CorruptPayload);
        EXPECT_EQ(DeserializePkgDatabase(tiny, kPkgDbMaxSerializedBytes + 1u, &db), PkgDbIoStatus::CorruptPayload);
    }

    // --- 5e: SavePkgDatabase error propagation in global ops ---
    {
        MockVfs vfs{};
        const PkgVfsBackendOps backend = vfs.Ops();
        GlobalPkgRdpOpsReset(&backend, /*seed_default_session=*/true);

        // Fail DB write on demo-seed -> must NOT silently return Ok!
        vfs.fail_write_path = kPkgInstalledDbPath;
        u32 count_out = 99u;
        EXPECT_EQ(GlobalPkgDemoSeed(&count_out), PkgMgrStatus::StoreCommitFailed);
        EXPECT_EQ(count_out, 0u);
        vfs.fail_write_path.clear();

        // Clean seed succeeds.
        EXPECT_EQ(GlobalPkgDemoSeed(&count_out), PkgMgrStatus::Ok);
        EXPECT_EQ(count_out, 3u);

        // Fail DB write on SetPinned -> returns StoreCommitFailed AND reverts in-memory pin!
        vfs.fail_write_path = kPkgInstalledDbPath;
        EXPECT_EQ(GlobalPkgSetPinned("duet-base", true), PkgMgrStatus::StoreCommitFailed);
        InstalledPkg rec{};
        EXPECT_TRUE(GlobalPkgFind("duet-base", &rec));
        EXPECT_FALSE(rec.pinned);

        // Fail DB write on Remove -> returns StoreCommitFailed!
        EXPECT_EQ(GlobalPkgRemove("duet-tools", false, nullptr), PkgMgrStatus::StoreCommitFailed);
        vfs.fail_write_path.clear();
    }
}

// ===========================================================================
// 5f. Triage B46: package remove never leaves installed.db naming an erased payload
// ===========================================================================

// True iff every package the on-disk installed.db names still has its payload file and the
// in-memory global database holds exactly the same set. `out_named` = packages on disk.
bool DiskDbNamesOnlyLivePayloads(const MockVfs& vfs, const duetos::fs::pkg::PkgVfsBackendOps& backend, u32* out_named)
{
    using namespace duetos::fs::pkg;
    static PkgDatabase disk{};
    InitPkgDatabase(disk);
    if (LoadPkgDatabase(&disk, backend) != PkgDbIoStatus::Ok)
    {
        return false;
    }
    u32 named = 0u;
    bool ok = true;
    for (u32 i = 0u; i < kMaxPkgEntries; ++i)
    {
        if (!disk.entries[i].installed)
        {
            continue;
        }
        ++named;
        if (!vfs.Exists(std::string(kPkgDbDir) + "/" + disk.entries[i].name))
        {
            ok = false; // names a payload that was erased
        }
        InstalledPkg mem{};
        if (!GlobalPkgFind(disk.entries[i].name, &mem))
        {
            ok = false; // memory forgot a package disk still names
        }
    }
    if (named != GlobalPkgCount())
    {
        ok = false;
    }
    *out_named = named;
    return ok;
}

void TestRemoveNeverLeavesDbNamingErasedPayload()
{
    using namespace duetos::fs::pkg;

    MockVfs vfs{};
    const PkgVfsBackendOps backend = vfs.Ops();
    GlobalPkgRdpOpsReset(&backend, /*seed_default_session=*/true);
    u32 seeded = 0u;
    EXPECT_EQ(GlobalPkgDemoSeed(&seeded), PkgMgrStatus::Ok);
    EXPECT_EQ(seeded, 3u);
    u32 named = 0u;
    EXPECT_TRUE(DiskDbNamesOnlyLivePayloads(vfs, backend, &named));
    EXPECT_EQ(named, 3u);

    // a) installed.db save fails on a cascade remove: nothing is erased, memory still matches
    //    disk. (Before the fix every payload was gone while installed.db still named all 3.)
    vfs.fail_write_path = kPkgInstalledDbPath;
    u32 removed = 99u;
    u32 orphaned = 99u;
    EXPECT_EQ(GlobalPkgRemove("duet-base", true, &removed, &orphaned), PkgMgrStatus::StoreCommitFailed);
    vfs.fail_write_path.clear();
    EXPECT_EQ(removed, 0u);
    EXPECT_EQ(orphaned, 0u);
    EXPECT_EQ(GlobalPkgCount(), 3u);
    EXPECT_TRUE(vfs.Exists("/var/pkg/db/duet-base"));
    EXPECT_TRUE(vfs.Exists("/var/pkg/db/duet-libc"));
    EXPECT_TRUE(vfs.Exists("/var/pkg/db/duet-tools"));
    EXPECT_TRUE(DiskDbNamesOnlyLivePayloads(vfs, backend, &named));
    EXPECT_EQ(named, 3u);

    // b) A payload erase fails mid-cascade: the removal stands (installed.db saved first, names
    //    none of the three), the stuck payload is an unnamed orphan, reported to the caller.
    //    (Before the fix the cascade stopped after erasing duet-tools and never saved, so disk
    //    still named duet-tools without its payload.)
    vfs.fail_remove_path = "/var/pkg/db/duet-libc";
    removed = 99u;
    orphaned = 99u;
    EXPECT_EQ(GlobalPkgRemove("duet-base", true, &removed, &orphaned), PkgMgrStatus::Ok);
    vfs.fail_remove_path.clear();
    EXPECT_EQ(removed, 3u);
    EXPECT_EQ(orphaned, 1u);
    EXPECT_EQ(GlobalPkgCount(), 0u);
    EXPECT_FALSE(vfs.Exists("/var/pkg/db/duet-base"));
    EXPECT_FALSE(vfs.Exists("/var/pkg/db/duet-tools"));
    EXPECT_TRUE(vfs.Exists("/var/pkg/db/duet-libc"));
    EXPECT_TRUE(DiskDbNamesOnlyLivePayloads(vfs, backend, &named));
    EXPECT_EQ(named, 0u);

    // c) A reinstall overwrites the orphan and the database is whole again.
    EXPECT_EQ(GlobalPkgDemoSeed(&seeded), PkgMgrStatus::Ok);
    EXPECT_TRUE(DiskDbNamesOnlyLivePayloads(vfs, backend, &named));
    EXPECT_EQ(named, 3u);

    // d) RemovePackage with a store whose erase fails mid-cascade: the zeroed entries changed
    //    the database, so tx_generation moves (a cache keyed on it must not miss the change).
    {
        using namespace duetos::security::session;
        MockVfs vfs2{};
        PkgVfsStore store{};
        InitPkgVfsStore(&store, vfs2.Ops());
        const PkgStoreOps ops = MakePkgStoreOps(&store);
        SessionManager mgr{};
        InitSessionManager(mgr);
        u32 sid = 0u;
        const u64 caps = kCapPkgInstall | kCapFsWrite;
        EXPECT_EQ(CreateSession(mgr, 0u, 0u, "admin", caps, caps, 1u, &sid), SessionStatus::Ok);

        MapPayloadCtx pctx{};
        pctx.payloads["libc"] = "LIBC";
        pctx.payloads["app"] = "APP";
        const std::string idx_text = "pkg libc 1.0.0 " + Sha256Hex("LIBC") + " size=4\n" + "pkg app 1.0.0 " +
                                     Sha256Hex("APP") + " size=3 dep=libc:^1.0.0\n";
        static PkgIndex idx{};
        EXPECT_TRUE(ParseTestIndex(idx_text, &idx));
        PkgInstallPlan plan{};
        EXPECT_EQ(PkgPlanInstallSingle(idx, "app", &plan), PkgPlanStatus::Ok);
        static PkgDatabase db{};
        InitPkgDatabase(db);
        EXPECT_EQ(InstallFromPlan(db, mgr, idx, plan, &MapPayloadProvider, &pctx, &ops), PkgMgrStatus::Ok);
        const u64 gen_before = db.tx_generation;
        vfs2.fail_remove_path = "/var/pkg/db/libc"; // app (the dependent) is erased first
        u32 erased = 99u;
        EXPECT_EQ(RemovePackage(db, mgr, "libc", true, &ops, &erased), PkgMgrStatus::StoreCommitFailed);
        EXPECT_EQ(erased, 1u);
        EXPECT_EQ(CountInstalledPkgs(db), 1u);
        EXPECT_TRUE(db.tx_generation > gen_before);
    }
}

// ===========================================================================
// 6. Boot Self-Test Verification
// ===========================================================================
void TestBootSelfTestPassLine()
{
    g_crypto_serial.clear();
    duetos::fs::pkg::PkgRdpOpsSelfTest();
    EXPECT_NE(g_crypto_serial.find("[pkg-rdp-ops-selftest] PASS ("), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
}

} // namespace

int main()
{
    TestPkgVfsNameAndPaths();
    TestPkgVfsStoreTransactionalLifecycle();
    TestSaveAndLoadPkgDatabaseCrcAndTamper();
    TestShellCmdPkgAndRdpOps();
    TestReviewHardeningRegressions();
    TestRemoveNeverLeavesDbNamingErasedPayload();
    TestBootSelfTestPassLine();
    return duetos_host_test::finish_main("pkg_rdp_ops_wave22");
}
