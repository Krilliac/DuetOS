// tests/host/test_updater_wave14.cpp
//
// Hosted unit & integration tests for Wave 14 Signed A/B System Updater,
// Boot-Slot Epoch/GRUB-Root Persistence, and Stage-First ESP Replacement.
//
// Covers:
//   - kernel/fs/updater.h, kernel/fs/updater.cpp
//       DUPK v1 wire header parse/serialize, domain-separated SHA-256 payload
//       commitment, RFC 8032 Ed25519 signature verification (direct key +
//       trusted key table), anti-rollback enforcement, fail-closed zero-write
//       rejection, A/B slot apply/commit/rollback/tries-policy round-trips on
//       an in-memory FAT32 ESP image, and UpdaterSelfTest().
//   - kernel/fs/boot_slot.h, kernel/fs/boot_slot.cpp
//       Epoch persistence (`epoch=`, `pending_epoch=`), GrubCfgGenerate,
//       GrubCfgGenerateWithRoot (UUID + file search fallback + injection
//       rejection), and boot_slot::SelfTest().
//   - kernel/fs/installer.h
//       StageFirstAtomicReplace + MakeStagingPath exercised on the ESP volume.
//
// Target sources when wired into tests/host/CMakeLists.txt:
//   kernel/fs/updater.cpp
//   kernel/fs/boot_slot.cpp
//   kernel/crypto/sha256.cpp
//   kernel/crypto/sha512.cpp
//   kernel/crypto/ed25519.cpp

#include "boot_slot_spinlock_shim.h"
#include "crypto_host_shims.h"
#include "fs/boot_slot.h"
#include "fs/fat32.h"
#include "fs/installer.h"
#include "fs/updater.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "security/release_keys.h"
#include "updater_l19_fixtures.h"

#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace
{

using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// ============================================================================
// In-memory FAT32 ESP image backing duetos::fs::fat32 + installer persistence
// ============================================================================

struct InMemEsp
{
    duetos::fs::fat32::Volume vol{};
    std::set<std::string> dirs;
    std::map<std::string, std::vector<u8>> files;
    u32 write_ops = 0;
    u32 sync_ops = 0;
    std::string fail_write_path;
    bool fail_verify = false;
    bool fail_sync = false;

    void Reset(bool read_only = false)
    {
        vol = {};
        vol.block_handle = 0;
        vol.bytes_per_sector = 512;
        vol.sectors_per_cluster = 8;
        vol.volume_id = duetos::fs::fat32::kDuetOsVolumeId;
        std::memcpy(vol.volume_label, "DUETOS     ", 12);
        vol.read_only = read_only;
        dirs.clear();
        dirs.insert("/");
        files.clear();
        write_ops = 0;
        sync_ops = 0;
        fail_write_path.clear();
        fail_verify = false;
        fail_sync = false;
    }

    static std::string Norm(const char* path)
    {
        if (path == nullptr || path[0] == '\0')
            return "/";
        std::string s(path);
        if (s.empty() || s[0] != '/')
            s.insert(s.begin(), '/');
        while (s.size() > 1 && s.back() == '/')
            s.pop_back();
        return s;
    }

    static std::string ParentOf(const std::string& p)
    {
        if (p == "/")
            return "/";
        const std::size_t slash = p.rfind('/');
        if (slash == std::string::npos || slash == 0)
            return "/";
        return p.substr(0, slash);
    }
};

InMemEsp g_esp;

InMemEsp* ResolveEsp(const duetos::fs::fat32::Volume* v)
{
    return (v == &g_esp.vol) ? &g_esp : nullptr;
}

// ============================================================================
// Deterministic RFC 8032 Ed25519 test keypairs and signed DUPK v1 bundles
//
// Provenance: generated via RFC 8032 PureEd25519 over canonical wire headers:
//   payload_sha256 = SHA256("DUETOS-DUPK-PAYLOAD-V1\0" || le64(k_sz) || k || le64(e_sz) || e)
//   ed25519_sig    = Ed25519(seed, "DUETOS-DUPK-SIG-V1\0" || wire_header[0..96))
// Key 1 = RFC 8032 TEST 1 seed, key_id = "DUETK001"
// Key 2 = RFC 8032 TEST 2 seed, key_id = "DUETK002"
// ============================================================================

constexpr u8 kKey1Pub[32] = {
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};

constexpr u8 kKey2Pub[32] = {
    0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
    0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
};

constexpr u8 kOrderLBytes[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
};

// Epoch 2, kernel-only (103 B), signed by Key 1 ("DUETK001").
constexpr u8 kBundleEpoch2KernelOnly[263] = {
    0x44, 0x55, 0x50, 0x4b, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x67, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x93,
    0xa9, 0xdc, 0x82, 0xa0, 0xb0, 0x3d, 0xf3, 0xc1, 0x24, 0x6e, 0x48, 0x03, 0xba, 0xf7, 0x61, 0x0a, 0xa3, 0x21, 0xd9,
    0x70, 0x18, 0xaf, 0xcc, 0xac, 0xe6, 0x52, 0xa7, 0x8e, 0xa7, 0x37, 0xc7, 0x44, 0x55, 0x45, 0x54, 0x4b, 0x30, 0x30,
    0x31, 0xf1, 0x38, 0x4d, 0x01, 0xa9, 0x34, 0x14, 0x2d, 0x07, 0xf6, 0xaf, 0xcf, 0x9e, 0x77, 0x79, 0x6b, 0x01, 0xe2,
    0x8c, 0xa5, 0xbe, 0xca, 0x5a, 0x74, 0xc8, 0xab, 0x3f, 0x94, 0x15, 0x86, 0x69, 0x4b, 0x60, 0x32, 0x71, 0x31, 0x30,
    0x85, 0x79, 0x68, 0x66, 0x1a, 0xaa, 0xa4, 0xdc, 0xe1, 0x15, 0x3c, 0x52, 0xcb, 0xf6, 0x77, 0xa8, 0x86, 0x48, 0x67,
    0x1b, 0x34, 0xe0, 0x86, 0x6f, 0x9a, 0x37, 0x09, 0x7f, 0x45, 0x4c, 0x46, 0x44, 0x55, 0x45, 0x54, 0x4f, 0x53, 0x2d,
    0x4b, 0x45, 0x52, 0x4e, 0x45, 0x4c, 0x2d, 0x45, 0x50, 0x4f, 0x43, 0x48, 0x2d, 0x32, 0x2d, 0x50, 0x41, 0x59, 0x4c,
    0x4f, 0x41, 0x44, 0x2d, 0x42, 0x59, 0x54, 0x45, 0x53, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
    0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
    0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
};

// Epoch 3, kernel (135 B) + EFI (76 B), signed by Key 1 ("DUETK001").
constexpr u8 kBundleEpoch3KernelEfi[371] = {
    0x44, 0x55, 0x50, 0x4b, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x87, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x27, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfa,
    0x80, 0x8a, 0xed, 0x20, 0xd5, 0x30, 0xde, 0x46, 0x9e, 0x89, 0x70, 0x90, 0x2e, 0x68, 0xfc, 0x98, 0x68, 0x07, 0xf1,
    0x6a, 0xfe, 0x24, 0x16, 0xfe, 0xe7, 0xd1, 0x69, 0x6d, 0x51, 0xb5, 0x9c, 0x44, 0x55, 0x45, 0x54, 0x4b, 0x30, 0x30,
    0x31, 0x98, 0xdb, 0x43, 0x8a, 0xa5, 0xde, 0x6e, 0x9e, 0x36, 0xa4, 0xbe, 0x6f, 0x5b, 0xe6, 0x16, 0x64, 0x57, 0xef,
    0x21, 0x8a, 0x3e, 0x97, 0x89, 0x8d, 0x45, 0x21, 0xfd, 0x81, 0x46, 0x3d, 0x3e, 0xea, 0x2e, 0xf0, 0x57, 0x0f, 0x67,
    0x19, 0xfc, 0x32, 0xab, 0x74, 0x29, 0xa1, 0xd4, 0x3a, 0x9a, 0xa1, 0x19, 0x4f, 0xaf, 0x68, 0x47, 0x61, 0x99, 0x28,
    0xa2, 0x8e, 0x37, 0x2b, 0xd4, 0xe0, 0x06, 0x0d, 0x7f, 0x45, 0x4c, 0x46, 0x44, 0x55, 0x45, 0x54, 0x4f, 0x53, 0x2d,
    0x4b, 0x45, 0x52, 0x4e, 0x45, 0x4c, 0x2d, 0x45, 0x50, 0x4f, 0x43, 0x48, 0x2d, 0x33, 0x2d, 0x50, 0x41, 0x59, 0x4c,
    0x4f, 0x41, 0x44, 0x2d, 0x42, 0x59, 0x54, 0x45, 0x53, 0x00, 0x07, 0x0e, 0x15, 0x1c, 0x23, 0x2a, 0x31, 0x38, 0x3f,
    0x46, 0x4d, 0x54, 0x5b, 0x62, 0x69, 0x70, 0x77, 0x7e, 0x85, 0x8c, 0x93, 0x9a, 0xa1, 0xa8, 0xaf, 0xb6, 0xbd, 0xc4,
    0xcb, 0xd2, 0xd9, 0xe0, 0xe7, 0xee, 0xf5, 0xfc, 0x03, 0x0a, 0x11, 0x18, 0x1f, 0x26, 0x2d, 0x34, 0x3b, 0x42, 0x49,
    0x50, 0x57, 0x5e, 0x65, 0x6c, 0x73, 0x7a, 0x81, 0x88, 0x8f, 0x96, 0x9d, 0xa4, 0xab, 0xb2, 0xb9, 0xc0, 0xc7, 0xce,
    0xd5, 0xdc, 0xe3, 0xea, 0xf1, 0xf8, 0xff, 0x06, 0x0d, 0x14, 0x1b, 0x22, 0x29, 0x30, 0x37, 0x3e, 0x45, 0x4c, 0x53,
    0x5a, 0x61, 0x68, 0x6f, 0x76, 0x7d, 0x84, 0x8b, 0x92, 0x99, 0x4d, 0x5a, 0x44, 0x55, 0x45, 0x54, 0x4f, 0x53, 0x2d,
    0x42, 0x4f, 0x4f, 0x54, 0x58, 0x36, 0x34, 0x2d, 0x45, 0x46, 0x49, 0x2d, 0x45, 0x50, 0x4f, 0x43, 0x48, 0x2d, 0x33,
    0x00, 0x0d, 0x1a, 0x27, 0x34, 0x41, 0x4e, 0x5b, 0x68, 0x75, 0x82, 0x8f, 0x9c, 0xa9, 0xb6, 0xc3, 0xd0, 0xdd, 0xea,
    0xf7, 0x04, 0x11, 0x1e, 0x2b, 0x38, 0x45, 0x52, 0x5f, 0x6c, 0x79, 0x86, 0x93, 0xa0, 0xad, 0xba, 0xc7, 0xd4, 0xe1,
    0xee, 0xfb, 0x08, 0x15, 0x22, 0x2f, 0x3c, 0x49, 0x56, 0x63,
};

// Epoch 4, EFI-only (65 B), signed by rotated Key 2 ("DUETK002").
constexpr u8 kBundleEpoch4EfiOnlyKey2[225] = {
    0x44, 0x55, 0x50, 0x4b, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x69,
    0x34, 0xed, 0x6c, 0xd0, 0xc8, 0xaa, 0x99, 0x98, 0x31, 0xcc, 0xe8, 0xa9, 0xe2, 0x12, 0x4f, 0xcc, 0xf8, 0xe1, 0x7d,
    0xf7, 0xe8, 0x54, 0xa0, 0x31, 0x8a, 0x0b, 0xa3, 0x9a, 0x69, 0xa3, 0x2e, 0x44, 0x55, 0x45, 0x54, 0x4b, 0x30, 0x30,
    0x32, 0x54, 0xb2, 0x17, 0x10, 0xbb, 0xe2, 0xb1, 0xa8, 0xd0, 0xac, 0x02, 0x33, 0x1c, 0x81, 0x10, 0x71, 0xe1, 0xd4,
    0xf5, 0x02, 0xab, 0xf4, 0x08, 0x92, 0x8b, 0x9d, 0x3f, 0x8e, 0x38, 0xa7, 0x6a, 0xfd, 0xd5, 0x88, 0x66, 0x81, 0xcf,
    0x23, 0x89, 0x12, 0xa9, 0x0c, 0x79, 0xb9, 0xe2, 0x80, 0xf8, 0x58, 0x6d, 0x62, 0x68, 0x09, 0x79, 0xed, 0xb7, 0x0d,
    0xf8, 0x4a, 0xe9, 0x21, 0x65, 0x29, 0xb3, 0x03, 0x4d, 0x5a, 0x44, 0x55, 0x45, 0x54, 0x4f, 0x53, 0x2d, 0x42, 0x4f,
    0x4f, 0x54, 0x58, 0x36, 0x34, 0x2d, 0x45, 0x46, 0x49, 0x2d, 0x45, 0x50, 0x4f, 0x43, 0x48, 0x2d, 0x34, 0x2d, 0x4b,
    0x45, 0x59, 0x32, 0x00, 0x13, 0x26, 0x39, 0x4c, 0x5f, 0x72, 0x85, 0x98, 0xab, 0xbe, 0xd1, 0xe4, 0xf7, 0x0a, 0x1d,
    0x30, 0x43, 0x56, 0x69, 0x7c, 0x8f, 0xa2, 0xb5, 0xc8, 0xdb, 0xee, 0x01, 0x14, 0x27, 0x3a, 0x4d,
};

void StoreLe64Host(u8* p, u64 v)
{
    for (u32 i = 0; i < 8; ++i)
        p[i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
}

void StoreLe32Host(u8* p, u32 v)
{
    for (u32 i = 0; i < 4; ++i)
        p[i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
}

std::string ReadEspString(const char* path)
{
    const auto it = g_esp.files.find(InMemEsp::Norm(path));
    if (it == g_esp.files.end())
        return {};
    return std::string(reinterpret_cast<const char*>(it->second.data()), it->second.size());
}

} // namespace

// ============================================================================
// Host shims for kernel logging + in-memory FAT32 ESP + installer bridge
// ============================================================================

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace duetos::fs::fat32
{

bool Fat32VolumeIsReadOnly(const Volume* v)
{
    return (v == nullptr) || v->read_only;
}

bool Fat32LookupPath(const Volume* v, const char* path, DirEntry* out)
{
    InMemEsp* esp = ResolveEsp(v);
    if (esp == nullptr || path == nullptr || out == nullptr)
        return false;
    const std::string norm = InMemEsp::Norm(path);
    *out = {};
    if (esp->dirs.find(norm) != esp->dirs.end())
    {
        const std::size_t n = (norm.size() < sizeof(out->name) - 1) ? norm.size() : sizeof(out->name) - 1;
        std::memcpy(out->name, norm.data(), n);
        out->name[n] = '\0';
        out->attributes = 0x10;
        out->size_bytes = 0;
        return true;
    }
    const auto it = esp->files.find(norm);
    if (it == esp->files.end())
        return false;
    const std::size_t n = (norm.size() < sizeof(out->name) - 1) ? norm.size() : sizeof(out->name) - 1;
    std::memcpy(out->name, norm.data(), n);
    out->name[n] = '\0';
    out->attributes = 0x20;
    out->size_bytes = static_cast<u32>(it->second.size());
    return true;
}

i64 Fat32ReadFile(const Volume* v, const DirEntry* e, void* out, u64 max)
{
    InMemEsp* esp = ResolveEsp(v);
    if (esp == nullptr || e == nullptr || out == nullptr)
        return -1;
    const auto it = esp->files.find(InMemEsp::Norm(e->name));
    if (it == esp->files.end())
        return -1;
    const u64 avail = static_cast<u64>(it->second.size());
    const u64 take = (avail < max) ? avail : max;
    if (take > 0)
        std::memcpy(out, it->second.data(), static_cast<std::size_t>(take));
    return static_cast<i64>(take);
}

bool Fat32MkdirAtPath(const Volume* v, const char* path)
{
    InMemEsp* esp = ResolveEsp(v);
    if (esp == nullptr || v->read_only || path == nullptr)
        return false;
    const std::string norm = InMemEsp::Norm(path);
    const std::string parent = InMemEsp::ParentOf(norm);
    if (esp->dirs.find(parent) == esp->dirs.end())
        return false;
    if (esp->dirs.find(norm) != esp->dirs.end() || esp->files.find(norm) != esp->files.end())
        return false;
    esp->dirs.insert(norm);
    ++esp->write_ops;
    return true;
}

bool Fat32Sync(const Volume* v)
{
    InMemEsp* esp = ResolveEsp(v);
    if (esp == nullptr)
        return false;
    ++esp->sync_ops;
    return !esp->fail_sync;
}

} // namespace duetos::fs::fat32

namespace duetos::fs::installer
{

namespace
{

bool EspStageWrite(void* ctx, const char* staging_path, const void* buf, u64 len)
{
    auto* esp = static_cast<InMemEsp*>(ctx);
    if (esp == nullptr || esp->vol.read_only)
        return false;
    const std::string stg = InMemEsp::Norm(staging_path);
    if (esp->dirs.find(InMemEsp::ParentOf(stg)) == esp->dirs.end())
        return false;
    // Strip ".tmp" to check targeted path fault-injection.
    if (!esp->fail_write_path.empty())
    {
        const std::string target_match = esp->fail_write_path + ".tmp";
        if (stg == target_match || stg == esp->fail_write_path)
            return false;
    }
    const auto* src = static_cast<const u8*>(buf);
    esp->files[stg].assign(src, src + static_cast<std::size_t>(len));
    ++esp->write_ops;
    return true;
}

bool EspStageVerify(void* ctx, const char* staging_path, const void* buf, u64 len)
{
    auto* esp = static_cast<InMemEsp*>(ctx);
    if (esp == nullptr || esp->fail_verify)
        return false;
    const auto it = esp->files.find(InMemEsp::Norm(staging_path));
    if (it == esp->files.end() || it->second.size() != static_cast<std::size_t>(len))
        return false;
    return std::memcmp(it->second.data(), buf, static_cast<std::size_t>(len)) == 0;
}

bool EspStageFlush(void* ctx)
{
    auto* esp = static_cast<InMemEsp*>(ctx);
    return esp != nullptr && fat32::Fat32Sync(&esp->vol);
}

bool EspStageSwap(void* ctx, const char* staging_path, const char* target_path)
{
    auto* esp = static_cast<InMemEsp*>(ctx);
    if (esp == nullptr || esp->vol.read_only)
        return false;
    const std::string stg = InMemEsp::Norm(staging_path);
    const std::string tgt = InMemEsp::Norm(target_path);
    const auto it = esp->files.find(stg);
    if (it == esp->files.end())
        return false;
    esp->files[tgt] = it->second;
    esp->files.erase(it);
    ++esp->write_ops;
    return true;
}

void EspStageRemove(void* ctx, const char* staging_path)
{
    auto* esp = static_cast<InMemEsp*>(ctx);
    if (esp != nullptr)
        esp->files.erase(InMemEsp::Norm(staging_path));
}

} // namespace

bool StageFileVerified(const fat32::Volume* vol, const char* path, const u8* bytes, u64 len)
{
    InMemEsp* esp = ResolveEsp(vol);
    if (esp == nullptr || path == nullptr || bytes == nullptr || len == 0)
        return false;
    const StageReplaceOps ops{&EspStageWrite, &EspStageVerify, &EspStageFlush, &EspStageSwap, &EspStageRemove};
    return StageFirstAtomicReplace(ops, esp, path, bytes, len) == StageReplaceResult::Ok;
}

bool PersistSlotStateWithRoot(const fat32::Volume* vol, const boot_slot::State& state,
                              const boot_slot::GrubRootConfig* root_cfg)
{
    namespace bs = duetos::fs::boot_slot;
    InMemEsp* esp = ResolveEsp(vol);
    if (esp == nullptr || esp->vol.read_only)
        return false;

    struct Ctx
    {
        const fat32::Volume* vol;
    } ctx{vol};
    auto save_fn = +[](void* c, const u8* buf, u64 len) -> bool
    {
        auto* x = static_cast<Ctx*>(c);
        return StageFileVerified(x->vol, bs::kSlotStateFilePath, buf, len);
    };
    if (!bs::SaveVia(save_fn, &ctx, state))
        return false;

    fat32::DirEntry grub_dir{};
    if (fat32::Fat32LookupPath(vol, "/boot/grub", &grub_dir))
    {
        bs::GrubRootConfig default_root{};
        default_root.esp_root_hint = "(hd0,gpt1)";
        default_root.system_root_hint = "(hd0,gpt2)";
        default_root.esp_fs_uuid = nullptr;
        default_root.system_fs_uuid = nullptr;
        default_root.use_search_fallback = true;
        const bs::GrubRootConfig* effective = (root_cfg != nullptr) ? root_cfg : &default_root;

        u8 cfg[bs::kGrubCfgWithRootCapacity];
        const u64 cfg_len = bs::GrubCfgGenerateWithRoot(state, effective, cfg, sizeof(cfg));
        if (cfg_len == 0 || !StageFileVerified(vol, bs::kGrubCfgPath, cfg, cfg_len))
            return false;
    }
    return fat32::Fat32Sync(vol);
}

bool PersistSlotState(const fat32::Volume* vol, const boot_slot::State& state)
{
    return PersistSlotStateWithRoot(vol, state, nullptr);
}

// The boot-time staging repair is exercised against the real FAT32 driver in
// test_system_reserved_w2r; this in-memory ESP never holds a half-promoted file.
bool RecoverBootSlotFiles(const fat32::Volume*)
{
    return true;
}

// The boot-attempt grub.cfg reconcile is exercised by
// test_w2k_boot_slot_accounting; here the record-changed persist is enough.
bool BootSlotGrubCfgCurrent(const fat32::Volume*, const boot_slot::State&)
{
    return true;
}

} // namespace duetos::fs::installer

namespace
{

// ============================================================================
// Tests
// ============================================================================

void TestBuiltInSelfTests()
{
    g_crypto_serial.clear();
    duetos::fs::boot_slot::SelfTest();
    duetos::fs::updater::UpdaterSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[updater-selftest] PASS") != std::string::npos);
}

void TestBundleVerifyAndRejectPaths()
{
    using namespace duetos::fs::updater;

    // 1. Valid bundles verify cleanly.
    DuetUpdateBundle parsed{};
    EXPECT_EQ(VerifyBundle(kBundleEpoch2KernelOnly, sizeof(kBundleEpoch2KernelOnly), kKey1Pub, 0, &parsed),
              UpdateStatus::Ok);
    EXPECT_EQ(parsed.header.target_epoch, 2ull);
    EXPECT_EQ(parsed.header.flags, kHasKernel);
    EXPECT_EQ(parsed.kernel_size, 103ull);
    EXPECT_EQ(parsed.efi_size, 0ull);
    EXPECT_TRUE(parsed.kernel_bytes != nullptr);
    EXPECT_TRUE(parsed.efi_bytes == nullptr);

    EXPECT_EQ(VerifyBundle(kBundleEpoch3KernelEfi, sizeof(kBundleEpoch3KernelEfi), kKey1Pub, 2, &parsed),
              UpdateStatus::Ok);
    EXPECT_EQ(parsed.header.target_epoch, 3ull);
    EXPECT_EQ(parsed.header.flags, kHasKernel | kHasEfi);
    EXPECT_EQ(parsed.kernel_size, 135ull);
    EXPECT_EQ(parsed.efi_size, 76ull);

    // 2. Trusted key table lookup (multi-key + key rotation + revocation).
    TrustedKey table[2]{};
    std::memcpy(table[0].key_id, "DUETK001", 8);
    std::memcpy(table[0].pubkey, kKey1Pub, 32);
    table[0].active = true;
    std::memcpy(table[1].key_id, "DUETK002", 8);
    std::memcpy(table[1].pubkey, kKey2Pub, 32);
    table[1].active = true;

    EXPECT_EQ(
        VerifyBundleWithKeyTable(kBundleEpoch4EfiOnlyKey2, sizeof(kBundleEpoch4EfiOnlyKey2), table, 2, 3, &parsed),
        UpdateStatus::Ok);
    EXPECT_EQ(parsed.header.target_epoch, 4ull);
    EXPECT_EQ(parsed.header.flags, kHasEfi);
    EXPECT_EQ(parsed.efi_size, 65ull);
    EXPECT_TRUE(parsed.kernel_bytes == nullptr);

    // Revoking key 2 rejects epoch 4 bundle fail-closed.
    table[1].active = false;
    EXPECT_EQ(
        VerifyBundleWithKeyTable(kBundleEpoch4EfiOnlyKey2, sizeof(kBundleEpoch4EfiOnlyKey2), table, 2, 3, nullptr),
        UpdateStatus::UntrustedKey);

    // 3. Structural / bounds / overflow rejections.
    EXPECT_EQ(VerifyBundle(nullptr, sizeof(kBundleEpoch2KernelOnly), kKey1Pub, 0, nullptr), UpdateStatus::InvalidArgs);
    EXPECT_EQ(VerifyBundle(kBundleEpoch2KernelOnly, sizeof(kBundleEpoch2KernelOnly), nullptr, 0, nullptr),
              UpdateStatus::InvalidArgs);
    EXPECT_EQ(VerifyBundle(kBundleEpoch2KernelOnly, kBundleHeaderSize - 1, kKey1Pub, 0, nullptr),
              UpdateStatus::TooSmall);
    EXPECT_EQ(VerifyBundle(kBundleEpoch2KernelOnly, kMaxBundleSize + 1, kKey1Pub, 0, nullptr), UpdateStatus::TooLarge);

    std::vector<u8> mut(kBundleEpoch3KernelEfi, kBundleEpoch3KernelEfi + sizeof(kBundleEpoch3KernelEfi));

    // Bad magic.
    mut[0] = 'X';
    EXPECT_EQ(VerifyBundle(mut.data(), mut.size(), kKey1Pub, 0, nullptr), UpdateStatus::BadMagic);
    mut[0] = 'D';

    // Unsupported version.
    StoreLe32Host(mut.data() + 4, 2);
    EXPECT_EQ(VerifyBundle(mut.data(), mut.size(), kKey1Pub, 0, nullptr), UpdateStatus::UnsupportedVersion);
    StoreLe32Host(mut.data() + 4, 1);

    // Reserved non-zero.
    StoreLe32Host(mut.data() + 20, 1);
    EXPECT_EQ(VerifyBundle(mut.data(), mut.size(), kKey1Pub, 0, nullptr), UpdateStatus::InvalidFlags);
    StoreLe32Host(mut.data() + 20, 0);

    // Unknown flag bit & empty flags.
    StoreLe32Host(mut.data() + 16, 0x80u);
    EXPECT_EQ(VerifyBundle(mut.data(), mut.size(), kKey1Pub, 0, nullptr), UpdateStatus::InvalidFlags);
    StoreLe32Host(mut.data() + 16, 0u);
    EXPECT_EQ(VerifyBundle(mut.data(), mut.size(), kKey1Pub, 0, nullptr), UpdateStatus::InvalidFlags);
    StoreLe32Host(mut.data() + 16, kHasKernel | kHasEfi);

    // Integer overflow in kernel_offset + kernel_size.
    StoreLe64Host(mut.data() + 24, 0xFFFFFFFFFFFFFFF8ull);
    StoreLe64Host(mut.data() + 32, 32ull);
    EXPECT_EQ(VerifyBundle(mut.data(), mut.size(), kKey1Pub, 0, nullptr), UpdateStatus::InvalidBounds);

    // Restore valid bundle, test overlapping sections.
    mut.assign(kBundleEpoch3KernelEfi, kBundleEpoch3KernelEfi + sizeof(kBundleEpoch3KernelEfi));
    StoreLe64Host(mut.data() + 40, kBundleHeaderSize + 10);
    EXPECT_EQ(VerifyBundle(mut.data(), mut.size(), kKey1Pub, 0, nullptr), UpdateStatus::OverlappingSections);

    // Unauthenticated trailing byte rejected.
    mut.assign(kBundleEpoch3KernelEfi, kBundleEpoch3KernelEfi + sizeof(kBundleEpoch3KernelEfi));
    mut.push_back(0x00);
    EXPECT_EQ(VerifyBundle(mut.data(), mut.size(), kKey1Pub, 0, nullptr), UpdateStatus::InvalidBounds);

    // 4. Cryptographic rejections: payload tamper, signature tamper, wrong key, S+L malleability.
    mut.assign(kBundleEpoch3KernelEfi, kBundleEpoch3KernelEfi + sizeof(kBundleEpoch3KernelEfi));
    mut[kBundleHeaderSize + 20] ^= 0x04u;
    EXPECT_EQ(VerifyBundle(mut.data(), mut.size(), kKey1Pub, 0, nullptr), UpdateStatus::BadPayloadHash);

    mut.assign(kBundleEpoch3KernelEfi, kBundleEpoch3KernelEfi + sizeof(kBundleEpoch3KernelEfi));
    mut[mut.size() - 1] ^= 0x01u; // flip last byte of EFI payload
    EXPECT_EQ(VerifyBundle(mut.data(), mut.size(), kKey1Pub, 0, nullptr), UpdateStatus::BadPayloadHash);

    mut.assign(kBundleEpoch3KernelEfi, kBundleEpoch3KernelEfi + sizeof(kBundleEpoch3KernelEfi));
    StoreLe64Host(mut.data() + 8, 99ull); // tamper epoch without re-signing
    EXPECT_EQ(VerifyBundle(mut.data(), mut.size(), kKey1Pub, 0, nullptr), UpdateStatus::BadSignature);

    EXPECT_EQ(VerifyBundle(kBundleEpoch3KernelEfi, sizeof(kBundleEpoch3KernelEfi), kKey2Pub, 0, nullptr),
              UpdateStatus::BadSignature);

    // Malleable signature S' = S + L MUST be rejected by strict RFC 8032 Ed25519.
    mut.assign(kBundleEpoch2KernelOnly, kBundleEpoch2KernelOnly + sizeof(kBundleEpoch2KernelOnly));
    u32 carry = 0;
    for (u32 i = 0; i < 32; ++i)
    {
        const u32 sum = static_cast<u32>(mut[96 + 32 + i]) + static_cast<u32>(kOrderLBytes[i]) + carry;
        mut[96 + 32 + i] = static_cast<u8>(sum & 0xFFu);
        carry = sum >> 8;
    }
    EXPECT_EQ(VerifyBundle(mut.data(), mut.size(), kKey1Pub, 0, nullptr), UpdateStatus::BadSignature);

    // 5. Anti-rollback rejections (replay & downgrade).
    EXPECT_EQ(VerifyBundle(kBundleEpoch2KernelOnly, sizeof(kBundleEpoch2KernelOnly), kKey1Pub, 2, nullptr),
              UpdateStatus::RollbackRejected);
    EXPECT_EQ(VerifyBundle(kBundleEpoch2KernelOnly, sizeof(kBundleEpoch2KernelOnly), kKey1Pub, 10, nullptr),
              UpdateStatus::RollbackRejected);
}

void SeedInitialEsp(u64 initial_epoch)
{
    namespace bs = duetos::fs::boot_slot;
    g_esp.Reset(false);
    EXPECT_TRUE(duetos::fs::fat32::Fat32MkdirAtPath(&g_esp.vol, "/EFI"));
    EXPECT_TRUE(duetos::fs::fat32::Fat32MkdirAtPath(&g_esp.vol, "/EFI/BOOT"));
    EXPECT_TRUE(duetos::fs::fat32::Fat32MkdirAtPath(&g_esp.vol, "/boot"));
    EXPECT_TRUE(duetos::fs::fat32::Fat32MkdirAtPath(&g_esp.vol, "/boot/grub"));

    const char init_kern_a[] = "INITIAL-KERNEL-SLOT-A-V1";
    EXPECT_TRUE(duetos::fs::installer::StageFileVerified(&g_esp.vol, bs::SlotKernelPath(bs::Slot::kA),
                                                         reinterpret_cast<const u8*>(init_kern_a),
                                                         sizeof(init_kern_a) - 1));
    const char init_efi[] = "INITIAL-BOOTX64-EFI-V1";
    EXPECT_TRUE(duetos::fs::installer::StageFileVerified(&g_esp.vol, duetos::fs::updater::kEspEfiPath,
                                                         reinterpret_cast<const u8*>(init_efi), sizeof(init_efi) - 1));

    bs::State st = bs::Default();
    st.installed_epoch = initial_epoch;
    EXPECT_TRUE(duetos::fs::installer::PersistSlotState(&g_esp.vol, st));
    bs::SetCurrentState(st);
}

void TestAbApplyCommitRollbackAndZeroWriteFailClosed()
{
    namespace bs = duetos::fs::boot_slot;
    using namespace duetos::fs::updater;

    SeedInitialEsp(/*initial_epoch=*/1);

    // 1. Rejected bundle MUST NOT touch the ESP (zero disk writes).
    {
        std::vector<u8> bad(kBundleEpoch2KernelOnly, kBundleEpoch2KernelOnly + sizeof(kBundleEpoch2KernelOnly));
        bad[kBundleHeaderSize + 1] ^= 0xFFu;
        const u32 writes_before = g_esp.write_ops;
        UpdateApplyResult res{};
        EXPECT_EQ(UpdaterApplyBundle(&g_esp.vol, bad.data(), bad.size(), kKey1Pub, 0, &res),
                  UpdateStatus::BadPayloadHash);
        EXPECT_EQ(g_esp.write_ops, writes_before);
        EXPECT_TRUE(g_esp.files.find("/boot/duetos-kernel-b.elf") == g_esp.files.end());
    }

    // Wrong key also performs zero writes.
    {
        const u32 writes_before = g_esp.write_ops;
        EXPECT_EQ(UpdaterApplyBundle(&g_esp.vol, kBundleEpoch2KernelOnly, sizeof(kBundleEpoch2KernelOnly), kKey2Pub, 0,
                                     nullptr),
                  UpdateStatus::BadSignature);
        EXPECT_EQ(g_esp.write_ops, writes_before);
    }

    // Caller min_epoch=2 rejects epoch 2 with zero writes.
    {
        const u32 writes_before = g_esp.write_ops;
        EXPECT_EQ(UpdaterApplyBundle(&g_esp.vol, kBundleEpoch2KernelOnly, sizeof(kBundleEpoch2KernelOnly), kKey1Pub, 2,
                                     nullptr),
                  UpdateStatus::RollbackRejected);
        EXPECT_EQ(g_esp.write_ops, writes_before);
    }

    // Read-only ESP fails closed with zero writes.
    {
        g_esp.vol.read_only = true;
        const u32 writes_before = g_esp.write_ops;
        EXPECT_EQ(UpdaterApplyBundle(&g_esp.vol, kBundleEpoch2KernelOnly, sizeof(kBundleEpoch2KernelOnly), kKey1Pub, 0,
                                     nullptr),
                  UpdateStatus::EspReadOnly);
        EXPECT_EQ(g_esp.write_ops, writes_before);
        g_esp.vol.read_only = false;
    }

    // 2. Staging failure leaves slot state + grub.cfg untouched.
    {
        const std::string prev_slot_cfg = ReadEspString(bs::kSlotStateFilePath);
        const std::string prev_grub_cfg = ReadEspString(bs::kGrubCfgPath);
        g_esp.fail_write_path = "/boot/duetos-kernel-b.elf";
        EXPECT_EQ(UpdaterApplyBundle(&g_esp.vol, kBundleEpoch2KernelOnly, sizeof(kBundleEpoch2KernelOnly), kKey1Pub, 0,
                                     nullptr),
                  UpdateStatus::StageKernelFailed);
        g_esp.fail_write_path.clear();
        const std::string after_slot_cfg = ReadEspString(bs::kSlotStateFilePath);
        const std::string after_grub_cfg = ReadEspString(bs::kGrubCfgPath);
        EXPECT_STREQ(after_slot_cfg.c_str(), prev_slot_cfg.c_str());
        EXPECT_STREQ(after_grub_cfg.c_str(), prev_grub_cfg.c_str());
    }

    // 3. Apply valid Epoch 2 (kernel-only) -> stages slot B, keeps slot A intact,
    //    sets pending=b + pending_epoch=2, grub.cfg default=1.
    {
        UpdateApplyResult res{};
        EXPECT_EQ(
            UpdaterApplyBundle(&g_esp.vol, kBundleEpoch2KernelOnly, sizeof(kBundleEpoch2KernelOnly), kKey1Pub, 0, &res),
            UpdateStatus::Ok);
        EXPECT_EQ(res.previous_active, bs::Slot::kA);
        EXPECT_EQ(res.target_slot, bs::Slot::kB);
        EXPECT_EQ(res.previous_epoch, 1ull);
        EXPECT_EQ(res.applied_epoch, 2ull);
        EXPECT_EQ(res.kernel_bytes_written, 103ull);
        EXPECT_FALSE(res.efi_updated);

        // Verify staged slot B bytes exactly match bundle payload; slot A untouched.
        const auto it_b = g_esp.files.find("/boot/duetos-kernel-b.elf");
        EXPECT_TRUE(it_b != g_esp.files.end());
        EXPECT_EQ(it_b->second.size(), 103u);
        EXPECT_EQ(std::memcmp(it_b->second.data(), kBundleEpoch2KernelOnly + kBundleHeaderSize, 103), 0);
        const std::string slot_a_str = ReadEspString("/boot/duetos-kernel-a.elf");
        const std::string efi_str = ReadEspString(kEspEfiPath);
        EXPECT_STREQ(slot_a_str.c_str(), "INITIAL-KERNEL-SLOT-A-V1");
        EXPECT_STREQ(efi_str.c_str(), "INITIAL-BOOTX64-EFI-V1");
        // No leftover staging .tmp files.
        EXPECT_TRUE(g_esp.files.find("/boot/duetos-kernel-b.elf.tmp") == g_esp.files.end());
        EXPECT_TRUE(g_esp.files.find("/boot/duetos-slot.cfg.tmp") == g_esp.files.end());

        // On-disk state + grub.cfg reflect pending=b.
        bs::State disk{};
        EXPECT_TRUE(UpdaterLoadEspState(&g_esp.vol, &disk));
        EXPECT_EQ(disk.active, bs::Slot::kA);
        EXPECT_EQ(disk.pending, bs::Slot::kB);
        EXPECT_EQ(disk.last_healthy, bs::Slot::kA);
        EXPECT_EQ(disk.tries_remaining, 3u);
        EXPECT_EQ(disk.installed_epoch, 1ull);
        EXPECT_EQ(disk.pending_epoch, 2ull);

        const std::string grub = ReadEspString(bs::kGrubCfgPath);
        EXPECT_TRUE(grub.find("set default=1") != std::string::npos);
        EXPECT_TRUE(grub.find("set fallback=\"0 2\"") != std::string::npos);
        EXPECT_TRUE(grub.find("search --no-floppy --file --set=root") != std::string::npos);
    }

    // 4. Confirm healthy -> promotes B to active + advances installed_epoch=2.
    {
        bs::State confirmed{};
        EXPECT_EQ(UpdaterConfirmHealthy(&g_esp.vol, bs::Slot::kB, &confirmed), UpdateStatus::Ok);
        EXPECT_EQ(confirmed.active, bs::Slot::kB);
        EXPECT_EQ(confirmed.pending, bs::Slot::kInvalid);
        EXPECT_EQ(confirmed.last_healthy, bs::Slot::kB);
        EXPECT_EQ(confirmed.tries_remaining, 3u);
        EXPECT_EQ(confirmed.installed_epoch, 2ull);
        EXPECT_EQ(confirmed.pending_epoch, 0ull);

        // Replaying Epoch 2 now rejected by persisted on-disk epoch floor!
        const u32 writes_before = g_esp.write_ops;
        EXPECT_EQ(UpdaterApplyBundle(&g_esp.vol, kBundleEpoch2KernelOnly, sizeof(kBundleEpoch2KernelOnly), kKey1Pub, 0,
                                     nullptr),
                  UpdateStatus::RollbackRejected);
        EXPECT_EQ(g_esp.write_ops, writes_before);
    }

    // 5. Apply Epoch 3 (kernel + EFI) while active=B -> stages inactive slot A + BOOTX64.EFI.
    {
        UpdateApplyResult res{};
        EXPECT_EQ(
            UpdaterApplyBundle(&g_esp.vol, kBundleEpoch3KernelEfi, sizeof(kBundleEpoch3KernelEfi), kKey1Pub, 0, &res),
            UpdateStatus::Ok);
        EXPECT_EQ(res.previous_active, bs::Slot::kB);
        EXPECT_EQ(res.target_slot, bs::Slot::kA);
        EXPECT_EQ(res.applied_epoch, 3ull);
        EXPECT_EQ(res.kernel_bytes_written, 135ull);
        EXPECT_EQ(res.efi_bytes_written, 76ull);
        EXPECT_TRUE(res.efi_updated);

        const auto it_a = g_esp.files.find("/boot/duetos-kernel-a.elf");
        const auto it_efi = g_esp.files.find(kEspEfiPath);
        EXPECT_TRUE(it_a != g_esp.files.end());
        EXPECT_TRUE(it_efi != g_esp.files.end());
        EXPECT_EQ(it_a->second.size(), 135u);
        EXPECT_EQ(std::memcmp(it_a->second.data(), kBundleEpoch3KernelEfi + kBundleHeaderSize, 135), 0);
        EXPECT_EQ(it_efi->second.size(), 76u);
        EXPECT_EQ(std::memcmp(it_efi->second.data(), kBundleEpoch3KernelEfi + kBundleHeaderSize + 135, 76), 0);

        const std::string grub = ReadEspString(bs::kGrubCfgPath);
        EXPECT_TRUE(grub.find("set default=0") != std::string::npos);
        EXPECT_TRUE(grub.find("set fallback=\"1 2\"") != std::string::npos);
    }

    // 6. Tries-remaining exhaustion auto-rollback through the boot-path
    //    accounting: pending A never comes up, every boot runs B
    //    (3 -> 2 -> 1 -> Rollback to B).
    {
        bs::State st{};
        EXPECT_EQ(UpdaterBeginBootAttempt(&g_esp.vol, bs::Slot::kB, &st), UpdateStatus::Ok);
        EXPECT_EQ(st.pending, bs::Slot::kA);
        EXPECT_EQ(st.tries_remaining, 2u);

        EXPECT_EQ(UpdaterBeginBootAttempt(&g_esp.vol, bs::Slot::kB, &st), UpdateStatus::Ok);
        EXPECT_EQ(st.pending, bs::Slot::kA);
        EXPECT_EQ(st.tries_remaining, 1u);

        EXPECT_EQ(UpdaterBeginBootAttempt(&g_esp.vol, bs::Slot::kB, &st), UpdateStatus::Ok);
        EXPECT_EQ(st.active, bs::Slot::kB);
        EXPECT_EQ(st.pending, bs::Slot::kInvalid);
        EXPECT_EQ(st.last_healthy, bs::Slot::kB);
        EXPECT_EQ(st.tries_remaining, 3u);
        EXPECT_EQ(st.installed_epoch, 2ull);
        EXPECT_EQ(st.pending_epoch, 0ull);
        EXPECT_TRUE(ReadEspString(bs::kGrubCfgPath).find("set default=1") != std::string::npos);
    }

    // 7. Explicit UpdaterRollback after re-staging Epoch 3.
    {
        EXPECT_EQ(UpdaterApplyBundle(&g_esp.vol, kBundleEpoch3KernelEfi, sizeof(kBundleEpoch3KernelEfi), kKey1Pub, 0,
                                     nullptr),
                  UpdateStatus::Ok);
        bs::State st{};
        EXPECT_EQ(UpdaterRollback(&g_esp.vol, &st), UpdateStatus::Ok);
        EXPECT_EQ(st.active, bs::Slot::kB);
        EXPECT_EQ(st.pending, bs::Slot::kInvalid);
        EXPECT_EQ(st.installed_epoch, 2ull);
    }

    // 8. Re-stage Epoch 3 and commit it from the booted slot A (UpdaterConfirmHealthy),
    //    then apply Epoch 4 EFI-only signed by Key 2 via UpdaterApplyBundleWithKeyTable.
    {
        EXPECT_EQ(UpdaterApplyBundle(&g_esp.vol, kBundleEpoch3KernelEfi, sizeof(kBundleEpoch3KernelEfi), kKey1Pub, 0,
                                     nullptr),
                  UpdateStatus::Ok);
        bs::State st{};
        EXPECT_EQ(UpdaterConfirmHealthy(&g_esp.vol, bs::Slot::kA, &st), UpdateStatus::Ok);
        EXPECT_EQ(st.active, bs::Slot::kA);
        EXPECT_EQ(st.pending, bs::Slot::kInvalid);
        EXPECT_EQ(st.installed_epoch, 3ull);

        TrustedKey keys[2]{};
        std::memcpy(keys[0].key_id, "DUETK001", 8);
        std::memcpy(keys[0].pubkey, kKey1Pub, 32);
        keys[0].active = true;
        std::memcpy(keys[1].key_id, "DUETK002", 8);
        std::memcpy(keys[1].pubkey, kKey2Pub, 32);
        keys[1].active = true;

        UpdateApplyResult res{};
        EXPECT_EQ(UpdaterApplyBundleWithKeyTable(&g_esp.vol, kBundleEpoch4EfiOnlyKey2, sizeof(kBundleEpoch4EfiOnlyKey2),
                                                 keys, 2, 0, &res),
                  UpdateStatus::Ok);
        EXPECT_EQ(res.target_slot, bs::Slot::kA); // EFI-only keeps active slot A
        EXPECT_EQ(res.applied_epoch, 4ull);
        EXPECT_EQ(res.kernel_bytes_written, 0ull);
        EXPECT_EQ(res.efi_bytes_written, 65ull);
        EXPECT_TRUE(res.efi_updated);
        EXPECT_EQ(res.resulting_state.active, bs::Slot::kA);
        EXPECT_EQ(res.resulting_state.pending, bs::Slot::kInvalid);
        EXPECT_EQ(res.resulting_state.installed_epoch, 4ull);

        const auto it_efi = g_esp.files.find(kEspEfiPath);
        EXPECT_TRUE(it_efi != g_esp.files.end());
        EXPECT_EQ(it_efi->second.size(), 65u);
        EXPECT_EQ(std::memcmp(it_efi->second.data(), kBundleEpoch4EfiOnlyKey2 + kBundleHeaderSize, 65), 0);
    }
}

void TestGrubCfgRootAndUuidFallback()
{
    namespace bs = duetos::fs::boot_slot;

    // 1. Legacy GrubCfgGenerate stays 100% compatible within kGrubCfgCapacity.
    u8 legacy_buf[bs::kGrubCfgCapacity];
    const bs::State def = bs::Default();
    const u64 legacy_n = bs::GrubCfgGenerate(def, legacy_buf, sizeof(legacy_buf));
    EXPECT_TRUE(legacy_n > 0 && legacy_n < sizeof(legacy_buf));
    const std::string legacy_str(reinterpret_cast<const char*>(legacy_buf), static_cast<std::size_t>(legacy_n));
    EXPECT_TRUE(legacy_str.find("set root=(hd0,gpt1)") != std::string::npos);
    EXPECT_TRUE(legacy_str.find("set root=(hd0,gpt2)") != std::string::npos);
    EXPECT_TRUE(legacy_str.find("search --no-floppy") == std::string::npos);

    // 2. GrubCfgGenerateWithRoot with explicit UUIDs and custom disk hints.
    u8 root_buf[bs::kGrubCfgWithRootCapacity];
    bs::GrubRootConfig cfg{};
    cfg.esp_root_hint = "(hd2,gpt1)";
    cfg.system_root_hint = "(hd2,gpt2)";
    cfg.esp_fs_uuid = "CAFE-BABE";
    cfg.system_fs_uuid = "1122-3344";
    cfg.use_search_fallback = true;
    const u64 rn = bs::GrubCfgGenerateWithRoot(bs::BeginInstall(def, bs::Slot::kB), &cfg, root_buf, sizeof(root_buf));
    EXPECT_TRUE(rn > 0 && rn < sizeof(root_buf));
    const std::string root_str(reinterpret_cast<const char*>(root_buf), static_cast<std::size_t>(rn));
    EXPECT_TRUE(root_str.find("set default=1") != std::string::npos);
    EXPECT_TRUE(root_str.find("set fallback=\"0 2\"") != std::string::npos);
    EXPECT_TRUE(root_str.find("set root=(hd2,gpt1)") != std::string::npos);
    EXPECT_TRUE(root_str.find("search --no-floppy --fs-uuid --set=root --hint-bios=(hd2,gpt1) --hint-efi=(hd2,gpt1) "
                              "CAFE-BABE") != std::string::npos);
    EXPECT_TRUE(root_str.find("search --no-floppy --fs-uuid --set=root --hint-bios=(hd2,gpt2) --hint-efi=(hd2,gpt2) "
                              "1122-3344") != std::string::npos);

    // 3. Injection rejection in hints and UUIDs.
    bs::GrubRootConfig bad_hint{};
    bad_hint.esp_root_hint = "(hd0,gpt1)\nmultiboot2 /evil";
    EXPECT_EQ(bs::GrubCfgGenerateWithRoot(def, &bad_hint, root_buf, sizeof(root_buf)), 0ull);

    bs::GrubRootConfig bad_uuid{};
    bad_uuid.esp_fs_uuid = "CAFE-BABE;halt";
    EXPECT_EQ(bs::GrubCfgGenerateWithRoot(def, &bad_uuid, root_buf, sizeof(root_buf)), 0ull);
}

} // namespace

// B41: `update commit` promotes only the slot this kernel booted. Staged B
// while running A must not promote B (it never booted) nor advance the
// anti-rollback epoch, and must not write the ESP.
void TestCommitRefusesUnbootedPendingSlot()
{
    namespace bs = duetos::fs::boot_slot;
    using namespace duetos::fs::updater;

    SeedInitialEsp(/*initial_epoch=*/1);
    EXPECT_EQ(
        UpdaterApplyBundle(&g_esp.vol, kBundleEpoch2KernelOnly, sizeof(kBundleEpoch2KernelOnly), kKey1Pub, 0, nullptr),
        UpdateStatus::Ok);
    const std::string record_before = ReadEspString(bs::kSlotStateFilePath);
    const std::string grub_before = ReadEspString(bs::kGrubCfgPath);

    // Running A (the old slot) with B pending: refused, nothing written.
    {
        const u32 writes_before = g_esp.write_ops;
        bs::State st{};
        EXPECT_EQ(UpdaterConfirmHealthy(&g_esp.vol, bs::Slot::kA, &st), UpdateStatus::PendingNotRunning);
        EXPECT_EQ(g_esp.write_ops, writes_before);
        EXPECT_TRUE(ReadEspString(bs::kSlotStateFilePath) == record_before);
        EXPECT_TRUE(ReadEspString(bs::kGrubCfgPath) == grub_before);
        bs::State disk{};
        EXPECT_TRUE(UpdaterLoadEspState(&g_esp.vol, &disk));
        EXPECT_EQ(disk.active, bs::Slot::kA);
        EXPECT_EQ(disk.pending, bs::Slot::kB);
        EXPECT_EQ(disk.installed_epoch, 1ull);
        EXPECT_EQ(disk.pending_epoch, 2ull);
    }

    // No `slot=` on the cmdline: the running slot is unknown, refused.
    {
        const u32 writes_before = g_esp.write_ops;
        EXPECT_EQ(UpdaterConfirmHealthy(&g_esp.vol, bs::Slot::kInvalid, nullptr), UpdateStatus::RunningSlotUnknown);
        EXPECT_EQ(g_esp.write_ops, writes_before);
        EXPECT_TRUE(ReadEspString(bs::kSlotStateFilePath) == record_before);
    }

    // Booted from B (the pending slot): the commit promotes it.
    {
        bs::State st{};
        EXPECT_EQ(UpdaterConfirmHealthy(&g_esp.vol, bs::Slot::kB, &st), UpdateStatus::Ok);
        EXPECT_EQ(st.active, bs::Slot::kB);
        EXPECT_EQ(st.pending, bs::Slot::kInvalid);
        EXPECT_EQ(st.installed_epoch, 2ull);
    }

    // No pending install: a commit from the active slot refreshes it; from
    // the other slot (not named by the record) it is unknown and refused.
    {
        bs::State st{};
        EXPECT_EQ(UpdaterConfirmHealthy(&g_esp.vol, bs::Slot::kB, &st), UpdateStatus::Ok);
        EXPECT_EQ(st.active, bs::Slot::kB);
        EXPECT_EQ(st.last_healthy, bs::Slot::kB);
        const u32 writes_before = g_esp.write_ops;
        EXPECT_EQ(UpdaterConfirmHealthy(&g_esp.vol, bs::Slot::kA, nullptr), UpdateStatus::RunningSlotUnknown);
        EXPECT_EQ(g_esp.write_ops, writes_before);
    }
    EXPECT_STREQ(UpdateStatusName(UpdateStatus::PendingNotRunning), "PendingNotRunning");

    // The boot-path latch keeps only a real slot.
    bs::SetBootRunningSlot(bs::Slot::kB);
    EXPECT_EQ(bs::BootRunningSlot(), bs::Slot::kB);
    bs::SetBootRunningSlot(static_cast<bs::Slot>(7));
    EXPECT_EQ(bs::BootRunningSlot(), bs::Slot::kInvalid);

    // A superseding epoch-less install never inherits the old pending epoch.
    const bs::State staged = bs::BeginInstallWithEpoch(bs::Default(), bs::Slot::kB, 9);
    EXPECT_EQ(bs::BeginInstall(staged, bs::Slot::kB).pending_epoch, 0ull);
}

// A slot record that existed but no longer loads is never rebuilt from
// Default(): doing so resets installed_epoch (the anti-rollback floor), so an
// epoch-1 bundle would be accepted again. Apply refuses with InvalidSlotState,
// stages nothing and leaves the in-RAM floor alone; a damaged record is left
// as it is for the operator.
void TestLostRecordRefusesApply()
{
    namespace bs = duetos::fs::boot_slot;
    using namespace duetos::fs::updater;

    for (int damaged = 0; damaged < 2; ++damaged)
    {
        SeedInitialEsp(/*initial_epoch=*/5);
        const std::string junk = "\x01\x02 not a slot record";
        if (damaged != 0)
        {
            bs::State probe{};
            EXPECT_FALSE(bs::Parse(reinterpret_cast<const u8*>(junk.data()), junk.size(), &probe));
            g_esp.files[bs::kSlotStateFilePath].assign(junk.begin(), junk.end());
        }
        else
        {
            g_esp.files.erase(bs::kSlotStateFilePath); // kernel A still on the ESP
        }
        const u32 writes_before = g_esp.write_ops;
        UpdateApplyResult res{};
        EXPECT_EQ(
            UpdaterApplyBundle(&g_esp.vol, kBundleEpoch2KernelOnly, sizeof(kBundleEpoch2KernelOnly), kKey1Pub, 0, &res),
            UpdateStatus::InvalidSlotState);
        EXPECT_EQ(res.status, UpdateStatus::InvalidSlotState);
        EXPECT_EQ(g_esp.write_ops, writes_before);
        EXPECT_TRUE(g_esp.files.find("/boot/duetos-kernel-b.elf") == g_esp.files.end());
        EXPECT_TRUE(g_esp.files.find("/boot/duetos-kernel-b.elf.tmp") == g_esp.files.end());
        EXPECT_EQ(bs::CurrentState().installed_epoch, 5ull);
        EXPECT_EQ(UpdaterBeginBootAttempt(&g_esp.vol, bs::Slot::kA, nullptr), UpdateStatus::InvalidSlotState);
        EXPECT_EQ(g_esp.write_ops, writes_before);
        EXPECT_EQ(bs::CurrentState().installed_epoch, 5ull);
        if (damaged != 0)
            EXPECT_TRUE(ReadEspString(bs::kSlotStateFilePath) == junk);
        else
            EXPECT_TRUE(g_esp.files.find(bs::kSlotStateFilePath) == g_esp.files.end());
    }
}

// ---------------------------------------------------------------------------
// L19 C4/C5: compiled-in release keys + `update apply` release policy.
// The test table (l19_release_keys/release_keys_generated.inc) holds an RFC 8032
// TEST 1 row (must be dropped), the DEV key for SystemUpdate and the DEV key
// for Package; the fixtures are signed by the DEV key (and one by TEST 1).
// ---------------------------------------------------------------------------
void TestReleaseKeyTable()
{
    namespace sec = duetos::security;
    const u8 test1[32] = {0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe,
                          0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6,
                          0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};
    const u8 test3[32] = {0xfc, 0x51, 0xcd, 0x8e, 0x62, 0x18, 0xa1, 0xa3, 0x8d, 0xa4, 0x7e,
                          0xd0, 0x02, 0x30, 0xf0, 0x58, 0x08, 0x16, 0xed, 0x13, 0xba, 0x33,
                          0x03, 0xac, 0x5d, 0xeb, 0x91, 0x15, 0x48, 0x90, 0x80, 0x25};
    EXPECT_TRUE(sec::IsPublicTestKey(test1));
    EXPECT_TRUE(sec::IsPublicTestKey(test3));
    EXPECT_TRUE(sec::IsPublicTestKey(nullptr));
    u8 mutated[32];
    std::memcpy(mutated, test1, 32);
    mutated[31] ^= 1u;
    EXPECT_FALSE(sec::IsPublicTestKey(mutated));

    sec::ReleaseKey keys[8] = {};
    // The RFC 8032 row is dropped; only the DEV key survives per domain.
    EXPECT_EQ(sec::CopyReleaseKeys(sec::TrustDomain::SystemUpdate, keys, 8), 1u);
    EXPECT_EQ(keys[0].key_id[0], static_cast<u8>(0x44));
    EXPECT_EQ(keys[0].key_id[7], static_cast<u8>(0x31));
    EXPECT_FALSE(sec::IsPublicTestKey(keys[0].pubkey));
    EXPECT_EQ(sec::CopyReleaseKeys(sec::TrustDomain::Package, keys, 8), 1u);
    EXPECT_EQ(keys[0].key_id[5], static_cast<u8>(0x4b)); // DEV-PKG1, not the update id
    EXPECT_EQ(sec::CopyReleaseKeys(sec::TrustDomain::None, keys, 8), 0u);
    EXPECT_EQ(sec::CopyReleaseKeys(sec::TrustDomain::SystemUpdate, keys, 0), 0u);
    EXPECT_EQ(sec::CopyReleaseKeys(sec::TrustDomain::SystemUpdate, nullptr, 8), 0u);
    // Update-domain count seen by the updater excludes the Package key.
    EXPECT_EQ(duetos::fs::updater::UpdaterReleaseKeyCount(), 1u);
}

void TestUpdateApplyReleasePolicy()
{
    namespace bs = duetos::fs::boot_slot;
    using namespace duetos::fs::updater;
    const std::vector<u8> e5(kDevEpoch5, kDevEpoch5 + sizeof(kDevEpoch5));
    const std::vector<u8> e3(kDevEpoch3, kDevEpoch3 + sizeof(kDevEpoch3));
    const std::vector<u8> e6(kDevEpoch6, kDevEpoch6 + sizeof(kDevEpoch6));
    const std::vector<u8> t1(kTest1Epoch9, kTest1Epoch9 + sizeof(kTest1Epoch9));

    // No usable key (empty table, or only an RFC 8032 key) -> NoReleaseKey, zero writes.
    {
        SeedInitialEsp(/*initial_epoch=*/1);
        TrustedKey rfc{};
        const u8 id[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        std::memcpy(rfc.key_id, id, 8);
        const u8 t1pub[32] = {0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe,
                              0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6,
                              0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};
        std::memcpy(rfc.pubkey, t1pub, 32);
        rfc.active = true;
        const u32 writes = g_esp.write_ops;
        EXPECT_EQ(
            UpdaterApplyBundleWithReleasePolicy(&g_esp.vol, bs::Slot::kA, t1.data(), t1.size(), nullptr, 0, 0, nullptr),
            UpdateStatus::NoReleaseKey);
        EXPECT_EQ(
            UpdaterApplyBundleWithReleasePolicy(&g_esp.vol, bs::Slot::kA, t1.data(), t1.size(), &rfc, 1, 0, nullptr),
            UpdateStatus::NoReleaseKey);
        EXPECT_EQ(g_esp.write_ops, writes);
    }

    // A bundle signed by a key outside the compiled table (TEST 1) is refused: UntrustedKey, zero writes.
    {
        SeedInitialEsp(1);
        const u32 writes = g_esp.write_ops;
        EXPECT_EQ(UpdaterApplyBundleFromReleaseKeys(&g_esp.vol, bs::Slot::kA, t1.data(), t1.size(), 0, nullptr),
                  UpdateStatus::UntrustedKey);
        EXPECT_EQ(g_esp.write_ops, writes);
    }

    // Unknown / foreign running slot: RunningSlotUnknown, zero writes.
    {
        SeedInitialEsp(1);
        const u32 writes = g_esp.write_ops;
        EXPECT_EQ(UpdaterApplyBundleFromReleaseKeys(&g_esp.vol, bs::Slot::kInvalid, e5.data(), e5.size(), 0, nullptr),
                  UpdateStatus::RunningSlotUnknown);
        EXPECT_EQ(UpdaterApplyBundleFromReleaseKeys(&g_esp.vol, bs::Slot::kB, e5.data(), e5.size(), 0, nullptr),
                  UpdateStatus::RunningSlotUnknown);
        EXPECT_EQ(g_esp.write_ops, writes);
    }

    // Tampered payload: BadPayloadHash, zero writes.
    {
        SeedInitialEsp(1);
        std::vector<u8> bad = e5;
        bad[kBundleHeaderSize + 1] ^= 0xFFu;
        const u32 writes = g_esp.write_ops;
        EXPECT_EQ(UpdaterApplyBundleFromReleaseKeys(&g_esp.vol, bs::Slot::kA, bad.data(), bad.size(), 0, nullptr),
                  UpdateStatus::BadPayloadHash);
        EXPECT_EQ(g_esp.write_ops, writes);
    }

    // Floor: epoch 3 against an installed epoch 5 is a rollback.
    {
        SeedInitialEsp(5);
        const u32 writes = g_esp.write_ops;
        EXPECT_EQ(UpdaterApplyBundleFromReleaseKeys(&g_esp.vol, bs::Slot::kA, e3.data(), e3.size(), 0, nullptr),
                  UpdateStatus::RollbackRejected);
        EXPECT_EQ(g_esp.write_ops, writes);
    }

    // Good bundle: staged into the inactive slot, then a second apply is refused while it is pending.
    {
        SeedInitialEsp(1);
        UpdateApplyResult res{};
        EXPECT_EQ(UpdaterApplyBundleFromReleaseKeys(&g_esp.vol, bs::Slot::kA, e5.data(), e5.size(), 0, &res),
                  UpdateStatus::Ok);
        EXPECT_EQ(res.target_slot, bs::Slot::kB);
        EXPECT_EQ(res.applied_epoch, 5u);
        EXPECT_TRUE(g_esp.files.find("/boot/duetos-kernel-b.elf") != g_esp.files.end());
        const u32 writes = g_esp.write_ops;
        EXPECT_EQ(UpdaterApplyBundleFromReleaseKeys(&g_esp.vol, bs::Slot::kA, e6.data(), e6.size(), 0, nullptr),
                  UpdateStatus::InvalidSlotState);
        EXPECT_EQ(g_esp.write_ops, writes);
    }
}

// ---------------------------------------------------------------------------
// L19 C6: durable anti-rollback floor registered through UpdaterSetEpochFloorStore.
// ---------------------------------------------------------------------------
struct FakeFloor
{
    duetos::fs::updater::FloorRead read_result = duetos::fs::updater::FloorRead::Absent;
    u64 floor = 0;
    u32 reads = 0;
    u32 raises = 0;
    u64 last_raise = 0;
};

duetos::fs::updater::FloorRead FloorReadCb(void* c, u64* out)
{
    auto* f = static_cast<FakeFloor*>(c);
    ++f->reads;
    *out = f->floor;
    return f->read_result;
}

bool FloorRaiseCb(void* c, u64 epoch)
{
    auto* f = static_cast<FakeFloor*>(c);
    ++f->raises;
    f->last_raise = epoch;
    if (epoch > f->floor)
        f->floor = epoch;
    return true;
}

void TestDurableFloorSeam()
{
    namespace bs = duetos::fs::boot_slot;
    using namespace duetos::fs::updater;
    const std::vector<u8> e5(kDevEpoch5, kDevEpoch5 + sizeof(kDevEpoch5));
    FakeFloor fake;
    const EpochFloorStore store = {&fake, FloorReadCb, FloorRaiseCb};
    UpdaterSetEpochFloorStore(&store);

    // Control: no durable value (Absent), intact ESP record at epoch 1: epoch 5 applies, and ONLY the
    // verified epoch is raised.
    {
        SeedInitialEsp(1);
        fake = FakeFloor{};
        EXPECT_EQ(UpdaterApplyBundleFromReleaseKeys(&g_esp.vol, bs::Slot::kA, e5.data(), e5.size(), 0, nullptr),
                  UpdateStatus::Ok);
        EXPECT_EQ(fake.reads, 1u);
        EXPECT_EQ(fake.raises, 1u);
        EXPECT_EQ(fake.last_raise, 5u);
    }

    // The ESP record was reset to epoch 0 (deleted slot file), but the durable floor says 5:
    // epoch 5 is refused as a rollback, nothing raised, zero ESP writes.
    {
        SeedInitialEsp(0);
        fake = FakeFloor{};
        fake.read_result = FloorRead::Ok;
        fake.floor = 5;
        const u32 writes = g_esp.write_ops;
        EXPECT_EQ(UpdaterApplyBundleFromReleaseKeys(&g_esp.vol, bs::Slot::kA, e5.data(), e5.size(), 0, nullptr),
                  UpdateStatus::RollbackRejected);
        EXPECT_EQ(g_esp.write_ops, writes);
        EXPECT_EQ(fake.raises, 0u);
    }

    // An unreadable / tampered durable floor fails closed BEFORE any ESP write.
    {
        SeedInitialEsp(0);
        fake = FakeFloor{};
        fake.read_result = FloorRead::Error;
        const u32 writes = g_esp.write_ops;
        EXPECT_EQ(UpdaterApplyBundleFromReleaseKeys(&g_esp.vol, bs::Slot::kA, e5.data(), e5.size(), 0, nullptr),
                  UpdateStatus::EpochFloorUnavailable);
        EXPECT_EQ(g_esp.write_ops, writes);
        EXPECT_EQ(fake.raises, 0u);
        EXPECT_EQ(fake.reads, 1u);
    }

    // A failed apply (tampered payload) never raises the floor.
    {
        SeedInitialEsp(0);
        fake = FakeFloor{};
        std::vector<u8> bad = e5;
        bad[kBundleHeaderSize + 1] ^= 0xFFu;
        EXPECT_EQ(UpdaterApplyBundleFromReleaseKeys(&g_esp.vol, bs::Slot::kA, bad.data(), bad.size(), 0, nullptr),
                  UpdateStatus::BadPayloadHash);
        EXPECT_EQ(fake.raises, 0u);
    }

    // The boot self-test never reaches the durable store (its epochs are not real updates).
    {
        fake = FakeFloor{};
        UpdaterSelfTest();
        EXPECT_EQ(fake.raises, 0u);
        EXPECT_EQ(fake.reads, 0u);
    }

    UpdaterSetEpochFloorStore(nullptr);
    // Unregistered: the ESP record is the only floor (documented GAP).
    SeedInitialEsp(1);
    EXPECT_EQ(UpdaterApplyBundleFromReleaseKeys(&g_esp.vol, bs::Slot::kA, e5.data(), e5.size(), 0, nullptr),
              UpdateStatus::Ok);
}

// A registered store whose raise FAILS (locked seal store, NV define/increment error, file write error)
// must refuse the apply with a distinct status and write nothing to the ESP. Fail-open here would report
// Ok with no durable floor, so a later ESP-record rollback could replay an older signed bundle.
bool FloorRaiseFailsCb(void* c, u64)
{
    ++static_cast<FakeFloor*>(c)->raises;
    return false;
}

void TestFailedFloorRaiseRefusesApply()
{
    namespace bs = duetos::fs::boot_slot;
    using namespace duetos::fs::updater;
    const std::vector<u8> e5(kDevEpoch5, kDevEpoch5 + sizeof(kDevEpoch5));
    FakeFloor fake;
    const EpochFloorStore store = {&fake, FloorReadCb, FloorRaiseFailsCb};
    UpdaterSetEpochFloorStore(&store);

    SeedInitialEsp(1);
    const u32 writes = g_esp.write_ops;
    UpdateApplyResult res{};
    EXPECT_EQ(UpdaterApplyBundleFromReleaseKeys(&g_esp.vol, bs::Slot::kA, e5.data(), e5.size(), 0, &res),
              UpdateStatus::EpochFloorRaiseFailed);
    EXPECT_EQ(res.status, UpdateStatus::EpochFloorRaiseFailed);
    EXPECT_EQ(fake.raises, 1u);
    EXPECT_EQ(g_esp.write_ops, writes); // nothing staged

    UpdaterSetEpochFloorStore(nullptr);
}

int main()
{
    TestFailedFloorRaiseRefusesApply();
    TestDurableFloorSeam();
    TestReleaseKeyTable();
    TestUpdateApplyReleasePolicy();
    TestBuiltInSelfTests();
    TestBundleVerifyAndRejectPaths();
    TestAbApplyCommitRollbackAndZeroWriteFailClosed();
    TestCommitRefusesUnbootedPendingSlot();
    TestGrubCfgRootAndUuidFallback();
    TestLostRecordRefusesApply();
    return ::duetos_host_test::finish_main("updater_wave14");
}
