// tests/host/test_checkpoint_livepatch_syscall_wave22.cpp
//
// Wave 22 host regression suite covering `kernel/core/sys_checkpoint_livepatch.{h,cpp}`:
//   1. Fixed-layout POD ABI sizes (`CheckpointOpRequest` == 216 B,
//      `LivepatchOpRequest` == 104 B) and strict `CheckpointPathAllowed` rules
//      (rejecting `//`, trailing `/`, `.`, `..`, and `/run/guard-allowed/...`).
//   2. `SYS_CHECKPOINT_OP` (238):
//      - FS capability (`kCapFsRead`/`kCapFsWrite`) and chroot `root_jailed` gating.
//      - Self-PID session lifecycle without `kCapServiceControl`, per-PID
//        unprivileged slot cap (`kCheckpointMaxSessionsPerUnprivPid`), and
//        `CheckpointReapByOwner` backing-file cleanup.
//      - Closed cross-PID handle existence oracle (foreign handles return
//        `-ENOENT` / `NotFound` identically to nonexistent handles).
//      - Reserved-field & unknown-flag rejection (`-EINVAL`), null-pointer
//        `RestoreAndVerifySnapshot` fail-closed (`-EFAULT`), CRC32 corruption,
//        consistency mismatch, stale generation, and copy faults.
//   3. `SYS_LIVEPATCH_OP` (239):
//      - Strict dual-capability gate (`kCapDiag && kCapServiceControl`).
//      - Fail-closed unconfigured pubkey and fail-closed unconfigured/failing
//        kernel quiescence sampler (rejecting `active_rip_count == 0` and
//        unverified ring-3 RIP proofs).
//      - Strict per-opcode flag validation, Ed25519/SHA-256 tamper rejection,
//        KCFI mismatch rejection, kernel-sampled quiescence collision rollback,
//        W^X commit, conservative extra-RIP enforcement, and atomic revert.
//   4. Runtime-reachable `CheckpointLivepatchSyscallSelfTest()` isolation:
//      verifies PASS output while preserving live prod checkpoint + livepatch
//      state completely untouched.

#include "host_test_helper.h"

#include "core/livepatch.h"
#include "core/livepatch_elf.h"
#include "core/sys_checkpoint_livepatch.h"
#include "crypto/wipe.h"
#include "crypto_host_shims.h"
#include "proc/checkpoint.h"
#include "proc/checkpoint_io.h"
#include "security/kcfi.h"
#include "syscall/error.h"

#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::core;
namespace ckpt = duetos::proc::checkpoint;
namespace lp = duetos::core::livepatch;
namespace kcfi = duetos::security::kcfi;

// ---------------------------------------------------------------------------
// Host Mock VFS for CheckpointIoOps
// ---------------------------------------------------------------------------

struct HostMockVfs
{
    std::map<std::string, std::vector<u8>> files;

    void Clear() { files.clear(); }
};

i64 MockWriteAt(void* ctx, const char* path, u64 offset, const u8* data, usize len)
{
    auto* vfs = static_cast<HostMockVfs*>(ctx);
    if (vfs == nullptr || path == nullptr || data == nullptr)
    {
        return -1;
    }
    auto& buf = vfs->files[std::string(path)];
    if (offset == 0ULL)
    {
        buf.clear();
    }
    const usize end = static_cast<usize>(offset) + len;
    if (end > buf.size())
    {
        buf.resize(end, 0u);
    }
    if (len > 0u)
    {
        std::memcpy(buf.data() + static_cast<usize>(offset), data, len);
    }
    return static_cast<i64>(len);
}

i64 MockReadAt(void* ctx, const char* path, u64 offset, u8* out_data, usize len)
{
    auto* vfs = static_cast<HostMockVfs*>(ctx);
    if (vfs == nullptr || path == nullptr || out_data == nullptr)
    {
        return -1;
    }
    const auto it = vfs->files.find(std::string(path));
    if (it == vfs->files.end())
    {
        return -2;
    }
    const auto& buf = it->second;
    const usize off = static_cast<usize>(offset);
    if (off >= buf.size())
    {
        return 0;
    }
    const usize take = (len < (buf.size() - off)) ? len : (buf.size() - off);
    if (take > 0u)
    {
        std::memcpy(out_data, buf.data() + off, take);
    }
    return static_cast<i64>(take);
}

bool MockRemove(void* ctx, const char* path)
{
    auto* vfs = static_cast<HostMockVfs*>(ctx);
    if (vfs == nullptr || path == nullptr)
    {
        return false;
    }
    return vfs->files.erase(std::string(path)) > 0u;
}

bool MockFileSize(void* ctx, const char* path, u64* out_size)
{
    auto* vfs = static_cast<HostMockVfs*>(ctx);
    if (vfs == nullptr || path == nullptr || out_size == nullptr)
    {
        return false;
    }
    const auto it = vfs->files.find(std::string(path));
    if (it == vfs->files.end())
    {
        return false;
    }
    *out_size = static_cast<u64>(it->second.size());
    return true;
}

// Fault-injecting UserMemCopyOps
bool g_fail_copy_from = false;
bool g_fail_copy_to = false;

bool HostCopyFrom(void* dst, u64 src_addr, u64 len)
{
    if (g_fail_copy_from)
    {
        return false;
    }
    if (len == 0ULL)
    {
        return true;
    }
    if (dst == nullptr || src_addr == 0ULL)
    {
        return false;
    }
    std::memcpy(dst, reinterpret_cast<const void*>(static_cast<uptr>(src_addr)), static_cast<usize>(len));
    return true;
}

bool HostCopyTo(u64 dst_addr, const void* src, u64 len)
{
    if (g_fail_copy_to)
    {
        return false;
    }
    if (len == 0ULL)
    {
        return true;
    }
    if (dst_addr == 0ULL || src == nullptr)
    {
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(static_cast<uptr>(dst_addr)), src, static_cast<usize>(len));
    return true;
}

constexpr UserMemCopyOps kFaultableCopyOps = {&HostCopyFrom, &HostCopyTo};

void SetPath(char (&dst)[ckpt::kCheckpointPathCap], const char* src)
{
    std::memset(dst, 0, sizeof(dst));
    const usize n = std::strlen(src);
    const usize take = (n + 1u < ckpt::kCheckpointPathCap) ? n : (ckpt::kCheckpointPathCap - 1u);
    std::memcpy(dst, src, take);
    dst[take] = '\0';
}

// ---------------------------------------------------------------------------
// Precomputed RFC 8032 TEST 1 signed `.kpatch` bundle for livepatch syscall tests
// ---------------------------------------------------------------------------

constexpr u8 kTestLpPubKey[crypto::kEd25519PublicKeyBytes] = {
    0xD7u, 0x5Au, 0x98u, 0x01u, 0x82u, 0xB1u, 0x0Au, 0xB7u, 0xD5u, 0x4Bu, 0xFEu, 0xD3u, 0xC9u, 0x64u, 0x07u, 0x3Au,
    0x0Eu, 0xE1u, 0x72u, 0xF3u, 0xDAu, 0xA6u, 0x23u, 0x25u, 0xAFu, 0x02u, 0x1Au, 0x68u, 0xF7u, 0x07u, 0x51u, 0x1Au,
};

constexpr u8 kTestLpSignedBundle[1016] = {
    0x44u, 0x4Bu, 0x50u, 0x54u, 0x01u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xF8u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x90u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x70u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x1Au, 0x9Eu, 0xE4u, 0x54u, 0x29u, 0xF4u, 0x1Cu, 0xBBu, 0xEAu, 0x1Au, 0xEEu, 0xE6u, 0x59u, 0x5Eu, 0xEAu, 0xA1u,
    0xCCu, 0x40u, 0x9Fu, 0xACu, 0xAFu, 0x0Bu, 0x80u, 0xF3u, 0xEFu, 0x85u, 0xB4u, 0xA4u, 0xCBu, 0xE9u, 0x0Fu, 0x26u,
    0x5Cu, 0xE5u, 0xA8u, 0x22u, 0x7Bu, 0x47u, 0x89u, 0xA7u, 0x18u, 0x6Fu, 0x4Eu, 0xD0u, 0xA3u, 0x29u, 0xE3u, 0x5Au,
    0xCBu, 0x35u, 0x73u, 0xF3u, 0xDAu, 0x64u, 0xC3u, 0x1Cu, 0x7Cu, 0xE7u, 0x44u, 0x49u, 0x0Au, 0x45u, 0x41u, 0x81u,
    0xD9u, 0x65u, 0xA2u, 0x00u, 0x1Cu, 0x04u, 0x5Du, 0x42u, 0x5Au, 0x31u, 0x6Au, 0xECu, 0xDFu, 0x73u, 0x78u, 0x0Cu,
    0x3Cu, 0xDFu, 0xA9u, 0x3Bu, 0xB8u, 0xC7u, 0xA0u, 0x3Au, 0x49u, 0x3Bu, 0x12u, 0xBCu, 0x47u, 0x5Eu, 0x13u, 0x05u,
    0x01u, 0x00u, 0x04u, 0x21u, 0x01u, 0x00u, 0x00u, 0x00u, 0x64u, 0x75u, 0x65u, 0x74u, 0x6Fu, 0x73u, 0x3Au, 0x3Au,
    0x73u, 0x65u, 0x6Cu, 0x66u, 0x74u, 0x65u, 0x73u, 0x74u, 0x3Au, 0x3Au, 0x50u, 0x61u, 0x74u, 0x63u, 0x68u, 0x54u,
    0x61u, 0x72u, 0x67u, 0x65u, 0x74u, 0x30u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u, 0x30u, 0x80u, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x7Fu, 0x44u, 0x44u, 0x8Du,
    0x20u, 0x00u, 0x00u, 0x00u, 0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x7Fu, 0x45u, 0x4Cu, 0x46u, 0x02u, 0x01u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x3Eu, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x78u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x40u, 0x00u, 0x06u, 0x00u, 0x01u, 0x00u,
    0x00u, 0x2Eu, 0x73u, 0x68u, 0x73u, 0x74u, 0x72u, 0x74u, 0x61u, 0x62u, 0x00u, 0x2Eu, 0x74u, 0x65u, 0x78u, 0x74u,
    0x2Eu, 0x70u, 0x61u, 0x74u, 0x63u, 0x68u, 0x00u, 0x2Eu, 0x73u, 0x74u, 0x72u, 0x74u, 0x61u, 0x62u, 0x00u, 0x2Eu,
    0x73u, 0x79u, 0x6Du, 0x74u, 0x61u, 0x62u, 0x00u, 0x2Eu, 0x72u, 0x65u, 0x6Cu, 0x61u, 0x2Eu, 0x74u, 0x65u, 0x78u,
    0x74u, 0x2Eu, 0x70u, 0x61u, 0x74u, 0x63u, 0x68u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xE8u, 0x00u, 0x00u, 0x00u, 0x00u, 0x48u, 0x8Bu, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x48u, 0xB9u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xC3u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u,
    0x00u, 0x70u, 0x61u, 0x74u, 0x63u, 0x68u, 0x5Fu, 0x65u, 0x6Eu, 0x74u, 0x72u, 0x79u, 0x00u, 0x64u, 0x75u, 0x65u,
    0x74u, 0x6Fu, 0x73u, 0x5Fu, 0x6Cu, 0x70u, 0x5Fu, 0x68u, 0x65u, 0x6Cu, 0x70u, 0x65u, 0x72u, 0x00u, 0x64u, 0x75u,
    0x65u, 0x74u, 0x6Fu, 0x73u, 0x5Fu, 0x6Cu, 0x70u, 0x5Fu, 0x64u, 0x61u, 0x74u, 0x61u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x12u, 0x00u, 0x02u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0Du, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x1Eu, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0xFCu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0xFCu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
    0x0Eu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x38u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0Bu, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x06u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x80u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x17u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xA0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x2Du, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x1Fu, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xD0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x60u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x18u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x27u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x30u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x48u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x04u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x18u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
};

constexpr u64 kTestTargetVa = 0xFFFFFFFF80301000ULL;
constexpr u64 kTestHelperVa = 0xFFFFFFFF80304000ULL;
constexpr u64 kTestDataVa = 0xFFFFFFFF80308000ULL;
constexpr u64 kTestArenaVa = 0xFFFFFFFF80310000ULL;

struct TestWxCounters
{
    u32 rw = 0u;
    u32 rx = 0u;
    u32 unmap = 0u;
};

struct TestQuiesceState
{
    u64 rip = 0ULL;
    bool succeed = true;
};

bool TestSampleQuiescence(void* ctx, u64* out_rips, u32 cap, u32* out_count)
{
    const auto* q = static_cast<const TestQuiesceState*>(ctx);
    if (q == nullptr || !q->succeed || out_rips == nullptr || out_count == nullptr || cap < 1u)
    {
        return false;
    }
    out_rips[0] = q->rip;
    *out_count = 1u;
    return true;
}

bool TestSetProt(void* ctx, u64, u64, lp::KpatchArenaProt prot) noexcept
{
    auto* c = static_cast<TestWxCounters*>(ctx);
    if (c == nullptr)
    {
        return false;
    }
    if (prot == lp::KpatchArenaProt::ReadWrite)
    {
        ++c->rw;
    }
    else if (prot == lp::KpatchArenaProt::ReadExecute)
    {
        ++c->rx;
    }
    else
    {
        ++c->unmap;
    }
    return true;
}

// Fake kernel image `.text` covering the fixture patch site
// (kTestTargetVa) but not the replacement arena (kTestArenaVa), so the
// production trampoline validator runs exactly as on a real kernel: patch
// site in `.text`, replacement in the staged arena.
constexpr u64 kTestTextStart = 0xFFFFFFFF80300000ULL;
constexpr u64 kTestTextEnd = 0xFFFFFFFF80310000ULL;

bool TestReadKernelText(u64, u8*, u32, void*) noexcept
{
    return false;
}

bool TestResolveSym(void*, const char* name, u64* out_va) noexcept
{
    if (name == nullptr || out_va == nullptr)
    {
        return false;
    }
    if (std::strcmp(name, "duetos_lp_helper") == 0)
    {
        *out_va = kTestHelperVa;
        return true;
    }
    if (std::strcmp(name, "duetos_lp_data") == 0)
    {
        *out_va = kTestDataVa;
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Test cases
// ---------------------------------------------------------------------------

void TestAbiLayoutAndPathValidation()
{
    EXPECT_EQ(sizeof(CheckpointOpRequest), 216u);
    EXPECT_EQ(sizeof(LivepatchOpRequest), 104u);
    EXPECT_EQ(kSysCheckpointOpNumber, 238ULL);
    EXPECT_EQ(kSysLivepatchOpNumber, 239ULL);

    EXPECT_TRUE(CheckpointPathAllowed("/run/ckpt/p1"));
    EXPECT_TRUE(CheckpointPathAllowed("/tmp/snap_42"));
    EXPECT_TRUE(CheckpointPathAllowed("/run/ckpt/v1.2.bin"));
    EXPECT_FALSE(CheckpointPathAllowed(nullptr));
    EXPECT_FALSE(CheckpointPathAllowed(""));
    EXPECT_FALSE(CheckpointPathAllowed("/"));
    EXPECT_FALSE(CheckpointPathAllowed("relative/path"));
    EXPECT_FALSE(CheckpointPathAllowed("/run/ckpt/"));
    // Repeated slashes (`//`) and `.` / `..` components must be rejected strictly.
    EXPECT_FALSE(CheckpointPathAllowed("//run/ckpt/p1"));
    EXPECT_FALSE(CheckpointPathAllowed("/run//ckpt/p1"));
    EXPECT_FALSE(CheckpointPathAllowed("/run/ckpt//p1"));
    EXPECT_FALSE(CheckpointPathAllowed("/."));
    EXPECT_FALSE(CheckpointPathAllowed("/run/./ckpt"));
    EXPECT_FALSE(CheckpointPathAllowed("/run/ckpt/."));
    EXPECT_FALSE(CheckpointPathAllowed("/run/../etc/shadow"));
    EXPECT_FALSE(CheckpointPathAllowed("/run/ckpt/.."));
    // Kernel-private RamVol file AND subtree parity with `file_route.h`.
    EXPECT_FALSE(CheckpointPathAllowed("/run/guard-allowed"));
    EXPECT_FALSE(CheckpointPathAllowed("/RUN/GUARD-ALLOWED"));
    EXPECT_FALSE(CheckpointPathAllowed("/run/guard-allowed/sub"));
    EXPECT_FALSE(CheckpointPathAllowed("/RUN/GUARD-ALLOWED/nested/file"));
    EXPECT_FALSE(CheckpointPathAllowed("/run\\bad"));
}

void TestCheckpointCapsJailOracleAndReap()
{
    ckpt::CheckpointSessionRegistry reg{};
    ckpt::CheckpointRegistryReset(&reg);
    HostMockVfs vfs;

    ckpt::CheckpointIoOps ops{};
    ops.write_at = &MockWriteAt;
    ops.read_at = &MockReadAt;
    ops.remove = &MockRemove;
    ops.file_size = &MockFileSize;
    ops.ctx = &vfs;

    CheckpointSetOverrideRegistry(&reg);
    CheckpointSetOverrideIoOps(&ops);

    // 1. Sandbox (no FS caps) and chroot-jailed callers are denied fail-closed.
    {
        SyscallCallerAuth no_caps{};
        no_caps.caller_pid = 100ULL;

        CheckpointOpRequest r{};
        SetPath(r.base_path, "/run/ckpt/p100");
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::CreateSession, &no_caps, &r, &kFaultableCopyOps),
                  kSysErrnoEACCES);
        EXPECT_EQ(no_caps.denied_cap, kCapIdFsWrite);

        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::GetSessionInfo, &no_caps, &r, &kFaultableCopyOps),
                  kSysErrnoEACCES);
        EXPECT_EQ(no_caps.denied_cap, kCapIdFsRead);

        // Read-only caller cannot mutate.
        SyscallCallerAuth ro{};
        ro.caller_pid = 100ULL;
        ro.has_cap_fs_read = true;
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::CreateSession, &ro, &r, &kFaultableCopyOps), kSysErrnoEACCES);
        EXPECT_EQ(ro.denied_cap, kCapIdFsWrite);

        // Chroot-jailed caller with FS caps still denied without kCapServiceControl.
        SyscallCallerAuth jailed{};
        jailed.caller_pid = 100ULL;
        jailed.has_cap_fs_read = true;
        jailed.has_cap_fs_write = true;
        jailed.root_jailed = true;
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::CreateSession, &jailed, &r, &kFaultableCopyOps),
                  kSysErrnoEACCES);
        EXPECT_EQ(jailed.denied_cap, kCapIdServiceControl);
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::GetSessionInfo, &jailed, &r, &kFaultableCopyOps),
                  kSysErrnoEACCES);
        EXPECT_EQ(jailed.denied_cap, kCapIdServiceControl);
    }

    // 2. Non-zero reserved fields and unknown flags fail with -EINVAL.
    SyscallCallerAuth p100{};
    p100.caller_pid = 100ULL;
    p100.has_cap_fs_read = true;
    p100.has_cap_fs_write = true;
    {
        CheckpointOpRequest bad_res{};
        SetPath(bad_res.base_path, "/run/ckpt/p100");
        bad_res.reserved0[0] = 1u;
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::CreateSession, &p100, &bad_res, &kFaultableCopyOps),
                  kSysErrnoEINVAL);

        bad_res.reserved0[0] = 0u;
        bad_res.reserved1 = 0xFFu;
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::CreateSession, &p100, &bad_res, &kFaultableCopyOps),
                  kSysErrnoEINVAL);

        bad_res.reserved1 = 0u;
        bad_res.flags = kCheckpointOpFlagVerifyExpected; // invalid on CreateSession
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::CreateSession, &p100, &bad_res, &kFaultableCopyOps),
                  kSysErrnoEINVAL);

        bad_res.flags = 0x8000u; // unknown flag on Restore
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::RestoreAndVerifySnapshot, &p100, &bad_res, &kFaultableCopyOps),
                  kSysErrnoEINVAL);
    }

    // 3. Unprivileged caller (PID 100, FS caps, unjailed) creates self session.
    CheckpointOpRequest create_req{};
    SetPath(create_req.base_path, "/run/ckpt/p100");
    EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::CreateSession, &p100, &create_req, &kFaultableCopyOps), 0);
    EXPECT_EQ(create_req.target_pid, 100u);
    EXPECT_EQ(create_req.slot, 0u);
    EXPECT_NE(create_req.generation, 0u);

    const u32 slot = create_req.slot;
    const u32 gen = create_req.generation;

    // 4. Repeated-slash duplicate path attempt cannot clobber /run/ckpt/p100.
    {
        CheckpointOpRequest dup_slash{};
        SetPath(dup_slash.base_path, "/run//ckpt/p100");
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::CreateSession, &p100, &dup_slash, &kFaultableCopyOps),
                  kSysErrnoEINVAL);
    }

    // 5. Cross-PID CreateSession without kCapServiceControl denied with -EACCES.
    {
        CheckpointOpRequest bad_cross{};
        bad_cross.target_pid = 200u;
        SetPath(bad_cross.base_path, "/run/ckpt/p200");
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::CreateSession, &p100, &bad_cross, &kFaultableCopyOps),
                  kSysErrnoEACCES);
        EXPECT_EQ(p100.denied_cap, kCapIdServiceControl);
    }

    // 6. Cross-PID handle existence oracle CLOSED: foreign PID 200 gets identical
    //    `-ENOENT` + `NotFound` + `denied_cap == 0` for both PID 100's real handle
    //    and a completely nonexistent handle!
    SyscallCallerAuth p200{};
    p200.caller_pid = 200ULL;
    p200.has_cap_fs_read = true;
    p200.has_cap_fs_write = true;
    {
        CheckpointOpRequest real_h{};
        real_h.slot = slot;
        real_h.generation = gen;
        CheckpointOpRequest fake_h{};
        fake_h.slot = 5u;
        fake_h.generation = 999u;

        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::GetSessionInfo, &p200, &real_h, &kFaultableCopyOps),
                  kSysErrnoENOENT);
        EXPECT_EQ(real_h.status, static_cast<u32>(ckpt::CheckpointIoStatus::NotFound));
        EXPECT_EQ(p200.denied_cap, 0u);

        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::GetSessionInfo, &p200, &fake_h, &kFaultableCopyOps),
                  kSysErrnoENOENT);
        EXPECT_EQ(fake_h.status, static_cast<u32>(ckpt::CheckpointIoStatus::NotFound));
        EXPECT_EQ(p200.denied_cap, 0u);

        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::SaveAndCommitSnapshot, &p200, &real_h, &kFaultableCopyOps),
                  kSysErrnoENOENT);
        EXPECT_EQ(real_h.status, static_cast<u32>(ckpt::CheckpointIoStatus::NotFound));
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::RestoreAndVerifySnapshot, &p200, &real_h, &kFaultableCopyOps),
                  kSysErrnoENOENT);
        EXPECT_EQ(real_h.status, static_cast<u32>(ckpt::CheckpointIoStatus::NotFound));
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::RemoveSession, &p200, &real_h, &kFaultableCopyOps),
                  kSysErrnoENOENT);
        EXPECT_EQ(real_h.status, static_cast<u32>(ckpt::CheckpointIoStatus::NotFound));
    }

    // 7. Owner saves snapshot with 256-byte payload + custom registers.
    u8 payload_in[256] = {};
    for (u32 i = 0u; i < 256u; ++i)
    {
        payload_in[i] = static_cast<u8>((i * 11u + 0x3Du) & 0xFFu);
    }

    CheckpointOpRequest save_req{};
    save_req.slot = slot;
    save_req.generation = gen;
    save_req.snap_rip = 0x0000000000401234ULL;
    save_req.snap_rsp = 0x00007FFFFFFFE400ULL;
    save_req.snap_rbp = 0x00007FFFFFFFE480ULL;
    save_req.snap_rflags = 0x246ULL;
    save_req.snap_rax = 0x1122334455667788ULL;
    save_req.snap_rbx = 0x99AABBCCDDEEFF00ULL;
    save_req.payload_user_ptr = reinterpret_cast<uptr>(payload_in);
    save_req.payload_len = 256u;

    EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::SaveAndCommitSnapshot, &p100, &save_req, &kFaultableCopyOps), 0);
    EXPECT_EQ(save_req.commit_count, 1u);
    EXPECT_TRUE(save_req.committed_bytes > 256ULL);
    EXPECT_NE(save_req.header_crc32, 0u);
    EXPECT_NE(save_req.payload_crc32, 0u);

    // 8. RestoreAndVerifySnapshot with payload_user_ptr == 0 && payload_len > 0 fails closed (-EFAULT).
    {
        CheckpointOpRequest null_pay{};
        null_pay.slot = slot;
        null_pay.generation = gen;
        null_pay.payload_user_ptr = 0ULL;
        null_pay.payload_len = 64u;
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::RestoreAndVerifySnapshot, &p100, &null_pay, &kFaultableCopyOps),
                  kSysErrnoEFAULT);
    }

    // 9. Owner restores and verifies regs + payload round-trip.
    u8 payload_out[256] = {};
    CheckpointOpRequest rest_req{};
    rest_req.slot = slot;
    rest_req.generation = gen;
    rest_req.payload_user_ptr = reinterpret_cast<uptr>(payload_out);
    rest_req.payload_len = 256u;
    EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::RestoreAndVerifySnapshot, &p100, &rest_req, &kFaultableCopyOps), 0);
    EXPECT_EQ(rest_req.target_pid, 100u);
    EXPECT_EQ(rest_req.snap_rip, 0x0000000000401234ULL);
    EXPECT_EQ(rest_req.snap_rax, 0x1122334455667788ULL);
    EXPECT_EQ(rest_req.payload_len, 256u);
    EXPECT_TRUE(crypto::ConstTimeEqual(payload_in, payload_out, 256u));

    // 10. Backing-store corruption -> Restore fails closed with CrcMismatch.
    {
        auto it = vfs.files.find("/run/ckpt/p100.s0");
        EXPECT_TRUE(it != vfs.files.end());
        if (it != vfs.files.end() && !it->second.empty())
        {
            it->second.back() ^= 0xFFu;

            CheckpointOpRequest corrupt_req{};
            corrupt_req.slot = slot;
            corrupt_req.generation = gen;
            EXPECT_EQ(
                SysCheckpointOpExecute(CheckpointOp::RestoreAndVerifySnapshot, &p100, &corrupt_req, &kFaultableCopyOps),
                kSysErrnoEINVAL);
            EXPECT_EQ(corrupt_req.status, static_cast<u32>(ckpt::CheckpointIoStatus::CrcMismatch));

            it->second.back() ^= 0xFFu;
        }
    }

    // 11. Fault injection + non-canonical RIP + consistency mismatch + unknown op.
    {
        g_fail_copy_from = true;
        CheckpointOpRequest f_req = save_req;
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::SaveAndCommitSnapshot, &p100, &f_req, &kFaultableCopyOps),
                  kSysErrnoEFAULT);
        g_fail_copy_from = false;

        g_fail_copy_to = true;
        CheckpointOpRequest t_req{};
        t_req.slot = slot;
        t_req.generation = gen;
        t_req.payload_user_ptr = reinterpret_cast<uptr>(payload_out);
        t_req.payload_len = 256u;
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::RestoreAndVerifySnapshot, &p100, &t_req, &kFaultableCopyOps),
                  kSysErrnoEFAULT);
        g_fail_copy_to = false;

        CheckpointOpRequest exp_req = save_req;
        exp_req.flags = kCheckpointOpFlagVerifyExpected;
        exp_req.snap_rax ^= 0x1ULL;
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::RestoreAndVerifySnapshot, &p100, &exp_req, &kFaultableCopyOps),
                  kSysErrnoEINVAL);
        EXPECT_EQ(exp_req.status, static_cast<u32>(ckpt::CheckpointIoStatus::ConsistencyMismatch));

        CheckpointOpRequest noncanon_req{};
        noncanon_req.slot = slot;
        noncanon_req.generation = gen;
        noncanon_req.snap_rip = 0xFFFFFFFF80001000ULL;
        noncanon_req.snap_rsp = 0x00007FFFFFFFE000ULL;
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::SaveAndCommitSnapshot, &p100, &noncanon_req, &kFaultableCopyOps),
                  kSysErrnoEINVAL);
        EXPECT_EQ(noncanon_req.codec_status, static_cast<u32>(ckpt::CheckpointStatus::NonCanonicalAddress));

        CheckpointOpRequest unk_req{};
        EXPECT_EQ(SysCheckpointOpExecute(static_cast<CheckpointOp>(99u), &p100, &unk_req, &kFaultableCopyOps),
                  kSysErrnoENOSYS);
    }

    // 12. Per-PID unprivileged slot cap prevents 8-slot exhaustion, and
    //     `CheckpointReapByOwner` reclaims all sessions + unlinks backing files.
    {
        CheckpointOpRequest s2{};
        SetPath(s2.base_path, "/run/ckpt/p100_b");
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::CreateSession, &p100, &s2, &kFaultableCopyOps), 0);

        CheckpointOpRequest s3{};
        SetPath(s3.base_path, "/run/ckpt/p100_c");
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::CreateSession, &p100, &s3, &kFaultableCopyOps), kSysErrnoENOMEM);
        EXPECT_EQ(s3.status, static_cast<u32>(ckpt::CheckpointIoStatus::RegistryFull));

        // PID 200 creates and saves its own session; reaping PID 100 must NOT touch PID 200.
        CheckpointOpRequest other_c{};
        SetPath(other_c.base_path, "/run/ckpt/p200_a");
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::CreateSession, &p200, &other_c, &kFaultableCopyOps), 0);
        CheckpointOpRequest other_s{};
        other_s.slot = other_c.slot;
        other_s.generation = other_c.generation;
        other_s.snap_rip = 0x0000000000401000ULL;
        other_s.snap_rsp = 0x00007FFFFFFFE000ULL;
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::SaveAndCommitSnapshot, &p200, &other_s, &kFaultableCopyOps), 0);

        CheckpointReapByOwner(100ULL);
        EXPECT_TRUE(vfs.files.find("/run/ckpt/p100.s0") == vfs.files.end());
        EXPECT_TRUE(vfs.files.find("/run/ckpt/p200_a.s0") != vfs.files.end());

        CheckpointSessionSlotView view{};
        EXPECT_FALSE(CheckpointLookupSlot(slot, &view));
        EXPECT_TRUE(CheckpointLookupSlot(other_c.slot, &view));
        EXPECT_EQ(view.pid, 200u);

        CheckpointRegistrySummary summary{};
        CheckpointGetRegistrySummary(&summary);
        EXPECT_EQ(summary.live_count, 1u);

        CheckpointReapByOwner(200ULL);
        EXPECT_TRUE(vfs.files.find("/run/ckpt/p200_a.s0") == vfs.files.end());
        CheckpointGetRegistrySummary(&summary);
        EXPECT_EQ(summary.live_count, 0u);
    }

    CheckpointSetOverrideIoOps(nullptr);
    CheckpointSetOverrideRegistry(nullptr);
}

void TestLivepatchDualCapQuiescenceAndLifecycle()
{
    // 1. Dual-capability gate enforcement: MUST hold BOTH kCapDiag AND kCapServiceControl.
    {
        LivepatchOpRequest q{};

        SyscallCallerAuth none{};
        none.caller_pid = 50ULL;
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::QueryStatus, &none, &q, &kFaultableCopyOps), kSysErrnoEACCES);
        EXPECT_EQ(none.denied_cap, kCapIdDiag);

        SyscallCallerAuth only_diag{};
        only_diag.caller_pid = 50ULL;
        only_diag.has_cap_diag = true;
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::QueryStatus, &only_diag, &q, &kFaultableCopyOps), kSysErrnoEACCES);
        EXPECT_EQ(only_diag.denied_cap, kCapIdServiceControl);

        SyscallCallerAuth only_svc{};
        only_svc.caller_pid = 50ULL;
        only_svc.has_cap_service_control = true;
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::QueryStatus, &only_svc, &q, &kFaultableCopyOps), kSysErrnoEACCES);
        EXPECT_EQ(only_svc.denied_cap, kCapIdDiag);
    }

    SyscallCallerAuth admin{};
    admin.caller_pid = 1ULL;
    admin.has_cap_diag = true;
    admin.has_cap_service_control = true;

    // 2. Unconfigured trusted pubkey fails closed on VerifyBundle and StageAndCommit.
    EXPECT_TRUE(LivepatchSysReset(nullptr));
    {
        LivepatchStatusSnapshot snap{};
        LivepatchSysGetStatus(&snap);
        EXPECT_FALSE(snap.trusted_pubkey_configured);
        EXPECT_FALSE(snap.quiescence_sampler_configured);
        EXPECT_EQ(snap.active_patch_count, 0u);
        EXPECT_EQ(snap.kcfi_mode, kcfi::KcfiMode::Enforce);

        LivepatchOpRequest v{};
        v.bundle_user_ptr = reinterpret_cast<uptr>(kTestLpSignedBundle);
        v.bundle_len = sizeof(kTestLpSignedBundle);
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::VerifyBundle, &admin, &v, &kFaultableCopyOps), kSysErrnoEACCES);
        EXPECT_EQ(v.status, static_cast<u32>(lp::KpatchStatus::BadSignature));

        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::StageAndCommit, &admin, &v, &kFaultableCopyOps), kSysErrnoEACCES);
        EXPECT_EQ(v.status, static_cast<u32>(lp::KpatchStatus::BadSignature));
    }

    // 3. Configure kernel-pinned pubkey WITHOUT quiescence_sampler -> StageAndCommit MUST fail closed!
    u8 target_code[16] = {};
    const u8 orig_prologue[lp::kLivePatchJmpSize] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u};
    std::memset(target_code, 0x90, sizeof(target_code));
    std::memcpy(target_code, orig_prologue, lp::kLivePatchJmpSize);
    target_code[5] = 0xC3u;

    TestWxCounters wx{};
    u8* backings[1] = {target_code};
    LivepatchSysConfig cfg{};
    cfg.trusted_pubkey = kTestLpPubKey;
    cfg.arena_base_va = kTestArenaVa;
    cfg.arena_set_prot = &TestSetProt;
    cfg.arena_prot_ctx = &wx;
    cfg.target_backings = backings;
    cfg.target_backing_count = 1u;
    cfg.symbol_resolver = lp::KpatchSymbolResolver{&TestResolveSym, nullptr};
    cfg.kcfi_module_id = lp::kKpatchDefaultKcfiModuleId;
    cfg.kcfi_exec_window_base = 0xFFFFFFFF80300000ULL;
    cfg.kcfi_exec_window_size = 0x00100000ULL;
    cfg.quiescence_sampler = nullptr;
    // No trampoline_verifier: the production KCFI validator runs, with the
    // boot-pinned global `.text` bounds and a kernel built without KCFI.
    kcfi::KcfiHostTestSetImageText(kTestTextStart, kTestTextEnd, &TestReadKernelText, nullptr);
    kcfi::KcfiHostTestOverridePrologueHash(true, false);
    EXPECT_TRUE(kcfi::KcfiBootSetKernelTextBounds());

    EXPECT_TRUE(LivepatchSysReset(&cfg));
    const u32 expected_hash = kcfi::KcfiTypeHashString("i32(u64)");
    EXPECT_TRUE(LivepatchSysRegisterKcfiTarget(kTestTargetVa, expected_hash, 1u, true));

    {
        // Even with active_rip_count == 0 (or fake quiet userland RIP), lack of
        // kernel quiescence sampler must reject StageAndCommit with -EBUSY.
        LivepatchOpRequest c{};
        c.bundle_user_ptr = reinterpret_cast<uptr>(kTestLpSignedBundle);
        c.bundle_len = sizeof(kTestLpSignedBundle);
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::StageAndCommit, &admin, &c, &kFaultableCopyOps), kSysErrnoEBUSY);
        EXPECT_EQ(c.status, static_cast<u32>(lp::KpatchStatus::ActiveFrameCollision));
        EXPECT_TRUE(crypto::ConstTimeEqual(target_code, orig_prologue, lp::kLivePatchJmpSize));
    }

    // 4. Arm kernel quiescence sampler.
    TestQuiesceState q_state{kTestTargetVa + 64ULL, true};
    cfg.quiescence_sampler = &TestSampleQuiescence;
    cfg.quiescence_ctx = &q_state;
    EXPECT_TRUE(LivepatchSysReset(&cfg));

    // 5. VerifyBundle checks: unknown flag, oversize, copy fault, tampered sig, tampered payload, valid bundle.
    {
        LivepatchOpRequest bad_flag{};
        bad_flag.flags = 0x8000u;
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::VerifyBundle, &admin, &bad_flag, &kFaultableCopyOps),
                  kSysErrnoEINVAL);
        EXPECT_EQ(bad_flag.status, static_cast<u32>(lp::KpatchStatus::InvalidFlags));

        bad_flag.flags = kLivepatchOpFlagCustomPubkeyVerifyOnly;
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::QueryStatus, &admin, &bad_flag, &kFaultableCopyOps),
                  kSysErrnoEINVAL);
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::StageAndCommit, &admin, &bad_flag, &kFaultableCopyOps),
                  kSysErrnoEINVAL);
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::RevertLast, &admin, &bad_flag, &kFaultableCopyOps),
                  kSysErrnoEINVAL);

        LivepatchOpRequest big{};
        big.bundle_user_ptr = reinterpret_cast<uptr>(kTestLpSignedBundle);
        big.bundle_len = static_cast<u64>(kLivepatchSysMaxBundleBytes) + 1ULL;
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::VerifyBundle, &admin, &big, &kFaultableCopyOps), kSysErrnoERANGE);
        EXPECT_EQ(big.status, static_cast<u32>(lp::KpatchStatus::BundleTooLarge));

        g_fail_copy_from = true;
        LivepatchOpRequest cf{};
        cf.bundle_user_ptr = reinterpret_cast<uptr>(kTestLpSignedBundle);
        cf.bundle_len = sizeof(kTestLpSignedBundle);
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::VerifyBundle, &admin, &cf, &kFaultableCopyOps), kSysErrnoEFAULT);
        g_fail_copy_from = false;

        std::vector<u8> tampered(kTestLpSignedBundle, kTestLpSignedBundle + sizeof(kTestLpSignedBundle));
        tampered[80] ^= 0x01u;
        LivepatchOpRequest bad_sig{};
        bad_sig.bundle_user_ptr = reinterpret_cast<uptr>(tampered.data());
        bad_sig.bundle_len = tampered.size();
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::VerifyBundle, &admin, &bad_sig, &kFaultableCopyOps),
                  kSysErrnoEACCES);
        EXPECT_EQ(bad_sig.status, static_cast<u32>(lp::KpatchStatus::BadSignature));

        tampered[80] ^= 0x01u;
        tampered[260] ^= 0x80u;
        LivepatchOpRequest bad_hash{};
        bad_hash.bundle_user_ptr = reinterpret_cast<uptr>(tampered.data());
        bad_hash.bundle_len = tampered.size();
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::VerifyBundle, &admin, &bad_hash, &kFaultableCopyOps),
                  kSysErrnoEACCES);
        EXPECT_EQ(bad_hash.status, static_cast<u32>(lp::KpatchStatus::BadPayloadHash));

        LivepatchOpRequest ok_v{};
        ok_v.bundle_user_ptr = reinterpret_cast<uptr>(kTestLpSignedBundle);
        ok_v.bundle_len = sizeof(kTestLpSignedBundle);
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::VerifyBundle, &admin, &ok_v, &kFaultableCopyOps), 0);
        EXPECT_EQ(ok_v.bundle_patch_count, 1u);
    }

    // 6. StageAndCommit rejects KCFI mismatch without mutating target.
    EXPECT_TRUE(LivepatchSysRegisterKcfiTarget(kTestTargetVa, expected_hash ^ 0x1234u, 1u, true));
    {
        LivepatchOpRequest c{};
        c.bundle_user_ptr = reinterpret_cast<uptr>(kTestLpSignedBundle);
        c.bundle_len = sizeof(kTestLpSignedBundle);
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::StageAndCommit, &admin, &c, &kFaultableCopyOps), kSysErrnoEACCES);
        EXPECT_EQ(c.status, static_cast<u32>(lp::KpatchStatus::KcfiMismatch));
        EXPECT_TRUE(crypto::ConstTimeEqual(target_code, orig_prologue, lp::kLivePatchJmpSize));
    }

    // Re-register exact KCFI target hash.
    EXPECT_TRUE(LivepatchSysReset(&cfg));
    EXPECT_TRUE(LivepatchSysRegisterKcfiTarget(kTestTargetVa, expected_hash, 1u, true));

    // 7. Failing quiescence sampler OR colliding sampled RIP rejects and rolls back cleanly.
    {
        q_state.succeed = false;
        LivepatchOpRequest c_fail{};
        c_fail.bundle_user_ptr = reinterpret_cast<uptr>(kTestLpSignedBundle);
        c_fail.bundle_len = sizeof(kTestLpSignedBundle);
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::StageAndCommit, &admin, &c_fail, &kFaultableCopyOps),
                  kSysErrnoEBUSY);
        q_state.succeed = true;

        q_state.rip = kTestTargetVa + 8ULL;
        LivepatchOpRequest c_busy{};
        c_busy.bundle_user_ptr = reinterpret_cast<uptr>(kTestLpSignedBundle);
        c_busy.bundle_len = sizeof(kTestLpSignedBundle);
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::StageAndCommit, &admin, &c_busy, &kFaultableCopyOps),
                  kSysErrnoEBUSY);
        EXPECT_EQ(c_busy.status, static_cast<u32>(lp::KpatchStatus::LedgerCommitFailed));
        EXPECT_EQ(c_busy.ledger_status, static_cast<u32>(lp::LivePatchStatus::ActiveFrameCollision));
        EXPECT_EQ(LivepatchSysKcfiRegistry()->LookupTarget(kTestArenaVa), nullptr);
        EXPECT_EQ(LivepatchSysArena()->prot, lp::KpatchArenaProt::Unmapped);
        EXPECT_TRUE(crypto::ConstTimeEqual(target_code, orig_prologue, lp::kLivePatchJmpSize));
    }

    // 7b. Without boot-pinned `.text` bounds the patch site cannot be
    //     verified: refused (EACCES / TrampolineRejected), target untouched.
    q_state.rip = kTestTargetVa + 64ULL;
    EXPECT_TRUE(kcfi::KcfiSetKernelTextBounds(0ULL, 0ULL));
    {
        LivepatchOpRequest c{};
        c.bundle_user_ptr = reinterpret_cast<uptr>(kTestLpSignedBundle);
        c.bundle_len = sizeof(kTestLpSignedBundle);
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::StageAndCommit, &admin, &c, &kFaultableCopyOps), kSysErrnoEACCES);
        EXPECT_EQ(c.status, static_cast<u32>(lp::KpatchStatus::TrampolineRejected));
        EXPECT_EQ(LivepatchSysKcfiRegistry()->LookupTarget(kTestArenaVa), nullptr);
        EXPECT_EQ(LivepatchSysArena()->prot, lp::KpatchArenaProt::Unmapped);
        EXPECT_TRUE(crypto::ConstTimeEqual(target_code, orig_prologue, lp::kLivePatchJmpSize));
    }
    EXPECT_TRUE(kcfi::KcfiBootSetKernelTextBounds());

    // 8. Clean StageAndCommit succeeds when kernel-sampled RIP is quiet; W^X, 3 relocs, JMP verified.
    //    Real-shaped trampoline through the production validator: site in
    //    `.text`, replacement in the arena, prologue-hash comparison skipped
    //    (non-KCFI build) and recorded.
    q_state.rip = kTestTargetVa + 64ULL;
    wx = TestWxCounters{};
    const u64 skipped_before = LivepatchSysKcfiRegistry()->TrampolineStats().accepted_without_prologue_hash;
    {
        LivepatchOpRequest c{};
        c.bundle_user_ptr = reinterpret_cast<uptr>(kTestLpSignedBundle);
        c.bundle_len = sizeof(kTestLpSignedBundle);
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::StageAndCommit, &admin, &c, &kFaultableCopyOps), 0);
        EXPECT_EQ(c.active_patch_count, 1u);
        EXPECT_EQ(c.tx_count, 1u);
        EXPECT_EQ(c.applied_reloc_count, 3u);
        EXPECT_EQ(c.arena_used_bytes, 32u);
        EXPECT_EQ(c.arena_prot, static_cast<u32>(lp::KpatchArenaProt::ReadExecute));
        EXPECT_TRUE(wx.rw > 0u);
        EXPECT_TRUE(wx.rx > 0u);
        EXPECT_EQ(LivepatchSysKcfiRegistry()->TrampolineStats().accepted_without_prologue_hash, skipped_before + 1ULL);
        EXPECT_TRUE(LivepatchSysKcfiRegistry()->LivepatchArena().backing == nullptr);

        u64 jmp_dest = 0ULL;
        EXPECT_TRUE(lp::LivePatchDecodeJmpRel32(kTestTargetVa, target_code, &jmp_dest));
        EXPECT_EQ(jmp_dest, kTestArenaVa);
    }

    // 9. BLOCKING #1 regression test: run `CheckpointLivepatchSyscallSelfTest()` WHILE
    //    a live prod checkpoint session AND live prod committed patch exist — BOTH
    //    must remain 100% intact and untouched!
    {
        ckpt::CheckpointSessionRegistry prod_reg{};
        ckpt::CheckpointRegistryReset(&prod_reg);
        HostMockVfs prod_vfs;
        ckpt::CheckpointIoOps prod_ops{&MockWriteAt, &MockReadAt, &MockRemove, &MockFileSize, &prod_vfs};
        CheckpointSetOverrideRegistry(&prod_reg);
        CheckpointSetOverrideIoOps(&prod_ops);

        SyscallCallerAuth p77{};
        p77.caller_pid = 77ULL;
        p77.has_cap_fs_read = true;
        p77.has_cap_fs_write = true;
        CheckpointOpRequest prod_c{};
        SetPath(prod_c.base_path, "/run/ckpt/live_p77");
        EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::CreateSession, &p77, &prod_c, &kFaultableCopyOps), 0);

        g_crypto_serial.clear();
        CheckpointLivepatchSyscallSelfTest();
        EXPECT_TRUE(g_crypto_serial.find("[chkpt-livepatch-sys-selftest] PASS (") != std::string::npos);
        EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);

        // Live prod checkpoint session & override pointers must be completely untouched.
        EXPECT_EQ(CheckpointActiveIoOps(), &prod_ops);
        CheckpointSessionSlotView live_view{};
        EXPECT_TRUE(CheckpointLookupSlot(prod_c.slot, &live_view));
        EXPECT_EQ(live_view.pid, 77u);
        EXPECT_STREQ(live_view.base_path, "/run/ckpt/live_p77");

        // Live prod committed livepatch must be completely untouched.
        LivepatchStatusSnapshot lp_snap{};
        LivepatchSysGetStatus(&lp_snap);
        EXPECT_EQ(lp_snap.active_patch_count, 1u);
        EXPECT_EQ(lp_snap.tx_count, 1u);
        EXPECT_EQ(lp_snap.arena_prot, lp::KpatchArenaProt::ReadExecute);
        EXPECT_TRUE(lp_snap.quiescence_sampler_configured);

        CheckpointReapByOwner(77ULL);
        CheckpointSetOverrideIoOps(nullptr);
        CheckpointSetOverrideRegistry(nullptr);
    }

    // 10. RevertLast rejects active RIP in replacement arena, then cleanly reverts when quiet.
    {
        q_state.rip = kTestArenaVa + 4ULL;
        LivepatchOpRequest r_busy{};
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::RevertLast, &admin, &r_busy, &kFaultableCopyOps), kSysErrnoEBUSY);
        EXPECT_EQ(r_busy.status, static_cast<u32>(lp::KpatchStatus::ActiveFrameCollision));

        q_state.rip = kTestTargetVa + 64ULL;
        LivepatchOpRequest r_ok{};
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::RevertLast, &admin, &r_ok, &kFaultableCopyOps), 0);
        EXPECT_EQ(r_ok.active_patch_count, 0u);
        EXPECT_EQ(r_ok.revert_count, 1u);
        EXPECT_EQ(r_ok.arena_prot, static_cast<u32>(lp::KpatchArenaProt::Unmapped));
        EXPECT_EQ(r_ok.arena_used_bytes, 0u);
        EXPECT_TRUE(crypto::ConstTimeEqual(target_code, orig_prologue, lp::kLivePatchJmpSize));
        EXPECT_EQ(LivepatchSysKcfiRegistry()->LookupTarget(kTestArenaVa), nullptr);

        // Second revert fails with -ENOENT / NotApplied.
        LivepatchOpRequest r_dup{};
        EXPECT_EQ(SysLivepatchOpExecute(LivepatchOp::RevertLast, &admin, &r_dup, &kFaultableCopyOps), kSysErrnoENOENT);
        EXPECT_EQ(r_dup.status, static_cast<u32>(lp::KpatchStatus::NotApplied));
    }

    // Unknown opcode returns -ENOSYS.
    {
        LivepatchOpRequest unk{};
        EXPECT_EQ(SysLivepatchOpExecute(static_cast<LivepatchOp>(77u), &admin, &unk, &kFaultableCopyOps),
                  kSysErrnoENOSYS);
    }

    EXPECT_TRUE(LivepatchSysReset(nullptr));
    kcfi::KcfiHostTestOverridePrologueHash(false, false);
    kcfi::KcfiHostTestSetImageText(0ULL, 0ULL, nullptr, nullptr);
}

} // namespace

int main()
{
    TestAbiLayoutAndPathValidation();
    TestCheckpointCapsJailOracleAndReap();
    TestLivepatchDualCapQuiescenceAndLifecycle();
    return ::duetos_host_test::finish_main("checkpoint_livepatch_syscall_wave22");
}
