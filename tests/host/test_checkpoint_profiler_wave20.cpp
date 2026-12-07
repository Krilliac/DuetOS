// tests/host/test_checkpoint_profiler_wave20.cpp
//
// Wave 20 Track 6 host regression test suite covering:
//   1. `kernel/proc/checkpoint.{h,cpp}` — deterministic little-endian binary
//      checkpoint/restore codec (GP regs, W^X & canonical-VA VMAs, FDs, raw &
//      zero-fill memory chunks), CRC32 corruption detection, truncated /
//      overflow / overlapping-VMA / non-canonical rejection, and restore
//      consistency verification.
//   2. `kernel/diag/profiler.{h,cpp}` — multi-frame callstack sampling
//      profiler ring wraparound, pause/resume, depth clamping, symbol lookup,
//      inclusive/self hotspot aggregation (with recursion dedup), and
//      deterministic folded-flame text report formatting.
//   3. `duetos::diag::profiler::CheckpointProfilerSelfTest()` serial log PASS
//      verification via `g_crypto_serial`.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "diag/profiler.h"
#include "proc/checkpoint.h"
#include "util/crc32.h"

#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::proc::checkpoint;
using namespace duetos::diag::profiler;

void WriteLe32(u8* dst, u32 val)
{
    dst[0] = static_cast<u8>(val & 0xFFu);
    dst[1] = static_cast<u8>((val >> 8u) & 0xFFu);
    dst[2] = static_cast<u8>((val >> 16u) & 0xFFu);
    dst[3] = static_cast<u8>((val >> 24u) & 0xFFu);
}

void WriteLe64(u8* dst, u64 val)
{
    WriteLe32(dst, static_cast<u32>(val & 0xFFFFFFFFULL));
    WriteLe32(dst + 4u, static_cast<u32>((val >> 32u) & 0xFFFFFFFFULL));
}

void RecomputeImageCrcs(std::vector<u8>& img)
{
    if (img.size() < kCheckpointHeaderWireSize)
    {
        return;
    }
    const u64 payload_len = static_cast<u64>(img.size() - kCheckpointHeaderWireSize);
    const u32 payload_crc = util::Crc32(img.data() + kCheckpointHeaderWireSize, payload_len);
    WriteLe32(img.data() + 52u, payload_crc);
    const u32 header_crc = util::Crc32(img.data(), static_cast<u64>(kCheckpointHeaderWireSize - 4u));
    WriteLe32(img.data() + 60u, header_crc);
}

void CopyPath(char (&dst)[kCheckpointFdPathCap], const char* src)
{
    std::memset(dst, 0, sizeof(dst));
    const usize n = std::strlen(src);
    const usize take = (n + 1u < kCheckpointFdPathCap) ? n : (kCheckpointFdPathCap - 1u);
    std::memcpy(dst, src, take);
    dst[take] = '\0';
}

struct SampleFixture
{
    std::unique_ptr<CheckpointSnapshot> snap;
    u8 raw_a[32] = {};
    u8 raw_b[48] = {};
};

SampleFixture BuildValidFixture()
{
    SampleFixture fx;
    fx.snap = std::make_unique<CheckpointSnapshot>();

    for (u32 i = 0u; i < sizeof(fx.raw_a); ++i)
    {
        fx.raw_a[i] = static_cast<u8>(0xA0u + i);
    }
    for (u32 i = 0u; i < sizeof(fx.raw_b); ++i)
    {
        fx.raw_b[i] = static_cast<u8>(0x30u ^ (i * 7u));
    }

    CheckpointSnapshot& s = *fx.snap;
    s.header.flags = kCheckpointFlagFrozen | kCheckpointFlagHasMemory;
    s.header.pid = 1337u;
    s.header.ppid = 42u;
    s.header.uid = 1000u;
    s.header.gid = 100u;
    s.header.vma_count = 3u;
    s.header.fd_count = 3u;
    s.header.mem_region_count = 3u;

    s.regs.rip = 0x0000000000401234ULL;
    s.regs.rsp = 0x00007FFFFFFFE800ULL;
    s.regs.rbp = 0x00007FFFFFFFE880ULL;
    s.regs.rflags = 0x0000000000000246ULL;
    s.regs.fsbase = 0x0000000000602000ULL;
    s.regs.gsbase = 0x0000000000604000ULL;
    s.regs.rax = 0x0102030405060708ULL;
    s.regs.rbx = 0x1112131415161718ULL;
    s.regs.rcx = 0x2122232425262728ULL;
    s.regs.rdx = 0x3132333435363738ULL;
    s.regs.rsi = 0x4142434445464748ULL;
    s.regs.rdi = 0x5152535455565758ULL;
    s.regs.r8 = 0x6162636465666768ULL;
    s.regs.r9 = 0x7172737475767778ULL;
    s.regs.r10 = 0x8182838485868788ULL;
    s.regs.r11 = 0x9192939495969798ULL;
    s.regs.r12 = 0xA1A2A3A4A5A6A7A8ULL;
    s.regs.r13 = 0xB1B2B3B4B5B6B7B8ULL;
    s.regs.r14 = 0xC1C2C3C4C5C6C7C8ULL;
    s.regs.r15 = 0xD1D2D3D4D5D6D7D8ULL;

    s.vmas[0] = {0x0000000000400000ULL, 0x8000ULL, kVmaProtRead | kVmaProtExec, kVmaFlagPrivate};
    s.vmas[1] = {0x0000000000600000ULL, 0x10000ULL, kVmaProtRead | kVmaProtWrite,
                 kVmaFlagPrivate | kVmaFlagAnonymous | kVmaFlagHeap};
    s.vmas[2] = {0x00007FFFFFFF0000ULL, 0x10000ULL, kVmaProtRead | kVmaProtWrite,
                 kVmaFlagPrivate | kVmaFlagAnonymous | kVmaFlagStack};

    s.fds[0].fd = 0;
    s.fds[0].kind = static_cast<u32>(FdKind::Console);
    s.fds[0].flags = 0x01u;
    s.fds[0].offset = 0u;
    CopyPath(s.fds[0].path, "/dev/console");

    s.fds[1].fd = 3;
    s.fds[1].kind = static_cast<u32>(FdKind::RegularFile);
    s.fds[1].flags = 0x02u;
    s.fds[1].offset = 4096ULL;
    CopyPath(s.fds[1].path, "/var/data/state.bin");

    s.fds[2].fd = 7;
    s.fds[2].kind = static_cast<u32>(FdKind::PipeRead);
    s.fds[2].flags = 0x04u;
    s.fds[2].offset = 0u;
    CopyPath(s.fds[2].path, "pipe:[901]");

    s.mem_chunks[0].vaddr = 0x0000000000600000ULL;
    s.mem_chunks[0].length = static_cast<u32>(sizeof(fx.raw_a));
    s.mem_chunks[0].flags = kMemChunkFlagRaw;
    s.mem_chunks[0].data = fx.raw_a;

    s.mem_chunks[1].vaddr = 0x0000000000602000ULL;
    s.mem_chunks[1].length = 4096u;
    s.mem_chunks[1].flags = kMemChunkFlagZeroFill;
    s.mem_chunks[1].data = nullptr;

    s.mem_chunks[2].vaddr = 0x00007FFFFFFFE800ULL;
    s.mem_chunks[2].length = static_cast<u32>(sizeof(fx.raw_b));
    s.mem_chunks[2].flags = kMemChunkFlagRaw;
    s.mem_chunks[2].data = fx.raw_b;

    return fx;
}

// ===========================================================================
// 1. Checkpoint Round-Trip, Determinism, & Restore Consistency Verification
// ===========================================================================
void TestCheckpointRoundTripAndConsistency()
{
    SampleFixture fx = BuildValidFixture();
    const u64 expected_size = CheckpointEncodedSize(*fx.snap);
    EXPECT_TRUE(expected_size > kCheckpointHeaderWireSize);

    // Too-small output buffer must be rejected cleanly.
    std::vector<u8> tiny(static_cast<usize>(expected_size - 1u), 0u);
    usize written = 999u;
    EXPECT_EQ(CheckpointEncode(*fx.snap, tiny.data(), tiny.size(), &written), CheckpointStatus::BufferTooSmall);
    EXPECT_EQ(written, 0u);

    std::vector<u8> img1(static_cast<usize>(expected_size), 0xCCu);
    std::vector<u8> img2(static_cast<usize>(expected_size), 0x55u);
    usize w1 = 0u;
    usize w2 = 0u;
    EXPECT_EQ(CheckpointEncode(*fx.snap, img1.data(), img1.size(), &w1), CheckpointStatus::Ok);
    EXPECT_EQ(CheckpointEncode(*fx.snap, img2.data(), img2.size(), &w2), CheckpointStatus::Ok);
    EXPECT_EQ(w1, static_cast<usize>(expected_size));
    EXPECT_EQ(w2, w1);
    EXPECT_EQ(std::memcmp(img1.data(), img2.data(), w1), 0);

    // Little-endian magic bytes for 0x44434B50 ("DKCP").
    EXPECT_EQ(img1[0], static_cast<u8>(0x50u));
    EXPECT_EQ(img1[1], static_cast<u8>(0x4Bu));
    EXPECT_EQ(img1[2], static_cast<u8>(0x43u));
    EXPECT_EQ(img1[3], static_cast<u8>(0x44u));

    CheckpointHeader hdr{};
    EXPECT_EQ(CheckpointValidate(img1.data(), w1, &hdr), CheckpointStatus::Ok);
    EXPECT_EQ(hdr.magic, kCheckpointMagic);
    EXPECT_EQ(hdr.version, kCheckpointVersion);
    EXPECT_EQ(hdr.pid, 1337u);
    EXPECT_EQ(hdr.ppid, 42u);
    EXPECT_EQ(hdr.uid, 1000u);
    EXPECT_EQ(hdr.gid, 100u);
    EXPECT_EQ(hdr.vma_count, 3u);
    EXPECT_EQ(hdr.fd_count, 3u);
    EXPECT_EQ(hdr.mem_region_count, 3u);
    EXPECT_EQ(hdr.payload_bytes, expected_size - kCheckpointHeaderWireSize);

    auto decoded = std::make_unique<CheckpointSnapshot>();
    EXPECT_EQ(CheckpointDecode(img1.data(), w1, decoded.get()), CheckpointStatus::Ok);

    CheckpointDiff diff{};
    EXPECT_EQ(CheckpointVerifyRestoreConsistency(*fx.snap, *decoded, &diff), CheckpointStatus::Ok);
    EXPECT_EQ(diff.status, CheckpointStatus::Ok);
    EXPECT_EQ(decoded->regs.r15, 0xD1D2D3D4D5D6D7D8ULL);
    EXPECT_EQ(decoded->mem_chunks[1].data, nullptr);
    EXPECT_EQ(decoded->mem_chunks[1].data_crc32, 0u);
    EXPECT_TRUE(decoded->mem_chunks[0].data != nullptr);
    EXPECT_EQ(std::memcmp(decoded->mem_chunks[0].data, fx.raw_a, sizeof(fx.raw_a)), 0);
    EXPECT_EQ(std::memcmp(decoded->mem_chunks[2].data, fx.raw_b, sizeof(fx.raw_b)), 0);
    EXPECT_STREQ(decoded->fds[1].path, "/var/data/state.bin");

    // Verify consistency mismatch detection across every section.
    decoded->regs.rcx ^= 1ULL;
    EXPECT_EQ(CheckpointVerifyRestoreConsistency(*fx.snap, *decoded, &diff), CheckpointStatus::RegsMismatch);
    decoded->regs.rcx ^= 1ULL;

    decoded->vmas[2].prot = kVmaProtRead;
    EXPECT_EQ(CheckpointVerifyRestoreConsistency(*fx.snap, *decoded, &diff), CheckpointStatus::VmaMismatch);
    EXPECT_EQ(diff.index, 2u);
    decoded->vmas[2].prot = kVmaProtRead | kVmaProtWrite;

    decoded->fds[1].offset += 1u;
    EXPECT_EQ(CheckpointVerifyRestoreConsistency(*fx.snap, *decoded, &diff), CheckpointStatus::FdMismatch);
    EXPECT_EQ(diff.index, 1u);
    decoded->fds[1].offset -= 1u;

    u8 altered_b[sizeof(fx.raw_b)];
    std::memcpy(altered_b, fx.raw_b, sizeof(fx.raw_b));
    altered_b[17] ^= 0x80u;
    const u8* orig_ptr = decoded->mem_chunks[2].data;
    decoded->mem_chunks[2].data = altered_b;
    EXPECT_EQ(CheckpointVerifyRestoreConsistency(*fx.snap, *decoded, &diff), CheckpointStatus::MemMismatch);
    EXPECT_EQ(diff.index, 2u);
    decoded->mem_chunks[2].data = orig_ptr;

    decoded->header.pid = 9999u;
    EXPECT_EQ(CheckpointVerifyRestoreConsistency(*fx.snap, *decoded, &diff), CheckpointStatus::MetaMismatch);
}

// ===========================================================================
// 2. CRC32 Corruption Detection (Header, Payload, & Per-Chunk)
// ===========================================================================
void TestCheckpointCrcCorruption()
{
    SampleFixture fx = BuildValidFixture();
    const usize sz = static_cast<usize>(CheckpointEncodedSize(*fx.snap));
    std::vector<u8> img(sz, 0u);
    usize written = 0u;
    EXPECT_EQ(CheckpointEncode(*fx.snap, img.data(), img.size(), &written), CheckpointStatus::Ok);

    // Corrupting any header byte (magic, pid, payload_bytes, payload_crc, header_crc)
    // must fail HeaderCrcMismatch BEFORE any field is trusted.
    const usize header_offsets[] = {0u, 12u, 28u, 44u, 52u, 60u, 63u};
    for (usize off : header_offsets)
    {
        std::vector<u8> bad = img;
        bad[off] ^= 0x01u;
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::HeaderCrcMismatch);
    }

    // Corrupting any payload byte (regs, VMA, FD, chunk payload) must fail PayloadCrcMismatch.
    const usize payload_offsets[] = {
        kCheckpointHeaderWireSize,
        kCheckpointHeaderWireSize + kCheckpointRegsWireSize,
        kCheckpointHeaderWireSize + kCheckpointRegsWireSize + 3u * kCheckpointVmaWireSize + 24u,
        written - 1u,
    };
    for (usize off : payload_offsets)
    {
        std::vector<u8> bad = img;
        bad[off] ^= 0x80u;
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::PayloadCrcMismatch);
    }

    // Even if an attacker recomputes payload+header CRCs after altering a raw
    // chunk's data_crc32 field, per-chunk CRC verification catches it.
    {
        std::vector<u8> bad = img;
        const usize chunk0_off = kCheckpointHeaderWireSize + kCheckpointRegsWireSize + 3u * kCheckpointVmaWireSize +
                                 3u * kCheckpointFdWireSize;
        bad[chunk0_off + 16u] ^= 0x5Au; // data_crc32
        RecomputeImageCrcs(bad);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::ChunkCrcMismatch);
    }
}

// ===========================================================================
// 3. Truncated, Overflow, Overlapping-VMA, W^X, & Non-Canonical Rejection
// ===========================================================================
void TestCheckpointRejectionMatrix()
{
    SampleFixture fx = BuildValidFixture();
    const usize sz = static_cast<usize>(CheckpointEncodedSize(*fx.snap));
    std::vector<u8> img(sz, 0u);
    usize written = 0u;
    EXPECT_EQ(CheckpointEncode(*fx.snap, img.data(), img.size(), &written), CheckpointStatus::Ok);

    // Null & truncated buffers.
    EXPECT_EQ(CheckpointValidate(nullptr, 128u), CheckpointStatus::InvalidArg);
    EXPECT_EQ(CheckpointValidate(img.data(), 0u), CheckpointStatus::Truncated);
    EXPECT_EQ(CheckpointValidate(img.data(), kCheckpointHeaderWireSize - 1u), CheckpointStatus::Truncated);
    EXPECT_EQ(CheckpointValidate(img.data(), kCheckpointHeaderWireSize), CheckpointStatus::Truncated);
    EXPECT_EQ(CheckpointValidate(img.data(), written - 1u), CheckpointStatus::Truncated);

    // Trailing garbage past declared payload_bytes.
    {
        std::vector<u8> extended = img;
        extended.push_back(0x00u);
        EXPECT_EQ(CheckpointValidate(extended.data(), extended.size()), CheckpointStatus::SizeMismatch);
    }

    // Overflowing payload_bytes in header with forged valid header CRC.
    {
        std::vector<u8> bad = img;
        WriteLe64(bad.data() + 44u, 0xFFFFFFFFFFFFFFFFULL);
        const u32 hcrc = util::Crc32(bad.data(), static_cast<u64>(kCheckpointHeaderWireSize - 4u));
        WriteLe32(bad.data() + 60u, hcrc);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::Truncated);
    }

    // Bad magic / unsupported version / invalid flags / count overflow (all with valid CRCs).
    {
        std::vector<u8> bad = img;
        WriteLe32(bad.data() + 0u, 0xDEADBEEFu);
        RecomputeImageCrcs(bad);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::InvalidMagic);
    }
    {
        std::vector<u8> bad = img;
        WriteLe32(bad.data() + 4u, 2u);
        RecomputeImageCrcs(bad);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::UnsupportedVersion);
    }
    {
        std::vector<u8> bad = img;
        WriteLe32(bad.data() + 8u, 0x80000000u);
        RecomputeImageCrcs(bad);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::InvalidFlags);
    }
    {
        std::vector<u8> bad = img;
        WriteLe32(bad.data() + 28u, kMaxVmas + 1u);
        RecomputeImageCrcs(bad);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::CountOutOfBounds);
    }
    {
        std::vector<u8> bad = img;
        WriteLe32(bad.data() + 32u, 0xFFFFFFFFu);
        RecomputeImageCrcs(bad);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::CountOutOfBounds);
    }
    {
        std::vector<u8> bad = img;
        WriteLe32(bad.data() + 36u, kMaxMemChunks + 1u);
        RecomputeImageCrcs(bad);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::CountOutOfBounds);
    }

    // Wire-level overlapping VMA injection (with recomputed CRCs).
    {
        std::vector<u8> bad = img;
        const usize vma1_off = kCheckpointHeaderWireSize + kCheckpointRegsWireSize + kCheckpointVmaWireSize;
        WriteLe64(bad.data() + vma1_off + 0u, 0x0000000000404000ULL); // overlaps vma[0] [0x400000, 0x408000)
        RecomputeImageCrcs(bad);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::OverlappingVma);
    }

    // Wire-level W^X violation injection.
    {
        std::vector<u8> bad = img;
        const usize vma0_off = kCheckpointHeaderWireSize + kCheckpointRegsWireSize;
        WriteLe32(bad.data() + vma0_off + 16u, kVmaProtRead | kVmaProtWrite | kVmaProtExec);
        RecomputeImageCrcs(bad);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::WxViolation);
    }

    // Wire-level non-canonical user VA in VMA (kernel higher-half & straddling ceiling).
    {
        std::vector<u8> bad = img;
        const usize vma0_off = kCheckpointHeaderWireSize + kCheckpointRegsWireSize;
        WriteLe64(bad.data() + vma0_off + 0u, 0xFFFF800000400000ULL);
        RecomputeImageCrcs(bad);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::NonCanonicalAddress);
    }
    {
        std::vector<u8> bad = img;
        const usize vma2_off = kCheckpointHeaderWireSize + kCheckpointRegsWireSize + 2u * kCheckpointVmaWireSize;
        WriteLe64(bad.data() + vma2_off + 0u, 0x00007FFFFFFF8000ULL);
        WriteLe64(bad.data() + vma2_off + 8u, 0x10000ULL); // overflows past 0x0000800000000000
        RecomputeImageCrcs(bad);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::NonCanonicalAddress);
    }

    // Wire-level non-canonical RIP.
    {
        std::vector<u8> bad = img;
        WriteLe64(bad.data() + kCheckpointHeaderWireSize + 0u, 0x0000800000000000ULL);
        RecomputeImageCrcs(bad);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::NonCanonicalAddress);
    }

    // Wire-level duplicate FD & unterminated FD path.
    {
        std::vector<u8> bad = img;
        const usize fd1_off =
            kCheckpointHeaderWireSize + kCheckpointRegsWireSize + 3u * kCheckpointVmaWireSize + kCheckpointFdWireSize;
        WriteLe32(bad.data() + fd1_off + 0u, 0u); // duplicates fd[0] == 0
        RecomputeImageCrcs(bad);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::DuplicateFd);
    }
    {
        std::vector<u8> bad = img;
        const usize fd0_off = kCheckpointHeaderWireSize + kCheckpointRegsWireSize + 3u * kCheckpointVmaWireSize;
        std::memset(bad.data() + fd0_off + 24u, 'A', kCheckpointFdPathCap); // no NUL terminator
        RecomputeImageCrcs(bad);
        EXPECT_EQ(CheckpointValidate(bad.data(), bad.size()), CheckpointStatus::InvalidFd);
    }

    // Snapshot-level rejection of chunk outside any VMA & overlapping chunks.
    {
        SampleFixture fx2 = BuildValidFixture();
        fx2.snap->mem_chunks[0].vaddr = 0x0000000000500000ULL; // unmapped gap
        EXPECT_EQ(CheckpointValidateSnapshot(*fx2.snap), CheckpointStatus::ChunkOutsideVma);
    }
    {
        SampleFixture fx2 = BuildValidFixture();
        fx2.snap->mem_chunks[1].vaddr = 0x0000000000600010ULL; // overlaps chunk[0] [0x600000, 0x600020)
        EXPECT_EQ(CheckpointValidateSnapshot(*fx2.snap), CheckpointStatus::OverlappingMemChunk);
    }
    {
        SampleFixture fx2 = BuildValidFixture();
        fx2.snap->vmas[0].base = 0x0000000000400123ULL; // unaligned
        EXPECT_EQ(CheckpointValidateSnapshot(*fx2.snap), CheckpointStatus::InvalidVma);
    }
    EXPECT_STREQ(CheckpointStatusName(CheckpointStatus::WxViolation), "WxViolation");
}

// ===========================================================================
// 4. Sampling Profiler Ring Wraparound, Clamping, & Pause/Resume
// ===========================================================================
void TestProfilerRingWraparound()
{
    auto session = std::make_unique<ProfilerSession>();
    ProfilerSessionReset(session.get());
    EXPECT_TRUE(ProfilerIsActive(session.get()));
    EXPECT_EQ(ProfilerTotalSamples(session.get()), 0ULL);
    EXPECT_EQ(ProfilerLiveCount(session.get()), 0u);

    // Reject invalid / zero-only samples.
    const u64 zeros[2] = {0u, 0u};
    EXPECT_FALSE(ProfilerRecordSample(nullptr, 0u, 1u, 1u, zeros, 2u));
    EXPECT_FALSE(ProfilerRecordSample(session.get(), 0u, 1u, 1u, nullptr, 1u));
    EXPECT_FALSE(ProfilerRecordSample(session.get(), 0u, 1u, 1u, zeros, 0u));
    EXPECT_FALSE(ProfilerRecordSample(session.get(), 0u, 1u, 1u, zeros, 2u));

    // Pause blocks recording; resume re-enables.
    const u64 valid_stack[2] = {0x401000ULL, 0x400500ULL};
    ProfilerSetActive(session.get(), false);
    EXPECT_FALSE(ProfilerIsActive(session.get()));
    EXPECT_FALSE(ProfilerRecordSample(session.get(), 0u, 1u, 10u, valid_stack, 2u));
    EXPECT_EQ(ProfilerTotalSamples(session.get()), 0ULL);
    ProfilerSetActive(session.get(), true);

    // Depth > kProfilerMaxFrames clamps cleanly to kProfilerMaxFrames.
    const u64 deep_stack[12] = {
        0x1001ULL, 0x1002ULL, 0x1003ULL, 0x1004ULL, 0x1005ULL, 0x1006ULL,
        0x1007ULL, 0x1008ULL, 0x1009ULL, 0x100AULL, 0x100BULL, 0x100CULL,
    };
    EXPECT_TRUE(ProfilerRecordSample(session.get(), 2u, 77u, 50ULL, deep_stack, 12u));
    ProfilerSample one[2]{};
    EXPECT_EQ(ProfilerSnapshotSamples(session.get(), one, 2u), 1u);
    EXPECT_EQ(one[0].depth, static_cast<u8>(kProfilerMaxFrames));
    EXPECT_EQ(one[0].frames[0], 0x1001ULL);
    EXPECT_EQ(one[0].frames[kProfilerMaxFrames - 1u], 0x1008ULL);

    // Reset and push kProfilerMaxSamples + 40 samples to verify wraparound.
    ProfilerSessionReset(session.get());
    constexpr u32 kTotal = kProfilerMaxSamples + 40u;
    for (u32 i = 0u; i < kTotal; ++i)
    {
        const u64 pcs[2] = {0x500000ULL + static_cast<u64>(i), 0x400000ULL};
        EXPECT_TRUE(ProfilerRecordSample(session.get(), i % 4u, 100u + (i % 7u), 1000ULL + i, pcs, 2u));
    }

    EXPECT_EQ(ProfilerTotalSamples(session.get()), static_cast<u64>(kTotal));
    EXPECT_EQ(ProfilerLiveCount(session.get()), kProfilerMaxSamples);

    std::vector<ProfilerSample> snap(kProfilerMaxSamples);
    const u32 copied = ProfilerSnapshotSamples(session.get(), snap.data(), kProfilerMaxSamples);
    EXPECT_EQ(copied, kProfilerMaxSamples);

    for (u32 i = 0u; i < copied; ++i)
    {
        const u32 orig_idx = 40u + i;
        EXPECT_EQ(snap[i].tick, 1000ULL + orig_idx);
        EXPECT_EQ(snap[i].cpu_id, orig_idx % 4u);
        EXPECT_EQ(snap[i].pid, 100u + (orig_idx % 7u));
        EXPECT_EQ(snap[i].depth, static_cast<u8>(2u));
        EXPECT_EQ(snap[i].frames[0], 0x500000ULL + static_cast<u64>(orig_idx));
        EXPECT_EQ(snap[i].frames[1], 0x400000ULL);
    }
}

// ===========================================================================
// 5. Symbol Resolution, Recursion-Safe Hotspot Folding, & Report Formatting
// ===========================================================================
void TestProfilerSymbolsHotspotsAndReport()
{
    auto session = std::make_unique<ProfilerSession>();
    ProfilerSessionReset(session.get());

    // Reject invalid symbol registrations.
    EXPECT_FALSE(ProfilerRegisterSymbol(session.get(), 0u, 0x100ULL, "zero_addr"));
    EXPECT_FALSE(ProfilerRegisterSymbol(session.get(), 0x1000ULL, 0u, "zero_size"));
    EXPECT_FALSE(ProfilerRegisterSymbol(session.get(), 0x1000ULL, 0x100ULL, nullptr));
    EXPECT_FALSE(ProfilerRegisterSymbol(session.get(), 0x1000ULL, 0x100ULL, ""));
    EXPECT_FALSE(ProfilerRegisterSymbol(session.get(), 0xFFFFFFFFFFFFFFF0ULL, 0x100ULL, "wrap"));

    // Register symbols including tightest-enclosing nested range.
    EXPECT_TRUE(ProfilerRegisterSymbol(session.get(), 0x1000ULL, 0x1000ULL, "kernel_outer")); // idx 0
    EXPECT_TRUE(ProfilerRegisterSymbol(session.get(), 0x1200ULL, 0x100ULL, "hot_inner"));     // idx 1
    EXPECT_TRUE(ProfilerRegisterSymbol(session.get(), 0x3000ULL, 0x200ULL, "recursive_fn"));  // idx 2
    EXPECT_TRUE(ProfilerRegisterSymbol(session.get(), 0x4000ULL, 0x200ULL, "root_dispatch")); // idx 3
    EXPECT_EQ(ProfilerSymbolCount(session.get()), 4u);

    u64 off = 0u;
    EXPECT_EQ(ProfilerResolveAddress(session.get(), 0x1248ULL, &off), 1);
    EXPECT_EQ(off, 0x48ULL);
    EXPECT_EQ(ProfilerResolveAddress(session.get(), 0x1050ULL, &off), 0);
    EXPECT_EQ(off, 0x50ULL);
    EXPECT_EQ(ProfilerResolveAddress(session.get(), 0x9999ULL, &off), -1);

    // 5 samples: root_dispatch -> recursive_fn -> recursive_fn -> hot_inner (leaf)
    // `recursive_fn` appears twice per sample and MUST count only once per sample in inclusive_hits!
    const u64 s_rec[4] = {0x1220ULL, 0x3050ULL, 0x3080ULL, 0x4010ULL};
    for (u32 i = 0u; i < 5u; ++i)
    {
        EXPECT_TRUE(ProfilerRecordSample(session.get(), 0u, 1u, i, s_rec, 4u));
    }

    // 3 samples: root_dispatch -> recursive_fn (leaf)
    const u64 s_mid[2] = {0x3020ULL, 0x4010ULL};
    for (u32 i = 0u; i < 3u; ++i)
    {
        EXPECT_TRUE(ProfilerRecordSample(session.get(), 1u, 1u, 10u + i, s_mid, 2u));
    }

    // 2 samples: root_dispatch -> unresolved 0xDEAD10 (leaf)
    const u64 s_unk[2] = {0xDEAD10ULL, 0x4010ULL};
    for (u32 i = 0u; i < 2u; ++i)
    {
        EXPECT_TRUE(ProfilerRecordSample(session.get(), 0u, 2u, 20u + i, s_unk, 2u));
    }

    ProfilerHotspot top[8]{};
    const u32 count = ProfilerFoldTop(session.get(), top, 8u);
    EXPECT_EQ(count, 4u);

    // Expected order by self_hits desc:
    //   0: hot_inner (idx 1)     self=5, incl=5
    //   1: recursive_fn (idx 2)  self=3, incl=8  (5 deduped + 3)
    //   2: [unknown] (idx -1)    self=2, incl=2
    //   3: root_dispatch (idx 3) self=0, incl=10
    EXPECT_EQ(top[0].symbol_idx, 1);
    EXPECT_EQ(top[0].self_hits, 5u);
    EXPECT_EQ(top[0].inclusive_hits, 5u);

    EXPECT_EQ(top[1].symbol_idx, 2);
    EXPECT_EQ(top[1].self_hits, 3u);
    EXPECT_EQ(top[1].inclusive_hits, 8u);

    EXPECT_EQ(top[2].symbol_idx, -1);
    EXPECT_EQ(top[2].self_hits, 2u);
    EXPECT_EQ(top[2].inclusive_hits, 2u);

    EXPECT_EQ(top[3].symbol_idx, 3);
    EXPECT_EQ(top[3].self_hits, 0u);
    EXPECT_EQ(top[3].inclusive_hits, 10u);

    // Deterministic folded text report formatting.
    char report1[2048] = {};
    char report2[2048] = {};
    const u32 len1 = ProfilerFormatReport(session.get(), report1, static_cast<u32>(sizeof(report1)));
    const u32 len2 = ProfilerFormatReport(session.get(), report2, static_cast<u32>(sizeof(report2)));
    EXPECT_TRUE(len1 > 0u);
    EXPECT_EQ(len1, len2);
    EXPECT_STREQ(report1, report2);

    const std::string text(report1);
    EXPECT_NE(text.find("# profiler samples=10 total=10 symbols=4\n"), std::string::npos);
    EXPECT_NE(text.find("# hotspots\n"), std::string::npos);
    EXPECT_NE(text.find("hot_inner self=5 incl=5\n"), std::string::npos);
    EXPECT_NE(text.find("recursive_fn self=3 incl=8\n"), std::string::npos);
    EXPECT_NE(text.find("[unknown] self=2 incl=2\n"), std::string::npos);
    EXPECT_NE(text.find("root_dispatch self=0 incl=10\n"), std::string::npos);
    EXPECT_NE(text.find("# folded\n"), std::string::npos);
    EXPECT_NE(text.find("root_dispatch;recursive_fn;recursive_fn;hot_inner 5\n"), std::string::npos);
    EXPECT_NE(text.find("root_dispatch;recursive_fn 3\n"), std::string::npos);
    EXPECT_NE(text.find("root_dispatch;0xdead10 2\n"), std::string::npos);

    // Truncation safety on tiny output buffers.
    char tiny[16] = {};
    const u32 tiny_len = ProfilerFormatReport(session.get(), tiny, static_cast<u32>(sizeof(tiny)));
    EXPECT_EQ(tiny_len, 15u);
    EXPECT_EQ(tiny[15], '\0');

    char one_byte[1] = {'X'};
    EXPECT_EQ(ProfilerFormatReport(session.get(), one_byte, 1u), 0u);
    EXPECT_EQ(one_byte[0], '\0');

    // Fill symbol table to capacity and verify overflow rejection.
    ProfilerSessionReset(session.get());
    for (u32 i = 0u; i < kProfilerMaxSymbols; ++i)
    {
        const std::string nm = "sym_" + std::to_string(i);
        EXPECT_TRUE(
            ProfilerRegisterSymbol(session.get(), 0x10000ULL + static_cast<u64>(i) * 0x100ULL, 0x80ULL, nm.c_str()));
    }
    EXPECT_EQ(ProfilerSymbolCount(session.get()), kProfilerMaxSymbols);
    EXPECT_FALSE(ProfilerRegisterSymbol(session.get(), 0x90000ULL, 0x80ULL, "sym_overflow"));
}

// ===========================================================================
// 6. Boot Self-Test `CheckpointProfilerSelfTest()` Serial Verification
// ===========================================================================
void TestCheckpointProfilerSelfTest()
{
    g_crypto_serial.clear();
    CheckpointProfilerSelfTest();

    EXPECT_NE(g_crypto_serial.find("[checkpoint-profiler-selftest] PASS (checkpoint-codec)\n"), std::string::npos);
    EXPECT_NE(g_crypto_serial.find("[checkpoint-profiler-selftest] PASS (sampling-profiler)\n"), std::string::npos);
    EXPECT_NE(g_crypto_serial.find("[checkpoint-profiler-selftest] PASS (all)\n"), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
}

} // namespace

int main()
{
    TestCheckpointRoundTripAndConsistency();
    TestCheckpointCrcCorruption();
    TestCheckpointRejectionMatrix();
    TestProfilerRingWraparound();
    TestProfilerSymbolsHotspotsAndReport();
    TestCheckpointProfilerSelfTest();
    return duetos_host_test::finish_main("checkpoint_profiler_wave20");
}
