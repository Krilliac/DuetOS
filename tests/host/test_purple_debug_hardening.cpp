// tests/host/test_purple_debug_hardening.cpp
//
// Hosted ASan+UBSan regression tests for the live x86_64-debug `--run-purple`
// hardening fixes:
//   1. AttackBranchNopPatch 2-byte (`70..7F rel8`) and 6-byte (`0F 80..8F
//      rel32`, emitted by Clang-18 `-mrelax-all` in Debug builds) Jcc length
//      decoding, full-width NOP patching, exact byte restoration, and fail-
//      closed rejection on truncated/non-Jcc buffers.
//   2. DumpHexRegionSafe flanking window underflow saturation (`cr2 < 32`,
//      including `cr2 == 0` previously wrapping to `0xFFFFFFFFFFFFFFE0`),
//      UINT64_MAX wraparound clamping, and 4 KiB page-boundary line clamping.

#include "diag/hexdump.h"
#include "host_test_helper.h"
#include "security/attack_sim.h"

#include <cstring>

using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::core::ClampHexDumpLineLength;
using duetos::core::ComputeFlankingDumpWindow;
using duetos::core::HexDumpStepWraps;
using duetos::core::HexDumpWindow;
using duetos::core::kMaxRegionDumpBytes;
using duetos::security::AttackSimApplyBranchNopPatch;
using duetos::security::AttackSimBranchPatchSnapshot;
using duetos::security::AttackSimJccInstructionLength;
using duetos::security::AttackSimRestoreBranchNopPatch;
using duetos::security::kAttackSimMaxJccPatchBytes;

static void TestAttackBranchNopPatchShort2Byte()
{
    // Release-style short `je +3` (`74 03`) followed by `xor eax, eax; ret`.
    u8 code[5] = {0x74u, 0x03u, 0x31u, 0xC0u, 0xC3u};
    const u8 orig[5] = {0x74u, 0x03u, 0x31u, 0xC0u, 0xC3u};

    EXPECT_EQ(AttackSimJccInstructionLength(code, 2), 2u);
    EXPECT_EQ(AttackSimJccInstructionLength(code, sizeof(code)), 2u);

    AttackSimBranchPatchSnapshot snap{};
    EXPECT_TRUE(AttackSimApplyBranchNopPatch(code, 2, &snap));
    EXPECT_EQ(snap.len, 2u);
    EXPECT_EQ(snap.saved[0], 0x74u);
    EXPECT_EQ(snap.saved[1], 0x03u);
    // Both Jcc bytes are NOPed; trailing instructions stay untouched.
    EXPECT_EQ(code[0], 0x90u);
    EXPECT_EQ(code[1], 0x90u);
    EXPECT_EQ(code[2], 0x31u);
    EXPECT_EQ(code[3], 0xC0u);
    EXPECT_EQ(code[4], 0xC3u);

    EXPECT_TRUE(AttackSimRestoreBranchNopPatch(code, 2, &snap));
    EXPECT_EQ(snap.len, 0u);
    EXPECT_EQ(std::memcmp(code, orig, sizeof(code)), 0);
    // Double restore must fail closed.
    EXPECT_FALSE(AttackSimRestoreBranchNopPatch(code, 2, &snap));
}

static void TestAttackBranchNopPatchNear6Byte()
{
    // Exact Clang-18 x86_64-debug (`-mrelax-all`) encoding of
    // `je AttackSimGatedAccess_fail`: `0F 84 03 00 00 00` followed by
    // `31 C0 C3` (`xor eax, eax; ret`). Previously, patching only 2 bytes
    // left `03 00 00 00` (`add eax, [rax]`) right after `xor eax, eax; cpuid`
    // and faulted at CR2=0.
    u8 code[9] = {0x0Fu, 0x84u, 0x03u, 0x00u, 0x00u, 0x00u, 0x31u, 0xC0u, 0xC3u};
    const u8 orig[9] = {0x0Fu, 0x84u, 0x03u, 0x00u, 0x00u, 0x00u, 0x31u, 0xC0u, 0xC3u};

    EXPECT_EQ(AttackSimJccInstructionLength(code, 6), 6u);
    EXPECT_EQ(AttackSimJccInstructionLength(code, sizeof(code)), 6u);

    AttackSimBranchPatchSnapshot snap{};
    EXPECT_TRUE(AttackSimApplyBranchNopPatch(code, 6, &snap));
    EXPECT_EQ(snap.len, 6u);
    for (u32 i = 0; i < 6; ++i)
    {
        EXPECT_EQ(snap.saved[i], orig[i]);
        EXPECT_EQ(code[i], 0x90u);
    }
    // Trailing `xor eax, eax; ret` untouched.
    EXPECT_EQ(code[6], 0x31u);
    EXPECT_EQ(code[7], 0xC0u);
    EXPECT_EQ(code[8], 0xC3u);

    // Restore rejects truncated span before restoring full 6-byte span.
    EXPECT_FALSE(AttackSimRestoreBranchNopPatch(code, 5, &snap));
    EXPECT_EQ(snap.len, 6u);

    EXPECT_TRUE(AttackSimRestoreBranchNopPatch(code, 6, &snap));
    EXPECT_EQ(snap.len, 0u);
    for (u32 i = 0; i < kAttackSimMaxJccPatchBytes; ++i)
    {
        EXPECT_EQ(snap.saved[i], 0u);
    }
    EXPECT_EQ(std::memcmp(code, orig, sizeof(code)), 0);
}

static void TestAttackBranchNopPatchOpcodeRangeAndRejection()
{
    // Every short Jcc (0x70..0x7F) decodes to 2 bytes; every near Jcc
    // (0x0F 0x80..0x8F) decodes to 6 bytes.
    for (u32 op = 0x70u; op <= 0x7Fu; ++op)
    {
        const u8 buf[2] = {static_cast<u8>(op), 0x05u};
        EXPECT_EQ(AttackSimJccInstructionLength(buf, sizeof(buf)), 2u);
    }
    for (u32 op = 0x80u; op <= 0x8Fu; ++op)
    {
        const u8 buf[6] = {0x0Fu, static_cast<u8>(op), 0x03u, 0x00u, 0x00u, 0x00u};
        EXPECT_EQ(AttackSimJccInstructionLength(buf, sizeof(buf)), 6u);
    }

    // Truncated buffers, null pointers, and non-Jcc opcodes fail closed
    // without mutating the target buffer.
    u8 near_trunc[5] = {0x0Fu, 0x84u, 0x03u, 0x00u, 0x00u};
    u8 short_trunc[1] = {0x74u};
    u8 non_jcc_jmp[6] = {0xE9u, 0x03u, 0x00u, 0x00u, 0x00u, 0xC3u};
    u8 non_jcc_0f[6] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u, 0xC3u};
    u8 non_jcc_nop[2] = {0x90u, 0x90u};

    EXPECT_EQ(AttackSimJccInstructionLength(nullptr, 6), 0u);
    EXPECT_EQ(AttackSimJccInstructionLength(near_trunc, 0), 0u);
    EXPECT_EQ(AttackSimJccInstructionLength(short_trunc, 1), 0u);
    EXPECT_EQ(AttackSimJccInstructionLength(near_trunc, 5), 0u);
    EXPECT_EQ(AttackSimJccInstructionLength(non_jcc_jmp, sizeof(non_jcc_jmp)), 0u);
    EXPECT_EQ(AttackSimJccInstructionLength(non_jcc_0f, sizeof(non_jcc_0f)), 0u);
    EXPECT_EQ(AttackSimJccInstructionLength(non_jcc_nop, sizeof(non_jcc_nop)), 0u);

    AttackSimBranchPatchSnapshot snap{};
    EXPECT_FALSE(AttackSimApplyBranchNopPatch(nullptr, 6, &snap));
    EXPECT_FALSE(AttackSimApplyBranchNopPatch(near_trunc, sizeof(near_trunc), nullptr));
    EXPECT_FALSE(AttackSimApplyBranchNopPatch(near_trunc, sizeof(near_trunc), &snap));
    EXPECT_EQ(near_trunc[0], 0x0Fu);
    EXPECT_EQ(near_trunc[1], 0x84u);
    EXPECT_EQ(snap.len, 0u);

    EXPECT_FALSE(AttackSimApplyBranchNopPatch(non_jcc_jmp, sizeof(non_jcc_jmp), &snap));
    EXPECT_EQ(non_jcc_jmp[0], 0xE9u);
    EXPECT_EQ(snap.len, 0u);
}

static void TestHexDumpFlankingWindowBounds()
{
    // Regression: cr2 == 0 previously computed `(0 - 32) & ~0xF` =
    // `0xFFFFFFFFFFFFFFE0`, which passed PlausibleKernelAddress and triggered
    // a recursive #PF inside DumpHexRegionSafe.
    {
        const HexDumpWindow w = ComputeFlankingDumpWindow(0ULL, 32ULL, 96u);
        EXPECT_EQ(w.start, 0ULL);
        EXPECT_EQ(w.len, 96u);
    }
    {
        const HexDumpWindow w = ComputeFlankingDumpWindow(0x10ULL, 32ULL, 96u);
        EXPECT_EQ(w.start, 0ULL);
        EXPECT_EQ(w.len, 96u);
    }
    {
        const HexDumpWindow w = ComputeFlankingDumpWindow(0x1FULL, 32ULL, 96u);
        EXPECT_EQ(w.start, 0ULL);
        EXPECT_EQ(w.len, 96u);
    }
    {
        const HexDumpWindow w = ComputeFlankingDumpWindow(0x20ULL, 32ULL, 96u);
        EXPECT_EQ(w.start, 0ULL);
        EXPECT_EQ(w.len, 96u);
    }
    {
        const HexDumpWindow w = ComputeFlankingDumpWindow(0x35ULL, 32ULL, 96u);
        EXPECT_EQ(w.start, 0x10ULL);
        EXPECT_EQ(w.len, 96u);
    }

    // Upper-edge saturation: never wraps past UINT64_MAX.
    {
        const HexDumpWindow w = ComputeFlankingDumpWindow(0xFFFFFFFFFFFFFFF0ULL, 32ULL, 96u);
        EXPECT_EQ(w.start, 0xFFFFFFFFFFFFFFD0ULL);
        EXPECT_EQ(w.len, 48u);
    }
    {
        const HexDumpWindow w = ComputeFlankingDumpWindow(0xFFFFFFFFFFFFFFFFULL, 0ULL, 96u);
        EXPECT_EQ(w.start, 0xFFFFFFFFFFFFFFF0ULL);
        EXPECT_EQ(w.len, 16u);
    }
    {
        const HexDumpWindow w = ComputeFlankingDumpWindow(0xFFFFFFFF80001234ULL, 32ULL, 100000u);
        EXPECT_EQ(w.start, 0xFFFFFFFF80001210ULL);
        EXPECT_EQ(w.len, kMaxRegionDumpBytes);
    }
    {
        const HexDumpWindow w = ComputeFlankingDumpWindow(0x1000ULL, 32ULL, 0u);
        EXPECT_EQ(w.start, 0xFE0ULL);
        EXPECT_EQ(w.len, 0u);
    }
}

static void TestHexDumpLineClampAndWalkNoWrap()
{
    // Zero inputs.
    EXPECT_EQ(ClampHexDumpLineLength(0xFFFFFFFF80000000ULL, 0u), 0u);
    EXPECT_EQ(ClampHexDumpLineLength(0xFFFFFFFF80000000ULL, 64u, 0u), 0u);

    // Mid-page aligned line.
    EXPECT_EQ(ClampHexDumpLineLength(0xFFFFFFFF80001000ULL, 96u), 16u);
    EXPECT_FALSE(HexDumpStepWraps(0xFFFFFFFF80001000ULL, 16u));

    // Unaligned line near 4 KiB page boundary clamps so one line never
    // straddles a mapped page and an adjacent unmapped/skip page.
    EXPECT_EQ(ClampHexDumpLineLength(0xFFFFFFFF80001FF8ULL, 96u), 8u);
    EXPECT_FALSE(HexDumpStepWraps(0xFFFFFFFF80001FF8ULL, 8u));

    // Top-of-space lines clamp cleanly and signal wrap so the loop exits.
    EXPECT_EQ(ClampHexDumpLineLength(0xFFFFFFFFFFFFFFF0ULL, 96u), 16u);
    EXPECT_TRUE(HexDumpStepWraps(0xFFFFFFFFFFFFFFF0ULL, 16u));
    EXPECT_EQ(ClampHexDumpLineLength(0xFFFFFFFFFFFFFFFAULL, 96u), 6u);
    EXPECT_TRUE(HexDumpStepWraps(0xFFFFFFFFFFFFFFFAULL, 6u));
    EXPECT_EQ(ClampHexDumpLineLength(0xFFFFFFFFFFFFFFFFULL, 96u), 1u);
    EXPECT_TRUE(HexDumpStepWraps(0xFFFFFFFFFFFFFFFFULL, 1u));

    // Simulate DumpHexRegionSafe's full line-stepping loop across edge VAs:
    // verify strict monotonicity, zero 64-bit wraparound, and zero page straddle.
    const u64 probe_addrs[] = {
        0ULL,
        0x10ULL,
        0xFFFFFFFF80000FF8ULL,
        0xFFFFFFFFFFFFFFD0ULL,
        0xFFFFFFFFFFFFFFE0ULL,
        0xFFFFFFFFFFFFFFFAULL,
        0xFFFFFFFFFFFFFFFFULL,
    };
    for (const u64 start : probe_addrs)
    {
        u32 offset = 0;
        const u32 len = 96u;
        u32 lines = 0;
        u64 prev_end = 0;
        bool have_prev = false;
        while (offset < len)
        {
            const u64 line_va = start + offset;
            const u32 line_len = ClampHexDumpLineLength(line_va, len - offset, 16u);
            EXPECT_NE(line_len, 0u);
            const u64 line_last = line_va + static_cast<u64>(line_len - 1u);
            EXPECT_TRUE(line_last >= line_va);
            // Must stay within a single 4 KiB page.
            EXPECT_EQ(line_va & ~4095ULL, line_last & ~4095ULL);
            if (have_prev)
            {
                EXPECT_TRUE(line_va > prev_end);
            }
            prev_end = line_last;
            have_prev = true;
            ++lines;
            EXPECT_TRUE(lines <= 16u);
            if (HexDumpStepWraps(line_va, line_len))
            {
                break;
            }
            offset += line_len;
        }
        EXPECT_TRUE(lines > 0u);
    }
}

int main()
{
    TestAttackBranchNopPatchShort2Byte();
    TestAttackBranchNopPatchNear6Byte();
    TestAttackBranchNopPatchOpcodeRangeAndRejection();
    TestHexDumpFlankingWindowBounds();
    TestHexDumpLineClampAndWalkNoWrap();
    return duetos_host_test::finish_main("purple_debug_hardening");
}
