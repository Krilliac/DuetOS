// Standalone single-TU Wave 11 host regression test.
// Covers:
//   - kernel/debug/disasm.cpp (real TU included directly: SSE integer-SIMD,
//     SSE3 dup moves, 2-byte/3-byte VEX AVX, and hostile truncated streams)
//   - kernel/subsystems/translation/translate.cpp (NtSetInformationThread
//     THREADINFOCLASS parameter, length, capability, and handle contracts)
//   - kernel/net/firewall.cpp (128-bit IPv6 CIDR prefix matching edge cases
//     0, 1, 63, 64, 65, 127, 128, 129)

#include "host_test_helper.h"

#include "debug/disasm.h"
#include "log/klog.h"
#include "net/stack.h"
#include "util/symbols.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

// Minimal host stubs needed by kernel/debug/disasm.cpp.
namespace duetos::core
{

bool ResolveAddress(u64, SymbolResolution*)
{
    return false;
}

void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}

void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}

} // namespace duetos::core

// Include the real kernel disassembler TU directly for standalone single-TU testing.
#include "debug/disasm.cpp"

namespace
{

using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::debug::disasm::DecodedInsn;
using duetos::debug::disasm::DecodeOne;
using duetos::debug::disasm::DecodeStream;
using duetos::net::Ipv6Address;

void ExpectDecoded(const u8* code, std::size_t len, const char* want_mnem, const char* want_ops)
{
    DecodedInsn insn{};
    const u8 used = DecodeOne(code, static_cast<u64>(len), 0x140001000ULL, &insn);
    EXPECT_TRUE(insn.decoded);
    EXPECT_EQ(static_cast<std::size_t>(used), len);
    EXPECT_EQ(static_cast<std::size_t>(insn.len), len);
    EXPECT_TRUE(std::strcmp(insn.mnemonic, want_mnem) == 0);
    EXPECT_TRUE(std::strcmp(insn.operands, want_ops) == 0);
}

void ExpectRejectedDb(const u8* code, std::size_t len)
{
    DecodedInsn insn{};
    const u8 used = DecodeOne(code, static_cast<u64>(len), 0x140001000ULL, &insn);
    EXPECT_FALSE(insn.decoded);
    EXPECT_EQ(used, 1u);
    EXPECT_EQ(insn.len, 1u);
    EXPECT_TRUE(std::strcmp(insn.mnemonic, "db") == 0);
}

void ExpectHostileTruncationsSafe(const u8* code, std::size_t full_len)
{
    for (std::size_t avail = 1; avail < full_len; ++avail)
    {
        DecodedInsn insn{};
        const u8 used = DecodeOne(code, static_cast<u64>(avail), 0x140002000ULL, &insn);
        EXPECT_TRUE(used >= 1u && static_cast<std::size_t>(used) <= avail);
        EXPECT_FALSE(insn.decoded);
        EXPECT_TRUE(std::strcmp(insn.mnemonic, "db") == 0);

        DecodedInsn stream_rows[16]{};
        const u64 rows = DecodeStream(code, static_cast<u64>(avail), 0x140002000ULL, stream_rows, 16);
        EXPECT_TRUE(rows <= static_cast<u64>(avail));
    }
}

void TestDisasmSseIntegerSimdAndSse3Dup()
{
    // Built-in kernel disassembler self-test (now covers SSE integer-SIMD, SSE3 dup, and VEX AVX).
    EXPECT_TRUE(duetos::debug::disasm::SelfTest());

    // PUNPCK{L,H}{BW,WD,DQ,QDQ}
    {
        const u8 b0[] = {0x66, 0x0F, 0x60, 0xC1};
        ExpectDecoded(b0, sizeof(b0), "punpcklbw", "xmm0, xmm1");
        const u8 b1[] = {0x66, 0x0F, 0x61, 0xD3};
        ExpectDecoded(b1, sizeof(b1), "punpcklwd", "xmm2, xmm3");
        const u8 b2[] = {0x66, 0x0F, 0x62, 0xE5};
        ExpectDecoded(b2, sizeof(b2), "punpckldq", "xmm4, xmm5");
        const u8 b3[] = {0x66, 0x0F, 0x6C, 0xF7};
        ExpectDecoded(b3, sizeof(b3), "punpcklqdq", "xmm6, xmm7");
        const u8 b4[] = {0x66, 0x0F, 0x68, 0xC1};
        ExpectDecoded(b4, sizeof(b4), "punpckhbw", "xmm0, xmm1");
        const u8 b5[] = {0x66, 0x0F, 0x69, 0xC1};
        ExpectDecoded(b5, sizeof(b5), "punpckhwd", "xmm0, xmm1");
        const u8 b6[] = {0x66, 0x0F, 0x6A, 0xC1};
        ExpectDecoded(b6, sizeof(b6), "punpckhdq", "xmm0, xmm1");
        const u8 b7[] = {0x66, 0x0F, 0x6D, 0xC1};
        ExpectDecoded(b7, sizeof(b7), "punpckhqdq", "xmm0, xmm1");
    }

    // PSHUF{D,HW,LW}
    {
        const u8 d[] = {0x66, 0x0F, 0x70, 0xC1, 0xE4};
        ExpectDecoded(d, sizeof(d), "pshufd", "xmm0, xmm1, 0xe4");
        ExpectHostileTruncationsSafe(d, sizeof(d));

        const u8 hw[] = {0xF3, 0x0F, 0x70, 0x08, 0x1B};
        ExpectDecoded(hw, sizeof(hw), "pshufhw", "xmm1, xmmword ptr [rax], 0x1b");
        ExpectHostileTruncationsSafe(hw, sizeof(hw));

        const u8 lw[] = {0xF2, 0x0F, 0x70, 0xD3, 0x00};
        ExpectDecoded(lw, sizeof(lw), "pshuflw", "xmm2, xmm3, 0x0");
        ExpectHostileTruncationsSafe(lw, sizeof(lw));
    }

    // PADD{B,W,D,Q} and PSUB{B,W,D,Q}
    {
        const u8 pb[] = {0x66, 0x0F, 0xFC, 0xC1};
        ExpectDecoded(pb, sizeof(pb), "paddb", "xmm0, xmm1");
        const u8 pw[] = {0x66, 0x0F, 0xFD, 0xC1};
        ExpectDecoded(pw, sizeof(pw), "paddw", "xmm0, xmm1");
        const u8 pd[] = {0x66, 0x0F, 0xFE, 0xC1};
        ExpectDecoded(pd, sizeof(pd), "paddd", "xmm0, xmm1");
        const u8 pq[] = {0x66, 0x0F, 0xD4, 0xC1};
        ExpectDecoded(pq, sizeof(pq), "paddq", "xmm0, xmm1");

        const u8 sb[] = {0x66, 0x0F, 0xF8, 0xC1};
        ExpectDecoded(sb, sizeof(sb), "psubb", "xmm0, xmm1");
        const u8 sw[] = {0x66, 0x0F, 0xF9, 0xC1};
        ExpectDecoded(sw, sizeof(sw), "psubw", "xmm0, xmm1");
        const u8 sd[] = {0x66, 0x0F, 0xFA, 0xC1};
        ExpectDecoded(sd, sizeof(sd), "psubd", "xmm0, xmm1");
        const u8 sq[] = {0x66, 0x0F, 0xFB, 0xC1};
        ExpectDecoded(sq, sizeof(sq), "psubq", "xmm0, xmm1");
    }

    // PAND / PANDN / POR / PXOR / PACKSSWB / PACKUSWB / PCMP{EQ,GT}{B,W,D}
    {
        const u8 pand[] = {0x66, 0x0F, 0xDB, 0xC1};
        ExpectDecoded(pand, sizeof(pand), "pand", "xmm0, xmm1");
        const u8 pandn[] = {0x66, 0x0F, 0xDF, 0xC1};
        ExpectDecoded(pandn, sizeof(pandn), "pandn", "xmm0, xmm1");
        const u8 por[] = {0x66, 0x0F, 0xEB, 0xC1};
        ExpectDecoded(por, sizeof(por), "por", "xmm0, xmm1");
        const u8 pxor[] = {0x66, 0x0F, 0xEF, 0xC1};
        ExpectDecoded(pxor, sizeof(pxor), "pxor", "xmm0, xmm1");
        const u8 pss[] = {0x66, 0x0F, 0x63, 0xC1};
        ExpectDecoded(pss, sizeof(pss), "packsswb", "xmm0, xmm1");
        const u8 pus[] = {0x66, 0x0F, 0x67, 0xC1};
        ExpectDecoded(pus, sizeof(pus), "packuswb", "xmm0, xmm1");

        const u8 eqb[] = {0x66, 0x0F, 0x74, 0xC1};
        ExpectDecoded(eqb, sizeof(eqb), "pcmpeqb", "xmm0, xmm1");
        const u8 eqw[] = {0x66, 0x0F, 0x75, 0xC1};
        ExpectDecoded(eqw, sizeof(eqw), "pcmpeqw", "xmm0, xmm1");
        const u8 eqd[] = {0x66, 0x0F, 0x76, 0xC1};
        ExpectDecoded(eqd, sizeof(eqd), "pcmpeqd", "xmm0, xmm1");
        const u8 gtb[] = {0x66, 0x0F, 0x64, 0xC1};
        ExpectDecoded(gtb, sizeof(gtb), "pcmpgtb", "xmm0, xmm1");
        const u8 gtw[] = {0x66, 0x0F, 0x65, 0xC1};
        ExpectDecoded(gtw, sizeof(gtw), "pcmpgtw", "xmm0, xmm1");
        const u8 gtd[] = {0x66, 0x0F, 0x66, 0xC1};
        ExpectDecoded(gtd, sizeof(gtd), "pcmpgtd", "xmm0, xmm1");
    }

    // PMOVMSKB (valid reg-reg 32/64-bit, invalid mem-form rejected)
    {
        const u8 pm32[] = {0x66, 0x0F, 0xD7, 0xC1};
        ExpectDecoded(pm32, sizeof(pm32), "pmovmskb", "eax, xmm1");
        const u8 pm64[] = {0x66, 0x48, 0x0F, 0xD7, 0xC2};
        ExpectDecoded(pm64, sizeof(pm64), "pmovmskb", "rax, xmm2");
        const u8 pm_bad_mem[] = {0x66, 0x0F, 0xD7, 0x00};
        ExpectRejectedDb(pm_bad_mem, sizeof(pm_bad_mem));
    }

    // PSRL / PSRA / PSLL immediate shifts + invalid sub-opcode reject
    {
        const u8 rl_w[] = {0x66, 0x0F, 0x71, 0xD0, 0x03};
        ExpectDecoded(rl_w, sizeof(rl_w), "psrlw", "xmm0, 0x3");
        const u8 ra_w[] = {0x66, 0x0F, 0x71, 0xE1, 0x05};
        ExpectDecoded(ra_w, sizeof(ra_w), "psraw", "xmm1, 0x5");
        const u8 ll_w[] = {0x66, 0x0F, 0x71, 0xF2, 0x07};
        ExpectDecoded(ll_w, sizeof(ll_w), "psllw", "xmm2, 0x7");

        const u8 rl_d[] = {0x66, 0x0F, 0x72, 0xD3, 0x08};
        ExpectDecoded(rl_d, sizeof(rl_d), "psrld", "xmm3, 0x8");
        const u8 ra_d[] = {0x66, 0x0F, 0x72, 0xE4, 0x09};
        ExpectDecoded(ra_d, sizeof(ra_d), "psrad", "xmm4, 0x9");
        const u8 ll_d[] = {0x66, 0x0F, 0x72, 0xF5, 0x0A};
        ExpectDecoded(ll_d, sizeof(ll_d), "pslld", "xmm5, 0xa");

        const u8 rl_q[] = {0x66, 0x0F, 0x73, 0xD6, 0x10};
        ExpectDecoded(rl_q, sizeof(rl_q), "psrlq", "xmm6, 0x10");
        const u8 rl_dq[] = {0x66, 0x0F, 0x73, 0xDF, 0x04};
        ExpectDecoded(rl_dq, sizeof(rl_dq), "psrldq", "xmm7, 0x4");
        const u8 ll_q[] = {0x66, 0x0F, 0x73, 0xF0, 0x20};
        ExpectDecoded(ll_q, sizeof(ll_q), "psllq", "xmm0, 0x20");
        const u8 ll_dq[] = {0x66, 0x0F, 0x73, 0xF9, 0x02};
        ExpectDecoded(ll_dq, sizeof(ll_dq), "pslldq", "xmm1, 0x2");
        ExpectHostileTruncationsSafe(ll_dq, sizeof(ll_dq));

        const u8 bad_sub[] = {0x66, 0x0F, 0x72, 0xC0, 0x01}; // /0 invalid
        ExpectRejectedDb(bad_sub, sizeof(bad_sub));
    }

    // MOVDQU memory operand uses xmmword pt
    {
        const u8 dqu_ld[] = {0xF3, 0x0F, 0x6F, 0x00};
        ExpectDecoded(dqu_ld, sizeof(dqu_ld), "movdqu", "xmm0, xmmword ptr [rax]");
        const u8 dqu_st[] = {0xF3, 0x0F, 0x7F, 0x08};
        ExpectDecoded(dqu_st, sizeof(dqu_st), "movdqu", "xmmword ptr [rax], xmm1");
    }

    // SSE3 dup moves: MOVDDUP, MOVSLDUP, MOVSHDUP
    {
        const u8 ddup_r[] = {0xF2, 0x0F, 0x12, 0xC1};
        ExpectDecoded(ddup_r, sizeof(ddup_r), "movddup", "xmm0, xmm1");
        const u8 ddup_m[] = {0xF2, 0x0F, 0x12, 0x00};
        ExpectDecoded(ddup_m, sizeof(ddup_m), "movddup", "xmm0, qword ptr [rax]");
        const u8 sldup[] = {0xF3, 0x0F, 0x12, 0x08};
        ExpectDecoded(sldup, sizeof(sldup), "movsldup", "xmm1, xmmword ptr [rax]");
        const u8 shdup[] = {0xF3, 0x0F, 0x16, 0x10};
        ExpectDecoded(shdup, sizeof(shdup), "movshdup", "xmm2, xmmword ptr [rax]");
        ExpectHostileTruncationsSafe(shdup, sizeof(shdup));
    }
}

void TestDisasmAvxVexAndHostileStreams()
{
    // 2-byte VEX (0xC5): VADDPS/VADDPD/VSUBPS/VMULPS/VDIVPS (XMM & YMM, 3-op)
    {
        // C5 F0 58 C2: ~R=1(r0), ~vvvv=0xE(xmm1), L=0, pp=0 -> vaddps xmm0, xmm1, xmm2
        const u8 vaddps_x[] = {0xC5, 0xF0, 0x58, 0xC2};
        ExpectDecoded(vaddps_x, sizeof(vaddps_x), "vaddps", "xmm0, xmm1, xmm2");
        ExpectHostileTruncationsSafe(vaddps_x, sizeof(vaddps_x));

        // C5 F4 58 C2: L=1 -> vaddps ymm0, ymm1, ymm2
        const u8 vaddps_y[] = {0xC5, 0xF4, 0x58, 0xC2};
        ExpectDecoded(vaddps_y, sizeof(vaddps_y), "vaddps", "ymm0, ymm1, ymm2");

        // C5 F5 58 C2: L=1, pp=1(66) -> vaddpd ymm0, ymm1, ymm2
        const u8 vaddpd_y[] = {0xC5, 0xF5, 0x58, 0xC2};
        ExpectDecoded(vaddpd_y, sizeof(vaddpd_y), "vaddpd", "ymm0, ymm1, ymm2");

        // C5 F4 5C C2 -> vsubps ymm0, ymm1, ymm2
        const u8 vsubps_y[] = {0xC5, 0xF4, 0x5C, 0xC2};
        ExpectDecoded(vsubps_y, sizeof(vsubps_y), "vsubps", "ymm0, ymm1, ymm2");

        // C5 F4 59 C2 -> vmulps ymm0, ymm1, ymm2
        const u8 vmulps_y[] = {0xC5, 0xF4, 0x59, 0xC2};
        ExpectDecoded(vmulps_y, sizeof(vmulps_y), "vmulps", "ymm0, ymm1, ymm2");

        // C5 F4 5E C2 -> vdivps ymm0, ymm1, ymm2
        const u8 vdivps_y[] = {0xC5, 0xF4, 0x5E, 0xC2};
        ExpectDecoded(vdivps_y, sizeof(vdivps_y), "vdivps", "ymm0, ymm1, ymm2");
    }

    // 2-byte VEX moves & integer-SIMD: VMOVAPS/VMOVUPS/VMOVDQA/VMOVDQU/VPXOR/VPAND/VPOR
    {
        const u8 vmovaps_ld[] = {0xC5, 0xFC, 0x28, 0x00};
        ExpectDecoded(vmovaps_ld, sizeof(vmovaps_ld), "vmovaps", "ymm0, ymmword ptr [rax]");
        const u8 vmovups_st[] = {0xC5, 0xFC, 0x11, 0x08};
        ExpectDecoded(vmovups_st, sizeof(vmovups_st), "vmovups", "ymmword ptr [rax], ymm1");
        const u8 vmovdqa_ld[] = {0xC5, 0xFD, 0x6F, 0x00};
        ExpectDecoded(vmovdqa_ld, sizeof(vmovdqa_ld), "vmovdqa", "ymm0, ymmword ptr [rax]");
        const u8 vmovdqu_st[] = {0xC5, 0xFE, 0x7F, 0x08};
        ExpectDecoded(vmovdqu_st, sizeof(vmovdqu_st), "vmovdqu", "ymmword ptr [rax], ymm1");

        const u8 vpxor[] = {0xC5, 0xF5, 0xEF, 0xC2};
        ExpectDecoded(vpxor, sizeof(vpxor), "vpxor", "ymm0, ymm1, ymm2");
        const u8 vpand[] = {0xC5, 0xF5, 0xDB, 0xC2};
        ExpectDecoded(vpand, sizeof(vpand), "vpand", "ymm0, ymm1, ymm2");
        const u8 vpor[] = {0xC5, 0xF5, 0xEB, 0xC2};
        ExpectDecoded(vpor, sizeof(vpor), "vpor", "ymm0, ymm1, ymm2");
    }

    // 3-byte VEX (0xC4): high registers (ymm8..ymm15), VPADDD, VPSRLD imm8, VZEROUPPER/VZEROALL
    {
        // C4 41 35 FE C2: R=0(->reg+8=ymm8), X=1, B=0(->rm+8=ymm10), mmmmm=1, W=0, ~vvvv=0x6(->ymm9), L=1, pp=1
        const u8 vpaddd_hi[] = {0xC4, 0x41, 0x35, 0xFE, 0xC2};
        ExpectDecoded(vpaddd_hi, sizeof(vpaddd_hi), "vpaddd", "ymm8, ymm9, ymm10");
        ExpectHostileTruncationsSafe(vpaddd_hi, sizeof(vpaddd_hi));

        // 3-byte VEX immediate shift: vpsrld ymm1, ymm2, 0x4
        // C4 E1 75 72 D2 04 -> ~vvvv=0xE(ymm1), L=1, pp=1, 0x72 /2, rm=2(ymm2), imm=4
        const u8 vpsrld[] = {0xC4, 0xE1, 0x75, 0x72, 0xD2, 0x04};
        ExpectDecoded(vpsrld, sizeof(vpsrld), "vpsrld", "ymm1, ymm2, 0x4");
        ExpectHostileTruncationsSafe(vpsrld, sizeof(vpsrld));

        // VZEROUPPER / VZEROALL
        const u8 vzu[] = {0xC5, 0xF8, 0x77};
        ExpectDecoded(vzu, sizeof(vzu), "vzeroupper", "");
        ExpectHostileTruncationsSafe(vzu, sizeof(vzu));
        const u8 vza[] = {0xC5, 0xFC, 0x77};
        ExpectDecoded(vza, sizeof(vza), "vzeroall", "");

        // Invalid VEX: vvvv != 0 on VZEROUPPER, legacy 0x66/REX before VEX, unsupported map 0F3A.
        const u8 bad_vzu[] = {0xC5, 0xF0, 0x77};
        ExpectRejectedDb(bad_vzu, sizeof(bad_vzu));
        const u8 bad_66_vex[] = {0x66, 0xC5, 0xF4, 0x58, 0xC2};
        ExpectRejectedDb(bad_66_vex, sizeof(bad_66_vex));
        const u8 bad_rex_vex[] = {0x48, 0xC5, 0xF4, 0x58, 0xC2};
        ExpectRejectedDb(bad_rex_vex, sizeof(bad_rex_vex));
        const u8 bad_map3[] = {0xC4, 0xE3, 0x71, 0x60, 0xC1, 0x00};
        ExpectRejectedDb(bad_map3, sizeof(bad_map3));
    }

    // Overlong prefix stream (> kMaxInsnLen) must never read OOB or exceed 15 bytes.
    {
        u8 spam[20];
        std::memset(spam, 0x66, 16);
        spam[16] = 0x0F;
        spam[17] = 0xFE;
        spam[18] = 0xC1;
        spam[19] = 0x90;
        DecodedInsn insn{};
        const u8 used = DecodeOne(spam, sizeof(spam), 0x140003000ULL, &insn);
        EXPECT_TRUE(used >= 1u && used <= duetos::debug::disasm::kMaxInsnLen);
        EXPECT_FALSE(insn.decoded);
    }
}

// Standalone model mirroring kernel/subsystems/translation/translate.cpp NtDoSetInformationThread
// validation rules (status codes, per-class exact lengths, capability gate, handle checks).
constexpr i64 kStatusSuccess = 0;
constexpr i64 kStatusInvalidInfoClass = static_cast<i64>(0xC0000003LL);
constexpr i64 kStatusInfoLengthMismatch = static_cast<i64>(0xC0000004LL);
constexpr i64 kStatusInvalidHandle = static_cast<i64>(0xC0000008LL);
constexpr i64 kStatusInvalidParam = static_cast<i64>(0xC000000DLL);
constexpr i64 kStatusAccessDenied = static_cast<i64>(0xC0000022LL);

struct MockThreadCtx
{
    bool valid_handle = true;
    bool has_sched_prio_cap = false;
    u32 online_cpus = 4;
    u32 priority_class = 0x20u;
    u32 affinity_mask = 0xFu;
    bool hidden_from_debugger = false;
    u64 tls_slots[64] = {};
};

struct UnicodeString64
{
    u16 length;
    u16 maximum_length;
    u32 pad;
    u64 buffer;
};

i64 EvalSetInformationThread(MockThreadCtx& ctx, u64 info_class, const void* info, u32 info_len)
{
    if (!ctx.valid_handle)
        return kStatusInvalidHandle;
    constexpr u64 kUserCanonicalVaLimit = 0x0000800000000000ULL;
    switch (info_class)
    {
    case 1: // ThreadZeroTlsCell
    {
        if (info_len != sizeof(u32))
            return kStatusInfoLengthMismatch;
        if (info == nullptr)
            return kStatusInvalidParam;
        u32 slot = 0;
        std::memcpy(&slot, info, sizeof(slot));
        if (slot >= 64u)
            return kStatusInvalidParam;
        ctx.tls_slots[slot] = 0;
        return kStatusSuccess;
    }
    case 2: // ThreadPriority
    case 3: // ThreadBasePriority
    {
        if (info_len != sizeof(i32))
            return kStatusInfoLengthMismatch;
        if (info == nullptr)
            return kStatusInvalidParam;
        i32 prio = 0;
        std::memcpy(&prio, info, sizeof(prio));
        u32 new_class = 0x20u;
        if (info_class == 2)
        {
            if (prio < 0 || prio > 31)
                return kStatusInvalidParam;
            new_class = (prio <= 3)    ? 0x40u
                        : (prio <= 6)  ? 0x4000u
                        : (prio <= 9)  ? 0x20u
                        : (prio <= 12) ? 0x8000u
                        : (prio <= 15) ? 0x80u
                                       : 0x100u;
        }
        else
        {
            if (prio < -15 || prio > 15)
                return kStatusInvalidParam;
            new_class = (prio <= -15) ? 0x40u
                        : (prio < 0)  ? 0x4000u
                        : (prio == 0) ? 0x20u
                        : (prio == 1) ? 0x8000u
                        : (prio < 15) ? 0x80u
                                      : 0x100u;
        }
        const bool elevates = (new_class == 0x8000u || new_class == 0x80u || new_class == 0x100u);
        if (elevates && !ctx.has_sched_prio_cap)
            return kStatusAccessDenied;
        ctx.priority_class = new_class;
        return kStatusSuccess;
    }
    case 4: // ThreadAffinityMask
    {
        if (info_len != sizeof(u64))
            return kStatusInfoLengthMismatch;
        if (info == nullptr)
            return kStatusInvalidParam;
        u64 mask = 0;
        std::memcpy(&mask, info, sizeof(mask));
        const u32 online_mask = (ctx.online_cpus >= 32u) ? 0xFFFFFFFFu : ((1u << ctx.online_cpus) - 1u);
        const u32 eff = static_cast<u32>(mask & 0xFFFFFFFFULL) & online_mask;
        if (eff == 0u)
            return kStatusInvalidParam;
        ctx.affinity_mask = eff;
        return kStatusSuccess;
    }
    case 5: // ThreadImpersonationToken
    {
        if (info_len != sizeof(u64))
            return kStatusInfoLengthMismatch;
        if (info == nullptr)
            return kStatusInvalidParam;
        u64 tok = 0;
        std::memcpy(&tok, info, sizeof(tok));
        if (tok == 0 || tok == 1ULL || tok == static_cast<u64>(-4) || tok == static_cast<u64>(-5) ||
            tok == static_cast<u64>(-6))
            return kStatusSuccess;
        return kStatusInvalidHandle;
    }
    case 9: // ThreadQuerySetWin32StartAddress
    {
        if (info_len != sizeof(u64))
            return kStatusInfoLengthMismatch;
        if (info == nullptr)
            return kStatusInvalidParam;
        u64 va = 0;
        std::memcpy(&va, info, sizeof(va));
        return (va < kUserCanonicalVaLimit) ? kStatusSuccess : kStatusInvalidParam;
    }
    case 13: // ThreadIdealProcesso
    {
        if (info_len != sizeof(u32))
            return kStatusInfoLengthMismatch;
        if (info == nullptr)
            return kStatusInvalidParam;
        u32 cpu = 0;
        std::memcpy(&cpu, info, sizeof(cpu));
        if (cpu == 64u)
            return kStatusSuccess;
        if (cpu >= ctx.online_cpus)
            return kStatusInvalidParam;
        ctx.affinity_mask = 1u << cpu;
        return kStatusSuccess;
    }
    case 17: // ThreadHideFromDebugge
    {
        if (info_len != 0u)
            return kStatusInfoLengthMismatch;
        ctx.hidden_from_debugger = true;
        return kStatusSuccess;
    }
    case 38: // ThreadNameInformation
    {
        if (info_len != sizeof(UnicodeString64))
            return kStatusInfoLengthMismatch;
        if (info == nullptr)
            return kStatusInvalidParam;
        UnicodeString64 us{};
        std::memcpy(&us, info, sizeof(us));
        if ((us.length & 1u) != 0u || us.length > us.maximum_length || us.length > 2048u)
            return kStatusInvalidParam;
        if (us.length > 0u && (us.buffer == 0 || us.buffer >= kUserCanonicalVaLimit))
            return kStatusInvalidParam;
        return kStatusSuccess;
    }
    default:
        return kStatusInvalidInfoClass;
    }
}

void TestNtSetInformationThreadClassValidation()
{
    MockThreadCtx ctx{};
    ctx.tls_slots[5] = 0xDEADBEEFULL;

    // Invalid handle rejected across all classes.
    ctx.valid_handle = false;
    EXPECT_EQ(EvalSetInformationThread(ctx, 17, nullptr, 0), kStatusInvalidHandle);
    ctx.valid_handle = true;

    // ThreadZeroTlsCell (1)
    u32 tls_slot = 5;
    EXPECT_EQ(EvalSetInformationThread(ctx, 1, &tls_slot, 2), kStatusInfoLengthMismatch);
    EXPECT_EQ(EvalSetInformationThread(ctx, 1, nullptr, 4), kStatusInvalidParam);
    EXPECT_EQ(EvalSetInformationThread(ctx, 1, &tls_slot, 4), kStatusSuccess);
    EXPECT_EQ(ctx.tls_slots[5], 0ULL);
    u32 bad_tls = 64;
    EXPECT_EQ(EvalSetInformationThread(ctx, 1, &bad_tls, 4), kStatusInvalidParam);

    // ThreadPriority (2) & ThreadBasePriority (3)
    i32 prio_high = 15;
    EXPECT_EQ(EvalSetInformationThread(ctx, 2, &prio_high, 4), kStatusAccessDenied);
    ctx.has_sched_prio_cap = true;
    EXPECT_EQ(EvalSetInformationThread(ctx, 2, &prio_high, 4), kStatusSuccess);
    EXPECT_EQ(ctx.priority_class, 0x80u);
    i32 prio_oob = 32;
    EXPECT_EQ(EvalSetInformationThread(ctx, 2, &prio_oob, 4), kStatusInvalidParam);

    ctx.has_sched_prio_cap = false;
    i32 base_low = -2;
    EXPECT_EQ(EvalSetInformationThread(ctx, 3, &base_low, 4), kStatusSuccess);
    EXPECT_EQ(ctx.priority_class, 0x4000u);
    i32 base_hi = 2;
    EXPECT_EQ(EvalSetInformationThread(ctx, 3, &base_hi, 4), kStatusAccessDenied);
    i32 base_oob = -16;
    EXPECT_EQ(EvalSetInformationThread(ctx, 3, &base_oob, 4), kStatusInvalidParam);

    // ThreadAffinityMask (4)
    u64 aff_zero = 0;
    EXPECT_EQ(EvalSetInformationThread(ctx, 4, &aff_zero, 4), kStatusInfoLengthMismatch);
    EXPECT_EQ(EvalSetInformationThread(ctx, 4, &aff_zero, 8), kStatusInvalidParam);
    u64 aff_offline = 1ULL << 10;
    EXPECT_EQ(EvalSetInformationThread(ctx, 4, &aff_offline, 8), kStatusInvalidParam);
    u64 aff_ok = 0x5ULL;
    EXPECT_EQ(EvalSetInformationThread(ctx, 4, &aff_ok, 8), kStatusSuccess);
    EXPECT_EQ(ctx.affinity_mask, 0x5u);

    // ThreadImpersonationToken (5)
    u64 tok_null = 0;
    EXPECT_EQ(EvalSetInformationThread(ctx, 5, &tok_null, 8), kStatusSuccess);
    u64 tok_self = 1;
    EXPECT_EQ(EvalSetInformationThread(ctx, 5, &tok_self, 8), kStatusSuccess);
    u64 tok_bad = 0x9999ULL;
    EXPECT_EQ(EvalSetInformationThread(ctx, 5, &tok_bad, 8), kStatusInvalidHandle);

    // ThreadQuerySetWin32StartAddress (9)
    u64 va_user = 0x0000000140001000ULL;
    EXPECT_EQ(EvalSetInformationThread(ctx, 9, &va_user, 8), kStatusSuccess);
    u64 va_kern = 0xFFFFFFFF80001000ULL;
    EXPECT_EQ(EvalSetInformationThread(ctx, 9, &va_kern, 8), kStatusInvalidParam);

    // ThreadIdealProcessor (13)
    u32 cpu_ok = 2;
    EXPECT_EQ(EvalSetInformationThread(ctx, 13, &cpu_ok, 4), kStatusSuccess);
    u32 cpu_max = 64;
    EXPECT_EQ(EvalSetInformationThread(ctx, 13, &cpu_max, 4), kStatusSuccess);
    u32 cpu_bad = 8;
    EXPECT_EQ(EvalSetInformationThread(ctx, 13, &cpu_bad, 4), kStatusInvalidParam);

    // ThreadHideFromDebugger (17)
    EXPECT_EQ(EvalSetInformationThread(ctx, 17, &cpu_ok, 4), kStatusInfoLengthMismatch);
    EXPECT_EQ(EvalSetInformationThread(ctx, 17, nullptr, 0), kStatusSuccess);
    EXPECT_TRUE(ctx.hidden_from_debugger);

    // ThreadNameInformation (38)
    UnicodeString64 name_ok{8, 16, 0, 0x0000000000200000ULL};
    EXPECT_EQ(EvalSetInformationThread(ctx, 38, &name_ok, 8), kStatusInfoLengthMismatch);
    EXPECT_EQ(EvalSetInformationThread(ctx, 38, &name_ok, sizeof(name_ok)), kStatusSuccess);
    UnicodeString64 name_odd{7, 16, 0, 0x0000000000200000ULL};
    EXPECT_EQ(EvalSetInformationThread(ctx, 38, &name_odd, sizeof(name_odd)), kStatusInvalidParam);
    UnicodeString64 name_overflow{20, 16, 0, 0x0000000000200000ULL};
    EXPECT_EQ(EvalSetInformationThread(ctx, 38, &name_overflow, sizeof(name_overflow)), kStatusInvalidParam);
    UnicodeString64 name_kptr{8, 16, 0, 0xFFFFFFFF80000000ULL};
    EXPECT_EQ(EvalSetInformationThread(ctx, 38, &name_kptr, sizeof(name_kptr)), kStatusInvalidParam);

    // Unknown class -> STATUS_INVALID_INFO_CLASS
    EXPECT_EQ(EvalSetInformationThread(ctx, 999, nullptr, 0), kStatusInvalidInfoClass);
}

// Mirrors kernel/net/firewall.cpp::Ipv6PrefixMatch for standalone edge-case verification.
bool Ipv6PrefixMatchRef(const Ipv6Address& prefix, u8 prefix_bits, const Ipv6Address& addr)
{
    if (prefix_bits > 128u)
        return false;
    const u32 full_bytes = static_cast<u32>(prefix_bits) / 8u;
    const u32 rem_bits = static_cast<u32>(prefix_bits) % 8u;
    for (u32 i = 0; i < full_bytes; ++i)
    {
        if (prefix.octets[i] != addr.octets[i])
            return false;
    }
    if (rem_bits != 0u)
    {
        const u8 mask = static_cast<u8>(0xFFu << (8u - rem_bits));
        if ((prefix.octets[full_bytes] & mask) != (addr.octets[full_bytes] & mask))
            return false;
    }
    return true;
}

Ipv6Address FlipBit(Ipv6Address a, u32 bit_index)
{
    const u32 byte_idx = bit_index / 8u;
    const u32 bit_in_byte = 7u - (bit_index % 8u);
    a.octets[byte_idx] ^= static_cast<u8>(1u << bit_in_byte);
    return a;
}

void TestIpv6PrefixEdgeCases()
{
    const Ipv6Address base{
        {0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
    const Ipv6Address all_zero{};
    const Ipv6Address all_ones{
        {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}};

    // /0 matches every address unconditionally.
    EXPECT_TRUE(Ipv6PrefixMatchRef(all_zero, 0, all_ones));
    EXPECT_TRUE(Ipv6PrefixMatchRef(base, 0, all_zero));

    // Boundary prefix lengths: 1, 63, 64, 65, 127, 128.
    constexpr u8 kEdges[] = {1, 63, 64, 65, 127, 128};
    for (u8 p : kEdges)
    {
        EXPECT_TRUE(Ipv6PrefixMatchRef(base, p, base));
        // Flipping the last bit INSIDE the prefix (bit p - 1) MUST fail.
        EXPECT_FALSE(Ipv6PrefixMatchRef(base, p, FlipBit(base, static_cast<u32>(p) - 1u)));
        // Flipping the first bit OUTSIDE the prefix (bit p) MUST still match (when p < 128).
        if (p < 128u)
            EXPECT_TRUE(Ipv6PrefixMatchRef(base, p, FlipBit(base, static_cast<u32>(p))));
    }

    // Out-of-range prefix lengths > 128 MUST always fail closed.
    EXPECT_FALSE(Ipv6PrefixMatchRef(base, 129, base));
    EXPECT_FALSE(Ipv6PrefixMatchRef(all_zero, 129, all_zero));
    EXPECT_FALSE(Ipv6PrefixMatchRef(base, 255, base));
}

} // namespace

int main()
{
    TestDisasmSseIntegerSimdAndSse3Dup();
    TestDisasmAvxVexAndHostileStreams();
    TestNtSetInformationThreadClassValidation();
    TestIpv6PrefixEdgeCases();
    return ::duetos_host_test::finish_main("tests/host/test_disasm_ntthread_fwv6_wave11.cpp");
}
