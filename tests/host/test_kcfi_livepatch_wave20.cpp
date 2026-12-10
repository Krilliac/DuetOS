// tests/host/test_kcfi_livepatch_wave20.cpp
//
// Wave 20 Track 4 host regression tests covering:
//   1. kernel/security/kcfi.{h,cpp} — KCFI indirect-call policy engine
//      (FNV-1a type hashing, canonical/executable checks, Enforce/Audit/Disabled
//      modes, 32-entry fault ring wraparound, capacity limits, global facade)
//      and KASAN 8:1 shadow window (partial 1..7 byte tail precision, UAF/
//      quarantine, left/right/global/stack redzones, overflow-free bounds).
//   2. kernel/core/livepatch.{h,cpp} — atomic kernel live-patch package
//      validation, E9 rel32 encode/decode range limits, per-CPU quiescence
//      active-frame collision gate, KCFI replacement verification, multi-patch
//      batch commit & rollback ledger restoration, and mid-batch write-failure
//      automatic rollback.
//   3. KcfiLivePatchSelfTest() serial output in g_crypto_serial.

#include "host_test_helper.h"

#include "core/livepatch.h"
#include "crypto_host_shims.h"
#include "security/kcfi.h"

#include <cstring>
#include <memory>
#include <string>

namespace
{

using duetos::i32;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::security::kcfi;
using namespace duetos::core::livepatch;

void FillSymbol(char (&dst)[kLivePatchSymbolCap], const char* src)
{
    std::memset(dst, 0, sizeof(dst));
    if (src != nullptr)
    {
        const std::size_t n = std::strlen(src);
        const std::size_t copy = (n < kLivePatchSymbolCap - 1u) ? n : (kLivePatchSymbolCap - 1u);
        std::memcpy(dst, src, copy);
    }
}

LivePatchPackage MakePackage(u32 id, u32 ver, const char* sym, u64 target, u64 repl, u32 len, u32 hash,
                             const u8 prologue[kLivePatchJmpSize], u8* backing)
{
    LivePatchPackage pkg{};
    pkg.patch_id = id;
    pkg.version = ver;
    FillSymbol(pkg.target_symbol, sym);
    pkg.target_addr = target;
    pkg.replacement_addr = repl;
    pkg.target_len = len;
    pkg.kcfi_type_hash = hash;
    std::memcpy(pkg.expected_prologue, prologue, kLivePatchJmpSize);
    pkg.target_backing = backing;
    return pkg;
}

// ---------------------------------------------------------------------------
// 1. KCFI Registry & Global Facade Tests
// ---------------------------------------------------------------------------

void TestKcfiCoreAndModes()
{
    auto reg = std::make_unique<KcfiRegistry>();
    reg->Reset(KcfiMode::Enforce);

    // Canonical VA boundaries.
    EXPECT_TRUE(KcfiIsCanonicalVa(0x0000000000000000ULL));
    EXPECT_TRUE(KcfiIsCanonicalVa(0x00007FFFFFFFFFFFULL));
    EXPECT_FALSE(KcfiIsCanonicalVa(0x0000800000000000ULL));
    EXPECT_FALSE(KcfiIsCanonicalVa(0xFFFF7FFFFFFFFFFFULL));
    EXPECT_TRUE(KcfiIsCanonicalVa(0xFFFF800000000000ULL));
    EXPECT_TRUE(KcfiIsCanonicalVa(0xFFFFFFFFFFFFFFFFULL));

    // Type hashing.
    EXPECT_EQ(KcfiTypeHashString(nullptr), 0u);
    EXPECT_EQ(KcfiTypeHashString(""), 0u);
    const u32 hash_a = KcfiTypeHashString("void(duetos::u64)");
    const u32 hash_b = KcfiTypeHashString("duetos::i32(void*,duetos::u32)");
    EXPECT_NE(hash_a, 0u);
    EXPECT_NE(hash_b, 0u);
    EXPECT_NE(hash_a, hash_b);
    EXPECT_EQ(hash_a, KcfiTypeHashString("void(duetos::u64)"));

    constexpr u64 kTextBase = 0xFFFFFFFF80100000ULL;
    constexpr u64 kTextSize = 0x00040000ULL;
    EXPECT_TRUE(reg->SetExecutableWindow(kTextBase, kTextSize));

    constexpr u64 kFnValid = kTextBase + 0x1000ULL;
    constexpr u64 kFnNoExec = kTextBase + 0x2000ULL;
    constexpr u64 kFnOutsideWin = kTextBase + kTextSize + 0x1000ULL;
    constexpr u64 kCaller = kTextBase + 0x0200ULL;

    EXPECT_TRUE(reg->RegisterTarget(kFnValid, hash_a, 10u, true));
    EXPECT_FALSE(reg->RegisterTarget(kFnValid, hash_a, 10u, true)); // duplicate rejected
    EXPECT_FALSE(reg->RegisterTarget(0ULL, hash_a, 10u, true));
    EXPECT_FALSE(reg->RegisterTarget(0x0000800000000000ULL, hash_a, 10u, true));
    EXPECT_FALSE(reg->RegisterTarget(kTextBase + 0x1500ULL, 0u, 10u, true));
    EXPECT_TRUE(reg->RegisterTarget(kFnNoExec, hash_b, 10u, false));
    EXPECT_TRUE(reg->RegisterTarget(kFnOutsideWin, hash_a, 11u, true));

    // Enforce mode verdicts.
    KcfiVerdict raw = KcfiVerdict::UnknownTarget;
    EXPECT_EQ(reg->CheckCall(kFnValid, hash_a, kCaller, &raw), KcfiVerdict::Allowed);
    EXPECT_EQ(raw, KcfiVerdict::Allowed);

    EXPECT_EQ(reg->CheckCall(kFnValid, hash_b, kCaller, &raw), KcfiVerdict::TypeHashMismatch);
    EXPECT_EQ(raw, KcfiVerdict::TypeHashMismatch);

    EXPECT_EQ(reg->CheckCall(kTextBase + 0x9000ULL, hash_a, kCaller, &raw), KcfiVerdict::UnknownTarget);
    EXPECT_EQ(raw, KcfiVerdict::UnknownTarget);

    EXPECT_EQ(reg->CheckCall(0x123456789ABCDEF0ULL, hash_a, kCaller, &raw), KcfiVerdict::NonCanonicalTarget);
    EXPECT_EQ(raw, KcfiVerdict::NonCanonicalTarget);

    EXPECT_EQ(reg->CheckCall(kFnNoExec, hash_b, kCaller, &raw), KcfiVerdict::NotExecutable);
    EXPECT_EQ(raw, KcfiVerdict::NotExecutable);

    EXPECT_EQ(reg->CheckCall(kFnOutsideWin, hash_a, kCaller, &raw), KcfiVerdict::NotExecutable);
    EXPECT_EQ(raw, KcfiVerdict::NotExecutable);

    KcfiStats st = reg->Stats();
    EXPECT_EQ(st.total_checks, 6ULL);
    EXPECT_EQ(st.allowed_calls, 1ULL);
    EXPECT_EQ(st.enforced_blocks, 5ULL);
    EXPECT_EQ(st.audit_logged_violations, 0ULL);
    EXPECT_EQ(st.type_mismatch_faults, 1ULL);
    EXPECT_EQ(st.unknown_target_faults, 1ULL);
    EXPECT_EQ(st.non_canonical_faults, 1ULL);
    EXPECT_EQ(st.not_executable_faults, 2ULL);

    // Audit mode: allows call through, records fault with blocked == false.
    reg->SetMode(KcfiMode::Audit);
    EXPECT_EQ(reg->Mode(), KcfiMode::Audit);
    EXPECT_EQ(reg->CheckCall(kFnValid, hash_b, kCaller, &raw), KcfiVerdict::Allowed);
    EXPECT_EQ(raw, KcfiVerdict::TypeHashMismatch);

    KcfiViolationRecord last{};
    EXPECT_TRUE(reg->LatestViolation(&last));
    EXPECT_EQ(last.verdict, KcfiVerdict::TypeHashMismatch);
    EXPECT_EQ(last.mode_at_fault, KcfiMode::Audit);
    EXPECT_FALSE(last.blocked);
    EXPECT_EQ(last.expected_type_hash, hash_b);
    EXPECT_EQ(last.actual_type_hash, hash_a);
    EXPECT_EQ(last.module_id, 10u);

    // Disabled mode: allows without recording violations.
    const u32 seq_before = last.seq;
    reg->SetMode(KcfiMode::Disabled);
    EXPECT_EQ(reg->CheckCall(0x0000800000000000ULL, hash_a, kCaller, &raw), KcfiVerdict::Allowed);
    EXPECT_EQ(raw, KcfiVerdict::Allowed);
    EXPECT_TRUE(reg->LatestViolation(&last));
    EXPECT_EQ(last.seq, seq_before);

    // Module unregister removes only that module's targets.
    EXPECT_EQ(reg->UnregisterModule(10u), 2u);
    EXPECT_EQ(reg->Stats().registered_targets, 1u);
    EXPECT_TRUE(reg->UnregisterTarget(kFnOutsideWin));
    EXPECT_EQ(reg->Stats().registered_targets, 0u);
}

void TestKcfiRingWrapAndCapacity()
{
    auto reg = std::make_unique<KcfiRegistry>();
    reg->Reset(KcfiMode::Enforce);

    constexpr u64 kBase = 0xFFFFFFFF80300000ULL;
    const u32 hash = KcfiTypeHashString("cap_fn()");
    for (u32 i = 0u; i < kKcfiMaxTargets; ++i)
    {
        EXPECT_TRUE(reg->RegisterTarget(kBase + (static_cast<u64>(i) * 16ULL), hash, 1u, true));
    }
    EXPECT_EQ(reg->Stats().registered_targets, kKcfiMaxTargets);
    EXPECT_FALSE(reg->RegisterTarget(kBase + (static_cast<u64>(kKcfiMaxTargets) * 16ULL), hash, 1u, true));

    // Push 40 violations (> kKcfiViolationRingSize = 32) and verify tail ordering.
    for (u32 i = 0u; i < 40u; ++i)
    {
        EXPECT_EQ(reg->CheckCall(kBase + 0x100000ULL + (static_cast<u64>(i) * 8ULL), hash, kBase),
                  KcfiVerdict::UnknownTarget);
    }

    KcfiViolationRecord ring[kKcfiViolationRingSize] = {};
    const u32 copied = reg->CopyViolations(ring, kKcfiViolationRingSize);
    EXPECT_EQ(copied, kKcfiViolationRingSize);
    EXPECT_EQ(ring[0].seq, 9u);
    EXPECT_EQ(ring[kKcfiViolationRingSize - 1u].seq, 40u);
    for (u32 i = 1u; i < copied; ++i)
    {
        EXPECT_EQ(ring[i].seq, ring[i - 1u].seq + 1u);
    }

    // Exercise global thread-safe KCFI facade.
    KcfiInit(KcfiMode::Enforce);
    EXPECT_EQ(KcfiGetMode(), KcfiMode::Enforce);
    EXPECT_TRUE(KcfiRegisterTarget(kBase, hash, 7u, true));
    EXPECT_EQ(KcfiCheckCall(kBase, hash, kBase + 4ULL), KcfiVerdict::Allowed);
    EXPECT_EQ(KcfiCheckCall(kBase, hash ^ 0x1234u, kBase + 4ULL), KcfiVerdict::TypeHashMismatch);
    EXPECT_EQ(KcfiGetStats().enforced_blocks, 1ULL);
    EXPECT_EQ(KcfiUnregisterModule(7u), 1u);
}

// ---------------------------------------------------------------------------
// 2. KASAN 8:1 Shadow Window Tests
// ---------------------------------------------------------------------------

void TestKasanPartialTailAndRedzones()
{
    auto win = std::make_unique<KasanShadowWindow>();
    constexpr u64 kBase = 0xFFFF880001000000ULL;

    // Invalid init checks.
    EXPECT_FALSE(win->Init(kBase, 0ULL));
    EXPECT_FALSE(win->Init(kBase, kKasanWindowBytes + 8ULL));
    EXPECT_FALSE(win->Init(kBase, 100ULL)); // not 8-byte aligned
    EXPECT_FALSE(win->Init(kBase + 4ULL, 1024ULL));
    EXPECT_FALSE(win->Init(0xFFFFFFFFFFFFF000ULL, kKasanWindowBytes)); // wraparound

    EXPECT_TRUE(win->Init(kBase, kKasanWindowBytes, kKasanShadowHeapRedzone));
    EXPECT_TRUE(win->IsInitialized());
    EXPECT_EQ(win->BaseVa(), kBase);
    EXPECT_EQ(win->RegionSize(), static_cast<u64>(kKasanWindowBytes));

    // 11-byte allocation at base + 16 (surrounded by 16-byte heap redzones).
    constexpr u64 kObj11 = kBase + 16ULL;
    EXPECT_FALSE(win->UnpoisonRange(kObj11 + 1ULL, 11ULL)); // unaligned start rejected
    EXPECT_TRUE(win->UnpoisonRange(kObj11, 11ULL));

    bool valid = false;
    EXPECT_EQ(win->ReadShadowByte(kObj11, &valid), kKasanShadowAccessible);
    EXPECT_TRUE(valid);
    EXPECT_EQ(win->ReadShadowByte(kObj11 + 8ULL, &valid), static_cast<u8>(3u));
    EXPECT_TRUE(valid);

    // Every byte 0..10 (8 + 3) passes; byte 11 (12th byte) fails as OutOfBoundsRight.
    for (u64 off = 0ULL; off < 11ULL; ++off)
    {
        EXPECT_EQ(win->CheckAccess(kObj11 + off, 1ULL, false), KasanAccessResult::Ok);
    }
    EXPECT_EQ(win->CheckAccess(kObj11, 11ULL, true), KasanAccessResult::Ok);
    EXPECT_EQ(win->CheckAccess(kObj11 + 4ULL, 7ULL, false), KasanAccessResult::Ok);
    EXPECT_EQ(win->CheckAccess(kObj11 + 8ULL, 3ULL, true), KasanAccessResult::Ok);

    EXPECT_EQ(win->CheckAccess(kObj11 + 11ULL, 1ULL, false), KasanAccessResult::OutOfBoundsRight);
    EXPECT_EQ(win->CheckAccess(kObj11 + 8ULL, 4ULL, true), KasanAccessResult::OutOfBoundsRight);
    EXPECT_EQ(win->CheckAccess(kObj11 + 4ULL, 8ULL, true), KasanAccessResult::OutOfBoundsRight);
    EXPECT_EQ(win->CheckAccess(kObj11, 12ULL, false), KasanAccessResult::OutOfBoundsRight);

    // Left heap redzone checks (1-byte before and spanning from left redzone into object).
    EXPECT_EQ(win->CheckAccess(kObj11 - 1ULL, 1ULL, false), KasanAccessResult::OutOfBoundsLeft);
    EXPECT_EQ(win->CheckAccess(kObj11 - 4ULL, 8ULL, true), KasanAccessResult::OutOfBoundsLeft);

    // Exhaustive partial tail sizes 1..7 + aligned 8/16.
    constexpr u64 kScratch = kBase + 512ULL;
    for (u64 sz = 1ULL; sz <= 16ULL; ++sz)
    {
        EXPECT_TRUE(win->PoisonRange(kScratch - 16ULL, 48ULL, kKasanShadowHeapRedzone));
        EXPECT_TRUE(win->UnpoisonRange(kScratch, sz));
        EXPECT_EQ(win->CheckAccess(kScratch, sz, true), KasanAccessResult::Ok);
        EXPECT_EQ(win->CheckAccess(kScratch + sz - 1ULL, 1ULL, false), KasanAccessResult::Ok);
        EXPECT_EQ(win->CheckAccess(kScratch + sz, 1ULL, true), KasanAccessResult::OutOfBoundsRight);
        EXPECT_EQ(win->CheckAccess(kScratch - 1ULL, 1ULL, true), KasanAccessResult::OutOfBoundsLeft);
    }

    // Use-after-free (0xFB) and quarantine (0xFE).
    EXPECT_TRUE(win->PoisonRange(kObj11, 16ULL, kKasanShadowFreed));
    EXPECT_EQ(win->CheckAccess(kObj11, 4ULL, false), KasanAccessResult::UseAfterFree);
    EXPECT_EQ(win->CheckAccess(kObj11 + 10ULL, 1ULL, true), KasanAccessResult::UseAfterFree);

    EXPECT_TRUE(win->PoisonRange(kObj11, 16ULL, kKasanShadowQuarantine));
    EXPECT_EQ(win->CheckAccess(kObj11, 8ULL, true), KasanAccessResult::UseAfterFree);

    // Global (0xFC), stack (0xFD), and deep heap (0xFA) redzones.
    EXPECT_TRUE(win->PoisonRange(kBase + 1024ULL, 16ULL, kKasanShadowGlobalRedzone));
    EXPECT_EQ(win->CheckAccess(kBase + 1024ULL, 4ULL, false), KasanAccessResult::RedzoneHit);

    EXPECT_TRUE(win->PoisonRange(kBase + 1056ULL, 16ULL, kKasanShadowStackRedzone));
    EXPECT_EQ(win->CheckAccess(kBase + 1060ULL, 4ULL, true), KasanAccessResult::RedzoneHit);

    EXPECT_EQ(win->CheckAccess(kBase, 4ULL, false), KasanAccessResult::RedzoneHit);

    // Unmapped & overflow-free span checks.
    EXPECT_EQ(win->CheckAccess(kBase - 8ULL, 8ULL, false), KasanAccessResult::Unmapped);
    EXPECT_EQ(win->CheckAccess(kBase + kKasanWindowBytes, 1ULL, false), KasanAccessResult::Unmapped);
    EXPECT_EQ(win->CheckAccess(kBase + kKasanWindowBytes - 2ULL, 4ULL, true), KasanAccessResult::Unmapped);
    EXPECT_EQ(win->CheckAccess(~0ULL, 8ULL, false), KasanAccessResult::Unmapped);
    EXPECT_EQ(win->CheckAccess(kBase, ~0ULL, true), KasanAccessResult::Unmapped);

    // Reject invalid poison tags (< 0x08).
    EXPECT_FALSE(win->PoisonRange(kBase, 8ULL, 0x00u));
    EXPECT_FALSE(win->PoisonRange(kBase, 8ULL, 0x07u));

    KasanFaultRecord fault{};
    EXPECT_TRUE(win->LastFault(&fault));
    EXPECT_EQ(fault.result, KasanAccessResult::Unmapped);
    EXPECT_TRUE(fault.is_write);

    // Global facade round-trip.
    EXPECT_TRUE(KasanInitWindow(kBase, 4096ULL, kKasanShadowHeapRedzone));
    EXPECT_TRUE(KasanUnpoisonRange(kBase + 32ULL, 11ULL));
    EXPECT_EQ(KasanCheckAccess(kBase + 32ULL, 11ULL, false), KasanAccessResult::Ok);
    EXPECT_EQ(KasanCheckAccess(kBase + 43ULL, 1ULL, true), KasanAccessResult::OutOfBoundsRight);
    EXPECT_TRUE(KasanPoisonRange(kBase + 32ULL, 16ULL, kKasanShadowFreed));
    EXPECT_EQ(KasanCheckAccess(kBase + 32ULL, 1ULL, false), KasanAccessResult::UseAfterFree);
    KasanResetWindow();
    EXPECT_EQ(KasanCheckAccess(kBase + 32ULL, 1ULL, false), KasanAccessResult::Unmapped);
}

// ---------------------------------------------------------------------------
// 3. Atomic Live-Patch Staging, Quiescence & Rollback Ledger Tests
// ---------------------------------------------------------------------------

void TestLivePatchQuiescenceAndRel32()
{
    constexpr u64 kTarget = 0xFFFFFFFF80401000ULL;
    constexpr u32 kLen = 40u;

    // Boundary tests on [kTarget, kTarget + kLen).
    const u64 clean_rips[] = {kTarget - 1ULL, kTarget + kLen, 0xFFFFFFFF80100000ULL};
    EXPECT_TRUE(LivePatchVerifyNoActiveFrames(kTarget, kLen, clean_rips, 3u));
    EXPECT_TRUE(LivePatchVerifyNoActiveFrames(kTarget, kLen, nullptr, 0u));

    u64 colliding = 0ULL;
    const u64 hit_start[] = {kTarget};
    EXPECT_FALSE(LivePatchVerifyNoActiveFrames(kTarget, kLen, hit_start, 1u, &colliding));
    EXPECT_EQ(colliding, kTarget);

    const u64 hit_last[] = {kTarget + kLen - 1ULL};
    EXPECT_FALSE(LivePatchVerifyNoActiveFrames(kTarget, kLen, hit_last, 1u, &colliding));
    EXPECT_EQ(colliding, kTarget + kLen - 1ULL);

    // Fail-closed guards.
    EXPECT_FALSE(LivePatchVerifyNoActiveFrames(kTarget, 0u, clean_rips, 3u));
    EXPECT_FALSE(LivePatchVerifyNoActiveFrames(kTarget, kLen, nullptr, 1u));
    EXPECT_FALSE(LivePatchVerifyNoActiveFrames(0xFFFFFFFFFFFFFFF0ULL, 32u, clean_rips, 1u));

    // rel32 encode/decode exact extremes.
    u8 jmp[kLivePatchJmpSize] = {};
    i32 rel = 0;
    u64 decoded = 0ULL;
    i32 decoded_rel = 0;

    // Max positive displacement: +0x7FFFFFFF (keep base below 0xFFFFFFFF80000000 so
    // base + 5 + 0x7FFFFFFF stays in canonical high-half space without 64-bit wraparound).
    constexpr u64 kLowTarget = 0xFFFFFFFF00401000ULL;
    const u64 max_pos = kLowTarget + 5ULL + 0x7FFFFFFFULL;
    EXPECT_TRUE(LivePatchEncodeJmpRel32(kLowTarget, max_pos, jmp, &rel));
    EXPECT_EQ(jmp[0], kLivePatchJmpOpcode);
    EXPECT_EQ(rel, 2147483647);
    EXPECT_TRUE(LivePatchDecodeJmpRel32(kLowTarget, jmp, &decoded, &decoded_rel));
    EXPECT_EQ(decoded, max_pos);
    EXPECT_EQ(decoded_rel, rel);

    // +0x80000000 overflows signed 32-bit.
    EXPECT_FALSE(LivePatchEncodeJmpRel32(kLowTarget, kLowTarget + 5ULL + 0x80000000ULL, jmp));

    // Max negative displacement: -0x80000000 (INT32_MIN).
    constexpr u64 kHighTarget = 0xFFFFFFFF90000000ULL;
    const u64 max_neg = (kHighTarget + 5ULL) - 0x80000000ULL;
    EXPECT_TRUE(LivePatchEncodeJmpRel32(kHighTarget, max_neg, jmp, &rel));
    EXPECT_EQ(rel, static_cast<i32>(-2147483647 - 1));
    EXPECT_TRUE(LivePatchDecodeJmpRel32(kHighTarget, jmp, &decoded, &decoded_rel));
    EXPECT_EQ(decoded, max_neg);
    EXPECT_EQ(decoded_rel, rel);

    // -(0x80000001) underflows signed 32-bit.
    EXPECT_FALSE(LivePatchEncodeJmpRel32(kHighTarget, (kHighTarget + 5ULL) - 0x80000001ULL, jmp));

    // Cross-half jump is out of rel32 range.
    EXPECT_FALSE(LivePatchEncodeJmpRel32(kHighTarget, 0x0000000000400000ULL, jmp));
}

struct MockPatchMem
{
    static constexpr u32 kSlots = 3u;
    u64 vas[kSlots];
    u8 bufs[kSlots][8];
    u32 fail_write_call;
    u32 write_calls;
};

bool MockRead(void* ctx, u64 target_va, u8* out_buf, u32 len)
{
    auto* m = static_cast<MockPatchMem*>(ctx);
    if (len != kLivePatchJmpSize)
    {
        return false;
    }
    for (u32 i = 0u; i < MockPatchMem::kSlots; ++i)
    {
        if (m->vas[i] == target_va)
        {
            std::memcpy(out_buf, m->bufs[i], len);
            return true;
        }
    }
    return false;
}

bool MockWrite(void* ctx, u64 target_va, const u8* in_buf, u32 len)
{
    auto* m = static_cast<MockPatchMem*>(ctx);
    if (len != kLivePatchJmpSize)
    {
        return false;
    }
    const u32 call_idx = m->write_calls++;
    if (m->fail_write_call != 0xFFFFFFFFu && call_idx == m->fail_write_call)
    {
        return false;
    }
    for (u32 i = 0u; i < MockPatchMem::kSlots; ++i)
    {
        if (m->vas[i] == target_va)
        {
            std::memcpy(m->bufs[i], in_buf, len);
            return true;
        }
    }
    return false;
}

void TestLivePatchBatchCommitAndRollback()
{
    auto reg = std::make_unique<KcfiRegistry>();
    auto ledger = std::make_unique<LivePatchLedger>();
    reg->Reset(KcfiMode::Enforce);

    constexpr u64 kT0 = 0xFFFFFFFF80501000ULL;
    constexpr u64 kR0 = 0xFFFFFFFF80511000ULL;
    constexpr u64 kT1 = 0xFFFFFFFF80502000ULL;
    constexpr u64 kR1 = 0xFFFFFFFF80512000ULL;
    constexpr u64 kT2 = 0xFFFFFFFF80503000ULL;
    constexpr u64 kR2 = 0xFFFFFFFF80513000ULL;

    const u32 h0 = KcfiTypeHashString("lp_batch_0()");
    const u32 h1 = KcfiTypeHashString("lp_batch_1()");
    const u32 h2 = KcfiTypeHashString("lp_batch_2()");
    EXPECT_TRUE(reg->RegisterTarget(kR0, h0, 1u, true));
    EXPECT_TRUE(reg->RegisterTarget(kR1, h1, 1u, true));
    EXPECT_TRUE(reg->RegisterTarget(kR2, h2, 1u, true));

    const u8 nop5[kLivePatchJmpSize] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u};
    const u8 alt5[kLivePatchJmpSize] = {0x90u, 0x90u, 0x90u, 0x90u, 0x90u};

    MockPatchMem mem{};
    mem.vas[0] = kT0;
    mem.vas[1] = kT1;
    mem.vas[2] = kT2;
    std::memcpy(mem.bufs[0], nop5, kLivePatchJmpSize);
    std::memcpy(mem.bufs[1], nop5, kLivePatchJmpSize);
    std::memcpy(mem.bufs[2], alt5, kLivePatchJmpSize);
    mem.fail_write_call = 0xFFFFFFFFu;
    mem.write_calls = 0u;

    LivePatchMemoryOps ops{MockRead, MockWrite, &mem};

    const LivePatchPackage p0 = MakePackage(1u, 1u, "sys::Fn0", kT0, kR0, 32u, h0, nop5, nullptr);
    const LivePatchPackage p1 = MakePackage(2u, 1u, "sys::Fn1", kT1, kR1, 32u, h1, nop5, nullptr);
    const LivePatchPackage p2 = MakePackage(3u, 1u, "sys::Fn2", kT2, kR2, 32u, h2, alt5, nullptr);

    // 1. Package validation edge cases.
    LivePatchPackage bad = p0;
    bad.replacement_addr = kT0 + 0x90000000ULL; // > +2 GiB
    EXPECT_EQ(LivePatchValidatePackage(bad), LivePatchStatus::Rel32OutOfRange);
    bad = p0;
    bad.target_addr = 0x0000800000000000ULL;
    EXPECT_EQ(LivePatchValidatePackage(bad), LivePatchStatus::NonCanonicalAddress);
    bad = p0;
    bad.target_len = 4u;
    EXPECT_EQ(LivePatchValidatePackage(bad), LivePatchStatus::InvalidPackage);

    // 2. Duplicate ID and overlapping target rejection.
    ledger->Reset(&ops);
    EXPECT_EQ(ledger->Stage(p0), LivePatchStatus::Ok);
    EXPECT_EQ(ledger->Stage(p0), LivePatchStatus::DuplicatePatchId);
    LivePatchPackage overlap = p1;
    overlap.target_addr = kT0 + 16ULL;
    EXPECT_EQ(ledger->Stage(overlap), LivePatchStatus::DuplicateTarget);

    // 3. KCFI mismatch rejects entire batch cleanly without touching bytes.
    ledger->Reset(&ops);
    LivePatchPackage wrong_kcfi = p1;
    wrong_kcfi.kcfi_type_hash = h0; // mismatched hash for kR1
    EXPECT_EQ(ledger->Stage(p0), LivePatchStatus::Ok);
    EXPECT_EQ(ledger->Stage(wrong_kcfi), LivePatchStatus::Ok);
    EXPECT_EQ(ledger->CommitBatch(nullptr, 0u, reg.get()), LivePatchStatus::KcfiMismatch);
    EXPECT_EQ(ledger->State(), LivePatchState::FailedRolledBack);
    EXPECT_EQ(std::memcmp(mem.bufs[0], nop5, kLivePatchJmpSize), 0);
    EXPECT_EQ(std::memcmp(mem.bufs[1], nop5, kLivePatchJmpSize), 0);

    // 4. Prologue mismatch rejects entire batch without touching bytes.
    ledger->Reset(&ops);
    LivePatchPackage bad_pro = p2;
    bad_pro.expected_prologue[0] = 0xCCu;
    EXPECT_EQ(ledger->Stage(p0), LivePatchStatus::Ok);
    EXPECT_EQ(ledger->Stage(bad_pro), LivePatchStatus::Ok);
    EXPECT_EQ(ledger->CommitBatch(nullptr, 0u, reg.get()), LivePatchStatus::PrologueMismatch);
    EXPECT_EQ(ledger->State(), LivePatchState::FailedRolledBack);
    EXPECT_EQ(std::memcmp(mem.bufs[0], nop5, kLivePatchJmpSize), 0);
    EXPECT_EQ(std::memcmp(mem.bufs[2], alt5, kLivePatchJmpSize), 0);

    // 5. Successful 3-patch atomic commit + explicit rollback restoration.
    ledger->Reset(&ops);
    EXPECT_EQ(ledger->Stage(p0), LivePatchStatus::Ok);
    EXPECT_EQ(ledger->Stage(p1), LivePatchStatus::Ok);
    EXPECT_EQ(ledger->Stage(p2), LivePatchStatus::Ok);
    EXPECT_EQ(ledger->EntryCount(), 3u);
    EXPECT_EQ(ledger->State(), LivePatchState::Staged);

    const u64 quiet_rips[] = {0xFFFFFFFF80100000ULL, kT2 + 32ULL};
    EXPECT_EQ(ledger->CommitBatch(quiet_rips, 2u, reg.get()), LivePatchStatus::Ok);
    EXPECT_EQ(ledger->State(), LivePatchState::Applied);
    EXPECT_EQ(ledger->AppliedCount(), 3u);
    EXPECT_EQ(ledger->TotalCommits(), 1u);

    u64 dst = 0ULL;
    EXPECT_TRUE(LivePatchDecodeJmpRel32(kT0, mem.bufs[0], &dst));
    EXPECT_EQ(dst, kR0);
    EXPECT_TRUE(LivePatchDecodeJmpRel32(kT1, mem.bufs[1], &dst));
    EXPECT_EQ(dst, kR1);
    EXPECT_TRUE(LivePatchDecodeJmpRel32(kT2, mem.bufs[2], &dst));
    EXPECT_EQ(dst, kR2);

    EXPECT_EQ(ledger->RollbackBatch(), LivePatchStatus::Ok);
    EXPECT_EQ(ledger->State(), LivePatchState::Reverted);
    EXPECT_EQ(ledger->AppliedCount(), 0u);
    EXPECT_EQ(ledger->TotalRollbacks(), 1u);
    EXPECT_EQ(std::memcmp(mem.bufs[0], nop5, kLivePatchJmpSize), 0);
    EXPECT_EQ(std::memcmp(mem.bufs[1], nop5, kLivePatchJmpSize), 0);
    EXPECT_EQ(std::memcmp(mem.bufs[2], alt5, kLivePatchJmpSize), 0);

    // 6. Mid-batch write failure on 3rd patch rolls back 1st and 2nd automatically.
    mem.write_calls = 0u;
    mem.fail_write_call = 2u; // fail on patch #2 (0-indexed)
    ledger->Reset(&ops);
    EXPECT_EQ(ledger->Stage(p0), LivePatchStatus::Ok);
    EXPECT_EQ(ledger->Stage(p1), LivePatchStatus::Ok);
    EXPECT_EQ(ledger->Stage(p2), LivePatchStatus::Ok);
    EXPECT_EQ(ledger->CommitBatch(quiet_rips, 2u, reg.get()), LivePatchStatus::WriteFailed);
    EXPECT_EQ(ledger->State(), LivePatchState::FailedRolledBack);
    EXPECT_EQ(ledger->AppliedCount(), 0u);
    EXPECT_EQ(std::memcmp(mem.bufs[0], nop5, kLivePatchJmpSize), 0);
    EXPECT_EQ(std::memcmp(mem.bufs[1], nop5, kLivePatchJmpSize), 0);
    EXPECT_EQ(std::memcmp(mem.bufs[2], alt5, kLivePatchJmpSize), 0);

    // 7. Journal capacity (kMaxLivePatchOps = 32) and global facade round-trip.
    ledger->Reset();
    for (u32 i = 0u; i < kMaxLivePatchOps; ++i)
    {
        const u64 t = 0xFFFFFFFF80600000ULL + (static_cast<u64>(i) * 64ULL);
        const u64 r = 0xFFFFFFFF80700000ULL + (static_cast<u64>(i) * 64ULL);
        const LivePatchPackage p = MakePackage(100u + i, 1u, "sys::CapFn", t, r, 32u, h0, nop5, nullptr);
        EXPECT_EQ(ledger->Stage(p), LivePatchStatus::Ok);
    }
    const LivePatchPackage extra =
        MakePackage(999u, 1u, "sys::Extra", 0xFFFFFFFF80650000ULL, 0xFFFFFFFF80750000ULL, 32u, h0, nop5, nullptr);
    EXPECT_EQ(ledger->Stage(extra), LivePatchStatus::JournalFull);

    // Global facade round-trip with direct target_backing buffer.
    u8 backing[8] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u, 0xC3u, 0x90u, 0x90u};
    LivePatchReset();
    const LivePatchPackage gp = MakePackage(501u, 2u, "sys::GlobalFn", kT0, kR0, 16u, h0, nop5, backing);
    EXPECT_EQ(LivePatchStage(gp), LivePatchStatus::Ok);
    EXPECT_EQ(LivePatchGetState(), LivePatchState::Staged);
    EXPECT_EQ(LivePatchGetEntryCount(), 1u);
    EXPECT_EQ(LivePatchCommit(quiet_rips, 2u, reg.get()), LivePatchStatus::Ok);
    EXPECT_EQ(LivePatchGetState(), LivePatchState::Applied);
    EXPECT_EQ(backing[0], kLivePatchJmpOpcode);
    EXPECT_EQ(LivePatchRollback(), LivePatchStatus::Ok);
    EXPECT_EQ(LivePatchGetState(), LivePatchState::Reverted);
    EXPECT_EQ(std::memcmp(backing, nop5, kLivePatchJmpSize), 0);
}

// ---------------------------------------------------------------------------
// 4. Boot / Host Self-Test Serial Verification
// ---------------------------------------------------------------------------

void TestSelfTestSerialOutput()
{
    g_crypto_serial.clear();
    KcfiLivePatchSelfTest();
    EXPECT_NE(g_crypto_serial.find("[kcfi-livepatch-selftest] PASS"), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
}

} // namespace

int main()
{
    TestKcfiCoreAndModes();
    TestKcfiRingWrapAndCapacity();
    TestKasanPartialTailAndRedzones();
    TestLivePatchQuiescenceAndRel32();
    TestLivePatchBatchCommitAndRollback();
    TestSelfTestSerialOutput();
    return duetos_host_test::finish_main("kcfi_livepatch_wave20");
}
