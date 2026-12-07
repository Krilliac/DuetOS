#include "core/livepatch.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "sync/spinlock.h"
#endif

namespace duetos::core::livepatch
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define DUETOS_LP_NOINLINE __declspec(noinline)
#else
#define DUETOS_LP_NOINLINE __attribute__((noinline))
#endif

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
struct LivePatchSpinLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

constinit LivePatchSpinLock g_livepatch_lock = {};

class LivePatchLockGuard
{
  public:
    explicit LivePatchLockGuard(LivePatchSpinLock& lock) noexcept : m_lock(lock)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange(&m_lock.state, 1) != 0)
        {
            _mm_pause();
        }
#else
        while (__atomic_exchange_n(&m_lock.state, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
#endif
    }

    ~LivePatchLockGuard() noexcept
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    LivePatchLockGuard(const LivePatchLockGuard&) = delete;
    LivePatchLockGuard& operator=(const LivePatchLockGuard&) = delete;

  private:
    LivePatchSpinLock& m_lock;
};
#else
constinit sync::SpinLock g_livepatch_lock = {};
using LivePatchLockGuard = sync::SpinLockGuard;
#endif

constinit LivePatchLedger g_livepatch_ledger = {};

bool HasValidSymbol(const char (&sym)[kLivePatchSymbolCap]) noexcept
{
    if (sym[0] == '\0')
    {
        return false;
    }
    for (u32 i = 0u; i < kLivePatchSymbolCap; ++i)
    {
        if (sym[i] == '\0')
        {
            return true;
        }
    }
    return false;
}

bool BytesEqual(const u8* a, const u8* b, u32 len) noexcept
{
    for (u32 i = 0u; i < len; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

void CopyBytes(u8* dst, const u8* src, u32 len) noexcept
{
    for (u32 i = 0u; i < len; ++i)
    {
        dst[i] = src[i];
    }
}

void CopySymbol(char (&dst)[kLivePatchSymbolCap], const char* src) noexcept
{
    u32 i = 0u;
    if (src != nullptr)
    {
        for (; i + 1u < kLivePatchSymbolCap && src[i] != '\0'; ++i)
        {
            dst[i] = src[i];
        }
    }
    for (; i < kLivePatchSymbolCap; ++i)
    {
        dst[i] = '\0';
    }
}

bool RangesOverlap(u64 a_base, u32 a_len, u64 b_base, u32 b_len) noexcept
{
    const u64 a_end = a_base + static_cast<u64>(a_len);
    const u64 b_end = b_base + static_cast<u64>(b_len);
    return (a_base < b_end) && (b_base < a_end);
}

bool ReadTargetBytes(const LivePatchMemoryOps& ops, const LivePatchPackage& pkg, u8 out_buf[kLivePatchJmpSize]) noexcept
{
    if (ops.read_bytes != nullptr)
    {
        return ops.read_bytes(ops.ctx, pkg.target_addr, out_buf, kLivePatchJmpSize);
    }
    if (pkg.target_backing != nullptr)
    {
        CopyBytes(out_buf, pkg.target_backing, kLivePatchJmpSize);
        return true;
    }
    return false;
}

bool WriteTargetBytes(const LivePatchMemoryOps& ops, const LivePatchPackage& pkg,
                      const u8 in_buf[kLivePatchJmpSize]) noexcept
{
    if (ops.write_bytes != nullptr)
    {
        return ops.write_bytes(ops.ctx, pkg.target_addr, in_buf, kLivePatchJmpSize);
    }
    if (pkg.target_backing != nullptr)
    {
        CopyBytes(pkg.target_backing, in_buf, kLivePatchJmpSize);
        return true;
    }
    return false;
}

bool VerifyKcfiReplacement(const security::kcfi::KcfiRegistry& reg, u64 replacement_va, u32 expected_hash) noexcept
{
    if (expected_hash == 0u || !security::kcfi::KcfiIsCanonicalVa(replacement_va))
    {
        return false;
    }
    const security::kcfi::KcfiTargetEntry* entry = reg.LookupTarget(replacement_va);
    if (entry == nullptr || !entry->active || !entry->executable)
    {
        return false;
    }
    if (reg.exec_window_size != 0ULL)
    {
        if (replacement_va < reg.exec_window_base || (replacement_va - reg.exec_window_base) >= reg.exec_window_size)
        {
            return false;
        }
    }
    return entry->type_hash == expected_hash;
}

void EmitSelfTestPass(const char* detail) noexcept
{
    arch::SerialWrite("[kcfi-livepatch-selftest] PASS (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
}

void EmitSelfTestFail(const char* reason) noexcept
{
    arch::SerialWrite("[kcfi-livepatch-selftest] FAIL (");
    arch::SerialWrite(reason);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2004u);
}

// ---------------------------------------------------------------------------
// Self-test helpers (all large fixtures in static BSS to keep stacks < 2 KiB)
// ---------------------------------------------------------------------------

DUETOS_LP_NOINLINE bool SelfTestKcfi() noexcept
{
    using namespace security::kcfi;
    static KcfiRegistry reg;
    reg.Reset(KcfiMode::Enforce);

    constexpr u64 kExecBase = 0xFFFFFFFF80100000ULL;
    constexpr u64 kExecSize = 0x00100000ULL;
    if (!reg.SetExecutableWindow(kExecBase, kExecSize))
    {
        return false;
    }

    const u32 hash_fn_a = KcfiTypeHashString("void(u64,u32)");
    const u32 hash_fn_b = KcfiTypeHashString("i32(void*)");
    if (hash_fn_a == 0u || hash_fn_b == 0u || hash_fn_a == hash_fn_b)
    {
        return false;
    }

    constexpr u64 kFnA = kExecBase + 0x1000ULL;
    constexpr u64 kFnB = kExecBase + 0x2000ULL;
    constexpr u64 kCaller = kExecBase + 0x0400ULL;
    if (!reg.RegisterTarget(kFnA, hash_fn_a, 1u, true))
    {
        return false;
    }
    if (!reg.RegisterTarget(kFnB, hash_fn_b, 1u, false))
    {
        return false;
    }

    if (reg.CheckCall(kFnA, hash_fn_a, kCaller) != KcfiVerdict::Allowed)
    {
        return false;
    }
    if (reg.CheckCall(kFnA, hash_fn_b, kCaller) != KcfiVerdict::TypeHashMismatch)
    {
        return false;
    }
    if (reg.CheckCall(kExecBase + 0x3000ULL, hash_fn_a, kCaller) != KcfiVerdict::UnknownTarget)
    {
        return false;
    }
    if (reg.CheckCall(0x0000800000000000ULL, hash_fn_a, kCaller) != KcfiVerdict::NonCanonicalTarget)
    {
        return false;
    }
    if (reg.CheckCall(kFnB, hash_fn_b, kCaller) != KcfiVerdict::NotExecutable)
    {
        return false;
    }

    reg.SetMode(KcfiMode::Audit);
    KcfiVerdict raw = KcfiVerdict::Allowed;
    if (reg.CheckCall(kFnA, hash_fn_b, kCaller, &raw) != KcfiVerdict::Allowed)
    {
        return false;
    }
    if (raw != KcfiVerdict::TypeHashMismatch)
    {
        return false;
    }

    KcfiViolationRecord last{};
    if (!reg.LatestViolation(&last) || last.blocked || last.verdict != KcfiVerdict::TypeHashMismatch)
    {
        return false;
    }
    return true;
}

DUETOS_LP_NOINLINE bool SelfTestKasan() noexcept
{
    using namespace security::kcfi;
    static KasanShadowWindow win;

    constexpr u64 kBase = 0xFFFF880000100000ULL;
    if (!win.Init(kBase, kKasanWindowBytes, kKasanShadowHeapRedzone))
    {
        return false;
    }

    // 11-byte allocation at offset 16: bytes [16..26] accessible (8 + 3), byte 27 OOB-right.
    constexpr u64 kObj = kBase + 16ULL;
    if (!win.UnpoisonRange(kObj, 11ULL))
    {
        return false;
    }
    if (win.CheckAccess(kObj, 8ULL, false) != KasanAccessResult::Ok)
    {
        return false;
    }
    if (win.CheckAccess(kObj + 8ULL, 3ULL, true) != KasanAccessResult::Ok)
    {
        return false;
    }
    if (win.CheckAccess(kObj + 11ULL, 1ULL, true) != KasanAccessResult::OutOfBoundsRight)
    {
        return false;
    }
    if (win.CheckAccess(kObj - 1ULL, 1ULL, false) != KasanAccessResult::OutOfBoundsLeft)
    {
        return false;
    }

    // Free object and verify UAF detection.
    if (!win.PoisonRange(kObj, 16ULL, kKasanShadowFreed))
    {
        return false;
    }
    if (win.CheckAccess(kObj, 4ULL, false) != KasanAccessResult::UseAfterFree)
    {
        return false;
    }

    // Stack/global redzones & unmapped check.
    if (!win.PoisonRange(kBase + 256ULL, 16ULL, kKasanShadowStackRedzone))
    {
        return false;
    }
    if (win.CheckAccess(kBase + 256ULL, 4ULL, true) != KasanAccessResult::RedzoneHit)
    {
        return false;
    }
    if (win.CheckAccess(kBase + kKasanWindowBytes, 1ULL, false) != KasanAccessResult::Unmapped)
    {
        return false;
    }
    return true;
}

struct SelfTestFailWriteCtx
{
    u8* buf0;
    u8* buf1;
    u64 va0;
    u64 va1;
    u32 fail_on_write_index;
    u32 write_calls;
};

bool SelfTestMemRead(void* ctx, u64 target_va, u8* out_buf, u32 len) noexcept
{
    auto* c = static_cast<SelfTestFailWriteCtx*>(ctx);
    if (len != kLivePatchJmpSize)
    {
        return false;
    }
    if (target_va == c->va0)
    {
        CopyBytes(out_buf, c->buf0, len);
        return true;
    }
    if (target_va == c->va1)
    {
        CopyBytes(out_buf, c->buf1, len);
        return true;
    }
    return false;
}

bool SelfTestMemWrite(void* ctx, u64 target_va, const u8* in_buf, u32 len) noexcept
{
    auto* c = static_cast<SelfTestFailWriteCtx*>(ctx);
    if (len != kLivePatchJmpSize)
    {
        return false;
    }
    const u32 call_idx = c->write_calls++;
    if (c->fail_on_write_index != 0xFFFFFFFFu && call_idx == c->fail_on_write_index)
    {
        return false;
    }
    if (target_va == c->va0)
    {
        CopyBytes(c->buf0, in_buf, len);
        return true;
    }
    if (target_va == c->va1)
    {
        CopyBytes(c->buf1, in_buf, len);
        return true;
    }
    return false;
}

DUETOS_LP_NOINLINE bool SelfTestLivePatch() noexcept
{
    using namespace security::kcfi;
    static KcfiRegistry reg;
    static LivePatchLedger ledger;

    reg.Reset(KcfiMode::Enforce);
    constexpr u64 kTarget0 = 0xFFFFFFFF80201000ULL;
    constexpr u64 kRepl0 = 0xFFFFFFFF80205000ULL;
    constexpr u64 kTarget1 = 0xFFFFFFFF80202000ULL;
    constexpr u64 kRepl1 = 0xFFFFFFFF80206000ULL;
    const u32 hash0 = KcfiTypeHashString("lp_fn_0()");
    const u32 hash1 = KcfiTypeHashString("lp_fn_1()");
    if (!reg.RegisterTarget(kRepl0, hash0, 2u, true) || !reg.RegisterTarget(kRepl1, hash1, 2u, true))
    {
        return false;
    }

    u8 code0[8] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u, 0x55u, 0x48u, 0x89u};
    u8 code1[8] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u, 0x41u, 0x54u, 0xC3u};
    const u8 orig0[kLivePatchJmpSize] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u};
    const u8 orig1[kLivePatchJmpSize] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u};

    LivePatchPackage pkg0{};
    pkg0.patch_id = 101u;
    pkg0.version = 1u;
    CopySymbol(pkg0.target_symbol, "duetos::test::Target0");
    pkg0.target_addr = kTarget0;
    pkg0.replacement_addr = kRepl0;
    pkg0.target_len = 32u;
    pkg0.kcfi_type_hash = hash0;
    CopyBytes(pkg0.expected_prologue, orig0, kLivePatchJmpSize);
    pkg0.target_backing = code0;

    LivePatchPackage pkg1{};
    pkg1.patch_id = 102u;
    pkg1.version = 1u;
    CopySymbol(pkg1.target_symbol, "duetos::test::Target1");
    pkg1.target_addr = kTarget1;
    pkg1.replacement_addr = kRepl1;
    pkg1.target_len = 32u;
    pkg1.kcfi_type_hash = hash1;
    CopyBytes(pkg1.expected_prologue, orig1, kLivePatchJmpSize);
    pkg1.target_backing = code1;

    // 1. Quiescence collision must reject commit and roll back state without modifying bytes.
    ledger.Reset();
    if (ledger.Stage(pkg0) != LivePatchStatus::Ok || ledger.Stage(pkg1) != LivePatchStatus::Ok)
    {
        return false;
    }
    const u64 busy_rips[2] = {0xFFFFFFFF80100000ULL, kTarget1 + 8ULL};
    if (ledger.CommitBatch(busy_rips, 2u, &reg) != LivePatchStatus::ActiveFrameCollision)
    {
        return false;
    }
    if (ledger.State() != LivePatchState::FailedRolledBack || !BytesEqual(code0, orig0, kLivePatchJmpSize) ||
        !BytesEqual(code1, orig1, kLivePatchJmpSize))
    {
        return false;
    }

    // 2. Clean 2-patch atomic commit + explicit rollback restoration.
    ledger.Reset();
    if (ledger.Stage(pkg0) != LivePatchStatus::Ok || ledger.Stage(pkg1) != LivePatchStatus::Ok)
    {
        return false;
    }
    const u64 idle_rips[2] = {0xFFFFFFFF80100000ULL, kTarget1 + 32ULL};
    if (ledger.CommitBatch(idle_rips, 2u, &reg) != LivePatchStatus::Ok)
    {
        return false;
    }
    if (ledger.State() != LivePatchState::Applied || code0[0] != kLivePatchJmpOpcode || code1[0] != kLivePatchJmpOpcode)
    {
        return false;
    }

    u64 decoded0 = 0ULL;
    u64 decoded1 = 0ULL;
    if (!LivePatchDecodeJmpRel32(kTarget0, code0, &decoded0) || decoded0 != kRepl0 ||
        !LivePatchDecodeJmpRel32(kTarget1, code1, &decoded1) || decoded1 != kRepl1)
    {
        return false;
    }

    if (ledger.RollbackBatch() != LivePatchStatus::Ok || ledger.State() != LivePatchState::Reverted)
    {
        return false;
    }
    if (!BytesEqual(code0, orig0, kLivePatchJmpSize) || !BytesEqual(code1, orig1, kLivePatchJmpSize))
    {
        return false;
    }

    // 3. Mid-batch write failure on patch #1 must automatically roll back patch #0.
    SelfTestFailWriteCtx wctx{code0, code1, kTarget0, kTarget1, 1u, 0u};
    LivePatchMemoryOps ops{SelfTestMemRead, SelfTestMemWrite, &wctx};
    ledger.Reset(&ops);
    if (ledger.Stage(pkg0) != LivePatchStatus::Ok || ledger.Stage(pkg1) != LivePatchStatus::Ok)
    {
        return false;
    }
    if (ledger.CommitBatch(idle_rips, 2u, &reg) != LivePatchStatus::WriteFailed)
    {
        return false;
    }
    if (ledger.State() != LivePatchState::FailedRolledBack || !BytesEqual(code0, orig0, kLivePatchJmpSize) ||
        !BytesEqual(code1, orig1, kLivePatchJmpSize))
    {
        return false;
    }

    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// Enum stringifiers
// ---------------------------------------------------------------------------

const char* LivePatchStateName(LivePatchState state) noexcept
{
    switch (state)
    {
    case LivePatchState::Empty:
        return "Empty";
    case LivePatchState::Staged:
        return "Staged";
    case LivePatchState::Applied:
        return "Applied";
    case LivePatchState::Reverted:
        return "Reverted";
    case LivePatchState::FailedRolledBack:
        return "FailedRolledBack";
    }
    return "Unknown";
}

const char* LivePatchStatusName(LivePatchStatus status) noexcept
{
    switch (status)
    {
    case LivePatchStatus::Ok:
        return "Ok";
    case LivePatchStatus::InvalidPackage:
        return "InvalidPackage";
    case LivePatchStatus::NonCanonicalAddress:
        return "NonCanonicalAddress";
    case LivePatchStatus::Rel32OutOfRange:
        return "Rel32OutOfRange";
    case LivePatchStatus::PrologueMismatch:
        return "PrologueMismatch";
    case LivePatchStatus::ActiveFrameCollision:
        return "ActiveFrameCollision";
    case LivePatchStatus::KcfiMismatch:
        return "KcfiMismatch";
    case LivePatchStatus::DuplicateTarget:
        return "DuplicateTarget";
    case LivePatchStatus::DuplicatePatchId:
        return "DuplicatePatchId";
    case LivePatchStatus::JournalFull:
        return "JournalFull";
    case LivePatchStatus::EmptyBatch:
        return "EmptyBatch";
    case LivePatchStatus::ReadFailed:
        return "ReadFailed";
    case LivePatchStatus::WriteFailed:
        return "WriteFailed";
    case LivePatchStatus::NotApplied:
        return "NotApplied";
    case LivePatchStatus::InvalidState:
        return "InvalidState";
    }
    return "Unknown";
}

// ---------------------------------------------------------------------------
// Core helpers
// ---------------------------------------------------------------------------

bool LivePatchEncodeJmpRel32(u64 target_va, u64 replacement_va, u8 out_bytes[kLivePatchJmpSize],
                             i32* out_rel32) noexcept
{
    if (out_bytes == nullptr || target_va > (~0ULL - static_cast<u64>(kLivePatchJmpSize)))
    {
        return false;
    }

    const u64 next_rip = target_va + static_cast<u64>(kLivePatchJmpSize);
    u32 raw = 0u;
    i32 rel32 = 0;

    if (replacement_va >= next_rip)
    {
        const u64 diff = replacement_va - next_rip;
        if (diff > 0x7FFFFFFFULL)
        {
            return false;
        }
        raw = static_cast<u32>(diff);
        rel32 = static_cast<i32>(raw);
    }
    else
    {
        const u64 diff = next_rip - replacement_va;
        if (diff > 0x80000000ULL)
        {
            return false;
        }
        raw = static_cast<u32>(~static_cast<u32>(diff)) + 1u;
        rel32 = static_cast<i32>(raw);
    }

    out_bytes[0] = kLivePatchJmpOpcode;
    out_bytes[1] = static_cast<u8>(raw & 0xFFu);
    out_bytes[2] = static_cast<u8>((raw >> 8u) & 0xFFu);
    out_bytes[3] = static_cast<u8>((raw >> 16u) & 0xFFu);
    out_bytes[4] = static_cast<u8>((raw >> 24u) & 0xFFu);
    if (out_rel32 != nullptr)
    {
        *out_rel32 = rel32;
    }
    return true;
}

bool LivePatchDecodeJmpRel32(u64 target_va, const u8 in_bytes[kLivePatchJmpSize], u64* out_replacement_va,
                             i32* out_rel32) noexcept
{
    if (in_bytes == nullptr || in_bytes[0] != kLivePatchJmpOpcode)
    {
        return false;
    }
    if (target_va > (~0ULL - static_cast<u64>(kLivePatchJmpSize)))
    {
        return false;
    }

    const u32 raw = static_cast<u32>(in_bytes[1]) | (static_cast<u32>(in_bytes[2]) << 8u) |
                    (static_cast<u32>(in_bytes[3]) << 16u) | (static_cast<u32>(in_bytes[4]) << 24u);
    const i32 disp = static_cast<i32>(raw);
    const u64 next_rip = target_va + static_cast<u64>(kLivePatchJmpSize);
    u64 dest = 0ULL;

    if (disp >= 0)
    {
        const u64 delta = static_cast<u64>(disp);
        if (next_rip > (~0ULL - delta))
        {
            return false;
        }
        dest = next_rip + delta;
    }
    else
    {
        const u32 inv = ~raw;
        const u64 mag = static_cast<u64>(inv) + 1ULL;
        if (next_rip < mag)
        {
            return false;
        }
        dest = next_rip - mag;
    }

    if (out_replacement_va != nullptr)
    {
        *out_replacement_va = dest;
    }
    if (out_rel32 != nullptr)
    {
        *out_rel32 = disp;
    }
    return true;
}

bool LivePatchVerifyNoActiveFrames(u64 target_va, u32 target_len, const u64* active_rips, u32 rip_count,
                                   u64* out_colliding_rip) noexcept
{
    if (target_len == 0u || target_va > (~0ULL - static_cast<u64>(target_len)))
    {
        return false;
    }
    if (rip_count > 0u && active_rips == nullptr)
    {
        return false;
    }

    const u64 end_va = target_va + static_cast<u64>(target_len);
    for (u32 i = 0u; i < rip_count; ++i)
    {
        const u64 rip = active_rips[i];
        if (rip >= target_va && rip < end_va)
        {
            if (out_colliding_rip != nullptr)
            {
                *out_colliding_rip = rip;
            }
            return false;
        }
    }
    return true;
}

LivePatchStatus LivePatchValidatePackage(const LivePatchPackage& pkg, u8 out_jmp[kLivePatchJmpSize],
                                         i32* out_rel32) noexcept
{
    if (pkg.patch_id == 0u || pkg.version == 0u || pkg.target_len < kLivePatchJmpSize ||
        !HasValidSymbol(pkg.target_symbol))
    {
        return LivePatchStatus::InvalidPackage;
    }
    if (pkg.target_addr == 0ULL || pkg.replacement_addr == 0ULL || pkg.target_addr == pkg.replacement_addr)
    {
        return LivePatchStatus::InvalidPackage;
    }
    if (!security::kcfi::KcfiIsCanonicalVa(pkg.target_addr) || !security::kcfi::KcfiIsCanonicalVa(pkg.replacement_addr))
    {
        return LivePatchStatus::NonCanonicalAddress;
    }
    if (pkg.target_addr > (~0ULL - static_cast<u64>(pkg.target_len)))
    {
        return LivePatchStatus::InvalidPackage;
    }
    if (!security::kcfi::KcfiIsCanonicalVa(pkg.target_addr + static_cast<u64>(pkg.target_len) - 1ULL))
    {
        return LivePatchStatus::NonCanonicalAddress;
    }

    u8 local_jmp[kLivePatchJmpSize] = {};
    i32 local_rel = 0;
    if (!LivePatchEncodeJmpRel32(pkg.target_addr, pkg.replacement_addr, local_jmp, &local_rel))
    {
        return LivePatchStatus::Rel32OutOfRange;
    }
    if (out_jmp != nullptr)
    {
        CopyBytes(out_jmp, local_jmp, kLivePatchJmpSize);
    }
    if (out_rel32 != nullptr)
    {
        *out_rel32 = local_rel;
    }
    return LivePatchStatus::Ok;
}

// ---------------------------------------------------------------------------
// LivePatchLedger methods
// ---------------------------------------------------------------------------

void LivePatchLedger::Reset(const LivePatchMemoryOps* ops) noexcept
{
    for (u32 i = 0u; i < kMaxLivePatchOps; ++i)
    {
        entries[i] = LivePatchJournalEntry{};
    }
    if (ops != nullptr)
    {
        mem_ops = *ops;
    }
    else
    {
        mem_ops = LivePatchMemoryOps{};
    }
    count = 0u;
    applied_count = 0u;
    total_commits = 0u;
    total_rollbacks = 0u;
    batch_state = LivePatchState::Empty;
    last_error = LivePatchStatus::Ok;
    for (u32 i = 0u; i < 6u; ++i)
    {
        reserved[i] = 0u;
    }
}

LivePatchStatus LivePatchLedger::Stage(const LivePatchPackage& pkg) noexcept
{
    if (batch_state != LivePatchState::Empty && batch_state != LivePatchState::Staged)
    {
        last_error = LivePatchStatus::InvalidState;
        return last_error;
    }
    if (count >= kMaxLivePatchOps)
    {
        last_error = LivePatchStatus::JournalFull;
        return last_error;
    }

    u8 encoded[kLivePatchJmpSize] = {};
    i32 rel = 0;
    const LivePatchStatus vstatus = LivePatchValidatePackage(pkg, encoded, &rel);
    if (vstatus != LivePatchStatus::Ok)
    {
        last_error = vstatus;
        return last_error;
    }

    for (u32 i = 0u; i < count; ++i)
    {
        if (entries[i].package.patch_id == pkg.patch_id)
        {
            last_error = LivePatchStatus::DuplicatePatchId;
            return last_error;
        }
        if (RangesOverlap(entries[i].package.target_addr, entries[i].package.target_len, pkg.target_addr,
                          pkg.target_len))
        {
            last_error = LivePatchStatus::DuplicateTarget;
            return last_error;
        }
    }

    LivePatchJournalEntry& e = entries[count++];
    e = LivePatchJournalEntry{};
    e.package = pkg;
    CopyBytes(e.encoded_jmp, encoded, kLivePatchJmpSize);
    e.rel32 = rel;
    e.state = LivePatchState::Staged;
    e.last_status = LivePatchStatus::Ok;
    e.wrote_to_target = false;
    e.colliding_rip = 0ULL;

    batch_state = LivePatchState::Staged;
    last_error = LivePatchStatus::Ok;
    return LivePatchStatus::Ok;
}

LivePatchStatus LivePatchLedger::VerifyBatch(const u64* active_rips, u32 rip_count,
                                             const security::kcfi::KcfiRegistry* kcfi_reg) noexcept
{
    if (batch_state != LivePatchState::Staged)
    {
        last_error = LivePatchStatus::InvalidState;
        return last_error;
    }
    if (count == 0u)
    {
        last_error = LivePatchStatus::EmptyBatch;
        return last_error;
    }

    for (u32 i = 0u; i < count; ++i)
    {
        LivePatchJournalEntry& e = entries[i];
        e.colliding_rip = 0ULL;

        u64 colliding = 0ULL;
        if (!LivePatchVerifyNoActiveFrames(e.package.target_addr, e.package.target_len, active_rips, rip_count,
                                           &colliding))
        {
            e.colliding_rip = colliding;
            e.last_status = LivePatchStatus::ActiveFrameCollision;
            last_error = LivePatchStatus::ActiveFrameCollision;
            return last_error;
        }

        if (kcfi_reg != nullptr)
        {
            if (!VerifyKcfiReplacement(*kcfi_reg, e.package.replacement_addr, e.package.kcfi_type_hash))
            {
                e.last_status = LivePatchStatus::KcfiMismatch;
                last_error = LivePatchStatus::KcfiMismatch;
                return last_error;
            }
        }

        u8 current[kLivePatchJmpSize] = {};
        if (!ReadTargetBytes(mem_ops, e.package, current))
        {
            e.last_status = LivePatchStatus::ReadFailed;
            last_error = LivePatchStatus::ReadFailed;
            return last_error;
        }
        if (!BytesEqual(current, e.package.expected_prologue, kLivePatchJmpSize))
        {
            e.last_status = LivePatchStatus::PrologueMismatch;
            last_error = LivePatchStatus::PrologueMismatch;
            return last_error;
        }

        CopyBytes(e.saved_prologue, current, kLivePatchJmpSize);
        e.last_status = LivePatchStatus::Ok;
    }

    last_error = LivePatchStatus::Ok;
    return LivePatchStatus::Ok;
}

LivePatchStatus LivePatchLedger::CommitBatch(const u64* active_rips, u32 rip_count,
                                             const security::kcfi::KcfiRegistry* kcfi_reg) noexcept
{
    if (batch_state != LivePatchState::Staged)
    {
        last_error = LivePatchStatus::InvalidState;
        return last_error;
    }
    if (count == 0u)
    {
        last_error = LivePatchStatus::EmptyBatch;
        return last_error;
    }

    const LivePatchStatus vstatus = VerifyBatch(active_rips, rip_count, kcfi_reg);
    if (vstatus != LivePatchStatus::Ok)
    {
        for (u32 i = 0u; i < count; ++i)
        {
            entries[i].state = LivePatchState::FailedRolledBack;
            entries[i].wrote_to_target = false;
        }
        applied_count = 0u;
        batch_state = LivePatchState::FailedRolledBack;
        last_error = vstatus;
        ++total_rollbacks;
        return vstatus;
    }

    for (u32 i = 0u; i < count; ++i)
    {
        LivePatchJournalEntry& e = entries[i];
        if (!WriteTargetBytes(mem_ops, e.package, e.encoded_jmp))
        {
            // Roll back all earlier entries in reverse order.
            for (u32 rev = i; rev > 0u; --rev)
            {
                LivePatchJournalEntry& prev = entries[rev - 1u];
                if (prev.wrote_to_target)
                {
                    (void)WriteTargetBytes(mem_ops, prev.package, prev.saved_prologue);
                    prev.wrote_to_target = false;
                }
            }
            for (u32 k = 0u; k < count; ++k)
            {
                entries[k].state = LivePatchState::FailedRolledBack;
                entries[k].wrote_to_target = false;
            }
            e.last_status = LivePatchStatus::WriteFailed;
            applied_count = 0u;
            batch_state = LivePatchState::FailedRolledBack;
            last_error = LivePatchStatus::WriteFailed;
            ++total_rollbacks;
            return LivePatchStatus::WriteFailed;
        }

        e.wrote_to_target = true;
        e.state = LivePatchState::Applied;
        e.last_status = LivePatchStatus::Ok;
    }

    applied_count = count;
    batch_state = LivePatchState::Applied;
    last_error = LivePatchStatus::Ok;
    ++total_commits;
    return LivePatchStatus::Ok;
}

LivePatchStatus LivePatchLedger::RollbackBatch() noexcept
{
    if (batch_state != LivePatchState::Applied)
    {
        last_error = LivePatchStatus::NotApplied;
        return last_error;
    }

    bool any_failed = false;
    for (u32 rev = count; rev > 0u; --rev)
    {
        LivePatchJournalEntry& e = entries[rev - 1u];
        if (e.wrote_to_target)
        {
            if (!WriteTargetBytes(mem_ops, e.package, e.saved_prologue))
            {
                any_failed = true;
                e.last_status = LivePatchStatus::WriteFailed;
                e.state = LivePatchState::FailedRolledBack;
            }
            else
            {
                e.wrote_to_target = false;
                e.last_status = LivePatchStatus::Ok;
                e.state = LivePatchState::Reverted;
            }
        }
        else
        {
            e.state = LivePatchState::Reverted;
        }
    }

    applied_count = 0u;
    ++total_rollbacks;
    if (any_failed)
    {
        batch_state = LivePatchState::FailedRolledBack;
        last_error = LivePatchStatus::WriteFailed;
        return last_error;
    }

    batch_state = LivePatchState::Reverted;
    last_error = LivePatchStatus::Ok;
    return LivePatchStatus::Ok;
}

LivePatchState LivePatchLedger::State() const noexcept
{
    return batch_state;
}

LivePatchStatus LivePatchLedger::LastError() const noexcept
{
    return last_error;
}

u32 LivePatchLedger::EntryCount() const noexcept
{
    return count;
}

u32 LivePatchLedger::AppliedCount() const noexcept
{
    return applied_count;
}

u32 LivePatchLedger::TotalCommits() const noexcept
{
    return total_commits;
}

u32 LivePatchLedger::TotalRollbacks() const noexcept
{
    return total_rollbacks;
}

const LivePatchJournalEntry* LivePatchLedger::Entry(u32 index) const noexcept
{
    if (index >= count)
    {
        return nullptr;
    }
    return &entries[index];
}

// ---------------------------------------------------------------------------
// Global thread-safe live-patch facade
// ---------------------------------------------------------------------------

void LivePatchReset(const LivePatchMemoryOps* ops) noexcept
{
    LivePatchLockGuard guard(g_livepatch_lock);
    g_livepatch_ledger.Reset(ops);
}

LivePatchStatus LivePatchStage(const LivePatchPackage& pkg) noexcept
{
    LivePatchLockGuard guard(g_livepatch_lock);
    return g_livepatch_ledger.Stage(pkg);
}

LivePatchStatus LivePatchVerify(const u64* active_rips, u32 rip_count,
                                const security::kcfi::KcfiRegistry* kcfi_reg) noexcept
{
    LivePatchLockGuard guard(g_livepatch_lock);
    return g_livepatch_ledger.VerifyBatch(active_rips, rip_count, kcfi_reg);
}

LivePatchStatus LivePatchCommit(const u64* active_rips, u32 rip_count,
                                const security::kcfi::KcfiRegistry* kcfi_reg) noexcept
{
    LivePatchLockGuard guard(g_livepatch_lock);
    return g_livepatch_ledger.CommitBatch(active_rips, rip_count, kcfi_reg);
}

LivePatchStatus LivePatchRollback() noexcept
{
    LivePatchLockGuard guard(g_livepatch_lock);
    return g_livepatch_ledger.RollbackBatch();
}

LivePatchState LivePatchGetState() noexcept
{
    LivePatchLockGuard guard(g_livepatch_lock);
    return g_livepatch_ledger.State();
}

LivePatchStatus LivePatchGetLastError() noexcept
{
    LivePatchLockGuard guard(g_livepatch_lock);
    return g_livepatch_ledger.LastError();
}

u32 LivePatchGetEntryCount() noexcept
{
    LivePatchLockGuard guard(g_livepatch_lock);
    return g_livepatch_ledger.EntryCount();
}

bool LivePatchCopyEntry(u32 index, LivePatchJournalEntry* out) noexcept
{
    if (out == nullptr)
    {
        return false;
    }
    LivePatchLockGuard guard(g_livepatch_lock);
    const LivePatchJournalEntry* e = g_livepatch_ledger.Entry(index);
    if (e == nullptr)
    {
        return false;
    }
    *out = *e;
    return true;
}

// ---------------------------------------------------------------------------
// Boot / host self-test (never logs under any SpinLockGuard)
// ---------------------------------------------------------------------------

void KcfiLivePatchSelfTest() noexcept
{
    if (!SelfTestKcfi())
    {
        EmitSelfTestFail("kcfi");
        return;
    }
    if (!SelfTestKasan())
    {
        EmitSelfTestFail("kasan");
        return;
    }
    if (!SelfTestLivePatch())
    {
        EmitSelfTestFail("livepatch");
        return;
    }
    EmitSelfTestPass("kcfi+kasan+livepatch");
}

} // namespace duetos::core::livepatch
