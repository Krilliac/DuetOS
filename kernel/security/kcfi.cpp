#include "security/kcfi.h"

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "core/init.h"
#include "sync/spinlock.h"
#include "util/result.h"

// Linker-script bounds of the kernel image `.text` (kernel/arch/x86_64/linker.ld),
// linked at the higher-half VMA and mapped readable for the kernel's lifetime.
extern "C" duetos::u8 _text_start[];
extern "C" duetos::u8 _text_end[];
#endif

namespace duetos::security::kcfi
{

namespace
{

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
struct KcfiSpinLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

constinit KcfiSpinLock g_kcfi_lock = {};
constinit KcfiSpinLock g_kasan_lock = {};

class KcfiLockGuard
{
  public:
    explicit KcfiLockGuard(KcfiSpinLock& lock) noexcept : m_lock(lock)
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

    ~KcfiLockGuard() noexcept
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    KcfiLockGuard(const KcfiLockGuard&) = delete;
    KcfiLockGuard& operator=(const KcfiLockGuard&) = delete;

  private:
    KcfiSpinLock& m_lock;
};
#else
constinit sync::SpinLock g_kcfi_lock = {};
constinit sync::SpinLock g_kasan_lock = {};
using KcfiLockGuard = sync::SpinLockGuard;
#endif

constinit KcfiRegistry g_kcfi_registry = {};
constinit KasanShadowWindow g_kasan_window = {};

constexpr u8 kKasanPartialMin = 1u;
constexpr u8 kKasanPartialMax = 7u;
constexpr u8 kKasanMinPoisonTag = 0x08u;

constexpr bool IsGranuleAccessible(u8 tag) noexcept
{
    return (tag == kKasanShadowAccessible) || (tag >= kKasanPartialMin && tag <= kKasanPartialMax);
}

constexpr bool IsTargetInExecWindow(u64 target_va, u64 win_base, u64 win_size) noexcept
{
    if (win_size == 0ULL)
    {
        return true;
    }
    return (target_va >= win_base) && ((target_va - win_base) < win_size);
}

constexpr bool IsRel32InRange(u64 patch_site_va, u64 target_va) noexcept
{
    if (patch_site_va > (~0ULL - kKcfiTrampolineJmpBytes))
    {
        return false;
    }
    const u64 next_rip = patch_site_va + kKcfiTrampolineJmpBytes;
    if (target_va >= next_rip)
    {
        return (target_va - next_rip) <= 0x7FFFFFFFULL;
    }
    return (next_rip - target_va) <= 0x80000000ULL;
}

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
struct HostImageText
{
    u64 start;
    u64 end;
    KcfiHostTextReader reader;
    void* ctx;
};

constinit HostImageText g_host_image_text = {};

struct HostPrologueOverride
{
    bool active;
    bool enforced;
};

constinit HostPrologueOverride g_host_prologue_override = {};
#endif

/// Kernel image `.text` span `[out_start, out_end)`. False when unavailable
/// (host build with no injected image).
bool ImageTextSpan(u64& out_start, u64& out_end) noexcept
{
#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
    if (g_host_image_text.reader == nullptr || g_host_image_text.end <= g_host_image_text.start)
    {
        return false;
    }
    out_start = g_host_image_text.start;
    out_end = g_host_image_text.end;
    return true;
#else
    out_start = static_cast<u64>(reinterpret_cast<uptr>(_text_start));
    out_end = static_cast<u64>(reinterpret_cast<uptr>(_text_end));
    return out_end > out_start;
#endif
}

/// True when `[lo, lo + len)` is non-empty and contained in `[outer_start, outer_end)`.
/// Overflow-free: never computes `lo + len`.
constexpr bool SpanWithin(u64 lo, u64 len, u64 outer_start, u64 outer_end) noexcept
{
    if (len == 0ULL || outer_end <= outer_start || lo < outer_start || lo >= outer_end)
    {
        return false;
    }
    return len <= (outer_end - lo);
}

/// Copy `len` bytes at `va` out of the registered livepatch arena's backing.
/// Bounded by the arena span itself, so a bad `va` can never turn this into
/// an arbitrary kernel read. False when no arena is registered or the range
/// is not wholly inside it.
bool ReadLivepatchArena(const KcfiLivepatchArena& arena, u64 va, u8* out, u32 len) noexcept
{
    if (out == nullptr || arena.backing == nullptr || arena.size == 0ULL ||
        !SpanWithin(va, static_cast<u64>(len), arena.base_va, arena.base_va + arena.size))
    {
        return false;
    }
    const u64 off = va - arena.base_va;
    for (u32 i = 0u; i < len; ++i)
    {
        out[i] = arena.backing[off + i];
    }
    return true;
}

KcfiTrampolineVerdict RecordTrampolineRejection(KcfiTrampolineRejectionStats& st,
                                                KcfiTrampolineVerdict verdict) noexcept
{
    ++st.rejected;
    switch (verdict)
    {
    case KcfiTrampolineVerdict::NonCanonicalTarget:
        ++st.non_canonical_rejections;
        break;
    case KcfiTrampolineVerdict::OutsideKernelText:
        ++st.outside_text_rejections;
        break;
    case KcfiTrampolineVerdict::UnregisteredTarget:
        ++st.unregistered_rejections;
        break;
    case KcfiTrampolineVerdict::NotExecutable:
        ++st.not_executable_rejections;
        break;
    case KcfiTrampolineVerdict::TypeHashMismatch:
        ++st.type_mismatch_rejections;
        break;
    case KcfiTrampolineVerdict::PrologueHashMismatch:
        ++st.prologue_hash_rejections;
        break;
    case KcfiTrampolineVerdict::InvalidRel32Displacement:
        ++st.rel32_range_rejections;
        break;
    case KcfiTrampolineVerdict::PrologueUnreadable:
        ++st.unreadable_prologue_rejections;
        break;
    case KcfiTrampolineVerdict::OutsideLivepatchArena:
        ++st.outside_arena_rejections;
        break;
    case KcfiTrampolineVerdict::Valid:
        break;
    }
    return verdict;
}

void RecordKcfiViolation(KcfiRegistry& reg, u64 target_va, u64 caller_va, u32 expected_hash, u32 actual_hash,
                         u32 module_id, KcfiVerdict raw_verdict, bool blocked) noexcept
{
    ++reg.violation_seq;
    const u32 slot = reg.violation_head % kKcfiViolationRingSize;
    reg.violation_head = (reg.violation_head + 1u) % kKcfiViolationRingSize;
    if (reg.stats.violation_ring_count < kKcfiViolationRingSize)
    {
        ++reg.stats.violation_ring_count;
    }

    KcfiViolationRecord& rec = reg.violations[slot];
    rec.target_va = target_va;
    rec.caller_va = caller_va;
    rec.expected_type_hash = expected_hash;
    rec.actual_type_hash = actual_hash;
    rec.module_id = module_id;
    rec.seq = reg.violation_seq;
    rec.verdict = raw_verdict;
    rec.mode_at_fault = reg.mode;
    rec.blocked = blocked;
    for (u32 i = 0u; i < 5u; ++i)
    {
        rec.reserved[i] = 0u;
    }

    switch (raw_verdict)
    {
    case KcfiVerdict::UnknownTarget:
        ++reg.stats.unknown_target_faults;
        break;
    case KcfiVerdict::TypeHashMismatch:
        ++reg.stats.type_mismatch_faults;
        break;
    case KcfiVerdict::NonCanonicalTarget:
        ++reg.stats.non_canonical_faults;
        break;
    case KcfiVerdict::NotExecutable:
        ++reg.stats.not_executable_faults;
        break;
    case KcfiVerdict::Allowed:
        break;
    }

    if (blocked)
    {
        ++reg.stats.enforced_blocks;
    }
    else
    {
        ++reg.stats.audit_logged_violations;
        ++reg.stats.allowed_calls;
    }
}

void RecordKasanFault(KasanShadowWindow& win, u64 addr, u64 access_size, bool is_write, KasanAccessResult res,
                      u8 shadow_tag) noexcept
{
    ++win.fault_seq;
    win.has_fault = true;
    win.last_fault.addr = addr;
    win.last_fault.access_size = access_size;
    win.last_fault.seq = win.fault_seq;
    win.last_fault.result = res;
    win.last_fault.shadow_tag = shadow_tag;
    win.last_fault.is_write = is_write;
    win.last_fault.reserved = 0u;

    switch (res)
    {
    case KasanAccessResult::UseAfterFree:
        ++win.stats.uaf_faults;
        break;
    case KasanAccessResult::OutOfBoundsRight:
        ++win.stats.oob_right_faults;
        break;
    case KasanAccessResult::OutOfBoundsLeft:
        ++win.stats.oob_left_faults;
        break;
    case KasanAccessResult::RedzoneHit:
        ++win.stats.redzone_faults;
        break;
    case KasanAccessResult::Unmapped:
        ++win.stats.unmapped_faults;
        break;
    case KasanAccessResult::Ok:
        break;
    }
}

} // namespace

// ---------------------------------------------------------------------------
// Enum stringifiers
// ---------------------------------------------------------------------------

const char* KcfiModeName(KcfiMode mode) noexcept
{
    switch (mode)
    {
    case KcfiMode::Disabled:
        return "Disabled";
    case KcfiMode::Audit:
        return "Audit";
    case KcfiMode::Enforce:
        return "Enforce";
    }
    return "Unknown";
}

const char* KcfiVerdictName(KcfiVerdict verdict) noexcept
{
    switch (verdict)
    {
    case KcfiVerdict::Allowed:
        return "Allowed";
    case KcfiVerdict::UnknownTarget:
        return "UnknownTarget";
    case KcfiVerdict::TypeHashMismatch:
        return "TypeHashMismatch";
    case KcfiVerdict::NonCanonicalTarget:
        return "NonCanonicalTarget";
    case KcfiVerdict::NotExecutable:
        return "NotExecutable";
    }
    return "Unknown";
}

const char* KcfiTrampolineVerdictName(KcfiTrampolineVerdict verdict) noexcept
{
    switch (verdict)
    {
    case KcfiTrampolineVerdict::Valid:
        return "Valid";
    case KcfiTrampolineVerdict::NonCanonicalTarget:
        return "NonCanonicalTarget";
    case KcfiTrampolineVerdict::OutsideKernelText:
        return "OutsideKernelText";
    case KcfiTrampolineVerdict::UnregisteredTarget:
        return "UnregisteredTarget";
    case KcfiTrampolineVerdict::NotExecutable:
        return "NotExecutable";
    case KcfiTrampolineVerdict::TypeHashMismatch:
        return "TypeHashMismatch";
    case KcfiTrampolineVerdict::PrologueHashMismatch:
        return "PrologueHashMismatch";
    case KcfiTrampolineVerdict::InvalidRel32Displacement:
        return "InvalidRel32Displacement";
    case KcfiTrampolineVerdict::PrologueUnreadable:
        return "PrologueUnreadable";
    case KcfiTrampolineVerdict::OutsideLivepatchArena:
        return "OutsideLivepatchArena";
    }
    return "Unknown";
}

const char* KasanAccessResultName(KasanAccessResult result) noexcept
{
    switch (result)
    {
    case KasanAccessResult::Ok:
        return "Ok";
    case KasanAccessResult::UseAfterFree:
        return "UseAfterFree";
    case KasanAccessResult::OutOfBoundsRight:
        return "OutOfBoundsRight";
    case KasanAccessResult::OutOfBoundsLeft:
        return "OutOfBoundsLeft";
    case KasanAccessResult::RedzoneHit:
        return "RedzoneHit";
    case KasanAccessResult::Unmapped:
        return "Unmapped";
    }
    return "Unknown";
}

// ---------------------------------------------------------------------------
// KcfiRegistry methods
// ---------------------------------------------------------------------------

void KcfiRegistry::Reset(KcfiMode initial_mode) noexcept
{
    for (u32 i = 0u; i < kKcfiMaxTargets; ++i)
    {
        targets[i] = KcfiTargetEntry{};
    }
    for (u32 i = 0u; i < kKcfiViolationRingSize; ++i)
    {
        violations[i] = KcfiViolationRecord{};
    }
    stats = KcfiStats{};
    trampoline_stats = KcfiTrampolineRejectionStats{};
    kernel_text_bounds = KcfiKernelTextBounds{};
    livepatch_arena = KcfiLivepatchArena{};
    exec_window_base = 0ULL;
    exec_window_size = 0ULL;
    violation_head = 0u;
    violation_seq = 0u;
    mode = initial_mode;
    for (u32 i = 0u; i < 7u; ++i)
    {
        reserved[i] = 0u;
    }
}

void KcfiRegistry::SetMode(KcfiMode new_mode) noexcept
{
    mode = new_mode;
}

KcfiMode KcfiRegistry::Mode() const noexcept
{
    return mode;
}

bool KcfiRegistry::SetExecutableWindow(u64 base_va, u64 size_bytes) noexcept
{
    if (size_bytes == 0ULL)
    {
        exec_window_base = 0ULL;
        exec_window_size = 0ULL;
        return true;
    }
    if (!KcfiIsCanonicalVa(base_va))
    {
        return false;
    }
    if (base_va > (~0ULL - size_bytes))
    {
        return false;
    }
    const u64 end_va = base_va + size_bytes - 1ULL;
    if (!KcfiIsCanonicalVa(end_va) || (base_va >> 47u) != (end_va >> 47u))
    {
        return false;
    }
    exec_window_base = base_va;
    exec_window_size = size_bytes;
    return true;
}

bool KcfiRegistry::SetKernelTextBounds(u64 text_start, u64 text_end) noexcept
{
    if (text_start == 0ULL && text_end == 0ULL)
    {
        kernel_text_bounds.text_start = 0ULL;
        kernel_text_bounds.text_end = 0ULL;
        return true;
    }
    if (text_end <= text_start || (text_end - text_start) < static_cast<u64>(kKcfiPrologueHashBytes))
    {
        return false;
    }
    const u64 last_byte = text_end - 1ULL;
    if (!KcfiIsCanonicalVa(text_start) || !KcfiIsCanonicalVa(last_byte))
    {
        return false;
    }
    if ((text_start >> 47u) != (last_byte >> 47u))
    {
        return false;
    }
    // The verifier reads prologue bytes inside these bounds, so they must lie
    // within the real kernel image `.text`.
    u64 img_start = 0ULL;
    u64 img_end = 0ULL;
    if (!ImageTextSpan(img_start, img_end) || !SpanWithin(text_start, text_end - text_start, img_start, img_end))
    {
        return false;
    }
    kernel_text_bounds.text_start = text_start;
    kernel_text_bounds.text_end = text_end;
    return true;
}

KcfiKernelTextBounds KcfiRegistry::KernelTextBounds() const noexcept
{
    return kernel_text_bounds;
}

bool KcfiRegistry::SetLivepatchArena(u64 base_va, u64 size_bytes, const u8* backing) noexcept
{
    if (base_va == 0ULL && size_bytes == 0ULL && backing == nullptr)
    {
        livepatch_arena = KcfiLivepatchArena{};
        return true;
    }
    if (base_va == 0ULL || size_bytes == 0ULL || backing == nullptr || !KcfiIsCanonicalVa(base_va) ||
        base_va > (~0ULL - size_bytes))
    {
        return false;
    }
    const u64 last_byte = base_va + size_bytes - 1ULL;
    if (!KcfiIsCanonicalVa(last_byte) || (base_va >> 47u) != (last_byte >> 47u))
    {
        return false;
    }
    livepatch_arena.base_va = base_va;
    livepatch_arena.size = size_bytes;
    livepatch_arena.backing = backing;
    return true;
}

KcfiLivepatchArena KcfiRegistry::LivepatchArena() const noexcept
{
    return livepatch_arena;
}

bool KcfiRegistry::RegisterTarget(u64 target_va, u32 type_hash, u32 module_id, bool executable) noexcept
{
    if (target_va == 0ULL || !KcfiIsCanonicalVa(target_va) || type_hash == 0u)
    {
        return false;
    }

    u32 free_slot = kKcfiMaxTargets;
    for (u32 i = 0u; i < kKcfiMaxTargets; ++i)
    {
        if (targets[i].active)
        {
            if (targets[i].target_va == target_va)
            {
                return false;
            }
        }
        else if (free_slot == kKcfiMaxTargets)
        {
            free_slot = i;
        }
    }

    if (free_slot == kKcfiMaxTargets)
    {
        return false;
    }

    KcfiTargetEntry& e = targets[free_slot];
    e.target_va = target_va;
    e.type_hash = type_hash;
    e.module_id = module_id;
    e.executable = executable;
    e.active = true;
    for (u32 i = 0u; i < 6u; ++i)
    {
        e.reserved[i] = 0u;
    }
    ++stats.registered_targets;
    return true;
}

bool KcfiRegistry::UnregisterTarget(u64 target_va) noexcept
{
    for (u32 i = 0u; i < kKcfiMaxTargets; ++i)
    {
        if (targets[i].active && targets[i].target_va == target_va)
        {
            targets[i] = KcfiTargetEntry{};
            if (stats.registered_targets > 0u)
            {
                --stats.registered_targets;
            }
            return true;
        }
    }
    return false;
}

u32 KcfiRegistry::UnregisterModule(u32 module_id) noexcept
{
    u32 removed = 0u;
    for (u32 i = 0u; i < kKcfiMaxTargets; ++i)
    {
        if (targets[i].active && targets[i].module_id == module_id)
        {
            targets[i] = KcfiTargetEntry{};
            ++removed;
            if (stats.registered_targets > 0u)
            {
                --stats.registered_targets;
            }
        }
    }
    return removed;
}

bool KcfiRegistry::SetTargetExecutable(u64 target_va, bool executable) noexcept
{
    for (u32 i = 0u; i < kKcfiMaxTargets; ++i)
    {
        if (targets[i].active && targets[i].target_va == target_va)
        {
            targets[i].executable = executable;
            return true;
        }
    }
    return false;
}

const KcfiTargetEntry* KcfiRegistry::LookupTarget(u64 target_va) const noexcept
{
    for (u32 i = 0u; i < kKcfiMaxTargets; ++i)
    {
        if (targets[i].active && targets[i].target_va == target_va)
        {
            return &targets[i];
        }
    }
    return nullptr;
}

KcfiVerdict KcfiRegistry::CheckCall(u64 target_va, u32 expected_type_hash, u64 caller_va,
                                    KcfiVerdict* out_raw_verdict) noexcept
{
    ++stats.total_checks;

    if (mode == KcfiMode::Disabled)
    {
        ++stats.allowed_calls;
        if (out_raw_verdict != nullptr)
        {
            *out_raw_verdict = KcfiVerdict::Allowed;
        }
        return KcfiVerdict::Allowed;
    }

    KcfiVerdict raw = KcfiVerdict::Allowed;
    u32 actual_hash = 0u;
    u32 mod_id = 0u;

    if (!KcfiIsCanonicalVa(target_va))
    {
        raw = KcfiVerdict::NonCanonicalTarget;
    }
    else
    {
        const KcfiTargetEntry* entry = LookupTarget(target_va);
        if (entry == nullptr)
        {
            raw = KcfiVerdict::UnknownTarget;
        }
        else
        {
            actual_hash = entry->type_hash;
            mod_id = entry->module_id;
            if (!entry->executable || !IsTargetInExecWindow(target_va, exec_window_base, exec_window_size))
            {
                raw = KcfiVerdict::NotExecutable;
            }
            else if (expected_type_hash == 0u || !KcfiConstTimeTypeHashEqual(expected_type_hash, entry->type_hash))
            {
                raw = KcfiVerdict::TypeHashMismatch;
            }
        }
    }

    if (out_raw_verdict != nullptr)
    {
        *out_raw_verdict = raw;
    }

    if (raw == KcfiVerdict::Allowed)
    {
        ++stats.allowed_calls;
        return KcfiVerdict::Allowed;
    }

    const bool blocked = (mode == KcfiMode::Enforce);
    RecordKcfiViolation(*this, target_va, caller_va, expected_type_hash, actual_hash, mod_id, raw, blocked);
    return blocked ? raw : KcfiVerdict::Allowed;
}

KcfiTrampolineVerdict KcfiRegistry::VerifyLivepatchTrampoline(u64 patch_site_va, u64 target_va,
                                                              u32 expected_type_hash) noexcept
{
    ++trampoline_stats.total_checks;

    if (patch_site_va == 0ULL || target_va == 0ULL || !KcfiIsCanonicalVa(patch_site_va) ||
        !KcfiIsCanonicalVa(target_va))
    {
        return RecordTrampolineRejection(trampoline_stats, KcfiTrampolineVerdict::NonCanonicalTarget);
    }

    // The 5-byte `E9 rel32` patch site `[patch_site_va, patch_site_va + 5)`
    // must lie inside configured, verified kernel `.text`.
    const u64 text_start = kernel_text_bounds.text_start;
    const u64 text_end = kernel_text_bounds.text_end;
    if (text_end <= text_start || !SpanWithin(patch_site_va, kKcfiTrampolineJmpBytes, text_start, text_end))
    {
        return RecordTrampolineRejection(trampoline_stats, KcfiTrampolineVerdict::OutsideKernelText);
    }

    // The replacement must be staged patch code: `target_va` (and, when the
    // prologue hash is compared, the 4 bytes before it) inside the registered
    // livepatch arena. An unregistered arena refuses everything.
    const bool check_prologue = KcfiPrologueHashEnforced();
    const KcfiLivepatchArena arena = livepatch_arena;
    if (arena.backing == nullptr || arena.size == 0ULL)
    {
        return RecordTrampolineRejection(trampoline_stats, KcfiTrampolineVerdict::OutsideLivepatchArena);
    }
    const u64 arena_end = arena.base_va + arena.size; // non-wrapping: SetLivepatchArena
    if (target_va < arena.base_va || target_va >= arena_end)
    {
        return RecordTrampolineRejection(trampoline_stats, KcfiTrampolineVerdict::OutsideLivepatchArena);
    }
    if (check_prologue && (target_va - arena.base_va) < static_cast<u64>(kKcfiPrologueHashBytes))
    {
        return RecordTrampolineRejection(trampoline_stats, KcfiTrampolineVerdict::OutsideLivepatchArena);
    }

    if (!IsRel32InRange(patch_site_va, target_va))
    {
        return RecordTrampolineRejection(trampoline_stats, KcfiTrampolineVerdict::InvalidRel32Displacement);
    }

    const KcfiTargetEntry* entry = LookupTarget(target_va);
    if (entry == nullptr)
    {
        return RecordTrampolineRejection(trampoline_stats, KcfiTrampolineVerdict::UnregisteredTarget);
    }
    if (!entry->executable || !IsTargetInExecWindow(target_va, exec_window_base, exec_window_size))
    {
        return RecordTrampolineRejection(trampoline_stats, KcfiTrampolineVerdict::NotExecutable);
    }
    if (expected_type_hash == 0u || !KcfiConstTimeTypeHashEqual(expected_type_hash, entry->type_hash))
    {
        return RecordTrampolineRejection(trampoline_stats, KcfiTrampolineVerdict::TypeHashMismatch);
    }

    if (!check_prologue)
    {
        // Kernel built without KCFI: no function carries a `target - 4` type
        // hash, so that single comparison is skipped (and counted). Every
        // other check above still applied.
        ++trampoline_stats.accepted_without_prologue_hash;
        ++trampoline_stats.accepted;
        return KcfiTrampolineVerdict::Valid;
    }

    // Read the prologue ourselves from the bounds-checked arena backing;
    // never trust a caller-supplied copy (it could describe other bytes).
    u8 prologue[kKcfiPrologueHashBytes] = {};
    if (!ReadLivepatchArena(arena, target_va - static_cast<u64>(kKcfiPrologueHashBytes), prologue,
                            kKcfiPrologueHashBytes))
    {
        return RecordTrampolineRejection(trampoline_stats, KcfiTrampolineVerdict::PrologueUnreadable);
    }

    const u32 prologue_hash = KcfiDecodePrologueHash(prologue);
    if (!KcfiConstTimeTypeHashEqual(expected_type_hash, prologue_hash))
    {
        return RecordTrampolineRejection(trampoline_stats, KcfiTrampolineVerdict::PrologueHashMismatch);
    }

    ++trampoline_stats.accepted;
    return KcfiTrampolineVerdict::Valid;
}

KcfiStats KcfiRegistry::Stats() const noexcept
{
    return stats;
}

KcfiTrampolineRejectionStats KcfiRegistry::TrampolineStats() const noexcept
{
    return trampoline_stats;
}

u32 KcfiRegistry::CopyViolations(KcfiViolationRecord* out, u32 max_count) const noexcept
{
    const u32 available = stats.violation_ring_count;
    if (out == nullptr || max_count == 0u || available == 0u)
    {
        return 0u;
    }
    const u32 to_copy = (available < max_count) ? available : max_count;
    const u32 oldest = (available < kKcfiViolationRingSize) ? 0u : violation_head;
    const u32 skip = available - to_copy;
    for (u32 i = 0u; i < to_copy; ++i)
    {
        const u32 idx = (oldest + skip + i) % kKcfiViolationRingSize;
        out[i] = violations[idx];
    }
    return to_copy;
}

bool KcfiRegistry::LatestViolation(KcfiViolationRecord* out) const noexcept
{
    if (out == nullptr || stats.violation_ring_count == 0u)
    {
        return false;
    }
    const u32 latest = (violation_head + kKcfiViolationRingSize - 1u) % kKcfiViolationRingSize;
    *out = violations[latest];
    return true;
}

// ---------------------------------------------------------------------------
// Global thread-safe KCFI facade
// ---------------------------------------------------------------------------

void KcfiInit(KcfiMode mode) noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    g_kcfi_registry.Reset(mode);
}

void KcfiSetMode(KcfiMode mode) noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    g_kcfi_registry.SetMode(mode);
}

KcfiMode KcfiGetMode() noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.Mode();
}

bool KcfiSetExecutableWindow(u64 base_va, u64 size_bytes) noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.SetExecutableWindow(base_va, size_bytes);
}

bool KcfiSetKernelTextBounds(u64 text_start, u64 text_end) noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.SetKernelTextBounds(text_start, text_end);
}

KcfiKernelTextBounds KcfiGetKernelTextBounds() noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.KernelTextBounds();
}

bool KcfiSetLivepatchArena(u64 base_va, u64 size_bytes, const u8* backing) noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.SetLivepatchArena(base_va, size_bytes, backing);
}

bool KcfiPrologueHashEnforced() noexcept
{
#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
    if (g_host_prologue_override.active)
    {
        return g_host_prologue_override.enforced;
    }
#endif
    return kKcfiBuiltWithPrologues;
}

bool KcfiBootSetKernelTextBounds() noexcept
{
    u64 img_start = 0ULL;
    u64 img_end = 0ULL;
    if (!ImageTextSpan(img_start, img_end))
    {
        return false;
    }
    return KcfiSetKernelTextBounds(img_start, img_end);
}

bool KcfiRegisterTarget(u64 target_va, u32 type_hash, u32 module_id, bool executable) noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.RegisterTarget(target_va, type_hash, module_id, executable);
}

bool KcfiUnregisterTarget(u64 target_va) noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.UnregisterTarget(target_va);
}

u32 KcfiUnregisterModule(u32 module_id) noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.UnregisterModule(module_id);
}

bool KcfiSetTargetExecutable(u64 target_va, bool executable) noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.SetTargetExecutable(target_va, executable);
}

KcfiVerdict KcfiCheckCall(u64 target_va, u32 expected_type_hash, u64 caller_va, KcfiVerdict* out_raw_verdict) noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.CheckCall(target_va, expected_type_hash, caller_va, out_raw_verdict);
}

KcfiTrampolineVerdict KcfiVerifyLivepatchTrampoline(u64 patch_site_va, u64 target_va, u32 expected_type_hash) noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.VerifyLivepatchTrampoline(patch_site_va, target_va, expected_type_hash);
}

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
void KcfiHostTestSetImageText(u64 image_text_start, u64 image_text_end, KcfiHostTextReader reader, void* ctx) noexcept
{
    g_host_image_text.start = image_text_start;
    g_host_image_text.end = image_text_end;
    g_host_image_text.reader = reader;
    g_host_image_text.ctx = ctx;
}

void KcfiHostTestOverridePrologueHash(bool override_active, bool enforced) noexcept
{
    g_host_prologue_override.active = override_active;
    g_host_prologue_override.enforced = override_active && enforced;
}
#endif

KcfiStats KcfiGetStats() noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.Stats();
}

KcfiTrampolineRejectionStats KcfiGetTrampolineStats() noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.TrampolineStats();
}

u32 KcfiCopyViolations(KcfiViolationRecord* out, u32 max_count) noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.CopyViolations(out, max_count);
}

bool KcfiLatestViolation(KcfiViolationRecord* out) noexcept
{
    KcfiLockGuard guard(g_kcfi_lock);
    return g_kcfi_registry.LatestViolation(out);
}

// ---------------------------------------------------------------------------
// KasanShadowWindow methods
// ---------------------------------------------------------------------------

bool KasanShadowWindow::Init(u64 base, u64 size, u8 initial_tag) noexcept
{
    if (size == 0ULL || size > kKasanWindowBytes || (size & 7ULL) != 0ULL)
    {
        return false;
    }
    if ((base & 7ULL) != 0ULL || base > (~0ULL - size))
    {
        return false;
    }

    base_va = base;
    region_size = size;
    stats = KasanStats{};
    last_fault = KasanFaultRecord{};
    fault_seq = 0u;
    has_fault = false;
    initialized = true;
    reserved[0] = 0u;
    reserved[1] = 0u;

    const u32 shadow_len = static_cast<u32>(size >> kKasanShadowScaleShift);
    for (u32 i = 0u; i < shadow_len; ++i)
    {
        shadow[i] = initial_tag;
    }
    for (u32 i = shadow_len; i < kKasanShadowBytes; ++i)
    {
        shadow[i] = kKasanShadowHeapRedzone;
    }
    return true;
}

void KasanShadowWindow::Reset() noexcept
{
    base_va = 0ULL;
    region_size = 0ULL;
    stats = KasanStats{};
    last_fault = KasanFaultRecord{};
    fault_seq = 0u;
    has_fault = false;
    initialized = false;
    reserved[0] = 0u;
    reserved[1] = 0u;
    for (u32 i = 0u; i < kKasanShadowBytes; ++i)
    {
        shadow[i] = kKasanShadowHeapRedzone;
    }
}

bool KasanShadowWindow::PoisonRange(u64 addr, u64 size, u8 poison_tag) noexcept
{
    if (!initialized || poison_tag < kKasanMinPoisonTag)
    {
        return false;
    }
    if (addr < base_va || size > region_size || (addr - base_va) > (region_size - size))
    {
        return false;
    }
    if (size == 0ULL)
    {
        return true;
    }

    const u64 rel = addr - base_va;
    const u32 first_g = static_cast<u32>(rel >> kKasanShadowScaleShift);
    const u32 last_g = static_cast<u32>((rel + size - 1ULL) >> kKasanShadowScaleShift);
    const u8 head_lane = static_cast<u8>(rel & 7ULL);

    u32 g = first_g;
    if (head_lane != static_cast<u8>(0u))
    {
        if (shadow[first_g] == kKasanShadowAccessible ||
            (shadow[first_g] > head_lane && shadow[first_g] <= kKasanPartialMax))
        {
            shadow[first_g] = head_lane;
        }
        else if (!IsGranuleAccessible(shadow[first_g]))
        {
            shadow[first_g] = poison_tag;
        }
        ++g;
    }

    for (; g <= last_g; ++g)
    {
        shadow[g] = poison_tag;
    }
    ++stats.poison_ops;
    return true;
}

bool KasanShadowWindow::UnpoisonRange(u64 addr, u64 size) noexcept
{
    if (!initialized)
    {
        return false;
    }
    if (addr < base_va || size > region_size || (addr - base_va) > (region_size - size))
    {
        return false;
    }
    const u64 rel = addr - base_va;
    if ((rel & 7ULL) != 0ULL)
    {
        return false;
    }
    if (size == 0ULL)
    {
        return true;
    }

    const u32 first_g = static_cast<u32>(rel >> kKasanShadowScaleShift);
    const u32 full_granules = static_cast<u32>(size >> kKasanShadowScaleShift);
    const u8 rem_bytes = static_cast<u8>(size & 7ULL);

    for (u32 i = 0u; i < full_granules; ++i)
    {
        shadow[first_g + i] = kKasanShadowAccessible;
    }
    if (rem_bytes != static_cast<u8>(0u))
    {
        shadow[first_g + full_granules] = rem_bytes;
    }
    ++stats.unpoison_ops;
    return true;
}

KasanAccessResult KasanShadowWindow::CheckAccess(u64 addr, u64 access_size, bool is_write) noexcept
{
    ++stats.total_checks;

    if (!initialized || addr < base_va)
    {
        RecordKasanFault(*this, addr, access_size, is_write, KasanAccessResult::Unmapped, 0u);
        return KasanAccessResult::Unmapped;
    }

    const u64 rel = addr - base_va;
    if (access_size == 0ULL)
    {
        if (rel < region_size)
        {
            ++stats.ok_checks;
            return KasanAccessResult::Ok;
        }
        RecordKasanFault(*this, addr, access_size, is_write, KasanAccessResult::Unmapped, 0u);
        return KasanAccessResult::Unmapped;
    }

    if (access_size > region_size || rel > (region_size - access_size))
    {
        RecordKasanFault(*this, addr, access_size, is_write, KasanAccessResult::Unmapped, 0u);
        return KasanAccessResult::Unmapped;
    }

    const u64 end_rel = rel + access_size;
    const u32 shadow_count = static_cast<u32>(region_size >> kKasanShadowScaleShift);
    const u32 first_g = static_cast<u32>(rel >> kKasanShadowScaleShift);
    const u32 last_g = static_cast<u32>((end_rel - 1ULL) >> kKasanShadowScaleShift);

    bool saw_accessible = false;
    for (u32 g = first_g; g <= last_g; ++g)
    {
        const u8 lane_hi = (g == last_g) ? static_cast<u8>(((end_rel - 1ULL) & 7ULL) + 1ULL) : static_cast<u8>(8u);
        const u8 tag = shadow[g];

        if (tag == kKasanShadowAccessible)
        {
            saw_accessible = true;
            continue;
        }
        if (tag >= kKasanPartialMin && tag <= kKasanPartialMax)
        {
            if (lane_hi <= tag)
            {
                saw_accessible = true;
                continue;
            }
            RecordKasanFault(*this, addr, access_size, is_write, KasanAccessResult::OutOfBoundsRight, tag);
            return KasanAccessResult::OutOfBoundsRight;
        }

        if (tag == kKasanShadowFreed || tag == kKasanShadowQuarantine)
        {
            RecordKasanFault(*this, addr, access_size, is_write, KasanAccessResult::UseAfterFree, tag);
            return KasanAccessResult::UseAfterFree;
        }

        // Redzone / other poison granule classification.
        KasanAccessResult verdict = KasanAccessResult::RedzoneHit;
        if (saw_accessible)
        {
            verdict = KasanAccessResult::OutOfBoundsRight;
        }
        else
        {
            bool enters_accessible = false;
            for (u32 next_g = g + 1u; next_g <= last_g; ++next_g)
            {
                if (IsGranuleAccessible(shadow[next_g]))
                {
                    enters_accessible = true;
                    break;
                }
            }
            if (enters_accessible)
            {
                verdict = KasanAccessResult::OutOfBoundsLeft;
            }
            else if (tag == kKasanShadowHeapRedzone)
            {
                const bool left_ok = (g > 0u) && IsGranuleAccessible(shadow[g - 1u]);
                const bool right_ok = (g + 1u < shadow_count) && IsGranuleAccessible(shadow[g + 1u]);
                if (left_ok && !right_ok)
                {
                    verdict = KasanAccessResult::OutOfBoundsRight;
                }
                else if (right_ok && !left_ok)
                {
                    verdict = KasanAccessResult::OutOfBoundsLeft;
                }
            }
        }

        RecordKasanFault(*this, addr, access_size, is_write, verdict, tag);
        return verdict;
    }

    ++stats.ok_checks;
    return KasanAccessResult::Ok;
}

u8 KasanShadowWindow::ReadShadowByte(u64 addr, bool* out_valid) const noexcept
{
    if (!initialized || addr < base_va || (addr - base_va) >= region_size)
    {
        if (out_valid != nullptr)
        {
            *out_valid = false;
        }
        return 0u;
    }
    if (out_valid != nullptr)
    {
        *out_valid = true;
    }
    const u32 granule = static_cast<u32>((addr - base_va) >> kKasanShadowScaleShift);
    return shadow[granule];
}

KasanStats KasanShadowWindow::Stats() const noexcept
{
    return stats;
}

bool KasanShadowWindow::LastFault(KasanFaultRecord* out) const noexcept
{
    if (out == nullptr || !has_fault)
    {
        return false;
    }
    *out = last_fault;
    return true;
}

u64 KasanShadowWindow::BaseVa() const noexcept
{
    return base_va;
}

u64 KasanShadowWindow::RegionSize() const noexcept
{
    return region_size;
}

bool KasanShadowWindow::IsInitialized() const noexcept
{
    return initialized;
}

// ---------------------------------------------------------------------------
// Global thread-safe KASAN shadow facade
// ---------------------------------------------------------------------------

bool KasanInitWindow(u64 base_va, u64 region_size, u8 initial_tag) noexcept
{
    KcfiLockGuard guard(g_kasan_lock);
    return g_kasan_window.Init(base_va, region_size, initial_tag);
}

void KasanResetWindow() noexcept
{
    KcfiLockGuard guard(g_kasan_lock);
    g_kasan_window.Reset();
}

bool KasanPoisonRange(u64 addr, u64 size, u8 poison_tag) noexcept
{
    KcfiLockGuard guard(g_kasan_lock);
    return g_kasan_window.PoisonRange(addr, size, poison_tag);
}

bool KasanUnpoisonRange(u64 addr, u64 size) noexcept
{
    KcfiLockGuard guard(g_kasan_lock);
    return g_kasan_window.UnpoisonRange(addr, size);
}

KasanAccessResult KasanCheckAccess(u64 addr, u64 access_size, bool is_write) noexcept
{
    KcfiLockGuard guard(g_kasan_lock);
    return g_kasan_window.CheckAccess(addr, access_size, is_write);
}

u8 KasanReadShadowByte(u64 addr, bool* out_valid) noexcept
{
    KcfiLockGuard guard(g_kasan_lock);
    return g_kasan_window.ReadShadowByte(addr, out_valid);
}

KasanStats KasanGetStats() noexcept
{
    KcfiLockGuard guard(g_kasan_lock);
    return g_kasan_window.Stats();
}

bool KasanGetLastFault(KasanFaultRecord* out) noexcept
{
    KcfiLockGuard guard(g_kasan_lock);
    return g_kasan_window.LastFault(out);
}

#if !defined(DUETOS_HOSTED_TEST) && !defined(DUETOS_HOST_TEST)
namespace
{
/// Boot wiring for the livepatch trampoline validator: pin the verified
/// kernel `.text` bounds once, as soon as the higher-half image mapping and
/// the initcall registry exist. A failure leaves the bounds unset, which makes
/// every livepatch trampoline fail closed (OutsideKernelText).
::duetos::core::Result<void> KcfiTextBoundsInitcall()
{
    if (!KcfiBootSetKernelTextBounds())
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    return {};
}
} // namespace

KERNEL_INITCALL(Paging, "security/kcfi.text-bounds", KcfiTextBoundsInitcall)
#endif

} // namespace duetos::security::kcfi
