/*
 * DuetOS — clocksource registry, v0 (plan A2).
 *
 * See `clocksource.h` for the public contract. This TU owns the
 * fixed-size registry, the best-rating selector, and the boot
 * self-test.
 *
 * Locking: `g_registry_lock` (irqsave spinlock) guards g_registry /
 * g_registry_count. Registration is no longer boot-only: the runtime
 * clocksource watchdog (timekeeper.cpp) registers a fallback source and
 * re-selects from a timer-IRQ cyclic on any CPU. Order: g_registry_lock,
 * then g_current_lock (the seqlock writer). Readers of the current
 * source (ClocksourceCurrent, the MonotonicNs hot path) take only the
 * seqlock read side, never the registry lock. Registered providers are
 * never freed, so a pointer handed out stays valid after the lock drops.
 */

#include "time/clocksource.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "sync/seqlock.h"
#include "sync/spinlock.h"
#include "util/result.h"
#include "util/string.h"
#include "util/types.h"

namespace duetos::time
{

namespace
{

const Clocksource* g_registry[kMaxClocksources] = {};
u32 g_registry_count = 0;
constinit sync::SpinLock g_registry_lock = {};
// `g_current` is a single 8-byte pointer load — atomic on x86 —
// but a SeqLock is added (plan B1-followup) so a future clock-
// source hot-swap path can publish a NEW pointer + auxiliary
// state (e.g. invariant-TSC scaling factors that haven't been
// stamped into the source struct itself) under one writer
// guard. Today only `ClocksourceRefreshCurrent` writes; readers
// can grab a coherent (pointer, scale) pair through the seqlock
// retry loop the day calibration becomes a hot path.
const Clocksource* g_current = nullptr;
sync::SeqLock g_current_lock = {};

using duetos::core::StrEqual;

[[noreturn]] void PanicCs(const char* what)
{
    core::Panic("time/clocksource", what);
}

// Best monotonic provider (g_registry_lock held).
const Clocksource* SelectBestLocked()
{
    const Clocksource* best = nullptr;
    for (u32 i = 0; i < g_registry_count; ++i)
    {
        const Clocksource* cs = g_registry[i];
        if (!cs->monotonic)
        {
            continue;
        }
        if (best == nullptr || cs->rating > best->rating)
        {
            best = cs;
        }
    }
    return best;
}

} // namespace

::duetos::core::Result<void> ClocksourceRegister(const Clocksource* cs)
{
    if (cs == nullptr || cs->name == nullptr || cs->read_ns == nullptr)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    sync::SpinLockGuard guard(g_registry_lock);
    if (g_registry_count >= kMaxClocksources)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    }
    g_registry[g_registry_count++] = cs;
    return {};
}

u32 ClocksourceCount()
{
    sync::SpinLockGuard guard(g_registry_lock);
    return g_registry_count;
}

const Clocksource* ClocksourceGet(u32 index)
{
    sync::SpinLockGuard guard(g_registry_lock);
    if (index >= g_registry_count)
    {
        return nullptr;
    }
    // Registry-count invariant. `g_registry_count` is monotonic-up,
    // capped at `kMaxClocksources` in Register, so the in-range
    // `index` should always be a valid array slot — but a wild
    // store to either value would let the load below escape the
    // array.
    KASSERT_WITH_VALUE(g_registry_count <= kMaxClocksources, "time/clocksource", "registry_count > kMaxClocksources",
                       static_cast<u64>(g_registry_count));
    return g_registry[index];
}

const Clocksource* ClocksourceFind(const char* name)
{
    sync::SpinLockGuard guard(g_registry_lock);
    for (u32 i = 0; i < g_registry_count; ++i)
    {
        if (StrEqual(g_registry[i]->name, name))
        {
            return g_registry[i];
        }
    }
    return nullptr;
}

const Clocksource* ClocksourceSelectBest()
{
    sync::SpinLockGuard guard(g_registry_lock);
    return SelectBestLocked();
}

const Clocksource* ClocksourceCurrent()
{
    // Seqlock-coherent read. v0 the clocksource pointer is the
    // only protected field, so a torn read can only happen if a
    // writer is mid-Refresh — the loop converges in O(1) for the
    // single-CPU boot case.
    const Clocksource* snap;
    u32 seq;
    do
    {
        seq = sync::SeqLockBeginRead(g_current_lock);
        snap = g_current;
    } while (!sync::SeqLockEndRead(g_current_lock, seq));
    return snap;
}

void ClocksourceRefreshCurrent()
{
    // Select and publish under one registry hold, so two concurrent
    // refreshes (or a refresh racing a register) cannot publish a stale
    // choice last.
    sync::SpinLockGuard guard(g_registry_lock);
    sync::SeqLockWriteGuard g(g_current_lock);
    g_current = SelectBestLocked();
}

namespace
{

// Self-test scratch state. The two stub providers are file-static
// so their function pointers stay valid while the registry holds
// references. The counter pretends to advance one tick per call so
// `read_ns` returns a non-trivial sequence.
u64 g_st_mono_counter = 0;
u64 g_st_nonmono_counter = 0;

u64 StMonoReadNs()
{
    return ++g_st_mono_counter * 10;
}

u64 StMonoResolutionNs()
{
    return 10;
}

u64 StNonmonoReadNs()
{
    return ++g_st_nonmono_counter;
}

u64 StNonmonoResolutionNs()
{
    return 1;
}

// Ratings are deliberately well above any real clocksource (HPET=250,
// invariant TSC=300). The self-test runs after timekeeper registration,
// so any rating that wouldn't outrank both HPET and TSC would let
// SelectBest pick the real provider over the stub and trip the
// "SelectBest did not pick the monotonic provider" assertion below.
constinit Clocksource g_st_mono = {"selftest-mono", StMonoReadNs, StMonoResolutionNs, true, 1000};
constinit Clocksource g_st_nonmono = {"selftest-nonmono", StNonmonoReadNs, StNonmonoResolutionNs, false, 2000};

} // namespace

void ClocksourceSelfTest()
{
    arch::SerialWrite("[time] clocksource self-test: register / find / select-best\n");

    const u32 baseline_count = ClocksourceCount();

    if (ClocksourceRegister(&g_st_mono).has_value() == false)
    {
        PanicCs("Register monotonic provider failed");
    }
    if (ClocksourceRegister(&g_st_nonmono).has_value() == false)
    {
        PanicCs("Register non-monotonic provider failed");
    }
    if (ClocksourceCount() != baseline_count + 2)
    {
        PanicCs("Registry count drifted");
    }

    // Bad-argument paths.
    if (ClocksourceRegister(nullptr).has_value())
    {
        PanicCs("Register accepted nullptr");
    }
    Clocksource bad{};
    bad.name = nullptr;
    bad.read_ns = StMonoReadNs;
    if (ClocksourceRegister(&bad).has_value())
    {
        PanicCs("Register accepted null name");
    }
    bad.name = "x";
    bad.read_ns = nullptr;
    if (ClocksourceRegister(&bad).has_value())
    {
        PanicCs("Register accepted null read_ns");
    }

    // Find by name.
    if (ClocksourceFind("selftest-mono") != &g_st_mono)
    {
        PanicCs("Find by name (mono) failed");
    }
    if (ClocksourceFind("selftest-nonmono") != &g_st_nonmono)
    {
        PanicCs("Find by name (nonmono) failed");
    }
    if (ClocksourceFind("does-not-exist") != nullptr)
    {
        PanicCs("Find returned non-null for missing name");
    }

    // SelectBest must skip the higher-rated non-monotonic in
    // favour of the lower-rated monotonic.
    const Clocksource* best = ClocksourceSelectBest();
    if (best != &g_st_mono)
    {
        PanicCs("SelectBest did not pick the monotonic provider");
    }

    // read_ns advances strictly.
    const u64 t0 = best->read_ns();
    const u64 t1 = best->read_ns();
    if (t1 <= t0)
    {
        PanicCs("Monotonic read_ns did not advance");
    }
    if (best->resolution_ns() != 10)
    {
        PanicCs("Resolution accessor returned wrong value");
    }

    // Take the synthetic providers out again. Left registered, the
    // rating-1000 fake would win the next ClocksourceRefreshCurrent (the
    // runtime clocksource watchdog's demotion) and MonotonicNs() would
    // turn into a call counter.
    {
        sync::SpinLockGuard guard(g_registry_lock);
        u32 kept = 0;
        for (u32 i = 0; i < g_registry_count; ++i)
        {
            if (g_registry[i] != &g_st_mono && g_registry[i] != &g_st_nonmono)
            {
                g_registry[kept++] = g_registry[i];
            }
        }
        for (u32 i = kept; i < g_registry_count; ++i)
        {
            g_registry[i] = nullptr;
        }
        g_registry_count = kept;
    }
    if (ClocksourceFind("selftest-mono") != nullptr || ClocksourceFind("selftest-nonmono") != nullptr)
    {
        PanicCs("Synthetic providers not removed");
    }

    arch::SerialWrite("[time] clocksource self-test OK (registry, find, select-best verified).\n");
}

} // namespace duetos::time
