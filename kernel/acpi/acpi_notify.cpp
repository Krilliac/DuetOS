/*
 * DuetOS -- ACPI device Notify() consumer (process context).
 *
 * The producer side (`AcpiNotifyEnqueue`, called by the AML interpreter's
 * Notify op) is header-only in acpi_notify.h. This TU owns the consumer:
 * a small handler table plus the drain loop the `env-monitor` task runs.
 *
 * Lock order: `g_drain_mutex` (sleeping) serializes drains and is held
 * across every dispatch, so it is taken BEFORE anything a handler takes
 * (BacklightAcpiNotify's backlight I/O mutex, AML evaluation). Never call
 * AcpiNotifyRemoveHandler while holding such a lock. `g_handler_lock` is a
 * leaf spinlock held only while reading one handler slot; handlers run with
 * no spinlock held.
 *
 * Removal contract: once AcpiNotifyRemoveHandler returns, the removed
 * (fn, ctx) is not running and is never called again, so the caller may
 * free `ctx`. The drain re-reads each slot right before calling it (a
 * handler removed mid-event is skipped), and Remove waits for an in-flight
 * drain by acquiring `g_drain_mutex` -- unless the caller IS the drain (a
 * handler removing itself or another handler from inside its callback).
 */

#include "acpi/acpi_notify.h"

#include "drivers/power/backlight.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::acpi
{

namespace
{

struct HandlerSlot
{
    AcpiNotifyHandler fn;
    void* ctx;
};

sync::SpinLock g_handler_lock{};
constinit sched::Mutex g_drain_mutex{}; // serializes AcpiNotifyDrain; Remove waits on it
constinit HandlerSlot g_handlers[kAcpiNotifyMaxHandlers] = {};
constinit u64 g_dispatched = 0;          // relaxed atomic counter
constinit u64 g_backlight_consumed = 0;  // relaxed atomic counter
constinit u64 g_last_reported_drops = 0; // drain caller only (log de-dup)

// Runs with g_drain_mutex held (process context). Each slot is re-read
// under the leaf lock right before its call, so a handler removed earlier
// in this event (by another handler, or by a remover that then waits on
// g_drain_mutex) is never called after the removal.
void DispatchOne(const AcpiNotifyEvent& ev, void*)
{
    if (AcpiNotifyIsVideoRange(ev.value))
    {
        if (duetos::drivers::power::BacklightAcpiNotify(ev.path, ev.value))
            notify_detail::AddRelaxed(&g_backlight_consumed, 1u);
    }
    for (u32 i = 0; i < kAcpiNotifyMaxHandlers; ++i)
    {
        HandlerSlot slot{};
        {
            sync::SpinLockGuard guard(g_handler_lock);
            slot = g_handlers[i];
        }
        if (slot.fn != nullptr)
            (void)slot.fn(ev.path, ev.value, slot.ctx);
    }
    notify_detail::AddRelaxed(&g_dispatched, 1u);
}

} // namespace

bool AcpiNotifyAddHandler(AcpiNotifyHandler fn, void* ctx)
{
    if (fn == nullptr)
        return false;
    sync::SpinLockGuard guard(g_handler_lock);
    for (const HandlerSlot& s : g_handlers)
    {
        if (s.fn == fn && s.ctx == ctx)
            return true;
    }
    for (HandlerSlot& s : g_handlers)
    {
        if (s.fn == nullptr)
        {
            s.fn = fn;
            s.ctx = ctx;
            return true;
        }
    }
    return false;
}

void AcpiNotifyRemoveHandler(AcpiNotifyHandler fn, void* ctx)
{
    {
        sync::SpinLockGuard guard(g_handler_lock);
        for (HandlerSlot& s : g_handlers)
        {
            if (s.fn == fn && s.ctx == ctx)
                s = HandlerSlot{};
        }
    }
    // Wait out an in-flight drain that may have read the slot just before
    // it was cleared. Called from inside a handler (this task is the
    // drain), the per-slot re-read already guarantees no further call.
    // `owner` is written by MutexLock / MutexUnlock on other tasks; read
    // it atomically (only "is it me" matters, which no other task can
    // make true or false under us).
    if (__atomic_load_n(&g_drain_mutex.owner, __ATOMIC_ACQUIRE) != sched::CurrentTask())
    {
        sched::MutexLock(&g_drain_mutex);
        sched::MutexUnlock(&g_drain_mutex);
    }
}

u32 AcpiNotifyDrain(u32 max_events)
{
    sched::MutexLock(&g_drain_mutex);
    const u32 n = AcpiNotifyRingDrain(&g_acpi_notify_ring, max_events, &DispatchOne, nullptr);
    sched::MutexUnlock(&g_drain_mutex);

    const u64 drops = notify_detail::LoadRelaxed(&g_acpi_notify_ring.dropped);
    if (drops != g_last_reported_drops)
    {
        KLOG_WARN_V("acpi/notify", "Notify queue dropped events (total)", drops);
        g_last_reported_drops = drops;
    }
    return n;
}

AcpiNotifyStats AcpiNotifyStatsRead()
{
    AcpiNotifyStats s{};
    s.enqueued = notify_detail::LoadRelaxed(&g_acpi_notify_ring.enqueued);
    s.dropped = notify_detail::LoadRelaxed(&g_acpi_notify_ring.dropped);
    s.dispatched = notify_detail::LoadRelaxed(&g_dispatched);
    s.backlight_consumed = notify_detail::LoadRelaxed(&g_backlight_consumed);
    return s;
}

} // namespace duetos::acpi
