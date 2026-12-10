#pragma once

#include "util/types.h"

/*
 * DuetOS — ACPI Embedded Controller (EC) driver, v0.
 *
 * The EC is the laptop microcontroller behind battery state, AC
 * presence, lid, thermal and Fn-keys. ACPI talks to it through the
 * `EmbeddedControl` OperationRegion: the AML method interpreter
 * (aml_eval.cpp) calls a registered region handler, and THIS driver
 * is that handler.
 *
 * Transport: ACPI EC IO ports discovered in priority order:
 *   1. ACPI ECDT table (`EC_CONTROL` / `EC_DATA` SystemIO ports + GPE)
 *   2. AML `PNP0C09` device `_CRS` I/O port descriptors (port[0] = data,
 *      port[1] = command/status per ACPI 6.5 §12.11) + `_GPE`
 *   3. Fallback de-facto standard ports `0x66` (EC_SC) / `0x62` (EC_DATA)
 *      when an `EmbeddedControl` OperationRegion or `PNP0C09` exists.
 * Single-byte polled transactions (RD_EC / WR_EC / CMD_QUERY) with a
 * bounded busy-wait on the monotonic clock.
 *
 * Presence is firmware-driven: an EC exists iff ECDT, a PNP0C09
 * device, or an `EmbeddedControl` OperationRegion is declared. On
 * platforms without one (e.g. QEMU's default machine) the driver
 * reports absent, registers no handler, and every EC field reads back
 * as Ones — the correct, non-crashing behaviour.
 *
 * Context: kernel, process context only (polled busy-wait). Init
 * runs once after the AML namespace is built.
 */

namespace duetos::acpi
{

/// Overflow-safe bounds check for EmbeddedControl register access in [0, 0x100).
constexpr bool EcAddressInRange(u64 address, u32 width_bits)
{
    if (width_bits == 0)
    {
        return false;
    }
    const u32 nbytes = (width_bits - 1u) / 8u + 1u;
    if (nbytes == 0 || nbytes > 8u)
    {
        return false;
    }
    return address <= 0x100u && static_cast<u64>(nbytes) <= (0x100u - address);
}

/// Detect the EC (EmbeddedControl region present?), latch the IO
/// ports, and — if present — register the EmbeddedControl region
/// handler with the AML interpreter. Idempotent.
void AcpiEcInit();

/// True iff an EC was detected and the region handler is live.
bool AcpiEcPresent();

/// Active EC command/status (EC_SC) and data (EC_DATA) I/O ports
/// resolved from ECDT -> PNP0C09 `_CRS` -> fallback 0x66/0x62.
u16 AcpiEcCmdPort();
u16 AcpiEcDataPort();

/// Returns true and writes `*out_bit` if ECDT or PNP0C09 `_GPE`
/// advertised the EC's GPE index. Consumed by `acpi_sci.cpp` to
/// selectively arm the EC GPE bit.
bool AcpiEcGpeBit(u8* out_bit);

/// Read / write one byte of EC address space (0x00..0xFF). Returns
/// false if the EC is absent or the transaction timed out.
bool AcpiEcRead(u8 addr, u8* value);
bool AcpiEcWrite(u8 addr, u8 value);

/// Boot self-test: asserts init is idempotent and that — when the
/// EC is absent (the QEMU case) — reads fail cleanly rather than
/// hanging or faulting. Emits one `[acpi/ec] selftest PASS` line.
void AcpiEcSelfTest();

/// Read the next pending EC query byte (CMD_QUERY / 0x84). Used by
/// the SCI handler when the EC asserts SCI_EVT — issue CMD_QUERY,
/// poll OBF with the standard deadline, and read EC_DATA.
///
/// Returns true on success with `*query` set to the byte (0 if
/// nothing was pending). Returns false on:
///   - EC absent (no `EmbeddedControl` region declared)
///   - IBF stuck (host write side blocked beyond timeout)
///   - OBF didn't go high within timeout (firmware not responding
///     to CMD_QUERY)
/// The boolean false return is the same shape `AcpiEcRead`/`Write`
/// use; caller should KLOG and move on, not panic.
///
/// Caller context: process / kernel-task only. The polled wait
/// can take tens of microseconds, so don't call from an IRQ
/// handler — queue from the SCI ISR to a worker that calls
/// `AcpiEcDispatchPendingQuery` (below) instead.
bool AcpiEcReadQueryByte(u8* query);

/// Drain one pending EC query: read the query byte via
/// `AcpiEcReadQueryByte`, build the `\_GPE._Qxx` AML method name
/// (or whatever scope the EC's `_GPE` lives in — v0 uses the
/// global `\_GPE` namespace), and evaluate the matching `_Qxx`
/// method via the AML interpreter.
///
/// Returns true if a query was drained AND a matching `_Qxx`
/// method was evaluated. Returns false if no query was pending,
/// the read failed, or no matching method exists in the
/// namespace (the latter is a firmware-bug condition — a real
/// firmware that asserts SCI_EVT always provides a matching
/// query method, but the call is non-fatal because some
/// firmwares emit spurious events).
///
/// Idempotent — safe to call repeatedly while the EC has more
/// queries queued (CMD_QUERY itself acks the event in the EC).
/// Caller should loop until this returns false to drain a
/// full burst from the GPE worker.
bool AcpiEcDispatchPendingQuery();

// ---------------------------------------------------------------------------
// Structured EC `_Qxx` event classification, bounded queue, re-entrancy guard,
// dispatch registry, and rate-limited storm protection.
// ---------------------------------------------------------------------------

enum class EcQueryEventKind : u8
{
    Unknown = 0,
    BatteryThreshold = 1,
    AcAdapterChange = 2,
    LidStateChange = 3,
    ThermalTrip = 4,
    BrightnessUp = 5,
    BrightnessDown = 6,
    Hotkey = 7,
};

constexpr const char* EcQueryEventKindName(EcQueryEventKind kind)
{
    switch (kind)
    {
    case EcQueryEventKind::BatteryThreshold:
        return "battery-threshold";
    case EcQueryEventKind::AcAdapterChange:
        return "ac-adapter";
    case EcQueryEventKind::LidStateChange:
        return "lid-state";
    case EcQueryEventKind::ThermalTrip:
        return "thermal-trip";
    case EcQueryEventKind::BrightnessUp:
        return "brightness-up";
    case EcQueryEventKind::BrightnessDown:
        return "brightness-down";
    case EcQueryEventKind::Hotkey:
        return "hotkey";
    case EcQueryEventKind::Unknown:
        break;
    }
    return "unknown";
}

/// Default platform-neutral classification for common EC `_Qxx` event codes.
/// OEM-specific codes can be remapped at runtime via `EcQueryEventRouter::BindQueryCode`.
constexpr EcQueryEventKind AcpiEcClassifyDefaultQueryCode(u8 query_code)
{
    if (query_code == 0u)
    {
        return EcQueryEventKind::Unknown;
    }
    if (query_code == 0x10u)
    {
        return EcQueryEventKind::BrightnessDown;
    }
    if (query_code == 0x11u)
    {
        return EcQueryEventKind::BrightnessUp;
    }
    if (query_code >= 0x20u && query_code <= 0x22u)
    {
        return EcQueryEventKind::AcAdapterChange;
    }
    if (query_code >= 0x30u && query_code <= 0x32u)
    {
        return EcQueryEventKind::BatteryThreshold;
    }
    if (query_code == 0x40u || query_code == 0x41u)
    {
        return EcQueryEventKind::LidStateChange;
    }
    if (query_code >= 0x50u && query_code <= 0x52u)
    {
        return EcQueryEventKind::ThermalTrip;
    }
    if (query_code >= 0x60u && query_code <= 0x7Fu)
    {
        return EcQueryEventKind::Hotkey;
    }
    return EcQueryEventKind::Unknown;
}

/// True iff an EC `_Qxx` event class represents a platform wake-capable event
/// (lid, AC adapter, battery threshold, thermal trip, or hotkey). Display-only
/// brightness keys and unknown queries do not assert an S0ix wake cause.
constexpr bool AcpiEcEventIsWakeTrigger(EcQueryEventKind kind)
{
    switch (kind)
    {
    case EcQueryEventKind::LidStateChange:
    case EcQueryEventKind::AcAdapterChange:
    case EcQueryEventKind::BatteryThreshold:
    case EcQueryEventKind::ThermalTrip:
    case EcQueryEventKind::Hotkey:
        return true;
    case EcQueryEventKind::BrightnessUp:
    case EcQueryEventKind::BrightnessDown:
    case EcQueryEventKind::Unknown:
        break;
    }
    return false;
}

inline constexpr u32 kEcQueryQueueCapacity = 32u;
inline constexpr u32 kEcQueryMaxHandlers = 16u;
inline constexpr u32 kEcQueryMaxBindings = 32u;
inline constexpr u32 kEcStormDefaultLimitPerWindow = 16u;
inline constexpr u64 kEcStormDefaultWindowNs = 1000ULL * 1000ULL * 1000ULL;
inline constexpr u64 kEcStormDefaultCooldownNs = 5000ULL * 1000ULL * 1000ULL;

struct EcQueryEvent
{
    u8 query_code = 0u;
    EcQueryEventKind kind = EcQueryEventKind::Unknown;
    u64 timestamp_ns = 0ULL;
    bool aml_evaluated = false;
};

enum class EcQueryEnqueueStatus : u8
{
    Enqueued = 0,
    IgnoredZero,
    StormThrottled,
    QueueFull,
};

struct EcStormPolicy
{
    u32 max_events_per_window = kEcStormDefaultLimitPerWindow;
    u64 window_ns = kEcStormDefaultWindowNs;
    u64 cooldown_ns = kEcStormDefaultCooldownNs;
    u32 max_dispatch_per_drain = 16u;
};

struct EcQueryRouterStats
{
    u64 enqueued = 0ULL;
    u64 dispatched = 0ULL;
    u64 storm_dropped = 0ULL;
    u64 storm_activations = 0ULL;
    u64 queue_overflow_dropped = 0ULL;
    u64 reentrant_blocked = 0ULL;
    u32 pending_depth = 0u;
    bool storm_active = false;
    u64 wake_events_routed = 0ULL;
    u8 last_dispatched_code = 0u;
    u8 last_wake_code = 0u;
    EcQueryEventKind last_wake_kind = EcQueryEventKind::Unknown;
};

using EcQueryHandlerFn = void (*)(const EcQueryEvent& ev, void* ctx);

class EcQueryEventRouter
{
  public:
    constexpr EcQueryEventRouter() = default;

    void Reset()
    {
        m_policy = EcStormPolicy{};
        for (u32 i = 0u; i < kEcQueryQueueCapacity; ++i)
        {
            m_queue[i] = EcQueryEvent{};
        }
        m_head = 0u;
        m_count = 0u;
        for (u32 i = 0u; i < kEcQueryMaxHandlers; ++i)
        {
            m_handlers[i] = HandlerSlot{};
        }
        m_handler_count = 0u;
        for (u32 i = 0u; i < kEcQueryMaxBindings; ++i)
        {
            m_bindings[i] = CodeBinding{};
        }
        m_binding_count = 0u;
        m_window_start_ns = 0ULL;
        m_window_count = 0u;
        m_storm_active = false;
        m_storm_cooldown_until_ns = 0ULL;
        m_dispatching = false;
        m_has_pending_wake = false;
        m_last_wake_event = EcQueryEvent{};
        m_stats = EcQueryRouterStats{};
    }

    void SetStormPolicy(const EcStormPolicy& policy)
    {
        m_policy = policy;
        if (m_policy.window_ns == 0ULL)
        {
            m_policy.window_ns = kEcStormDefaultWindowNs;
        }
        if (m_policy.max_dispatch_per_drain == 0u)
        {
            m_policy.max_dispatch_per_drain = 1u;
        }
    }

    EcStormPolicy StormPolicy() const { return m_policy; }

    bool BindQueryCode(u8 query_code, EcQueryEventKind kind)
    {
        if (query_code == 0u)
        {
            return false;
        }
        for (u32 i = 0u; i < m_binding_count; ++i)
        {
            if (m_bindings[i].query_code == query_code)
            {
                m_bindings[i].kind = kind;
                return true;
            }
        }
        if (m_binding_count >= kEcQueryMaxBindings)
        {
            return false;
        }
        m_bindings[m_binding_count++] = CodeBinding{query_code, kind};
        return true;
    }

    EcQueryEventKind Classify(u8 query_code) const
    {
        if (query_code == 0u)
        {
            return EcQueryEventKind::Unknown;
        }
        for (u32 i = 0u; i < m_binding_count; ++i)
        {
            if (m_bindings[i].query_code == query_code)
            {
                return m_bindings[i].kind;
            }
        }
        return AcpiEcClassifyDefaultQueryCode(query_code);
    }

    bool RegisterHandler(const char* name, EcQueryEventKind kind, bool match_all, EcQueryHandlerFn fn,
                         void* ctx = nullptr)
    {
        if (name == nullptr || name[0] == '\0' || fn == nullptr)
        {
            return false;
        }
        for (u32 i = 0u; i < m_handler_count; ++i)
        {
            if (NamesEqual(m_handlers[i].name, name))
            {
                m_handlers[i] = HandlerSlot{name, kind, match_all, fn, ctx};
                return true;
            }
        }
        if (m_handler_count >= kEcQueryMaxHandlers)
        {
            return false;
        }
        m_handlers[m_handler_count++] = HandlerSlot{name, kind, match_all, fn, ctx};
        return true;
    }

    bool UnregisterHandler(const char* name)
    {
        if (name == nullptr || name[0] == '\0')
        {
            return false;
        }
        for (u32 i = 0u; i < m_handler_count; ++i)
        {
            if (NamesEqual(m_handlers[i].name, name))
            {
                for (u32 j = i + 1u; j < m_handler_count; ++j)
                {
                    m_handlers[j - 1u] = m_handlers[j];
                }
                --m_handler_count;
                m_handlers[m_handler_count] = HandlerSlot{};
                return true;
            }
        }
        return false;
    }

    EcQueryEnqueueStatus Enqueue(u8 query_code, u64 now_ns, bool aml_evaluated = false)
    {
        if (query_code == 0u)
        {
            return EcQueryEnqueueStatus::IgnoredZero;
        }

        if (m_storm_active)
        {
            if (now_ns >= m_storm_cooldown_until_ns)
            {
                m_storm_active = false;
                m_window_start_ns = now_ns;
                m_window_count = 0u;
            }
            else
            {
                ++m_stats.storm_dropped;
                SyncStats();
                return EcQueryEnqueueStatus::StormThrottled;
            }
        }

        if (m_window_count == 0u || now_ns < m_window_start_ns || (now_ns - m_window_start_ns) >= m_policy.window_ns)
        {
            m_window_start_ns = now_ns;
            m_window_count = 0u;
        }
        ++m_window_count;

        if (m_policy.max_events_per_window > 0u && m_window_count > m_policy.max_events_per_window)
        {
            m_storm_active = true;
            m_storm_cooldown_until_ns =
                (m_policy.cooldown_ns > (~0ULL - now_ns)) ? ~0ULL : (now_ns + m_policy.cooldown_ns);
            ++m_stats.storm_activations;
            ++m_stats.storm_dropped;
            SyncStats();
            return EcQueryEnqueueStatus::StormThrottled;
        }

        if (m_count >= kEcQueryQueueCapacity)
        {
            ++m_stats.queue_overflow_dropped;
            SyncStats();
            return EcQueryEnqueueStatus::QueueFull;
        }

        const u32 tail = (m_head + m_count) % kEcQueryQueueCapacity;
        m_queue[tail] = EcQueryEvent{query_code, Classify(query_code), now_ns, aml_evaluated};
        ++m_count;
        ++m_stats.enqueued;
        SyncStats();
        return EcQueryEnqueueStatus::Enqueued;
    }

    u32 Drain(u32 max_events = 16u)
    {
        if (m_dispatching)
        {
            ++m_stats.reentrant_blocked;
            SyncStats();
            return 0u;
        }
        if (m_count == 0u || max_events == 0u)
        {
            return 0u;
        }

        const u32 cap = (max_events < m_policy.max_dispatch_per_drain) ? max_events : m_policy.max_dispatch_per_drain;
        m_dispatching = true;
        u32 handled = 0u;
        while (handled < cap && m_count > 0u)
        {
            const EcQueryEvent ev = m_queue[m_head];
            m_head = (m_head + 1u) % kEcQueryQueueCapacity;
            --m_count;
            ++handled;
            ++m_stats.dispatched;
            m_stats.last_dispatched_code = ev.query_code;
            if (AcpiEcEventIsWakeTrigger(ev.kind))
            {
                m_last_wake_event = ev;
                m_has_pending_wake = true;
                ++m_stats.wake_events_routed;
                m_stats.last_wake_code = ev.query_code;
                m_stats.last_wake_kind = ev.kind;
            }

            // Snapshot handler count so registration changes during dispatch
            // stay bounded within the active array.
            const u32 n = m_handler_count;
            for (u32 i = 0u; i < n && i < kEcQueryMaxHandlers; ++i)
            {
                const HandlerSlot h = m_handlers[i];
                if (h.fn != nullptr && (h.match_all || h.kind == ev.kind))
                {
                    h.fn(ev, h.ctx);
                }
            }
        }
        m_dispatching = false;
        SyncStats();
        return handled;
    }

    EcQueryRouterStats Stats() const
    {
        EcQueryRouterStats out = m_stats;
        out.pending_depth = m_count;
        out.storm_active = m_storm_active;
        return out;
    }

    u32 PendingCount() const { return m_count; }

    u32 HandlerCount() const { return m_handler_count; }

    bool IsStormActive() const { return m_storm_active; }

    bool IsDispatching() const { return m_dispatching; }

    bool HasPendingWakeEvent() const { return m_has_pending_wake; }

    bool ConsumePendingWakeEvent(EcQueryEvent* out)
    {
        if (!m_has_pending_wake)
        {
            return false;
        }
        if (out != nullptr)
        {
            *out = m_last_wake_event;
        }
        m_has_pending_wake = false;
        return true;
    }

    bool PeekLastWakeEvent(EcQueryEvent* out) const
    {
        if (m_last_wake_event.query_code == 0u)
        {
            return false;
        }
        if (out != nullptr)
        {
            *out = m_last_wake_event;
        }
        return true;
    }

    void ClearPendingWakeEvent() { m_has_pending_wake = false; }

  private:
    struct HandlerSlot
    {
        const char* name = nullptr;
        EcQueryEventKind kind = EcQueryEventKind::Unknown;
        bool match_all = false;
        EcQueryHandlerFn fn = nullptr;
        void* ctx = nullptr;
    };

    struct CodeBinding
    {
        u8 query_code = 0u;
        EcQueryEventKind kind = EcQueryEventKind::Unknown;
    };

    static bool NamesEqual(const char* a, const char* b)
    {
        if (a == nullptr || b == nullptr)
        {
            return false;
        }
        while (*a != '\0' && *a == *b)
        {
            ++a;
            ++b;
        }
        return *a == '\0' && *b == '\0';
    }

    void SyncStats()
    {
        m_stats.pending_depth = m_count;
        m_stats.storm_active = m_storm_active;
    }

    EcStormPolicy m_policy{};
    EcQueryEvent m_queue[kEcQueryQueueCapacity]{};
    u32 m_head = 0u;
    u32 m_count = 0u;
    HandlerSlot m_handlers[kEcQueryMaxHandlers]{};
    u32 m_handler_count = 0u;
    CodeBinding m_bindings[kEcQueryMaxBindings]{};
    u32 m_binding_count = 0u;
    u64 m_window_start_ns = 0ULL;
    u32 m_window_count = 0u;
    bool m_storm_active = false;
    u64 m_storm_cooldown_until_ns = 0ULL;
    bool m_dispatching = false;
    bool m_has_pending_wake = false;
    EcQueryEvent m_last_wake_event{};
    EcQueryRouterStats m_stats{};
};

/// Module-global EC `_Qxx` event router driven by `AcpiEcDispatchPendingQuery`.
EcQueryEventRouter& AcpiEcEventRouter();

bool AcpiEcRegisterEventHandler(const char* name, EcQueryEventKind kind, bool match_all, EcQueryHandlerFn fn,
                                void* ctx = nullptr);
bool AcpiEcUnregisterEventHandler(const char* name);
bool AcpiEcBindQueryCode(u8 query_code, EcQueryEventKind kind);
void AcpiEcSetStormPolicy(const EcStormPolicy& policy);
EcQueryEnqueueStatus AcpiEcInjectQueryEvent(u8 query_code, u64 timestamp_ns, bool aml_evaluated = false);
u32 AcpiEcDrainEventQueue(u32 max_events = 16u);
EcQueryRouterStats AcpiEcEventStats();
bool AcpiEcConsumePendingWakeEvent(EcQueryEvent* out);
bool AcpiEcPeekLastWakeEvent(EcQueryEvent* out);
void AcpiEcClearPendingWakeEvent();

#if defined(DUETOS_HOST_TEST)
void AcpiEcResetForHostTest();
void AcpiEcSetHostHooksForHostTest(u8 (*inb_fn)(u16 port), void (*outb_fn)(u16 port, u8 val), u64 (*now_ns_fn)());
#endif

} // namespace duetos::acpi
