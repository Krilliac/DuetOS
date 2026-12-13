/*
 * DuetOS — ACPI Embedded Controller driver (v0): implementation.
 * See ec.h for the transport, presence model, and GAPs.
 */

#include "acpi/ec.h"

#include "acpi/acpi.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/cpu.h"
#endif
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#if !defined(DUETOS_HOST_TEST)
#include "sync/adaptive_mutex.h"
#include "time/timekeeper.h"
#else
#include <mutex>
#endif

namespace duetos::acpi
{

namespace
{

// Default ACPI EC IO ports used only as fallback when neither ECDT
// nor a PNP0C09 `_CRS` descriptor provides relocated ports.
constexpr u16 kDefaultEcCmdPort = 0x66;  // EC_SC: write=command, read=status
constexpr u16 kDefaultEcDataPort = 0x62; // EC_DATA

// EISAID("PNP0C09") = 0x090CD041 (ACPI 6.5 §12.11).
constexpr u64 kPnp0c09EisaId = 0x090CD041ULL;
constexpr u8 kGasSpaceSystemIo = 1u;

// EC_SC status-register bits.
constexpr u8 kEcObf = 0x01; // output buffer full (EC → host data ready)
constexpr u8 kEcIbf = 0x02; // input buffer full (host → EC not yet drained)

// EC commands.
constexpr u8 kEcCmdRead = 0x80;  // RD_EC
constexpr u8 kEcCmdWrite = 0x81; // WR_EC
constexpr u8 kEcCmdQuery = 0x84; // CMD_QUERY — returns pending query byte

// Per-phase timeout. The EC is slow (tens of µs typical) but a wedged
// or absent controller must not hang the boot — cap each handshake.
constexpr u64 kEcTimeoutNs = 100ULL * 1000 * 1000; // 100 ms

constinit bool g_inited = false;
constinit bool g_present = false;
constinit u16 g_cmd_port = kDefaultEcCmdPort;
constinit u16 g_data_port = kDefaultEcDataPort;
constinit u8 g_ec_gpe_bit = 0;
constinit bool g_has_ec_gpe = false;
constinit char g_ec_dev_path[64] = {};
constinit EcQueryEventRouter g_ec_event_router{};

// Lock order: g_ec_router_lock -> g_ec_transaction_lock, never the
// reverse. Neither is held across AML evaluation of a `_Qxx` method.
//
// g_ec_transaction_lock serializes the EC_SC/EC_DATA handshake. Each
// RD_EC / WR_EC / CMD_QUERY is a multi-step exchange on one shared
// register pair, so two tasks interleaving steps (env-monitor draining a
// query while a battery or backlight method reads an EC field through the
// AML region handler) would hand the EC a command in the middle of
// another and read each other's data byte.
//
// g_ec_router_lock serializes the global `_Qxx` event router (queue, storm
// window, wake latch, handler table). Registered handlers run under it,
// so a handler must not call back into the AcpiEc* router functions.
//
// Both are task-context sleeping locks (AdaptiveMutex: a no-op before
// SchedInit, when the BSP is the only runnable context). Never taken from
// IRQ context or with preemption disabled.
#if defined(DUETOS_HOST_TEST)
std::mutex g_ec_transaction_lock;
std::mutex g_ec_router_lock;

class EcLockGuard
{
  public:
    explicit EcLockGuard(std::mutex& m) : m_lock(m) { m_lock.lock(); }
    ~EcLockGuard() { m_lock.unlock(); }
    EcLockGuard(const EcLockGuard&) = delete;
    EcLockGuard& operator=(const EcLockGuard&) = delete;

  private:
    std::mutex& m_lock;
};
#else
constinit sync::AdaptiveMutex g_ec_transaction_lock{};
constinit sync::AdaptiveMutex g_ec_router_lock{};

class EcLockGuard
{
  public:
    explicit EcLockGuard(sync::AdaptiveMutex& m) : m_lock(m) { sync::AdaptiveMutexLock(m_lock); }
    ~EcLockGuard() { sync::AdaptiveMutexUnlock(m_lock); }
    EcLockGuard(const EcLockGuard&) = delete;
    EcLockGuard& operator=(const EcLockGuard&) = delete;

  private:
    sync::AdaptiveMutex& m_lock;
};
#endif

#if defined(DUETOS_HOST_TEST)
using HostInbFn = u8 (*)(u16);
using HostOutbFn = void (*)(u16, u8);
using HostNowNsFn = u64 (*)();
constinit HostInbFn g_host_inb = nullptr;
constinit HostOutbFn g_host_outb = nullptr;
constinit HostNowNsFn g_host_now_ns = nullptr;
#endif

u8 EcInb(u16 port)
{
#if defined(DUETOS_HOST_TEST)
    return (g_host_inb != nullptr) ? g_host_inb(port) : 0xFFu;
#else
    return arch::Inb(port);
#endif
}

void EcOutb(u16 port, u8 val)
{
#if defined(DUETOS_HOST_TEST)
    if (g_host_outb != nullptr)
    {
        g_host_outb(port, val);
    }
#else
    arch::Outb(port, val);
#endif
}

u64 EcNowNs()
{
#if defined(DUETOS_HOST_TEST)
    return (g_host_now_ns != nullptr) ? g_host_now_ns() : 0ULL;
#else
    return time::MonotonicNs();
#endif
}

void CopyPath(char* dst, u32 cap, const char* src)
{
    if (dst == nullptr || cap == 0)
        return;
    u32 i = 0;
    if (src != nullptr)
    {
        while (src[i] != '\0' && i + 1 < cap)
        {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

bool AppendChildPath(char* out, u32 cap, const char* parent, const char* child)
{
    if (out == nullptr || cap < 2 || parent == nullptr || child == nullptr)
        return false;
    u32 w = 0;
    while (parent[w] != '\0')
    {
        if (w + 1 >= cap)
            return false;
        out[w] = parent[w];
        ++w;
    }
    if (w > 0 && out[w - 1] != '\\')
    {
        if (w + 1 >= cap)
            return false;
        out[w++] = '.';
    }
    u32 j = 0;
    while (child[j] != '\0')
    {
        if (w + 1 >= cap)
            return false;
        out[w++] = child[j++];
    }
    out[w] = '\0';
    return true;
}

bool StrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    while (*a != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

u8 EcStatus()
{
    return EcInb(g_cmd_port);
}

// Spin until (status & mask) == want, or the deadline elapses.
bool EcWait(u8 mask, u8 want)
{
    const u64 deadline = EcNowNs() + kEcTimeoutNs;
    while ((EcStatus() & mask) != want)
    {
        if (EcNowNs() >= deadline)
            return false;
        (void)EcInb(0x80); // ~1 µs IO-port delay
    }
    return true;
}

// EcReadByte / EcWriteByte / EcReadQueryByteImpl are one EC transaction
// each. Caller holds g_ec_transaction_lock.
bool EcReadByte(u8 addr, u8* out)
{
    if (!g_present)
        return false;
    if (!EcWait(kEcIbf, 0))
        return false;
    EcOutb(g_cmd_port, kEcCmdRead);
    if (!EcWait(kEcIbf, 0))
        return false;
    EcOutb(g_data_port, addr);
    if (!EcWait(kEcObf, kEcObf))
        return false;
    *out = EcInb(g_data_port);
    return true;
}

bool EcWriteByte(u8 addr, u8 val)
{
    if (!g_present)
        return false;
    if (!EcWait(kEcIbf, 0))
        return false;
    EcOutb(g_cmd_port, kEcCmdWrite);
    if (!EcWait(kEcIbf, 0))
        return false;
    EcOutb(g_data_port, addr);
    if (!EcWait(kEcIbf, 0))
        return false;
    EcOutb(g_data_port, val);
    if (!EcWait(kEcIbf, 0))
        return false;
    return true;
}

// Read the next pending EC query byte. Used by the SCI handler
// when the EC asserts SCI_EVT in EC_SC. The protocol:
//   1. Wait for IBF=0 (host write side drained).
//   2. Issue CMD_QUERY (0x84) to EC_SC.
//   3. Wait for OBF=1 (EC has placed the query byte in EC_DATA).
//   4. Read EC_DATA — the byte is the `_Qxx` index (e.g. 0x12 →
//      the firmware's `_Q12` AML method should run next).
// Byte 0 means "no event pending" — the EC ack'd CMD_QUERY but
// had nothing queued. This is the canonical drain-complete signal.
//
// Sources: ACPI 6.5 §12.3 (EC command set), Linux drivers/acpi/ec.c
// (acpi_ec_query_response), FreeBSD sys/dev/acpica/acpi_ec.c
// (EcGpeQueryHandler).
bool EcReadQueryByteImpl(u8* out)
{
    if (!g_present || out == nullptr)
        return false;
    if (!EcWait(kEcIbf, 0))
        return false;
    EcOutb(g_cmd_port, kEcCmdQuery);
    if (!EcWait(kEcObf, kEcObf))
        return false;
    *out = EcInb(g_data_port);
    return true;
}

// AML EmbeddedControl region handler. EC space is byte-addressed
// (0x00..0xFF); width_bits is split into byte transactions and
// assembled little-endian. An out-of-range or failed access fails
// the whole call (the interpreter then yields Ones on a read).
bool EcRegionHandler(void* /*ctx*/, bool write, u64 address, u32 width_bits, u64* value)
{
    if (!g_present || value == nullptr || !EcAddressInRange(address, width_bits))
        return false;
    const u32 nbytes = (width_bits - 1u) / 8u + 1u;
    // One hold for the whole field access so a multi-byte field is read
    // or written without another task's transaction in between.
    EcLockGuard guard(g_ec_transaction_lock);
    if (write)
    {
        for (u32 i = 0; i < nbytes; ++i)
            if (!EcWriteByte(u8(address + i), u8((*value >> (i * 8)) & 0xFF)))
                return false;
        return true;
    }
    u64 r = 0;
    for (u32 i = 0; i < nbytes; ++i)
    {
        u8 b = 0;
        if (!EcReadByte(u8(address + i), &b))
            return false;
        r |= u64(b) << (i * 8);
    }
    *value = r;
    return true;
}

bool NamespaceHasEcRegion()
{
    const u32 n = AmlRegionCount();
    for (u32 i = 0; i < n; ++i)
    {
        const AmlRegionInfo* r = AmlRegionAt(i);
        if (r != nullptr && r->space == AmlRegionSpace::EmbeddedControl)
            return true;
    }
    return false;
}

bool DiscoverFromEcdt()
{
    AcpiEcdtInfo ecdt{};
    if (!AcpiEcdtGet(&ecdt))
        return false;
    if (ecdt.control_space_id != kGasSpaceSystemIo || ecdt.data_space_id != kGasSpaceSystemIo)
        return false;
    if (ecdt.control_address == 0 || ecdt.control_address > 0xFFFFULL || ecdt.data_address == 0 ||
        ecdt.data_address > 0xFFFFULL)
        return false;
    g_cmd_port = static_cast<u16>(ecdt.control_address);
    g_data_port = static_cast<u16>(ecdt.data_address);
    g_ec_gpe_bit = ecdt.gpe_bit;
    g_has_ec_gpe = true;
    CopyPath(g_ec_dev_path, sizeof(g_ec_dev_path), ecdt.ec_id);
    return true;
}

// Scan AML devices for `_HID` == PNP0C09 (EISAID 0x090CD041 or "PNP0C09").
// If found, decode `_CRS` IO-port descriptors (port[0]=data, port[1]=cmd per
// ACPI 6.5 §12.11) and `_GPE`. Returns true if a PNP0C09 device was located.
bool DiscoverFromPnp0c09(bool* ports_from_crs)
{
    if (ports_from_crs != nullptr)
        *ports_from_crs = false;
    const u32 count = AmlNamespaceCount();
    for (u32 i = 0; i < count; ++i)
    {
        const AmlNamespaceEntry* e = AmlNamespaceEntryAt(i);
        if (e == nullptr || e->kind != AmlObjectKind::Device)
            continue;
        char hid_path[64];
        if (!AppendChildPath(hid_path, sizeof(hid_path), e->path, "_HID"))
            continue;
        AmlValue hid{};
        if (!AmlEvaluate(hid_path, nullptr, 0, &hid).has_value())
            continue;
        const bool is_ec = (hid.type == AmlType::Integer && hid.integer == kPnp0c09EisaId) ||
                           (hid.type == AmlType::String && StrEq(reinterpret_cast<const char*>(hid.bytes), "PNP0C09"));
        if (!is_ec)
            continue;

        CopyPath(g_ec_dev_path, sizeof(g_ec_dev_path), e->path);

        char gpe_path[64];
        if (AppendChildPath(gpe_path, sizeof(gpe_path), e->path, "_GPE"))
        {
            u64 gpe_val = 0;
            if (AmlEvaluateInteger(gpe_path, &gpe_val) && gpe_val <= 255ULL)
            {
                g_ec_gpe_bit = static_cast<u8>(gpe_val);
                g_has_ec_gpe = true;
            }
        }

        char crs_path[64];
        if (AppendChildPath(crs_path, sizeof(crs_path), e->path, "_CRS"))
        {
            AmlValue crs{};
            if (AmlEvaluate(crs_path, nullptr, 0, &crs).has_value() && crs.type == AmlType::Buffer && crs.len > 0)
            {
                u16 ports[4] = {};
                u32 port_count = 0;
                if (AmlParseCrsIoPorts(crs.bytes, crs.len, ports, 4u, &port_count) && port_count >= 2u)
                {
                    g_data_port = ports[0];
                    g_cmd_port = ports[1];
                    if (ports_from_crs != nullptr)
                        *ports_from_crs = true;
                }
            }
        }
        return true;
    }
    return false;
}

} // namespace

void AcpiEcInit()
{
    KLOG_TRACE_SCOPE("acpi/ec", "AcpiEcInit");
    if (g_inited)
        return;
    g_inited = true;

    const char* source = "absent";
    if (DiscoverFromEcdt())
    {
        g_present = true;
        source = "ecdt";
    }
    else
    {
        bool from_crs = false;
        const bool found_pnp = DiscoverFromPnp0c09(&from_crs);
        if (found_pnp && from_crs)
        {
            g_present = true;
            source = "pnp0c09-crs";
        }
        else if (found_pnp || NamespaceHasEcRegion())
        {
            g_cmd_port = kDefaultEcCmdPort;
            g_data_port = kDefaultEcDataPort;
            g_present = true;
            source = "fallback";
        }
    }

    if (g_present)
    {
        AmlRegisterRegionHandler(AmlRegionSpace::EmbeddedControl, &EcRegionHandler, nullptr);
        // Drain any stale OBF byte so the first real transaction
        // starts from a known state. Bounded; ignore the result.
        EcLockGuard guard(g_ec_transaction_lock);
        if ((EcStatus() & kEcObf) != 0)
            (void)EcInb(g_data_port);
        KLOG_INFO_2V("acpi/ec", "embedded controller present", "cmd", g_cmd_port, "data", g_data_port);
        arch::SerialWrite("[acpi/ec] EC present (source=");
        arch::SerialWrite(source);
        arch::SerialWrite(" cmd=");
        arch::SerialWriteHex(g_cmd_port);
        arch::SerialWrite(" data=");
        arch::SerialWriteHex(g_data_port);
        if (g_has_ec_gpe)
        {
            arch::SerialWrite(" gpe=");
            arch::SerialWriteHex(g_ec_gpe_bit);
        }
        arch::SerialWrite(")\n");
    }
    else
    {
        KLOG_INFO("acpi/ec", "no EmbeddedControl region declared — EC absent on this platform");
        arch::SerialWrite("[acpi/ec] no EmbeddedControl region — EC absent (e.g. QEMU); fields read Ones\n");
    }
}

bool AcpiEcPresent()
{
    return g_present;
}

u16 AcpiEcCmdPort()
{
    return g_cmd_port;
}

u16 AcpiEcDataPort()
{
    return g_data_port;
}

bool AcpiEcGpeBit(u8* out_bit)
{
    if (!g_has_ec_gpe || out_bit == nullptr)
        return false;
    *out_bit = g_ec_gpe_bit;
    return true;
}

bool AcpiEcRead(u8 addr, u8* value)
{
    if (value == nullptr)
        return false;
    EcLockGuard guard(g_ec_transaction_lock);
    return EcReadByte(addr, value);
}

bool AcpiEcWrite(u8 addr, u8 value)
{
    EcLockGuard guard(g_ec_transaction_lock);
    return EcWriteByte(addr, value);
}

bool AcpiEcReadQueryByte(u8* query)
{
    EcLockGuard guard(g_ec_transaction_lock);
    return EcReadQueryByteImpl(query);
}

bool AcpiEcDispatchPendingQuery()
{
    if (!g_present)
        return false;
    u8 q = 0;
    {
        // Released before the `_Qxx` evaluation below: that AML reads EC
        // fields through EcRegionHandler, which takes this lock itself.
        EcLockGuard guard(g_ec_transaction_lock);
        if (!EcReadQueryByteImpl(&q))
            return false;
    }
    if (q == 0)
    {
        // Nothing pending — the CMD_QUERY drain is complete. Caller
        // should stop looping.
        return false;
    }
    // Build `_Qxx` (two uppercase hex digits per ACPI §12.11).
    // Prefer `<ec_dev>._Qxx` when the EC device path was discovered
    // from ECDT or PNP0C09, then fall back to `\_GPE._Qxx`.
    static const char kHex[] = "0123456789ABCDEF";
    char qseg[5];
    qseg[0] = '_';
    qseg[1] = 'Q';
    qseg[2] = kHex[(q >> 4) & 0xF];
    qseg[3] = kHex[q & 0xF];
    qseg[4] = '\0';

    char target[72];
    const char* eval_path = nullptr;
    if (g_ec_dev_path[0] != '\0' && AppendChildPath(target, sizeof(target), g_ec_dev_path, qseg) &&
        AmlNamespaceFind(target) != nullptr)
    {
        eval_path = target;
    }
    else
    {
        char gpe_name[12]; // "\\_GPE._Qhh\0"
        gpe_name[0] = '\\';
        gpe_name[1] = '_';
        gpe_name[2] = 'G';
        gpe_name[3] = 'P';
        gpe_name[4] = 'E';
        gpe_name[5] = '.';
        gpe_name[6] = qseg[0];
        gpe_name[7] = qseg[1];
        gpe_name[8] = qseg[2];
        gpe_name[9] = qseg[3];
        gpe_name[10] = '\0';
        if (AmlNamespaceFind(gpe_name) != nullptr)
        {
            CopyPath(target, sizeof(target), gpe_name);
            eval_path = target;
        }
    }

    bool aml_evaluated = false;
    if (eval_path == nullptr)
    {
        // Firmware emitted a query whose method isn't in the
        // namespace. Not fatal — some firmwares emit spurious
        // events. Log once per distinct query so a real shape
        // surfaces. Caller still sees "we drained a byte" via
        // `q != 0`, and registered power-policy handlers still
        // receive the classified event subject to storm limits.
        KLOG_ONCE_WARN_V("acpi/ec", "EC query has no matching _Qxx method; routing policy only", q);
    }
    else
    {
        AmlValue result;
        if (!AmlEvaluate(eval_path, nullptr, 0, &result).has_value())
        {
            // AML evaluation faulted. Log + continue draining; the
            // EC has more events queued and we don't want to wedge
            // the SCI handler on one bad method.
            KLOG_WARN_V("acpi/ec", "AML evaluation of EC _Qxx method failed; continuing policy route", q);
        }
        else
        {
            aml_evaluated = true;
        }
    }

    EcLockGuard router_guard(g_ec_router_lock);
    const EcQueryEnqueueStatus enq = g_ec_event_router.Enqueue(q, EcNowNs(), aml_evaluated);
    if (enq == EcQueryEnqueueStatus::StormThrottled)
    {
        KLOG_ONCE_WARN_V("acpi/ec", "EC _Qxx event storm throttled", q);
    }
    else if (enq == EcQueryEnqueueStatus::Enqueued)
    {
        (void)g_ec_event_router.Drain(1u);
    }
    return true;
}

EcQueryEventRouter& AcpiEcEventRouter()
{
    return g_ec_event_router;
}

bool AcpiEcRegisterEventHandler(const char* name, EcQueryEventKind kind, bool match_all, EcQueryHandlerFn fn, void* ctx)
{
    EcLockGuard guard(g_ec_router_lock);
    return g_ec_event_router.RegisterHandler(name, kind, match_all, fn, ctx);
}

bool AcpiEcUnregisterEventHandler(const char* name)
{
    EcLockGuard guard(g_ec_router_lock);
    return g_ec_event_router.UnregisterHandler(name);
}

bool AcpiEcBindQueryCode(u8 query_code, EcQueryEventKind kind)
{
    EcLockGuard guard(g_ec_router_lock);
    return g_ec_event_router.BindQueryCode(query_code, kind);
}

void AcpiEcSetStormPolicy(const EcStormPolicy& policy)
{
    EcLockGuard guard(g_ec_router_lock);
    g_ec_event_router.SetStormPolicy(policy);
}

EcQueryEnqueueStatus AcpiEcInjectQueryEvent(u8 query_code, u64 timestamp_ns, bool aml_evaluated)
{
    EcLockGuard guard(g_ec_router_lock);
    return g_ec_event_router.Enqueue(query_code, timestamp_ns, aml_evaluated);
}

u32 AcpiEcDrainEventQueue(u32 max_events)
{
    EcLockGuard guard(g_ec_router_lock);
    return g_ec_event_router.Drain(max_events);
}

EcQueryRouterStats AcpiEcEventStats()
{
    EcLockGuard guard(g_ec_router_lock);
    return g_ec_event_router.Stats();
}

bool AcpiEcConsumePendingWakeEvent(EcQueryEvent* out)
{
    EcLockGuard guard(g_ec_router_lock);
    return g_ec_event_router.ConsumePendingWakeEvent(out);
}

bool AcpiEcPeekLastWakeEvent(EcQueryEvent* out)
{
    EcLockGuard guard(g_ec_router_lock);
    return g_ec_event_router.PeekLastWakeEvent(out);
}

void AcpiEcClearPendingWakeEvent()
{
    EcLockGuard guard(g_ec_router_lock);
    g_ec_event_router.ClearPendingWakeEvent();
}

#if defined(DUETOS_HOST_TEST)
void AcpiEcResetForHostTest()
{
    g_inited = false;
    g_present = false;
    g_cmd_port = kDefaultEcCmdPort;
    g_data_port = kDefaultEcDataPort;
    g_ec_gpe_bit = 0u;
    g_has_ec_gpe = false;
    g_ec_dev_path[0] = '\0';
    g_host_inb = nullptr;
    g_host_outb = nullptr;
    g_host_now_ns = nullptr;
    g_ec_event_router.Reset();
}

void AcpiEcSetHostHooksForHostTest(u8 (*inb_fn)(u16 port), void (*outb_fn)(u16 port, u8 val), u64 (*now_ns_fn)())
{
    g_host_inb = inb_fn;
    g_host_outb = outb_fn;
    g_host_now_ns = now_ns_fn;
}
#endif

void AcpiEcSelfTest()
{
    AcpiEcInit();
    const bool present_first = g_present;
    AcpiEcInit(); // idempotent — must not change state
    if (g_present != present_first)
        core::Panic("acpi/ec", "selftest: AcpiEcInit not idempotent");

    if (!g_present)
    {
        // Absent-EC contract: reads fail cleanly, no hang/fault.
        u8 b = 0xAB;
        if (AcpiEcRead(0x00, &b))
            core::Panic("acpi/ec", "selftest: read succeeded with no EC present");
        if (b != 0xAB)
            core::Panic("acpi/ec", "selftest: failed read clobbered the caller's buffer");
        // Same contract for the new query-byte read + dispatch:
        // absent EC must fail cleanly with no IO-port poll.
        u8 q = 0xCD;
        if (AcpiEcReadQueryByte(&q))
            core::Panic("acpi/ec", "selftest: query-read succeeded with no EC present");
        if (q != 0xCD)
            core::Panic("acpi/ec", "selftest: failed query-read clobbered caller's buffer");
        if (AcpiEcDispatchPendingQuery())
            core::Panic("acpi/ec", "selftest: dispatch returned true with no EC present");
        // Null-buffer guard on the query reader.
        if (AcpiEcReadQueryByte(nullptr))
            core::Panic("acpi/ec", "selftest: query-read accepted null buffer");
    }

    // Exercise `_CRS` IO-port resource parser (I/O + FixedIO + EndTag + truncation).
    {
        static const u8 kCrsPorts[] = {
            0x47, 0x01, 0x62, 0x00, 0x62, 0x00, 0x01, 0x01, // IO 0x62
            0x4B, 0x66, 0x00, 0x01,                         // FixedIO 0x66
            0x79, 0x00,                                     // EndTag
        };
        u16 ports[4] = {};
        u32 count = 0;
        if (!AmlParseCrsIoPorts(kCrsPorts, sizeof(kCrsPorts), ports, 4, &count) || count != 2 || ports[0] != 0x62 ||
            ports[1] != 0x66)
            core::Panic("acpi/ec", "selftest: _CRS IO-port decode failed");
        static const u8 kTrunc[] = {0x47, 0x01, 0x62};
        if (AmlParseCrsIoPorts(kTrunc, sizeof(kTrunc), ports, 4, &count))
            core::Panic("acpi/ec", "selftest: truncated _CRS accepted");
    }

    // Exercise EC _Qxx event classification, storm throttling, and re-entrancy guard.
    {
        EcQueryEventRouter r{};
        EcStormPolicy pol{};
        pol.max_events_per_window = 2u;
        pol.window_ns = 1000ULL;
        pol.cooldown_ns = 5000ULL;
        pol.max_dispatch_per_drain = 4u;
        r.SetStormPolicy(pol);
        if (r.Classify(0x11u) != EcQueryEventKind::BrightnessUp ||
            r.Classify(0x40u) != EcQueryEventKind::LidStateChange || r.Classify(0x50u) != EcQueryEventKind::ThermalTrip)
        {
            core::Panic("acpi/ec", "selftest: default _Qxx classification mismatch");
        }
        if (r.Enqueue(0x20u, 100ULL) != EcQueryEnqueueStatus::Enqueued ||
            r.Enqueue(0x30u, 200ULL) != EcQueryEnqueueStatus::Enqueued ||
            r.Enqueue(0x40u, 300ULL) != EcQueryEnqueueStatus::StormThrottled)
        {
            core::Panic("acpi/ec", "selftest: _Qxx storm throttling failed");
        }
        if (r.Drain(4u) != 2u || r.Stats().storm_dropped != 1ULL)
        {
            core::Panic("acpi/ec", "selftest: _Qxx drain/stats mismatch");
        }
    }

    arch::SerialWrite("[acpi/ec] selftest PASS (ec=");
    arch::SerialWrite(g_present ? "present" : "absent");
    arch::SerialWrite(")\n");
    KLOG_INFO_V("acpi/ec", "selftest PASS — ec present?", g_present ? 1 : 0);
}

} // namespace duetos::acpi
