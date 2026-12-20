#include "acpi/acpi_sci.h"

#include "acpi/acpi.h"
#include "acpi/aml.h"
#include "acpi/ec.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::acpi
{

namespace
{

// PM1 status/enable bit 8 — power or sleep button. ACPI §4.8.3.1.
constexpr u16 kPwrBtnBit = 1U << 8;
// PM1 status/enable bit 10 -- RTC alarm (RTC_STS / RTC_EN). ACPI §4.8.3.1.
constexpr u16 kRtcBit = 1U << 10;
// PM1 control bit 0 — SCI_EN: 1 ⇒ OS owns ACPI, SCI routed to the
// OS instead of an SMI. ACPI §4.8.3.2.1.
constexpr u16 kSciEnBit = 1U << 0;

sync::SpinLock g_sci_lock;
SciPending g_pending{};
sched::WaitQueue* g_wake = nullptr;
constinit bool g_active = false;

// Cached register ports (latched in AcpiSciInit so the IRQ handler
// does no FADT accessor calls — just port I/O).
constinit u16 g_pm1a_sts = 0;
constinit u16 g_pm1b_sts = 0;
constinit u16 g_pm1a_en = 0;
constinit u16 g_pm1b_en = 0;

// S0ix wake capture (AcpiSciBeginWakeCapture). The flags are read in IRQ
// context and written in process context: atomic relaxed accesses. The latch
// is guarded by g_sci_lock like g_pending.
constinit bool g_wake_capture_pwrbtn = false;
constinit bool g_capture_rtc = false;
SciWakeEvents g_wake_events{};
constinit u16 g_gpe0_base = 0;
constinit u8 g_gpe0_half = 0; // status bytes (== enable bytes)
constinit u16 g_gpe1_base = 0;
constinit u8 g_gpe1_half = 0;
constinit u32 g_gpe0_armed_mask = 0;
constinit u32 g_gpe1_armed_mask = 0;
// Armed bits whose AML handler is `\_GPE._Lxx` (level-triggered). Every
// other armed bit (an `_Exx` method or the EC GPE) is edge-triggered.
// AcpiSciReenableGpes clears status only for these.
constinit u32 g_gpe0_level_mask = 0;
constinit u32 g_gpe1_level_mask = 0;

// Port I/O adapter for AcpiSciGpeBlockReenable.
struct ArchPortIo
{
    u8 Inb(u16 port) { return arch::Inb(port); }
    void Outb(u16 port, u8 value) { arch::Outb(port, value); }
};

// IRQ context. No AML, no allocation, no blocking. Read + write-1-
// clear PM1 / GPE status, latch what fired, wake the worker.
void SciHandler()
{
    if (!g_active)
    {
        return;
    }

    bool pwrbtn = false;
    bool rtc = false;
    u32 gpe0 = 0;
    u32 gpe1 = 0;
    const bool capture_rtc = __atomic_load_n(&g_capture_rtc, __ATOMIC_RELAXED);

    const u16 a = arch::Inw(g_pm1a_sts);
    if ((a & kPwrBtnBit) != 0)
    {
        pwrbtn = true;
        arch::Outw(g_pm1a_sts, kPwrBtnBit); // write-1-clear
    }
    if (capture_rtc && (a & kRtcBit) != 0)
    {
        rtc = true;
        arch::Outw(g_pm1a_sts, kRtcBit);
    }
    if (g_pm1b_sts != 0)
    {
        const u16 b = arch::Inw(g_pm1b_sts);
        if ((b & kPwrBtnBit) != 0)
        {
            pwrbtn = true;
            arch::Outw(g_pm1b_sts, kPwrBtnBit);
        }
        if (capture_rtc && (b & kRtcBit) != 0)
        {
            rtc = true;
            arch::Outw(g_pm1b_sts, kRtcBit);
        }
    }

    // GPE status: ack every set bit so the level-triggered SCI
    // de-asserts, and mask its enable bit until the `env-monitor`
    // process-context worker drains EC `_Qxx` / `_Lxx` / `_Exx` and
    // calls `AcpiSciReenableGpes` (only for selectively-armed bits).
    for (u8 i = 0; i < g_gpe0_half && i < 4u; ++i)
    {
        const u16 sp = static_cast<u16>(g_gpe0_base + i);
        const u8 s = arch::Inb(sp);
        if (s != 0)
        {
            gpe0 |= static_cast<u32>(s) << (8u * i);
            arch::Outb(sp, s); // write-1-clear status
            const u16 ep = static_cast<u16>(g_gpe0_base + g_gpe0_half + i);
            arch::Outb(ep, static_cast<u8>(arch::Inb(ep) & ~s)); // mask until worker drains
        }
    }
    for (u8 i = 0; i < g_gpe1_half && i < 4u; ++i)
    {
        const u16 sp = static_cast<u16>(g_gpe1_base + i);
        const u8 s = arch::Inb(sp);
        if (s != 0)
        {
            gpe1 |= static_cast<u32>(s) << (8u * i);
            arch::Outb(sp, s);
            const u16 ep = static_cast<u16>(g_gpe1_base + g_gpe1_half + i);
            arch::Outb(ep, static_cast<u8>(arch::Inb(ep) & ~s));
        }
    }

    bool press_is_wake = false;
    {
        sync::SpinLockGuard g(g_sci_lock);
        // Read under the lock so an AcpiSciEndWakeCapture that drained the
        // latch cannot be followed by a press routed as a (lost) wake event.
        const bool capture_pwrbtn = __atomic_load_n(&g_wake_capture_pwrbtn, __ATOMIC_RELAXED);
        press_is_wake = pwrbtn && capture_pwrbtn;
        AcpiSciRouteFixedEvents(capture_pwrbtn, pwrbtn, rtc, &g_pending, &g_wake_events);
        g_pending.gpe0_status |= gpe0;
        g_pending.gpe1_status |= gpe1;
    }
    if (pwrbtn)
    {
        // Structural sentinel (IRQ-safe raw serial). A press that ends an S0ix
        // idle or S3 sleep is a wake cause, not a shutdown request, so it gets
        // its own line; only the other presses lead to shutdown, and
        // boot-log-analyze / the power-button smoke gate on "latched".
        arch::SerialWrite(press_is_wake ? "[env/sci] PWRBTN_STS wake\n" : "[env/sci] PWRBTN_STS latched\n");
    }
    if (g_wake != nullptr)
    {
        sched::WaitQueueWakeOne(g_wake);
    }
}

} // namespace

void AcpiSciInit(sched::WaitQueue* wake)
{
    if (g_active)
    {
        return;
    }

    const u32 pm1a_evt = Pm1aEventPort();
    const u8 evt_len = Pm1EventLen();
    if (pm1a_evt == 0 || evt_len < 2)
    {
        KLOG_WARN("acpi/sci", "no PM1 event block in FADT — SCI not serviced");
        return;
    }

    g_wake = wake;
    const u16 half = static_cast<u16>(evt_len / 2);
    g_pm1a_sts = static_cast<u16>(pm1a_evt);
    const u16 pm1a_en = static_cast<u16>(pm1a_evt + half);
    g_pm1a_en = pm1a_en;
    const u32 pm1b_evt = Pm1bEventPort();
    u16 pm1b_en = 0;
    if (pm1b_evt != 0)
    {
        g_pm1b_sts = static_cast<u16>(pm1b_evt);
        pm1b_en = static_cast<u16>(pm1b_evt + half);
        g_pm1b_en = pm1b_en;
    }

    const u32 gpe0 = Gpe0Block();
    if (gpe0 != 0 && Gpe0BlockLen() >= 2)
    {
        g_gpe0_base = static_cast<u16>(gpe0);
        g_gpe0_half = static_cast<u8>(Gpe0BlockLen() / 2);
    }
    const u32 gpe1 = Gpe1Block();
    if (gpe1 != 0 && Gpe1BlockLen() >= 2)
    {
        g_gpe1_base = static_cast<u16>(gpe1);
        g_gpe1_half = static_cast<u8>(Gpe1BlockLen() / 2);
    }

    // Hand ACPI ownership from firmware SMM to the OS if it isn't
    // already (QEMU/SeaBIOS sets SCI_EN for us, so this is a no-op
    // there). Bounded poll — never hang the boot if firmware is
    // uncooperative; PWRBTN arming below is still attempted.
    const u32 pm1a_cnt = Pm1aControlPort();
    const u32 smi = AcpiSmiCommandPort();
    const u8 enval = AcpiEnableValue();
    if (pm1a_cnt != 0 && smi != 0 && enval != 0 && (arch::Inw(static_cast<u16>(pm1a_cnt)) & kSciEnBit) == 0)
    {
        arch::Outb(static_cast<u16>(smi), enval);
        bool on = false;
        for (u32 spin = 0; spin < 2000000u; ++spin)
        {
            if ((arch::Inw(static_cast<u16>(pm1a_cnt)) & kSciEnBit) != 0)
            {
                on = true;
                break;
            }
            asm volatile("pause");
        }
        if (!on)
        {
            KLOG_WARN("acpi/sci", "ACPI_ENABLE handshake did not set SCI_EN — continuing");
        }
    }

    // Clear any stale PWRBTN_STS, then arm PWRBTN_EN.
    arch::Outw(g_pm1a_sts, kPwrBtnBit);
    arch::Outw(pm1a_en, static_cast<u16>(arch::Inw(pm1a_en) | kPwrBtnBit));
    if (g_pm1b_sts != 0)
    {
        arch::Outw(g_pm1b_sts, kPwrBtnBit);
        arch::Outw(pm1b_en, static_cast<u16>(arch::Inw(pm1b_en) | kPwrBtnBit));
    }

    // Selectively arm GPE0/GPE1 enable bits ONLY for known `\_GPE._Lxx` /
    // `\_GPE._Exx` AML methods and the EC `_GPE` index. Unknown GPEs stay
    // masked so an unhandled level-triggered source can never storm.
    GpeEnableMasks gpe_masks{};
    GpeEnableMasks level_masks{};
    const u8 gpe1_base_idx = Gpe1Base();
    const u32 ns_count = AmlNamespaceCount();
    for (u32 i = 0; i < ns_count; ++i)
    {
        const AmlNamespaceEntry* entry = AmlNamespaceEntryAt(i);
        if (entry == nullptr || entry->kind != AmlObjectKind::Method)
            continue;
        u8 gpe_bit = 0;
        bool is_level = false;
        if (AcpiSciParseGpeMethodPath(entry->path, &gpe_bit, &is_level))
        {
            (void)AcpiSciAddGpeBit(&gpe_masks, gpe_bit, g_gpe0_half, g_gpe1_half, gpe1_base_idx);
            if (is_level)
            {
                (void)AcpiSciAddGpeBit(&level_masks, gpe_bit, g_gpe0_half, g_gpe1_half, gpe1_base_idx);
            }
        }
    }
    u8 ec_gpe = 0;
    if (AcpiEcGpeBit(&ec_gpe))
    {
        (void)AcpiSciAddGpeBit(&gpe_masks, ec_gpe, g_gpe0_half, g_gpe1_half, gpe1_base_idx);
    }
    g_gpe0_armed_mask = gpe_masks.gpe0_mask;
    g_gpe1_armed_mask = gpe_masks.gpe1_mask;
    g_gpe0_level_mask = level_masks.gpe0_mask;
    g_gpe1_level_mask = level_masks.gpe1_mask;

    // Clear stale GPE status and program exact selective enable masks.
    for (u8 i = 0; i < g_gpe0_half; ++i)
    {
        arch::Outb(static_cast<u16>(g_gpe0_base + i), 0xFFu);
        const u8 en = (i < 4u) ? static_cast<u8>((g_gpe0_armed_mask >> (8u * i)) & 0xFFu) : 0u;
        arch::Outb(static_cast<u16>(g_gpe0_base + g_gpe0_half + i), en);
    }
    for (u8 i = 0; i < g_gpe1_half; ++i)
    {
        arch::Outb(static_cast<u16>(g_gpe1_base + i), 0xFFu);
        const u8 en = (i < 4u) ? static_cast<u8>((g_gpe1_armed_mask >> (8u * i)) & 0xFFu) : 0u;
        arch::Outb(static_cast<u16>(g_gpe1_base + g_gpe1_half + i), en);
    }
    if (g_gpe0_armed_mask != 0 || g_gpe1_armed_mask != 0)
    {
        KLOG_INFO_2V("acpi/sci", "selectively armed GPE masks", "gpe0", g_gpe0_armed_mask, "gpe1", g_gpe1_armed_mask);
    }

    // Route the SCI line through the IOAPIC and install the handler.
    // SCI_INT is reported as an ISA-style IRQ, and IsaIrqToGsi applies
    // any MADT override (the SCI is normally level/active-low and the
    // firmware ships an override for it). A legacy IRQ 0..15 keeps the
    // 0x20+irq convention of timer/keyboard: that band (32..47) sits
    // below the dynamic vector pool. Any higher SCI_INT would land
    // 0x20+irq inside the MSI/MSI-X pool (or the IPI band) and collide
    // with a live owner, so it takes a vector from the pool instead.
    const u16 sci_irq = SciVector();
    if (sci_irq > 0xFFu)
    {
        KLOG_WARN("acpi/sci", "SCI_INT out of range; SCI not serviced");
        return;
    }
    // IOAPIC redirection entries carry an 8-bit physical destination;
    // LapicCurrentId() is x2APIC-correct, and an ID that does not fit
    // would silently route the SCI to APIC 0, so refuse it before
    // taking a pool vector that would then leak.
    const u32 bsp_apic_id = arch::LapicCurrentId();
    if (bsp_apic_id > 0xFFu)
    {
        KLOG_WARN_V("acpi/sci", "BSP APIC ID does not fit an IOAPIC destination; SCI not serviced", bsp_apic_id);
        return;
    }
    const u8 bsp_id = static_cast<u8>(bsp_apic_id);
    constexpr u16 kIsaIrqCount = 16;
    const u8 vector = (sci_irq < kIsaIrqCount) ? static_cast<u8>(0x20 + sci_irq) : arch::IrqAllocVector();
    if (vector == 0)
    {
        KLOG_ERROR_V("acpi/sci", "no free IRQ vector for SCI_INT; SCI not serviced", sci_irq);
        return;
    }
    const u32 gsi = IsaIrqToGsi(static_cast<u8>(sci_irq));

    g_active = true; // before routing — the line may already be asserted
    arch::IrqInstall(vector, &SciHandler);
    arch::IoApicRoute(gsi, vector, bsp_id, static_cast<u8>(sci_irq));

    // One-time structural boot milestone — raw serial like the
    // sibling `[acpi] sci_int=` line, so it survives klog level
    // demotion in release and boot-log-analyze / the power-button
    // smoke can gate on "the SCI is live".
    arch::SerialWrite("[acpi/sci] armed\n");
    KLOG_DEBUG_V("acpi/sci", "SCI isa_irq", sci_irq);
    KLOG_DEBUG_V("acpi/sci", "SCI vector", vector);
}

bool AcpiSciActive()
{
    return g_active;
}

SciPending AcpiSciTakePending()
{
    sync::SpinLockGuard g(g_sci_lock);
    const SciPending out = g_pending;
    g_pending = SciPending{};
    return out;
}

void AcpiSciBeginWakeCapture(bool capture_pwrbtn, bool arm_rtc)
{
    if (!g_active)
        return;
    {
        // Capture flags first: the SCI handler only write-1-clears RTC_STS
        // while g_capture_rtc is set, so RTC_EN must never be on without it
        // (a level-triggered SCI nobody acks would livelock the CPU).
        sync::SpinLockGuard g(g_sci_lock);
        g_wake_events = SciWakeEvents{};
        __atomic_store_n(&g_capture_rtc, arm_rtc, __ATOMIC_RELAXED);
        __atomic_store_n(&g_wake_capture_pwrbtn, capture_pwrbtn, __ATOMIC_RELAXED);
    }
    if (arm_rtc)
    {
        // Drop a stale RTC_STS (real chipsets latch it in S0) before RTC_EN
        // lets the alarm raise the SCI.
        arch::Outw(g_pm1a_sts, kRtcBit);
        arch::Outw(g_pm1a_en, static_cast<u16>(arch::Inw(g_pm1a_en) | kRtcBit));
        if (g_pm1b_sts != 0)
        {
            arch::Outw(g_pm1b_sts, kRtcBit);
            arch::Outw(g_pm1b_en, static_cast<u16>(arch::Inw(g_pm1b_en) | kRtcBit));
        }
    }
}

SciWakeEvents AcpiSciTakeWakeEvents()
{
    sync::SpinLockGuard g(g_sci_lock);
    const SciWakeEvents out = g_wake_events;
    g_wake_events = SciWakeEvents{};
    return out;
}

SciWakeEvents AcpiSciEndWakeCapture()
{
    if (!g_active)
        return SciWakeEvents{};
    // A press whose SCI has not been serviced yet (an S3 wake press is latched
    // while interrupts are still off) is still in PM1 STS: take it as a wake
    // cause and ack it here, so it can never surface later as a shutdown
    // request (ACPICA clears PWRBTN_STS on wake for the same reason).
    bool sts_press = false;
    if (__atomic_load_n(&g_wake_capture_pwrbtn, __ATOMIC_RELAXED))
    {
        if ((arch::Inw(g_pm1a_sts) & kPwrBtnBit) != 0)
        {
            sts_press = true;
            arch::Outw(g_pm1a_sts, kPwrBtnBit);
        }
        if (g_pm1b_sts != 0 && (arch::Inw(g_pm1b_sts) & kPwrBtnBit) != 0)
        {
            sts_press = true;
            arch::Outw(g_pm1b_sts, kPwrBtnBit);
        }
    }
    const bool had_rtc = __atomic_load_n(&g_capture_rtc, __ATOMIC_RELAXED);
    if (had_rtc)
    {
        // RTC_EN off and RTC_STS acked while g_capture_rtc is still set, so
        // the handler keeps de-asserting the SCI until the source is gone.
        arch::Outw(g_pm1a_en, static_cast<u16>(arch::Inw(g_pm1a_en) & ~kRtcBit));
        arch::Outw(g_pm1a_sts, kRtcBit);
        if (g_pm1b_sts != 0)
        {
            arch::Outw(g_pm1b_en, static_cast<u16>(arch::Inw(g_pm1b_en) & ~kRtcBit));
            arch::Outw(g_pm1b_sts, kRtcBit);
        }
    }
    SciWakeEvents out{};
    {
        // Capture off: a press after this point is a shutdown request.
        sync::SpinLockGuard g(g_sci_lock);
        __atomic_store_n(&g_wake_capture_pwrbtn, false, __ATOMIC_RELAXED);
        __atomic_store_n(&g_capture_rtc, false, __ATOMIC_RELAXED);
        out = g_wake_events;
        g_wake_events = SciWakeEvents{};
    }
    if (sts_press)
        out.power_button = true;
    return out;
}

void AcpiSciReenableGpes(u32 gpe0_bits, u32 gpe1_bits)
{
    if (!g_active)
        return;
    const u32 re0 = gpe0_bits & g_gpe0_armed_mask;
    const u32 re1 = gpe1_bits & g_gpe1_armed_mask;
    if (re0 == 0 && re1 == 0)
        return;
    // Edge bits keep any status latched while they were masked (a new
    // event); level bits are cleared now that their handler has run.
    sync::SpinLockGuard g(g_sci_lock);
    ArchPortIo io;
    AcpiSciGpeBlockReenable(io, g_gpe0_base, g_gpe0_half, re0, g_gpe0_level_mask);
    AcpiSciGpeBlockReenable(io, g_gpe1_base, g_gpe1_half, re1, g_gpe1_level_mask);
}

void AcpiSciSelfTest()
{
    // Decode predicate on a synthetic PM1 status word — no port
    // I/O, so this never arms or fires a real button / shutdown.
    KASSERT((static_cast<u16>(kPwrBtnBit) & kPwrBtnBit) != 0, "acpi/sci", "pwrbtn bit self-check");
    const u16 fake_idle = 0x0001; // TMR_STS only — not the button
    const u16 fake_btn = kPwrBtnBit | 0x0001;
    KASSERT((fake_idle & kPwrBtnBit) == 0, "acpi/sci", "decode false-positive");
    KASSERT((fake_btn & kPwrBtnBit) != 0, "acpi/sci", "decode false-negative");

    // Latch round-trip: seed, take, must read back then clear.
    {
        sync::SpinLockGuard g(g_sci_lock);
        g_pending.power_button = true;
        g_pending.gpe0_status = 0xAB;
    }
    const SciPending p = AcpiSciTakePending();
    KASSERT(p.power_button && p.gpe0_status == 0xAB, "acpi/sci", "take-pending did not read latched state");
    const SciPending q = AcpiSciTakePending();
    KASSERT(!q.power_button && q.gpe0_status == 0, "acpi/sci", "take-pending did not clear latch");

    // Selective GPE path parser and mask builder checks.
    u8 gpe_bit = 0;
    bool is_level = false;
    KASSERT(AcpiSciParseGpeMethodPath("\\_GPE._L17", &gpe_bit, &is_level) && gpe_bit == 0x17u && is_level, "acpi/sci",
            "GPE _L17 parse failed");
    KASSERT(AcpiSciParseGpeMethodPath("\\_GPE._E03", &gpe_bit, &is_level) && gpe_bit == 0x03u && !is_level, "acpi/sci",
            "GPE _E03 parse failed");
    KASSERT(!AcpiSciParseGpeMethodPath("\\_GPE._Q17", &gpe_bit, &is_level), "acpi/sci", "non-GPE _Qxx accepted");
    GpeEnableMasks m{};
    KASSERT(AcpiSciAddGpeBit(&m, 0x17u, 4u, 2u, 32u) && m.gpe0_mask == (1u << 0x17u) && m.gpe1_mask == 0u, "acpi/sci",
            "GPE0 selective mask wrong");
    KASSERT(AcpiSciAddGpeBit(&m, 34u, 4u, 2u, 32u) && m.gpe1_mask == (1u << 2u), "acpi/sci",
            "GPE1 selective mask wrong");
    KASSERT(!AcpiSciAddGpeBit(&m, 50u, 4u, 2u, 32u), "acpi/sci", "OOB GPE bit accepted");

    // GPE re-arm on a fake 1-byte block (status at 0x100, enable at
    // 0x101). Bit 0 is edge, bit 1 is level; both latched status while
    // masked. The edge status must survive (it is a new event), the
    // level status must be cleared, and both enable bits must be set.
    {
        struct FakeGpeBlock
        {
            u8 status = 0x03u;
            u8 enable = 0x00u;
            u8 Inb(u16 port) { return (port == 0x100u) ? status : enable; }
            void Outb(u16 port, u8 value)
            {
                if (port == 0x100u)
                    status = static_cast<u8>(status & ~value); // write-1-clear
                else
                    enable = value;
            }
        } blk;
        AcpiSciGpeBlockReenable(blk, 0x100u, 1u, /*reenable=*/0x03u, /*level=*/0x02u);
        KASSERT(blk.status == 0x01u && blk.enable == 0x03u, "acpi/sci", "GPE re-arm dropped an edge or kept a level");
    }

    // Wake routing: a power button during a capture is a wake cause, not a
    // shutdown request; outside a capture it stays a shutdown request; RTC_STS
    // is always a wake cause.
    {
        SciPending pend{};
        SciWakeEvents wake{};
        AcpiSciRouteFixedEvents(/*capture_pwrbtn=*/true, /*pwrbtn=*/true, /*rtc=*/false, &pend, &wake);
        KASSERT(!pend.power_button && wake.power_button && !wake.rtc, "acpi/sci",
                "captured pwrbtn reached the shutdown latch");
        pend = SciPending{};
        wake = SciWakeEvents{};
        AcpiSciRouteFixedEvents(/*capture_pwrbtn=*/false, /*pwrbtn=*/true, /*rtc=*/true, &pend, &wake);
        KASSERT(pend.power_button && !wake.power_button && wake.rtc, "acpi/sci",
                "uncaptured pwrbtn lost its shutdown path");
    }

    arch::SerialWrite("[acpi/sci-selftest] PASS (pm1 decode, latch, gpe parse, gpe re-arm, wake routing)\n");
}

} // namespace duetos::acpi
