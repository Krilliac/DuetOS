// The i6300ESB and ICH9 TCO register sequences, against a fake chipset that
// counts down the way QEMU's hw/watchdog/wdt_i6300esb.c and hw/acpi/ich9_tco.c
// do: two stages, reset at the end of the second.
//
//   - a machine that stops petting resets, no sooner than 60 s, within 70 s
//   - one that pets every 5 s never resets
//   - off means off; a debugger stop or a panic holds the timer
//   - nothing outside the watchdog's own registers is written
//   - the TCO is taken only from the LPC bridge at 00:1f.0 (FindHardware,
//     compiled from watchdog.cpp with a fake PCI table)
//   - a panic or a debugger stop after ANY register access of arming, petting,
//     sleeping, waking and switching off never ends in a reset (the state
//     functions of watchdog.cpp, compiled from there)
//   - a panic that finished its dump lets the timer run once, so the machine
//     is reset, unless a debugger was asked for; only the CPU that owns the
//     panic says that it is finished
//   - reloads do not depend on how fast scheduler ticks come, and stop when
//     khungtask stops reporting

#include "host_test_helper.h"

#include <cstdio>
#include <initializer_list>

#include "diag/kstat.h"
#include "drivers/pci/pci.h"
#include "drivers/watchdog/chipset_watchdog.h"
#include "power/suspend.h"
#include "sync/spinlock.h"

#define KLOG_WARN(subsys, msg) ((void)0)

namespace duetos::arch
{
void SerialWrite(const char*) {}
bool g_owns_panic = true;
bool PanicOwnedByThisCpu()
{
    return g_owns_panic;
}
} // namespace duetos::arch

namespace duetos::power
{
bool g_register_ok = true;
duetos::u32 g_register_calls = 0;
void (*g_on_register)() = nullptr;
bool PowerSuspendRegister(const char*, SuspendVerdict (*)(), void (*)())
{
    ++g_register_calls;
    if (g_on_register != nullptr)
        g_on_register();
    return g_register_ok;
}
} // namespace duetos::power

namespace duetos::arch
{
duetos::u64 g_ticks = 0;
u64 TimerTicks()
{
    return g_ticks;
}
} // namespace duetos::arch

namespace duetos::time
{
u64 MonotonicNs(); // the fake chipset's clock, below
}

namespace duetos::sync
{
bool g_reload_lock_held = false;
duetos::u32 g_lock_waits = 0; // a wait for a lock that is held: on one CPU that is for ever
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_lock_waits += g_reload_lock_held ? 1u : 0u;
    g_reload_lock_held = true;
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_reload_lock_held = false;
}
core::Result<IrqFlags> SpinLockTryAcquire(SpinLock&)
{
    if (g_reload_lock_held)
        return core::Err{core::ErrorCode::Busy};
    g_reload_lock_held = true;
    return IrqFlags{};
}
} // namespace duetos::sync

namespace duetos::diag
{
bool g_panic_wait = false;
KstatReader g_gap_reader = nullptr;
bool PanicWaitArmed()
{
    return g_panic_wait;
}
bool KstatRegister(const char*, const char*, KstatKind, KstatReader reader, void*)
{
    g_gap_reader = reader;
    return true;
}
} // namespace duetos::diag

namespace
{
duetos::drivers::pci::Device g_pci[4];
duetos::u64 g_pci_count = 0;
} // namespace

namespace duetos::drivers::pci
{
u64 PciDeviceCount()
{
    return g_pci_count;
}
bool PciDeviceSnapshot(u64 index, Device* out)
{
    if (index >= g_pci_count)
        return false;
    *out = g_pci[index];
    return true;
}
} // namespace duetos::drivers::pci

namespace duetos::drivers::watchdog
{
namespace
{
struct
{
    pci::DeviceAddress addr;
    WatchdogKind kind;
} g_hw{};
u32 g_mapped = 0; // devices whose registers were believed

bool MapEsb(const pci::Device&)
{
    ++g_mapped;
    return true;
}
bool MapTco(const pci::Device&)
{
    ++g_mapped;
    return true;
}
#include "cw_find_hardware.inc"

#include "cw_state_enum.inc"
u32 g_state = kOff;
bool g_resume_arms = false;
duetos::sync::SpinLock g_reload_lock = {};
u64 g_alive_tick = 0;
u64 g_last_reload_tick = 0;
u64 g_last_reload_ns = 0;
u64 g_max_gap_ns = 0;
extern const WatchdogIo kIo;
#include "cw_reload_note.inc"
#include "cw_read_gap.inc"
} // namespace

bool WatchdogRequested()
{
    return true;
}
void WatchdogDisarm();

namespace
{
#include "cw_arm.inc"
#include "cw_suspend_prepare.inc"
#include "cw_suspend_resume.inc"
} // namespace
#include "cw_disarm.inc"
#include "cw_init.inc"
#include "cw_pause.inc"
#include "cw_pet.inc"
#include "cw_panic_done.inc"
#include "cw_resets_after.inc"
#include "cw_tick.inc"
} // namespace duetos::drivers::watchdog

using namespace duetos_host_test;

using namespace duetos::drivers::watchdog;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

struct FakeChipset
{
    WatchdogKind kind;
    u64 now_ms;
    u32 resets;
    u32 stray_writes;
    // i6300ESB
    u32 esb_timer[2];
    u16 esb_config;
    u8 esb_lock;
    u32 unlock;
    // TCO
    u16 tco[16]; // indexed by offset / 2
    u32 gcs;
    bool strapped; // NO_REBOOT cannot be cleared
    bool dead;     // registers do not answer: reads are all ones, writes are lost
    // countdown
    bool running;
    u32 stage;
    u64 expires_ms;

    u64 StageMs() const
    {
        if (kind == WatchdogKind::I6300Esb)
            return (static_cast<u64>(esb_timer[stage]) << 15) * 30u / 1'000'000u;
        return static_cast<u64>(tco[0x12 / 2] & 0x3FFu) * 600u;
    }
    void Restart(u32 to_stage)
    {
        stage = to_stage;
        expires_ms = now_ms + StageMs();
    }
    void Advance(u64 ms)
    {
        const u64 end = now_ms + ms;
        while (running && expires_ms <= end)
        {
            now_ms = expires_ms;
            if (stage == 0u)
            {
                Restart(1u);
                continue;
            }
            const bool reboot = kind == WatchdogKind::I6300Esb ? (esb_config & 0x20u) == 0u : (gcs & 0x20u) == 0u;
            resets += reboot ? 1u : 0u;
            Restart(0u);
        }
        now_ms = end;
    }
};

u32 FakeRead(void* ctx, WatchdogSpace space, u16 reg, u8 width)
{
    auto& f = *static_cast<FakeChipset*>(ctx);
    if (f.dead && space != WatchdogSpace::EsbConfig)
        return 0xFFFFFFFFu;
    if (space == WatchdogSpace::EsbConfig && reg == 0x68u && width == 1u)
        return f.esb_lock;
    if (space == WatchdogSpace::EsbConfig && reg == 0x60u && width == 2u)
        return f.esb_config;
    if (space == WatchdogSpace::TcoIo && width == 2u && reg < 0x20u)
        return f.tco[reg / 2u];
    if (space == WatchdogSpace::Gcs && width == 4u)
        return f.gcs;
    return 0u;
}

void EsbMmioWrite(FakeChipset& f, u16 reg, u8 width, u32 v)
{
    if (reg == 0x0Cu && v == 0x80u)
        f.unlock = 1u;
    else if (reg == 0x0Cu && v == 0x86u && f.unlock == 1u)
        f.unlock = 2u;
    else if (f.unlock == 2u)
    {
        f.unlock = 0u;
        if (reg == 0x00u && width == 4u)
            f.esb_timer[0] = v & 0xFFFFFu;
        else if (reg == 0x04u && width == 4u)
            f.esb_timer[1] = v & 0xFFFFFu;
        else if (reg == 0x0Cu && width == 2u && (v & 0x100u) != 0u && f.running)
            f.Restart(0u);
    }
    else
        ++f.stray_writes; // a locked register: the write is lost
}

void TcoWrite(FakeChipset& f, u16 reg, u32 v)
{
    switch (reg)
    {
    case 0x00u:
        if (f.running)
            f.Restart(0u);
        break;
    case 0x04u: // status, write one to clear
    case 0x06u:
        f.tco[reg / 2u] = static_cast<u16>(f.tco[reg / 2u] & ~v);
        break;
    case 0x12u:
        f.tco[reg / 2u] = static_cast<u16>(v);
        break;
    case 0x08u:
    {
        const bool halted = (v & 0x800u) != 0u;
        f.tco[reg / 2u] = static_cast<u16>(v);
        f.running = !halted;
        if (!halted)
            f.Restart(0u);
        break;
    }
    default:
        ++f.stray_writes;
    }
}

void FakeWrite(void* ctx, WatchdogSpace space, u16 reg, u8 width, u32 v)
{
    auto& f = *static_cast<FakeChipset*>(ctx);
    const bool esb = f.kind == WatchdogKind::I6300Esb;
    if (f.dead && space != WatchdogSpace::EsbConfig)
        return;
    if (esb && space == WatchdogSpace::EsbConfig && reg == 0x60u && width == 2u)
        f.esb_config = static_cast<u16>(v);
    else if (esb && space == WatchdogSpace::EsbConfig && reg == 0x68u && width == 1u)
    {
        const bool was = f.running;
        if ((f.esb_lock & 1u) == 0u)
            f.esb_lock = static_cast<u8>(v);
        f.running = (f.esb_lock & 2u) != 0u;
        if (!was && f.running)
            f.Restart(0u);
    }
    else if (esb && space == WatchdogSpace::EsbMmio)
        EsbMmioWrite(f, reg, width, v);
    else if (!esb && space == WatchdogSpace::TcoIo && width == 2u)
        TcoWrite(f, reg, v);
    else if (!esb && space == WatchdogSpace::Gcs && width == 4u)
    {
        if ((v ^ f.gcs) & ~0x20u)
            ++f.stray_writes; // only NO_REBOOT is ours
        f.gcs = f.strapped ? (v | 0x20u) : v;
    }
    else
        ++f.stray_writes;
}

FakeChipset MakeChipset(WatchdogKind kind)
{
    FakeChipset f{};
    f.kind = kind;
    f.esb_timer[0] = 0xFFFFFu;
    f.esb_timer[1] = 0xFFFFFu;
    f.tco[0x08 / 2] = 0x0800u; // halted by firmware
    f.tco[0x12 / 2] = 0x8004u; // a reserved bit that must survive
    f.gcs = 0x00C0'0420u;      // NO_REBOOT set, other bits not ours
    return f;
}

void TestKind(WatchdogKind kind)
{
    // Stops petting: resets, but not before a minute.
    {
        FakeChipset f = MakeChipset(kind);
        const WatchdogIo io{&f, &FakeRead, &FakeWrite};
        f.Advance(600'000u);
        EXPECT_EQ(f.resets, 0u); // off by default
        EXPECT_TRUE(WatchdogStart(kind, io));
        f.Advance(60'000u);
        EXPECT_EQ(f.resets, 0u);
        f.Advance(10'000u);
        EXPECT_EQ(f.resets, 1u);
        EXPECT_EQ(f.stray_writes, 0u);
    }
    // Ten minutes of heartbeats, one of them 40 s late, then an orderly stop.
    {
        FakeChipset f = MakeChipset(kind);
        const WatchdogIo io{&f, &FakeRead, &FakeWrite};
        EXPECT_TRUE(WatchdogStart(kind, io));
        for (u32 beat = 0; beat < 120u; ++beat)
        {
            f.Advance(beat == 60u ? 45'000u : 5'000u);
            WatchdogReload(kind, io);
        }
        EXPECT_EQ(f.resets, 0u);
        WatchdogStop(kind, io);
        f.Advance(3'600'000u);
        EXPECT_EQ(f.resets, 0u);
        EXPECT_FALSE(f.running);
        // A pet that was already on its way does not start it again.
        WatchdogReload(kind, io);
        EXPECT_FALSE(f.running);
        EXPECT_TRUE((f.tco[0x12 / 2] & 0x8000u) != 0u);
        EXPECT_EQ(f.stray_writes, 0u);
    }
    // A debugger stop of half an hour, then normal running again.
    {
        FakeChipset f = MakeChipset(kind);
        const WatchdogIo io{&f, &FakeRead, &FakeWrite};
        EXPECT_TRUE(WatchdogStart(kind, io));
        f.Advance(5'000u);
        WatchdogHold(kind, io);
        f.Advance(1'800'000u);
        EXPECT_EQ(f.resets, 0u);
        WatchdogRelease(kind, io);
        f.Advance(60'000u);
        EXPECT_EQ(f.resets, 0u);
        f.Advance(10'000u);
        EXPECT_EQ(f.resets, 1u);
        EXPECT_EQ(f.stray_writes, 0u);
    }
}

void TestRefusals()
{
    // The board strapped the reset off: say so, leave the timer halted.
    FakeChipset f = MakeChipset(WatchdogKind::Ich9Tco);
    f.strapped = true;
    EXPECT_FALSE(WatchdogStart(WatchdogKind::Ich9Tco, {&f, &FakeRead, &FakeWrite}));
    EXPECT_FALSE(f.running);
    // Firmware locked the i6300ESB in the off state.
    FakeChipset e = MakeChipset(WatchdogKind::I6300Esb);
    e.esb_lock = 0x01u;
    EXPECT_FALSE(WatchdogStart(WatchdogKind::I6300Esb, {&e, &FakeRead, &FakeWrite}));
    EXPECT_FALSE(e.running);
    // After a sleep that lost the BAR nobody could pet it: do not start it.
    for (const WatchdogKind kind : {WatchdogKind::I6300Esb, WatchdogKind::Ich9Tco})
    {
        FakeChipset d = MakeChipset(kind);
        d.dead = true;
        EXPECT_FALSE(WatchdogStart(kind, {&d, &FakeRead, &FakeWrite}));
        EXPECT_FALSE(d.running);
    }
    // Which PCI functions count.
    EXPECT_TRUE(WatchdogKindForPci(0x8086u, 0x25ABu) == WatchdogKind::I6300Esb);
    EXPECT_TRUE(WatchdogKindForPci(0x8086u, 0x2918u) == WatchdogKind::Ich9Tco);
    EXPECT_TRUE(WatchdogKindForPci(0x8086u, 0xA304u) == WatchdogKind::None); // no RCBA there
    EXPECT_TRUE(WatchdogKindForPci(0x1022u, 0x2918u) == WatchdogKind::None);
}

duetos::drivers::pci::Device PciFn(u8 bus, u8 device, u8 function, u16 id, u8 class_code, u8 subclass)
{
    duetos::drivers::pci::Device d{};
    d.addr = {bus, device, function, 0};
    d.vendor_id = 0x8086u;
    d.device_id = id;
    d.class_code = class_code;
    d.subclass = subclass;
    return d;
}

// The LPC bridge's config space says which I/O ports and which physical
// address the driver writes, so a device that only copies its id must not be
// asked.
void TestTcoOnlyFromTheLpcBridge()
{
    const duetos::drivers::pci::Device real = PciFn(0, 31, 0, 0x2918u, 0x06u, 0x01u);
    const duetos::drivers::pci::Device fakes[] = {
        PciFn(3, 0, 0, 0x2918u, 0x06u, 0x01u),  // add-in card
        PciFn(3, 31, 0, 0x2918u, 0x06u, 0x01u), // right slot, wrong bus
        PciFn(0, 4, 0, 0x2918u, 0x06u, 0x01u),  // wrong slot
        PciFn(0, 31, 2, 0x2918u, 0x06u, 0x01u), // wrong function
        PciFn(0, 31, 0, 0x2918u, 0x02u, 0x01u), // a network card says it is one
        PciFn(0, 31, 0, 0x2918u, 0x06u, 0x04u), // PCI-to-PCI bridge
    };
    for (const auto& fake : fakes)
    {
        g_pci[0] = fake;
        g_pci_count = 1;
        g_mapped = 0;
        g_hw = {};
        EXPECT_FALSE(FindHardware());
        EXPECT_EQ(g_mapped, 0u);
        // The real one behind it is still found.
        g_pci[1] = real;
        g_pci_count = 2;
        EXPECT_TRUE(FindHardware());
        EXPECT_EQ(g_mapped, 1u);
        EXPECT_TRUE(g_hw.kind == WatchdogKind::Ich9Tco && g_hw.addr.bus == 0u && g_hw.addr.device == 31u &&
                    g_hw.addr.function == 0u);
    }
    // The i6300ESB is an add-on: any slot, and it wins over the TCO.
    g_pci[0] = real;
    g_pci[1] = PciFn(0, 5, 0, 0x25ABu, 0x08u, 0x80u);
    EXPECT_TRUE(FindHardware());
    EXPECT_TRUE(g_hw.kind == WatchdogKind::I6300Esb && g_hw.addr.device == 5u);
    g_pci_count = 0;
    EXPECT_FALSE(FindHardware());
}

// ---- the whole machine stops in the middle of a state change ----

FakeChipset g_chip{};
i64 g_stop_after = -1;        // accesses left until every CPU stops; -1 = never
bool g_panic = false;         // the stop is a panic: nothing runs afterwards
bool g_pet_on_resume = false; // khungtask, on another CPU, reports the moment a debugger lets go
bool g_stopped = false;
u32 g_accesses = 0;

struct Halted
{
};

void MaybeStop()
{
    ++g_accesses;
    if (g_stop_after < 0 || g_stop_after-- != 0)
        return;
    g_stopped = true;
    WatchdogPause();
    g_chip.Advance(1'200'000u);
    if (g_panic)
        throw Halted{};
    if (g_pet_on_resume)
        WatchdogPet();
}

u32 StopRead(void*, WatchdogSpace space, u16 reg, u8 width)
{
    const u32 v = FakeRead(&g_chip, space, reg, width);
    MaybeStop();
    return v;
}

void StopWrite(void*, WatchdogSpace space, u16 reg, u8 width, u32 v)
{
    FakeWrite(&g_chip, space, reg, width, v);
    MaybeStop();
}

} // namespace

namespace duetos::time
{
u64 MonotonicNs()
{
    return g_chip.now_ms * 1'000'000ULL;
}
} // namespace duetos::time

namespace duetos::drivers::watchdog
{
namespace
{
const WatchdogIo kIo{nullptr, &StopRead, &StopWrite};
}
} // namespace duetos::drivers::watchdog

namespace
{

void Beats(u32 n)
{
    for (u32 i = 0; i < n; ++i)
    {
        g_chip.Advance(5'000u);
        WatchdogPet();
    }
}

struct Step
{
    const char* name;
    bool ends_armed;
    bool is_report; // the step is khungtask's own report
    void (*before)();
    void (*run)();
};

// A machine that was never armed, at time 0 of a new fake chipset.
void NewMachine(WatchdogKind kind)
{
    g_chip = MakeChipset(kind);
    g_hw = {};
    g_state = kOff;
    g_resume_arms = false;
    duetos::sync::g_reload_lock_held = false;
    g_alive_tick = 0;
    g_last_reload_tick = 0;
    g_last_reload_ns = 0;
    g_max_gap_ns = 0;
    duetos::arch::g_ticks = 0;
    duetos::diag::g_panic_wait = false;
    g_stop_after = -1;
    g_panic = false;
    g_pet_on_resume = false;
    g_stopped = false;
}

void Nothing() {}
void ArmedBefore()
{
    WatchdogInit();
    Beats(3);
}
void AsleepBefore()
{
    ArmedBefore();
    EXPECT_TRUE(SuspendPrepare() == duetos::power::SuspendVerdict::Ready);
}
void HeldBefore()
{
    ArmedBefore();
    WatchdogPause();
}
void Sleep()
{
    (void)SuspendPrepare();
}

void TestStopAnywhere(WatchdogKind kind)
{
    const Step steps[] = {
        {"arm", true, false, &Nothing, &WatchdogInit},        {"pet", true, true, &ArmedBefore, &WatchdogPet},
        {"pet-held", true, true, &HeldBefore, &WatchdogPet},  {"sleep", false, false, &ArmedBefore, &Sleep},
        {"wake", true, false, &AsleepBefore, &SuspendResume}, {"off", false, false, &ArmedBefore, &WatchdogDisarm},
    };
    enum Stop
    {
        kPanic,
        kDebugger,
        kDebuggerThenReport,
    };
    g_pci[0] =
        kind == WatchdogKind::I6300Esb ? PciFn(0, 5, 0, 0x25ABu, 0x08u, 0x80u) : PciFn(0, 31, 0, 0x2918u, 0x06u, 0x01u);
    g_pci_count = 1;
    for (const Step& step : steps)
    {
        for (const Stop stop : {kPanic, kDebugger, kDebuggerThenReport})
        {
            // khungtask cannot report while its own report is stopped.
            if (stop == kDebuggerThenReport && step.is_report)
                continue;
            const bool panic = stop == kPanic;
            u32 stops = 0;
            for (i64 at = 0;; ++at)
            {
                NewMachine(kind);
                step.before();
                g_panic = panic;
                g_pet_on_resume = stop == kDebuggerThenReport;
                g_stopped = false;
                g_stop_after = at;
                bool halted = false;
                try
                {
                    step.run();
                }
                catch (const Halted&)
                {
                    halted = true;
                }
                g_stop_after = -1;
                g_pet_on_resume = false;
                stops += g_stopped ? 1u : 0u;
                if (halted)
                {
                    g_chip.Advance(600'000u); // the crash dump is still being written
                    EXPECT_EQ(g_chip.resets, 0u);
                    // The dump is out. Never a reset before a full countdown;
                    // where the timer was fully set up, a reset after it.
                    WatchdogPanicDone();
                    g_chip.Advance(60'000u);
                    EXPECT_EQ(g_chip.resets, 0u);
                    if (step.is_report)
                    {
                        g_chip.Advance(10'000u);
                        EXPECT_EQ(g_chip.resets, 1u);
                        g_chip.resets = 0u;
                    }
                }
                else
                {
                    Beats(20);
                    if (g_chip.resets == 0u && step.ends_armed)
                    {
                        // It still works: without beats the machine resets.
                        g_chip.Advance(70'000u);
                        EXPECT_EQ(g_chip.resets, 1u);
                        g_chip.resets = 0u;
                    }
                    else
                    {
                        g_chip.Advance(1'200'000u);
                    }
                }
                if (g_chip.resets != 0u)
                    std::fprintf(stderr, "reset: %s, stop kind %d after access %d\n", step.name, static_cast<int>(stop),
                                 static_cast<int>(at));
                EXPECT_EQ(g_chip.resets, 0u);
                if (!g_stopped)
                    break; // past the last access; this run was undisturbed
            }
            EXPECT_TRUE(stops > 0u);
        }
    }
    // No room in the sleep table: the timer must not stay on.
    duetos::power::g_register_ok = false;
    NewMachine(kind);
    WatchdogInit();
    Beats(3);
    g_chip.Advance(3'600'000u);
    EXPECT_EQ(g_chip.resets, 0u);
    duetos::power::g_register_ok = true;
    // A debugger session longer than the i6300ESB can be held: the stop loop
    // holds it again while it waits.
    NewMachine(kind);
    WatchdogInit();
    Beats(1);
    for (u32 i = 0; i < 10u; ++i)
    {
        WatchdogPause();
        g_chip.Advance(1'200'000u);
    }
    EXPECT_EQ(g_chip.resets, 0u);
    g_pci_count = 0;
}

void UsePci(WatchdogKind kind)
{
    g_pci[0] =
        kind == WatchdogKind::I6300Esb ? PciFn(0, 5, 0, 0x25ABu, 0x08u, 0x80u) : PciFn(0, 31, 0, 0x2918u, 0x06u, 0x01u);
    g_pci_count = 1;
}

// The sleep hooks are in place before the timer runs: a sleep in between
// would find it counting.
bool g_ran_at_register = false;
void TestHooksBeforeStart(WatchdogKind kind)
{
    UsePci(kind);
    NewMachine(kind);
    duetos::power::g_register_calls = 0;
    g_ran_at_register = false;
    duetos::power::g_on_register = [] { g_ran_at_register = g_ran_at_register || g_chip.running; };
    WatchdogInit();
    duetos::power::g_on_register = nullptr;
    EXPECT_EQ(duetos::power::g_register_calls, 1u);
    EXPECT_FALSE(g_ran_at_register);
    EXPECT_TRUE(g_chip.running);
    g_pci_count = 0;
}

// ---- after a panic ----

void TestPanicLetsItRun(WatchdogKind kind)
{
    UsePci(kind);
    // Held for the dump, then one full countdown.
    NewMachine(kind);
    WatchdogInit();
    Beats(3);
    WatchdogPause();
    g_chip.Advance(600'000u);
    EXPECT_EQ(g_chip.resets, 0u);
    WatchdogPanicDone();
    g_chip.Advance(60'000u);
    EXPECT_EQ(g_chip.resets, 0u);
    g_chip.Advance(10'000u);
    EXPECT_EQ(g_chip.resets, 1u);
    // A panic inside the panic comes to the end a second time: no new start.
    NewMachine(kind);
    WatchdogInit();
    Beats(3);
    WatchdogPause();
    WatchdogPanicDone();
    g_chip.Advance(40'000u);
    WatchdogPanicDone();
    g_chip.Advance(30'000u);
    EXPECT_EQ(g_chip.resets, 1u);
    // Another CPU panics in its NMI handler and is done at once, while the
    // first one writes for five more minutes.
    NewMachine(kind);
    WatchdogInit();
    Beats(3);
    WatchdogPause();
    duetos::arch::g_owns_panic = false;
    WatchdogPanicDone();
    duetos::arch::g_owns_panic = true;
    g_chip.Advance(300'000u);
    EXPECT_EQ(g_chip.resets, 0u);
    WatchdogPanicDone();
    g_chip.Advance(70'000u);
    EXPECT_EQ(g_chip.resets, 1u);
    // panic_wait=gdb: the operator wants the machine as it is.
    NewMachine(kind);
    duetos::diag::g_panic_wait = true;
    WatchdogInit();
    Beats(3);
    WatchdogPause();
    g_chip.Advance(600'000u);
    WatchdogPanicDone();
    g_chip.Advance(1'140'000u); // 29 minutes in all; an i6300ESB holds for 34
    EXPECT_EQ(g_chip.resets, 0u);
    // Never armed, or switched off before the panic: no register is touched.
    NewMachine(kind);
    g_accesses = 0;
    WatchdogPause();
    WatchdogPanicDone();
    EXPECT_EQ(g_accesses, 0u);
    WatchdogInit();
    WatchdogDisarm();
    g_accesses = 0;
    WatchdogPause();
    WatchdogPanicDone();
    EXPECT_EQ(g_accesses, 0u);
    g_chip.Advance(3'600'000u);
    EXPECT_EQ(g_chip.resets, 0u);
    g_pci_count = 0;
}

// The panic screen, drawn while the timer is held, announces the reset exactly
// when it comes.
void TestScreenAnnouncesTheReset(WatchdogKind kind)
{
    enum
    {
        NoTimer,
        SwitchedOff,
        Debugger,
        Running,
    };
    for (const int state : {NoTimer, SwitchedOff, Debugger, Running})
    {
        UsePci(kind);
        NewMachine(kind);
        if (state != NoTimer)
            WatchdogInit();
        if (state == SwitchedOff)
            WatchdogDisarm();
        duetos::diag::g_panic_wait = state == Debugger;
        WatchdogPause();
        const bool announced = WatchdogResetsAfterPanic();
        WatchdogPanicDone();
        g_chip.Advance(70'000u);
        EXPECT_EQ(announced, g_chip.resets == 1u);
        EXPECT_EQ(announced, state == Running);
        duetos::diag::g_panic_wait = false;
    }
    g_pci_count = 0;
}

// ---- who reloads ----

// `ms` of machine time in which a scheduler tick takes `tick_ms` (10 at the
// nominal rate). khungtask reports every 500 ticks while `tasks_run`.
void Run(u64 ms, u32 tick_ms, bool tasks_run)
{
    for (u64 t = 0; t < ms; t += tick_ms)
    {
        g_chip.Advance(tick_ms);
        ++duetos::arch::g_ticks;
        WatchdogTick();
        if (tasks_run && duetos::arch::g_ticks % 500u == 0u)
            WatchdogPet();
    }
}

void TestWhoReloads(WatchdogKind kind)
{
    UsePci(kind);
    // A starved VM: ticks come 20 times late, so khungtask's 500 ticks are
    // 100 s. The machine works; it must not be reset.
    for (const u32 tick_ms : {10u, 60u, 200u, 1000u})
    {
        NewMachine(kind);
        WatchdogInit();
        Run(1'800'000u, tick_ms, true);
        if (g_chip.resets != 0u)
            std::fprintf(stderr, "reset of a working machine at %u ms per tick\n", tick_ms);
        EXPECT_EQ(g_chip.resets, 0u);
    }
    // Interrupts go on, but no task runs any more: reset, 64 s after the
    // last report has become too old.
    NewMachine(kind);
    WatchdogInit();
    Run(60'000u, 10u, true);
    Run(60'000u, 10u, false);
    EXPECT_EQ(g_chip.resets, 0u);
    Run(25'000u, 10u, false);
    EXPECT_EQ(g_chip.resets, 1u);
    // No interrupts either: 64 s.
    NewMachine(kind);
    WatchdogInit();
    Run(60'000u, 10u, true);
    g_chip.Advance(60'000u);
    EXPECT_EQ(g_chip.resets, 0u);
    g_chip.Advance(10'000u);
    EXPECT_EQ(g_chip.resets, 1u);
    // The longest gap is on show for a soak, in milliseconds.
    NewMachine(kind);
    duetos::diag::g_gap_reader = nullptr;
    WatchdogInit();
    EXPECT_TRUE(duetos::diag::g_gap_reader != nullptr);
    if (duetos::diag::g_gap_reader != nullptr)
    {
        Run(120'000u, 10u, true);
        EXPECT_TRUE(duetos::diag::g_gap_reader(nullptr) >= 100u);
        EXPECT_TRUE(duetos::diag::g_gap_reader(nullptr) <= 200u);
        Run(120'000u, 300u, true);
        EXPECT_TRUE(duetos::diag::g_gap_reader(nullptr) >= 4'000u);
        EXPECT_TRUE(duetos::diag::g_gap_reader(nullptr) <= 5'100u);
        // Twenty minutes at a breakpoint are not a gap.
        WatchdogPause();
        g_chip.Advance(1'200'000u);
        Run(10'000u, 10u, true);
        EXPECT_TRUE(duetos::diag::g_gap_reader(nullptr) <= 5'100u);
    }
    // The tick interrupt keeps out of everything but a running timer, and
    // never waits for a reload that it may have interrupted.
    NewMachine(kind);
    g_accesses = 0;
    Run(10'000u, 10u, false); // off
    WatchdogInit();
    Run(1'000u, 10u, true);
    WatchdogPause();
    g_accesses = 0;
    Run(4'000u, 10u, false); // held
    duetos::sync::g_reload_lock_held = true;
    (void)__atomic_exchange_n(&g_state, static_cast<u32>(kArmed), __ATOMIC_SEQ_CST);
    Run(4'000u, 10u, false); // khungtask, on another CPU, is in the middle of a reload
    EXPECT_EQ(g_accesses, 0u);
    EXPECT_EQ(duetos::sync::g_lock_waits, 0u);
    g_pci_count = 0;
}

} // namespace

int main()
{
    TestKind(WatchdogKind::I6300Esb);
    TestKind(WatchdogKind::Ich9Tco);
    TestRefusals();
    TestTcoOnlyFromTheLpcBridge();
    TestStopAnywhere(WatchdogKind::I6300Esb);
    TestStopAnywhere(WatchdogKind::Ich9Tco);
    for (const WatchdogKind kind : {WatchdogKind::I6300Esb, WatchdogKind::Ich9Tco})
    {
        TestHooksBeforeStart(kind);
        TestPanicLetsItRun(kind);
        TestScreenAnnouncesTheReset(kind);
        TestWhoReloads(kind);
    }
    return finish_main("chipset_watchdog");
}
