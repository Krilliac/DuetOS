// Host test (m-usb-input): restarting the "drivers/input" domain, and waking
// from sleep, while the "kbd-cmd" task has something to say to the keyboard.
//
// Real code under test: ps2kbd.cpp, ps2mouse.cpp and keyboard_leds.cpp as a
// whole, and the platform participants of power/suspend.cpp, verbatim.
// Doubles: an 8042 with a keyboard and a wheel mouse that answer the way
// QEMU's do, the IOAPIC pins, the scheduler. The command task runs on a thread
// of its own: it is another CPU.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/idt.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/init.h"
#include "core/panic.h"
#include "cpu/percpu.h"
#include "drivers/input/caps_lock.h"
#include "drivers/input/keyboard_leds.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/usb/xhci.h"
#include "log/klog.h"
#include "power/suspend.h"
#include "sched/sched.h"
#include "security/driver_domain.h"
#include "security/login.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

extern "C" void isr_33() {}
extern "C" void isr_44() {}

namespace
{
constexpr u8 kConfigIrq1 = 1u << 0;
constexpr u8 kConfigIrq12 = 1u << 1;
constexpr u8 kConfigClock1Off = 1u << 4;
constexpr u8 kConfigClock2Off = 1u << 5;

struct Byte
{
    u8 value;
    bool aux;
};

// One 8042 with its two devices. Every access goes through `lock`.
struct Controller
{
    std::recursive_mutex lock;
    std::deque<Byte> output;
    u8 config = kConfigIrq1 | kConfigIrq12;
    u8 command = 0; // waiting for its byte on port 0x60
    u64 status_reads = 0;

    int kbd_argument_of = -1; // the command whose argument byte comes next
    u32 kbd_resets = 0;
    int kbd_leds = 0;
    int kbd_rate = -1;
    bool kbd_scanning = true;

    int mouse_argument_of = -1;
    u32 mouse_knock = 0;
    u8 mouse_id = 0;
    bool mouse_reporting = false;

    bool starting = false;       // first controller command seen, mouse not yet live
    u32 strangers = 0;           // keyboard bytes from the command task while starting
    bool pins_were_live = false; // a PS/2 interrupt could fire when the start-up began
    u32 unpinned = 0;            // controller commands of a restart from a task free to change CPU
    void (*at_mouse_test)() = nullptr;
};
Controller g_c;

std::atomic<bool> g_pin1_live{false};
std::atomic<bool> g_pin12_live{false};
std::atomic<bool> g_main_if{true};
thread_local bool t_command_task = false;

// The scheduler's view of the calling task: which CPUs it may run on. IRQ 1 is
// routed to the CPU that runs the start-up, and the mouse start-up keeps it off
// with a local Cli, so a restart must hold its task on that one CPU for the
// whole dialogue (StayOnThisCpu) and let it go again afterwards.
constexpr u32 kThisCpu = 2;
constexpr u32 kAnyCpu = 0xF;
thread_local u32 t_affinity = kAnyCpu;
// The boot path runs before other CPUs take tasks; restarts do not.
bool g_restarts_must_pin = false;
duetos::arch::IrqHandler g_kbd_irq = nullptr;
duetos::sched::TaskEntry g_command_entry = nullptr;
std::atomic<bool> g_stop{false};
std::mutex g_wake_lock;
std::condition_variable g_wake;

duetos::core::Result<void> (*g_domain_init)() = nullptr;
duetos::core::Result<void> (*g_domain_teardown)() = nullptr;

struct Participant
{
    duetos::power::SuspendVerdict (*prepare)();
    void (*resume)();
};
std::vector<Participant> g_participants;

void Answer(u8 value, bool aux)
{
    g_c.output.push_back({value, aux});
}

// A keyboard takes the byte after 0xED / 0xF0 / 0xF3 for the argument,
// whatever it is: 0xFF as well.
void KeyboardByte(u8 byte)
{
    const int of = g_c.kbd_argument_of;
    g_c.kbd_argument_of = -1;
    if (of == 0xED)
        g_c.kbd_leds = byte;
    else if (of == 0xF3)
        g_c.kbd_rate = byte;
    else if (of == -1 && (byte == 0xED || byte == 0xF0 || byte == 0xF3))
        g_c.kbd_argument_of = byte;
    else if (of == -1 && byte == 0xF4)
        g_c.kbd_scanning = true;
    Answer(0xFA, false);
    if (of == -1 && byte == 0xFF)
    {
        ++g_c.kbd_resets;
        g_c.kbd_leds = 0;
        g_c.kbd_rate = -1;
        g_c.kbd_scanning = false;
        Answer(0xAA, false);
    }
}

void MouseByte(u8 byte)
{
    Answer(0xFA, true);
    if (g_c.mouse_argument_of == 0xF3)
    {
        g_c.mouse_argument_of = -1;
        g_c.mouse_knock = (g_c.mouse_knock << 8) | byte;
        if ((g_c.mouse_knock & 0xFFFFFFu) == ((200u << 16) | (100u << 8) | 80u))
            g_c.mouse_id = 3;
        return;
    }
    if (byte == 0xF3)
        g_c.mouse_argument_of = 0xF3;
    else if (byte == 0xF2)
        Answer(g_c.mouse_id, true);
    else if (byte == 0xF4)
        g_c.mouse_reporting = true;
    else if (byte == 0xF6)
        g_c.mouse_reporting = false;
}

// Give the command task the time to send something it should not.
void ALittleLater()
{
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
}

void WaitUntil(bool (*done)())
{
    for (int i = 0; i < 2000; ++i)
    {
        {
            std::lock_guard<std::recursive_mutex> hold(g_c.lock);
            if (done())
                return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}
} // namespace

namespace duetos::arch
{
void Outb(u16 port, u8 value)
{
    void (*hook)() = nullptr;
    if (port == 0x64 && value == 0xA9)
    {
        std::lock_guard<std::recursive_mutex> hold(g_c.lock);
        hook = g_c.at_mouse_test;
    }
    if (hook != nullptr)
        hook(); // the port test takes its time

    std::lock_guard<std::recursive_mutex> hold(g_c.lock);
    if (port == 0x64)
    {
        if (g_restarts_must_pin && t_affinity != (1u << kThisCpu))
            ++g_c.unpinned;
        g_c.command = 0;
        switch (value)
        {
        case 0x20:
            Answer(g_c.config, false);
            break;
        case 0x60:
        case 0xD4:
            g_c.command = value;
            break;
        case 0xA7:
            g_c.config |= kConfigClock2Off;
            break;
        case 0xA8:
            g_c.config &= static_cast<u8>(~kConfigClock2Off);
            break;
        case 0xA9:
        case 0xAB:
            Answer(0x00, false);
            break;
        case 0xAA:
            Answer(0x55, false);
            break;
        case 0xAD:
            g_c.config |= kConfigClock1Off;
            g_c.starting = true;
            g_c.pins_were_live = g_pin1_live || g_pin12_live;
            break;
        case 0xAE:
            g_c.config &= static_cast<u8>(~kConfigClock1Off);
            break;
        default:
            break;
        }
        return;
    }
    const u8 command = g_c.command;
    g_c.command = 0;
    if (command == 0x60)
    {
        g_c.config = value;
        if ((value & kConfigIrq12) != 0)
            g_c.starting = false; // the last step of the mouse
    }
    else if (command == 0xD4)
        MouseByte(value);
    else
    {
        if (t_command_task && g_c.starting)
            ++g_c.strangers;
        KeyboardByte(value);
    }
}

u8 Inb(u16 port)
{
    std::lock_guard<std::recursive_mutex> hold(g_c.lock);
    if (port == 0x64)
    {
        ++g_c.status_reads;
        return g_c.output.empty() ? u8(0) : u8(g_c.output.front().aux ? 0x21 : 0x01);
    }
    if (g_c.output.empty())
        return 0;
    const u8 value = g_c.output.front().value;
    g_c.output.pop_front();
    return value;
}

void Cli()
{
    if (!t_command_task)
        g_main_if = false;
}
void Sti()
{
    if (!t_command_task)
        g_main_if = true;
}
u64 ReadRflags()
{
    return (t_command_task || g_main_if) ? 1ULL << 9 : 0;
}
void SerialInit() {}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
void IdtSetGate(u8, u64) {}
void IrqInstall(u8 vector, IrqHandler handler)
{
    if (vector == 0x21)
        g_kbd_irq = handler;
}
u32 LapicCurrentId()
{
    return 0;
}
void IoApicRoute(u32 gsi, u8, u8, u8)
{
    (gsi == 1 ? g_pin1_live : g_pin12_live) = true;
}
void IoApicMask(u32 gsi)
{
    (gsi == 1 ? g_pin1_live : g_pin12_live) = false;
}
} // namespace duetos::arch

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

namespace duetos::acpi
{
u32 IsaIrqToGsi(u8 isa_irq)
{
    return isa_irq;
}
} // namespace duetos::acpi

namespace duetos::cpu
{
u32 CurrentCpuIdOrBsp()
{
    return kThisCpu;
}
} // namespace duetos::cpu

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char* message)
{
    throw std::runtime_error(message);
}
void DebugPanicOrWarn(const char*, const char* message)
{
    throw std::runtime_error(message);
}
void DebugPanicOrWarnWithValue(const char*, const char* message, u64)
{
    throw std::runtime_error(message);
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void InputActivityStamp() {}
void InitcallAutoRegister(Phase, const char*, InitcallFn fn)
{
    (void)fn();
}
} // namespace duetos::core

namespace duetos::security
{
core::FaultDomainId RegisterDriverDomain(const char*, core::Result<void> (*init)(), core::Result<void> (*teardown)())
{
    g_domain_init = init;
    g_domain_teardown = teardown;
    return 0;
}
} // namespace duetos::security

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return {};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::time
{
// A second passes in 2000 looks at the clock.
SpinDeadline SpinDeadlineAfterNs(u64 ns)
{
    std::lock_guard<std::recursive_mutex> hold(g_c.lock);
    return {.clock_deadline_ns = g_c.status_reads + ns / 500'000u, .tsc_start = 0, .tsc_budget = 0, .use_clock = true};
}
bool SpinDeadlineExpired(const SpinDeadline& deadline)
{
    std::lock_guard<std::recursive_mutex> hold(g_c.lock);
    return g_c.status_reads >= deadline.clock_deadline_ns;
}
} // namespace duetos::time

namespace duetos::drivers::usb::xhci
{
bool XhciKeyboardsSetLeds(u8)
{
    return true;
}
} // namespace duetos::drivers::usb::xhci

namespace duetos::sched
{
namespace
{
std::mutex g_mutex; // the only mutex these files own
}
Task* CurrentTask()
{
    return nullptr;
}
u32 SchedGetAffinityMask(Task*)
{
    return t_affinity;
}
bool SchedSetAffinityMask(Task*, u32 mask)
{
    t_affinity = mask;
    return true;
}
bool SchedSetAffinity(Task*, u32 cpu)
{
    t_affinity = 1u << cpu;
    return true;
}
void MutexLock(Mutex*)
{
    g_mutex.lock();
}
void MutexUnlock(Mutex*)
{
    g_mutex.unlock();
}
// While the task sleeps, IRQ 1 reaches the other CPU if that one takes it.
void SchedSleepTicks(u64 ticks)
{
    for (u64 i = 0; i < ticks; ++i)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        std::lock_guard<std::recursive_mutex> hold(g_c.lock);
        if (g_main_if && g_pin1_live && (g_c.config & kConfigIrq1) != 0 && !g_c.output.empty() &&
            !g_c.output.front().aux)
            g_kbd_irq();
    }
}
void SchedExemptCurrentFromHungTask() {}
TaskCreateResult SchedCreate(TaskEntry entry, void*, const char*, TaskPriority)
{
    g_command_entry = entry;
    TaskCreateResult r{};
    r.created = true;
    return r;
}
// Only the keyboard reader sleeps like this. A test that waits for an event
// which never comes would hang here.
void WaitQueueBlock(WaitQueue*)
{
    throw std::runtime_error("the keyboard reader would sleep");
}
bool WaitQueueBlockTimeout(WaitQueue*, u64)
{
    return false;
}
u64 SchedNowTicks()
{
    return 0;
}
Task* WaitQueueWakeOne(WaitQueue*)
{
    std::lock_guard<std::mutex> hold(g_wake_lock);
    g_wake.notify_all();
    return nullptr;
}
bool WaitQueueBlockIfSequenceUnchanged(WaitQueue*, const u64*, u64)
{
    throw std::runtime_error("the keyboard reader would sleep");
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeout(WaitQueue*, const u64*, u64, u64)
{
    return WaitQueueBlockResult::TimedOut;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedCancellable(WaitQueue*, const u64* sequence, u64 seen)
{
    std::unique_lock<std::mutex> hold(g_wake_lock);
    g_wake.wait(hold, [&] { return g_stop || __atomic_load_n(sequence, __ATOMIC_ACQUIRE) != seen; });
    return g_stop ? WaitQueueBlockResult::Cancelled : WaitQueueBlockResult::Woken;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue* wq, const u64* sequence, u64 seen,
                                                                         u64)
{
    return WaitQueueBlockIfSequenceUnchangedCancellable(wq, sequence, seen);
}
} // namespace duetos::sched

namespace duetos::power
{
bool PowerSuspendRegister(const char*, SuspendVerdict (*prepare)(), void (*resume)())
{
    g_participants.push_back({prepare, resume});
    return true;
}
namespace
{
#include "ps2r_participants.inc"
}
#include "ps2r_suspend_init.inc"
} // namespace duetos::power

namespace
{
using namespace duetos::drivers::input;

// A look at the model from the test's side; the command task may be writing.
template <typename T> T Now(T Controller::*field)
{
    std::lock_guard<std::recursive_mutex> hold(g_c.lock);
    return g_c.*field;
}
bool LightIsOn()
{
    return Now(&Controller::kbd_leds) == 0x04;
}
bool LightIsOff()
{
    return Now(&Controller::kbd_leds) == 0x00;
}
bool RateIsSet()
{
    return Now(&Controller::kbd_rate) == 0x2B;
}

void ToggleDuringMouseTest()
{
    CapsLockToggle(); // on a USB keyboard
    ALittleLater();
}

void NewRun(void (*at_mouse_test)())
{
    std::lock_guard<std::recursive_mutex> hold(g_c.lock);
    g_c.at_mouse_test = at_mouse_test;
    g_c.status_reads = 0;
    g_c.strangers = 0;
    g_c.kbd_resets = 0;
    g_c.unpinned = 0;
}

void Restart()
{
    EXPECT_TRUE(g_domain_teardown().has_value());
    EXPECT_TRUE(g_domain_init().has_value());
}

// Both devices answered, both interrupts can arrive, nobody spoke in between.
void BothDevicesWork(u32 resets)
{
    std::lock_guard<std::recursive_mutex> hold(g_c.lock);
    EXPECT_EQ(g_c.strangers, 0u);
    EXPECT_EQ(g_c.kbd_resets, resets);
    EXPECT_TRUE(g_c.kbd_scanning);
    EXPECT_TRUE(g_c.mouse_reporting);
    EXPECT_EQ(g_c.config & (kConfigIrq1 | kConfigIrq12 | kConfigClock1Off | kConfigClock2Off),
              kConfigIrq1 | kConfigIrq12);
    EXPECT_TRUE(g_pin1_live);
    EXPECT_TRUE(g_pin12_live);
    EXPECT_TRUE(g_c.status_reads < 100'000u);
    // Every controller command of a restart came from a task held on the CPU
    // that takes IRQ 1, and the task may move again now.
    EXPECT_EQ(g_c.unpinned, 0u);
    EXPECT_EQ(t_affinity, kAnyCpu);
}

void RestartWithCapsLockOn()
{
    CapsLockSet(true);
    NewRun(ALittleLater);
    Restart();
    BothDevicesWork(1);
    WaitUntil(LightIsOn);
    EXPECT_TRUE(LightIsOn());

    NewRun(ALittleLater); // and the next one
    Restart();
    BothDevicesWork(1);
    WaitUntil(LightIsOn);
    EXPECT_TRUE(LightIsOn());
}

void CapsLockPressedDuringRestart()
{
    NewRun(ToggleDuringMouseTest);
    Restart();
    BothDevicesWork(1);
    WaitUntil(LightIsOff);
    ALittleLater();
    EXPECT_FALSE(CapsLockOn());
    EXPECT_TRUE(LightIsOff());

    NewRun(ToggleDuringMouseTest);
    Restart();
    BothDevicesWork(1);
    WaitUntil(LightIsOn);
    EXPECT_TRUE(LightIsOn());
}

// The keyboard still waits for the argument of a command that was cut off: it
// takes the first reset byte for it, and no self-test result follows.
void AHalfSentCommandDoesNotHoldTheRestart()
{
    CapsLockSet(false);
    NewRun(nullptr);
    {
        std::lock_guard<std::recursive_mutex> hold(g_c.lock);
        g_c.kbd_argument_of = 0xED;
    }
    Restart();
    BothDevicesWork(1);
}

void TheRepeatRateSurvivesARestart()
{
    EXPECT_TRUE(Ps2KeyboardSetTypematic(0x0B, 1));
    WaitUntil(RateIsSet);
    EXPECT_TRUE(RateIsSet());
    NewRun(nullptr);
    Restart();
    WaitUntil(RateIsSet);
    EXPECT_TRUE(RateIsSet());
}

void Prepare()
{
    for (const Participant& p : g_participants)
        if (p.prepare != nullptr)
            EXPECT_TRUE(p.prepare() == duetos::power::SuspendVerdict::Ready);
}

// S3 resumes the participants in order with every pin masked. S0ix, and a
// refused suspend, resume them in reverse with the interrupts still live.
void SleepAndWake(bool reverse)
{
    CapsLockSet(true);
    NewRun(ALittleLater);
    Prepare();
    if (!reverse)
        g_pin1_live = g_pin12_live = false;
    const size_t count = g_participants.size();
    for (size_t i = 0; i < count; ++i)
        g_participants[reverse ? count - 1 - i : i].resume();
    BothDevicesWork(1);
    EXPECT_FALSE(Now(&Controller::pins_were_live));
    WaitUntil(LightIsOn);
    EXPECT_TRUE(LightIsOn());
}

// `module stop drivers/input`, then sleep: the module stays stopped.
void AStoppedModuleStaysStoppedAcrossSleep()
{
    EXPECT_TRUE(g_domain_teardown().has_value());
    NewRun(nullptr);
    Prepare();
    for (const Participant& p : g_participants)
        p.resume();
    EXPECT_EQ(Now(&Controller::kbd_resets), 0u);
    EXPECT_FALSE(g_pin1_live);
    EXPECT_TRUE(g_domain_init().has_value()); // module start
    BothDevicesWork(1);
}

// Scan codes as the keyboard sends them: one byte, one interrupt.
void Scan(u8 byte)
{
    std::lock_guard<std::recursive_mutex> hold(g_c.lock);
    Answer(byte, false);
    g_kbd_irq();
}

void ExpectKey(u16 code, bool release, u8 shift)
{
    const KeyEvent ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, code);
    EXPECT_EQ(ev.is_release, release);
    EXPECT_EQ(ev.modifiers & kKeyModShift, shift);
}

constexpr u8 kScan5 = 0x06;
constexpr u8 kScan6 = 0x07;
constexpr u8 kScanShift = 0x2A;
constexpr u8 kScanBreak = 0x80;

void RestartTheModule()
{
    NewRun(nullptr);
    Restart();
    CapsLockSet(false);
}
void SleepS3()
{
    SleepAndWake(false);
    CapsLockSet(false);
}
void SleepS0ix()
{
    SleepAndWake(true);
    CapsLockSet(false);
}

// The releases of keys that were down never arrive from a reset keyboard. The
// same key typed with Shift afterwards is a new press, not a repeat.
void AKeyHeldAcrossAReset(void (*reset)())
{
    CapsLockSet(false);
    Scan(kScan5);
    ExpectKey('5', false, 0);
    reset();
    Scan(kScanShift);
    Scan(kScan5);
    ExpectKey('5', true, 0); // the programs that hold it are told
    ExpectKey(kKeyNone, false, kKeyModShift);
    ExpectKey('%', false, kKeyModShift);
    Scan(kScan5 | kScanBreak);
    ExpectKey('%', true, kKeyModShift);
    Scan(kScanShift | kScanBreak);
    ExpectKey(kKeyNone, true, 0);
}

void AModifierHeldAcrossAReset()
{
    Scan(kScanShift);
    ExpectKey(kKeyNone, false, kKeyModShift);
    RestartTheModule();
    Scan(kScan5);
    ExpectKey('5', false, 0);
    Scan(kScan5 | kScanBreak);
    ExpectKey('5', true, 0);
}

// The reset cuts an extended key in half: the next byte is not extended.
void APrefixCutOffByAReset()
{
    Scan(0xE0);
    try
    {
        (void)Ps2KeyboardReadEvent(); // takes the prefix, then has nothing to read
        EXPECT_TRUE(false);
    }
    catch (const std::runtime_error&)
    {
    }
    RestartTheModule();
    Scan(kScan5);
    ExpectKey('5', false, 0);
    Scan(kScan5 | kScanBreak);
    ExpectKey('5', true, 0);
}

// Two keys held: both are released before the next scan code, and injected
// events cannot get between or hold that scan code off.
void TwoKeysHeldAndAnInjector()
{
    Scan(kScan5);
    ExpectKey('5', false, 0);
    Scan(kScan6);
    ExpectKey('6', false, 0);
    RestartTheModule();
    Scan(kScan5);
    ExpectKey('5', true, 0);
    KeyEvent injected{};
    injected.code = 'z';
    KeyboardInjectEvent(injected);
    ExpectKey('6', true, 0);
    KeyboardInjectEvent(injected);
    ExpectKey('5', false, 0);
    ExpectKey('z', false, 0);
    ExpectKey('z', false, 0);
    Scan(kScan5 | kScanBreak);
    ExpectKey('5', true, 0);
}

// What was typed just before the reset and not read yet is still read, and as
// what was typed then: the releases come after it, not before.
void AnUnreadPressAcrossAReset(void (*reset)())
{
    CapsLockSet(false);
    Scan(kScan5);
    reset();
    Scan(kScanShift);
    Scan(kScan5);
    ExpectKey('5', false, 0);
    ExpectKey('5', true, 0);
    ExpectKey(kKeyNone, false, kKeyModShift);
    ExpectKey('%', false, kKeyModShift);
    Scan(kScan5 | kScanBreak);
    ExpectKey('%', true, kKeyModShift);
    Scan(kScanShift | kScanBreak);
    ExpectKey(kKeyNone, true, 0);
}

void AnUnreadShiftAcrossAReset(void (*reset)())
{
    CapsLockSet(false);
    Scan(kScanShift);
    reset();
    Scan(kScan5);
    ExpectKey(kKeyNone, false, kKeyModShift);
    ExpectKey('5', false, 0);
    Scan(kScan5 | kScanBreak);
    ExpectKey('5', true, 0);
}

// The release did arrive, unread: it is the only one.
void AnUnreadReleaseAcrossAReset(void (*reset)())
{
    CapsLockSet(false);
    Scan(kScan5);
    ExpectKey('5', false, 0);
    Scan(kScan5 | kScanBreak);
    reset();
    Scan(kScan5);
    ExpectKey('5', true, 0);
    ExpectKey('5', false, 0);
    Scan(kScan5 | kScanBreak);
    ExpectKey('5', true, 0);
}

// The keys without a character: every one of them that is down gets a release.
void NamedAndExtendedKeysHeldAcrossAReset()
{
    struct Named
    {
        bool extended;
        u8 scan;
        u16 code;
    };
    constexpr Named kKeys[] = {
        {false, 0x01, kKeyEsc},      {false, 0x0E, kKeyBackspace}, {false, 0x0F, kKeyTab},
        {false, 0x1C, kKeyEnter},    {false, 0x3B, kKeyF1},        {false, 0x3C, kKeyF2},
        {false, 0x3D, kKeyF3},       {false, 0x3E, kKeyF4},        {false, 0x3F, kKeyF5},
        {false, 0x40, kKeyF6},       {false, 0x41, kKeyF7},        {false, 0x42, kKeyF8},
        {false, 0x43, kKeyF9},       {false, 0x44, kKeyF10},       {false, 0x57, kKeyF11},
        {false, 0x58, kKeyF12},      {true, 0x48, kKeyArrowUp},    {true, 0x50, kKeyArrowDown},
        {true, 0x4B, kKeyArrowLeft}, {true, 0x4D, kKeyArrowRight}, {true, 0x47, kKeyHome},
        {true, 0x4F, kKeyEnd},       {true, 0x49, kKeyPageUp},     {true, 0x51, kKeyPageDown},
        {true, 0x52, kKeyInsert},    {true, 0x53, kKeyDelete},
    };
    CapsLockSet(false);
    const auto send = [](const Named& key, u8 edge)
    {
        if (key.extended)
            Scan(0xE0);
        Scan(static_cast<u8>(key.scan | edge));
    };
    for (const Named& key : kKeys)
    {
        send(key, 0);
        ExpectKey(key.code, false, 0);
    }
    RestartTheModule();
    Scan(kScan5);
    for (const Named& key : kKeys)
        ExpectKey(key.code, true, 0);
    ExpectKey('5', false, 0);
    Scan(kScan5 | kScanBreak);
    ExpectKey('5', true, 0);

    // One that did go up is not released again.
    for (const Named& key : kKeys)
    {
        send(key, 0);
        ExpectKey(key.code, false, 0);
        send(key, kScanBreak);
        ExpectKey(key.code, true, 0);
    }
    RestartTheModule();
    Scan(kScan5);
    ExpectKey('5', false, 0);
    Scan(kScan5 | kScanBreak);
    ExpectKey('5', true, 0);
}

// Ctrl+Alt+Del down at the reset: its Delete never reaches a program, the
// release neither, and the next chord raises the key again.
void TheAttentionChordHeldAcrossAReset()
{
    const auto chord = []
    {
        Scan(0x1D);
        ExpectKey(kKeyNone, false, 0);
        Scan(0x38);
        ExpectKey(kKeyNone, false, 0);
        Scan(0xE0);
        Scan(0x53);
        ExpectKey(kKeySecureAttention, false, 0);
    };
    CapsLockSet(false);
    chord();
    RestartTheModule();
    Scan(kScan5);
    ExpectKey(kKeyNone, false, 0);
    ExpectKey('5', false, 0);
    Scan(kScan5 | kScanBreak);
    ExpectKey('5', true, 0);
    chord();
    Scan(0xE0);
    Scan(0x53 | kScanBreak);
    ExpectKey(kKeyNone, false, 0);
    Scan(0x38 | kScanBreak);
    ExpectKey(kKeyNone, true, 0);
    Scan(0x1D | kScanBreak);
    ExpectKey(kKeyNone, true, 0);
}

// The 64-byte ring is full at the reset: all of it is read before the release.
// An unread prefix is cut off like a read one.
void AFullRingAndAnUnreadPrefixAcrossAReset()
{
    CapsLockSet(false);
    Scan(kScan5);
    ExpectKey('5', false, 0);
    for (int i = 0; i < 32; ++i)
    {
        Scan(kScan6);
        Scan(kScan6 | kScanBreak);
    }
    RestartTheModule();
    for (int i = 0; i < 32; ++i)
    {
        ExpectKey('6', false, 0);
        ExpectKey('6', true, 0);
    }
    Scan(0xE0);
    RestartTheModule();
    Scan(kScan5);
    ExpectKey('5', true, 0);
    ExpectKey('5', false, 0);
    Scan(kScan5 | kScanBreak);
    ExpectKey('5', true, 0);
}

void Run(const char* name, void (*test)())
{
    try
    {
        test();
    }
    catch (const std::exception& e)
    {
        std::fprintf(stderr, "%s: kernel panic: %s\n", name, e.what());
        EXPECT_TRUE(false);
    }
}
} // namespace

int main()
{
    std::thread command_task(
        []
        {
            t_command_task = true;
            g_command_entry(nullptr);
        });
    duetos::power::PowerSuspendInit();
    Run("boot",
        []
        {
            NewRun(nullptr);
            Ps2KeyboardInit();
            Ps2MouseInit();
            BothDevicesWork(1);
            g_restarts_must_pin = true;
        });
    Run("half-sent command", AHalfSentCommandDoesNotHoldTheRestart);
    Run("caps lock on", RestartWithCapsLockOn);
    Run("caps lock pressed", CapsLockPressedDuringRestart);
    Run("repeat rate", TheRepeatRateSurvivesARestart);
    Run("S3", [] { SleepAndWake(false); });
    Run("S0ix", [] { SleepAndWake(true); });
    Run("stopped module", AStoppedModuleStaysStoppedAcrossSleep);
    Run("key held, module restart", [] { AKeyHeldAcrossAReset(RestartTheModule); });
    Run("key held, S3", [] { AKeyHeldAcrossAReset(SleepS3); });
    Run("key held, S0ix", [] { AKeyHeldAcrossAReset(SleepS0ix); });
    Run("modifier held", AModifierHeldAcrossAReset);
    Run("cut prefix", APrefixCutOffByAReset);
    Run("two keys and an injector", TwoKeysHeldAndAnInjector);
    Run("unread press, module restart", [] { AnUnreadPressAcrossAReset(RestartTheModule); });
    Run("unread press, S3", [] { AnUnreadPressAcrossAReset(SleepS3); });
    Run("unread press, S0ix", [] { AnUnreadPressAcrossAReset(SleepS0ix); });
    Run("unread shift, module restart", [] { AnUnreadShiftAcrossAReset(RestartTheModule); });
    Run("unread shift, S3", [] { AnUnreadShiftAcrossAReset(SleepS3); });
    Run("unread shift, S0ix", [] { AnUnreadShiftAcrossAReset(SleepS0ix); });
    Run("unread release, module restart", [] { AnUnreadReleaseAcrossAReset(RestartTheModule); });
    Run("unread release, S3", [] { AnUnreadReleaseAcrossAReset(SleepS3); });
    Run("unread release, S0ix", [] { AnUnreadReleaseAcrossAReset(SleepS0ix); });
    Run("named keys held", NamedAndExtendedKeysHeldAcrossAReset);
    Run("attention chord held", TheAttentionChordHeldAcrossAReset);
    Run("full ring and unread prefix", AFullRingAndAnUnreadPrefixAcrossAReset);
    g_stop = true;
    duetos::sched::WaitQueueWakeOne(nullptr);
    command_task.join();
    return duetos_host_test::finish_main("ps2_restart");
}
