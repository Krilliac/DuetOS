// test_guard_prompt_gp.cpp - hosted test of the image guard's interactive
// prompt (kernel/security/guard.cpp PromptUser + FlushPromptInput), the
// real functions extracted from the TU and compiled over faked port I/O.
//
// Covers kernel TU: kernel/security/guard.cpp (FlushPromptInput,
// PromptUser), kernel/arch/x86_64/serial.cpp (the COM1 receive path) and
// kernel/arch/x86_64/serial.h (SerialLsrRxReady). The CMake block extracts
// the functions with host_kernel_function and generates a shim
// arch/x86_64/cpu.h that declares Inb out of line, so the test owns every
// port read: a 16550 at 0x3F8 with a receive queue, or no UART at all (every
// COM1 port reads 0xFF, the floating ISA bus). The PS/2 keyboard is a faked
// scan-code ring behind Ps2KeyboardTryReadChar / Ps2KeyboardRawPending, where
// a '\0' entry stands for a release or modifier byte (consumed, returns 0).
// TimerTicks advances one tick per call and releases scripted keystrokes at
// their tick. The auth session is a faked AuthCurrentSession snapshot. The
// CMake block also fails configure if guard.cpp's kPromptTimeoutSecs,
// kPromptIdleTicks or PromptChoice stop matching the copies below.
//
//   1. No UART (LSR reads 0xFF): a local admin answers from the keyboard,
//      and the prompt never reads the COM1 data register - no phantom 0xFF
//      byte is taken as serial input, by the flush or by the loop. RED on
//      the old SerialRxReady (bit 0 of LSR only).
//   2. No UART with a COM1-owned session: no phantom keys, clean timeout.
//   3. Channel attribution: a local session ignores COM1 (even a full
//      "y Enter"), a COM1 session ignores the keyboard, and a line streaming
//      bytes every tick on either console never starves the other one.
//   4. Keys buffered before the prompt are flushed, including keys queued
//      behind a release byte (RED on the flush that stopped at the first 0
//      from Ps2KeyboardTryReadChar); a `y` typed inside the 1 s quiet period
//      does not arm; release bytes between keys do not disturb an answer.
//   5. No session / non-admin / drsh admin / login gate up: suppressed
//      without a prompt. A session change during the prompt denies.
//   6. An image name with a quote, a line break or an escape byte stays inside
//      its line wherever the prompt prints it.
//   7. With the receive interrupt armed and the shell pump live, a COM1
//      session still answers, whichever task prompts, and no byte typed at
//      the prompt reaches the shell. RED while the prompt read the UART
//      directly: the interrupt had already moved the answer into the ring.
//   8. System calls run with interrupts off, and the CPU that counts the ticks
//      then counts none: the prompt turns them on for its wait, and refuses at
//      once where it must not.
//   9. One kernel prompt at a time (broker.cpp RunPrompt): while an elevation
//      password is typed no image prompt opens, and the other way round. A
//      waiting password prompt is next, whoever gates another image meanwhile.
//  10. The wait for the user is not the program's CPU time: both timer ticks
//      of sched.cpp, lifted, charge a 1000-tick budget (kTickBudgetSandbox).
//  11. A program that is refused at the prompt cannot raise the next one at
//      once. What the user starts (a kernel task) always gets its prompt.

#include "host_test_helper.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/serial_rx_ring.h"
#include "arch/x86_64/timer.h"
#include "drivers/input/hid_console.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/framebuffer.h"
#include "log/klog.h"
#include "proc/authorization_context.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "security/guard.h"
#include "security/guard_boot_policy.h"
#include "security/guard_prompt_screen.h"
#include "security/login.h"
#include "sync/spinlock.h"
#include "time/tick.h"

#include <algorithm>
#include <deque>
#include <string>
#include <vector>

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::core::AuthChannel;
using duetos::core::AuthRole;
using duetos::core::AuthSessionSnapshot;

constexpr u64 kTimeoutTicks = 10 * duetos::time::kTickHz; // kPromptTimeoutSecs

struct Keystroke
{
    u64 at;      // released into its queue when TimerTicks reaches this tick
    bool serial; // COM1 (true) or PS/2 (false)
    char c;
    bool hid = false; // a USB HID keyboard press offered to the capture queue (serial/PS2 ignored)
};

std::vector<Keystroke> g_script;
std::size_t g_next = 0;
std::deque<u8> g_com1;
std::deque<char> g_ps2;
duetos::drivers::input::HidCaptureState g_hid{};
bool g_com1_present = true;
bool g_ps2_captured = false;
bool g_pointer_captured = false;
u64 g_now = 0;
u32 g_data_reads = 0;         // reads of the COM1 receive register (0x3F8)
u32 g_foreign_port_reads = 0; // a read outside COM1's eight ports
std::string g_serial_out;
AuthSessionSnapshot g_session{};
bool g_login_active = false;
u64 g_bump_generation_at = 0; // 0 = never; else the session changes at this tick
u32 g_modal_draws = 0;        // prompts that got on the screen
bool g_interrupts = true;     // IF of the CPU that runs the prompt and counts the ticks
bool g_may_enable = true;     // no spinlock, no interrupt frame below the gate
u32 g_frozen_reads = 0;
bool g_have_screen = true;
bool g_screen_open = false;
bool g_screen_shown = false;
bool g_active_during_modal = false;
std::string g_decision;
const char* g_image_name = "evil.exe"; // the image RunPrompt asks about
bool g_rx_irq_armed = false;           // the COM1 receive interrupt moves bytes into the ring at once
bool g_pump_task_runs = false;         // the shell pump is another task than the prompting one
std::string g_shell;                   // every byte the shell pump took

void Release()
{
    while (g_next < g_script.size() && g_script[g_next].at <= g_now)
    {
        const Keystroke& k = g_script[g_next++];
        if (k.hid)
            (void)g_hid.Offer(k.c); // dropped unless a prompt armed the capture
        else if (k.serial)
            g_com1.push_back(static_cast<u8>(k.c));
        else
            g_ps2.push_back(k.c);
    }
    if (g_bump_generation_at != 0 && g_now >= g_bump_generation_at)
    {
        ++g_session.generation;
        g_bump_generation_at = 0;
    }
}

} // namespace

namespace duetos::security
{
void ResetRx(); // the receive path's state, defined with it below
}

namespace
{

void Reset(AuthChannel channel)
{
    duetos::security::ResetRx();
    g_script.clear();
    g_next = 0;
    g_com1.clear();
    g_ps2.clear();
    g_hid = duetos::drivers::input::HidCaptureState{};
    g_com1_present = true;
    g_now = 0;
    g_data_reads = 0;
    g_foreign_port_reads = 0;
    g_serial_out.clear();
    g_session = AuthSessionSnapshot{true, AuthRole::Admin, channel, 7};
    g_login_active = false;
    g_bump_generation_at = 0;
    g_modal_draws = 0;
    g_interrupts = true;
    g_may_enable = true;
    g_frozen_reads = 0;
    g_have_screen = true;
    g_screen_open = false;
    g_screen_shown = false;
    g_active_during_modal = false;
    g_decision.clear();
    g_image_name = "evil.exe";
}

// Schedule `text` on one source, one character per `spacing` ticks from `start`.
void Type(bool serial, const std::string& text, u64 start, u64 spacing = 2)
{
    for (std::size_t i = 0; i < text.size(); ++i)
        g_script.push_back(Keystroke{start + i * spacing, serial, text[i]});
    // Release() walks the script in tick order; equal ticks keep typing order.
    std::stable_sort(g_script.begin(), g_script.end(),
                     [](const Keystroke& a, const Keystroke& b) { return a.at < b.at; });
}

// Schedule `text` as USB HID key presses (offered to the capture queue, as the HID report handler does).
void TypeHid(const std::string& text, u64 start, u64 spacing = 2)
{
    for (std::size_t i = 0; i < text.size(); ++i)
        g_script.push_back(Keystroke{start + i * spacing, false, text[i], true});
    std::stable_sort(g_script.begin(), g_script.end(),
                     [](const Keystroke& a, const Keystroke& b) { return a.at < b.at; });
}

bool OutHas(const char* s)
{
    return g_serial_out.find(s) != std::string::npos;
}

constexpr bool kCom1 = true;
constexpr bool kPs2 = false;

// The no-UART rule itself: an all-ones LSR is never a byte, whatever bit 0.
static_assert(!duetos::arch::SerialLsrRxReady(0xFF));
static_assert(duetos::arch::SerialLsrRxReady(0x61)); // THRE + TEMT + DR
static_assert(!duetos::arch::SerialLsrRxReady(0x60));
static_assert(duetos::arch::SerialLsrRxReady(0x01));

} // namespace

namespace duetos::sync
{
// One thread: the fake only proves that no path takes the lock twice.
bool g_lock_held = false;
IrqFlags SpinLockAcquire(SpinLock&)
{
    EXPECT_FALSE(g_lock_held);
    g_lock_held = true;
    return {0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    EXPECT_TRUE(g_lock_held);
    g_lock_held = false;
}
} // namespace duetos::sync

namespace duetos::arch
{
u8 Inb(u16 port)
{
    if (port < kCom1Port || port > kCom1Port + 7)
    {
        ++g_foreign_port_reads;
        return 0xFF;
    }
    if (port == kCom1Port)
        ++g_data_reads;
    if (!g_com1_present)
        return 0xFF;
    if (port == kCom1Port + 5)
        return static_cast<u8>(0x60 | (g_com1.empty() ? 0 : 1)); // THRE + TEMT (+ DR)
    if (port == kCom1Port)
    {
        if (g_com1.empty())
            return 0;
        const u8 byte = g_com1.front();
        g_com1.pop_front();
        return byte;
    }
    return 0;
}
void SerialWrite(const char* s)
{
    g_serial_out += s;
}

// serial.cpp's receive state and register offsets, which the extracted functions use.
constexpr u16 kRegData = 0;
constexpr u16 kRegLineStatus = 5;
constexpr u32 kRxPumpBudget = 64;
duetos::sync::SpinLock g_rx_lock{};
SerialRxRing g_rx_ring{};
bool g_rx_captured = false;

#include "gp_rx_fill.inc"
#include "gp_rx_next.inc"
#include "gp_rx_pump.inc"
#include "gp_serial_rx_take.inc"
#include "gp_serial_read_byte.inc"
#include "gp_serial_capture_begin.inc"
#include "gp_serial_capture_end.inc"

// serial_input.cpp's drain loop, with the shell replaced by a string.
void RunShellPump()
{
    for (i32 b = SerialRxTake(); b >= 0; b = SerialRxTake())
        g_shell += static_cast<char>(b);
}

u64 ReadRflags()
{
    return g_interrupts ? 0x202 : 0x002;
}
void Cli()
{
    g_interrupts = false;
}
void Sti()
{
    g_interrupts = true;
}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

// The program that gates the image, and what a timer tick does to it.
namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
struct Process
{
    u64 pid;
    u64 charged_ticks;
    u64 budget_ticks;
};
AuthorizationActionResult ProcessChargeExecutionTicks(Process* process, u64 ticks)
{
    process->charged_ticks += ticks;
    const bool over = process->charged_ticks >= process->budget_ticks;
    return AuthorizationActionResult{true,  false,
                                     false, over ? AuthorizationAction::TickBudgetExceeded : AuthorizationAction::None,
                                     0,     process->charged_ticks};
}
} // namespace duetos::core
namespace duetos::cpu
{
bool BspInstalled()
{
    return true;
}
} // namespace duetos::cpu
namespace duetos::diag
{
constexpr u32 kEventIrq = 1;
void EventTrace(u32, u64, u64) {}
} // namespace duetos::diag
namespace duetos::sched
{
struct Task
{
    core::Process* process;
    u32 prompt_wait_depth;
};
u64 TaskId(const Task*)
{
    return 9;
}
namespace
{
core::Process g_program{};
Task g_task{}; // no process: a kernel task gates the image
bool g_ap_tick = false;
u32 g_budget_kills = 0;
bool PublishKillIntent(Task*, KillReason reason, u32)
{
    g_budget_kills += reason == KillReason::TickBudget;
    return true;
}
void SetNeedResched() {}
Task* Current()
{
    return &g_task;
}
#include "gp_task_waits.inc"
void ChargeTick()
{
    Task* cur = &g_task;
    if (cur->process == nullptr)
        return;
    if (g_ap_tick)
    {
#include "gp_ap_tick_charge.inc"
    }
    else
    {
#include "gp_bsp_tick_charge.inc"
    }
}
} // namespace
#include "gp_prompt_wait.inc"
} // namespace duetos::sched
namespace duetos::core
{
Process* CurrentProcess()
{
    return sched::g_task.process;
}
} // namespace duetos::core

namespace duetos::arch
{
u64 TimerTicks()
{
    if (!g_interrupts)
    {
        if (++g_frozen_reads > 100000)
        {
            std::fprintf(stderr, "FAIL: the prompt waits with interrupts off; its clock stands still\n");
            std::exit(1);
        }
        return g_now;
    }
    const u64 now = g_now++;
    duetos::sched::ChargeTick();
    Release();
    if (g_rx_irq_armed)
        RxPump();
    if (g_pump_task_runs)
        RunShellPump();
    return now;
}
} // namespace duetos::arch

namespace duetos::drivers::input
{
char Ps2KeyboardTryReadChar()
{
    if (g_ps2.empty())
        return 0;
    const char c = g_ps2.front(); // '\0' = a release / modifier byte
    g_ps2.pop_front();
    return c;
}
bool Ps2KeyboardRawPending()
{
    return !g_ps2.empty();
}
void Ps2KeyboardCaptureBegin()
{
    g_ps2_captured = true;
}
void Ps2KeyboardCaptureEnd()
{
    g_ps2_captured = false;
}
void PointerCaptureBegin()
{
    EXPECT_FALSE(g_pointer_captured); // one prompt at a time
    g_pointer_captured = true;
}
void PointerCaptureEnd()
{
    EXPECT_TRUE(g_pointer_captured);
    g_pointer_captured = false;
}
void HidConsoleCaptureBegin()
{
    g_hid.Begin();
}
void HidConsoleCaptureEnd()
{
    g_hid.End();
}
bool HidConsoleOfferChar(char c)
{
    return g_hid.Offer(c);
}
char HidConsoleTryReadChar()
{
    return g_hid.TryRead();
}
bool HidConsolePending()
{
    return g_hid.Pending();
}
} // namespace duetos::drivers::input

namespace duetos::core
{
AuthSessionSnapshot AuthCurrentSession()
{
    return g_session;
}
bool LoginIsActive()
{
    return g_login_active;
}
} // namespace duetos::core

namespace duetos::drivers::video
{
bool FramebufferAvailable()
{
    return g_have_screen;
}
} // namespace duetos::drivers::video

// The guard.cpp context PromptUser compiles against: the anonymous-namespace
// names it uses, mirrored here (PromptChoice and kPromptIdleTicks verbatim).
namespace duetos::security
{
namespace
{

constinit bool g_prompt_active = false;
constinit u32 g_prompt_hold_offs = 0;
constexpr u64 kPromptTimeoutSecs = 10;

enum class PromptChoice : u8
{
    Deny,
    AllowOnce,
    AllowAlways,
};

constexpr u64 kPromptIdleTicks = 100;
constexpr u64 kPromptDecisionTicks = 40;
constexpr u64 kProgramPromptQuietTicks = 30 * ::duetos::time::kTickHz;
constinit u64 g_program_prompts_quiet_until = 0;

const char* KindName(ImageKind)
{
    return "pe";
}
const char* VerdictName(Verdict)
{
    return "warn";
}
const char* FindingName(u32)
{
    return "pe-suspicious";
}
bool PromptMayEnableInterrupts()
{
    return g_may_enable;
}
#include "gp_write_image_name.inc"
#include "gp_flush_prompt_input.inc"
#include "gp_show_prompt_decision.inc"
#include "gp_prompt_user.inc"

} // namespace

// The prompt's screen (guard_prompt_screen.cpp) with a compositor that is
// always free. The real one runs in test_desktop_compose_screen.cpp.
void GuardPromptSetImage(GuardPromptView&, const char*) {}
void GuardPromptScreenOpen(const GuardPromptView&)
{
    g_screen_open = true;
}
void GuardPromptScreenDecide(const char* what, u32)
{
    g_decision = what;
}
bool GuardPromptScreenPump()
{
    if (g_screen_open && !g_screen_shown)
    {
        ++g_modal_draws;
        g_active_during_modal = g_prompt_active && g_ps2_captured && g_pointer_captured;
        g_screen_shown = true;
    }
    return g_screen_shown;
}
bool GuardPromptScreenShown()
{
    return g_screen_shown;
}
u64 GuardPromptScreenEpoch()
{
    return 0; // this display never sleeps
}
void GuardPromptScreenClose()
{
    EXPECT_TRUE(g_pointer_captured); // the pointer works again only when the desktop is back
    g_screen_open = false;
    g_screen_shown = false;
}

// The other kernel prompt: broker.cpp's RunPrompt, on the keyboard reader.
} // namespace duetos::security
namespace duetos::drivers::video
{
enum class DisplayMode : u8
{
    Desktop,
    Tty
};
DisplayMode g_display_mode = DisplayMode::Desktop;
DisplayMode GetDisplayMode()
{
    return g_display_mode;
}
struct Theme
{
    u32 desktop_bg;
};
Theme ThemeCurrent()
{
    return {};
}
void CompositorLock() {}
void CompositorUnlock() {}
void CursorHide() {}
void CursorShow() {}
void WindowInputReleaseAllKeys() {}
void DesktopCompose(u32, const char*) {}
bool FramebufferScreenHeld()
{
    return false; // test_broker_prompt_gate.cpp
}
} // namespace duetos::drivers::video
namespace duetos::sched
{
void (*g_on_sleep)() = nullptr;
u64 CurrentTaskId()
{
    return 5;
}
void SchedSleepTicks(u64)
{
    if (g_on_sleep != nullptr)
        g_on_sleep();
}
} // namespace duetos::sched
namespace duetos::security
{
#include "gp_prompt_active.inc"
#include "gp_hold_off_end.inc"
#include "gp_hold_off_raise.inc"
#include "gp_hold_off_begin.inc"
namespace
{
using BrokerPromptHook = bool (*)(const char*, char*, u32);
constinit BrokerPromptHook g_prompt_hook = nullptr;
u64 g_kbd_reader_tid = 5;
constinit bool g_gui_prompt_active = false;
void TextConsolePaint() {}
void (*g_password_typed)() = nullptr; // what happens while the password is typed
enum class PromptResult : u8
{
    Answered,
    Cancelled,
    Busy,
    GateUp,
};
PromptResult RunPromptDeferred(const char*, const char*, char*, u32)
{
    return PromptResult::Cancelled;
}
bool DefaultPromptGui(const char*, const char*, char*, u32, u64)
{
    g_password_typed();
    return true;
}
bool DefaultPromptCli(const char* reason, const char* origin, char* pw, u32 cap, u64 request_id)
{
    return DefaultPromptGui(reason, origin, pw, cap, request_id);
}
#include "gp_broker_run_prompt.inc"
} // namespace
bool AskPassword(void (*typed)())
{
    g_password_typed = typed;
    char pw[8] = {};
    return RunPrompt("FILE WRITE", "LOCAL CONSOLE", pw, sizeof(pw)) == PromptResult::Answered;
}

void ResetRx()
{
    arch::g_rx_ring = arch::SerialRxRing{};
    arch::g_rx_captured = false;
    g_rx_irq_armed = false;
    g_pump_task_runs = false;
    g_shell.clear();
}

PromptChoice RunPrompt(const PeImportSummary* pe_imports = nullptr)
{
    ImageDescriptor desc{ImageKind::WindowsPE, g_image_name, nullptr, 0};
    desc.pe_imports = pe_imports;
    Report report{};
    report.verdict = Verdict::Warn;
    report.finding_count = 1;
    report.findings[0] = Finding{kFindingPeSuspicious, "test"};
    const PromptChoice choice = PromptUser(desc, report, 0);
    EXPECT_FALSE(g_prompt_active);       // RAII guard cleared on every exit
    EXPECT_FALSE(arch::g_rx_captured);   // COM1 belongs to the shell again
    EXPECT_FALSE(g_screen_open);         // and the screen given back
    EXPECT_FALSE(g_ps2_captured);        // and the keyboard
    EXPECT_FALSE(g_pointer_captured);    // and the pointer
    EXPECT_EQ(g_foreign_port_reads, 0u); // only COM1's ports are ever read
    return choice;
}

// A second prompt while one is already up: it default-denies and must not clear the live one's flag.
PromptChoice RunPromptWhileAnotherIsUp()
{
    const ImageDescriptor desc{ImageKind::WindowsPE, g_image_name, nullptr, 0};
    Report report{};
    report.verdict = Verdict::Warn;
    report.finding_count = 1;
    report.findings[0] = Finding{kFindingPeSuspicious, "test"};
    g_prompt_active = true; // the other prompt
    arch::g_rx_captured = true;
    const PromptChoice choice = PromptUser(desc, report, 0);
    EXPECT_TRUE(g_prompt_active); // still the other prompt's
    EXPECT_TRUE(arch::g_rx_captured);
    g_prompt_active = false;
    arch::g_rx_captured = false;
    return choice;
}

// A broker prompt falls due while the guard's prompt is up.
void ForgetRefusals()
{
    g_program_prompts_quiet_until = 0;
}

// The prompt that is up ends while the broker sleeps, and before it looks
// again another thread of the program gates the next image.
PromptChoice GateWhileThePasswordWaits()
{
    static PromptChoice choice;
    static bool overlapped;
    choice = PromptChoice::AllowOnce;
    overlapped = false;
    g_prompt_active = true;
    duetos::sched::g_on_sleep = []
    {
        duetos::sched::g_on_sleep = nullptr;
        g_prompt_active = false;
        choice = RunPrompt();
    };
    EXPECT_TRUE(AskPassword([] { overlapped = g_prompt_active; }));
    EXPECT_FALSE(overlapped);
    return choice;
}

u32 PasswordWaitsForTheGuard()
{
    static u32 sleeps;
    static bool overlapped;
    sleeps = 0;
    overlapped = false;
    g_prompt_active = true;
    duetos::sched::g_on_sleep = []
    {
        if (++sleeps == 3)
            g_prompt_active = false;
    };
    EXPECT_TRUE(AskPassword([] { overlapped = g_prompt_active; }));
    duetos::sched::g_on_sleep = nullptr;
    EXPECT_FALSE(overlapped);
    return sleeps;
}

} // namespace duetos::security

namespace
{

using duetos::security::PromptChoice;
using duetos::security::RunPrompt;
using duetos::security::RunPromptWhileAnotherIsUp;

// The next prompts are raised by a program with this budget; 0 = a kernel task.
void AsProgram(u64 tick_budget)
{
    duetos::sched::g_program = duetos::core::Process{5, 0, tick_budget};
    duetos::sched::g_task = duetos::sched::Task{tick_budget != 0 ? &duetos::sched::g_program : nullptr, 0};
    duetos::sched::g_budget_kills = 0;
    duetos::security::ForgetRefusals();
}

void TestNoUartKeyboardAnswers()
{
    Reset(AuthChannel::Local);
    g_com1_present = false;
    Type(kPs2, "y\r", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::AllowOnce);
    EXPECT_TRUE(g_now < kTimeoutTicks); // answered, not timed out
    EXPECT_TRUE(OutHas("y (keyboard)\n[guard] admin ALLOWED once"));
    EXPECT_EQ(g_data_reads, 0u); // never took a phantom 0xFF byte from COM1
    EXPECT_EQ(g_modal_draws, 1u);
    EXPECT_TRUE(g_active_during_modal);

    Reset(AuthChannel::Local);
    g_com1_present = false;
    Type(kPs2, "a\r", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::AllowAlways);
    EXPECT_TRUE(OutHas("a (keyboard)\n[guard] admin ALLOWED and added a persistent exception"));
    EXPECT_EQ(g_data_reads, 0u);

    // A streamed image can still be refused on the names it binds, so nothing
    // is stored yet and the prompt must not say it is.
    Reset(AuthChannel::Local);
    g_com1_present = false;
    Type(kPs2, "a\r", 300);
    const duetos::security::PeImportSummary streamed{};
    EXPECT_TRUE(RunPrompt(&streamed) == PromptChoice::AllowAlways);
    EXPECT_FALSE(OutHas("added a persistent exception"));
    EXPECT_TRUE(OutHas("a (keyboard)\n[guard] admin ALLOWED always"));
    EXPECT_TRUE(std::string(g_decision).find("EXCEPTION ADDED") == std::string::npos);

    Reset(AuthChannel::Local);
    g_com1_present = false;
    Type(kPs2, "n", 50);
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("n (keyboard)\n[guard] user DENIED"));
    EXPECT_TRUE(g_now < 100);
    EXPECT_EQ(g_data_reads, 0u);
}

// L08: a USB / Bluetooth HID keyboard answers the prompt like the PS/2 one: the same quiet period, the
// same session-channel rule, and keys offered before the prompt armed the capture are never kept.
void TestHidKeyboardAnswers()
{
    Reset(AuthChannel::Local);
    g_com1_present = false;
    TypeHid("y\n", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::AllowOnce);
    EXPECT_TRUE(g_now < kTimeoutTicks);
    EXPECT_TRUE(OutHas("y (keyboard)\n[guard] admin ALLOWED once"));
    EXPECT_FALSE(g_hid.capturing); // disarmed on exit

    Reset(AuthChannel::Local);
    g_com1_present = false;
    TypeHid("a\n", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::AllowAlways);

    Reset(AuthChannel::Local);
    g_com1_present = false;
    TypeHid("n", 50);
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("n (keyboard)\n[guard] user DENIED"));

    // A `y` inside the 1 s quiet period does not arm, HID or not.
    Reset(AuthChannel::Local);
    TypeHid("y\n", 20);
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("[guard] prompt timeout: default-deny"));

    // A key offered before the prompt armed the capture is dropped, never an answer.
    Reset(AuthChannel::Local);
    EXPECT_FALSE(g_hid.Offer('y'));
    EXPECT_FALSE(g_hid.Offer('\n'));
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("[guard] prompt timeout: default-deny"));

    // A COM1-owned session never takes a local keyboard answer, HID included.
    Reset(AuthChannel::Serial);
    TypeHid("y\n", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("[guard] prompt timeout: default-deny"));

    // Unread keys are discarded when the prompt ends, so they never replay into the shell.
    Reset(AuthChannel::Local);
    TypeHid("xy", 300, 1);
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_FALSE(g_hid.Pending());
}

// L08: one prompt at a time. A second gate default-denies without touching the first one's state.
void TestPromptExclusive()
{
    Reset(AuthChannel::Local);
    g_image_name = "second.exe";
    Type(kPs2, "y\r", 300);
    EXPECT_TRUE(RunPromptWhileAnotherIsUp() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("[guard] prompt already up for another image - default-deny for second.exe"));
    EXPECT_EQ(g_modal_draws, 0u);
    EXPECT_FALSE(g_hid.capturing);
}

void TestNoUartSerialSessionSeesNoPhantomKeys()
{
    Reset(AuthChannel::Serial);
    g_com1_present = false;
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("[guard] prompt timeout: default-deny"));
    EXPECT_TRUE(g_now >= kTimeoutTicks);
    EXPECT_EQ(g_data_reads, 0u);
}

void TestChannelAttribution()
{
    // A local session never takes COM1's answer.
    Reset(AuthChannel::Local);
    Type(kCom1, "y\r", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("[guard] prompt timeout: default-deny"));
    EXPECT_TRUE(g_com1.empty()); // drained, not left queued

    // A COM1 line busy every tick never starves the keyboard.
    Reset(AuthChannel::Local);
    Type(kCom1, std::string(800, 'x'), 1, 1);
    Type(kPs2, "y\r", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::AllowOnce);
    EXPECT_TRUE(OutHas("y (keyboard)\n"));
    EXPECT_TRUE(g_now < kTimeoutTicks);

    // A COM1-owned session answers on COM1 only.
    Reset(AuthChannel::Serial);
    Type(kCom1, "y\r", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::AllowOnce);
    EXPECT_TRUE(OutHas("y (serial)\n[guard] admin ALLOWED once"));

    Reset(AuthChannel::Serial);
    Type(kPs2, "y\r", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("[guard] prompt timeout: default-deny"));
    EXPECT_TRUE(g_ps2.empty()); // drained, not left queued

    // A keyboard busy every tick never starves a COM1-owned session.
    Reset(AuthChannel::Serial);
    Type(kPs2, std::string(800, 'x'), 1, 1);
    Type(kCom1, "y\r", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::AllowOnce);
    EXPECT_TRUE(OutHas("y (serial)\n"));
    EXPECT_TRUE(g_now < kTimeoutTicks);
}

void TestFlushAndQuietPeriod()
{
    // Keys typed before the prompt existed never answer it.
    Reset(AuthChannel::Local);
    g_ps2.push_back('y');
    g_ps2.push_back('\r');
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("[guard] prompt timeout: default-deny"));

    Reset(AuthChannel::Local);
    g_com1_present = false;
    g_ps2.push_back('a');
    g_ps2.push_back('\r');
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_EQ(g_data_reads, 0u);

    // A release byte in the queue does not end the flush: the `n` behind
    // it is flushed too, so it cannot deny the prompt the moment it opens.
    Reset(AuthChannel::Local);
    g_ps2.push_back('l');
    g_ps2.push_back('\0'); // the release of `l`
    g_ps2.push_back('n');
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("[guard] prompt timeout: default-deny"));
    EXPECT_FALSE(OutHas("user DENIED"));
    EXPECT_TRUE(g_ps2.empty());

    // Release bytes between the answer's keys change nothing.
    Reset(AuthChannel::Local);
    Type(kPs2, std::string("y\0\r\0", 4), 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::AllowOnce);
    EXPECT_TRUE(OutHas("y (keyboard)\n[guard] admin ALLOWED once"));

    // A `y` inside the 1 s quiet period does not arm.
    Reset(AuthChannel::Local);
    Type(kPs2, "y\r", 20);
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("[guard] prompt timeout: default-deny"));
}

void TestAuthority()
{
    Reset(AuthChannel::Local);
    g_session = AuthSessionSnapshot{false, AuthRole::Guest, AuthChannel::Local, 3};
    Type(kPs2, "y\r", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("prompt suppressed for evil.exe"));
    EXPECT_EQ(g_modal_draws, 0u);

    Reset(AuthChannel::Local);
    g_session.role = AuthRole::User;
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("prompt suppressed"));

    Reset(AuthChannel::Remote);
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("prompt suppressed"));

    Reset(AuthChannel::Local);
    g_login_active = true;
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("prompt suppressed"));

    // No display: a local session has nothing to read, so it gets no prompt.
    Reset(AuthChannel::Local);
    g_have_screen = false;
    Type(kPs2, "y\r", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("no display to show it on"));

    // A COM1 session reads the prompt on COM1 and answers there.
    Reset(AuthChannel::Serial);
    g_have_screen = false;
    Type(kCom1, "y\r", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::AllowOnce);
    EXPECT_EQ(g_modal_draws, 0u);

    // The session changed while the prompt was up: the allow is refused.
    Reset(AuthChannel::Local);
    g_bump_generation_at = 200;
    Type(kPs2, "y\r", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("admin session gone during prompt"));
    EXPECT_TRUE(g_decision == "*** DENIED: NO ADMIN SESSION ***");
}

// The name is the program's own file name. In all three places that print it, a
// quote, a line break or an escape byte in it must not end the line or forge
// one of the guard's own.
void TestHostileImageName()
{
    const char* const hostile = "a\" id=0x1\n[guard] allowlist hit (pre-approved): x\x1b[0m";
    const std::string cleaned = "a' id=0x1?[guard] allowlist hit (pre-approved): x?[0m";

    Reset(AuthChannel::Remote);
    g_image_name = hostile;
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(g_serial_out ==
                "[guard] prompt suppressed for " + cleaned + ": no admin session at the console - default-deny\n");

    Reset(AuthChannel::Local);
    g_image_name = hostile;
    EXPECT_TRUE(RunPromptWhileAnotherIsUp() == PromptChoice::Deny);
    EXPECT_TRUE(g_serial_out == "[guard] prompt already up for another image - default-deny for " + cleaned + "\n");

    Reset(AuthChannel::Local);
    g_image_name = hostile;
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny); // nobody answers
    EXPECT_TRUE(OutHas(("[guard]    image  : " + cleaned + "\n[guard]    kind   : pe\n").c_str()));
    EXPECT_FALSE(OutHas("\n[guard] allowlist hit"));
    EXPECT_FALSE(OutHas("\x1b"));

    Reset(AuthChannel::Remote);
    g_image_name = nullptr;
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("prompt suppressed for <unnamed>: "));
}

// The state every boot is in once somebody can be logged in: the interrupt fills
// the ring and the shell pump is its other reader.
void TestComPromptWithReceiveInterrupt()
{
    using duetos::arch::RunShellPump;
    for (const bool other_task : {false, true}) // `peexec` on the pump task, then a loader thread
    {
        const auto arm = [other_task](AuthChannel channel)
        {
            Reset(channel);
            g_rx_irq_armed = true;
            g_pump_task_runs = other_task;
        };

        arm(AuthChannel::Serial);
        Type(kCom1, "y\r", 300);
        EXPECT_TRUE(RunPrompt() == PromptChoice::AllowOnce);
        EXPECT_TRUE(OutHas("y (serial)\n[guard] admin ALLOWED once"));
        RunShellPump();
        EXPECT_TRUE(g_shell.empty());

        // Typed ahead: neither an answer nor a command.
        arm(AuthChannel::Serial);
        g_com1.push_back('n');
        duetos::arch::RxPump();
        g_com1.push_back('n');
        EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
        EXPECT_TRUE(OutHas("[guard] prompt timeout: default-deny"));
        RunShellPump();
        EXPECT_TRUE(g_shell.empty());

        // The Enter that arrives with the `n` belongs to the prompt too.
        arm(AuthChannel::Serial);
        Type(kCom1, "n\r", 300, 0);
        EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
        EXPECT_TRUE(OutHas("n (serial)\n[guard] user DENIED"));
        RunShellPump();
        EXPECT_TRUE(g_shell.empty());

        // A local session's prompt still drains COM1 and ignores it.
        arm(AuthChannel::Local);
        Type(kCom1, "y\r", 300);
        EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
        EXPECT_TRUE(OutHas("[guard] prompt timeout: default-deny"));
        RunShellPump();
        EXPECT_TRUE(g_shell.empty());

        // Afterwards COM1 types into the shell again.
        g_com1.push_back('l');
        duetos::arch::RxPump();
        g_com1.push_back('s'); // its interrupt was lost
        RunShellPump();
        EXPECT_TRUE(g_shell == "ls");
    }
}

// SYS_PROCESS_SPAWN and the DLL loads reach the gate from a system call, which
// enters with interrupts off. On the CPU that counts the ticks the prompt then
// waited for a clock that stood still, and nothing could end it.
void TestInterruptsOff()
{
    Reset(AuthChannel::Local);
    g_interrupts = false;
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("[guard] prompt timeout: default-deny"));
    EXPECT_TRUE(g_now >= kTimeoutTicks);
    EXPECT_FALSE(g_interrupts); // the caller's state is back

    Reset(AuthChannel::Local);
    g_interrupts = false;
    Type(kPs2, "y\r", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::AllowOnce);
    EXPECT_FALSE(g_interrupts);

    // A spinlock or an interrupt frame below the gate: refused without a wait.
    Reset(AuthChannel::Local);
    g_interrupts = false;
    g_may_enable = false;
    EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
    EXPECT_TRUE(OutHas("interrupts are off"));
    EXPECT_EQ(g_modal_draws, 0u);
    EXPECT_EQ(g_now, 0u);
    EXPECT_FALSE(g_interrupts);

    // On already: they stay on, whatever the caller holds (a Start menu launch).
    Reset(AuthChannel::Local);
    g_may_enable = false;
    Type(kPs2, "y\r", 300);
    EXPECT_TRUE(RunPrompt() == PromptChoice::AllowOnce);
    EXPECT_TRUE(g_interrupts);
}

// A program starts a suspicious image while the user types an elevation
// password. Both prompts read the same keyboard.
void TestOneKernelPromptAtATime()
{
    using duetos::drivers::video::DisplayMode;
    for (const DisplayMode mode : {DisplayMode::Desktop, DisplayMode::Tty})
    {
        duetos::drivers::video::g_display_mode = mode;
        Reset(AuthChannel::Local);
        Type(kPs2, "y\r", 300);
        static PromptChoice choice;
        choice = PromptChoice::AllowOnce;
        EXPECT_TRUE(duetos::security::AskPassword([] { choice = RunPrompt(); }));
        EXPECT_TRUE(choice == PromptChoice::Deny);
        EXPECT_EQ(g_modal_draws, 0u); // nothing hid the password panel
        EXPECT_TRUE(OutHas("another kernel prompt"));
        EXPECT_EQ(g_next, 0u); // and it did not wait there

        // The password prompt is gone: the next image gets its prompt.
        Reset(AuthChannel::Local);
        Type(kPs2, "y\r", 300);
        EXPECT_TRUE(RunPrompt() == PromptChoice::AllowOnce);
    }
    duetos::drivers::video::g_display_mode = DisplayMode::Desktop;
    Reset(AuthChannel::Local);
    EXPECT_EQ(duetos::security::PasswordWaitsForTheGuard(), 3u);

    // One prompt ended: the password is next, not the program's next image.
    Reset(AuthChannel::Local);
    EXPECT_TRUE(duetos::security::GateWhileThePasswordWaits() == PromptChoice::Deny);
    EXPECT_EQ(g_modal_draws, 0u);
    EXPECT_TRUE(OutHas("another kernel prompt"));
}

// A program from Files, the browser or peexec has 10 s of CPU time in all,
// which is exactly the prompt's window.
void TestTheWaitIsNotTheProgramsTime()
{
    constexpr u64 kTickBudgetSandbox = 1000;
    for (const bool ap : {false, true})
    {
        duetos::sched::g_ap_tick = ap;
        Reset(AuthChannel::Local);
        AsProgram(kTickBudgetSandbox);
        g_interrupts = false; // a system call
        EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
        EXPECT_TRUE(OutHas("[guard] prompt timeout: default-deny"));
        EXPECT_EQ(duetos::sched::g_program.charged_ticks, 0u);
        EXPECT_EQ(duetos::sched::g_budget_kills, 0u);

        // A late 'allow' does not kill the program that the user allowed.
        Reset(AuthChannel::Local);
        AsProgram(kTickBudgetSandbox);
        Type(kPs2, "y\r", 990);
        EXPECT_TRUE(RunPrompt() == PromptChoice::AllowOnce);
        EXPECT_EQ(duetos::sched::g_program.charged_ticks, 0u);
        EXPECT_EQ(duetos::sched::g_budget_kills, 0u);

        // Afterwards its time counts again.
        const u64 before = duetos::sched::g_program.charged_ticks;
        for (int i = 0; i < 1000; ++i)
            (void)duetos::arch::TimerTicks();
        EXPECT_EQ(duetos::sched::g_program.charged_ticks, before + 1000);
        EXPECT_EQ(duetos::sched::g_budget_kills, 1u);
    }
    AsProgram(0);
}

// A program that starts flagged images in a loop: the console is the user's
// again for a while after each refusal, for the desktop and Ctrl+Alt+Del.
void TestRefusedProgramDoesNotPromptAgainAtOnce()
{
    constexpr u64 kQuietTicks = 3000; // 30 s
    for (const bool timeout : {false, true})
    {
        Reset(AuthChannel::Local);
        AsProgram(~0ULL);
        if (!timeout)
            Type(kPs2, "n", 50);
        EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
        EXPECT_EQ(g_modal_draws, 1u);
        const u64 refused_at = g_now;

        // Again at once, and as another process: refused unseen.
        for (int i = 0; i < 3; ++i)
        {
            duetos::sched::g_program.pid += 1;
            EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
        }
        EXPECT_EQ(g_modal_draws, 1u);
        EXPECT_TRUE(g_now < refused_at + 100);
        EXPECT_TRUE(OutHas("refused a moment ago"));

        // The user starts an image from the desktop or the kernel shell.
        duetos::sched::g_task.process = nullptr;
        Type(kPs2, "n", g_now + 50);
        EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
        EXPECT_EQ(g_modal_draws, 2u);
        duetos::sched::g_task.process = &duetos::sched::g_program;

        g_now = refused_at + kQuietTicks - 10;
        EXPECT_TRUE(RunPrompt() == PromptChoice::Deny);
        EXPECT_EQ(g_modal_draws, 2u);
        g_now = refused_at + kQuietTicks + 10;
        Type(kPs2, "y\r", g_now + 200);
        EXPECT_TRUE(RunPrompt() == PromptChoice::AllowOnce);
        EXPECT_EQ(g_modal_draws, 3u);

        // Allowed: its next image is asked about at once.
        Type(kPs2, "y\r", g_now + 200);
        EXPECT_TRUE(RunPrompt() == PromptChoice::AllowOnce);
        EXPECT_EQ(g_modal_draws, 4u);
    }
    AsProgram(0);
}

} // namespace

int main()
{
    TestOneKernelPromptAtATime();
    TestNoUartKeyboardAnswers();
    TestHidKeyboardAnswers();
    TestPromptExclusive();
    TestNoUartSerialSessionSeesNoPhantomKeys();
    TestChannelAttribution();
    TestFlushAndQuietPeriod();
    TestAuthority();
    TestHostileImageName();
    TestComPromptWithReceiveInterrupt();
    TestInterruptsOff();
    TestTheWaitIsNotTheProgramsTime();
    TestRefusedProgramDoesNotPromptAgainAtOnce();
    return duetos_host_test::finish_main("guard_prompt_gp");
}
