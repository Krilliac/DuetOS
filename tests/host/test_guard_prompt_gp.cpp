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

#include "host_test_helper.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/serial_rx_ring.h"
#include "arch/x86_64/timer.h"
#include "drivers/input/hid_console.h"
#include "drivers/input/ps2kbd.h"
#include "security/auth.h"
#include "security/guard.h"
#include "security/guard_boot_policy.h"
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
u64 g_now = 0;
u32 g_data_reads = 0;         // reads of the COM1 receive register (0x3F8)
u32 g_foreign_port_reads = 0; // a read outside COM1's eight ports
std::string g_serial_out;
AuthSessionSnapshot g_session{};
bool g_login_active = false;
u64 g_bump_generation_at = 0; // 0 = never; else the session changes at this tick
u32 g_modal_draws = 0;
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

u64 TimerTicks()
{
    const u64 now = g_now++;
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

// The guard.cpp context PromptUser compiles against: the anonymous-namespace
// names it uses, mirrored here (PromptChoice and kPromptIdleTicks verbatim).
namespace duetos::security
{
namespace
{

constinit bool g_prompt_active = false;
constexpr u64 kPromptTimeoutSecs = 10;

enum class PromptChoice : u8
{
    Deny,
    AllowOnce,
    AllowAlways,
};

constexpr u64 kPromptIdleTicks = 100;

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
void DrawModal(const ImageDescriptor&, const Report&)
{
    ++g_modal_draws;
    g_active_during_modal = g_prompt_active;
}
void DrawModalDecision(const char* what, u32)
{
    g_decision = what;
}

#include "gp_write_image_name.inc"
#include "gp_flush_prompt_input.inc"
#include "gp_prompt_user.inc"

} // namespace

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

} // namespace duetos::security

namespace
{

using duetos::security::PromptChoice;
using duetos::security::RunPrompt;
using duetos::security::RunPromptWhileAnotherIsUp;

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

} // namespace

int main()
{
    TestNoUartKeyboardAnswers();
    TestHidKeyboardAnswers();
    TestPromptExclusive();
    TestNoUartSerialSessionSeesNoPhantomKeys();
    TestChannelAttribution();
    TestFlushAndQuietPeriod();
    TestAuthority();
    TestHostileImageName();
    TestComPromptWithReceiveInterrupt();
    return duetos_host_test::finish_main("guard_prompt_gp");
}
