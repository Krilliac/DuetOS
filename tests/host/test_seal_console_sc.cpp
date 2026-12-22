// test_seal_console_sc.cpp - hosted test of the sealed auth store's boot
// console (kernel/security/seal_console.cpp, the console half of the
// Local-only re-provision gate), compiled verbatim over faked port I/O.
//
// Covers kernel TU: kernel/security/seal_console.cpp (FlushInput,
// ReadSecretLine through SealPromptUnlock, SealPromptNewPassphrase and
// SealConfirmReprovision) and the COM1 read it calls,
// kernel/arch/x86_64/serial.cpp SerialReadByteNonblocking with its receive
// ring (extracted by the gp CMake block). The CMake block generates a shim arch/x86_64/cpu.h that
// declares Inb out of line, so the test owns every port read: a 16550 at
// 0x3F8 with a receive queue, or no UART at all (every COM1 port reads 0xFF,
// the floating ISA bus). The PS/2 keyboard is a faked scan-code ring behind
// Ps2KeyboardTryReadChar / Ps2KeyboardRawPending, where a '\0' entry stands
// for a release or modifier byte (consumed, returns 0); TimerTicks advances
// one tick per call and releases scripted keystrokes at their tick.
//
//   1. A line typed entirely on PS/2 confirms the re-provision as Local.
//   2. Any COM1 byte in the line (all of it, the Enter alone, one byte in
//      the middle, a NUL) makes it Serial; COM1 bytes queued before the
//      prompt are flushed and do not. PS/2 keys queued before the prompt
//      are flushed too, even behind a release byte.
//   3. With no UART (LSR reads 0xFF) the PS/2 keyboard still answers the
//      passphrase prompt and confirms as Local.
//   4. A line that never ends times out after 60 s and leaves the buffer
//      wiped; an empty line and Ctrl-C end the prompt the same way.
//   5. Over-long input is consumed, never written past the buffer (ASan),
//      and reported as kPassphraseMaxChars + 1; the new-passphrase prompt
//      rejects it and wipes.

#include "host_test_helper.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/serial_rx_ring.h"
#include "arch/x86_64/timer.h"
#include "drivers/input/ps2kbd.h"
#include "log/klog.h"
#include "security/auth.h"
#include "security/seal_console.h"
#include "security/seal_key.h"
#include "sync/spinlock.h"

#include <algorithm>
#include <cstring>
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
using duetos::security::seal::kPassphraseMaxChars;

constexpr u64 kTimeoutTicks = 60 * 100; // kPromptTimeoutTicks at kTickHz = 100

struct Keystroke
{
    u64 at;      // released into its queue when TimerTicks reaches this tick
    bool serial; // COM1 (true) or PS/2 (false)
    char c;
};

std::vector<Keystroke> g_script;
std::size_t g_next = 0;
std::deque<u8> g_com1;
std::deque<char> g_ps2;
bool g_com1_present = true;
u64 g_now = 0;
u32 g_foreign_port_reads = 0; // a read outside COM1's eight ports
std::string g_serial_out;
std::vector<std::string> g_warns;

void Release()
{
    while (g_next < g_script.size() && g_script[g_next].at <= g_now)
    {
        const Keystroke& k = g_script[g_next++];
        if (k.serial)
            g_com1.push_back(static_cast<u8>(k.c));
        else
            g_ps2.push_back(k.c);
    }
}

} // namespace

namespace duetos::arch
{
void ResetRx(); // empties the receive ring, defined with it below
}

namespace
{

void Reset()
{
    duetos::arch::ResetRx();
    g_script.clear();
    g_next = 0;
    g_com1.clear();
    g_ps2.clear();
    g_com1_present = true;
    g_now = 0;
    g_foreign_port_reads = 0;
    g_serial_out.clear();
    g_warns.clear();
}

// Schedule `text` on one source, one character per tick from `start`.
void Type(bool serial, const std::string& text, u64 start)
{
    for (std::size_t i = 0; i < text.size(); ++i)
        g_script.push_back(Keystroke{start + i, serial, text[i]});
    // Release() walks the script in tick order; equal ticks keep typing order.
    std::stable_sort(g_script.begin(), g_script.end(),
                     [](const Keystroke& a, const Keystroke& b) { return a.at < b.at; });
}

constexpr bool kCom1 = true;
constexpr bool kPs2 = false;

} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return {0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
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
u64 TimerTicks()
{
    const u64 now = g_now++;
    Release();
    return now;
}

// serial.cpp's receive state and register offsets, which SerialReadByteNonblocking uses.
constexpr u16 kRegData = 0;
constexpr u16 kRegLineStatus = 5;
constexpr u32 kRxPumpBudget = 64;
duetos::sync::SpinLock g_rx_lock{};
SerialRxRing g_rx_ring{};

#include "sc_rx_fill.inc"
#include "sc_rx_next.inc"
#include "sc_serial_read_byte.inc"

void ResetRx()
{
    g_rx_ring = SerialRxRing{};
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
} // namespace duetos::drivers::input

namespace duetos::core
{
void Log(LogLevel level, const char*, const char* msg, const char*, u32)
{
    if (level == LogLevel::Warn)
        g_warns.emplace_back(msg);
}
void LogWithValue(LogLevel level, const char*, const char* msg, u64, const char*, u32)
{
    if (level == LogLevel::Warn)
        g_warns.emplace_back(msg);
}
} // namespace duetos::core

// seal_key.cpp's comparison has its own coverage (test_seal_key_s4); this is
// its contract (lengths over the maximum never match) without the TPM and
// crypto dependencies of that TU.
namespace duetos::security::seal
{
bool SealPassphraseEqual(const char* a, u32 a_len, const char* b, u32 b_len)
{
    if (a == nullptr || b == nullptr || a_len > kPassphraseMaxChars || b_len > kPassphraseMaxChars)
        return false;
    return a_len == b_len && std::memcmp(a, b, a_len) == 0;
}
} // namespace duetos::security::seal

namespace
{

using duetos::security::SealConfirmReprovision;
using duetos::security::SealPromptNewPassphrase;
using duetos::security::SealPromptUnlock;

struct Confirm
{
    bool yes;
    AuthChannel channel;
};

Confirm RunConfirm()
{
    AuthChannel channel = AuthChannel::Remote;
    const bool yes = SealConfirmReprovision(&channel);
    return Confirm{yes, channel};
}

bool AllZero(const char* p, std::size_t n)
{
    for (std::size_t i = 0; i < n; ++i)
    {
        if (p[i] != 0)
            return false;
    }
    return true;
}

void TestAllPs2LineIsLocal()
{
    Reset();
    Type(kPs2, "REPROVISION\r", 3);
    const Confirm c = RunConfirm();
    EXPECT_TRUE(c.yes);
    EXPECT_TRUE(c.channel == AuthChannel::Local);
    EXPECT_TRUE(g_serial_out.find("[seal] type REPROVISION to start a new auth store: ") != std::string::npos);
    EXPECT_EQ(g_foreign_port_reads, 0u);

    // Backspace edits stay on the keyboard: still Local.
    Reset();
    Type(kPs2, "REPROVISIOX\bN\r", 3);
    const Confirm edited = RunConfirm();
    EXPECT_TRUE(edited.yes);
    EXPECT_TRUE(edited.channel == AuthChannel::Local);

    // A wrong word typed locally is Local but not a confirmation.
    Reset();
    Type(kPs2, "reprovision\r", 3);
    const Confirm wrong = RunConfirm();
    EXPECT_FALSE(wrong.yes);
    EXPECT_TRUE(wrong.channel == AuthChannel::Local);
}

void TestAnyCom1ByteIsSerial()
{
    // The whole line over COM1.
    Reset();
    Type(kCom1, "REPROVISION\r", 3);
    const Confirm all = RunConfirm();
    EXPECT_TRUE(all.yes);
    EXPECT_TRUE(all.channel == AuthChannel::Serial);

    // Only the Enter from COM1.
    Reset();
    Type(kPs2, "REPROVISION", 3);
    Type(kCom1, "\r", 40);
    const Confirm enter = RunConfirm();
    EXPECT_TRUE(enter.yes);
    EXPECT_TRUE(enter.channel == AuthChannel::Serial);

    // One letter in the middle from COM1.
    Reset();
    Type(kPs2, "REPRO", 3);
    Type(kCom1, "V", 20);
    Type(kPs2, "ISION\r", 30);
    const Confirm middle = RunConfirm();
    EXPECT_TRUE(middle.yes);
    EXPECT_TRUE(middle.channel == AuthChannel::Serial);

    // A NUL on the wire (no character, but a byte) still counts.
    Reset();
    Type(kPs2, "REPROVISION\r", 3);
    Type(kCom1, std::string(1, '\0'), 5);
    const Confirm nul = RunConfirm();
    EXPECT_TRUE(nul.yes);
    EXPECT_TRUE(nul.channel == AuthChannel::Serial);

    // COM1 bytes queued before the prompt are flushed, not counted.
    Reset();
    g_com1.push_back('x');
    g_com1.push_back('\r');
    g_ps2.push_back('y');
    Type(kPs2, "REPROVISION\r", 3);
    const Confirm flushed = RunConfirm();
    EXPECT_TRUE(flushed.yes);
    EXPECT_TRUE(flushed.channel == AuthChannel::Local);
}

void TestNoUartStillReadsPs2()
{
    Reset();
    g_com1_present = false;
    Type(kPs2, "REPROVISION\r", 3);
    const Confirm c = RunConfirm();
    EXPECT_TRUE(c.yes);
    EXPECT_TRUE(c.channel == AuthChannel::Local);
    EXPECT_TRUE(g_now < 100); // answered, not timed out

    Reset();
    g_com1_present = false;
    Type(kPs2, "correct horse\r", 3);
    char out[kPassphraseMaxChars + 1];
    std::memset(out, 0x55, sizeof(out));
    u32 len = 0;
    EXPECT_TRUE(SealPromptUnlock(nullptr, 1, out, sizeof(out), &len));
    EXPECT_EQ(len, 13u);
    EXPECT_STREQ(out, "correct horse");
    EXPECT_TRUE(g_serial_out.find("correct horse") == std::string::npos); // never echoed

    // Keys typed before the prompt never leak into the passphrase, even
    // when a release byte sits between them (the flush runs to an empty
    // ring, not to the first 0 from Ps2KeyboardTryReadChar).
    Reset();
    g_com1_present = false;
    g_ps2.push_back('x');
    g_ps2.push_back('\0'); // the release of `x`
    g_ps2.push_back('y');
    Type(kPs2, "correct horse\r", 3);
    std::memset(out, 0x55, sizeof(out));
    EXPECT_TRUE(SealPromptUnlock(nullptr, 1, out, sizeof(out), &len));
    EXPECT_STREQ(out, "correct horse");
    EXPECT_EQ(len, 13u);
}

void TestTimeoutAndAbortWipe()
{
    Reset();
    Type(kPs2, "partialpass", 3);
    char out[kPassphraseMaxChars + 1];
    std::memset(out, 0x55, sizeof(out));
    u32 len = 77;
    EXPECT_FALSE(SealPromptUnlock(nullptr, 1, out, sizeof(out), &len));
    EXPECT_EQ(len, 0u);
    EXPECT_TRUE(AllZero(out, sizeof(out)));
    EXPECT_TRUE(g_now >= kTimeoutTicks); // ran to the deadline

    // No UART and nobody typing: also a clean timeout.
    Reset();
    g_com1_present = false;
    std::memset(out, 0x55, sizeof(out));
    EXPECT_FALSE(SealPromptUnlock(nullptr, 1, out, sizeof(out), &len));
    EXPECT_TRUE(AllZero(out, sizeof(out)));

    // An empty line and Ctrl-C end the prompt early, wiped.
    Reset();
    Type(kPs2, "\r", 3);
    std::memset(out, 0x55, sizeof(out));
    EXPECT_FALSE(SealPromptUnlock(nullptr, 1, out, sizeof(out), &len));
    EXPECT_TRUE(AllZero(out, sizeof(out)));
    EXPECT_TRUE(g_now < 100);

    Reset();
    Type(kPs2, "secretpa\x03", 3);
    std::memset(out, 0x55, sizeof(out));
    EXPECT_FALSE(SealPromptUnlock(nullptr, 1, out, sizeof(out), &len));
    EXPECT_TRUE(AllZero(out, sizeof(out)));

    // A timed-out confirmation is no confirmation and never Local.
    Reset();
    Type(kPs2, "REPROVISION", 3);
    const Confirm c = RunConfirm();
    EXPECT_FALSE(c.yes);
    EXPECT_TRUE(c.channel == AuthChannel::Serial);
}

void TestOverLongInput()
{
    // Exact-size heap buffer: ASan reports any write past it.
    Reset();
    Type(kPs2, std::string(200, 'a') + "\r", 3);
    std::vector<char> out(kPassphraseMaxChars + 1, 0x55);
    u32 len = 0;
    EXPECT_TRUE(SealPromptUnlock(nullptr, 1, out.data(), static_cast<u32>(out.size()), &len));
    EXPECT_EQ(len, kPassphraseMaxChars + 1);
    EXPECT_EQ(std::strlen(out.data()), static_cast<std::size_t>(kPassphraseMaxChars));

    // A buffer smaller than the maximum still stops at its own end.
    Reset();
    Type(kPs2, "abcdefghijklmnopqrstuvwxyz\r", 3);
    std::vector<char> small(16, 0x55);
    EXPECT_TRUE(SealPromptUnlock(nullptr, 1, small.data(), static_cast<u32>(small.size()), &len));
    EXPECT_EQ(len, kPassphraseMaxChars + 1);
    EXPECT_EQ(std::strlen(small.data()), static_cast<std::size_t>(15));

    // The new-passphrase prompt rejects it (three rounds) and wipes.
    Reset();
    for (u32 round = 0; round < 3; ++round)
        Type(kPs2, std::string(130, 'b') + "\r", 3 + round * 1000);
    std::vector<char> chosen(kPassphraseMaxChars + 1, 0x55);
    EXPECT_FALSE(SealPromptNewPassphrase(chosen.data(), static_cast<u32>(chosen.size()), &len));
    EXPECT_EQ(len, 0u);
    EXPECT_TRUE(AllZero(chosen.data(), chosen.size()));
    u32 length_warns = 0;
    for (const std::string& w : g_warns)
    {
        if (w == "boot passphrase must be 8-128 characters")
            ++length_warns;
    }
    EXPECT_EQ(length_warns, 3u);

    // An over-long REPROVISION line is not a confirmation.
    Reset();
    Type(kPs2, "REPROVISION" + std::string(150, 'N') + "\r", 3);
    const Confirm c = RunConfirm();
    EXPECT_FALSE(c.yes);
}

void TestNewPassphraseRoundTrip()
{
    Reset();
    g_com1_present = false;
    Type(kPs2, "longenough1\r", 3);
    Type(kPs2, "longenough1\r", 500);
    std::vector<char> chosen(kPassphraseMaxChars + 1, 0x55);
    u32 len = 0;
    EXPECT_TRUE(SealPromptNewPassphrase(chosen.data(), static_cast<u32>(chosen.size()), &len));
    EXPECT_EQ(len, 11u);
    EXPECT_STREQ(chosen.data(), "longenough1");
}

} // namespace

int main()
{
    TestAllPs2LineIsLocal();
    TestAnyCom1ByteIsSerial();
    TestNoUartStillReadsPs2();
    TestTimeoutAndAbortWipe();
    TestOverLongInput();
    TestNewPassphraseRoundTrip();
    return duetos_host_test::finish_main("seal_console_sc");
}
