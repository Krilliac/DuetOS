#include "security/seal_console.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "crypto/wipe.h"
#include "drivers/input/ps2kbd.h"
#include "log/klog.h"
#include "security/auth.h"
#include "security/seal_key.h"
#include "time/tick.h"

/*
 * Boot console prompts of the sealed auth store (see seal_console.h).
 * Stateless; every secret buffer is wiped before return.
 */

namespace duetos::security
{

namespace
{

using seal::kPassphraseMaxChars;
using seal::kPassphraseMinChars;

constexpr u64 kPromptTimeoutTicks = 60 * time::kTickHz;
constexpr u32 kNewPassphraseTries = 3;

constexpr u16 kCom1LineStatus = arch::kCom1Port + 5;
constexpr u8 kLsrDataReady = 0x01;
// No UART decodes 0x3F8: the floating ISA bus reads all ones, so "data
// ready" would look set forever. A real 16550 never reports every LSR bit
// at once outside a sustained line error, whose byte is junk anyway.
constexpr u8 kLsrNoUart = 0xFF;

// One received COM1 byte (0..255), or -1 when there is none or no UART.
// Checked on every read, so a machine without COM1 never feeds 0xFF bytes
// into a line and never marks one serial.
i32 Com1TryRead()
{
    const u8 lsr = arch::Inb(kCom1LineStatus);
    if (lsr == kLsrNoUart || (lsr & kLsrDataReady) == 0)
        return -1;
    return arch::Inb(arch::kCom1Port);
}

// Drain both input channels so nothing typed before the prompt counts.
void FlushInput()
{
    for (u32 i = 0; i < 512; ++i)
    {
        bool any = false;
        if (Com1TryRead() >= 0)
            any = true;
        if (drivers::input::Ps2KeyboardTryReadChar() != 0)
            any = true;
        if (!any)
            return;
    }
}

// The line being typed. `out` (cap bytes) is caller-owned; FeedSecretChar
// never writes past out[cap - 1] and keeps one byte for the terminator.
struct SecretLine
{
    char* out;
    u32 cap;
    u32 len;
    bool too_long;
    bool serial_byte; // any byte of this line (Enter included) came from COM1
};

enum class LineStep : u8
{
    More,  // keep reading
    Done,  // Enter on a non-empty (or over-long) line
    Abort, // Enter on an empty line, or Ctrl-C
};

LineStep FeedSecretChar(SecretLine& line, char c)
{
    if (c == '\r' || c == '\n')
        return (line.len == 0 && !line.too_long) ? LineStep::Abort : LineStep::Done;
    if (c == 0x03)
        return LineStep::Abort;
    if ((c == 0x08 || c == 0x7F) && line.len > 0)
    {
        --line.len;
        line.out[line.len] = '\0';
    }
    else if (c >= 0x20 && c <= 0x7E)
    {
        if (line.len + 1 < line.cap && line.len < kPassphraseMaxChars)
            line.out[line.len++] = c;
        else
            line.too_long = true;
    }
    return LineStep::More;
}

// One line from COM1 or the PS/2 keyboard, not echoed. False on timeout,
// an empty line or Ctrl-C (the caller stops asking). `*from_serial` (when
// non-null) is set when any byte of the returned line came from COM1. Input past
// kPassphraseMaxChars is consumed and reported as over-long. Every pass reads
// one byte from each source (COM1 first), so a busy or absent UART never
// starves the keyboard. Busy-waits with `pause`: the boot task must never
// yield (see the guard prompt).
// GAP: the keyboard half reads the raw i8042 (PS/2) scancode ring only - USB
// HID is not up at this boot stage - so only a PS/2 or i8042-emulated
// keyboard can answer: the prompt times out to RAM-only on USB-only TPM-less
// machines, and a USB-only TPM machine that lost SEALKEY.DAT cannot confirm a
// re-provision - revisit with the kernel-owned console input queue the guard
// prompt waits for too.
bool ReadSecretLine(char* out, u32 cap, u32* out_len, bool* from_serial = nullptr)
{
    FlushInput();
    SecretLine line{out, cap, 0, false, false};
    const u64 deadline = arch::TimerTicks() + kPromptTimeoutTicks;
    for (;;)
    {
        LineStep step = LineStep::More;
        const i32 serial = Com1TryRead();
        if (serial >= 0)
        {
            line.serial_byte = true;
            step = FeedSecretChar(line, static_cast<char>(serial));
        }
        // A COM1 byte that ended the line leaves the keyboard's next byte queued.
        if (step == LineStep::More)
        {
            const char key = drivers::input::Ps2KeyboardTryReadChar();
            if (key != 0)
                step = FeedSecretChar(line, key);
        }
        if (step == LineStep::Done)
        {
            out[line.len] = '\0';
            *out_len = line.too_long ? (kPassphraseMaxChars + 1) : line.len;
            if (from_serial != nullptr)
                *from_serial = line.serial_byte;
            arch::SerialWrite("\n");
            return true;
        }
        if (step == LineStep::Abort)
            break;
        if (arch::TimerTicks() >= deadline)
            break;
        asm volatile("pause" ::: "memory"); // clang/GCC: the kernel is never built with MSVC
    }
    crypto::VolatileZero(out, cap);
    *out_len = 0;
    arch::SerialWrite("\n");
    return false;
}

} // namespace

bool SealPromptUnlock(void*, u32 attempt, char* out, u32 cap, u32* out_len)
{
    if (attempt > 1)
        KLOG_WARN("seal", "wrong boot passphrase");
    KLOG_WARN_V("seal", "boot passphrase required to unlock the auth store; attempt (of 5)", attempt);
    // Fixed sentinel for scripted consoles (tools/test/seal-passphrase-smoke.sh).
    arch::SerialWrite("[seal] boot passphrase: ");
    return ReadSecretLine(out, cap, out_len);
}

bool SealPromptNewPassphrase(char* out, u32 cap, u32* out_len)
{
    char again[kPassphraseMaxChars + 1];
    for (u32 attempt = 0; attempt < kNewPassphraseTries; ++attempt)
    {
        KLOG_WARN("seal", "no TPM: choose a boot passphrase (8-128 characters) to protect the accounts on disk");
        arch::SerialWrite("[seal] new boot passphrase: ");
        u32 len = 0;
        if (!ReadSecretLine(out, cap, &len))
            break;
        if (len < kPassphraseMinChars || len > kPassphraseMaxChars)
        {
            KLOG_WARN("seal", "boot passphrase must be 8-128 characters");
            crypto::VolatileZero(out, cap);
            continue;
        }
        arch::SerialWrite("[seal] repeat boot passphrase: ");
        u32 again_len = 0;
        if (!ReadSecretLine(again, sizeof(again), &again_len))
        {
            crypto::VolatileZero(out, cap);
            break;
        }
        const bool same = seal::SealPassphraseEqual(out, len, again, again_len);
        crypto::VolatileZero(again, sizeof(again));
        if (same)
        {
            *out_len = len;
            return true;
        }
        KLOG_WARN("seal", "the two boot passphrases differ");
        crypto::VolatileZero(out, cap);
    }
    crypto::VolatileZero(again, sizeof(again));
    *out_len = 0;
    return false;
}

bool SealConfirmReprovision(core::AuthChannel* channel)
{
    *channel = core::AuthChannel::Serial; // until a whole line arrived on PS/2
    KLOG_WARN("seal", "sealkey=reprovision: a new install root key discards the old SEALKEY.DAT and AUTH.DUE and "
                      "every account in them");
    arch::SerialWrite("[seal] type REPROVISION to start a new auth store: ");
    char line[kPassphraseMaxChars + 1];
    u32 len = 0;
    bool from_serial = true;
    const bool got = ReadSecretLine(line, sizeof(line), &len, &from_serial);
    const bool yes = got && seal::SealPassphraseEqual(line, len, "REPROVISION", sizeof("REPROVISION") - 1);
    if (got && !from_serial)
        *channel = core::AuthChannel::Local;
    crypto::VolatileZero(line, sizeof(line));
    return yes;
}

} // namespace duetos::security
