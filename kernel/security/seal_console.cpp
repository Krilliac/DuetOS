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

// Drain both input channels so nothing typed before the prompt counts.
void FlushInput()
{
    for (u32 i = 0; i < 512; ++i)
    {
        bool any = false;
        if ((arch::Inb(arch::kCom1Port + 5) & 0x01) != 0)
        {
            (void)arch::Inb(arch::kCom1Port);
            any = true;
        }
        if (drivers::input::Ps2KeyboardTryReadChar() != 0)
            any = true;
        if (!any)
            return;
    }
}

// One line from COM1 or the PS/2 keyboard, not echoed. False on timeout,
// an empty line or Ctrl-C (the caller stops asking). `*from_serial` (when
// non-null) is set when any byte of the returned line came from COM1. Input past
// kPassphraseMaxChars is consumed and reported as over-long. Busy-waits with
// `pause`: the boot task must never yield (see the guard prompt).
// GAP: reads the raw PS/2 ring only, so a USB (HID) keyboard cannot answer
// and the prompt times out to RAM-only on USB-only TPM-less machines -
// revisit with the kernel-owned console input queue the guard prompt waits
// for too.
bool ReadSecretLine(char* out, u32 cap, u32* out_len, bool* from_serial = nullptr)
{
    FlushInput();
    bool serial_byte = false;
    const u64 deadline = arch::TimerTicks() + kPromptTimeoutTicks;
    u32 len = 0;
    bool too_long = false;
    for (;;)
    {
        char c = 0;
        if ((arch::Inb(arch::kCom1Port + 5) & 0x01) != 0)
        {
            c = static_cast<char>(arch::Inb(arch::kCom1Port));
            serial_byte = true;
        }
        else
        {
            c = drivers::input::Ps2KeyboardTryReadChar();
        }
        if (c == '\r' || c == '\n')
        {
            if (len == 0 && !too_long)
                break; // empty line: skip
            out[len] = '\0';
            *out_len = too_long ? (kPassphraseMaxChars + 1) : len;
            if (from_serial != nullptr)
                *from_serial = serial_byte;
            arch::SerialWrite("\n");
            return true;
        }
        if (c == 0x03)
            break;
        if ((c == 0x08 || c == 0x7F) && len > 0)
        {
            --len;
            out[len] = '\0';
        }
        else if (c >= 0x20 && c <= 0x7E)
        {
            if (len + 1 < cap && len < kPassphraseMaxChars)
                out[len++] = c;
            else
                too_long = true;
        }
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
