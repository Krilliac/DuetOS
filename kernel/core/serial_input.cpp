/*
 * Serial-input pump.
 *
 * Polls COM1's RBR for incoming bytes and translates them into the
 * same kernel-shell API the PS/2 keyboard reader feeds (ShellFeedChar
 * / ShellBackspace / ShellSubmit / ShellHistoryPrev / ShellHistoryNext
 * / ShellTabComplete / ShellInterrupt). With this in place, a headless
 * QEMU run with `-serial stdio` is a real interactive session: bytes
 * the operator types at the host terminal arrive on COM1, get cooked
 * into shell input, and the shell's responses land back on the same
 * COM1 stream the operator was already watching.
 *
 * Why a polling thread and not an IRQ:
 *   The 16550 IRQ path needs IDT plumbing + IOAPIC routing + the
 *   serial output side coordinating against an IRQ that can fire
 *   mid-write. Polling at 50 Hz (one wake per ~20 ms) is well below
 *   any keystroke rate a human can produce, costs one INB per poll
 *   when idle, and shares zero state with the write path.
 *
 * Terminal protocol cooked here:
 *   - 0x0D CR or 0x0A LF                  -> ShellSubmit
 *   - 0x7F DEL or 0x08 BS                 -> ShellBackspace
 *   - 0x09 HT                             -> ShellTabComplete
 *   - 0x03 ETX (Ctrl-C)                   -> ShellInterrupt
 *   - 0x1B [ A / 0x1B [ B (arrow up/down) -> ShellHistoryPrev / Next
 *   - 0x1B [ C / 0x1B [ D                 -> swallowed (right/left)
 *   - 0x20..0x7E printable ASCII          -> ShellFeedChar
 *   - everything else                     -> dropped
 *
 * The escape-sequence state machine is intentionally tiny: ESC starts
 * a 3-byte capture window; if the next byte isn't '[', the ESC is
 * dropped and the byte is reprocessed as a fresh input. If the
 * captured triplet doesn't match a known sequence, all three bytes are
 * dropped. Real terminals send much more (function keys, mouse, OSC,
 * bracketed paste, ...) — none of it is meaningful to the v0 shell,
 * so dropping is correct.
 *
 * Login gate: while LoginIsActive() every inbound byte is auth
 * input, cooked into a key code and routed to LoginFeedKey — never
 * to the shell. This mirrors the PS/2 kbd-reader's gate so the
 * serial console is not a pre-authentication shell bypass. See
 * HandleByte.
 *
 * Thread context: kernel task created by `SerialInputStart` from
 * core::main right after the PS/2 kbd reader. Owns no shared state.
 *
 * Subsystem isolation: this file lives in the kernel proper. Win32
 * and Linux subsystems do not touch the shell line buffer; userland
 * stdin focus has its own path (ProcessFeedStdinFocusChar) and stays
 * routed off PS/2.
 */

#include "core/serial_input.h"

#include "arch/x86_64/serial.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/console.h"
#include "drivers/video/widget.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "security/login.h"
#include "shell/shell.h"

namespace duetos::core
{

namespace
{

// Small ESC-sequence state machine. Two states:
//   0: idle — every byte is processed as a fresh input.
//   1: saw 0x1B, awaiting '[' or some other CSI introducer.
//   2: saw "ESC [", awaiting the final byte (A/B/C/D/...).
enum class EscState : u8
{
    Idle = 0,
    AfterEsc = 1,
    AfterCsi = 2,
};

void HandleByte(u8 byte, EscState& esc)
{
    // Login gate has absolute priority. While a session isn't
    // open the PS/2 kbd-reader (kernel/core/main.cpp) routes every
    // keystroke into LoginFeedKey and never lets it reach the
    // shell. The serial pump MUST enforce the same gate — without
    // this, anyone on COM1 (QEMU `-serial stdio`, a real UART, a
    // BMC/serial-over-LAN console) gets a fully interactive kernel
    // shell with the login screen still up, i.e. a complete
    // pre-authentication bypass. Cook the byte into a login key
    // code and feed LoginFeedKey under the compositor lock so the
    // GUI gate's framebuffer paint doesn't race the ui-ticker
    // (same discipline as the PS/2 path).
    if (LoginIsActive())
    {
        // History/cursor CSI navigation is meaningless at the gate;
        // never leave the ESC machine half-open across the gate.
        esc = EscState::Idle;
        u16 code;
        if (byte == '\r' || byte == '\n')
        {
            code = drivers::input::kKeyEnter;
        }
        else if (byte == 0x7F || byte == 0x08)
        {
            code = drivers::input::kKeyBackspace;
        }
        else if (byte == 0x09)
        {
            code = drivers::input::kKeyTab;
        }
        else if (byte >= 0x20 && byte <= 0x7E)
        {
            code = byte;
        }
        else
        {
            // ESC, NUL, other C0 controls — nothing to type at the
            // login form. Drop without touching the shell.
            return;
        }
        drivers::video::CompositorLock();
        LoginFeedKeyFromSerial(code);
        drivers::video::CompositorUnlock();
        return;
    }

    switch (esc)
    {
    case EscState::Idle:
        break;
    case EscState::AfterEsc:
        if (byte == '[')
        {
            esc = EscState::AfterCsi;
            return;
        }
        // Lone ESC followed by a non-'[': drop the ESC, fall
        // through and reprocess this byte as fresh input.
        esc = EscState::Idle;
        break;
    case EscState::AfterCsi:
        if (byte == 'A')
        {
            ShellSerialEditScope serial_edit;
            ShellHistoryPrev();
        }
        else if (byte == 'B')
        {
            ShellSerialEditScope serial_edit;
            ShellHistoryNext();
        }
        // 'C' (right) and 'D' (left) — swallowed; v0 shell has
        // no intra-line cursor. Other CSI finals (~, R, ...) also
        // drop here.
        esc = EscState::Idle;
        return;
    }

    if (byte == 0x1B)
    {
        esc = EscState::AfterEsc;
        return;
    }

    if (byte == '\r' || byte == '\n')
    {
        // The line runs on this task, bound as Serial input for as long
        // as it runs, so channel-sensitive commands (login / su open a
        // Serial session; unlock --auth-store needs a Serial session) see
        // where it was typed (security/auth.h AuthTaskChannelBind). No free
        // binding: refuse rather than run it as local input.
        const u64 task_id = sched::CurrentTaskId();
        if (!AuthTaskChannelBind(task_id, AuthChannel::Serial))
        {
            arch::SerialWrite("\nserial-input: input channel table full, line not run\n");
            return;
        }
        ShellSubmit();
        AuthTaskChannelUnbind(task_id);
        return;
    }

    if (byte == 0x7F || byte == 0x08)
    {
        ShellSerialEditScope serial_edit;
        ShellBackspace();
        return;
    }

    if (byte == 0x09)
    {
        ShellSerialEditScope serial_edit;
        ShellTabComplete();
        return;
    }

    if (byte == 0x03)
    {
        ShellInterrupt();
        return;
    }

    if (byte >= 0x20 && byte <= 0x7E)
    {
        // The keyboard shares this line buffer: every COM1 edit is
        // bracketed (marked before and after, counted while open), so a
        // local Enter still runs the line as Serial (shell.h).
        ShellSerialEditScope serial_edit;
        ShellFeedChar(static_cast<char>(byte));
        return;
    }

    // Anything else (NUL, other C0 controls, raw 8-bit) — drop.
}

void SerialInputThread(void*)
{
    EscState esc = EscState::Idle;
    for (;;)
    {
        // Drain any pending bytes before yielding. The 16550 has a
        // 16-byte FIFO and a paste of "policy show\n" arrives in one
        // burst — process the whole burst per wakeup so the shell
        // sees the line atomically rather than across two ticks.
        for (;;)
        {
            const i32 b = arch::SerialReadByteNonblocking();
            if (b < 0)
            {
                break;
            }
            HandleByte(static_cast<u8>(b), esc);
        }
        // 50 Hz wake rate — half a tick at the 100 Hz scheduler
        // base. Comfortably faster than a human types, low enough
        // that idle CPU draw from this thread is negligible.
        sched::SchedSleepTicks(2);
    }
}

} // namespace

void SerialInputStart()
{
    // Mirror the shell-console scrollback to COM1 so the operator
    // sees command responses on the same stream they're typing
    // into. Without this, output is framebuffer-only — invisible
    // under `-display none`.
    drivers::video::ConsoleEnableSerialMirror(true);
    sched::SchedCreate(SerialInputThread, nullptr, "serial-input");
}

} // namespace duetos::core
