/*
 * Serial-input pump.
 *
 * Takes COM1's incoming bytes and translates them into the
 * same kernel-shell API the PS/2 keyboard reader feeds (ShellFeedChar
 * / ShellBackspace / ShellSubmit / ShellHistoryPrev / ShellHistoryNext
 * / ShellTabComplete / ShellInterrupt). With this in place, a headless
 * QEMU run with `-serial stdio` is a real interactive session: bytes
 * the operator types at the host terminal arrive on COM1, get cooked
 * into shell input, and the shell's responses land back on the same
 * COM1 stream the operator was already watching.
 *
 * Waking up:
 *   The UART's receive interrupt (ISA IRQ 4) buffers the bytes and wakes
 *   this task (arch::SerialRxStart, drivers/irq_poll_gate.h). COM1 is the
 *   CI control channel, so the sleep keeps a 1 s safety timeout: a lost
 *   interrupt costs at most that, once, and then the task polls every tick
 *   until interrupts are seen again. Without a UART the task is not started.
 *
 * Terminal protocol cooked here:
 *   - 0x0D CR or 0x0A LF                  -> ShellSubmit
 *   - 0x7F DEL or 0x08 BS                 -> ShellBackspace
 *   - 0x09 HT                             -> ShellTabComplete
 *   - 0x03 ETX (Ctrl-C)                   -> ShellInterrupt; while a command
 *     runs on this task, SerialInterruptPoll finds it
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
 * core::main right after the PS/2 kbd reader. Owns no shared state;
 * g_ahead is touched by that task only.
 *
 * Subsystem isolation: this file lives in the kernel proper. Win32
 * and Linux subsystems do not touch the shell line buffer; userland
 * stdin focus has its own path (ProcessFeedStdinFocusChar) and stays
 * routed off PS/2.
 */

#include "core/serial_input.h"

#include "arch/x86_64/serial.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/irq_poll_gate.h"
#include "drivers/video/console.h"
#include "drivers/video/widget.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "security/login.h"
#include "shell/shell.h"
#include "shell/shell_interrupt.h"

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

// Bytes SerialInterruptPoll received while a command ran, for the pump.
// Twice the receive ring, so that a paste longer than a command loses less
// than it did when the bytes stayed there.
constexpr u32 kAheadBytes = 2048;
constinit u8 g_ahead[kAheadBytes] = {};
constinit u32 g_ahead_first = 0;
constinit u32 g_ahead_count = 0;
constinit u64 g_ahead_dropped = 0;

// The next byte for the pump, or -1.
i32 NextByte()
{
    if (g_ahead_count == 0)
        return arch::SerialRxTake();
    const u8 byte = g_ahead[g_ahead_first];
    g_ahead_first = (g_ahead_first + 1) % kAheadBytes;
    --g_ahead_count;
    return byte;
}

// ShellInterruptPollFn: a command typed on COM1 runs on this task, so nobody
// else reads the Ctrl+C typed after it. The other bytes are kept in order.
bool SerialInterruptPoll()
{
    // At the login gate 0x03 is no input at all (HandleByte).
    if (LoginIsActive())
        return false;
    // Bounded: a sender that never pauses must not hold the command here.
    for (u32 i = 0; i < kAheadBytes; ++i)
    {
        const i32 byte = arch::SerialRxTake();
        if (byte < 0)
            return false;
        if (byte == 0x03)
            return true;
        if (g_ahead_count < kAheadBytes)
        {
            g_ahead[(g_ahead_first + g_ahead_count) % kAheadBytes] = static_cast<u8>(byte);
            ++g_ahead_count;
        }
        else
        {
            ++g_ahead_dropped;
        }
    }
    return false;
}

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

namespace irq_poll = ::duetos::drivers::irq_poll;

constinit irq_poll::Gate g_rx_gate = {};

void SerialRxNotify()
{
    irq_poll::GateSignalIrq(g_rx_gate);
}

void SerialInputThread(void*)
{
    // Asleep for as long as nobody types, which is not a hang.
    sched::SchedExemptCurrentFromHungTask();
    if (!ShellInterruptRegisterReader(&SerialInterruptPoll))
        KLOG_WARN("core/serial-input", "no slot for the Ctrl+C check of commands typed on COM1");
    const bool irq_bound = arch::SerialRxStart(&SerialRxNotify);
    irq_poll::GateOpen(g_rx_gate, irq_bound);
    if (irq_bound)
        KLOG_INFO("core/serial-input", "COM1 receive interrupt armed");
    else
        KLOG_WARN("core/serial-input", "COM1 receive interrupt not routed - polling every tick");
    EscState esc = EscState::Idle;
    u64 reported_drops = 0;
    for (;;)
    {
        // Drain every pending byte before sleeping: a paste of
        // "policy show\n" arrives in one burst, and the shell should
        // see the line in one wakeup.
        irq_poll::GateBeginPass(g_rx_gate);
        bool any = false;
        for (i32 b = NextByte(); b >= 0; b = NextByte())
        {
            any = true;
            HandleByte(static_cast<u8>(b), esc);
        }
        const u64 drops = arch::SerialRxDropped() + g_ahead_dropped;
        if (drops != reported_drops)
        {
            KLOG_WARN_V("core/serial-input", "COM1 input lost, reader too slow; bytes", drops - reported_drops);
            reported_drops = drops;
        }
        irq_poll::GateSleep(g_rx_gate, any, "core/serial-input");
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
    if (!arch::SerialUartPresent())
    {
        KLOG_INFO("core/serial-input", "no UART answers at COM1 - input pump not started");
        return;
    }
    sched::SchedCreate(SerialInputThread, nullptr, "serial-input");
}

} // namespace duetos::core
