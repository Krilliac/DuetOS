/*
 * DuetOS — kernel shell: implementation.
 *
 * Companion to shell.h — see there for the v0 scope (line-edit
 * model, command list, intentional limits like single global
 * line buffer, no piping).
 *
 * WHAT
 *   Reads keystrokes from the keyboard input thread, edits a
 *   line buffer, and on Enter dispatches to a fixed command
 *   table. Output goes to the framebuffer console (and to
 *   serial when the framebuffer is unavailable, e.g. early
 *   boot or headless).
 *
 * HOW
 *   Two-tier dispatch:
 *     1. Built-in commands matched by `CommandIs(line, "name")`
 *        in a long if/else chain near `ShellExecute`. Each
 *        command body inlines its own argument parsing — no
 *        argv tokeniser.
 *     2. External commands aren't supported in v0. An unknown
 *        first token prints "command not found" and returns.
 *
 *   Output helpers (WriteU64Dec, WriteU64Hex, etc.) live near
 *   the top — they're used by every command body. Section
 *   banners (`// === network commands`, `// === inspect`,
 *   `// === graphics`) group commands by domain so reading
 *   the file top-to-bottom finds related commands together.
 *
 * WHY THIS FILE IS HUGE (~9.5K LINES)
 *   The shell is the user's primary debug surface. Every
 *   subsystem grows a few `command` entries to expose state
 *   (`pci`, `acpi`, `mem`, `windows`, `ifconfig`, `ext4`,
 *   `nvme`, `inspect`, ...). At ~75-100 commands, each 30-150
 *   lines of body, the file naturally grows past the 500-line
 *   anti-bloat threshold. Splitting commands into per-domain
 *   TUs is on the table once a real text editor / pipe layer
 *   exists; until then, `Ctrl+F help` plus the section banners
 *   keep navigation tractable.
 */

#include "shell/shell.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/rtc.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smbios.h"
#include "arch/x86_64/smp.h"
#include "arch/x86_64/thermal.h"
#include "arch/x86_64/timer.h"
#include "acpi/acpi.h"
#include "drivers/audio/pcspk.h"
#include "drivers/gpu/bochs_vbe.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/net/net.h"
#include "drivers/pci/pci.h"
#include "drivers/usb/cdc_ecm.h"
#include "drivers/usb/rndis.h"
#include "drivers/power/power.h"
#include "net/stack.h"
#include "net/wifi.h"
#include "drivers/storage/block.h"
#include "drivers/video/console.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "fs/fat32.h"
#include "subsystems/graphics/graphics.h"
#include "subsystems/translation/translate.h"
#include "fs/gpt.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "debug/breakpoints.h"
#include "debug/probes.h"
#include "debug/inspect.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "sched/sched.h"
#include "security/attack_sim.h"
#include "security/guard.h"
#include "loader/elf_loader.h"
#include "diag/hexdump.h"
#include "diag/cleanroom_trace.h"
#include "diag/crprobe.h"
#include "loader/firmware_loader.h"
#include "security/auth.h"
#include "diag/kdbg.h"
#include "log/klog.h"
#include "security/login.h"
#include "util/symbols.h"
#include "proc/process.h"
#include "util/random.h"
#include "power/reboot.h"
#include "diag/runtime_checker.h"
#include "apps/terminal.h"
#include "crypto/wipe.h"
#include "shell/shell_depth.h"
#include "shell/shell_internal.h"
#include "shell/shell_pipe.h"
#include "shell/shell_secret_line.h"
#include "sync/spinlock.h"

namespace duetos::core
{

// Hoist the per-domain Cmd* handlers from the shell sibling TUs
// (shell_security.cpp, ...) back into this TU's outer namespace
// so the dispatch chain in Dispatch() keeps reading like the
// in-TU layout the file used to have.
using namespace shell::internal;

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

// kInputMax / kHistoryCap + StrEq / StrStartsWith moved to
// shell_internal.h. The history ring (g_history* + HistoryPush /
// HistoryAt / HistoryExpand) and the live input buffer (g_input /
// g_len / g_interrupt + ReplaceLine) live in shell_state.cpp.

// WriteU64Dec / WriteU8TwoDigits / WriteU64Hex / WriteI64Dec
// moved to shell_format.cpp; declared in shell_internal.h.

// CmdHelp / CmdWindows / CmdTheme + ApplyThemeAndRepaint /
// CmdWhich / CmdTime / CmdSource / CmdSysinfo / CmdRepeat /
// CmdRebootNow / CmdHaltNow + the
// Prompt + Tokenize / kMaxArgs helpers + the Dispatch entry
// point all moved to shell_dispatch.cpp. Dispatch and Prompt
// are declared cross-TU in shell_internal.h so this TU's public
// ShellInit / ShellSubmit wrappers can still reach them.

} // namespace

constinit bool g_redraw_suppressed = false;
constinit duetos::drivers::video::ConsoleSessionId g_shell_session = duetos::drivers::video::kConsoleSessionDefault;
constinit bool g_shell_self_test_passed = false;
// Some COM1 byte edited the current line (ShellSerialEditScope); read and
// cleared at submit / discard. `g_serial_edits` counts COM1 edits in
// progress. Atomic (seq_cst): the pump and keyboard tasks differ.
constinit bool g_line_from_serial = false;
constinit u32 g_serial_edits = 0;
// The same pair for a Remote line (ShellRemoteEditScope): some input the drsh
// desktop channel injected edited the current line. `g_session_line_remote`
// parks the mark with a console session's saved line (guarded by
// g_history_lock). Remote-touched lines are never stored in history, so there
// are no per-entry Remote origin bits.
constinit bool g_line_from_remote = false;
constinit u32 g_remote_edits = 0;
constinit bool g_session_line_remote[kOriginSessions] = {};
// Per-session parking of the line mark and the history origin bits lives in
// shell_state.cpp (HistoryOriginSwitchLocked / HistoryOriginFallbackLocked).
static_assert(duetos::drivers::video::kMaxMuxSessions == kOriginSessions,
              "origin marks are parked per console mux session");
static_assert(duetos::drivers::video::kConsoleSessionDefault == 0u, "HistoryOriginFallbackLocked loads session 0");

static_assert(duetos::drivers::video::kMuxLineEditCap == kInputMax, "console_mux line cap must match shell kInputMax");
static_assert(duetos::drivers::video::kMuxHistoryDepth == kHistoryCap,
              "console_mux history depth must match shell kHistoryCap");

void ShellInit()
{
    duetos::drivers::video::ConsoleMuxInit();
    // AuthDeleteUser of the logged-in account ends its session without a logout: wipe the same residue.
    duetos::core::AuthSetSessionWipeHook(&ShellHistorySecureWipe);
    // Pipe stages publish private tmpfs files keyed by the calling task's
    // chain (shell_pipe.h); without this, TmpFsWritePrivate refuses.
    duetos::fs::TmpFsSetCallerKeyFn(&ShellChainKey);
    g_shell_session = duetos::drivers::video::kConsoleSessionDefault;
    (void)duetos::drivers::video::ConsoleSetActiveSession(g_shell_session);

    ConsoleWriteln("");

    // Print /etc/motd if present — human-facing welcome text,
    // replaces the tiny "DUETOS SHELL" banner the earlier
    // version used. If the file is missing (e.g. a stripped
    // sandbox tree), fall back to the minimum one-liner.
    char scratch[duetos::fs::kTmpFsContentMax];
    const u32 motd_len = ReadFileToBuf("/etc/motd", scratch, sizeof(scratch));
    if (motd_len != static_cast<u32>(-1))
    {
        for (u32 i = 0; i < motd_len; ++i)
        {
            ConsoleWriteChar(scratch[i]);
        }
        if (motd_len == 0 || scratch[motd_len - 1] != '\n')
        {
            ConsoleWriteChar('\n');
        }
    }
    else
    {
        ConsoleWriteln("DUETOS SHELL v0   TYPE HELP FOR COMMANDS.");
    }

    // Auto-source /etc/profile. Effect is identical to the user
    // running `source /etc/profile` manually — sets any boot-time
    // aliases / prompt / env vars the distribution wants. Silent
    // no-op if the file doesn't exist. Goes through the dispatcher
    // (rather than calling CmdSource directly) so the latter can
    // stay TU-private to shell_dispatch.cpp.
    //
    // Under DUETOS_SHELL_SELFTEST the profile chain-sources
    // /etc/selftest.sh; the serial mirror isn't normally on yet
    // (SerialInputStart runs much later), so headless callers
    // would lose the markers. Pre-arm + restore the mirror around
    // the dispatch so the SELFTEST PASS/FAIL lines reach COM1.
    const auto* prof = duetos::fs::VfsLookup(duetos::fs::RamfsTrustedRoot(), "/etc/profile", 64);
    if (prof != nullptr && prof->type == duetos::fs::RamfsNodeType::kFile)
    {
#ifdef DUETOS_SHELL_SELFTEST
        duetos::drivers::video::ConsoleEnableSerialMirror(true);
#endif
        char source_line[] = "source /etc/profile";
        Dispatch(source_line);
#ifdef DUETOS_SHELL_SELFTEST
        duetos::drivers::video::ConsoleEnableSerialMirror(false);
#endif
    }

    Prompt();
}

// Caps ShellRedrawAfterLogLine to ONE redraw per prompt lifetime.
// Set to false when Prompt() draws a fresh prompt line (via
// ShellRedrawRearm); set to true once a log-burst redraw has fired.
// This ensures async klog chatter causes at most one prompt+buffer
// re-echo per prompt, preventing the "HDUETOS>HEDUETOS>HEL"
// prefix-leakage artifact (F-036) where every typed character
// triggered a re-arm and thus another redraw.
namespace
{

ShellSessionLiveView LiveSessionView()
{
    return ShellSessionLiveView{
        g_input,          &g_len,
        g_history,        &g_history_head,
        &g_history_count, &g_history_cursor,
        &g_shell_session, &g_redraw_suppressed,
    };
}

// Self-test helper: dispatch `line` with console capture into out[0..cap).
// False when the capture could not start (the line is then not run).
bool CaptureDispatch(char* line, char* out, u32 cap, u32* len)
{
    *len = 0u;
    const bool capturing = duetos::drivers::video::ConsoleBeginCapture(out, cap, len);
    if (capturing)
    {
        Dispatch(line);
    }
    duetos::drivers::video::ConsoleEndCapture();
    return capturing;
}

// True when `line`'s captured output starts with `want` and $? == want_exit.
bool CaptureStarts(char* line, const char* want, i32 want_exit)
{
    char out[160] = {};
    u32 len = 0u;
    if (!CaptureDispatch(line, out, static_cast<u32>(sizeof(out)), &len))
    {
        return false;
    }
    u32 k = 0u;
    while (want[k] != '\0' && k < len && out[k] == want[k])
    {
        ++k;
    }
    return want[k] == '\0' && ShellLastExit() == want_exit;
}

// True when `needle` occurs in the first `len` captured console bytes.
bool CaptureHas(const char* buf, u32 len, const char* needle)
{
    u32 nl = 0u;
    while (needle[nl] != '\0')
    {
        ++nl;
    }
    for (u32 i = 0u; i + nl <= len; ++i)
    {
        u32 k = 0u;
        while (k < nl && buf[i + k] == needle[k])
        {
            ++k;
        }
        if (k == nl)
        {
            return true;
        }
    }
    return false;
}

} // namespace

void ShellRedrawRearm()
{
    g_redraw_suppressed = false;
}

// LOCKING (B3): every write of the live line (g_input / g_len), and every read
// except two harmless g_len peeks named in shell_internal.h, runs under the
// leaf g_input_lock. The feeders below (and the completer's
// ExtendLine) take only that lock; the g_history_lock holders (ShellSubmit,
// ShellInterruptLine, ShellHistorySecureWipe, ShellSwitchSession,
// ShellActiveSession, SwapLiveInputLocked) take it inside their hold, one
// short scope per step, never across a DUETOS_SHELL_HOLD_POINT. So a COM1
// edit can still land between two steps of a holder (the serial-mark ordering
// in those functions covers that, and the host hold-point tests inject there),
// but never inside a step or inside another edit.
//
// Each edit reads g_len once, re-checks it against kInputMax, and writes the
// new length last. Before the lock, two backspaces on a one-character line
// (keyboard + COM1), or a backspace racing a line drop, took g_len from 0 to
// 0xFFFFFFFF, and the next ShellFeedChar wrote g_input[0xFFFFFFFF].
//
// The ordering the serial-mark argument needs (an edit's text is visible
// before its ShellSerialEditEnd mark) no longer depends on x86-64 TSO: the
// lock release orders the edit's stores before the seq_cst End store on any
// architecture.
//
// Echo happens after the lock is dropped (never hold a shell spinlock across
// ConsoleWrite*), from a private copy that is wiped afterwards.
void ShellFeedChar(char c)
{
    if (c < 0x20 || c > 0x7E)
    {
        return; // non-printable ignored — Enter/Backspace have dedicated entries
    }
    // Remote mark (L07): opened before the edit and closed after it, outside
    // the leaf g_input_lock (ShellRemoteEditBegin reads the auth channel
    // ledger under its own lock). A char dropped on a full line still opens
    // it, which can only over-mark the line Remote.
    ShellRemoteEditScope remote_edit;
    char snapshot[kInputMax];
    u32 new_len = 0;
    {
        duetos::sync::SpinLockGuard input_guard(g_input_lock);
        const u32 len = g_len;
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::FeedLenRead);
        if (len >= kInputMax - 1u)
        {
            return; // buffer full — silently drop trailing input
        }
        g_input[len] = c;
        new_len = len + 1u;
        g_len = new_len;
        for (u32 i = 0; i < new_len; ++i)
        {
            snapshot[i] = g_input[i];
        }
    }
    // Password / key arguments echo as `*`, so the plaintext never reaches
    // the console grid, the mux session scrollback or the COM1 mirror.
    const bool secret = new_len - 1u >= ShellSecretArgsStart(snapshot, new_len, &ShellSecretLookup);
    duetos::crypto::VolatileZero(snapshot, sizeof(snapshot));
    ConsoleWriteChar(secret ? '*' : c);
    // Do NOT re-arm g_redraw_suppressed here — re-arming on every
    // keystroke caused a prompt-prefix to leak into echo whenever
    // a background klog line fires (which is continuous in DuetOS).
    // The suppressor is re-armed once at Prompt() time only.
}

void ShellBackspace()
{
    // Remote mark: same placement rule as ShellFeedChar (outside the leaf
    // lock; a backspace on an empty line can only over-mark).
    ShellRemoteEditScope remote_edit;
    {
        duetos::sync::SpinLockGuard input_guard(g_input_lock);
        const u32 len = g_len;
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::BackspaceLenRead);
        if (len == 0 || len >= kInputMax)
        {
            return;
        }
        g_input[len - 1u] = '\0';
        g_len = len - 1u;
    }
    ConsoleWriteChar('\b');
    // Same reasoning as ShellFeedChar — no re-arm here.
}

void ShellSerialEditBegin()
{
    __atomic_fetch_add(&g_serial_edits, 1u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_line_from_serial, true, __ATOMIC_SEQ_CST);
}

void ShellSerialEditEnd()
{
    __atomic_store_n(&g_line_from_serial, true, __ATOMIC_SEQ_CST);
    __atomic_fetch_sub(&g_serial_edits, 1u, __ATOMIC_SEQ_CST);
}

bool ShellRemoteEditBegin()
{
    // Serial has its own mark (ShellSerialEditScope); every other non-Local
    // line counts as Remote, the lowest trust.
    const AuthChannel line = AuthTaskChannelOr(duetos::sched::CurrentTaskId(), AuthChannel::Local);
    if (line == AuthChannel::Local || line == AuthChannel::Serial)
    {
        return false;
    }
    __atomic_fetch_add(&g_remote_edits, 1u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_line_from_remote, true, __ATOMIC_SEQ_CST);
    return true;
}

void ShellRemoteEditEnd()
{
    __atomic_store_n(&g_line_from_remote, true, __ATOMIC_SEQ_CST);
    __atomic_fetch_sub(&g_remote_edits, 1u, __ATOMIC_SEQ_CST);
}

void ShellSubmit()
{
    // Take the line AND its origin out of the shared state in one
    // g_history_lock hold. ShellHistorySecureWipe clears g_line_from_serial
    // under the same lock, so a wipe lands either before the snapshot (line
    // and mark both gone) or after it (the generation moves and the line is
    // dropped before Dispatch). Reading the mark after the release let a wipe
    // in the gap clear it, and a COM1-typed line ran with Local authority.
    // COM1 edits never take g_history_lock, so one can land anywhere inside
    // this hold, and an edit may also span it (Begin before, End inside).
    // The order below is what keeps COM1 text from running as Local:
    //  - copy and zero, then read the open-edit count, THEN take the mark.
    //    An edit whose chars are in the copy ran Begin before the count read.
    //    If its End has not finished, the count is non-zero; if the count is
    //    0, End's mark store (which precedes its decrement) precedes the read
    //    and therefore the take, so the take sees it. That holds even when a
    //    Ctrl+C or wipe cleared the mark between Begin and the chars. Taking
    //    the mark before the count read lost that case: End could mark and
    //    decrement between the two, and the line ran Local;
    //  - an edit that begins after the count read and ends before the take has
    //    its End mark consumed by the take: the submitted line over-marks as
    //    Serial, and the re-check below re-marks any text it left;
    //  - after the take, any text or open edit left in the buffer re-marks the
    //    next line; an edit whose chars land after the re-check is marked by
    //    its own End. A local keystroke racing this only over-marks.
    // Each step below touches g_len / g_input under g_input_lock (see LOCKING
    // at ShellFeedChar); an edit can land between two steps, not inside one.
    // The Remote mark (ShellRemoteEditScope) is taken with the same order and
    // for the same reason. Its re-mark is narrower: text left in the buffer
    // re-marks the next line as Remote only when this take consumed a mark.
    // A Remote edit whose chars are left either ended before the take (the
    // take consumed its End mark), or ends after it (its End marks the next
    // line itself), or is still open (the count is non-zero).
    char line[kInputMax];
    u64 submit_wipe_gen = 0;
    bool line_from_serial = false;
    bool line_from_remote = false;
    // A Ctrl+C from before this Enter was meant for the prompt or for an earlier command, not for this line's.
    (void)ShellInterruptRequested();
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::SubmitHoldStart);
        submit_wipe_gen = g_history_wipe_gen;
        {
            duetos::sync::SpinLockGuard input_guard(g_input_lock);
            const u32 len = (g_len < kInputMax) ? g_len : kInputMax - 1u;
            for (u32 i = 0; i < len; ++i)
            {
                line[i] = g_input[i];
            }
            line[len] = '\0';
        }
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::SubmitLineCopied);
        {
            duetos::sync::SpinLockGuard input_guard(g_input_lock);
            g_len = 0;
        }
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::SubmitLenDropped);
        {
            duetos::sync::SpinLockGuard input_guard(g_input_lock);
            duetos::crypto::VolatileZero(g_input, kInputMax);
        }
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::SubmitLineZeroed);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        const bool edit_was_open = __atomic_load_n(&g_serial_edits, __ATOMIC_SEQ_CST) != 0u;
        const bool remote_edit_was_open = __atomic_load_n(&g_remote_edits, __ATOMIC_SEQ_CST) != 0u;
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::SubmitEditsRead);
        const bool exchanged = __atomic_exchange_n(&g_line_from_serial, false, __ATOMIC_SEQ_CST);
        const bool remote_exchanged = __atomic_exchange_n(&g_line_from_remote, false, __ATOMIC_SEQ_CST);
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::SubmitMarkTaken);
        line_from_serial = exchanged || edit_was_open;
        line_from_remote = remote_exchanged || remote_edit_was_open;
        // Lock-free peek: a feeder edit racing this read marks its own line
        // at its End, so a stale value here can only over-mark.
        const u32 left_len = __atomic_load_n(&g_len, __ATOMIC_SEQ_CST);
        if (left_len != 0u || __atomic_load_n(&g_serial_edits, __ATOMIC_SEQ_CST) != 0u)
        {
            __atomic_store_n(&g_line_from_serial, true, __ATOMIC_SEQ_CST);
        }
        if ((left_len != 0u && remote_exchanged) || __atomic_load_n(&g_remote_edits, __ATOMIC_SEQ_CST) != 0u)
        {
            __atomic_store_n(&g_line_from_remote, true, __ATOMIC_SEQ_CST);
        }
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::SubmitReMarkChecked);
    }

    ConsoleWriteChar('\n');
    // Expand a `!!` / `!N` reference BEFORE recording, so history
    // holds the command that actually ran. Recording the raw "!!"
    // first made HistoryAt(1) the reference itself and Dispatch
    // recursed until the kernel stack overflowed.
    if (line[0] == '!')
    {
        char recalled[kInputMax];
        bool recalled_serial = false;
        const HistoryRecallResult rr = HistoryRecallInto(line, recalled, sizeof(recalled), &recalled_serial);
        if (rr != HistoryRecallResult::Expanded)
        {
            ShellSetExit(1);
            ConsoleWriteln(rr == HistoryRecallResult::TooLong ? "SHELL: HISTORY ENTRY TOO LONG"
                                                              : "SHELL: NO SUCH HISTORY ENTRY");
            HistoryResetCursor();
            duetos::crypto::VolatileZero(line, sizeof(line));
            Prompt();
            return;
        }
        ShellWriteMaskedLine(recalled);
        u32 n = 0;
        for (; recalled[n] != '\0'; ++n)
        {
            line[n] = recalled[n];
        }
        line[n] = '\0';
        // An entry COM1 typed runs as Serial again, whoever recalls it.
        line_from_serial = line_from_serial || recalled_serial;
        duetos::crypto::VolatileZero(recalled, sizeof(recalled));
    }
    // A line COM1 touched runs as Serial input, and a line the drsh desktop
    // channel touched runs as Remote input, even when a local Enter (an
    // unbound keyboard / terminal / OSK task) submits it. A task already
    // bound (the serial pump, a reader dispatching a Remote key) keeps its
    // binding, and its own line counts as an origin of the text. A line with
    // both a Serial and a Remote origin has no single line to run on: it is
    // refused.
    using duetos::core::AuthChannel;
    const u64 task_id = duetos::sched::CurrentTaskId();
    const AuthChannel own_line = duetos::core::AuthTaskChannelOr(task_id, AuthChannel::Local);
    const bool serial_origin = line_from_serial || own_line == AuthChannel::Serial;
    const bool remote_origin = line_from_remote || (own_line != AuthChannel::Local && own_line != AuthChannel::Serial);
    if (serial_origin && remote_origin)
    {
        ShellSetExit(1);
        ConsoleWriteln("SHELL: LINE MIXES SERIAL AND REMOTE INPUT; LINE NOT RUN");
        HistoryResetCursor();
        duetos::crypto::VolatileZero(line, sizeof(line));
        Prompt();
        return;
    }
    // A Remote-touched line is not stored: history keeps no Remote origin
    // bit, so a later recall would run it on the recalling line.
    if (!remote_origin && !ShellLineHasSecret(line, &ShellSecretLookup))
    {
        (void)HistoryPush(line, line_from_serial, &submit_wipe_gen);
    }
    HistoryResetCursor();
    bool bound_here = false;
    if (line_from_remote && own_line == AuthChannel::Local)
    {
        bound_here = duetos::core::AuthTaskChannelBind(task_id, AuthChannel::Remote);
        if (!bound_here)
        {
            ConsoleWriteln("SHELL: INPUT CHANNEL TABLE FULL; LINE NOT RUN");
            duetos::crypto::VolatileZero(line, sizeof(line));
            Prompt();
            return;
        }
    }
    if (line_from_serial && duetos::core::AuthTaskChannelOr(task_id, AuthChannel::Local) == AuthChannel::Local)
    {
        bound_here = duetos::core::AuthTaskChannelBind(task_id, AuthChannel::Serial);
        if (!bound_here)
        {
            ConsoleWriteln("SHELL: INPUT CHANNEL TABLE FULL; LINE NOT RUN");
            duetos::crypto::VolatileZero(line, sizeof(line));
            Prompt();
            return;
        }
    }
    // A logout / session-switch wipe after the snapshot ended the session
    // this line was typed into: drop it instead of running it in the next
    // one. This is the last g_history_lock hold before Dispatch; a wipe after
    // it is ordered after this line, which still runs on its own channel.
    bool wiped_since_snapshot = false;
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        wiped_since_snapshot = g_history_wipe_gen != submit_wipe_gen;
    }
    if (wiped_since_snapshot)
    {
        if (bound_here)
            duetos::core::AuthTaskChannelUnbind(task_id);
        duetos::crypto::VolatileZero(line, sizeof(line));
        // A legitimate race (Enter pressed as the session ended), not a fault.
        KLOG_DEBUG("shell", "submit: history wiped after snapshot; line dropped");
        Prompt();
        return;
    }
    Dispatch(line);
    if (bound_here)
        duetos::core::AuthTaskChannelUnbind(task_id);
    // Every line, not only secret-carrying ones: 256 bytes, once per Enter.
    duetos::crypto::VolatileZero(line, sizeof(line));
    Prompt();
}

void ShellRedrawAfterLogLine()
{
    // klog has just finished writing a line and a newline. If the
    // operator is mid-input (g_len > 0), redraw the prompt + their
    // current buffer on the fresh line so they can see what they
    // typed instead of having it scrolled off-screen by the log
    // chatter. The recursion guard in klog ensures we never call
    // back into Log* from here (Prompt + ConsoleWrite go straight
    // to console + serial, not through klog).
    //
    // When the Terminal window is open, suppress the legacy redraw
    // entirely: the terminal's VT mirror already feeds every console
    // byte into its own grid and displays the correct state. Writing
    // prompt + buffer again just creates the "HDUETOS>H..." prefix-
    // leakage artifact (F-036) because every klog burst triggers one
    // re-echo per active prompt lifetime.
    if (duetos::apps::terminal::TerminalIsOpen())
        return;
    // Lock-free peek (this runs on the klog path): a stale answer only costs
    // or skips one cosmetic redraw. ShellEchoInputMasked copies under the lock.
    if (__atomic_load_n(&g_len, __ATOMIC_RELAXED) == 0)
        return;
    // Cap the refresh to ONCE per prompt. The input-line preservation
    // is for the occasional async log line; during a burst (e.g. a PE
    // preloading dozens of DLLs at debug log level) klog calls this
    // per-line and it would re-print "duetos>…" hundreds of times, burying
    // the raw-console view in repeated echoes of what the user typed.
    // g_redraw_suppressed is reset at each Prompt() so exactly one
    // re-echo is allowed per prompt lifetime.
    if (g_redraw_suppressed)
        return;
    g_redraw_suppressed = true;
    Prompt();
    ShellEchoInputMasked();
}

void shell::internal::ShellEchoInputMasked()
{
    char snapshot[kInputMax];
    u32 len = 0;
    {
        duetos::sync::SpinLockGuard input_guard(g_input_lock);
        len = (g_len < kInputMax) ? g_len : kInputMax - 1u;
        for (u32 i = 0; i < len; ++i)
        {
            snapshot[i] = g_input[i];
        }
    }
    const u32 secret_from = ShellSecretArgsStart(snapshot, len, &ShellSecretLookup);
    for (u32 i = 0; i < len; ++i)
    {
        ConsoleWriteChar(i >= secret_from ? '*' : snapshot[i]);
    }
    duetos::crypto::VolatileZero(snapshot, sizeof(snapshot));
}

void ShellConfigSealBootSeeds()
{
    ShellConfigSealSeedWindow();
}

u32 ShellHistoryCount()
{
    duetos::sync::SpinLockGuard guard(g_history_lock);
    return g_history_count;
}

void ShellHistorySecureWipe()
{
    duetos::sync::SpinLockGuard guard(g_history_lock);
    DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::WipeHoldStart);
    ++g_history_wipe_gen;
    DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::WipeGenBumped);
    // Session-scoped env / alias text may hold secrets and must not survive
    // into the next session (opus-sec-authz:1). Pure memory writes: no lock.
    ShellConfigWipeSessionScoped();
    // Marks first, line and edit buffers last: COM1 edits never take
    // g_history_lock, so an edit landing after the mark clear either has its
    // text zeroed below (its End then over-marks an empty line, which fails
    // safe) or lands after the zero and its End marks it. Clearing the mark
    // after the zero left a complete edit in between unmarked.
    __atomic_store_n(&g_line_from_serial, false, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_line_from_remote, false, __ATOMIC_SEQ_CST);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::WipeMarksCleared);
    HistoryOriginWipeAllLocked();
    for (u32 i = 0; i < kOriginSessions; ++i)
    {
        g_session_line_remote[i] = false;
    }
    DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::WipeOriginsCleared);
    {
        duetos::sync::SpinLockGuard input_guard(g_input_lock); // zeroes the live line too
        ShellMuxWipeAllHistory(LiveSessionView());
    }
    DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::WipeBuffersZeroed);
}

void ShellHistoryPrev()
{
    ShellRemoteEditScope remote_edit;
    char copy[kInputMax];
    bool from_serial = false;
    u64 wipe_gen = 0;
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        if (g_history_count == 0 || g_history_cursor >= g_history_count)
        {
            return; // empty or already at the oldest entry
        }
        ++g_history_cursor;
        const char* entry = HistoryAt(g_history_cursor);
        if (entry == nullptr)
        {
            return;
        }
        from_serial = HistoryEntryFromSerial(entry);
        wipe_gen = g_history_wipe_gen;
        EnvCopy(copy, entry, sizeof(copy));
    }
    const char* entry = copy;
    (void)ReplaceLineIfWipeGen(entry, wipe_gen, &g_line_from_serial, from_serial);
    duetos::crypto::VolatileZero(copy, sizeof(copy));
}

void ShellHistoryNext()
{
    ShellRemoteEditScope remote_edit;
    char copy[kInputMax];
    bool from_serial = false;
    bool clear_line = false;
    u64 wipe_gen = 0;
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        if (g_history_cursor == 0)
        {
            return; // already at the live prompt
        }
        --g_history_cursor;
        wipe_gen = g_history_wipe_gen;
        if (g_history_cursor == 0)
        {
            clear_line = true;
        }
        else
        {
            const char* entry = HistoryAt(g_history_cursor);
            if (entry == nullptr)
            {
                return;
            }
            from_serial = HistoryEntryFromSerial(entry);
            EnvCopy(copy, entry, sizeof(copy));
        }
    }
    if (clear_line)
    {
        (void)ReplaceLineIfWipeGen(nullptr, wipe_gen, nullptr, false); // back to empty live line
        return;
    }
    const char* entry = copy;
    (void)ReplaceLineIfWipeGen(entry, wipe_gen, &g_line_from_serial, from_serial);
    duetos::crypto::VolatileZero(copy, sizeof(copy));
}

// ExtendLine / NamePrefixMatch / CompleteCommandName /
// CompletePath + the CompleteCandidate / CompleteCollector
// helpers + kCompleteMax all moved to shell_complete.cpp,
// alongside the public ShellTabComplete entry point.
void ShellInterrupt()
{
    __atomic_store_n(&g_interrupt, true, __ATOMIC_RELEASE);
}

void ShellInterruptLine()
{
    // Discard any partially-typed input and show "^C" on the current
    // line, then draw a fresh prompt — readline / bash Ctrl+C
    // behaviour. Also latches g_interrupt for a command that another
    // task (COM1) is running; the next ShellSubmit drops it.
    __atomic_store_n(&g_interrupt, true, __ATOMIC_RELEASE);
    // Drop the line AND its origin mark in one g_history_lock hold, mark
    // first. COM1 edits never take g_history_lock, so one can land anywhere
    // inside the hold; clearing the mark after the drop let a complete edit
    // between the two keep its text and lose its mark, and a local Enter ran
    // COM1-typed text as Local. With the mark cleared first, an edit landing
    // after the clear either has its text dropped below (its End then
    // over-marks an empty line) or lands after the drop and its End marks it.
    // An edit still open across the hold also re-marks: over-marking fails
    // safe.
    u32 erased = 0;
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::InterruptHoldStart);
        __atomic_store_n(&g_line_from_serial, false, __ATOMIC_SEQ_CST);
        __atomic_store_n(&g_line_from_remote, false, __ATOMIC_SEQ_CST);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::InterruptMarkCleared);
        {
            duetos::sync::SpinLockGuard input_guard(g_input_lock);
            erased = (g_len < kInputMax) ? g_len : kInputMax - 1u;
            g_len = 0;
        }
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::InterruptLenDropped);
        {
            duetos::sync::SpinLockGuard input_guard(g_input_lock);
            duetos::crypto::VolatileZero(g_input, kInputMax);
        }
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::InterruptLineZeroed);
    }
    // Erase the typed characters from the console by backspacing over each
    // one, outside the lock (never hold g_history_lock across ConsoleWrite*).
    for (u32 i = 0; i < erased; ++i)
    {
        ConsoleWriteChar('\b');
    }
    ConsoleWriteln("^C");
    g_redraw_suppressed = false;
    Prompt();
}

bool ShellInterruptRequested()
{
    return __atomic_exchange_n(&g_interrupt, false, __ATOMIC_ACQ_REL);
}

// The active session was closed externally and the mux fell back to session
// 0, reloading its line and history ring: reload session 0's origin marks
// too (the closed session's history bits are dropped, never parked as session
// 0's). The live line mark is only ever raised, never stored false: a COM1
// edit marking it concurrently is kept, and a mark left by the closed session
// only over-marks session 0's line (fails safe), as in ShellSwitchSession.
namespace
{
void LoadFallbackOriginLocked()
{
    if (HistoryOriginFallbackLocked())
        __atomic_store_n(&g_line_from_serial, true, __ATOMIC_SEQ_CST);
    if (g_session_line_remote[0])
        __atomic_store_n(&g_line_from_remote, true, __ATOMIC_SEQ_CST);
}
} // namespace

duetos::drivers::video::ConsoleSessionId ShellActiveSession()
{
    // `fell_back` is the resolve's own open-check: a second check here
    // could miss a close landing between the two (pty / devpts / terminal
    // close from other tasks). Ring reload and origin reload happen under one
    // g_history_lock hold so HistoryPush cannot interleave between them.
    duetos::drivers::video::ConsoleSessionId sid = duetos::drivers::video::kConsoleSessionDefault;
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        bool fell_back = false;
        {
            duetos::sync::SpinLockGuard input_guard(g_input_lock); // a fallback reloads the live line
            sid = ShellMuxResolveActive(LiveSessionView(), &fell_back);
        }
        if (fell_back)
            LoadFallbackOriginLocked();
    }
    (void)duetos::drivers::video::ConsoleSetActiveSession(sid);
    return sid;
}

bool ShellSwitchSession(duetos::drivers::video::ConsoleSessionId sid)
{
    bool switched = false;
    bool resolved_fallback = false;
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        // Resolve the outgoing session, swap the mux ring, and switch origin
        // marks under one g_history_lock hold so neither a concurrent switch
        // nor HistoryPush can interleave between ring swap and origin switch.
        duetos::drivers::video::ConsoleSessionId prev_sid = duetos::drivers::video::kConsoleSessionDefault;
        {
            duetos::sync::SpinLockGuard input_guard(g_input_lock); // a fallback reloads the live line
            prev_sid = ShellMuxResolveActive(LiveSessionView(), &resolved_fallback);
        }
        if (resolved_fallback)
            LoadFallbackOriginLocked();

        // COM1 edits never take g_history_lock, so one can land (or end)
        // anywhere inside this hold, including between the ring swap and the
        // origin switch. Take the mark twice: `before` is set by text already
        // in the outgoing line when ShellMuxSaveLive parks it, so it goes to
        // the outgoing session only. A mark raised during the swap, or an
        // edit still open after it, cannot be attributed to either side, so
        // it marks BOTH the parked outgoing line and the incoming live line.
        // As in ShellSubmit, the open count is read before the second take:
        // a count of 0 means End's mark store came before the take.
        // The Remote mark (ShellRemoteEditScope) follows the same rule; its
        // parked copy is g_session_line_remote.
        const bool before = __atomic_exchange_n(&g_line_from_serial, false, __ATOMIC_SEQ_CST);
        const bool remote_before = __atomic_exchange_n(&g_line_from_remote, false, __ATOMIC_SEQ_CST);
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::SwitchMarkTaken);
        bool fell_back = false;
        {
            duetos::sync::SpinLockGuard input_guard(g_input_lock); // parks and reloads the live line
            switched = ShellMuxSwitchLive(sid, LiveSessionView(), &fell_back);
        }
        if (fell_back)
        {
            LoadFallbackOriginLocked();
            prev_sid = duetos::drivers::video::kConsoleSessionDefault;
        }
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::SwitchRingSwapped);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        const bool edit_open = __atomic_load_n(&g_serial_edits, __ATOMIC_SEQ_CST) != 0u;
        const bool remote_edit_open = __atomic_load_n(&g_remote_edits, __ATOMIC_SEQ_CST) != 0u;
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::SwitchEditsRead);
        const bool during = __atomic_exchange_n(&g_line_from_serial, false, __ATOMIC_SEQ_CST);
        const bool remote_during = __atomic_exchange_n(&g_line_from_remote, false, __ATOMIC_SEQ_CST);
        DUETOS_SHELL_HOLD_POINT(ShellHoldPoint::SwitchMarkRetaken);
        if (switched && sid != prev_sid)
        {
            // History bits are slot-aligned with the ring the mux just swapped.
            const bool outgoing = before || during || edit_open;
            if (HistoryOriginSwitchLocked(prev_sid, sid, outgoing) || during || edit_open)
                __atomic_store_n(&g_line_from_serial, true, __ATOMIC_SEQ_CST);
        }
        else if (before || during)
        {
            // No swap (or the same session): the live line keeps its mark.
            __atomic_store_n(&g_line_from_serial, true, __ATOMIC_SEQ_CST);
        }
        // The Remote mark, by the same rule.
        if (switched && sid != prev_sid)
        {
            // An unknown session id cannot be told apart: treat it as Remote.
            if (prev_sid < kOriginSessions)
                g_session_line_remote[prev_sid] = remote_before || remote_during || remote_edit_open;
            if (sid >= kOriginSessions || g_session_line_remote[sid] || remote_during || remote_edit_open)
                __atomic_store_n(&g_line_from_remote, true, __ATOMIC_SEQ_CST);
        }
        else if (remote_before || remote_during)
        {
            __atomic_store_n(&g_line_from_remote, true, __ATOMIC_SEQ_CST);
        }
    }
    if (!switched)
    {
        if (resolved_fallback)
            (void)duetos::drivers::video::ConsoleSetActiveSession(duetos::drivers::video::kConsoleSessionDefault);
        return false;
    }
    return duetos::drivers::video::ConsoleSetActiveSession(sid);
}

bool ShellExecuteInSession(duetos::drivers::video::ConsoleSessionId sid, const char* line)
{
    if (line == nullptr || !duetos::drivers::video::ConsoleMuxIsSessionOpen(sid))
    {
        return false;
    }
    char cmd_buf[kInputMax] = {};
    u32 n = 0u;
    for (; n + 1u < kInputMax && line[n] != '\0'; ++n)
    {
        cmd_buf[n] = line[n];
    }
    cmd_buf[n] = '\0';

    const auto prev_sid = ShellActiveSession();
    if (!ShellSwitchSession(sid))
    {
        duetos::crypto::VolatileZero(cmd_buf, kInputMax);
        return false;
    }
    Dispatch(cmd_buf);
    duetos::crypto::VolatileZero(cmd_buf, kInputMax);
    (void)ShellSwitchSession(prev_sid);
    return true;
}

void ShellSelfTest()
{
    using duetos::drivers::video::ConsoleMuxCloseSession;
    using duetos::drivers::video::ConsoleMuxCreateSession;
    using duetos::drivers::video::ConsoleMuxReadHistory;
    using duetos::drivers::video::ConsoleSessionId;
    using duetos::drivers::video::kConsoleSessionInvalid;

    const ConsoleSessionId saved_sid = ShellActiveSession();
    bool ok = true;

    const ConsoleSessionId sid = ConsoleMuxCreateSession("shell-test");
    if (sid == kConsoleSessionInvalid)
    {
        ok = false;
    }
    else
    {
        // Save session 0 state, switch to secondary session, type into its
        // independent edit buffer, and verify session 0 stays isolated.
        ok &= ShellSwitchSession(sid);
        ShellFeedChar('o');
        ShellFeedChar('k');
        if (g_len != 2u || g_input[0] != 'o' || g_input[1] != 'k')
        {
            ok = false;
        }
        ok &= ShellSwitchSession(saved_sid);

        // Execute a builtin command inside `sid` and confirm output lands
        // in `sid`'s mux history ring.
        ok &= ShellExecuteInSession(sid, "echo mux-shell-ok");
        char out[64] = {};
        const u32 out_len = ConsoleMuxReadHistory(sid, out, static_cast<u32>(sizeof(out)));
        bool found = false;
        for (u32 i = 0u; i + 12u <= out_len; ++i)
        {
            if (out[i] == 'm' && out[i + 1u] == 'u' && out[i + 2u] == 'x' && out[i + 3u] == '-' && out[i + 4u] == 's' &&
                out[i + 5u] == 'h' && out[i + 6u] == 'e' && out[i + 7u] == 'l' && out[i + 8u] == 'l' &&
                out[i + 9u] == '-' && out[i + 10u] == 'o' && out[i + 11u] == 'k')
            {
                found = true;
                break;
            }
        }
        if (!found)
        {
            ok = false;
        }

        // `!!` recalls the previous command, not itself (E-B5). The
        // pre-fix ShellSubmit recorded "!!" before dispatching it,
        // so the recall named itself and Dispatch recursed until the
        // kernel stack overflowed. Runs in `sid` (own history ring).
        ok &= ShellSwitchSession(sid);
        ReplaceLine(nullptr);
        const char* const bang_src = "echo bang-src";
        for (u32 i = 0u; bang_src[i] != '\0'; ++i)
        {
            ShellFeedChar(bang_src[i]);
        }
        ShellSubmit();
        ShellFeedChar('!');
        ShellFeedChar('!');
        ShellSubmit();
        bool newest_matches = false;
        {
            duetos::sync::SpinLockGuard guard(g_history_lock);
            const char* const newest = HistoryAt(1);
            newest_matches = newest != nullptr && StrEq(newest, bang_src);
        }
        const bool bang_ok = newest_matches && ShellLastExit() == 0;
        if (!bang_ok)
        {
            arch::SerialWrite("[shell-selftest] FAIL (bang-recall)\n");
            ok = false;
        }

        // Alias expansion never writes past the caller's buffer
        // (E-B1). A script line reaches Dispatch in a kScriptLineMax
        // (64-byte) buffer; the pre-fix in-place expansion wrote up
        // to kInputMax bytes into it. The guard bytes directly after
        // the 64-byte line must survive a ~100-byte expansion.
        struct GuardedLine
        {
            char line[kScriptLineMax];
            char guard[kInputMax];
        };
        GuardedLine probe{};
        for (u32 i = 0u; i < kInputMax; ++i)
        {
            probe.guard[i] = static_cast<char>(0xA5);
        }
        const char* const alias_line = "w2malias tail-arg";
        for (u32 i = 0u; alias_line[i] != '\0'; ++i)
        {
            probe.line[i] = alias_line[i];
        }
        char long_expansion[kAliasExpansionMax] = {};
        const char* const head = "echo alias-bound-";
        u32 le = 0u;
        for (; head[le] != '\0'; ++le)
        {
            long_expansion[le] = head[le];
        }
        for (; le + 1u < kAliasExpansionMax; ++le)
        {
            long_expansion[le] = 'x';
        }
        long_expansion[le] = '\0';
        bool alias_ok = AliasSet("w2malias", long_expansion);
        Dispatch(probe.line);
        (void)AliasUnset("w2malias");
        for (u32 i = 0u; i < kInputMax; ++i)
        {
            if (probe.guard[i] != static_cast<char>(0xA5))
            {
                alias_ok = false;
                break;
            }
        }
        if (!alias_ok)
        {
            arch::SerialWrite("[shell-selftest] FAIL (alias-bound)\n");
            ok = false;
        }

        // A builtin pipe runs end to end through this chain's private
        // pipe file (shell_pipe.h) and leaves no pipe file behind.
        char pipe_out[64] = {};
        u32 pipe_len = 0u;
        char pipe_line[] = "echo w2s-pipe-ok | cat";
        const bool pipe_capturing =
            duetos::drivers::video::ConsoleBeginCapture(pipe_out, static_cast<u32>(sizeof(pipe_out)), &pipe_len);
        if (pipe_capturing)
        {
            Dispatch(pipe_line);
        }
        duetos::drivers::video::ConsoleEndCapture();
        const char* const pipe_want = "w2s-pipe-ok";
        bool pipe_ok = false;
        for (u32 i = 0u; pipe_capturing && !pipe_ok && i + 11u <= pipe_len; ++i)
        {
            u32 k = 0u;
            while (k < 11u && pipe_out[i + k] == pipe_want[k])
            {
                ++k;
            }
            pipe_ok = k == 11u;
        }
        pipe_ok = pipe_ok && ShellLastExit() == 0;
        for (u32 c = 0u; pipe_ok && c < kDispatchChainSlots; ++c)
        {
            char pipe_name[kPipeFileNameMax];
            PipeFileName(c, pipe_name);
            pipe_ok = !duetos::fs::TmpFsRead(pipe_name, nullptr, nullptr);
        }
        if (!pipe_ok)
        {
            arch::SerialWrite("[shell-selftest] FAIL (builtin-pipe)\n");
            ok = false;
        }

        // A wrapper loop (`alias t=time t`) stops at kMaxDispatchNesting
        // with a refusal instead of overflowing the kernel stack. The
        // innermost level prints the refusal first, so it leads the capture.
        bool nest_ok = AliasSet("w2s_nest", "time w2s_nest");
        char nest_out[128] = {};
        u32 nest_len = 0u;
        char nest_line[] = "w2s_nest";
        const bool nest_capturing = nest_ok && duetos::drivers::video::ConsoleBeginCapture(
                                                   nest_out, static_cast<u32>(sizeof(nest_out)), &nest_len);
        if (nest_capturing)
        {
            Dispatch(nest_line);
        }
        duetos::drivers::video::ConsoleEndCapture();
        (void)AliasUnset("w2s_nest");
        const char nest_want[] = "SHELL: COMMAND NESTING TOO DEEP";
        const u32 nest_want_len = static_cast<u32>(sizeof(nest_want) - 1u);
        nest_ok = nest_capturing && nest_len >= nest_want_len;
        for (u32 k = 0u; nest_ok && k < nest_want_len; ++k)
        {
            nest_ok = nest_out[k] == nest_want[k];
        }
        if (!nest_ok)
        {
            arch::SerialWrite("[shell-selftest] FAIL (dispatch-nesting)\n");
            ok = false;
        }

        // A line with more than kMaxArgs tokens to a command that is not
        // free-text (echo / set / alias fold theirs) is refused, not run
        // with the extra tokens dropped.
        char args_out[96] = {};
        u32 args_len = 0u;
        char args_line[] = "cat 1 2 3 4 5 6 7 8";
        const bool args_capturing =
            duetos::drivers::video::ConsoleBeginCapture(args_out, static_cast<u32>(sizeof(args_out)), &args_len);
        if (args_capturing)
        {
            Dispatch(args_line);
        }
        duetos::drivers::video::ConsoleEndCapture();
        const char args_want[] = "SHELL: TOO MANY ARGUMENTS";
        const u32 args_want_len = static_cast<u32>(sizeof(args_want) - 1u);
        bool args_ok = args_capturing && args_len >= args_want_len && ShellLastExit() == 2;
        for (u32 k = 0u; args_ok && k < args_want_len; ++k)
        {
            args_ok = args_out[k] == args_want[k];
        }
        if (!args_ok)
        {
            arch::SerialWrite("[shell-selftest] FAIL (max-args)\n");
            ok = false;
        }

        // Quoting (shell_tokenize.h): quotes are stripped and keep inner
        // blanks, a quoted '|' is an argument not a pipe (on either side of
        // a real pipe too), '$NAME' stays literal while "$NAME" substitutes,
        // a wrapper re-dispatch keeps a quoted token whole, an open quote
        // is refused, and a quoted value keeps its trailing blank (the
        // /etc/profile PS1 case).
        bool quote_ok = EnvSet("W2SQ", "sub");
        char q_line[] = "echo \"a  b\" 'c|d' '$W2SQ' \"$W2SQ\"";
        quote_ok = CaptureStarts(q_line, "a  b c|d $W2SQ sub", 0) && quote_ok;
        (void)EnvUnset("W2SQ");
        char r_line[] = "repeat 1 echo 'x|y'";
        quote_ok = CaptureStarts(r_line, "x|y", 0) && quote_ok;
        char t_line[] = "time echo 'p|q'";
        quote_ok = CaptureStarts(t_line, "p|q", 0) && quote_ok;
        char g_line[] = "echo 'm|n' | grep 'm|n'";
        quote_ok = CaptureStarts(g_line, "m|n", 0) && quote_ok;
        char u_line[] = "echo \"open";
        quote_ok = CaptureStarts(u_line, "SHELL: UNTERMINATED QUOTE", 2) && quote_ok;
        char p_line[] = "set W2SP 'p> '";
        char p_out[64] = {};
        u32 p_len = 0u;
        quote_ok = CaptureDispatch(p_line, p_out, static_cast<u32>(sizeof(p_out)), &p_len) && quote_ok;
        const EnvSlot* const p_slot = EnvFind("W2SP");
        quote_ok = quote_ok && p_slot != nullptr && StrEq(p_slot->value, "p> ");
        (void)EnvUnset("W2SP");
        if (!quote_ok)
        {
            arch::SerialWrite("[shell-selftest] FAIL (quoting)\n");
            ok = false;
        }

        // echo takes more words than kMaxArgs (free-text fold).
        char many_line[] = "echo w1 w2 w3 w4 w5 w6 w7 w8 w9 w10 w11 w12";
        if (!CaptureStarts(many_line, "w1 w2 w3 w4 w5 w6 w7 w8 w9 w10 w11 w12", 0))
        {
            arch::SerialWrite("[shell-selftest] FAIL (variadic-echo)\n");
            ok = false;
        }

        // set / alias take the rest of the line; an alias with several
        // value words keeps their quoting; echo keeps a trailing `> PATH`
        // redirect after folding its words, and a quoted '>' is text.
        char fold_out[64] = {};
        u32 fold_len = 0u;
        char set_line[] = "set W2SV a b c";
        bool fold_ok = CaptureDispatch(set_line, fold_out, static_cast<u32>(sizeof(fold_out)), &fold_len);
        const EnvSlot* const v_slot = EnvFind("W2SV");
        fold_ok = fold_ok && v_slot != nullptr && StrEq(v_slot->value, "a b c");
        (void)EnvUnset("W2SV");
        char al_set[] = "alias w2sa echo \"p  q\" r";
        fold_ok = CaptureDispatch(al_set, fold_out, static_cast<u32>(sizeof(fold_out)), &fold_len) && fold_ok;
        char al_run[] = "w2sa";
        fold_ok = CaptureStarts(al_run, "p  q r", 0) && fold_ok;
        (void)AliasUnset("w2sa");
        char rd_line[] = "echo r1 r2 r3 > /tmp/W2SRD";
        fold_ok = CaptureDispatch(rd_line, fold_out, static_cast<u32>(sizeof(fold_out)), &fold_len) && fold_ok;
        char rd_cat[] = "cat /tmp/W2SRD";
        fold_ok = CaptureStarts(rd_cat, "r1 r2 r3", 0) && fold_ok;
        char rd_rm[] = "rm /tmp/W2SRD";
        (void)CaptureDispatch(rd_rm, fold_out, static_cast<u32>(sizeof(fold_out)), &fold_len);
        char gt_line[] = "echo '>'";
        fold_ok = CaptureStarts(gt_line, ">", 0) && fold_ok;
        if (!fold_ok)
        {
            arch::SerialWrite("[shell-selftest] FAIL (free-text-fold)\n");
            ok = false;
        }

        // `help <cmd>` prints that command's usage row, `help <group>` a
        // group, `help -k WORD` searches, and bare `help` is a group index
        // that fits one screen; an unknown topic fails. `man <cmd>` falls
        // back to the usage row when /etc/man has no page (wget has none -
        // if one is ever added, switch this probe to a page-less command),
        // and still prints the real page when there is one (ls).
        char help_out[2048] = {};
        u32 help_len = 0u;
        char h_cmd[] = "help wget";
        bool help_ok = CaptureDispatch(h_cmd, help_out, static_cast<u32>(sizeof(help_out)), &help_len) &&
                       ShellLastExit() == 0 && CaptureHas(help_out, help_len, "wget [-O DEST] URL") &&
                       !CaptureHas(help_out, help_len, "AVAILABLE COMMANDS");
        char h_grp[] = "help text";
        help_ok = CaptureDispatch(h_grp, help_out, static_cast<u32>(sizeof(help_out)), &help_len) && help_ok &&
                  ShellLastExit() == 0 && CaptureHas(help_out, help_len, "grep PATTERN PATH");
        char h_key[] = "help -k sha-256";
        help_ok = CaptureDispatch(h_key, help_out, static_cast<u32>(sizeof(help_out)), &help_len) && help_ok &&
                  ShellLastExit() == 0 && CaptureHas(help_out, help_len, "sha256sum");
        char h_idx[] = "help";
        help_ok = CaptureDispatch(h_idx, help_out, static_cast<u32>(sizeof(help_out)), &help_len) && help_ok &&
                  CaptureHas(help_out, help_len, "network");
        u32 idx_lines = 0u;
        for (u32 k = 0u; k < help_len; ++k)
        {
            idx_lines += help_out[k] == '\n' ? 1u : 0u;
        }
        help_ok = help_ok && idx_lines >= 8u && idx_lines <= 24u;
        char h_bad[] = "help no-such-topic";
        help_ok = CaptureDispatch(h_bad, help_out, static_cast<u32>(sizeof(help_out)), &help_len) && help_ok &&
                  ShellLastExit() == 1;
        char m_fall[] = "man wget";
        help_ok = CaptureDispatch(m_fall, help_out, static_cast<u32>(sizeof(help_out)), &help_len) && help_ok &&
                  ShellLastExit() == 0 && CaptureHas(help_out, help_len, "wget [-O DEST] URL");
        char m_page[] = "man ls";
        help_ok = CaptureDispatch(m_page, help_out, static_cast<u32>(sizeof(help_out)), &help_len) && help_ok &&
                  ShellLastExit() == 0 && CaptureHas(help_out, help_len, "Lists the children of PATH");
        char m_bad[] = "man ..";
        help_ok = CaptureDispatch(m_bad, help_out, static_cast<u32>(sizeof(help_out)), &help_len) && help_ok &&
                  ShellLastExit() == 1;
        if (!help_ok)
        {
            arch::SerialWrite("[shell-selftest] FAIL (help-table)\n");
            ok = false;
        }

        // Quote rules as the script interpreter applies them, on every boot
        // (the profile sources this script only under DUETOS_SHELL_SELFTEST):
        // a quoted ';' in an `if` header is not the `; then` split, and a
        // quoted `for` word stays one word.
        char sq_line[] = "source /etc/selftest-quote.sh";
        const bool script_ok =
            CaptureDispatch(sq_line, help_out, static_cast<u32>(sizeof(help_out)), &help_len) &&
            CaptureHas(help_out, help_len, "SELFTEST TAIL 1 2 3 4 5 6 7 8 9\n") &&
            CaptureHas(help_out, help_len, "x ; y\nSELFTEST QUOTED-SEMI OK\n") &&
            CaptureHas(help_out, help_len, "SELFTEST QFOR a b END\nSELFTEST QFOR c END\nSELFTEST QUOTE-OK\n") &&
            !CaptureHas(help_out, help_len, "SCRIPT:");
        (void)EnvUnset("q");
        if (!script_ok)
        {
            arch::SerialWrite("[shell-selftest] FAIL (script-quoting)\n");
            ok = false;
        }

        // A variable or alias name holding a quote, blank or '|' is refused:
        // Dispatch would resolve it under a spelling the secret masker never
        // looks up (shell_internal.h ShellNameValid).
        char nm_alias[] = "alias \"'w2sn'\" login";
        bool name_ok = CaptureStarts(nm_alias, "ALIAS: NAME CANNOT HOLD", 2) && AliasFind("'w2sn'") == nullptr;
        char nm_set[] = "set \"'W2SN'\" login";
        name_ok = CaptureStarts(nm_set, "SET: NAME CANNOT HOLD", 2) && EnvFind("'W2SN'") == nullptr && name_ok;
        // An alias name that starts with '$' is refused too: the masker
        // reads `$w2sn ...` as a variable, Dispatch would expand the alias.
        char nm_dollar[] = "alias '$w2sn' login";
        name_ok = CaptureStarts(nm_dollar, "ALIAS: NAME CANNOT HOLD", 2) && AliasFind("$w2sn") == nullptr && name_ok;
        char nm_bare[] = "alias $ login";
        name_ok = CaptureStarts(nm_bare, "ALIAS: NAME CANNOT HOLD", 2) && AliasFind("$") == nullptr && name_ok;
        (void)AliasUnset("$w2sn");
        (void)AliasUnset("$");
        if (!name_ok)
        {
            arch::SerialWrite("[shell-selftest] FAIL (name-chars)\n");
            ok = false;
        }
        ok &= ShellSwitchSession(saved_sid);

        ok &= ConsoleMuxCloseSession(sid);
    }

    (void)ShellSwitchSession(saved_sid);

    // Every verb in the secret-masking table (shell_secret_line.h) is a real
    // dispatcher command, so a renamed or removed verb cannot silently leave
    // its new spelling unmasked.
    for (const ShellSecretVerb& v : kShellSecretVerbs)
    {
        if (ShellCommandFind(v.verb) == nullptr)
        {
            arch::SerialWrite("[shell-selftest] FAIL (secret verb not a command: ");
            arch::SerialWrite(v.verb);
            arch::SerialWrite(")\n");
            ok = false;
        }
    }

    g_shell_self_test_passed = ok;
    if (ok)
    {
        arch::SerialWrite("[shell-selftest] PASS (session-mux-isolation, bang-recall, alias-bound, builtin-pipe, "
                          "dispatch-nesting, max-args, quoting, variadic-echo, free-text-fold, help-table, "
                          "script-quoting, name-chars, secret-verbs)\n");
    }
    else
    {
        arch::SerialWrite("[shell-selftest] FAIL\n");
    }
}

bool ShellSelfTestPassed()
{
    return g_shell_self_test_passed;
}

// ShellTabComplete moved to shell_complete.cpp.

} // namespace duetos::core
