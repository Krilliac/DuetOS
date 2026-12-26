#pragma once

// Private cross-TU surface for the kernel shell. Splits the
// command implementations across multiple sibling translation
// units that share declarations of the per-command Cmd*
// handlers below. Anything in `namespace duetos::core::shell::internal`
// is intended for the shell's own TUs only — never include this
// header from outside kernel/shell/.
//
// The dispatcher in shell.cpp pulls every Cmd* name back into
// its outer namespace via `using namespace shell::internal;`,
// so the existing if/else dispatch chain keeps reading like the
// in-TU layout the file used to have.

#include "fs/tmpfs.h"
#include "security/auth.h"
#include "shell/shell_command_table.h"
#include "shell/shell_config_table.h"
#include "shell/shell_line_owner.h"
#include "sync/spinlock.h"
#include "util/string.h"
#include "util/types.h"
#ifndef DUETOS_HOST_TEST
#include "proc/process.h"
#else
namespace duetos::core
{
enum Cap : u32;
struct Process;
} // namespace duetos::core
#endif

namespace duetos::fs
{
struct VfsNode;
} // namespace duetos::fs

namespace duetos::fs::fat32
{
struct Volume;
struct DirEntry;
} // namespace duetos::fs::fat32

namespace duetos::core
{
class ScopedProcessRef;
struct SpawnStdioPipeConfig;
} // namespace duetos::core

namespace duetos::core::shell::internal
{

// ---------------------------------------------------------------
// Environment variables. Fixed 8-slot table, 32-byte names +
// 128-byte values. Backs the set / unset / env / getenv commands
// and the $VAR token-substitution path in Dispatch().
//
// Definitions live in shell_state.cpp; declared here so sibling
// TUs (CmdHostname in shell_core.cpp, future CmdEnv / CmdSet /
// CmdGetenv extractions) can read and mutate the table without
// going through a public API. EnvNameEq + EnvCopy are inline so
// the alias-table code in shell.cpp can keep using them.
// ---------------------------------------------------------------
inline constexpr u32 kEnvSlotCount = 8;
inline constexpr u32 kEnvNameMax = 32;
inline constexpr u32 kEnvValueMax = 128;

// `owner` (shell_line_owner.h) records who wrote the slot; a line only sees
// and changes the slots its own authority covers (opus-sec-authz:1).
struct EnvSlot
{
    bool in_use;
    u64 owner;
    char name[kEnvNameMax];
    char value[kEnvValueMax];
};

// `extern` decls; definitions in shell_state.cpp / shell_dispatch.cpp are
// `constinit`, so no dynamic (.init_array) init is relied on — the
// freestanding hazard this check guards is eliminated at the definition.
// The check still flags the header decl (can't see constinit from here).
// NOLINTNEXTLINE(bugprone-dynamic-static-initializers)
extern constinit EnvSlot g_env[kEnvSlotCount];

inline bool EnvNameEq(const char* a, const char* b)
{
    for (u32 i = 0; i < kEnvNameMax; ++i)
    {
        if (a[i] != b[i])
            return false;
        if (a[i] == '\0')
            return true;
    }
    return true;
}

inline void EnvCopy(char* dst, const char* src, u32 cap)
{
    u32 i = 0;
    for (; i + 1 < cap && src[i] != '\0'; ++i)
    {
        dst[i] = src[i];
    }
    dst[i] = '\0';
}

// True when `name` may name an env variable or an alias: it holds no quote
// character, blank or '|'. The secret masker (shell_secret_line.h) splits a
// typed line on blanks and '|' and looks a word up with its quotes dropped,
// while Dispatch resolves the raw first word (alias) or the token as the
// tokenizer leaves it ("$'X'" -> $'X'). A name holding one of these bytes
// would resolve in Dispatch under a spelling the masker never looks up, so a
// password typed after it would echo in clear. EnvSet / AliasSet refuse such
// names; `set`, `alias` and the script `for` header report it.
inline bool ShellNameValid(const char* name)
{
    if (name == nullptr)
        return false;
    for (u32 i = 0; name[i] != '\0'; ++i)
    {
        const char c = name[i];
        if (c == '\'' || c == '"' || c == ' ' || c == '\t' || c == '|')
            return false;
    }
    return true;
}

// True when `name` may name an alias: ShellNameValid, and it does not start
// with '$'. The masker reads a word whose first byte is '$' as a variable
// reference only (ShellSecretLookup), while Dispatch expands the raw first
// word as an alias, so an alias named `$x` or `$` (`alias '$x' login`) would
// run under a word the masker resolves through the env table instead.
// AliasSet refuses such names and `alias` reports it. A variable NAMED `$x`
// is fine: `$$x` is looked up as the variable `$x` on both sides.
inline bool ShellAliasNameValid(const char* name)
{
    return ShellNameValid(name) && name[0] != '$';
}

/// Which console the running line came from (Serial for the COM1 pump,
/// Remote for drsh, Local otherwise). Defined in shell_security.cpp.
duetos::core::AuthChannel ShellLineChannel();

/// The desktop turn that a program started by this line belongs to; 0 on a
/// serial or remote line: those are not the desktop's (proc/desktop_turn.h).
/// Read it before the program is loaded.
u64 ShellDesktopTurn();
/// The running line owns the open session (one is open AND it was opened on
/// this line's console). `out` (optional) receives the same snapshot.
bool ShellLineOwnsSession(duetos::core::AuthSessionSnapshot* out);
/// The running line as the env / alias filters see it (shell_state.cpp).
ShellLineView ShellCurrentLineView();
/// Close the boot window in which a Local line seeds the global env / alias
/// entries (/etc/profile, boot self-tests). Idempotent; never reopens.
void ShellConfigSealSeedWindow();
/// Zero every session-owned env and alias slot (session end). Seeds stay.
void ShellConfigWipeSessionScoped();

/// Slots the running line may see. EnvSet / EnvUnset (and the alias pair)
/// return false unless the line owns the session (or the boot seed window is
/// open on a Local line); callers report the refusal. EnvSet also returns
/// false when the table is full or !ShellNameValid(name).
EnvSlot* EnvFind(const char* name);
bool EnvSet(const char* name, const char* value);
bool EnvUnset(const char* name);
/// May the running line change shell configuration at all? Used by the
/// commands to print DENIED instead of a misleading "table full".
bool ShellConfigMayMutate();
/// Masking-only lookups: any written slot, independent of the calling task.
const EnvSlot* EnvFindAnyForMasking(const char* name);
/// Listing paths (env, alias, completers) walk the arrays directly: they
/// must skip slots the running line may not see.
bool EnvSlotVisibleNow(const EnvSlot& s);

// ---------------------------------------------------------------
// String utility helpers. Inline so every sibling TU reaches them
// without a back-edge dependency on shell.cpp.
//
// StrEq returns true iff a and b are equal C-strings. StrStartsWith
// returns true iff `s` begins with `prefix`. Both stop at the first
// '\0' on the shorter side.
//
// `StrEq` is a thin alias for `duetos::core::StrEqual`
// (util/string.h). The shell's command-parser code calls it often
// enough that the short name pays its weight; the body delegates so
// the implementation lives in one place. The wrapper is also
// NULL-safe (the canonical helper returns false on a nullptr arg).
// ---------------------------------------------------------------
inline bool StrEq(const char* a, const char* b)
{
    return duetos::core::StrEqual(a, b);
}

inline bool StrStartsWith(const char* s, const char* prefix)
{
    for (u32 i = 0;; ++i)
    {
        if (prefix[i] == '\0')
            return true;
        if (s[i] != prefix[i])
            return false;
    }
}

// ---------------------------------------------------------------
// Aliases. Same shape as the env table — 8 slots, 32-byte names,
// 96-byte expansions. Dispatched BEFORE the env-var pass so an
// alias that includes $VAR references still gets expanded.
//
// Definitions live in shell_state.cpp; declared here so sibling
// TUs can reach the table without going through a public API.
// AliasFind / AliasSet / AliasUnset reuse EnvNameEq / EnvCopy
// inline above.
// ---------------------------------------------------------------
inline constexpr u32 kAliasSlotCount = 8;
inline constexpr u32 kAliasExpansionMax = 96;

struct AliasSlot
{
    bool in_use;
    u64 owner;
    char name[kEnvNameMax];
    char expansion[kAliasExpansionMax];
};

// NOLINTNEXTLINE(bugprone-dynamic-static-initializers) — see g_env note above
extern constinit AliasSlot g_aliases[kAliasSlotCount];

// AliasSet returns false when the table is full or
// !ShellAliasNameValid(name).
AliasSlot* AliasFind(const char* name);
bool AliasSet(const char* name, const char* expansion);
bool AliasUnset(const char* name);
const AliasSlot* AliasFindAnyForMasking(const char* name);
bool AliasSlotVisibleNow(const AliasSlot& s);

// Alias expansion of a whole command line into a caller-owned
// buffer. `line` is never written. If the first whitespace-
// delimited token names an alias, `out` receives the alias text
// followed by the rest of `line` (one level, no recursion).
// TooLong means the expanded line does not fit in `out_cap` bytes
// (NUL included): nothing usable was written (`out[0] == '\0'`)
// and the caller must reject the command rather than run a
// truncated one. NoAlias leaves `out` untouched.
enum class AliasExpandResult : u8
{
    NoAlias,
    Expanded,
    TooLong,
};
AliasExpandResult AliasExpandInto(const char* line, char* out, u32 out_cap);

// ---------------------------------------------------------------
// Command history. Ring buffer of the last `kHistoryCap` submitted
// lines. g_history_count saturates at the cap; the newest entry
// lives at ((head - 1) mod cap). g_history_cursor is the recall
// index — 0 == "at the live prompt", 1 == most recent, etc.
//
// kInputMax sizes both the per-line history slots and the live
// input buffer (g_input in shell.cpp); hoisted alongside so any
// sibling TU that needs to size a temporary line buffer matches
// the shell's input width.
//
// Definitions live in shell_state.cpp; declared here so the
// `history`, `!N` recall, Up/Down arrow recall, and any future
// CmdHistory extraction can share the same ring without going
// through a public API.
// ---------------------------------------------------------------
inline constexpr u32 kInputMax = 256;
// Most argv entries one command takes (command word included). Dispatch
// refuses a line with more tokens instead of running it with the rest
// dropped; pipe stages refuse to append a path that would not fit. The
// free-text commands (echo / set / alias) tokenize up to kMaxLineTokens
// (shell_tokenize.h) and fold their trailing words into one value first.
inline constexpr u32 kMaxArgs = 8;
inline constexpr u32 kHistoryCap = 8;

// NOLINTBEGIN(bugprone-dynamic-static-initializers) — see g_env note above
// Leaf spinlock guarding g_history, g_history_{head,count,cursor,serial},
// per-session serial origin bits, and the saved history rings accessed via
// ShellMux*. Never hold across ConsoleWrite*, ReplaceLine, KLOG_*, SerialWrite,
// CompositorLock, or Auth* calls (lock order: CompositorLock -> g_history_lock).
extern constinit duetos::sync::SpinLock g_history_lock;
extern constinit char g_history[kHistoryCap][kInputMax];
extern constinit u32 g_history_head;
extern constinit u32 g_history_count;
extern constinit u32 g_history_cursor;
// Origin of each history slot: bit i set = g_history[i] came from a line COM1
// edited (security/auth.h AuthChannel::Serial). Recalling such an entry
// (arrows, `!!`, `!N`) runs as Serial input. Slot-aligned, so a console
// session switch parks it with the ring (shell.cpp ShellSwitchSession).
extern constinit u8 g_history_serial;
// Monotonic generation incremented under `g_history_lock` by every
// `ShellHistorySecureWipe()`. Arrow-key recall (`ShellHistoryPrev`/`Next`)
// snapshots this generation while copying the entry and re-checks it under
// `g_history_lock` in `ReplaceLineIfWipeGen` so a recall that raced a wipe
// never lands in `g_input` or raises `g_line_from_serial`.
extern constinit u64 g_history_wipe_gen;
// NOLINTEND(bugprone-dynamic-static-initializers)

// Statement boundaries inside the g_history_lock holds that take, drop or
// swap the live line and clear its serial mark (ShellInterruptLine,
// ShellSubmit, ShellHistorySecureWipe, ShellSwitchSession). COM1 edits
// (ShellFeedChar, ShellSerialEdit*) never take g_history_lock, so they can
// land at any of these points; host tests inject a COM1 edit (or the End of
// one already open) at each one (tests/host/test_w3s_e2_shell.cpp). The
// kernel build compiles every point to nothing.
enum class ShellHoldPoint : u32
{
    InterruptHoldStart,
    InterruptMarkCleared,
    InterruptLenDropped,
    InterruptLineZeroed,
    SubmitHoldStart,
    SubmitLineCopied,
    SubmitLenDropped,
    SubmitLineZeroed,
    SubmitEditsRead,
    SubmitMarkTaken,
    SubmitReMarkChecked,
    WipeHoldStart,
    WipeGenBumped,
    WipeMarksCleared,
    WipeOriginsCleared,
    WipeBuffersZeroed,
    SwitchMarkTaken,
    SwitchRingSwapped,
    SwitchEditsRead,
    SwitchMarkRetaken,
    // Inside a feeder edit (ShellFeedChar / ShellBackspace), after the edit
    // has read the line length and before it changes the line
    // (tests/host/test_lg_shell_input_lock.cpp).
    FeedLenRead,
    BackspaceLenRead,
};
#ifndef DUETOS_HOST_TEST
#define DUETOS_SHELL_HOLD_POINT(point) ((void)0)
#elif !defined(DUETOS_SHELL_HOLD_POINT)
#define DUETOS_SHELL_HOLD_POINT(point) ((void)0)
#endif
static_assert(kHistoryCap <= 8, "g_history_serial holds one bit per history slot");

/// Caller must hold g_history_lock. Record `line` into the history ring; a
/// duplicate of the newest entry is not stored again, but keeps the lower trust
/// (`from_serial`) of the two. It does not filter: the caller (HistoryPush)
/// has already refused empty and '!' lines.
void HistoryPushLocked(const char* line, bool from_serial);
/// Record a submitted line. `from_serial`: COM1 edited it. An empty line or a
/// '!' history reference is refused before g_history_lock is taken. Otherwise
/// the lock is acquired and, when `expected_wipe_gen != nullptr`, the
/// submission is dropped if `g_history_wipe_gen != *expected_wipe_gen` (a
/// logout/session-switch wipe intervened after the line was snapshotted).
/// Returns false when skipped (empty, starts with '!', or stale
/// `expected_wipe_gen`), and true when accepted (either appended as a new slot
/// or deduplicated into the newest slot while preserving the lower trust).
bool HistoryPush(const char* line, bool from_serial = false, const u64* expected_wipe_gen = nullptr);
/// Reset g_history_cursor to 0 under g_history_lock.
void HistoryResetCursor();
/// Caller must hold g_history_lock (or be in a single-threaded host test).
const char* HistoryAt(u32 n);
/// True when `entry` (a pointer HistoryAt / HistoryExpand returned) came
/// from a serial line. False for any other pointer. Caller must hold
/// g_history_lock (or be in a single-threaded host test).
bool HistoryEntryFromSerial(const char* entry);

/// Origin marks (the live line's serial mark, g_history_serial) parked per
/// console session; session ids are mux slots < kOriginSessions.
/// HistoryOriginSwitchLocked / HistoryOriginFallbackLocked require
/// `g_history_lock` to already be held so callers (`ShellSwitchSession`,
/// `ShellActiveSession`) swap the mux ring and origin bits atomically in one
/// critical section.
/// HistoryOriginWipeAllLocked: clears g_history_serial, all parked session
/// history origin bits, and all parked `g_session_line_serial` marks while
/// g_history_lock is already held (called from ShellHistorySecureWipe).
inline constexpr u32 kOriginSessions = 8;
bool HistoryOriginSwitchLocked(u32 from_sid, u32 to_sid, bool outgoing_line);
bool HistoryOriginFallbackLocked();
void HistoryOriginWipeAllLocked();
const char* HistoryExpand(const char* line);

// `!!` / `!N` recall into a caller-owned buffer. `line` is never
// written. A recalled entry never starts with '!' (HistoryPush
// refuses such lines and HistoryExpand refuses to return one), so
// an expanded line can never expand again. NotReference: `line`
// does not start with '!' and `out` is untouched. NoSuchEntry:
// no valid recall. TooLong: the entry does not fit in `out_cap`
// bytes (NUL included); `out[0] == '\0'`.
enum class HistoryRecallResult : u8
{
    NotReference,
    Expanded,
    NoSuchEntry,
    TooLong,
};
/// `from_serial` (optional): set to whether the recalled entry came from a
/// serial line (HistoryEntryFromSerial); false unless Expanded.
HistoryRecallResult HistoryRecallInto(const char* line, char* out, u32 out_cap, bool* from_serial = nullptr);

// Secret masking after expansion (shell_secret_line.h). ShellSecretLookup
// is the ShellAliasLookupFn every masking / history-exclusion call passes:
// for a word naming an alias it returns the alias expansion, for a `$NAME`
// word the env value Dispatch would substitute for it, else nullptr. So
// `set X login` + `time $X alice pw` masks and drops from history like the
// literal `time login alice pw`. Definitions live in shell_state.cpp.
const char* ShellSecretLookup(const char* word, u32 len);
// Console-write `line` and a newline with its secret arguments shown as
// `*`. Every path that echoes a whole command line (history recall, the
// `assert` verdict, script diagnostics) goes through this.
void ShellWriteMaskedLine(const char* line);

// ---------------------------------------------------------------
// Live input edit buffer (g_input + g_len) and the latched
// Ctrl+C interrupt flag (g_interrupt). Definitions live in
// shell_state.cpp; declared here so the dispatch + tab-completion
// sibling TUs can read them without going through a public API.
//
// ReplaceLine wipes the visible line + reloads the buffer with
// `text` (or clears it if `text == nullptr`). Used by the
// history Prev / Next handlers and by the interactive completer.
// ---------------------------------------------------------------
// NOLINTBEGIN(bugprone-dynamic-static-initializers) — see g_env note above
extern constinit char g_input[kInputMax];
extern constinit u32 g_len;
extern constinit bool g_interrupt;
// Leaf spinlock guarding every access to g_input / g_len. Several tasks edit
// the live line (keyboard reader, which also carries on-screen-keyboard keys;
// COM1 pump; Terminal app), so each edit and each step of a line take / drop /
// swap runs under it. Lock order: g_history_lock -> g_input_lock; nothing is
// taken under g_input_lock. Never hold it across ConsoleWrite*, KLOG_*,
// SerialWrite, a DUETOS_SHELL_HOLD_POINT in a g_history_lock holder, or any
// call that can block. Two lock-free g_len peeks remain, both harmless when
// stale: ShellRedrawAfterLogLine (klog path, cosmetic) and ShellSubmit's
// "text left behind?" re-check (can only over-mark the next line as Serial).
extern constinit duetos::sync::SpinLock g_input_lock;
// NOLINTEND(bugprone-dynamic-static-initializers)

void ReplaceLine(const char* text);
/// Replace `g_input` / `g_len` under `g_history_lock` iff `g_history_wipe_gen
/// == expected_wipe_gen` (optionally raising `*line_from_serial` atomically
/// inside the same lock hold when `set_serial` is true), then echo outside
/// `g_history_lock`. Returns false without mutating `g_input`, `g_len`,
/// `*line_from_serial`, or the console when a wipe intervened.
bool ReplaceLineIfWipeGen(const char* text, u64 expected_wipe_gen, bool* line_from_serial, bool set_serial);

// ---------------------------------------------------------------
// Exit code of the most recently dispatched command. Surfaced to
// scripts via the special `$?` token in $VAR substitution.
// Definition lives in shell_state.cpp.
//
// Convention: 0 = success, 1 = generic failure, 2 = misuse of
// shell builtin (POSIX flavour), 127 = command not found.
// Handlers are not required to call ShellSetExit on success — the
// dispatcher resets to 0 before each command runs.
// ---------------------------------------------------------------
i32 ShellLastExit();
void ShellSetExit(i32 code);

// A command that waits for a peer gives its socket this receive timeout and
// checks for Ctrl+C after each one: without a timeout SocketRecvStream waits for
// ever, and nothing can end a wait inside it.
constexpr u64 kShellRecvPollTicks = 10;  // 100 ms
constexpr i64 kShellRecvTimedOut = -110; // SocketRecvStream's -ETIMEDOUT

// Check for Ctrl+C in a loop that can run long. True when the command has to
// end: "^C" is printed and `$?` is 130. (shell_interrupt.cpp)
bool ShellStopRequested();

// ---------------------------------------------------------------
// Top-level dispatcher (shell_dispatch.cpp). Splits a submitted
// line into pipe stages, expands `!` history references and the
// $VAR token-substitution, then walks the if/else chain that
// matches the canonical command list against argv[0]. Tokens follow
// the quote rules in shell_tokenize.h.
//
// `line` may be any size (a 64-byte script line, kInputMax
// g_input): Dispatch tokenises it in place but never writes past
// its NUL. History recall and alias expansion build into buffers
// owned by Dispatch and run from those.
//
// Definition lives in shell_dispatch.cpp; declared here so the
// public ShellSubmit wrapper in shell.cpp can call it.
// ---------------------------------------------------------------
void Dispatch(char* line);

// Render the current prompt. Reads $PS1 from the env table if
// set; defaults to "$ ". Definition lives in shell_dispatch.cpp;
// declared here so ShellInit / ShellSubmit (shell.cpp) and the
// tab-completer (shell_complete.cpp) can call it after dispatch
// or after a multi-candidate completion list.
void Prompt();
// Re-echo the line being edited (g_input[0..g_len)) with password / key
// arguments shown as `*` (shell_secret_line.h). Every redraw of g_input
// goes through this, never a raw ConsoleWrite(g_input).
void ShellEchoInputMasked();

// Canonical built-in command table (name, help group, synopsis, summary):
// kCommandSet / kCommandCount / ShellCommandFind / kShellHelpGroups live in
// shell_command_table.h (included above). `help`, the `man` fallback,
// `which` / `type`, the tab-completer and the crash-trace check all read
// it; use kCommandSet[i].name for the name.

// ---------------------------------------------------------------
// Pure path / parse helpers (shell_pathutil.cpp). Used across the
// shell for string handling that has no other dependencies.
//
// TmpLeaf / FatLeaf strip the /tmp + /fat prefix off a path and
// hand back a pointer into the original string at the leaf name
// (or nullptr if the path doesn't match). ParseU64Str accepts
// decimal or 0x-hex; ParseInt is the i64 wrapper used by
// commands that take a small positive count.
// ---------------------------------------------------------------
const char* TmpLeaf(const char* path);
const char* FatLeaf(const char* path);
// DiskAliasPath rewrites the legacy "/fat[/...]" shell alias onto
// the canonical "/disk/0[/...]" registry mount so every file
// command resolves through the one `VfsResolve` path. Returns
// `path` unchanged for non-/fat inputs; otherwise writes into
// `buf` (cap bytes) and returns `buf`.
const char* DiskAliasPath(const char* path, char* buf, u32 cap);
bool ParseU64Str(const char* s, u64* out);

bool ParseU32Str(const char* s, u32* out);

// *v = *v * base + digit. False, with *v unchanged, when that would exceed
// `max`, so a digit loop can refuse or cap a long number instead of wrapping it.
inline bool AccumulateDigit(u64* v, u32 base, u64 digit, u64 max)
{
    if (digit > max || *v > (max - digit) / base)
        return false;
    *v = *v * base + digit;
    return true;
}
// 0 for anything that is not a number in i64. Only for a count where 0 means
// "use the default"; where 0 is a value, use ParseU32Str and see its result.
i64 ParseInt(const char* s);
bool ParseI64(const char* s, i64* out);
bool ParseU16Decimal(const char* s, u16* out);
bool ParseHex32(const char* s, u32* out);

// ---------------------------------------------------------------
// Filesystem I/O helpers (shell_fsio.cpp).
//
// A command either acts on a whole file or says why not and sets
// `$?`. Two ways to get the bytes:
//   - ShellStreamFile hands the file to a sink piece by piece, any
//     size (hashes, counts, dumps, head, grep).
//   - ShellFileBody holds the whole file on the heap up to a limit,
//     for a command that needs it in one piece (sort, readelf, ...).
//
// ReadFileToBuf is for a caller with a small fixed buffer: it clamps
// silently at `cap`, so only motd, truncate (/tmp only, whose files
// fit) and cp (asks for one byte more than it takes) may use it.
// Returns the bytes copied, or u32(-1) if the path doesn't resolve or
// the read failed. Never dereferences a nullptr buf.
//
// SliceLines walks `scratch[0..n)` and populates parallel
// `offs[]`/`lens[]` arrays — one entry per line, excluding the
// terminating '\n'. The unterminated final line is counted.
// Returns the number of lines written (capped at `cap`).
// ---------------------------------------------------------------
u32 ReadFileToBuf(const char* path, char* buf, u32 cap);
// fat32::Fat32ReadFileStream for a command: ends at Ctrl+C as well. `*stopped`
// then says so (ShellStopRequested has printed it and set `$?`) and the result
// is true; false is a read error, as before.
bool ShellStreamFat32(const duetos::fs::fat32::Volume* v, const duetos::fs::fat32::DirEntry* e,
                      bool (*cb)(const u8* data, u64 len, void* ctx), void* ctx, bool* stopped);
u32 SliceLines(const char* scratch, u32 n, u32* offs, u32* lens, u32 cap);

// Takes the next piece of a file; false = the sink wants no more. The piece is
// only valid during the call.
using ShellSinkFn = bool (*)(const u8* data, u64 len, void* ctx);

enum class ShellReadStatus : u8
{
    Ok,      // the whole file, or all the sink wanted of it
    Stopped, // Ctrl+C: "^C" is printed and `$?` is 130
    NotFound,
    IsDirectory,
    IoError,         // the volume failed or the file ends before its size; what the sink got is not the file
    TooBigForDevice, // exFAT / ext4 / NTFS metadata claims more than the device holds; nothing was read
};

// Where a bare path (no mount prefix) is looked up first.
enum class ShellLookup : u8
{
    MountTable,   // as `cat` does; what `source`, `exec` and `man` must do (no disk file replaces /etc/...)
    Fat32RootDir, // FAT32 volume 0 first (sha256sum, wc, crc32, ...), then the mount table
};

// Stream a resolved file to `sink` (shell_filesystem.cpp). Checks Ctrl+C before
// every piece; the size is not a limit, so a sink that collects must bound
// itself. Task context. FAT32 calls the sink while holding that volume's
// Fat32VolumeGuard (a sleeping mutex): a sink may take only leaf spinlocks,
// never a sleeping lock. ShellStopRequested's hook may take spinlocks only (the
// drsh hook goes through the socket and TCP locks), never block or print.
ShellReadStatus VfsStreamNode(const duetos::fs::VfsNode& n, ShellSinkFn sink, void* ctx);
// One FAT32 file to `sink`. A chain that ends before the size is IoError.
ShellReadStatus ShellStreamFat32File(const duetos::fs::fat32::Volume* v, const duetos::fs::fat32::DirEntry* e,
                                     ShellSinkFn sink, void* ctx);
// Any path a command takes: /tmp, then (`lookup`) FAT32 volume 0, then every
// mount. The caller has passed the FsRead gate.
ShellReadStatus ShellStreamFile(const char* path, ShellSinkFn sink, void* ctx, ShellLookup lookup);
// "<CMD>: NO SUCH FILE | IS A DIRECTORY | I/O ERROR: <path>" and `$?` = 1.
// Silent for Ok and Stopped.
void ShellReportRead(const char* cmd, const char* path, ShellReadStatus status);

// Largest file a command that needs the whole body takes.
inline constexpr u32 kShellFileMax = duetos::fs::kTmpFsPrivateContentMax;

enum class ShellAppend : u8
{
    Ok,
    TooLarge,
    NoMemory,
};

/// A file body on the heap. Owns its buffer (wiped before it is freed: a pipe
/// file may hold anything a command printed); not copyable or movable; used by
/// one task. Grows by doubling from 4 KiB as bytes arrive, never from a size
/// the file system claims.
class ShellFileBody
{
  public:
    ShellFileBody() = default;
    ~ShellFileBody();
    ShellFileBody(const ShellFileBody&) = delete;
    ShellFileBody& operator=(const ShellFileBody&) = delete;

    /// The whole of `path`, at most `max` bytes. False, with `cmd`'s message
    /// printed and `$?` set, when it cannot be had; the contents then mean
    /// nothing. After true, Data() is not null even for an empty file.
    bool Load(const char* cmd, const char* path, u32 max, ShellLookup lookup);
    /// Append, keeping the total at or below `max`. Unchanged unless Ok.
    ShellAppend Append(const u8* data, u64 len, u32 max);
    void Clear() { m_size = 0; }

    const u8* Data() const { return m_data; }
    const char* Text() const { return reinterpret_cast<const char*>(m_data); }
    u32 Size() const { return m_size; }

  private:
    u8* m_data = nullptr;
    u32 m_capacity = 0;
    u32 m_size = 0;
};

// Print text[0..n), asking for Ctrl+C every 512 bytes. False when stopped.
bool ShellPrintBytes(const char* text, u32 n);

// Most lines a command that keeps a table of them takes.
inline constexpr u32 kShellMaxLines = 4096;

/// The lines of a text as SliceLines gives them, on the heap. Owns the table,
/// not the text; not copyable; used by one task.
class ShellLineTable
{
  public:
    ShellLineTable() = default;
    ~ShellLineTable();
    ShellLineTable(const ShellLineTable&) = delete;
    ShellLineTable& operator=(const ShellLineTable&) = delete;

    /// False, with `cmd`'s message printed and `$?` = 1, above kShellMaxLines
    /// lines or without memory. Call once.
    bool Build(const char* cmd, const char* path, const char* text, u32 n);

    u32 Count() const { return m_count; }
    u32 Offset(u32 i) const { return m_offs[i]; }
    u32 Length(u32 i) const { return m_lens[i]; }
    u32* Offsets() { return m_offs; } // for a sort: both arrays move together
    u32* Lengths() { return m_lens; }

  private:
    u32* m_offs = nullptr; // one allocation; m_lens is its second half
    u32* m_lens = nullptr;
    u32 m_count = 0;
};

// ---------------------------------------------------------------
// Networking primitives (shell_network.cpp). Pure helpers shared
// by every networking command — extracted so the heavier net
// commands still in shell.cpp (dhcp/route/wifi/net/usbnet) can
// reach them through this header.
// ---------------------------------------------------------------
} // namespace duetos::core::shell::internal

namespace duetos::net
{
struct Ipv4Address;
}

namespace duetos::core::shell::internal
{
bool ParseIpv4(const char* s, duetos::net::Ipv4Address* out);
void WriteIpv4(duetos::net::Ipv4Address ip);
void WriteMac(const u8 mac[6]);
bool Ipv4IsZero(duetos::net::Ipv4Address ip);

// ---------------------------------------------------------------
// Shared console-output formatters (shell_format.cpp). Numeric
// printers used by every command that emits a value. Hoisted so
// each sibling TU can reach them through this header instead of
// carrying its own local copy.
//
// WriteU64Dec / WriteU8TwoDigits / WriteU64Hex / WriteI64Dec all
// emit directly to the kernel console via ConsoleWriteChar /
// ConsoleWrite. WriteU64Hex defaults to 16-nibble width; pass 0
// to strip leading zeros.
// ---------------------------------------------------------------
void WriteU64Dec(u64 v);
void WriteU8TwoDigits(u8 v);
void WriteU64Hex(u64 v, u32 digits = 16);
void WriteI64Dec(i64 v);
void WritePadLeft(const char* s, u64 width);

// ---------------------------------------------------------------
// Trivial info / housekeeping commands (shell_core.cpp). Banner /
// status commands that need nothing beyond the console driver,
// RTC, scheduler tick clock, or the env table above.
// ---------------------------------------------------------------
void CmdAbout();
void CmdVersion();
void CmdClear();
void CmdConsole(u32 argc, char** argv);
void CmdPanicTest(u32 argc, char** argv);
void CmdUptime();
void CmdDate();
void CmdYield();
void CmdUname(u32 argc, char** argv);
void CmdWhoami();
void CmdPwd();
void CmdTrue();
void CmdFalse();
void CmdHostname();
void CmdSet(u32 argc, char** argv);
void CmdUnset(u32 argc, char** argv);
void CmdGetenv(u32 argc, char** argv);
void CmdEnv();
void CmdAlias(u32 argc, char** argv);
void CmdUnalias(u32 argc, char** argv);

// ---------------------------------------------------------------
// Filesystem-facing commands (shell_filesystem.cpp). Coreutils-
// style commands that walk tmpfs / ramfs / FAT32 mounts.
// ---------------------------------------------------------------
void CmdCp(u32 argc, char** argv);
void CmdMv(u32 argc, char** argv);
void CmdWc(u32 argc, char** argv);
void CmdHead(u32 argc, char** argv);
void CmdTail(u32 argc, char** argv);
void CmdSort(u32 argc, char** argv);
void CmdUniq(u32 argc, char** argv);
void CmdGrep(u32 argc, char** argv);
void CmdFind(u32 argc, char** argv);
void CmdLs(u32 argc, char** argv);
void CmdCat(u32 argc, char** argv);
void CmdTouch(u32 argc, char** argv);
void CmdRm(u32 argc, char** argv);
// `redirect_idx`: index of the unquoted `>` / `>>` token, or argc for none
// (found by the dispatcher, which knows which tokens were quoted).
void CmdEcho(u32 argc, char** argv, u32 redirect_idx);
void CmdFatls(u32 argc, char** argv);
void CmdFatcat(u32 argc, char** argv);
void CmdFatwrite(u32 argc, char** argv);
void CmdFatappend(u32 argc, char** argv);
void CmdFatnew(u32 argc, char** argv);
void CmdFatrm(u32 argc, char** argv);
void CmdFattrunc(u32 argc, char** argv);
void CmdFatmkdir(u32 argc, char** argv);
void CmdFatrmdir(u32 argc, char** argv);

// A/B boot-slot & signed system-updater administration (shell_bootslot.cpp).
// slotinfo + `update status` are read-only; mutating bootslot/update verbs
// persist to the ESP and gate behind RequireAdmin.
void CmdSlotinfo();
void CmdBootslot(u32 argc, char** argv);
void CmdUpdate(u32 argc, char** argv);

// `tpm baseline reseal confirm` (shell_security.cpp): owner-authorised TPM
// sealed-baseline re-provision; admin session on the local console only.
void CmdTpm(u32 argc, char** argv);

// ---------------------------------------------------------------
// Hardware introspection commands (shell_hardware.cpp). Direct
// readouts of x86 CPU state (CPUID / RFLAGS / TSC / MSR), local
// APIC, SMP topology, PCI inventory, kernel heap / paging stats,
// framebuffer + input + SMBIOS / power / thermal / GPU readouts,
// and the Bochs / BGA mode-set command.
// ---------------------------------------------------------------
void CmdCpuid(u32 argc, char** argv);
void CmdCr();
void CmdRflags();
void CmdTsc();
void CmdHpet();
void CmdTicks();
void CmdMsr(u32 argc, char** argv);
void CmdWrmsr(u32 argc, char** argv);
void CmdIo(u32 argc, char** argv);
void CmdPeek(u32 argc, char** argv);
void CmdPoke(u32 argc, char** argv);
void CmdLapic();
void CmdSmp();
void CmdLspci();
void CmdHdaJacks();
void CmdMei();
void CmdMePsp();
void CmdNpu();
void CmdAutonomic(u32 argc, char** argv);
void CmdHeap(u32 argc, char** argv);
void CmdPaging();
void CmdVtop(u32 argc, char** argv);
void CmdFb();
void CmdKbdStats();
void CmdMouseStats();
void CmdSmbios();
void CmdPower();
void CmdThermal();
void CmdHwmon();
void CmdCpuFreq(u32 argc, char** argv);
void CmdBrightness(u32 argc, char** argv);
void CmdHw(u32 argc, char** argv);
void CmdGpu();
void CmdGfx(u32 argc, char** argv);
void CmdGfxStats();
void CmdVbe(u32 argc, char** argv);
void CmdDpms(u32 argc, char** argv);
void CmdMonitor(u32 argc, char** argv);
void CmdFbdump(u32 argc, char** argv);

// ---------------------------------------------------------------
// Networking commands (shell_network.cpp). The simpler half of
// the network surface — wire-protocol probes (ping/http/ntp/
// nslookup), iface listing (nic/ifconfig), ARP/IP stats. The
// heavier networking commands (dhcp / route / wifi / net / fwtrace /
// usbnet) stay in shell.cpp until a follow-up slice extracts them.
// ---------------------------------------------------------------
void CmdPing(u32 argc, char** argv);
void CmdWg(u32 argc, char** argv);
void CmdHttp(u32 argc, char** argv);
void CmdNtp(u32 argc, char** argv);
void CmdNslookup(u32 argc, char** argv);
void CmdNic();
void CmdIfconfig();
void CmdArp();
void CmdIpv4();
void CmdNetIpv6(const char* args);
void CmdIpv6(u32 argc, char** argv);
void CmdNetNfs(const char* args);
void CmdNetNfs(u32 argc, char** argv);
void CmdNetPrint(const char* args);
void CmdNetPrint(u32 argc, char** argv);
void CmdCheckpoint(u32 argc, char** argv);
void CmdLivepatch(u32 argc, char** argv);
void CmdDhcp(u32 argc, char** argv);
void CmdRoute(u32 argc, char** argv);
void CmdNetscan();
void CmdWifi(u32 argc, char** argv);
void CmdFirewall(u32 argc, char** argv);
void CmdFwPolicy(u32 argc, char** argv);
void CmdFwTrace(u32 argc, char** argv);
void CmdCrTrace(u32 argc, char** argv);
void CmdNet(u32 argc, char** argv);
void CmdUsbNet(u32 argc, char** argv);
void CmdBt(u32 argc, char** argv);
void CmdDrshd(u32 argc, char** argv);
void CmdSvc(u32 argc, char** argv);

// ---------------------------------------------------------------
// Kernel debug + introspection commands (shell_debug.cpp).
// Memory dump, breakpoint interface, runtime probe arming,
// instruction decode, symbol resolver, RE/triage `inspect`,
// global state snapshot, log-threshold trace toggle.
// ---------------------------------------------------------------
void CmdMemDump(u32 argc, char** argv);
void CmdBp(u32 argc, char** argv);
void CmdDbg(u32 argc, char** argv);
void CmdProbe(u32 argc, char** argv);
void CmdInstr(u32 argc, char** argv);
void CmdAddr2Sym(u32 argc, char** argv);
void CmdInspect(u32 argc, char** argv);
void CmdLockdepPanic(u32 argc, char** argv);
void CmdCapAuditMode(u32 argc, char** argv);
void CmdTracer(u32 argc, char** argv);
void CmdPerf(u32 argc, char** argv);
void CmdDomain(u32 argc, char** argv);
void CmdModule(u32 argc, char** argv);
void CmdCpuFeatures();
void CmdDumpState();
void CmdTrace(u32 argc, char** argv);
void CmdHealth(u32 argc, char** argv);
void CmdLeakCheck(u32 argc, char** argv);
void CmdLoglevel(u32 argc, char** argv);
void CmdLogcolor(u32 argc, char** argv);
void CmdLogarea(u32 argc, char** argv);
void CmdLogclock(u32 argc, char** argv);
void CmdKdbg(u32 argc, char** argv);
void CmdDfix(u32 argc, char** argv);
void CmdKpath(u32 argc, char** argv);
void CmdDintro(u32 argc, char** argv);
void CmdSelfthink(u32 argc, char** argv);
void CmdMetrics();
void CmdFaultInject(u32 argc, char** argv);

// ---------------------------------------------------------------
// Admin gate. Returns true if the running line may act as admin
// (ShellLineIsAdmin), otherwise prints a denial line, klogs a
// warning, and returns false. Used by the dispatcher's gate switch
// + the small handful of commands that do per-subcommand admin
// checks (e.g. `guard`). Definition lives in shell_security.cpp.
// ---------------------------------------------------------------
bool RequireAdmin(const char* cmd);

/// Gate of `reboot` and `shutdown`: the line may end the machine
/// (security/auth.h AuthLineMayPower). Otherwise prints why not, returns false.
bool RequirePowerRight(const char* cmd);

/// Physical-presence gate for owner-authority commands (`tpm baseline reseal
/// confirm`, `update floor-reset confirm`; shell_security.cpp). On top of an
/// admin session it needs: a Local line (not COM1 / drsh shell), no open drsh
/// desktop channel, and the session user's password typed at command time with
/// no remote-injected key (security/local_presence.h, BrokerConfirmLocalAdminPassword).
/// Prints the denial and sets the exit code on failure.
bool RequireLocalPresence(const char* cmd);

/// Silent admin predicate for the running shell line: one auth
/// snapshot (security/auth.h AuthCurrentSession) holds an Admin
/// session AND the line's input channel (its task binding: Serial
/// pump, drsh Remote, else Local) equals the session's console
/// (AuthSnapshotAdminOnLine). A Serial or drsh line never borrows a
/// keyboard admin's session. Kernel task context.
bool ShellLineIsAdmin();

/// Cap-aware gate. Passes when:
///   (1) ShellLineIsAdmin() (admin holds every cap implicitly, on
///       the session's own console only), OR
///   (2) the shell's pseudo-process holds `cap` via a live broker
///       lease (the user ran `elevate <cap>` recently) AND that
///       lease was taken on this line under the current session
///       state (ShellElevationOwnedByLine). A lease taken on the
///       keyboard does not cover a COM1 or drsh line, nor survive a
///       logout / new login / role change.
/// On denial: prints DENIED + the missing cap name and, if the
/// active user's roles would grant this cap, hints at the elevate
/// command to use.
bool RequireCap(::duetos::core::Cap cap, const char* cmd);

/// True when the shell elevation leases were taken by an `elevate`
/// on the running line's channel under the current session
/// generation (one auth snapshot). Kernel task context.
bool ShellElevationOwnedByLine();

// ---------------------------------------------------------------
// Executable + low-level read commands (shell_exec.cpp). Loaders
// for native ELF + Linux ELF + raw block-device peek + ABI
// translation table dump.
// ---------------------------------------------------------------
enum class ShellExternalKind : u8
{
    None = 0,
    LinuxExec = 1,
    PeExec = 2,
};

// Spawn one pipeline stage (`linuxexec` or `peexec`) with kernel IPC pipe
// stdio overrides attached via `core::SpawnAttachPipeStdio` before scheduler
// publication and return a pre-publication retained `Process*` for exit wait.
bool ShellSpawnExternalStage(ShellExternalKind kind, u32 argc, char** argv,
                             const ::duetos::core::SpawnStdioPipeConfig& stdio, u64* out_pid,
                             ::duetos::core::Process** out_retained_proc);

/// Echo what `child` writes to `read_pipe` until its last writer is gone, then
/// wait for it to exit and return its exit code. The shell interrupt is polled
/// every tick, also while the child is silent; it kills the child and returns
/// 130. Consumes the caller's read reference on the pipe. Shell task context;
/// sleeps (shell_dispatch.cpp).
i32 ShellDrainAndWaitChild(u32 read_pipe, ::duetos::core::ScopedProcessRef& child, u64 pid);

void CmdLinuxexec(u32 argc, char** argv);
// Load a Windows PE/.exe from FAT32 and spawn it as a ring-3 Win32
// process (twin of CmdLinuxexec for the PE path).
void CmdPeexec(u32 argc, char** argv);
void CmdTranslate();
void CmdRead(u32 argc, char** argv);
void CmdExec(u32 argc, char** argv);
void CmdReadelf(u32 argc, char** argv);
void CmdPeTriage(u32 argc, char** argv);
void CmdUnzip(u32 argc, char** argv);
void CmdWget(u32 argc, char** argv);
void CmdSha256Sum(u32 argc, char** argv);
void CmdBase64(u32 argc, char** argv);
void CmdXxd(u32 argc, char** argv);
// CmdWc is declared higher up alongside CmdHead / CmdTail
// (the cluster of coreutils-style text-file readers).
void CmdTr(u32 argc, char** argv);
void CmdDd(u32 argc, char** argv);
void CmdCrc32(u32 argc, char** argv);
void CmdCmp(u32 argc, char** argv);
void CmdTee(u32 argc, char** argv);
void CmdLiveUpdate(u32 argc, char** argv);

// ---------------------------------------------------------------
// Process + security commands. Kill / Spawn live in
// shell_process.cpp; Guard / AttackSim live in shell_security.cpp.
// ---------------------------------------------------------------
void CmdKill(u32 argc, char** argv);
void CmdSpawn(u32 argc, char** argv);
void CmdSuspend(u32 argc, char** argv);
void CmdResume(u32 argc, char** argv);
void CmdAffinity(u32 argc, char** argv);
void CmdGuard(u32 argc, char** argv);
void CmdAttackSim();
void CmdSecEvents(u32 argc, char** argv);
void CmdPolicy(u32 argc, char** argv);
void CmdCaplog(u32 argc, char** argv);
void CmdPurple();

// ---------------------------------------------------------------
// Misc trivial utility commands (shell_utilities.cpp). Commands
// that touch only one or two kernel subsystems and don't need
// any of the larger TU-private helpers in shell.cpp.
// ---------------------------------------------------------------
void CmdBasename(u32 argc, char** argv);
void CmdDirname(u32 argc, char** argv);
void CmdFlushTlb();
void CmdMem();
void CmdMode();
void CmdHistory();
void CmdSleep(u32 argc, char** argv);
[[noreturn]] void CmdShutdownNow();
void CmdColor(u32 argc, char** argv);
void CmdRand(u32 argc, char** argv);
void CmdUuid(u32 argc, char** argv);
void CmdChecksum(u32 argc, char** argv);
void CmdReset();
void CmdTac(u32 argc, char** argv);
void CmdNl(u32 argc, char** argv);
void CmdRev(u32 argc, char** argv);
void CmdExpr(u32 argc, char** argv);
void CmdHexdump(u32 argc, char** argv);
void CmdStat(u32 argc, char** argv);
void CmdCal();
void CmdBeep(u32 argc, char** argv);
void CmdNarrator(u32 argc, char** argv);
void CmdSeq(u32 argc, char** argv);
void CmdDmesg(u32 argc, char** argv);
void CmdStats();
void CmdMan(u32 argc, char** argv);
/// Prints one command-table row the way `help <cmd>` does: the synopsis and
/// summary, then the extra usage lines. Defined in shell_dispatch.cpp; also
/// the `man` fallback for commands without an /etc/man page.
void ShellWriteCommandUsage(const ShellCommandInfo& info);

// ---------------------------------------------------------------
// Account management commands (shell_security.cpp). Thin wrappers
// around auth.h. Admin-only paths are enforced inside each
// handler so the kernel-side API stays pure data-access.
// ---------------------------------------------------------------
void CmdUsers();
void CmdUseradd(u32 argc, char** argv);
void CmdUserdel(u32 argc, char** argv);
void CmdUnlock(u32 argc, char** argv);
void CmdPasswd(u32 argc, char** argv);
void CmdLogout();
void CmdSu(u32 argc, char** argv);
void CmdLoginCmd(u32 argc, char** argv);
void CmdIdleLock(u32 argc, char** argv);

// RBAC + elevation broker commands (shell_security.cpp).
void CmdElevate(u32 argc, char** argv);
void CmdRoles(u32 argc, char** argv);
void CmdRoleAdd(u32 argc, char** argv);
void CmdRoleDel(u32 argc, char** argv);
void CmdElevations();

// ---------------------------------------------------------------
// Storage / mount / device-list commands (shell_storage.cpp).
// Thin views over the block layer + GPT parser + mount table.
// (Fat* commands and CmdRead are queued for a follow-up slice.)
// ---------------------------------------------------------------
void CmdMount();
// `mount -t ...` / `mount -u ...` (shell_netfs_mount.cpp): foreign FAT32 /
// exFAT read-only and NFSv3 attach, detach of those mounts only.
void CmdMountAttach(u32 argc, char** argv);
// `quota` (shell_fsio.cpp): report, and admin enable / limit of disk quotas.
void CmdQuota(u32 argc, char** argv);
void CmdLsblk();
void CmdLsgpt();
void CmdLsmod();
void CmdMkfs(u32 argc, char** argv);
void CmdMkfsDuetfs(u32 argc, char** argv);
void CmdFstrim(u32 argc, char** argv);
// shell_install.cpp. ShellInstallTakeLine: true when `line` answered an open
// question of `install` (which disk, `ERASE <name>`) and must not run as a
// command. Dispatch asks it about every top-level line.
void CmdInstall(u32 argc, char** argv);
bool ShellInstallTakeLine(const char* line);
void CmdLastdump();

// ---------------------------------------------------------------
// Extended get/set/manipulate commands (shell_extra.cpp).
// Coreutils-flavour additions that round out the shell's day-to-
// day surface — directory create/remove that routes between tmpfs
// and FAT, file truncate, path canonicalisation, identity readouts
// (id / groups / nproc / arch / tty), POSIX aliases (type /
// printenv), filesystem-usage views (df / du), scheduler load,
// history wipe, blocking pause, generator (yes), sync placeholder,
// raw x86 I/O port access (admin-gated).
// ---------------------------------------------------------------
void CmdMkdir(u32 argc, char** argv);
void CmdRmdir(u32 argc, char** argv);
void CmdTruncate(u32 argc, char** argv);
void CmdRealpath(u32 argc, char** argv);
void CmdId();
void CmdGroups();
void CmdNproc();
void CmdArch();
void CmdTty();
void CmdType(u32 argc, char** argv);
void CmdPrintenv(u32 argc, char** argv);
void CmdDf();
void CmdDu(u32 argc, char** argv);
void CmdLoadavg();
void CmdClearhist();
void CmdPause();
void CmdYes(u32 argc, char** argv);
void CmdSync();
void CmdPort(u32 argc, char** argv);
void CmdAssert(u32 argc, char** argv);
void CmdWatch(u32 argc, char** argv);
void CmdScript(u32 argc, char** argv);
void CmdExit(u32 argc, char** argv);

// ---------------------------------------------------------------
// Load / stress testing (shell_loadtest.cpp). Exercises the
// scheduler + kernel heap under sustained pressure so an operator
// can verify stability and ^C responsiveness on a hot path.
// Admin-gated inside the handler.
// ---------------------------------------------------------------
void CmdLoadTest(u32 argc, char** argv);

// Boot-time stress driver hooks (shell_loadtest.cpp). Same code path
// as the `loadtest` shell command, but reachable from the kernel boot
// hook in kernel/diag/stress_driver.cpp without going through the
// interactive shell or the admin gate. Called from a dedicated kernel
// task spawned after sched + heap are online.
void StressDriverCpu(u32 secs, u32 workers);
void StressDriverMem(u32 mib, u32 secs);
void StressDriverMix(u32 secs, u32 workers, u32 mib);
void StressDriverSpin(u32 secs);

// ---------------------------------------------------------------
// Microbenchmark harness (shell_bench.cpp). Measures cycles/ns
// per op on specific kernel hot paths (KMalloc, sched::Mutex,
// SyscallDispatch, KEvent wakeup). Complement to loadtest —
// stress vs measure. Admin-gated inside the handler.
// ---------------------------------------------------------------
void CmdBench(u32 argc, char** argv);
// `bench tcp` / `bench aesgcm` rows (shell_bench_net.cpp); called by CmdBench behind its admin gate.
void CmdBenchTcp(u32 argc, char** argv);
void CmdBenchAesGcm(u32 argc, char** argv);
/// `bench disk [HANDLE [MIB]]` (shell_bench_disk.cpp): read-only disk
/// throughput and latency. Called by CmdBench after its admin gate.
void BenchDisk(u32 argc, char** argv);

// ---------------------------------------------------------------
// Scripting language v0 (shell_script.cpp).
//
// A small line-indexed interpreter that adds POSIX-shell-flavoured
// control flow on top of the existing Dispatch() pipeline. Supports:
//
//   # comments
//   if CMD ; then ... [elif CMD ; then ... ] [else ... ] fi
//   while CMD ; do ... done
//   for VAR in WORD1 WORD2 ... ; do ... done
//
// Plain command lines are handed straight to Dispatch(). Branch
// conditions read $? after running their CMD: $? == 0 => true.
// Block keywords must lead a line ("if " / "while " / "for " / "fi"
// / "done" / "elif " / "else" / "then" / "do") — mid-line keywords
// are not parsed in v0. The `; then` and `; do` clauses must sit on
// the same line as their introducer (split across lines is v1).
//
// Scope limits (intentional):
//   - 4096 lines per script (kScriptMaxLines), 63 characters per line
//     (kScriptLineMax). `source` runs nothing of a script with more lines
//     or with a longer line that is not a comment.
//   - At most kMaxScriptBlockDepth (16, shell_depth.h) open blocks per chain.
//   - No functions; aliases cover the common cases.
//   - Quoting follows Dispatch (shell_tokenize.h): '...' / "..." in plain
//     lines, in for-word lists and around a ';' in if/while/for headers.
//   - No here-docs, no command substitution, no backgrounding.
//
// Used by CmdSource. The tokeniser ScriptSplitLines() is exposed so
// future commands (e.g. a future `eval` or REPL-time block) can also
// feed the executor.
// ---------------------------------------------------------------
inline constexpr u32 kScriptMaxLines = kShellMaxLines;
inline constexpr u32 kScriptLineMax = 64;

// Walk `body[0..body_n)` and execute it as a script. `body_lines` is
// a parallel array of nul-terminated string pointers, length
// `body_n`. Returns nothing — control flow is observable through
// $? on exit and through the side effects of each Dispatch() call.
// `open_blocks` is the calling chain's open control blocks (DispatchDepths);
// a script that would take it past kMaxScriptBlockDepth runs nothing.
void ScriptExecute(char (*body_lines)[kScriptLineMax], u32 body_n, u32& open_blocks);

// Read `n` bytes from `scratch` and split into lines, copying each
// into `out_lines`. Drops trailing whitespace per line. Returns the
// number of lines populated (capped at `cap`). Lines longer than
// kScriptLineMax-1 are truncated and a warning is klogged.
u32 ScriptSplitLines(const char* scratch, u32 n, char (*out_lines)[kScriptLineMax], u32 cap);

// Script-side `exit N`. Sets a sticky flag the script executor
// checks before each statement; once set, the surrounding
// ExecuteRange / ExecuteIfBlock / ExecuteWhileBlock / ExecuteForBlock
// unwind cleanly and ScriptExecute returns. The exit code lands in
// $? for the caller (CmdSource → outer Dispatch). Outside a script
// (i.e. typed at the prompt) `exit N` just sets $? — there is no
// shell process to terminate.
//
// ScriptExecute() resets the flag at entry so a stale request from
// a previous script doesn't pollute a fresh `source`.
void ScriptRequestExit(i32 code);
bool ScriptExitRequested();

// ---------------------------------------------------------------
// Process / scheduler / memory observability (shell_process.cpp).
// ps / top render the per-task scheduler enumeration; free reports
// memory-frame and kernel-heap totals. (Spawn / Kill / Exec /
// Linuxexec / Translate / Readelf are queued for a follow-up
// slice — they share path-strip / FAT32-load helpers with the
// rest of the shell.)
// ---------------------------------------------------------------
void CmdPs();
void CmdTop();
void CmdFree();
void CmdResmon();

} // namespace duetos::core::shell::internal
