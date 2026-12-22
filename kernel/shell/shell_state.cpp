/*
 * DuetOS — kernel shell: cross-TU shell state.
 *
 * Definitions of the long-lived shell tables that need to be
 * visible from more than one shell sibling TU: the environment
 * table (g_env + EnvFind / EnvSet / EnvUnset), the alias table
 * (g_aliases + AliasFind / AliasSet / AliasUnset), the command
 * history ring (g_history + HistoryPush / HistoryAt /
 * HistoryExpand), and the live input edit buffer (g_input +
 * g_len + g_interrupt + ReplaceLine).
 *
 * Sized helpers (EnvNameEq / EnvCopy / StrEq / StrStartsWith)
 * live inline in shell_internal.h so callers in either table or
 * any sibling TU reach them through the same header without a
 * back-edge here.
 */

#include "shell/shell_internal.h"
#include "shell/shell_secret_line.h"

#include "crypto/wipe.h"
#include "drivers/video/console.h"

namespace duetos::core::shell::internal
{

// The env and alias tables hold shell configuration that changes what a LATER
// line executes (aliases expand before the verb is matched, $VAR lands in
// argv), so every slot is stamped with its writer (shell_line_owner.h):
// boot seeds (/etc/profile) are global; any other slot is visible only to the
// console and session generation that wrote it, and only the line that owns
// the session may write (opus-sec-authz:1). Their strings stay NUL-bounded inside their arrays at every instant
// (EnvCopy never writes a non-NUL into the last byte), so a concurrent
// reader cannot run off a slot.
// GAP: no lock — a reader racing `set` / `unset` / `alias` / `unalias` on
// another task can see a torn value; locking needs every pointer-returning
// EnvFind / AliasFind reader turned into copy-out — revisit when a
// per-session shell state lands.
constinit EnvSlot g_env[kEnvSlotCount] = {};
constinit AliasSlot g_aliases[kAliasSlotCount] = {};

namespace
{
// One-shot boot window in which a Local line seeds global entries
// (ShellInit's /etc/profile, the boot self-tests). Closed by
// ShellConfigSealSeedWindow before any login surface can open; never reopens.
constinit bool g_seed_window_open = true;
} // namespace

void ShellConfigSealSeedWindow()
{
    __atomic_store_n(&g_seed_window_open, false, __ATOMIC_RELEASE);
}

ShellLineView ShellCurrentLineView()
{
    ShellLineView v{};
    v.seed_window_open = __atomic_load_n(&g_seed_window_open, __ATOMIC_ACQUIRE);
#if defined(DUETOS_HOST_TEST)
    // Hosted builds have no auth session or scheduler: the host line is a
    // Local line with no session, so it writes through the seed window (the
    // per-line filtering itself is pinned by tests/host/test_shell_line_owner.cpp).
    v.line_is_local = true;
    v.channel = static_cast<u8>(duetos::core::AuthChannel::Local);
    return v;
#else
    duetos::core::AuthSessionSnapshot s{};
    v.owns_session = ShellLineOwnsSession(&s);
    v.session_active = s.active;
    v.session_generation = s.generation;
    v.channel = static_cast<u8>(ShellLineChannel());
    v.line_is_local = v.channel == static_cast<u8>(duetos::core::AuthChannel::Local);
    return v;
#endif
}

bool ShellConfigMayMutate()
{
    return ShellViewWriteOwner(ShellCurrentLineView()) != kShellOwnerNone;
}

void ShellConfigWipeSessionScoped()
{
    ShellCfgWipeSessionOwned(g_env);
    ShellCfgWipeSessionOwned(g_aliases);
}

EnvSlot* EnvFind(const char* name)
{
    return ShellCfgFind(g_env, name, ShellCurrentLineView());
}

const EnvSlot* EnvFindAnyForMasking(const char* name)
{
    return ShellCfgFindAnyForMasking(g_env, name);
}

bool EnvSlotVisibleNow(const EnvSlot& s)
{
    return __atomic_load_n(&s.in_use, __ATOMIC_ACQUIRE) &&
           ShellViewSlotVisible(ShellCurrentLineView(), __atomic_load_n(&s.owner, __ATOMIC_ACQUIRE));
}

bool EnvSet(const char* name, const char* value)
{
    if (!ShellNameValid(name))
    {
        return false;
    }
    u64 owner = kShellOwnerNone;
    EnvSlot* s = ShellCfgClaim(g_env, name, ShellCurrentLineView(), &owner);
    if (s == nullptr)
    {
        return false;
    }
    EnvCopy(s->name, name, kEnvNameMax);
    EnvCopy(s->value, value, kEnvValueMax);
    ShellCfgPublish(s, owner);
    return true;
}

bool EnvUnset(const char* name)
{
    return ShellCfgUnset(g_env, name, ShellCurrentLineView());
}

AliasSlot* AliasFind(const char* name)
{
    return ShellCfgFind(g_aliases, name, ShellCurrentLineView());
}

const AliasSlot* AliasFindAnyForMasking(const char* name)
{
    return ShellCfgFindAnyForMasking(g_aliases, name);
}

bool AliasSlotVisibleNow(const AliasSlot& s)
{
    return __atomic_load_n(&s.in_use, __ATOMIC_ACQUIRE) &&
           ShellViewSlotVisible(ShellCurrentLineView(), __atomic_load_n(&s.owner, __ATOMIC_ACQUIRE));
}

bool AliasSet(const char* name, const char* expansion)
{
    if (!ShellAliasNameValid(name))
    {
        return false;
    }
    u64 owner = kShellOwnerNone;
    AliasSlot* s = ShellCfgClaim(g_aliases, name, ShellCurrentLineView(), &owner);
    if (s == nullptr)
    {
        return false;
    }
    EnvCopy(s->name, name, kEnvNameMax);
    EnvCopy(s->expansion, expansion, kAliasExpansionMax);
    ShellCfgPublish(s, owner);
    return true;
}

AliasExpandResult AliasExpandInto(const char* line, char* out, u32 out_cap)
{
    if (line == nullptr || out == nullptr || out_cap == 0)
    {
        return AliasExpandResult::NoAlias;
    }
    // Copy the first token into a bounded name buffer: `line` is
    // const (it may be a caller's small or read-only buffer). A
    // token that cannot fit a name slot cannot name an alias.
    u32 wend = 0;
    while (line[wend] != '\0' && line[wend] != ' ' && line[wend] != '\t')
    {
        ++wend;
    }
    if (wend == 0 || wend >= kEnvNameMax)
    {
        return AliasExpandResult::NoAlias;
    }
    char name[kEnvNameMax];
    for (u32 i = 0; i < wend; ++i)
    {
        name[i] = line[i];
    }
    name[wend] = '\0';
    const AliasSlot* a = AliasFind(name);
    if (a == nullptr)
    {
        return AliasExpandResult::NoAlias;
    }
    u32 o = 0;
    for (u32 i = 0; a->expansion[i] != '\0'; ++i)
    {
        if (o + 1 >= out_cap)
        {
            out[0] = '\0';
            return AliasExpandResult::TooLong;
        }
        out[o++] = a->expansion[i];
    }
    for (u32 i = wend; line[i] != '\0'; ++i)
    {
        if (o + 1 >= out_cap)
        {
            out[0] = '\0';
            return AliasExpandResult::TooLong;
        }
        out[o++] = line[i];
    }
    out[o] = '\0';
    return AliasExpandResult::Expanded;
}

bool AliasUnset(const char* name)
{
    return ShellCfgUnset(g_aliases, name, ShellCurrentLineView());
}

constinit duetos::sync::SpinLock g_history_lock = {
    .next_ticket = 0,
    .now_serving = 0,
    .owner_cpu = 0xFFFFFFFFu,
    .class_id = duetos::sync::kLockClassShellHistory,
};
constinit char g_history[kHistoryCap][kInputMax] = {};
constinit u32 g_history_head = 0;
constinit u32 g_history_count = 0;
constinit u32 g_history_cursor = 0;
constinit u8 g_history_serial = 0;
constinit u64 g_history_wipe_gen = 0;

void HistoryPushLocked(const char* line, bool from_serial)
{
    if (g_history_count > 0)
    {
        const u32 newest = (g_history_head + kHistoryCap - 1) % kHistoryCap;
        if (StrEq(g_history[newest], line))
        {
            if (from_serial)
                g_history_serial = static_cast<u8>(g_history_serial | (1u << newest)); // keep the lower trust
            return;
        }
    }
    u32 i = 0;
    for (; i < kInputMax - 1 && line[i] != '\0'; ++i)
    {
        g_history[g_history_head][i] = line[i];
    }
    g_history[g_history_head][i] = '\0';
    const u8 bit = static_cast<u8>(1u << g_history_head);
    g_history_serial = static_cast<u8>(from_serial ? (g_history_serial | bit) : (g_history_serial & ~bit));
    g_history_head = (g_history_head + 1) % kHistoryCap;
    if (g_history_count < kHistoryCap)
    {
        ++g_history_count;
    }
}

bool HistoryPush(const char* line, bool from_serial, const u64* expected_wipe_gen)
{
    // Skip empty submissions and duplicates of the newest entry —
    // matches every shell users are used to. A `!` history
    // reference is never recorded: ShellSubmit records the line it
    // expands to, and a stored "!!" would make `!!` recall itself
    // (unbounded Dispatch recursion).
    if (line[0] == '\0' || line[0] == '!')
    {
        return false;
    }
    duetos::sync::SpinLockGuard guard(g_history_lock);
    if (expected_wipe_gen != nullptr && g_history_wipe_gen != *expected_wipe_gen)
    {
        return false;
    }
    HistoryPushLocked(line, from_serial);
    return true;
}

void HistoryResetCursor()
{
    duetos::sync::SpinLockGuard guard(g_history_lock);
    g_history_cursor = 0;
}

// Look up the `n`th most-recent entry (n=1 newest, n=history_count
// oldest). Returns nullptr if n is out of range.
const char* HistoryAt(u32 n)
{
    if (n == 0 || n > g_history_count)
    {
        return nullptr;
    }
    const u32 idx = (g_history_head + kHistoryCap - n) % kHistoryCap;
    return g_history[idx];
}

namespace
{
constinit bool g_session_line_serial[kOriginSessions] = {};
constinit u8 g_session_history_serial[kOriginSessions] = {};
} // namespace

bool HistoryOriginSwitchLocked(u32 from_sid, u32 to_sid, bool outgoing_line)
{
    if (from_sid < kOriginSessions)
    {
        g_session_line_serial[from_sid] = outgoing_line;
        g_session_history_serial[from_sid] = g_history_serial;
    }
    // An unknown session id cannot be told apart: treat it all as serial.
    g_history_serial = (to_sid < kOriginSessions) ? g_session_history_serial[to_sid] : u8{0xFF};
    return to_sid >= kOriginSessions || g_session_line_serial[to_sid];
}

bool HistoryOriginFallbackLocked()
{
    g_history_serial = g_session_history_serial[0];
    return g_session_line_serial[0];
}

void HistoryOriginWipeAllLocked()
{
    g_history_serial = 0;
    for (u32 i = 0; i < kOriginSessions; ++i)
    {
        g_session_history_serial[i] = 0;
        g_session_line_serial[i] = false;
    }
}

bool HistoryEntryFromSerial(const char* entry)
{
    for (u32 slot = 0; slot < kHistoryCap; ++slot)
    {
        if (entry == g_history[slot])
            return (g_history_serial & (1u << slot)) != 0u;
    }
    return false;
}

// Live input edit buffer. g_input holds the bytes the user has
// typed since the last submission; g_len is the number of bytes.
// g_interrupt is the latched Ctrl+C flag — long-running command
// handlers poll it via the public ShellInterruptRequested in
// shell_interrupt.cpp. Accessed atomically (any task).
constinit char g_input[kInputMax] = {};
constinit u32 g_len = 0;
// Leaf lock for g_input / g_len (see shell_internal.h).
constinit duetos::sync::SpinLock g_input_lock{};
constinit bool g_interrupt = false;

// Exit code of the most recently dispatched command. Reset to 0
// by Dispatch() before each command runs; failure paths inside
// individual handlers call ShellSetExit() to report their result.
// Surfaced to scripts via the special `$?` token in $VAR
// substitution. The value is u8 in spirit (0..255 like POSIX) but
// stored as i32 so handlers can use ordinary -1/+N math without
// noise; the substitution path clamps + decimals it.
//
// Dispatch runs on several tasks at once (console input tasks, drsh,
// scripts), so the slot is accessed atomically (relaxed: it orders
// nothing else). It stays one system-wide value:
// GAP: `$?` is the exit code of the most recent command on ANY task, so a
// command finishing on another session between two lines of a script can
// change what the second line reads — revisit with per-session shell state.
constinit i32 g_last_exit = 0;

i32 ShellLastExit()
{
    return __atomic_load_n(&g_last_exit, __ATOMIC_RELAXED);
}

void ShellSetExit(i32 code)
{
    __atomic_store_n(&g_last_exit, code, __ATOMIC_RELAXED);
}

const char* ShellSecretLookup(const char* word, u32 len)
{
    char name[kEnvNameMax];
    if (word == nullptr || len == 0)
    {
        return nullptr;
    }
    // Quote characters are dropped first, as the tokenizer drops them
    // (shell_tokenize.h): `time "$X" a pw` substitutes $X, and `time "l" a pw`
    // re-dispatches the alias `l`. A single-quoted '$X' is looked up too
    // although Dispatch leaves it literal: that only over-masks.
    // Dispatch itself resolves other spellings (the raw first word for an
    // alias, "$'X'" as the name 'X'), but no stored name holds a quote,
    // blank or '|' (ShellNameValid, enforced by EnvSet / AliasSet), so those
    // spellings never resolve there.
    // `$NAME` is what Dispatch substitutes with the env value (`$?` is
    // the exit code, never a verb, and EnvFind("?") finds nothing). A word
    // that starts with '$' is looked up as a variable only: Dispatch would
    // also expand it as an alias when it is the first word, but no alias
    // name starts with '$' (ShellAliasNameValid, enforced by AliasSet).
    bool is_var = false;
    bool first = true;
    u32 n = 0;
    for (u32 i = 0; i < len; ++i)
    {
        const char c = word[i];
        if (c == '"' || c == '\'')
        {
            continue;
        }
        if (first)
        {
            first = false;
            if (c == '$')
            {
                is_var = true;
                continue;
            }
        }
        if (n + 1 >= sizeof(name))
        {
            return nullptr;
        }
        name[n++] = c;
    }
    if (n == 0)
    {
        return nullptr;
    }
    name[n] = '\0';
    if (is_var)
    {
        // Masking is task-independent and over-inclusive: this runs from the
        // klog redraw hook on whichever task logged, so the per-line filter
        // would miss the owning session's slot and echo a secret unmasked.
        const EnvSlot* e = EnvFindAnyForMasking(name);
        return e != nullptr ? e->value : nullptr;
    }
    const AliasSlot* a = AliasFindAnyForMasking(name);
    return a != nullptr ? a->expansion : nullptr;
}

void ShellWriteMaskedLine(const char* line)
{
    using duetos::drivers::video::ConsoleWriteChar;
    if (line == nullptr)
    {
        return;
    }
    u32 len = 0;
    while (line[len] != '\0')
    {
        ++len;
    }
    const u32 secret_from = ShellSecretArgsStart(line, len, &ShellSecretLookup);
    for (u32 i = 0; i < len; ++i)
    {
        ConsoleWriteChar(i >= secret_from ? '*' : line[i]);
    }
    ConsoleWriteChar('\n');
}

// Wipe the visible line (echo '\b' g_len times) and load `text`
// into the edit buffer. `nullptr` just clears the line. The echo masks
// secret arguments like typed input does: history never stores a secret
// line, but an alias or env var defined after an entry was stored can
// turn it into one.
namespace
{

// Swap `g_input` / `g_len` while `g_history_lock` is held and stage a local
// copy for console echo after the lock drops, so `ConsoleWriteChar` never
// runs under `g_history_lock` and concurrent `ShellHistorySecureWipe` cannot
// race `g_input`/`g_len`.
u32 SwapLiveInputLocked(const char* text, char* echo_buf, u32* echo_len)
{
    // The whole swap is one step for a concurrent feeder edit.
    duetos::sync::SpinLockGuard input_guard(g_input_lock);
    const u32 old_len = (g_len < kInputMax) ? g_len : kInputMax - 1u;
    g_len = 0;
    *echo_len = 0;
    echo_buf[0] = '\0';
    if (text == nullptr)
    {
        duetos::crypto::VolatileZero(g_input, kInputMax);
        return old_len;
    }
    u32 n = 0;
    for (; text[n] != '\0' && n + 1 < kInputMax; ++n)
    {
        g_input[n] = text[n];
        echo_buf[n] = text[n];
    }
    g_input[n] = '\0';
    echo_buf[n] = '\0';
    if (n + 1 < kInputMax)
    {
        duetos::crypto::VolatileZero(g_input + n + 1, kInputMax - (n + 1));
    }
    g_len = n;
    *echo_len = n;
    return old_len;
}

void EchoReplacedLine(u32 old_len, const char* echo_buf, u32 echo_len)
{
    using duetos::drivers::video::ConsoleWriteChar;
    for (u32 i = 0; i < old_len; ++i)
    {
        ConsoleWriteChar('\b');
    }
    if (echo_len == 0)
    {
        return;
    }
    const u32 secret_from = ShellSecretArgsStart(echo_buf, echo_len, &ShellSecretLookup);
    for (u32 i = 0; i < echo_len; ++i)
    {
        ConsoleWriteChar(i >= secret_from ? '*' : echo_buf[i]);
    }
}

} // namespace

void ReplaceLine(const char* text)
{
    char echo_buf[kInputMax];
    u32 old_len = 0;
    u32 echo_len = 0;
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        old_len = SwapLiveInputLocked(text, echo_buf, &echo_len);
    }
    EchoReplacedLine(old_len, echo_buf, echo_len);
    duetos::crypto::VolatileZero(echo_buf, sizeof(echo_buf));
}

bool ReplaceLineIfWipeGen(const char* text, u64 expected_wipe_gen, bool* line_from_serial, bool set_serial)
{
    char echo_buf[kInputMax];
    u32 old_len = 0;
    u32 echo_len = 0;
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        if (g_history_wipe_gen != expected_wipe_gen)
        {
            return false;
        }
        old_len = SwapLiveInputLocked(text, echo_buf, &echo_len);
        if (set_serial && line_from_serial != nullptr)
        {
            __atomic_store_n(line_from_serial, true, __ATOMIC_SEQ_CST);
        }
    }
    EchoReplacedLine(old_len, echo_buf, echo_len);
    duetos::crypto::VolatileZero(echo_buf, sizeof(echo_buf));
    return true;
}

// Resolve a `!` history-expansion token. Returns the string to
// dispatch, or nullptr if no valid recall applies (caller should
// print "NO SUCH HISTORY ENTRY" and continue with the original
// line). `!!` = most recent; `!N` = the Nth entry displayed by
// `history` (oldest is 1).
namespace
{

// A recall that is itself a `!` reference would expand again
// (and `!!` naming itself recurses forever). HistoryPush never
// stores one; refuse it here too so the no-re-expansion property
// holds even for an entry planted by another path.
const char* RecallOrNull(const char* entry)
{
    if (entry == nullptr || entry[0] == '!')
    {
        return nullptr;
    }
    return entry;
}

} // namespace

const char* HistoryExpand(const char* line)
{
    if (line[0] != '!')
    {
        return nullptr;
    }
    if (line[1] == '!' && line[2] == '\0')
    {
        return RecallOrNull(HistoryAt(1));
    }
    // !N — parse decimal.
    u32 n = 0;
    u32 i = 1;
    if (line[i] == '\0')
    {
        return nullptr;
    }
    for (; line[i] != '\0'; ++i)
    {
        if (line[i] < '0' || line[i] > '9')
        {
            return nullptr;
        }
        n = n * 10 + static_cast<u32>(line[i] - '0');
        // Valid indices never exceed g_history_count (<= kHistoryCap),
        // so stop as soon as n does: a long digit string must not wrap
        // u32 back into range (`!4294967297` recalling entry 1).
        if (n > g_history_count)
        {
            return nullptr;
        }
    }
    if (n == 0 || n > g_history_count)
    {
        return nullptr;
    }
    // Display index is oldest-first; convert to newest-first
    // for HistoryAt.
    const u32 inv = g_history_count - n + 1;
    return RecallOrNull(HistoryAt(inv));
}

HistoryRecallResult HistoryRecallInto(const char* line, char* out, u32 out_cap, bool* from_serial)
{
    if (from_serial != nullptr)
        *from_serial = false;
    if (line == nullptr || line[0] != '!')
    {
        return HistoryRecallResult::NotReference;
    }
    if (out == nullptr || out_cap == 0)
    {
        return HistoryRecallResult::TooLong;
    }
    duetos::sync::SpinLockGuard guard(g_history_lock);
    const char* recalled = HistoryExpand(line);
    if (recalled == nullptr)
    {
        out[0] = '\0';
        return HistoryRecallResult::NoSuchEntry;
    }
    u32 i = 0;
    for (; recalled[i] != '\0'; ++i)
    {
        if (i + 1 >= out_cap)
        {
            out[0] = '\0';
            return HistoryRecallResult::TooLong;
        }
        out[i] = recalled[i];
    }
    out[i] = '\0';
    if (from_serial != nullptr)
        *from_serial = HistoryEntryFromSerial(recalled);
    return HistoryRecallResult::Expanded;
}

} // namespace duetos::core::shell::internal
