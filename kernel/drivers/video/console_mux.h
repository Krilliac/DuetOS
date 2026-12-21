#pragma once

#include "util/types.h"

/*
 * Per-Session Console/Shell Multiplex Sink — freestanding core.
 *
 * Manages up to `kMaxMuxSessions` (8) independent console sessions.
 * Session 0 (`kConsoleSessionDefault`) is the canonical boot / framebuffer
 * console and cannot be closed. Sessions 1..7 back additional windowed
 * Terminal tabs/instances or programmatic shell sessions.
 *
 * Each session owns:
 *   - A bounded circular output ring (`kMuxOutputRingCap` bytes) retaining
 *     recent output so newly attached views or history readers can inspect
 *     prior session output.
 *   - Independent shell line-edit buffer (`edit_buf` / `edit_len`) and
 *     command history ring (`history[kMuxHistoryDepth]`) so switching active
 *     sessions preserves in-progress typing and per-session command recall.
 *   - An optional synchronous output sink callback (`ConsoleMuxSinkFn`) that
 *     receives every byte written to that session (even while the session is
 *     not the currently active foreground session).
 *
 * Pure freestanding C++23 depending only on `util/types.h`; safe in both
 * bare-metal kernel builds and `DUETOS_HOST_TEST=1` host builds.
 */

namespace duetos::drivers::video
{

using ConsoleSessionId = u32;

inline constexpr ConsoleSessionId kConsoleSessionDefault = 0u;
inline constexpr ConsoleSessionId kConsoleSessionInvalid = 0xFFFFFFFFu;

inline constexpr u32 kMaxMuxSessions = 8u;
inline constexpr u32 kMuxOutputRingCap = 4096u;
inline constexpr u32 kMuxLineEditCap = 256u;
inline constexpr u32 kMuxHistoryDepth = 8u;
inline constexpr u32 kMuxSessionNameCap = 24u;

/// Synchronous per-session output sink invoked whenever bytes are written
/// to `sid`. Must not recursively write back into the same session.
using ConsoleMuxSinkFn = void (*)(ConsoleSessionId sid, const char* data, u32 len, void* user_ctx);

/// Per-session state handle (output ring + shell line-edit + history ring + sink).
/// Allocated statically in BSS inside `console_mux.cpp`; do NOT allocate on the
/// kernel stack (exceeds the 4 KiB frame limit).
struct ConsoleMuxSession
{
    ConsoleSessionId id = kConsoleSessionInvalid;
    bool open = false;
    bool in_sink = false;
    char name[kMuxSessionNameCap] = {};

    // Bounded circular byte ring of recent session output.
    char out_ring[kMuxOutputRingCap] = {};
    u32 out_head = 0u; // Next write offset in [0, kMuxOutputRingCap).
    u32 out_len = 0u;  // Valid bytes retained <= kMuxOutputRingCap.
    u64 out_total_bytes = 0u;

    // Independent shell line-edit state for this session.
    char edit_buf[kMuxLineEditCap] = {};
    u32 edit_len = 0u;

    // Independent shell command history ring for this session.
    char history[kMuxHistoryDepth][kMuxLineEditCap] = {};
    u32 history_head = 0u;
    u32 history_count = 0u;
    u32 history_cursor = 0u;

    // Registered output sink (e.g. a Terminal tab's VT parser).
    ConsoleMuxSinkFn sink = nullptr;
    void* sink_ctx = nullptr;
};

/// Initialize the console multiplexer, ensuring default session 0 exists and
/// is active. Idempotent; safe to call multiple times.
void ConsoleMuxInit();

/// Reset all sessions to a clean initial state (re-creating session 0 as
/// active). Intended for host unit tests and self-tests.
void ConsoleMuxReset();

/// Allocate a new session slot (1..kMaxMuxSessions-1) with an optional
/// display name. Returns the new `ConsoleSessionId`, or `kConsoleSessionInvalid`
/// if all `kMaxMuxSessions` slots are currently open.
ConsoleSessionId ConsoleMuxCreateSession(const char* name = nullptr);

/// Close an open session (`sid != kConsoleSessionDefault`). Clears its sink
/// and buffers. If `sid` was the active session, automatically falls back the
/// active session to `kConsoleSessionDefault` (0). Returns false if `sid` is
/// invalid, already closed, or is the immortal default session 0.
bool ConsoleMuxCloseSession(ConsoleSessionId sid);

/// True iff `sid` is a valid, currently open session.
bool ConsoleMuxIsSessionOpen(ConsoleSessionId sid);

/// Number of currently open sessions (always >= 1 after init).
u32 ConsoleMuxSessionCount();

/// Switch the active foreground session to `sid`. Returns false if `sid` is
/// invalid or closed.
bool ConsoleMuxSetActiveSession(ConsoleSessionId sid);

/// Currently active foreground session id (defaults to `kConsoleSessionDefault`).
ConsoleSessionId ConsoleMuxActiveSession();

/// Write `len` bytes to session `sid`'s bounded output ring and invoke its
/// registered sink (if any). Returns bytes written, or 0 if `sid` is invalid/
/// closed or `data == nullptr` or `len == 0`.
u32 ConsoleMuxWriteSession(ConsoleSessionId sid, const char* data, u32 len);

/// Write `len` bytes to the currently active session.
u32 ConsoleMuxWrite(const char* data, u32 len);

/// Convenience single-character and NUL-terminated string writers.
void ConsoleMuxWriteSessionChar(ConsoleSessionId sid, char c);
void ConsoleMuxWriteChar(char c);
void ConsoleMuxWriteSessionStr(ConsoleSessionId sid, const char* s);
void ConsoleMuxWriteStr(const char* s);

/// Register (or clear with `fn == nullptr`) the output sink for session `sid`.
/// Synchronized with active writers: swaps `(fn, user_ctx)` atomically and
/// drains any in-flight invocation of the previous sink before returning so
/// callers may immediately free the prior `user_ctx`.
/// Returns false if `sid` is invalid or closed.
bool ConsoleMuxRegisterSink(ConsoleSessionId sid, ConsoleMuxSinkFn fn, void* user_ctx = nullptr);

/// Read the retained output history of session `sid` in chronological order.
/// If `out_buf == nullptr`, returns the number of bytes currently retained in
/// the session's output ring. Otherwise copies up to `out_cap - 1` most-recent
/// bytes into `out_buf`, appends a NUL terminator, and returns bytes copied
/// (excluding NUL). Returns 0 if `sid` is invalid/closed or `out_cap == 0`.
u32 ConsoleMuxReadHistory(ConsoleSessionId sid, char* out_buf, u32 out_cap);

/// Clear session `sid`'s retained output ring without closing the session.
bool ConsoleMuxClearOutput(ConsoleSessionId sid);

/// Direct mutable handle to an open session's state (edit buffer, command
/// history ring, metadata). Returns nullptr if `sid` is invalid or closed.
ConsoleMuxSession* ConsoleMuxGetSession(ConsoleSessionId sid);

/// Session-scoped shell command history helpers (mirrors `shell_state.cpp`
/// semantics per session: skips empty lines and consecutive duplicates).
bool ConsoleMuxPushCmdHistory(ConsoleSessionId sid, const char* line);
u32 ConsoleMuxCmdHistoryCount(ConsoleSessionId sid);
const char* ConsoleMuxGetCmdHistory(ConsoleSessionId sid, u32 newest_one_based);

/// Session-scoped line-edit buffer helpers.
bool ConsoleMuxSetEditBuffer(ConsoleSessionId sid, const char* text, u32 len);

} // namespace duetos::drivers::video
