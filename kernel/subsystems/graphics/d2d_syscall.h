#pragma once

#include "subsystems/graphics/d2d_bridge.h"
#include "subsystems/graphics/d2d_dwrite.h"
#include "subsystems/graphics/vk_depth_rt.h"
#include "util/types.h"

/*
 * DuetOS — Ring-3 Direct2D / DirectWrite Syscall Bridge (`SYS_D2D_CALL` = 237).
 *
 * Exposes the Wave 20/21 freestanding D2D rasterizer, D2D command-list bridge,
 * multi-format pixel blit, and DirectWrite text shaping / line-breaking /
 * hit-testing engine to Ring-3 Win32 DLLs (`d2d1.dll`, `dwrite.dll`) through a
 * single bounded syscall:
 *
 *   rax = 237 (SYS_D2D_CALL)
 *   rdi = u64 op           (D2dSyscallOp)
 *   rsi = u64 user_req_ptr (user pointer to op-specific request struct)
 *   rdx = u64 req_bytes    (exact sizeof(request struct))
 *
 * Security & resource invariants:
 *   - Bounded table of `kMaxD2dSyscallTargets` targets with generation-tagged
 *     handles and strict per-PID ownership isolation. A target's pages come
 *     from the frame allocator when it is created and go back when it is
 *     destroyed; nothing is reserved while no program uses Direct2D.
 *   - Every pixel is counted before it is allocated: one PID holds at most
 *     `kMaxD2dTargetsPerOwner` targets and `kMaxD2dPixelsPerOwner` pixels, and
 *     all targets together at most `kD2dSyscallPoolPixels`. The pages also
 *     count against the process's frame budget. Past a limit, or when the
 *     machine is short of memory, CreateTarget answers
 *     `kD2dSyscallErrNoSpace` and d2d1.dll draws by itself.
 *   - Drawing and reading hold a lock of that one target only, so no program
 *     waits for the drawing of another, and drawing stops when the thread is
 *     killed.
 *   - System reserve: user-mode callers together stop short of the last
 *     `kD2dSystemReserveTargets` slots and `kD2dSystemReservePixels` pixels,
 *     which only kernel-mode callers may use.
 *   - No float/double, and every kernel stack frame well under 2 KiB.
 *   - All user pointers are accessed exclusively via `mm::CopyFromUser` /
 *     `mm::CopyToUser` with explicit overflow-checked bounds validation.
 *   - `D2dReapByOwner(u64 pid)` reclaims all targets owned by an exiting
 *     process (wired from `core::TeardownProcessRuntimeResources`).
 */

namespace duetos::subsystems::graphics::d2d
{

inline constexpr u64 kSysD2dCallNumber = 237ULL;

inline constexpr u32 kMaxD2dSyscallTargets = 16u;
// The largest screen the display drivers set. A window shows at most 16 MiB of
// it (kWinMaxPresentBytes); d2d1.dll fails EndDraw past that.
// GAP: a larger target (a bitmap
// target, a window across several screens) is refused and d2d1.dll draws it in
// software -- revisit when a driver sets a larger mode.
inline constexpr u32 kMaxD2dSyscallWidth = 3840u;
inline constexpr u32 kMaxD2dSyscallHeight = 2160u;
inline constexpr u32 kMaxD2dSyscallPixels = kMaxD2dSyscallWidth * kMaxD2dSyscallHeight;
// All targets together: two of the largest size (63 MiB), or eight windows of
// 1920 x 1080.
inline constexpr u32 kD2dSyscallPoolPixels = 2u * kMaxD2dSyscallPixels;
// Per-owner share of the global pool. Half of each leaves the other half for
// every other process; CreateTarget returns kD2dSyscallErrNoSpace past either.
inline constexpr u32 kMaxD2dTargetsPerOwner = kMaxD2dSyscallTargets / 2u;
inline constexpr u32 kMaxD2dPixelsPerOwner = kD2dSyscallPoolPixels / 2u;
// System reserve: syscall (user-mode) callers together may never take the last
// kD2dSystemReserveTargets slots or kD2dSystemReservePixels pixels of the pool;
// only kernel-mode callers (user_mode == false) may draw on it. Without it two
// cooperating PIDs (or a parent and its spawned children) fill the whole pool.
inline constexpr u32 kD2dSystemReserveTargets = 2u;
inline constexpr u32 kD2dSystemReservePixels = 256u * 256u;
inline constexpr u32 kD2dMaxBatchCmds = kD2dMaxCmds - 2u; // reserves BeginDraw + EndDraw

// Syscall return status codes (returned in rax as u64).
inline constexpr i64 kD2dSyscallOk = 0;
inline constexpr i64 kD2dSyscallErrInvalidArg = -1;
inline constexpr i64 kD2dSyscallErrFault = -2;
inline constexpr i64 kD2dSyscallErrNotFound = -3;
inline constexpr i64 kD2dSyscallErrNoSpace = -4;
inline constexpr i64 kD2dSyscallErrValidation = -5;
inline constexpr i64 kD2dSyscallErrExecFailed = -6;

enum class D2dSyscallOp : u64
{
    CreateTarget = 1ULL,
    DestroyTarget = 2ULL,
    ExecuteBatch = 3ULL,
    ReadPixels = 4ULL,
    MeasureText = 5ULL,
    HitTestText = 6ULL,
};

enum class D2dWireCmdKind : u32
{
    Clear = 0u,
    PushClip = 1u,
    PopClip = 2u,
    FillRect = 3u,
    FillRoundedRect = 4u,
    DrawLine = 5u,
    DrawText = 6u,
    DrawRoundedRect = 7u, // FillRoundedRect's outline; solid colour only, grad_x0 is the stroke width
};

// D2dWireCmd::flags bit definitions.
inline constexpr u32 kD2dWireFlagMonospace = 1u << 0u;
inline constexpr u32 kD2dWireFlagAlignShift = 1u;
inline constexpr u32 kD2dWireFlagAlignMask = 0x3u << kD2dWireFlagAlignShift;
inline constexpr u32 kD2dWireFlagLinearGradient = 1u << 3u;

// D2dReadPixelsReq::flags bit definitions.
// Write only the rectangle that changed since the last read with this flag.
// The rest of the destination is left alone, so the caller must pass the
// buffer of that last read. The first such read copies everything.
inline constexpr u32 kD2dReadFlagChangedOnly = 1u << 0u;

// D2dMeasureTextReq::flags / D2dHitTestTextReq::flags bit definitions.
inline constexpr u32 kD2dTextFlagMonospace = 1u << 0u;

enum class D2dHitTestMode : u32
{
    Point = 0u,
    TextPosition = 1u,
};

// ---------------------------------------------------------------------------
// Stable Cross-Language Syscall ABI Structs (identical on SysV & MSVC x64)
// ---------------------------------------------------------------------------

struct D2dCreateTargetReq
{
    u32 width;      // +0:  in, 1..kMaxD2dSyscallWidth
    u32 height;     // +4:  in, 1..kMaxD2dSyscallHeight
    u32 clear_argb; // +8:  in, initial BGRA8 fill (0xAARRGGBB)
    u32 flags;      // +12: in, reserved (must be 0)
    u64 out_handle; // +16: out, generation-tagged handle (0 on failure)
    u32 out_stride; // +24: out, row stride in pixels
    u32 reserved;   // +28: out, 0
};
static_assert(sizeof(D2dCreateTargetReq) == 32u, "D2dCreateTargetReq ABI size");

struct D2dDestroyTargetReq
{
    u64 handle;   // +0: in, generation-tagged handle
    u64 reserved; // +8: in, 0
};
static_assert(sizeof(D2dDestroyTargetReq) == 16u, "D2dDestroyTargetReq ABI size");

struct D2dWireCmd
{
    u32 kind;        // +0:  D2dWireCmdKind
    u32 color0;      // +4:  primary ARGB (0xAARRGGBB) or clear_color
    u32 color1;      // +8:  gradient end ARGB (when LinearGradient flag set)
    u32 flags;       // +12: kD2dWireFlag*
    i32 p0;          // +16: Fx16_16 (or i32 left for PushClip)
    i32 p1;          // +20: Fx16_16 (or i32 top for PushClip)
    i32 p2;          // +24: Fx16_16 (or i32 right for PushClip)
    i32 p3;          // +28: Fx16_16 (or i32 bottom for PushClip)
    i32 p4;          // +32: Fx16_16 (rx / stroke_width / em_size)
    i32 p5;          // +36: Fx16_16 (ry)
    i32 grad_x0;     // +40: Fx16_16 linear gradient start x (or stroke width of DrawRoundedRect)
    i32 grad_y0;     // +44: Fx16_16 linear gradient start y
    i32 grad_x1;     // +48: Fx16_16 linear gradient end x
    i32 grad_y1;     // +52: Fx16_16 linear gradient end y
    u32 text_offset; // +56: byte offset into text_user_ptr (DrawText)
    u32 text_length; // +60: byte length in text_user_ptr (DrawText)
};
static_assert(sizeof(D2dWireCmd) == 64u, "D2dWireCmd ABI size");

struct D2dExecuteBatchReq
{
    u64 target_handle;         // +0:  in
    u64 cmds_user_ptr;         // +8:  in, D2dWireCmd[cmd_count]
    u64 text_user_ptr;         // +16: in, UTF-8 text pool (may be 0 when text_bytes == 0)
    u32 cmd_count;             // +24: in, 0..kD2dMaxBatchCmds (62)
    u32 text_bytes;            // +28: in, 0..kD2dMaxTextPool (1024)
    u32 flags;                 // +32: in, reserved (must be 0)
    u32 out_commands_executed; // +36: out
    u32 out_glyphs_rendered;   // +40: out
    u32 out_validation_error;  // +44: out (D2dValidationError)
    u64 out_pixels_blended;    // +48: out (pixels blended by this batch)
    u64 reserved;              // +56: out (0)
};
static_assert(sizeof(D2dExecuteBatchReq) == 64u, "D2dExecuteBatchReq ABI size");

struct D2dReadPixelsReq
{
    u64 target_handle;     // +0:  in
    u64 dst_user_ptr;      // +8:  in, destination user buffer
    u32 dst_format;        // +16: in, vk_depth::PixelFormat (0..7)
    u32 dst_stride_bytes;  // +20: in, row stride in bytes (0 = tightly packed)
    u32 dst_size_bytes;    // +24: in, destination buffer capacity in bytes
    u32 flags;             // +28: in, kD2dReadFlag*
    u32 out_width;         // +32: out, width of the target
    u32 out_height;        // +36: out, height of the target
    u32 out_bytes_written; // +40: out, 0 when nothing changed
    u32 reserved;          // +44: out (0)
};
static_assert(sizeof(D2dReadPixelsReq) == 48u, "D2dReadPixelsReq ABI size");

struct D2dSyscallLineMetrics
{
    u32 start_index;        // +0
    u32 length;             // +4
    u32 trailing_ws_length; // +8
    u32 newline_length;     // +12 (1 if line ends with '\n', else 0)
    i32 width;              // +16 (Fx16_16 visible width)
    i32 width_with_ws;      // +20 (Fx16_16 width including trailing whitespace)
    i32 height;             // +24 (Fx16_16 line height)
    i32 baseline;           // +28 (Fx16_16 baseline offset from line top = ascent)
};
static_assert(sizeof(D2dSyscallLineMetrics) == 32u, "D2dSyscallLineMetrics ABI size");

struct D2dMeasureTextReq
{
    u64 lines_user_ptr;       // +0:  in, optional D2dSyscallLineMetrics[max_lines]
    u32 max_lines;            // +8:  in, capacity of lines_user_ptr (clamped to kMaxLines)
    u32 text_length;          // +12: in, 0..kMaxTextChars (256)
    i32 em_size;              // +16: in, Fx16_16 (> 0)
    i32 max_width;            // +20: in, Fx16_16 (<= 0 disables soft wrap)
    i32 max_height;           // +24: in, Fx16_16
    u32 alignment;            // +28: in, DWriteTextAlignment (0=Leading, 1=Center, 2=Trailing)
    u32 flags;                // +32: in, kD2dTextFlag*
    u32 reserved_in;          // +36: in, 0
    char text[kMaxTextChars]; // +40..+295: in, UTF-8 / ASCII text bytes
    i32 out_left;             // +296: out, Fx16_16 minimum line x_origin
    i32 out_top;              // +300: out, Fx16_16 (0)
    i32 out_width;            // +304: out, Fx16_16 total_width
    i32 out_width_with_ws;    // +308: out, Fx16_16 max width_with_ws across lines
    i32 out_height;           // +312: out, Fx16_16 total_height
    u32 out_line_count;       // +316: out, total lines produced
    u32 out_lines_written;    // +320: out, lines copied to lines_user_ptr
    i32 out_ascent;           // +324: out, Fx16_16
    i32 out_descent;          // +328: out, Fx16_16
    i32 out_line_gap;         // +332: out, Fx16_16
    i32 out_min_width;        // +336: out, Fx16_16 widest non-whitespace word width
    u32 reserved_out;         // +340: out, 0
};
static_assert(sizeof(D2dMeasureTextReq) == 344u, "D2dMeasureTextReq ABI size");

struct D2dHitTestTextReq
{
    u32 mode;                 // +0:  in, D2dHitTestMode (0 = Point, 1 = TextPosition)
    u32 text_length;          // +4:  in, 0..kMaxTextChars (256)
    i32 em_size;              // +8:  in, Fx16_16 (> 0)
    i32 max_width;            // +12: in, Fx16_16
    i32 max_height;           // +16: in, Fx16_16
    u32 alignment;            // +20: in, DWriteTextAlignment (0..2)
    u32 flags;                // +24: in, kD2dTextFlag*
    i32 point_x;              // +28: in (Point mode), Fx16_16
    i32 point_y;              // +32: in (Point mode), Fx16_16
    u32 query_position;       // +36: in (TextPosition mode)
    u32 query_trailing;       // +40: in (TextPosition mode, 0 or 1)
    u32 reserved_in;          // +44: in, 0
    char text[kMaxTextChars]; // +48..+303: in, UTF-8 / ASCII text bytes
    u32 out_text_position;    // +304: out
    u32 out_length;           // +308: out
    i32 out_left;             // +312: out, Fx16_16
    i32 out_top;              // +316: out, Fx16_16
    i32 out_width;            // +320: out, Fx16_16
    i32 out_height;           // +324: out, Fx16_16
    i32 out_caret_x;          // +328: out, Fx16_16
    i32 out_caret_y;          // +332: out, Fx16_16
    u32 out_line_index;       // +336: out
    u32 out_is_trailing;      // +340: out (0 or 1)
    u32 out_is_inside;        // +344: out (0 or 1)
    u32 out_valid;            // +348: out (0 or 1)
};
static_assert(sizeof(D2dHitTestTextReq) == 352u, "D2dHitTestTextReq ABI size");

// ---------------------------------------------------------------------------
// Kernel Entry Points
// ---------------------------------------------------------------------------

/// Ring-3 syscall dispatcher for `SYS_D2D_CALL` (237).
/// Returns 0 on success or a negative `kD2dSyscallErr*` cast to u64.
u64 D2dSyscallDispatch(u64 op, u64 user_req_ptr, u64 req_bytes) noexcept;

/// Reclaim every D2D target owned by `pid` (called from
/// `core::TeardownProcessRuntimeResources`).
void D2dReapByOwner(u64 pid) noexcept;

/// Return number of currently active D2D syscall targets (diagnostic / tests).
u32 D2dSyscallActiveTargetCount() noexcept;

/// Boot-time kernel self-test (emits `[d2d-syscall-selftest] PASS (...)\n`
/// or `FAIL` + `KBP_PROBE_V(kBootSelftestFail, 0x2205u)`).
void D2dSyscallSelfTest();

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
/// Host-test control shims for setting synthetic caller PID, resetting pool
/// state, and injecting CopyFromUser/CopyToUser faults.
void D2dHostResetAll() noexcept;
void D2dHostSetCurrentPid(u64 pid) noexcept;
void D2dHostSetFaultInject(bool fail_copy_from_user, bool fail_copy_to_user) noexcept;
/// Pixel blocks held at the moment, and whether the next allocations fail.
u32 D2dHostLivePixelBlocks() noexcept;
void D2dHostFailPixelAlloc(bool fail) noexcept;
/// What the machine and the calling process have, in 4 KiB pages.
struct D2dHostMemory
{
    u64 total_pages = 1u << 20u;
    u64 free_pages = 1u << 20u;
    u64 budget_pages = 1u << 16u; // of the calling process
    u64 charged_pages = 0u;       // held for its targets
};
D2dHostMemory& D2dHostMachineMemory() noexcept;
/// Pixels drawn or read so far, the most of them during one hold of a lock that
/// every program shares, and pixel blocks given back while one was held.
struct D2dHostWork
{
    u64 pixels;
    u64 max_pixels_per_hold;
    u32 frees_under_lock;
};
D2dHostWork D2dHostWorkDone() noexcept;
/// Called while a batch is drawn; true asks it to stop, as a killed thread does.
void D2dHostSetStopHook(bool (*hook)()) noexcept;
/// Dispatch as a kernel-mode caller (user_mode == false) for `pid`, the only
/// path allowed to use the system reserve. `req_ptr` is a plain pointer.
u64 D2dHostDispatchKernelMode(u64 pid, u64 op, u64 req_ptr, u64 req_bytes) noexcept;
#endif

} // namespace duetos::subsystems::graphics::d2d
