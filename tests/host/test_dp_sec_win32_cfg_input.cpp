// Deep Pass FIX-dp-sec-core-diag host regressions (Win32 / Syscall CFG / Login Input):
//   - FL-dp-gpu-vid-followups: DoGdiBitBlt rejects src_w * src_h * 4 u64 overflow.
//   - gm:s07:01: DoWinGetKeyState returns 0 during LoginIsActive() or
//                SecureAttentionScreenActive(); boot_tasks keyboard loop skips
//                WindowInputTrackKey while auth screen is active.
//   - gm:s07:00: boot_tasks keyboard loop skips WM_KEYUP/WM_SYSKEYUP PE delivery
//                while LoginIsActive() or SecureAttentionScreenActive().
//   - gm:s44:01: SYS_THREAD_SET_CONTEXT validates CFG against target Process, not caller.
//   - gm:s44:02: SYS_QUEUE_USER_APC validates CFG against target Process, not caller.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "arch/x86_64/user_rflags.h"
#include "security/login.h"
#include "drivers/video/overlay_order.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "drivers/video/window_held_keys.h"
#include "subsystems/win32/foreground_policy.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/guard.h"
#include "security/guard_syscall_checks.h"
#include "security/secure_attention.h"
#include "subsystems/win32/apc_syscall.h"
#include "sync/spinlock.h"
#include "syscall/syscall.h"
#include "util/nospec.h"

#include <cstdlib>
#include <cstring>

using namespace duetos;

namespace
{

// ---- Input / Login / Compositor test state ----
bool g_login_active = false;
bool g_sak_active = false;
bool g_key_down = true;
u32 g_kmalloc_calls = 0;
const void* g_signalled_wait_list = nullptr;
u32 g_bitblt_calls = 0;
u32 g_track_key_calls = 0;
u32 g_post_msg_calls = 0;
u32 g_set_mod_calls = 0;

// ---- Cross-process CFG test state ----
core::Process g_caller{};
core::Process g_target{};
u64 g_caller_caps = ~0ULL;
u64 g_target_caps = 0ULL;
core::Process* g_cur_proc = &g_caller;
u64 g_cur_tid = 10;
constexpr u64 kTargetTid = 20;
constexpr u64 kTargetBase = 0x140000000ULL;
constexpr u64 kTargetValidRva = 0x1000ULL;
constexpr u64 kTargetInvalidRva = 0x2000ULL;
u32 g_target_cfg_rvas[1] = {static_cast<u32>(kTargetValidRva)};
arch::TrapFrame g_target_saved_frame{};
u32 g_written_frames = 0;

void ResetAll()
{
    g_login_active = false;
    g_sak_active = false;
    g_key_down = true;
    g_kmalloc_calls = 0;
    g_signalled_wait_list = nullptr;
    g_bitblt_calls = 0;
    g_track_key_calls = 0;
    g_post_msg_calls = 0;
    g_set_mod_calls = 0;

    g_caller = core::Process{};
    g_caller.pid = 1;
    g_caller_caps = ~0ULL;
    g_caller.eg_cfg_enforce = false; // non-CFG caller with kCapDebug + kCapSpawnThread

    g_target = core::Process{};
    g_target.pid = 2;
    g_target_caps = 0ULL;
    g_target.eg_cfg_enforce = true;
    g_target.eg_cfg_base = kTargetBase;
    g_target.eg_cfg_size = 0x10000;
    g_target.eg_cfg_rvas = g_target_cfg_rvas;
    g_target.eg_cfg_count = 1;

    // Install foreign thread handle 0 in g_caller pointing to kTargetTid.
    g_caller.win32_foreign_threads[0].in_use = true;
    g_caller.win32_foreign_threads[0].tid = kTargetTid;

    g_cur_proc = &g_caller;
    g_cur_tid = 10;
    g_target_saved_frame = arch::TrapFrame{};
    g_target_saved_frame.cs = 0x23;
    g_target_saved_frame.ss = 0x1B;
    g_target_saved_frame.rsp = 0x700000ULL;
    g_target_saved_frame.rip = kTargetBase + kTargetValidRva;
    g_written_frames = 0;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::ipc
{
void KWaitListSignal(KWaitList* list)
{
    g_signalled_wait_list = list;
}
} // namespace duetos::ipc

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    ++g_kmalloc_calls;
    return std::malloc(static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
}
void KFree(void* p)
{
    std::free(p);
}
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    if (dst == nullptr || src == nullptr)
        return false;
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    if (dst == nullptr || src == nullptr)
        return false;
    std::memcpy(dst, src, static_cast<std::size_t>(len));
    return true;
}
bool ProbeUserWriteRange(const void* p, u64)
{
    return p != nullptr;
}
} // namespace duetos::mm

namespace duetos::security
{
bool SecureAttentionScreenActive()
{
    return g_sak_active;
}
Mode GuardMode()
{
    return Mode::Enforce;
}
ExploitGuardQueryResult GuardValidateIndirectCallTarget(const char*, const u8*, const CfgTargetTable* table, u64 va)
{
    ExploitGuardQueryResult r{};
    r.allowed = (table != nullptr) ? table->IsValidTarget(va) : true;
    return r;
}
} // namespace duetos::security

namespace duetos::drivers::video
{
Theme g_theme{};
void CompositorLock() {}
void CompositorUnlock() {}
const Theme& ThemeCurrent()
{
    return g_theme;
}
void DesktopCompose(u32, const char*) {}
u32* WindowSwapPresentBuffer(WindowHandle, u32* staging, u32, u32, u32*, u32*)
{
    ++g_bitblt_calls;
    return staging;
}
void WindowClientBitBlt(u32, i32, i32, const u32*, u32, u32)
{
    ++g_bitblt_calls;
}
OverlaySurface g_keyboard_owner = OverlaySurface::Desktop; // Desktop: a focused ring-3 PE window
OverlaySurface OverlayKeyboardOwner()
{
    return g_keyboard_owner;
}
// The shipping key bitmap, behind the call counter.
namespace real
{
u8 g_vk_state[kWindowVkStateSize / 8] = {};
u8 g_vk_overlay[kWindowVkStateSize / 8] = {};
#include "dp_sec_track_key.inc"
#include "dp_sec_release_all_keys.inc"
#include "dp_sec_key_is_down.inc"
#include "dp_sec_key_is_overlays.inc"
} // namespace real
bool WindowKeyIsDown(u16 code)
{
    return g_key_down || real::WindowKeyIsDown(code);
}
bool WindowKeyIsOverlays(u16 code)
{
    return real::WindowKeyIsOverlays(code);
}
void WindowInputTrackKey(u16 code, bool down)
{
    ++g_track_key_calls;
    real::WindowInputTrackKey(code, down);
}
void WindowInputReleaseAllKeys()
{
    real::WindowInputReleaseAllKeys();
}
void WindowSetModifierState(u8)
{
    ++g_set_mod_calls;
}
bool AltTabHudIsOpen()
{
    return false;
}
u32 AltTabHudCommitSelection()
{
    return 0;
}
void CursorHide() {}
void CursorShow() {}
WindowHandle WindowActive()
{
    return 1u;
}
bool WindowOwnedByProcess(WindowHandle, u64)
{
    return true;
}
WindowHandle WindowResolvePublicHandle(u64 hwnd)
{
    return hwnd == 101u ? 1u : kWindowInvalid;
}
bool WindowPostMessage(WindowHandle, u32, u64, u64)
{
    ++g_post_msg_calls;
    return true;
}
} // namespace duetos::drivers::video

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return g_cur_tid;
}
bool SchedTaskBelongsToProcessByTid(u64 tid, const core::Process* proc)
{
    if (proc == &g_caller && tid == g_cur_tid)
        return true;
    if (proc == &g_target && tid == kTargetTid)
        return true;
    return false;
}
bool SchedThreadExistsByTid(u64 tid)
{
    return tid == g_cur_tid || tid == kTargetTid;
}
core::Process* SchedFindProcessByTidRetained(u64 tid)
{
    if (tid == g_cur_tid)
        return &g_caller;
    if (tid == kTargetTid)
        return &g_target;
    return nullptr;
}
ThreadContextResult SchedReadUserTrapFrameByTid(u64 tid, arch::TrapFrame* out)
{
    if (tid != kTargetTid)
        return ThreadContextResult::NotFound;
    *out = g_target_saved_frame;
    return ThreadContextResult::Success;
}
ThreadContextResult SchedWriteUserTrapFrameByTid(u64 tid, const arch::TrapFrame* in)
{
    if (tid != kTargetTid)
        return ThreadContextResult::NotFound;
    g_target_saved_frame = *in;
    ++g_written_frames;
    return ThreadContextResult::Success;
}
} // namespace duetos::sched

namespace duetos::core
{
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
Process* CurrentProcess()
{
    return g_cur_proc;
}
bool ProcessHasCap(const Process* p, Cap c)
{
    if (p == &g_caller)
        return (g_caller_caps & (1ULL << static_cast<u32>(c))) != 0;
    if (p == &g_target)
        return (g_target_caps & (1ULL << static_cast<u32>(c))) != 0;
    return false;
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
void ProcessRelease(Process*) {}
bool ProcessMayDebug(const Process* caller, const Process* target)
{
    return caller != nullptr && target != nullptr;
}
bool ProcessRuntimeAccessAcquire(Process*)
{
    return true;
}
void ProcessRuntimeAccessRelease(Process*) {}
bool LoginIsActive()
{
    return g_login_active;
}
LoginMode LoginCurrentMode()
{
    return LoginMode::Gui;
}

// Verbatim ThreadStartCfgDenied from kernel/syscall/syscall.cpp.
#include "dp_sec_cfg_denied.inc"

namespace
{
enum class ThreadOwnerAccess : u8
{
    Allowed = 0,
    Denied = 1,
    Gone = 2,
};
constexpr u64 kStatusSuccess = 0;
constexpr u64 kStatusAccessViolation = 0xC0000005ULL;
constexpr u64 kStatusInvalidHandle = 0xC0000008ULL;
constexpr u64 kStatusInvalidParameter = 0xC000000DULL;
constexpr u64 kStatusAccessDenied = 0xC0000022ULL;

struct ScopedProcessRef
{
    Process* p = nullptr;
    explicit ScopedProcessRef(Process* proc) : p(proc) {}
    ~ScopedProcessRef()
    {
        if (p != nullptr)
            ProcessRelease(p);
    }
    Process* Get() const { return p; }
    Process* Detach()
    {
        Process* out = p;
        p = nullptr;
        return out;
    }
};
struct ScopedProcessRuntimeAccess
{
    Process* p = nullptr;
    explicit ScopedProcessRuntimeAccess(Process* proc) : p(proc) {}
    explicit operator bool() const { return p != nullptr; }
};

u64 LookupThreadHandleTid(Process* caller, u64 handle)
{
    if (caller == nullptr)
        return 0;
    if (handle >= Process::kWin32ForeignThreadBase &&
        handle < Process::kWin32ForeignThreadBase + Process::kWin32ForeignThreadCap)
    {
        const u64 slot = handle - Process::kWin32ForeignThreadBase;
        return caller->win32_foreign_threads[slot].in_use ? caller->win32_foreign_threads[slot].tid : 0;
    }
    return 0;
}

ThreadOwnerAccess ThreadOwnerMayBeDebugged(Process* caller, u64 tid, Process** out_owner = nullptr)
{
    if (out_owner != nullptr)
        *out_owner = nullptr;
    Process* owner = sched::SchedFindProcessByTidRetained(tid);
    if (owner == nullptr)
        return ThreadOwnerAccess::Gone;
    if (owner != caller && !ProcessMayDebug(caller, owner))
        return ThreadOwnerAccess::Denied;
    if (out_owner != nullptr)
        *out_owner = owner;
    return ThreadOwnerAccess::Allowed;
}

void DispatchContextSyscall(arch::TrapFrame* frame)
{
    const u64 num = frame->rax;
    switch (num)
    {
#include "dp_sec_case_thread_ctx.inc"
    default:
        break;
    }
}

void DispatchQueueUserApcSyscall(arch::TrapFrame* frame)
{
    switch (frame->rax)
    {
#include "dp_sec_case_queue_apc.inc"
    default:
        break;
    }
}
} // namespace
} // namespace duetos::core

namespace duetos::subsystems::win32
{
namespace
{
u32 HwndToCompositorHandleForCaller(u64, u64)
{
    return 1u;
}
} // namespace

// Verbatim DoGdiBitBlt & DoWinGetKeyState from kernel/subsystems/win32/window_syscall.cpp.
#include "dp_sec_win_bitblt.inc"
namespace
{
#include "dp_sec_win_caller_may.inc"
}
#include "dp_sec_win_get_keystate.inc"
} // namespace duetos::subsystems::win32

// Verbatim boot_tasks.cpp keyboard tracking + WM_KEYUP dispatch block.
namespace duetos::time
{
u64 MonotonicNs()
{
    return 1'000'000ULL;
}
} // namespace duetos::time

namespace duetos::subsystems::win32
{
u16 KeyCodeToVk(u16 code)
{
    return code;
}
} // namespace duetos::subsystems::win32

namespace
{
constexpr u16 kKeyNone = 0;
constexpr u8 kKeyModShift = 1u << 0;
constexpr u8 kKeyModCtrl = 1u << 1;
constexpr u8 kKeyModAlt = 1u << 2;
struct KeyEvent
{
    u16 code = 0;
    u8 modifiers = 0;
    bool is_release = false;
};
u32 desktop_bg()
{
    return 0;
}

// The key the focused window was told is down, if any.
drivers::video::WindowHeldKeys window_keys{};
#include "dp_sec_boot_key_up.inc"
#include "dp_sec_boot_keys_let_go.inc"
#include "dp_sec_boot_keys_let_go_all.inc"

void RunBootTasksKbdReleasePath(KeyEvent ev)
{
    using duetos::arch::SerialWrite;
    using duetos::arch::SerialWriteHex;
    u16 last_release_code = 0;
    u64 last_release_ns = 0;
    for (int iter = 0; iter < 1; ++iter)
    {
        const duetos::u16 vk = duetos::subsystems::win32::KeyCodeToVk(static_cast<duetos::u16>(ev.code));
#include "dp_sec_boot_kbd_span.inc"
    }
    (void)last_release_code;
    (void)last_release_ns;
}

// Verbatim boot_tasks.cpp Ctrl+Alt+Del branch. The secure screen reads the
// keyboard itself, so key releases in there never get to the loop.
constexpr u16 kKeySecureAttention = 0x1F0;
void LockScreenFromKeyboard() {}
} // namespace

namespace duetos::security
{
SakResult SecureAttentionRun()
{
    return SakResult::Returned;
}
} // namespace duetos::security

namespace
{
bool SecureAttentionTook(KeyEvent ev)
{
    for (int iter = 0; iter < 1; ++iter)
    {
#include "dp_sec_boot_secure_attention.inc"
        return false;
    }
    return true;
}

// A key whose release somebody else read must not read as held afterwards.
// (The elevation prompt is in test_lg_broker_sak_prompt.)
void TestKeysDoNotStayDownAcrossAGate()
{
    using duetos::drivers::video::real::WindowKeyIsDown;
    const auto key = [](u16 code, u8 mods, bool release)
    {
        KeyEvent ev{};
        ev.code = code;
        ev.modifiers = mods;
        ev.is_release = release;
        return ev;
    };
    constexpr u8 kCtrlAlt = kKeyModCtrl | kKeyModAlt;

    // Ctrl+Alt+K locks the screen; K, Ctrl and Alt are released on the gate.
    ResetAll();
    RunBootTasksKbdReleasePath(key('K', kCtrlAlt, false));
    EXPECT_TRUE(WindowKeyIsDown('K'));
    EXPECT_TRUE(WindowKeyIsDown(0x11));
    g_login_active = true;
    RunBootTasksKbdReleasePath(key('K', kCtrlAlt, true));
    RunBootTasksKbdReleasePath(key(kKeyNone, 0, false));
    // What is typed on the gate is not recorded.
    RunBootTasksKbdReleasePath(key('P', kKeyModShift, false));
    EXPECT_FALSE(WindowKeyIsDown('P'));
    EXPECT_FALSE(WindowKeyIsDown(0x10));
    g_login_active = false;
    EXPECT_FALSE(WindowKeyIsDown('K'));
    EXPECT_FALSE(WindowKeyIsDown(0x11));
    EXPECT_FALSE(WindowKeyIsDown(0x12));

    // A key held when Ctrl+Alt+Del opens the secure screen.
    RunBootTasksKbdReleasePath(key('W', 0, false));
    EXPECT_TRUE(WindowKeyIsDown('W'));
    EXPECT_TRUE(SecureAttentionTook(key(kKeySecureAttention, kCtrlAlt, false)));
    EXPECT_FALSE(WindowKeyIsDown('W'));

    // Control: an ordinary event leaves held keys alone.
    RunBootTasksKbdReleasePath(key('W', 0, false));
    EXPECT_FALSE(SecureAttentionTook(key('A', 0, false)));
    EXPECT_TRUE(WindowKeyIsDown('W'));
    RunBootTasksKbdReleasePath(key('W', 0, true));
    EXPECT_FALSE(WindowKeyIsDown('W'));
}

// A key pressed into an overlay (the quake shell, the launcher) is not for the
// program in front when the overlay closes over the held key. It is again from
// the next press on.
void TestKeysTypedIntoAnOverlayStayThere()
{
    using duetos::drivers::video::g_keyboard_owner;
    using duetos::drivers::video::OverlaySurface;
    ResetAll();
    g_key_down = false; // only the shipping bitmap answers
    duetos::drivers::video::WindowInputReleaseAllKeys();
    const auto reads = [](u16 vk)
    {
        arch::TrapFrame tf{};
        tf.rdi = vk;
        subsystems::win32::DoWinGetKeyState(&tf);
        return tf.rax;
    };
    const auto edge = [](u16 vk, bool down) { duetos::drivers::video::WindowInputTrackKey(vk, down); };

    g_keyboard_owner = OverlaySurface::QuakeShell;
    edge('Q', true);
    EXPECT_EQ(reads('Q'), 0x8000ULL); // kCapInput: a screen reader, a hotkey tool
    constexpr u64 kInput = 1ULL << static_cast<u32>(core::kCapInput);
    g_caller_caps &= ~kInput;
    EXPECT_EQ(reads('Q'), 0ULL); // the overlay has the keyboard
    g_keyboard_owner = OverlaySurface::Desktop;
    EXPECT_EQ(reads('Q'), 0ULL);
    g_caller_caps |= kInput;
    EXPECT_EQ(reads('Q'), 0x8000ULL);
    g_caller_caps &= ~kInput;
    edge('Q', true); // the held key repeats
    EXPECT_EQ(reads('Q'), 0ULL);
    edge('W', true); // others are not affected
    EXPECT_EQ(reads('W'), 0x8000ULL);
    edge('Q', false);
    EXPECT_EQ(reads('Q'), 0ULL);
    edge('Q', true);
    EXPECT_EQ(reads('Q'), 0x8000ULL);

    // The other way round: held since before the overlay opened, still held after.
    g_keyboard_owner = OverlaySurface::QuakeShell;
    edge('W', true);
    g_keyboard_owner = OverlaySurface::Desktop;
    EXPECT_EQ(reads('W'), 0x8000ULL);
    // Forgetting every key forgets whose it was.
    g_keyboard_owner = OverlaySurface::QuakeShell;
    edge('E', true);
    duetos::drivers::video::WindowInputReleaseAllKeys();
    g_keyboard_owner = OverlaySurface::Desktop;
    edge('E', true);
    EXPECT_EQ(reads('E'), 0x8000ULL);
    duetos::drivers::video::WindowInputReleaseAllKeys();
}

// FL-dp-gpu-vid-followups -- DoGdiBitBlt overflow-safe pixel byte calculation.
void TestFlGdiBitBltOverflow()
{
    ResetAll();
    u32 pixel = 0x11223344u;
    arch::TrapFrame tf{};
    tf.rdi = 1;
    tf.r9 = reinterpret_cast<u64>(&pixel);

    // 0x80000001 * 0x80000001 * 4 == 4 (mod 2^64)!
    tf.r10 = 0x80000001u;
    tf.r8 = 0x80000001u;
    subsystems::win32::DoGdiBitBlt(&tf);
    EXPECT_EQ(tf.rax, 0ULL);
    EXPECT_EQ(g_kmalloc_calls, 0u);
    EXPECT_EQ(g_bitblt_calls, 0u);

    // 0x80000000 * 0x80000000 * 4 == 0 (mod 2^64)!
    tf.r10 = 0x80000000u;
    tf.r8 = 0x80000000u;
    subsystems::win32::DoGdiBitBlt(&tf);
    EXPECT_EQ(tf.rax, 0ULL);
    EXPECT_EQ(g_kmalloc_calls, 0u);
    EXPECT_EQ(g_bitblt_calls, 0u);

    // Control: valid 1x1 succeeds.
    tf.r10 = 1u;
    tf.r8 = 1u;
    subsystems::win32::DoGdiBitBlt(&tf);
    EXPECT_EQ(tf.rax, 1ULL);
    EXPECT_EQ(g_bitblt_calls, 1u);
}

// gm:s07:00 + gm:s07:01 -- No key-state tracking, no GetKeyState leak, and no
// WM_KEYUP/WM_SYSKEYUP PE delivery while login/lock or SAK screen is active.
void TestGmS0700And01AuthScreenKeyIsolation()
{
    ResetAll();

    // During login/lock screen: DoWinGetKeyState returns 0 even if key was down.
    g_login_active = true;
    g_key_down = true;
    arch::TrapFrame tf{};
    tf.rdi = 'A';
    subsystems::win32::DoWinGetKeyState(&tf);
    EXPECT_EQ(tf.rax, 0ULL);

    // During SAK screen: DoWinGetKeyState also returns 0.
    g_login_active = false;
    g_sak_active = true;
    subsystems::win32::DoWinGetKeyState(&tf);
    EXPECT_EQ(tf.rax, 0ULL);

    // Control: outside auth screen returns 0x8000.
    g_sak_active = false;
    subsystems::win32::DoWinGetKeyState(&tf);
    EXPECT_EQ(tf.rax, 0x8000ULL);

    // Keyboard reader loop during LoginIsActive(): MUST NOT track key state or post WM_KEYUP!
    g_login_active = true;
    g_track_key_calls = 0;
    g_post_msg_calls = 0;
    KeyEvent rel{};
    rel.code = 'P';
    rel.modifiers = kKeyModShift | kKeyModAlt;
    rel.is_release = true;
    RunBootTasksKbdReleasePath(rel);
    EXPECT_EQ(g_track_key_calls, 0u);
    EXPECT_EQ(g_post_msg_calls, 0u);

    // Same during SecureAttentionScreenActive().
    g_login_active = false;
    g_sak_active = true;
    RunBootTasksKbdReleasePath(rel);
    EXPECT_EQ(g_track_key_calls, 0u);
    EXPECT_EQ(g_post_msg_calls, 0u);

    // Nor afterwards: the key that ends a sign-in comes up on the desktop.
    g_sak_active = false;
    RunBootTasksKbdReleasePath(rel);
    EXPECT_TRUE(g_track_key_calls > 0u);
    EXPECT_EQ(g_post_msg_calls, 0u);

    // Control: the release of a key the window was told is down, once.
    (void)window_keys.Press('P', 101u);
    RunBootTasksKbdReleasePath(rel);
    RunBootTasksKbdReleasePath(rel);
    EXPECT_EQ(g_post_msg_calls, 1u);

    // Held when the gate comes up: the window hears that key is up, and
    // nothing of what is typed into the gate, the same key included.
    g_post_msg_calls = 0;
    (void)window_keys.Press('P', 101u);
    g_login_active = true;
    KeyEvent other = rel;
    other.code = 'S';
    RunBootTasksKbdReleasePath(other);
    RunBootTasksKbdReleasePath(rel);
    RunBootTasksKbdReleasePath(rel);
    EXPECT_EQ(g_post_msg_calls, 1u);
    g_login_active = false;
}

// gm:s44:01 -- SYS_THREAD_SET_CONTEXT checks CFG against target Process, not caller.
void TestGmS4401SetThreadContextTargetCfg()
{
    ResetAll();
    core::Win32Context ctx{};
    ctx.ContextFlags = core::kContextControl;
    ctx.Rsp = 0x700000ULL;

    // Non-CFG caller attempts to redirect CFG-enforced target to non-CFG RIP -> MUST BE DENIED!
    ctx.Rip = kTargetBase + kTargetInvalidRva;
    arch::TrapFrame tf{};
    tf.rax = core::SYS_THREAD_SET_CONTEXT;
    tf.rdi = core::Process::kWin32ForeignThreadBase + 0;
    tf.rsi = reinterpret_cast<u64>(&ctx);
    tf.rdx = core::kContextControl;
    core::DispatchContextSyscall(&tf);
    EXPECT_EQ(tf.rax, core::kStatusAccessDenied);
    EXPECT_EQ(g_written_frames, 0u);

    // Valid target CFG RIP succeeds!
    tf.rax = core::SYS_THREAD_SET_CONTEXT;
    ctx.Rip = kTargetBase + kTargetValidRva;
    core::DispatchContextSyscall(&tf);
    EXPECT_EQ(tf.rax, core::kStatusSuccess);
    EXPECT_EQ(g_written_frames, 1u);
}

// gm:s44:02 -- SYS_QUEUE_USER_APC checks CFG against target Process, not caller.
void TestGmS4402QueueUserApcTargetCfg()
{
    ResetAll();

    // Non-CFG caller queues non-CFG pfn into CFG-enforced foreign target -> MUST BE DENIED!
    arch::TrapFrame tf{};
    tf.rax = core::SYS_QUEUE_USER_APC;
    tf.rdi = core::Process::kWin32ForeignThreadBase + 0;
    tf.rsi = kTargetBase + kTargetInvalidRva;
    tf.rdx = 0x1234ULL;
    core::DispatchQueueUserApcSyscall(&tf);
    EXPECT_EQ(tf.rax, static_cast<u64>(-1));
    EXPECT_EQ(g_target.apc_slots[0].in_use, 0u);
    EXPECT_TRUE(g_signalled_wait_list == nullptr);

    // Valid target CFG pfn succeeds (even if caller has DIFFERENT CFG enforcement)!
    g_caller.eg_cfg_enforce = true;
    g_caller.eg_cfg_base = 0x200000000ULL;
    g_caller.eg_cfg_size = 0x10000;
    u32 caller_rvas[1] = {0x3000u};
    g_caller.eg_cfg_rvas = caller_rvas;
    g_caller.eg_cfg_count = 1;

    tf.rax = core::SYS_QUEUE_USER_APC;
    tf.rsi = kTargetBase + kTargetValidRva;
    core::DispatchQueueUserApcSyscall(&tf);
    EXPECT_EQ(tf.rax, 0ULL);
    EXPECT_EQ(g_target.apc_slots[0].in_use, 1u);
    EXPECT_EQ(g_target.apc_slots[0].pfn, kTargetBase + kTargetValidRva);
    // The target may be parked in an alertable wait.
    EXPECT_TRUE(g_signalled_wait_list == &g_target.alert_waiters);
}

} // namespace

int main()
{
    TestFlGdiBitBltOverflow();
    TestGmS0700And01AuthScreenKeyIsolation();
    TestKeysDoNotStayDownAcrossAGate();
    TestKeysTypedIntoAnOverlayStayThere();
    TestGmS4401SetThreadContextTargetCfg();
    TestGmS4402QueueUserApcTargetCfg();
    return duetos_host_test::finish_main("dp_sec_win32_cfg_input");
}
