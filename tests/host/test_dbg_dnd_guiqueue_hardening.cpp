// Hosted ASan+UBSan regression suite for Phase 3 desktop/app/GUI hardening:
//   - Fix #1/#2 (dbg_core.cpp): SafeReadKernel fault-safe kernel memory read,
//     u64 wraparound guard, WatchRefresh unlocked ReadMem (asserting zero held
//     spinlocks inside AddressSpaceReadUserMemory), INT64_MIN formatting
//     without signed overflow UB, and thread-safe WatchSnapshot/WatchCount.
//   - Fix #3/#8 (desktop_icons.cpp): AuthLocalConsoleIsAdmin() RBAC gate on the Inspect
//     (Debugger) desktop launcher + Aurora Light/Dark adaptive hover & labels.
//   - Fix #4 (dnd.cpp): WindowTopmostAt Z-order & occlusion enforcement,
//     deferred DndDrainResolved() outside CompositorLock, invalid-kind guard,
//     and Rec. 601 contrast / zero-FB safety in DndCompose.
//   - Fix #5 (start_menu_apps.cpp): single-line `kind=pe path=APPS/...`
//     (matching SAMPLE.MNF), multi-line PE/ELF, traversal/empty-name rejection,
//     and MenuItem zeroing in StartMenuAppsAppendTo.
//   - Fix #7 (gui_message_queue.cpp): per-process queue cap (16) preventing
//     two multi-threaded processes from exhausting all 64 global slots.
//   - Fix #9 (gui_send_service.cpp): expiring overdue queued calls in Pump()
//     even while all dispatch frames are saturated.

#include "host_test_helper.h"

#include "apps/dbg.h"
#include "apps/dbg_core.h"
#include "apps/dbg_internal.h"
#include "arch/x86_64/traps.h"
#include "debug/breakpoints.h"
#include "debug/disasm.h"
#include "debug/probes.h"
#include "diag/hexdump.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/chrome_text_layout.h"
#include "drivers/video/desktop_icons.h"
#include "drivers/video/dnd.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/gui_message_queue.h"
#include "drivers/video/gui_send_service.h"
#include "drivers/video/notify.h"
#include "drivers/video/start_menu_apps.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "fs/fat32.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "sync/spinlock.h"
#include "util/symbols.h"

#include <array>
#include <atomic>
#include <cstring>
#include <string>
#include <vector>

namespace
{

using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;

// SpinLock host shim tracking exact held-lock depth so we can assert
// ReadMem / AddressSpaceReadUserMemory NEVER runs while g_watch_lock is held.
constexpr u32 kHostHeldLockCap = 16;
thread_local std::array<const duetos::sync::SpinLock*, kHostHeldLockCap> g_held_locks{};
thread_local u32 g_held_lock_count = 0;

// Test-controlled stubs for dbg_core, desktop_icons, dnd, start_menu_apps.
u64 g_safe_read_mapped_va = 0;
u8 g_safe_read_bytes[64]{};
u64 g_safe_read_len = 0;
u32 g_safe_read_calls = 0;

duetos::mm::AddressSpace g_fake_as{};
duetos::core::Process g_fake_proc{};
u64 g_user_mem_va = 0;
u8 g_user_mem_bytes[64]{};
u64 g_user_mem_len = 0;
u32 g_user_read_calls = 0;
u32 g_user_read_lock_violations = 0;

bool g_is_admin = false;
duetos::drivers::video::WindowHandle g_dbg_window_handle = 77u;
std::vector<duetos::drivers::video::WindowHandle> g_visible_windows;
std::vector<duetos::drivers::video::WindowHandle> g_raised_windows;
std::string g_last_notify_text;
duetos::drivers::video::NotifyKind g_last_notify_kind = duetos::drivers::video::NotifyKind::Info;

duetos::drivers::video::WindowHandle g_topmost_window = duetos::drivers::video::kWindowInvalid;
u32 g_capture_set_calls = 0;
u32 g_capture_release_calls = 0;
duetos::drivers::video::FramebufferInfo g_fb_info{};
duetos::drivers::video::Theme g_theme{};
bool g_tactility = true;
u32 g_last_text_fg = 0;
u32 g_last_text_bg = 0;
u32 g_backdrop_blur_calls = 0;
u32 g_fill_rect_calls = 0;
u32 g_blend_fill_calls = 0;
u32 g_cycle_active_calls = 0;
duetos::mm::KernelHeapStats g_heap_stats{};
std::vector<std::string> g_drawn_fb_strings;
std::string g_last_serial_text;

struct FakeManifestFile
{
    std::string name;
    std::string body;
};
std::vector<FakeManifestFile> g_fake_apps_files;
duetos::fs::fat32::Volume g_fake_fat_vol{};

void CopyBoundedString(char* dst, usize cap, const std::string& src)
{
    if (dst == nullptr || cap == 0)
        return;
    const usize copy_len = src.size() < cap - 1 ? src.size() : cap - 1;
    if (copy_len > 0)
        std::memcpy(dst, src.data(), copy_len);
    dst[copy_len] = '\0';
}

} // namespace

// Linker symbols referenced by dbg_core.cpp.
extern "C"
{
    u8 _text_start[16]{};
    u8 _text_end[16]{};
}

namespace duetos::core
{
extern "C" const SymbolEntry g_duetos_symtab_entries[1] = {{0xFFFFFFFF80100000ULL, 16u, 1u, "kmain", "main.cpp"}};
extern "C" const u64 g_duetos_symtab_count = 1;

[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}

[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}

// The desktop admin gate (a Local admin session); g_is_admin plays that.
bool AuthLocalConsoleIsAdmin()
{
    return g_is_admin;
}

bool PlausibleKernelAddress(u64 va)
{
    return va >= 0xFFFF800000000000ULL;
}

void ProcessRetain(Process*) {}
void ProcessRelease(Process*) {}
ScopedProcessRuntimeAccess::ScopedProcessRuntimeAccess(Process* process) : m_process(process) {}
ScopedProcessRuntimeAccess::~ScopedProcessRuntimeAccess()
{
    m_process = nullptr;
}
void ScopedProcessRuntimeAccess::Unlock()
{
    m_process = nullptr;
}
u64 ProcessTicksUsedSnapshot(const Process*)
{
    return 0;
}

} // namespace duetos::core

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock& lock)
{
    if (g_held_lock_count >= kHostHeldLockCap)
        std::abort();
    for (u32 i = 0; i < g_held_lock_count; ++i)
    {
        if (g_held_locks[i] == &lock)
            std::abort();
    }
    g_held_locks[g_held_lock_count++] = &lock;
    return IrqFlags{0};
}

void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    if (g_held_lock_count == 0 || g_held_locks[g_held_lock_count - 1] != &lock)
        std::abort();
    g_held_locks[--g_held_lock_count] = nullptr;
}

void SpinLockAssertHeld(const SpinLock& lock)
{
    for (u32 i = 0; i < g_held_lock_count; ++i)
    {
        if (g_held_locks[i] == &lock)
            return;
    }
    std::abort();
}

} // namespace duetos::sync

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    if (s != nullptr)
        g_last_serial_text = s;
}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

// L07: the input line the calling task is dispatching (input_source.h; the
// kernel defines it in security/login.cpp).
#include "drivers/input/input_source.h"
static duetos::drivers::input::InputSource g_current_input_line = duetos::drivers::input::InputSource::Local;
namespace duetos::drivers::input
{
InputSource CurrentDesktopInputSource()
{
    return g_current_input_line;
}
} // namespace duetos::drivers::input

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
BreakpointId BpInstallSoftware(u64, bool, BpError*, BpHitCallback, BpInstallFlags)
{
    return kBpIdNone;
}
BreakpointId BpInstallHardware(u64, BpKind, BpLen, u64, bool, BpError*, BpHitCallback, BpInstallFlags)
{
    return kBpIdNone;
}
BpError BpRemove(BreakpointId, u64)
{
    return BpError::NotInstalled;
}
BpError BpResume(BreakpointId)
{
    return BpError::NotInstalled;
}
BpError BpStep(BreakpointId)
{
    return BpError::NotInstalled;
}
usize BpList(BpInfo*, usize)
{
    return 0;
}
bool BpReadRegs(BreakpointId, arch::TrapFrame*)
{
    return false;
}
BpError BpWriteRegs(BreakpointId, const arch::TrapFrame*)
{
    return BpError::NotInstalled;
}
namespace disasm
{
u64 DecodeStream(const u8*, u64, u64, DecodedInsn*, u64)
{
    return 0;
}
bool SelfTest()
{
    return true;
}
} // namespace disasm
} // namespace duetos::debug

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWithString(LogLevel, LogArea, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
} // namespace duetos::core

namespace duetos::mm
{

bool SafeReadKernel(void* kernel_dst, const void* kernel_src, u64 len)
{
    ++g_safe_read_calls;
    const u64 addr = reinterpret_cast<u64>(kernel_src);
    if (g_safe_read_len == 0 || addr < g_safe_read_mapped_va || len > g_safe_read_len ||
        addr - g_safe_read_mapped_va > g_safe_read_len - len)
    {
        return false;
    }
    std::memcpy(kernel_dst, g_safe_read_bytes + (addr - g_safe_read_mapped_va), len);
    return true;
}

bool AddressSpaceReadUserMemory(AddressSpace*, u64 user_va, void* kernel_dst, u64 len)
{
    ++g_user_read_calls;
    // CRITICAL INVARIANT (Fix #2): AddressSpaceReadUserMemory acquires a
    // sleepable Mutex in kernel builds — ZERO spinlocks may be held here!
    if (g_held_lock_count != 0)
        ++g_user_read_lock_violations;
    if (g_user_mem_len == 0 || user_va < g_user_mem_va || len > g_user_mem_len ||
        user_va - g_user_mem_va > g_user_mem_len - len)
    {
        return false;
    }
    std::memcpy(kernel_dst, g_user_mem_bytes + (user_va - g_user_mem_va), len);
    return true;
}

bool AddressSpaceWriteUserMemory(AddressSpace*, u64, const void*, u64)
{
    return false;
}

PhysAddr AddressSpaceLookupUserFrame(const AddressSpace*, u64)
{
    return kNullFrame;
}

AddressSpaceRegionCopyStatus AddressSpaceCopyUserRegionPageByIndex(AddressSpace*, u16, u64*, void*)
{
    return AddressSpaceRegionCopyStatus::EndOfTable;
}

void* PhysToVirt(PhysAddr)
{
    return nullptr;
}

KernelHeapStats KernelHeapStatsRead()
{
    return g_heap_stats;
}

} // namespace duetos::mm

namespace duetos::sched
{

void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}

void SchedEnumerate(void (*)(const SchedTaskInfo&, void*), void*) {}

core::Process* SchedFindProcessByPidRetained(u64 pid)
{
    if (pid == g_fake_proc.pid && pid != 0)
        return &g_fake_proc;
    return nullptr;
}

bool SchedIsPidZombie(u64)
{
    return false;
}

SchedStats SchedStatsRead()
{
    return SchedStats{};
}

} // namespace duetos::sched

namespace duetos::drivers::video
{

namespace app_widgets
{
void AppLabel::PaintSelf(Compose&) const {}
} // namespace app_widgets

void FramebufferDrawString(u32, u32, const char* s, u32, u32)
{
    if (s != nullptr)
        g_drawn_fb_strings.emplace_back(s);
}

WindowHandle WindowRegister(const WindowChrome&, const char*)
{
    return g_dbg_window_handle;
}

void WindowSetContentDraw(WindowHandle, WindowContentFn, void*) {}

void WindowCycleActive()
{
    ++g_cycle_active_calls;
}

bool WindowGetClientRect(WindowHandle h, u32* x, u32* y, u32* w, u32* h_out)
{
    if (h == kWindowInvalid)
        return false;
    *x = 100u;
    *y = 100u;
    *w = 700u;
    *h_out = 500u;
    return true;
}

const Theme& ThemeCurrent()
{
    return g_theme;
}

bool ThemeTactilityEffective()
{
    return g_tactility;
}

FramebufferInfo FramebufferGet()
{
    return g_fb_info;
}

void FramebufferFillRect(u32, u32, u32, u32, u32)
{
    ++g_fill_rect_calls;
}

void FramebufferDrawRect(u32, u32, u32, u32, u32, u32) {}
void FramebufferFillRoundRect(u32, u32, u32, u32, u32, u32)
{
    ++g_fill_rect_calls;
}
void FramebufferDrawRoundRect(u32, u32, u32, u32, u32, u32) {}
void FramebufferBlendFill(u32, u32, u32, u32, u32)
{
    ++g_blend_fill_calls;
}
// Anti-aliased corner pixels of the icon hover / selection plate.
void FramebufferBlendPixel(u32, u32, u32) {}
bool FramebufferApplyBackdropBlur(u32, u32, u32, u32, u32, u32, u32, u32)
{
    ++g_backdrop_blur_calls;
    return true;
}
void FramebufferDrawCircle(i32, i32, u32, u32) {}
void FramebufferDrawLine(i32, i32, i32, i32, u32) {}

u32 ChromeTextMeasure(ChromeTextRole, const char* text, ChromeTextWeight)
{
    if (text == nullptr)
        return 0;
    return static_cast<u32>(std::strlen(text)) * 7u;
}

u32 ChromeTextRoleHeight(ChromeTextRole)
{
    return 12u;
}

// desktop_icons.cpp draws a name through ChromeTextDraw on the TTF path, which
// is the one this fixture models, and transparently on the 8x8 path.
bool ChromeTextUsesTtf()
{
    return true;
}

void FramebufferDrawStringTransparent(u32, u32, const char*, u32) {}

void ChromeTextDraw(ChromeTextRole, u32, u32, const char*, u32 fg, u32 bg, ChromeTextWeight)
{
    g_last_text_fg = fg;
    g_last_text_bg = bg;
}

void NotifyShowKind(const char* text, NotifyKind kind)
{
    g_last_notify_text = (text != nullptr) ? text : "";
    g_last_notify_kind = kind;
}

WindowHandle WindowTopmostAt(u32, u32)
{
    return g_topmost_window;
}

bool WindowIsAlive(WindowHandle h)
{
    return h != kWindowInvalid;
}

bool WindowIsVisible(WindowHandle h)
{
    return h != kWindowInvalid;
}

bool WindowGetBounds(WindowHandle h, u32* x, u32* y, u32* w, u32* h_out)
{
    if (h == kWindowInvalid)
        return false;
    *x = 0;
    *y = 0;
    *w = 400;
    *h_out = 400;
    return true;
}

WindowHandle WindowSetCapture(WindowHandle)
{
    ++g_capture_set_calls;
    return kWindowInvalid;
}

void WindowReleaseCapture()
{
    ++g_capture_release_calls;
}

void WindowSetVisible(WindowHandle h, bool visible)
{
    if (visible)
        g_visible_windows.push_back(h);
}

void WindowRaise(WindowHandle h)
{
    g_raised_windows.push_back(h);
}

u32 ShellTopStripHeight() noexcept
{
    return 0u;
}

} // namespace duetos::drivers::video

namespace duetos::fs::fat32
{

const Volume* Fat32Volume(u32 idx)
{
    return (idx == 0) ? &g_fake_fat_vol : nullptr;
}

bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    if (path == nullptr || out == nullptr)
        return false;
    *out = DirEntry{};
    if (std::strcmp(path, "APPS") == 0)
    {
        out->first_cluster = 42;
        out->attributes = 0x10;
        return true;
    }
    if (std::strcmp(path, "APPS/SAMPLE.MNF") == 0)
    {
        out->first_cluster = 43;
        out->size_bytes = 16;
        return true;
    }
    return false;
}

bool Fat32MkdirAtPath(const Volume*, const char*)
{
    return true;
}

i64 Fat32CreateAtPath(const Volume*, const char*, const void*, u64 len)
{
    return static_cast<i64>(len);
}

u32 Fat32ListDirByCluster(const Volume*, u32 first_cluster, DirEntry* out, u32 cap)
{
    if (first_cluster != 42 || out == nullptr)
        return 0;
    u32 n = 0;
    for (u32 i = 0; i < g_fake_apps_files.size() && n < cap; ++i)
    {
        out[n] = DirEntry{};
        CopyBoundedString(out[n].name, sizeof(out[n].name), g_fake_apps_files[i].name);
        out[n].first_cluster = 100u + i;
        out[n].size_bytes = static_cast<u32>(g_fake_apps_files[i].body.size());
        ++n;
    }
    return n;
}

i64 Fat32ReadAt(const Volume*, const DirEntry* e, u64 offset, void* out, u64 len)
{
    if (e == nullptr || out == nullptr || e->first_cluster < 100u)
        return -1;
    const usize idx = static_cast<usize>(e->first_cluster - 100u);
    if (idx >= g_fake_apps_files.size())
        return -1;
    const std::string& body = g_fake_apps_files[idx].body;
    if (offset >= body.size())
        return 0;
    const usize avail = body.size() - static_cast<usize>(offset);
    const usize copy_n = (len < avail) ? static_cast<usize>(len) : avail;
    std::memcpy(out, body.data() + offset, copy_n);
    return static_cast<i64>(copy_n);
}

} // namespace duetos::fs::fat32

namespace
{

int TestDbgCoreSafeReadAndWatchHardening()
{
    using namespace duetos::apps::dbg::core;

    // Fix #1: ReadMem(kKernelPid) must use SafeReadKernel (never raw pointer
    // dereference) and refuse unmapped higher-half holes & u64 wraparound.
    g_safe_read_mapped_va = 0xFFFF800012345000ULL;
    g_safe_read_len = 8;
    const u8 kPattern[8] = {0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44};
    std::memcpy(g_safe_read_bytes, kPattern, sizeof(kPattern));
    g_safe_read_calls = 0;

    u8 out[16]{};
    // Unmapped higher-half VA passes PlausibleKernelAddress, but SafeReadKernel returns false.
    EXPECT_EQ(ReadMem(kKernelPid, 0xFFFF8000F0000000ULL, out, 8), 0ULL);
    EXPECT_TRUE(g_safe_read_calls > 0u);
    // Mapped kernel VA reads cleanly through SafeReadKernel.
    EXPECT_EQ(ReadMem(kKernelPid, g_safe_read_mapped_va, out, 8), 8ULL);
    EXPECT_EQ(std::memcmp(out, kPattern, 8), 0);
    // Near-u64-max wraparound stops cleanly without wrapping to low VA.
    EXPECT_EQ(ReadMem(kKernelPid, ~u64{0} - 3ULL, out, 16), 0ULL);

    // Fix #2: WatchRefresh must NOT hold g_watch_lock across ReadMem /
    // AddressSpaceReadUserMemory, and must format INT64_MIN without UB.
    g_fake_proc = {};
    g_fake_proc.pid = 4242u;
    g_fake_proc.as = &g_fake_as;
    g_user_mem_va = 0x0000000000401000ULL;
    g_user_mem_len = 8;
    const u64 kInt64MinBits = 0x8000000000000000ULL;
    std::memcpy(g_user_mem_bytes, &kInt64MinBits, sizeof(kInt64MinBits));
    g_user_read_calls = 0;
    g_user_read_lock_violations = 0;

    const u32 slot = WatchAdd(4242u, g_user_mem_va, 8, WatchType::I64, "min64");
    ASSERT_TRUE(slot != 0xFFFFFFFFu);
    EXPECT_EQ(WatchCount(), 1u);

    WatchRefresh();
    EXPECT_TRUE(g_user_read_calls > 0u);
    EXPECT_EQ(g_user_read_lock_violations, 0u);

    WatchEntry snap{};
    ASSERT_TRUE(WatchSnapshot(slot, &snap));
    EXPECT_EQ(std::string(snap.name), "min64");
    EXPECT_EQ(std::string(snap.value), "-9223372036854775808");

    EXPECT_TRUE(WatchRemove(slot));
    EXPECT_FALSE(WatchSnapshot(slot, &snap));
    EXPECT_EQ(WatchCount(), 0u);
    return 0;
}

int TestDesktopIconsAdminGateAndAuroraLight()
{
    using namespace duetos::drivers::video;

    g_visible_windows.clear();
    g_raised_windows.clear();
    g_last_notify_text.clear();
    g_dbg_window_handle = 77u;

    DesktopIconRegister("Task Manager", IconGlyph::TaskManager, 10u);
    DesktopIconRegister("Inspect", IconGlyph::Inspect, g_dbg_window_handle);

    // Fix #3: Non-admin guest cannot activate the Inspect (Debugger) icon.
    g_is_admin = false;
    DesktopIconActivate(1);
    EXPECT_TRUE(g_visible_windows.empty());
    EXPECT_TRUE(g_raised_windows.empty());
    EXPECT_EQ(g_last_notify_text, "debugger requires admin");
    EXPECT_EQ(g_last_notify_kind, NotifyKind::Warning);

    // Regular icons still work for non-admin users.
    DesktopIconActivate(0);
    ASSERT_TRUE(g_visible_windows.size() == 1u);
    EXPECT_EQ(g_visible_windows[0], 10u);

    // Admin can launch Inspect.
    g_is_admin = true;
    DesktopIconActivate(1);
    ASSERT_TRUE(g_visible_windows.size() == 2u);
    EXPECT_EQ(g_visible_windows[1], g_dbg_window_handle);

    // Fix #8: Aurora Light uses translucent hover wash + dark label ink (not
    // hardcoded dark opaque slab 0x002A3442 / white-on-dark-chip).
    g_fb_info = FramebufferInfo{nullptr, 0, 1024, 768, 4096, 32, {}};
    g_theme = Theme{};
    g_theme.surface_radius = 10;
    g_theme.desktop_bg = 0x00E8EEF5u; // Aurora Light wallpaper
    g_theme.taskbar_accent = 0x002070C8u;
    g_tactility = true;
    EXPECT_TRUE(DesktopIconSetHover(0));
    g_blend_fill_calls = 0;
    g_fill_rect_calls = 0;
    DesktopIconsPaint();
    EXPECT_TRUE(g_blend_fill_calls > 0u);
    EXPECT_EQ(g_last_text_fg, 0x00111A24u); // dark crisp ink on Aurora Light

    // Aurora Dark uses bright white label ink.
    g_theme.desktop_bg = 0x000E141Cu;
    DesktopIconsPaint();
    EXPECT_EQ(g_last_text_fg, 0x00FFFFFFu);
    EXPECT_TRUE(DesktopIconSetHover(-5)); // out-of-range negative normalizes to -1
    EXPECT_FALSE(DesktopIconSetHover(-1));
    return 0;
}

int TestDndZOrderOcclusionDeferredDrainAndBadge()
{
    using namespace duetos::drivers::video;

    static u32 s_notes_drops = 0;
    static u32 s_files_drops = 0;
    static u32 s_img_drops = 0;
    s_notes_drops = s_files_drops = s_img_drops = 0;

    constexpr WindowHandle kNotes = 1;
    constexpr WindowHandle kFiles = 2;
    constexpr WindowHandle kImage = 3;
    constexpr WindowHandle kBrowser = 4; // non-target foreground window

    DndRegisterDropTarget(
        kNotes,
        [](const DndPayload&, u32, u32) -> bool
        {
            ++s_notes_drops;
            return true;
        },
        1u << static_cast<u32>(DndKind::FileEntry));
    DndRegisterDropTarget(
        kFiles,
        [](const DndPayload&, u32, u32) -> bool
        {
            ++s_files_drops;
            return true;
        },
        1u << static_cast<u32>(DndKind::FileEntry));
    DndRegisterDropTarget(
        kImage,
        [](const DndPayload&, u32, u32) -> bool
        {
            ++s_img_drops;
            return true;
        },
        1u << static_cast<u32>(DndKind::FileEntry));

    // Invalid kinds are rejected at DndBegin.
    DndPayload bad_none{DndKind::None, {}, "x"};
    EXPECT_FALSE(DndBegin(kFiles, bad_none, 10, 10));
    DndPayload bad_oor{static_cast<DndKind>(32), {}, "x"};
    EXPECT_FALSE(DndBegin(kFiles, bad_oor, 10, 10));

    // Case A: Non-target Browser is topmost over Notes/Files/ImageView -> NO drop!
    DndPayload payload{DndKind::FileEntry, {}, "PHOTO.PNG"};
    ASSERT_TRUE(DndBegin(kFiles, payload, 20, 20));
    g_topmost_window = kBrowser;
    EXPECT_FALSE(DndResolveAt(100, 100));
    EXPECT_FALSE(DndIsActive());
    EXPECT_FALSE(DndDrainResolved());
    EXPECT_EQ(s_notes_drops, 0u);
    EXPECT_EQ(s_files_drops, 0u);
    EXPECT_EQ(s_img_drops, 0u);

    // Case B: ImageView (registered AFTER Files!) is topmost over Files ->
    // DndResolveAt queues ONLY ImageView (does NOT fire callback synchronously),
    // and DndDrainResolved fires ONLY ImageView (never Files TrashMove!).
    ASSERT_TRUE(DndBegin(kFiles, payload, 20, 20));
    g_topmost_window = kImage;
    EXPECT_TRUE(DndResolveAt(120, 120));
    EXPECT_FALSE(DndIsActive());
    // Deferred contract: zero callbacks ran during DndResolveAt!
    EXPECT_EQ(s_img_drops, 0u);
    EXPECT_EQ(s_files_drops, 0u);
    EXPECT_TRUE(DndDrainResolved());
    EXPECT_EQ(s_img_drops, 1u);
    EXPECT_EQ(s_files_drops, 0u);
    EXPECT_EQ(s_notes_drops, 0u);
    EXPECT_FALSE(DndDrainResolved()); // drained once only

    // L07: a drag a Remote line (drsh desktop client) began, dropped by the
    // Local line, must not run its drop callback on the Local line: the drain
    // refuses there, keeps the drop pending, and runs it on the Remote line.
    {
        using duetos::drivers::input::InputSource;
        g_current_input_line = InputSource::Remote;
        ASSERT_TRUE(DndBegin(kFiles, payload, 20, 20));
        g_current_input_line = InputSource::Local;
        EXPECT_TRUE(DndResolveAt(120, 120));
        EXPECT_TRUE(DndPendingNeedsRemoteLine());
        EXPECT_FALSE(DndDrainResolved());
        EXPECT_EQ(s_img_drops, 1u);
        EXPECT_TRUE(DndPendingNeedsRemoteLine());
        g_current_input_line = InputSource::Remote;
        EXPECT_TRUE(DndDrainResolved());
        EXPECT_EQ(s_img_drops, 2u);
        EXPECT_FALSE(DndPendingNeedsRemoteLine());

        // A Local drag dropped from the Remote line is Remote as well.
        g_current_input_line = InputSource::Local;
        ASSERT_TRUE(DndBegin(kFiles, payload, 20, 20));
        g_current_input_line = InputSource::Remote;
        EXPECT_TRUE(DndResolveAt(120, 120));
        g_current_input_line = InputSource::Local;
        EXPECT_FALSE(DndDrainResolved());
        EXPECT_EQ(s_img_drops, 2u);
        g_current_input_line = InputSource::Remote;
        EXPECT_TRUE(DndDrainResolved());
        EXPECT_EQ(s_img_drops, 3u);

        // The mark does not outlive its drag: a wholly Local one drains Local.
        g_current_input_line = InputSource::Local;
        ASSERT_TRUE(DndBegin(kFiles, payload, 20, 20));
        EXPECT_TRUE(DndResolveAt(120, 120));
        EXPECT_FALSE(DndPendingNeedsRemoteLine());
        EXPECT_TRUE(DndDrainResolved());
        EXPECT_EQ(s_img_drops, 4u);
    }

    // Case C: DndCompose handles zero FB safely and computes Rec. 601 contrast
    // ink on dark Classic accent + frosted glass on Aurora.
    ASSERT_TRUE(DndBegin(kFiles, payload, 1000, 760));
    g_fb_info = FramebufferInfo{nullptr, 0, 0, 0, 0, 32, {}};
    DndCompose(); // must not crash on zero FB

    g_fb_info = FramebufferInfo{nullptr, 0, 1024, 768, 4096, 32, {}};
    g_theme = Theme{};
    g_theme.surface_radius = 0;           // Classic flat
    g_theme.taskbar_accent = 0x00000080u; // dark navy
    g_last_text_fg = 0;
    DndCompose();
    EXPECT_EQ(g_last_text_fg, 0x00F4F8FCu); // light ink on dark navy (not black-on-navy!)

    g_theme.surface_radius = 10; // Aurora Light
    g_theme.desktop_bg = 0x00E8EEF5u;
    g_tactility = true;
    g_backdrop_blur_calls = 0;
    DndCompose();
    EXPECT_TRUE(g_backdrop_blur_calls > 0u);
    EXPECT_EQ(g_last_text_fg, 0x00111A24u);
    DndCancel();

    // Unregistering via nullptr frees the slot.
    DndRegisterDropTarget(kImage, nullptr, 0);
    return 0;
}

int TestStartMenuAppsManifestAndAppendHardening()
{
    using namespace duetos::drivers::video;

    g_fake_apps_files = {
        {"ONELINE.MNF", "name=My PE App\nkind=pe path=APPS/MYAPP.EXE\n"},
        {"MULTILINE.MNF", "name=Elf Tool\nkind=elf\npath=APPS/SUB/TOOL.ELF\n"},
        {"ROLE.MNF", "name=Quick Calc\ntarget=calculator\n"},
        {"TRAV.MNF", "name=Escape\nkind=pe path=APPS/../BOOT/KERNEL.ELF\n"},
        {"OUTSIDE.MNF", "name=Outside\nkind=pe path=WINDOWS/CMD.EXE\n"},
        {"BACKSLASH.MNF", "name=Slash\nkind=pe path=APPS\\FOO.EXE\n"},
        {"EMPTYNAME.MNF", "name=\ntarget=notes\n"},
        {"CTRLNAME.MNF", "name=Bad\x01Name\ntarget=notes\n"},
        {"GARBAGE.MNF", "name=Junk\nkind=pe extra=1\npath=APPS/A.EXE\n"},
    };

    StartMenuAppsScan();

    // Pre-poison MenuItem slots to verify StartMenuAppsAppendTo zeroes
    // flags/submenu/submenu_count (Fix #5).
    MenuItem items[8];
    for (auto& it : items)
    {
        it.label = "POISON";
        it.action_id = 0xDEADu;
        it.flags = 0xFFFFu;
        it.submenu = &items[0];
        it.submenu_count = 99u;
    }
    u32 count = 0;
    StartMenuAppsAppendTo(items, &count, 8);
    // Exactly 3 valid manifests (ONELINE, MULTILINE, ROLE); all 6 bad rejected!
    ASSERT_TRUE(count == 3u);
    for (u32 i = 0; i < count; ++i)
    {
        EXPECT_EQ(items[i].flags, 0u);
        EXPECT_EQ(items[i].submenu, nullptr);
        EXPECT_EQ(items[i].submenu_count, 0u);
    }

    ShortcutKind kind{};
    ThemeRole role{};
    const char* path = nullptr;
    ASSERT_TRUE(StartMenuAppsResolveLaunch(items[0].action_id, &kind, &role, &path));
    EXPECT_EQ(kind, ShortcutKind::Pe);
    EXPECT_EQ(std::string(path), "APPS/MYAPP.EXE");

    ASSERT_TRUE(StartMenuAppsResolveLaunch(items[1].action_id, &kind, &role, &path));
    EXPECT_EQ(kind, ShortcutKind::Elf);
    EXPECT_EQ(std::string(path), "APPS/SUB/TOOL.ELF");

    ASSERT_TRUE(StartMenuAppsResolveLaunch(items[2].action_id, &kind, &role, &path));
    EXPECT_EQ(kind, ShortcutKind::Role);
    EXPECT_EQ(role, ThemeRole::Calculator);

    // Kernel boot self-test must also pass cleanly.
    g_last_serial_text.clear();
    StartMenuAppsSelfTest();
    EXPECT_TRUE(g_last_serial_text.find("self-test OK") != std::string::npos);
    return 0;
}

int TestDbgUiRbacMouseAndRender()
{
    using namespace duetos::apps::dbg;

    g_dbg_window_handle = 77u;
    DbgInit();
    EXPECT_EQ(DbgWindow(), 77u);

    // Fix #3 (defense-in-depth): non-admin gets ACCESS DENIED on Paint() and
    // is blocked from DbgFeedChar / DbgOnWidgetEvent / DbgMouseInput (except ESC).
    g_is_admin = false;
    g_cycle_active_calls = 0;
    EXPECT_FALSE(DbgFeedChar('8'));
    EXPECT_FALSE(DbgFeedChar('\t'));
    EXPECT_FALSE(DbgOnWidgetEvent(kIdBase + 7u));
    EXPECT_FALSE(DbgMouseInput(150u, 118u, true));
    EXPECT_TRUE(DbgFeedChar(27)); // ESC always releases focus
    EXPECT_EQ(g_cycle_active_calls, 1u);

    g_drawn_fb_strings.clear();
    render::Paint(100u, 100u, 700u, 500u, nullptr);
    bool saw_denied = false;
    for (const auto& s : g_drawn_fb_strings)
    {
        if (s == "ACCESS DENIED")
            saw_denied = true;
    }
    EXPECT_TRUE(saw_denied);

    // Admin can click tabs via DbgMouseInput, pick <kernel> to populate
    // mem_cursor_va = text_start, and render System tab with decimal heap.free!
    g_is_admin = true;
    // Click tab #7 (System): tab bar sits at cy + kDbgChromeHeaderH (112..130),
    // tab_w = 700 / 10 = 70 -> tab #7 spans x = 100 + 490..560.
    EXPECT_TRUE(DbgMouseInput(100u + 7u * 70u + 10u, 100u + internal::kDbgChromeHeaderH + 4u, true));
    EXPECT_EQ(internal::g_state.current_tab, Tab::System);

    g_heap_stats = duetos::mm::KernelHeapStats{};
    g_heap_stats.free_bytes = 0x1000u;
    g_heap_stats.free_count = 42u;
    g_drawn_fb_strings.clear();
    render::Paint(100u, 100u, 700u, 500u, nullptr);
    bool saw_heap_free_hex = false;
    bool saw_heap_frees_dec = false;
    for (const auto& s : g_drawn_fb_strings)
    {
        if (s == "0x0000000000001000")
            saw_heap_free_hex = true;
        if (s == "42")
            saw_heap_frees_dec = true;
    }
    EXPECT_TRUE(saw_heap_free_hex);
    EXPECT_TRUE(saw_heap_frees_dec);

    // Click tab #0 (Processes), then click row 0 (<kernel>) -> sets mem_cursor_va.
    EXPECT_TRUE(DbgMouseInput(100u + 10u, 100u + internal::kDbgChromeHeaderH + 4u, true));
    EXPECT_EQ(internal::g_state.current_tab, Tab::Processes);
    internal::g_state.mem_cursor_va = 0;
    const u32 row0_y = 100u + internal::kDbgChromeHeaderH + internal::kDbgTabBarH + 2u + internal::kDbgRowPx + 2u;
    EXPECT_TRUE(DbgMouseInput(120u, row0_y, true));
    EXPECT_EQ(internal::g_state.current_pid, core::kKernelPid);
    EXPECT_NE(internal::g_state.mem_cursor_va, 0ULL);

    DbgTick();
    return 0;
}

int TestGuiMessageQueuePerProcessQuota()
{
    using namespace duetos::drivers::video;

    constexpr u64 kPidA = 0x91000001ULL;
    constexpr u64 kPidB = 0x91000002ULL;

    // PID A allocates exactly kGuiTaskQueuePerProcessCap (16) queues.
    for (u32 i = 1; i <= kGuiTaskQueuePerProcessCap; ++i)
    {
        EXPECT_TRUE(GuiMessageEnsureQueue(kPidA, i));
    }
    // 17th distinct TID for PID A is refused (prevents exhausting global 64).
    EXPECT_FALSE(GuiMessageEnsureQueue(kPidA, kGuiTaskQueuePerProcessCap + 1u));
    // Re-ensuring an existing queue for PID A remains idempotently true.
    EXPECT_TRUE(GuiMessageEnsureQueue(kPidA, 1u));
    // PID B is completely unaffected and can allocate its full quota.
    for (u32 i = 1; i <= kGuiTaskQueuePerProcessCap; ++i)
    {
        EXPECT_TRUE(GuiMessageEnsureQueue(kPidB, 100u + i));
    }
    EXPECT_FALSE(GuiMessageEnsureQueue(kPidB, 200u));

    // Reaping one task from PID A frees exactly one quota slot.
    EXPECT_EQ(GuiMessageReapTask(kPidA, 1u), 0u);
    EXPECT_TRUE(GuiMessageEnsureQueue(kPidA, kGuiTaskQueuePerProcessCap + 1u));
    EXPECT_FALSE(GuiMessageEnsureQueue(kPidA, kGuiTaskQueuePerProcessCap + 2u));

    (void)GuiMessageReapProcess(kPidA);
    (void)GuiMessageReapProcess(kPidB);
    return 0;
}

int TestGuiSendServiceExpiresOverdueUnderFrameSaturation()
{
    using namespace duetos::drivers::video;

    GuiSendService service{};
    GuiSendTaskEndpointIdentity target{};
    ASSERT_TRUE(service.EnsureTaskEndpoint(0xCC00ULL, 0xCC01ULL, &target) == GuiSendEndpointResult::Created);

    constexpr u32 kCallers = kGuiSendServiceDispatchFrameCapacity / kGuiSendServicePerCallerCallLimit;
    std::array<GuiSendTaskEndpointIdentity, kCallers> callers{};
    std::array<GuiSendServiceCallIdentity, kGuiSendServiceDispatchFrameCapacity> calls{};
    std::array<GuiSendServiceDispatchToken, kGuiSendServiceDispatchFrameCapacity> tokens{};

    for (u32 c = 0; c < kCallers; ++c)
    {
        ASSERT_TRUE(service.EnsureTaskEndpoint(0xCC00ULL, 0xCC10ULL + c, &callers[c]) ==
                    GuiSendEndpointResult::Created);
        for (u32 k = 0; k < kGuiSendServicePerCallerCallLimit; ++k)
        {
            const u32 idx = c * kGuiSendServicePerCallerCallLimit + k;
            GuiSendServiceBeginRequest req{};
            req.caller_endpoint = callers[c];
            req.target_endpoint = target;
            req.parent_dispatch = kInvalidGuiSendServiceDispatchToken;
            req.target_window_identity = 0xCC100ULL + idx;
            req.message = 0x400u + idx;
            req.absolute_deadline = 1000ULL;
            GuiSendServiceBeginOutput out{};
            ASSERT_TRUE(service.Begin(req, 1ULL, &out) == GuiSendServiceBeginResult::Created);
            calls[idx] = out.call;
        }
    }

    // Pump all 64 calls into active dispatch frames, then cancel+consume all 64
    // CallRows so ActiveCallCount() == 0 while ActiveDispatchFrameCount() == 64.
    for (u32 i = 0; i < kGuiSendServiceDispatchFrameCapacity; ++i)
    {
        GuiSendServicePumpOutput pumped{};
        ASSERT_TRUE(service.Pump(target, kInvalidGuiSendServiceCallIdentity, 2ULL, &pumped) ==
                    GuiSendServicePumpResult::Pumped);
        ASSERT_TRUE(pumped.kind == GuiSendServicePumpKind::Dispatch);
        tokens[i] = pumped.dispatch.reply_token;
    }
    EXPECT_EQ(service.ActiveDispatchFrameCount(), kGuiSendServiceDispatchFrameCapacity);

    GuiSendServiceWakeAction wake{};
    for (u32 i = 0; i < kGuiSendServiceDispatchFrameCapacity; ++i)
    {
        const auto caller = callers[i / kGuiSendServicePerCallerCallLimit];
        ASSERT_TRUE(service.Cancel(caller, calls[i], &wake) == GuiSendServiceCancelResult::Cancelled);
        GuiSendServicePumpOutput comp{};
        ASSERT_TRUE(service.Pump(caller, calls[i], 3ULL, &comp) == GuiSendServicePumpResult::Pumped);
        ASSERT_TRUE(comp.kind == GuiSendServicePumpKind::Completion);
    }
    EXPECT_EQ(service.ActiveCallCount(), 0u);
    EXPECT_EQ(service.ActiveDispatchFrameCount(), kGuiSendServiceDispatchFrameCapacity);

    // Enqueue one short-deadline call (deadline = 10) and one long-deadline call (deadline = 1000).
    GuiSendServiceBeginRequest short_req{};
    short_req.caller_endpoint = callers[0];
    short_req.target_endpoint = target;
    short_req.parent_dispatch = kInvalidGuiSendServiceDispatchToken;
    short_req.target_window_identity = 0xCC999ULL;
    short_req.message = 0x450u;
    short_req.absolute_deadline = 10ULL;
    GuiSendServiceBeginOutput short_out{};
    ASSERT_TRUE(service.Begin(short_req, 5ULL, &short_out) == GuiSendServiceBeginResult::Created);

    GuiSendServiceBeginRequest long_req = short_req;
    long_req.caller_endpoint = callers[1];
    long_req.absolute_deadline = 1000ULL;
    GuiSendServiceBeginOutput long_out{};
    ASSERT_TRUE(service.Begin(long_req, 5ULL, &long_out) == GuiSendServiceBeginResult::Created);

    // Fix #9: At now=10 with dispatch frames full, Pump(target) MUST expire the
    // overdue short_out call first, then report DispatchContextFull on the still-due
    // long_out call (with wake_all == 1 so callers[0] wakes to consume timeout!).
    GuiSendServicePumpOutput sat{};
    EXPECT_EQ(service.Pump(target, kInvalidGuiSendServiceCallIdentity, 10ULL, &sat),
              GuiSendServicePumpResult::DispatchContextFull);
    EXPECT_EQ(sat.wake.wake_all, 1u);

    GuiSendServicePumpOutput expired_comp{};
    ASSERT_TRUE(service.Pump(callers[0], short_out.call, 10ULL, &expired_comp) == GuiSendServicePumpResult::Pumped);
    EXPECT_EQ(expired_comp.kind, GuiSendServicePumpKind::Completion);
    EXPECT_EQ(expired_comp.completion.reason, GuiSendServiceCompletionReason::DeadlineExpired);

    GuiSendServiceCallSnapshot long_snap{};
    ASSERT_TRUE(service.InspectCall(long_out.call, &long_snap));
    EXPECT_EQ(long_snap.state, GuiSendServiceCallState::Queued);

    // Cleanly unwind dispatch frames.
    for (u32 i = kGuiSendServiceDispatchFrameCapacity; i > 0; --i)
    {
        (void)service.CommitReply(target, tokens[i - 1u], 11ULL, 0ULL, &wake);
    }
    EXPECT_EQ(service.ActiveDispatchFrameCount(), 0u);
    return 0;
}

} // namespace

int main()
{
    if (TestDbgCoreSafeReadAndWatchHardening() != 0)
        return 1;
    if (TestDbgUiRbacMouseAndRender() != 0)
        return 1;
    if (TestDesktopIconsAdminGateAndAuroraLight() != 0)
        return 1;
    if (TestDndZOrderOcclusionDeferredDrainAndBadge() != 0)
        return 1;
    if (TestStartMenuAppsManifestAndAppendHardening() != 0)
        return 1;
    if (TestGuiMessageQueuePerProcessQuota() != 0)
        return 1;
    if (TestGuiSendServiceExpiresOverdueUnderFrameSaturation() != 0)
        return 1;
    return duetos_host_test::finish_main(__FILE__);
}
