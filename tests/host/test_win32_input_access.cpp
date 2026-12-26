// Who may read the shared key state and use the clipboard (window_syscall.cpp).
//
// The real DoWinGetKeyState / DoWinClipSetText / DoWinClipGetText bodies run
// against a controlled desktop. Without kCapInput only the process that owns
// the foreground window is served; a background process, the login gate and
// the secure screen always read "no key down". The generated capability table
// must not refuse the call first, or a launched program never gets here.

#include "host_test_helper.h"

#include "drivers/video/overlay_order.h"
#include "subsystems/win32/foreground_policy.h"
#include "util/types.h"
#if __has_include("drivers/video/clipboard_utf8.h")
#include "drivers/video/clipboard_utf8.h"
#endif

#include <cstdlib>
#include <cstring>
#include <string>
#include <unordered_map>

using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
// The controlled desktop.
struct Desktop
{
    u64 active_owner = 0; // pid owning the active window; 0 = none
    bool login = false;
    bool secure_screen = false;
    duetos::drivers::video::OverlaySurface keys = duetos::drivers::video::OverlaySurface::Desktop;
    bool key_down = false;
    bool lock_held = false;
    u64 owner_at_lock = 0; // != 0: focus moves to this pid while the caller waits for the lock
    bool login_after_key_sample = false;
    std::string clipboard;
    u32 clipboard_writes = 0;
    u32 unlocked_reads = 0;
} g_desk;

int g_denials = 0;

// The kernel heap: staging buffers must go back without the text in them.
std::unordered_map<void*, u64> g_heap;
int g_allocs = 0;
int g_dirty_frees = 0;
} // namespace

namespace duetos::arch
{
struct TrapFrame
{
    u64 rax, rdi, rsi;
};
} // namespace duetos::arch

namespace duetos::core
{
enum Cap : u32
{
    kCapInput = 7
};
struct Process
{
    u64 pid;
    bool input_cap;
};
static Process g_proc{};
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessHasCap(const Process* p, Cap)
{
    return p->input_cap;
}
u64 RecordSandboxDenial(Cap)
{
    ++g_denials;
    return 0;
}
bool LoginIsActive()
{
    return g_desk.login;
}
} // namespace duetos::core

namespace duetos::security
{
bool SecureAttentionScreenActive()
{
    return g_desk.secure_screen;
}
} // namespace duetos::security

namespace duetos::mm
{
bool CopyToUser(void* dst, const void* src, u64 n)
{
    std::memcpy(dst, src, n);
    return true;
}
void* KMalloc(u64 n)
{
    ++g_allocs;
    void* p = std::calloc(1, n);
    g_heap[p] = n;
    return p;
}
void KFree(void* p)
{
    const char* bytes = static_cast<const char*>(p);
    for (u64 i = 0; i < g_heap[p]; ++i)
    {
        if (bytes[i] != 0)
        {
            ++g_dirty_frees;
            break;
        }
    }
    g_heap.erase(p);
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::drivers::video
{
using WindowHandle = u32;
constexpr WindowHandle kWindowInvalid = 0xFFFFFFFFu;
constexpr u32 kWindowClipboardMax = 1024;

void CompositorLock()
{
    g_desk.lock_held = true;
    if (g_desk.owner_at_lock != 0)
        g_desk.active_owner = g_desk.owner_at_lock;
}
void CompositorUnlock()
{
    g_desk.lock_held = false;
}
WindowHandle WindowActive()
{
    if (!g_desk.lock_held)
        ++g_desk.unlocked_reads;
    return g_desk.active_owner != 0 ? 3u : kWindowInvalid;
}
bool WindowOwnedByProcess(WindowHandle h, u64 pid)
{
    return h == 3u && pid != 0 && pid == g_desk.active_owner;
}
bool WindowKeyIsDown(u16)
{
    if (g_desk.login_after_key_sample)
        g_desk.login = true;
    return g_desk.key_down;
}
bool WindowKeyIsOverlays(u16)
{
    return false; // test_dp_sec_win32_cfg_input has the overlay's keys
}
OverlaySurface OverlayKeyboardOwner()
{
    return g_desk.keys;
}
void WindowClipboardSetTextUntrusted(const char* text)
{
    // widget.cpp keeps printable ASCII only and drops the UTF-8 copy.
    g_desk.clipboard.clear();
    for (; *text != '\0'; ++text)
        g_desk.clipboard += (*text >= 0x20 && *text < 0x7F) ? *text : '?';
#if __has_include("drivers/video/clipboard_utf8.h")
    g_clipboard_utf8.Wipe();
#endif
    ++g_desk.clipboard_writes;
}
u32 WindowClipboardGetText(char* dst, u32 cap)
{
    const u32 n = static_cast<u32>(g_desk.clipboard.size() < cap ? g_desk.clipboard.size() : cap - 1);
    std::memcpy(dst, g_desk.clipboard.data(), n);
    dst[n] = '\0';
    return n;
}
u32 WindowClipboardLength()
{
    return static_cast<u32>(g_desk.clipboard.size());
}
} // namespace duetos::drivers::video

namespace duetos::subsystems::win32
{
namespace
{
bool CopyUserString(char* dst, u64 cap, u64 user)
{
    // Like mm::CopyUserCString: what fits is copied before the call fails.
    const char* s = reinterpret_cast<const char*>(user);
    if (s == nullptr || std::strlen(s) >= cap)
    {
        if (s != nullptr)
            std::memcpy(dst, s, cap - 1);
        dst[cap - 1] = '\0';
        return false;
    }
    std::strcpy(dst, s);
    return true;
}
#include "win32_input_access_caller_may.inc"
} // namespace
#include "win32_input_access_clip_get.inc"
#include "win32_input_access_clip_set.inc"
#include "win32_input_access_keystate.inc"
} // namespace duetos::subsystems::win32

namespace
{
namespace w32 = duetos::subsystems::win32;
constexpr u64 kApp = 40;
constexpr u64 kOther = 41;

u64 Key(u64 pid, bool cap)
{
    duetos::core::g_proc = {pid, cap};
    duetos::arch::TrapFrame f{0xAAu, 'A', 0};
    w32::DoWinGetKeyState(&f);
    return f.rax;
}
u64 ClipSet(u64 pid, bool cap, const char* text)
{
    duetos::core::g_proc = {pid, cap};
    duetos::arch::TrapFrame f{0xAAu, reinterpret_cast<u64>(text), 0};
    w32::DoWinClipSetText(&f);
    return f.rax;
}
u64 ClipGet(u64 pid, bool cap, char* dst, u64 n)
{
    duetos::core::g_proc = {pid, cap};
    duetos::arch::TrapFrame f{0xAAu, reinterpret_cast<u64>(dst), n};
    w32::DoWinClipGetText(&f);
    return f.rax;
}

void TestKeyState()
{
    g_desk = {};
    g_desk.key_down = true;
    g_desk.active_owner = kApp;
    EXPECT_EQ(Key(kApp, false), 0x8000u);  // foreground owner
    EXPECT_EQ(Key(kOther, false), 0u);     // background process
    EXPECT_EQ(Key(kOther, true), 0x8000u); // kCapInput holder, as before
    g_desk.active_owner = 0;
    EXPECT_EQ(Key(kApp, false), 0u); // no foreground window at all
    g_desk.active_owner = kApp;

    // Whatever of the shell's or the kernel's has the keyboard, it is not the
    // active window's: flyouts, text mode and the image guard's prompt too.
    using duetos::drivers::video::OverlaySurface;
    for (u32 s = 1; s < duetos::drivers::video::kOverlaySurfaceCount; ++s)
    {
        g_desk.keys = static_cast<OverlaySurface>(s);
        EXPECT_EQ(Key(kApp, false), 0u);
        EXPECT_EQ(Key(kApp, true), 0x8000u); // a kCapInput holder, as before
    }
    g_desk.keys = OverlaySurface::Desktop;

    for (bool cap : {false, true})
    {
        g_desk.login = true;
        EXPECT_EQ(Key(kApp, cap), 0u);
        g_desk.login = false;
        g_desk.secure_screen = true;
        EXPECT_EQ(Key(kApp, cap), 0u);
        g_desk.secure_screen = false;
        // The login gate comes up between the gate check and the key read:
        // a key sampled then must not be reported.
        g_desk.login_after_key_sample = true;
        EXPECT_EQ(Key(kApp, cap), 0u);
        g_desk.login_after_key_sample = false;
        g_desk.login = false;
    }

    // Focus moves away while the caller waits for the compositor lock.
    g_desk.owner_at_lock = kOther;
    EXPECT_EQ(Key(kApp, false), 0u);
    EXPECT_FALSE(g_desk.lock_held);
    EXPECT_EQ(g_desk.unlocked_reads, 0u);
}

void TestClipboard()
{
    g_desk = {};
    g_denials = 0;
    g_dirty_frees = 0;
    g_desk.active_owner = kApp;
    char buf[64];

    EXPECT_EQ(ClipSet(kApp, false, "hello"), 1u);
    EXPECT_EQ(g_desk.clipboard, std::string("hello"));
    EXPECT_EQ(ClipGet(kApp, false, buf, sizeof(buf)), 5u);
    EXPECT_STREQ(buf, "hello");

    // Background: neither read nor write, and the caller's buffer is untouched.
    std::strcpy(buf, "keep");
    EXPECT_EQ(ClipGet(kOther, false, buf, sizeof(buf)), 0u);
    EXPECT_STREQ(buf, "keep");
    EXPECT_EQ(ClipSet(kOther, false, "evil"), 0u);
    EXPECT_EQ(g_desk.clipboard, std::string("hello"));
    // Not being in front is ordinary, not a sandbox breach to be killed for.
    EXPECT_EQ(g_denials, 0);

    g_desk.login = true;
    EXPECT_EQ(ClipGet(kApp, false, buf, sizeof(buf)), 0u);
    EXPECT_EQ(ClipSet(kApp, false, "x"), 0u);
    g_desk.login = false;

    // Focus lost while waiting for the lock.
    g_desk.owner_at_lock = kOther;
    EXPECT_EQ(ClipGet(kApp, false, buf, sizeof(buf)), 0u);
    EXPECT_EQ(ClipSet(kApp, false, "late"), 0u);
    g_desk.owner_at_lock = 0;
    g_desk.active_owner = kApp;
    EXPECT_EQ(g_desk.clipboard, std::string("hello"));

    // Text beyond ASCII and beyond 1 KiB survives a round trip between programs.
    std::string big = "caf\xC3\xA9 \xE2\x82\xAC\n";
    for (int i = 0; i < 4000; ++i)
        big += static_cast<char>('a' + i % 26);
    EXPECT_EQ(ClipSet(kApp, false, big.c_str()), 1u);
    EXPECT_EQ(g_desk.clipboard.substr(0, 7), std::string("caf? ??"));
    std::string back(big.size() + 1, '\0');
    g_allocs = 0;
    EXPECT_EQ(ClipGet(kApp, false, nullptr, 0), big.size()); // length query
    EXPECT_EQ(ClipGet(kOther, false, nullptr, 0), 0u);
    // Programs ask on every idle pass (IsClipboardFormatAvailable).
    EXPECT_EQ(g_allocs, 0);
    EXPECT_EQ(ClipGet(kApp, false, back.data(), back.size()), big.size());
    back.resize(big.size());
    EXPECT_TRUE(back == big);

    // A short buffer is cut on a character boundary: "caf" + 2-byte e-acute.
    EXPECT_EQ(ClipGet(kApp, false, buf, 5), 3u);
    EXPECT_STREQ(buf, "caf");

    // A kernel app copies: its ASCII text wins over the older UTF-8 payload.
    duetos::drivers::video::WindowClipboardSetTextUntrusted("notes");
    EXPECT_EQ(ClipGet(kApp, false, buf, sizeof(buf)), 5u);
    EXPECT_STREQ(buf, "notes");
    EXPECT_EQ(ClipGet(kApp, false, nullptr, 0), 5u);

    // Text too long for the clipboard is refused and leaves it alone.
    const std::string huge(200000, 'z');
    EXPECT_EQ(ClipSet(kApp, false, huge.c_str()), 0u);
    EXPECT_EQ(g_desk.clipboard, std::string("notes"));

    // NULL clears.
    EXPECT_EQ(ClipSet(kApp, false, nullptr), 1u);
    EXPECT_EQ(ClipGet(kApp, false, buf, sizeof(buf)), 0u);

    // No text, refused text included, is left in freed kernel memory.
    EXPECT_EQ(g_dirty_frees, 0);
}

void TestCapabilityTableLetsTheHandlerDecide()
{
    enum : u32
    {
#define X(name, num) name = (num),
#include "syscall/syscall_names.def"
#undef X
    };
    int rows = 0;
    int gated = 0;
    const auto visit = [&](u32 nr)
    {
        ++rows;
        if (nr == SYS_WIN_GET_KEYSTATE || nr == SYS_WIN_CLIP_SET_TEXT || nr == SYS_WIN_CLIP_GET_TEXT)
            ++gated;
    };
#define X(name, mask) visit(name);
#include "syscall/cap_table.def"
#undef X
    EXPECT_TRUE(rows > 20);
    EXPECT_EQ(gated, 0);
}
} // namespace

int main()
{
    TestKeyState();
    TestClipboard();
    TestCapabilityTableLetsTheHandlerDecide();
    return ::duetos_host_test::finish_main("test_win32_input_access");
}
