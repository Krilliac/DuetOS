/*
 * DP-09: after a user switch no app still holds the previous user's file.
 *
 * The scrub table (security/login.cpp), the reset hooks and the staged loads
 * of HexView, ImageView and Notes are the kernel's own code. The other apps'
 * hooks have their own tests and are empty here.
 *
 * Also counted as a leftover: a buffer handed back to the heap with the
 * file's bytes still in it.
 */

#include "host_test_helper.h"

#include "apps/files.h"
#include "apps/files_path.h"
#include "apps/hexview.h"
#include "apps/imageview.h"
#include "apps/notes_internal.h"
#include "arch/x86_64/serial.h"
#include "drivers/video/dialog.h"
#include "drivers/video/dnd.h"
#include "drivers/video/notify.h"
#include "drivers/video/widget.h"
#include "fs/fat32.h"
#include "fs/ramfs.h"
#include "mm/kheap.h"
#include "security/auth.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <string>

using namespace duetos;

namespace mock
{
constexpr char kMarker[] = "TOPSECRET-A7";
u64 g_generation = 5;
bool g_switch_during_io = false; // the session is replaced while the disk is read
bool g_read_fails = false;       // the disk fails after part of the file arrived
u32 g_lock_depth = 0;
u32 g_dirty_frees = 0;
std::map<void*, std::size_t> g_heap;
drivers::video::DndDropFn g_image_drop = nullptr;
bool g_visible[8] = {};
u32 g_notes_opened = 0;

u32 Count(const void* p, std::size_t n)
{
    const std::string s(static_cast<const char*>(p), n);
    u32 hits = 0;
    for (std::size_t at = s.find(kMarker); at != std::string::npos; at = s.find(kMarker, at + 1))
        ++hits;
    return hits;
}
void DiskRead()
{
    if (g_switch_during_io)
        ++g_generation;
}
} // namespace mock

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    void* p = std::calloc(1, bytes);
    mock::g_heap[p] = bytes;
    return p;
}
void KFree(void* p)
{
    if (p == nullptr)
        return;
    if (mock::Count(p, mock::g_heap[p]) != 0)
        ++mock::g_dirty_frees;
    mock::g_heap.erase(p);
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
AuthSessionSnapshot AuthCurrentSession()
{
    return AuthSessionSnapshot{true, AuthRole::User, AuthChannel::Local, mock::g_generation};
}
} // namespace duetos::core

namespace duetos::drivers::video
{
void CompositorLock()
{
    ++mock::g_lock_depth;
}
void CompositorUnlock()
{
    --mock::g_lock_depth;
}
void WindowInvalidate(WindowHandle) {}
void WindowRaise(WindowHandle) {}
void WindowSetVisible(WindowHandle h, bool visible)
{
    mock::g_visible[h] = visible;
}
void WindowSetContentDraw(WindowHandle, WindowContentFn, void*) {}
void WindowSetWheelHandler(WindowHandle, WindowWheelFn) {}
void DndRegisterDropTarget(WindowHandle, DndDropFn cb, u32)
{
    mock::g_image_drop = cb;
}
void NotifyShow(const char*) {}
void NotifyShowKind(const char*, NotifyKind) {}
} // namespace duetos::drivers::video

namespace duetos::fs::fat32
{
Volume g_volume{};
const Volume* Fat32Volume(u32)
{
    return &g_volume;
}
bool Fat32LookupPath(const Volume*, const char*, DirEntry* out)
{
    *out = DirEntry{};
    out->size_bytes = 64;
    return true;
}
u32 Fat32ListDirByCluster(const Volume*, u32, DirEntry* out, u32)
{
    out[0] = DirEntry{};
    std::strcpy(out[0].name, "ROOT.TXT");
    return 1;
}
i64 Fat32ReadAt(const Volume*, const DirEntry*, u64, void*, u64)
{
    return 0; // no magic: the name decides the format
}
i64 Fat32ReadFile(const Volume*, const DirEntry*, void* buf, u64 max)
{
    std::memset(buf, '.', max);
    std::memcpy(buf, mock::kMarker, sizeof(mock::kMarker) - 1);
    mock::DiskRead();
    return mock::g_read_fails ? -1 : static_cast<i64>(max);
}
} // namespace duetos::fs::fat32

// The hooks of apps whose scrubbing is tested elsewhere.
namespace duetos::apps
{
namespace notes
{
void NotesResetForLogout() {}
} // namespace notes
namespace calendar
{
void CalendarResetForLogout() {}
} // namespace calendar
namespace browser
{
void BrowserResetForLogout() {}
} // namespace browser
namespace terminal
{
void TerminalResetForLogout() {}
} // namespace terminal
namespace calculator
{
void CalculatorResetForLogout() {}
} // namespace calculator
namespace notify_center
{
void NotifyCenterResetForLogout() {}
} // namespace notify_center
} // namespace duetos::apps
namespace duetos::drivers::video
{
void WindowClipboardClear() {}
void DuetStartMenuResetForLogout() {}
void QuickLauncherResetForLogout() {}
void AeroStartMenuResetForLogout() {}
void DialogCancelForSessionChange() {}
void ConsoleResetForLogout() {}
} // namespace duetos::drivers::video

namespace duetos::apps::hexview
{
namespace
{
using duetos::drivers::video::kWindowInvalid;
using duetos::drivers::video::WindowHandle;
#include "als_hex_state.inc"
#include "als_hex_status_set.inc"
#include "als_hex_status_append.inc"
#include "als_hex_status_dec.inc"
#include "als_hex_wipe_free.inc"
#include "als_hex_free.inc"
#include "als_hex_rescan.inc"
#include "als_hex_load.inc"
[[maybe_unused]] constexpr auto kRescan = &RescanRoot; // unused where LoadCurrent does not list
#include "als_hex_open.inc"
} // namespace
#include "als_hex_reset.inc"
} // namespace duetos::apps::hexview

namespace duetos::apps::imageview
{
namespace
{
using duetos::drivers::video::kWindowInvalid;
using duetos::drivers::video::WindowHandle;
using duetos::drivers::video::WindowSetContentDraw;
#include "als_img_caps.inc"
#include "als_img_state.inc"
void BindImageviewOnce() {}
void DrawFn(u32, u32, u32, u32, void*) {}
u32 StageRootImages(char out[kMaxFiles][kNameCap])
{
    std::strcpy(out[0], mock::kMarker);
    mock::DiskRead();
    return 1;
}
bool ResolveDropPath(const char* text, char* out, u32 cap)
{
    std::snprintf(out, cap, "/SUB/%s", text);
    return true;
}
void ZoomReset() {}
#include "als_img_commit_root.inc"
#include "als_img_select.inc"
#include "als_img_open_drop.inc"
#include "als_img_free.inc"
#include "als_img_rescan.inc"
// The decoders proper: only which file is picked matters here.
#include "als_img_format.inc"
ImageFormat ClassifyByName(const char*)
{
    return ImageFormat::Bmp;
}
void StatusSet(const char*) {}
void StatusAppendStr(const char*) {}
bool DecodeBmp(const fs::fat32::Volume*, const fs::fat32::DirEntry*, const char*, u32, u32)
{
    return true;
}
constexpr auto DecodeTga = DecodeBmp;
constexpr auto DecodePng = DecodeBmp;
constexpr auto DecodeJpeg = DecodeBmp;
#include "als_img_decode.inc"
} // namespace
void ImageViewOnWheel(duetos::i32, duetos::u8) {}
#include "als_img_init.inc"
#include "als_img_close.inc"
#include "als_img_reset.inc"
} // namespace duetos::apps::imageview

namespace duetos::apps::files
{
namespace
{
constexpr u32 kFat32PathCap = 256;
enum class Mode : u8
{
    Ramfs,
};
struct FilesState
{
    QuickLookState quick_look;
};
FilesState g_state = {};
#include "als_files_clip.inc"
#include "als_files_ql_key.inc"
void ClearPending() {} // test_w3s_e3_desktop_authz.cpp covers it
} // namespace
#include "als_files_reset.inc"
} // namespace duetos::apps::files

namespace duetos::apps::notes
{
namespace detail
{
DocState g_doc{};
bool StageLoadFromPath(const char*, char* out, u32, u32* len, bool*, u64*, u64*)
{
    std::strcpy(out, mock::kMarker);
    *len = sizeof(mock::kMarker) - 1;
    mock::DiskRead();
    return true;
}
ReplaceResult ReplaceOrAsk(const char*, u32, const DocState&, const char*)
{
    ++mock::g_notes_opened;
    return ReplaceResult{};
}
void AnnounceLoad(bool, bool, const DocState&, const char*) {}
} // namespace detail
#include "als_notes_drop.inc"
} // namespace duetos::apps::notes

namespace duetos::core
{
namespace
{
#include "als_scrub_table.inc"
#include "als_scrub_run.inc"
} // namespace
} // namespace duetos::core

namespace
{

namespace hex = apps::hexview;
namespace img = apps::imageview;
namespace files = apps::files;

void Fill(char* dst, std::size_t cap)
{
    std::snprintf(dst, cap, "%s", mock::kMarker);
}

u32 HexLeft()
{
    return mock::Count(&hex::g_state, sizeof(hex::g_state)) +
           (hex::g_state.bytes != nullptr ? mock::Count(hex::g_state.bytes, hex::g_state.bytes_len) : 0);
}
u32 ImageLeft()
{
    return mock::Count(&img::g_state, sizeof(img::g_state)) +
           (img::g_state.pixels != nullptr ? mock::Count(img::g_state.pixels, mock::g_heap[img::g_state.pixels]) : 0);
}
u32 FilesLeft()
{
    return mock::Count(&files::g_state, sizeof(files::g_state)) +
           mock::Count(&files::g_ql_cache, sizeof(files::g_ql_cache)) +
           mock::Count(&files::g_clip, sizeof(files::g_clip));
}

void OpenInHexView()
{
    hex::OnOpenDialogResult(drivers::video::DialogResult::Ok, mock::kMarker, nullptr);
}

drivers::video::DndPayload Payload(const char* text)
{
    drivers::video::DndPayload p{};
    p.kind = drivers::video::DndKind::FileEntry;
    std::snprintf(p.text, sizeof(p.text), "%s", text);
    return p;
}

void TestNothingIsLeft()
{
    mock::g_switch_during_io = false;
    hex::g_state.handle = 1;
    img::ImageViewInit(2);
    mock::g_visible[1] = mock::g_visible[2] = true;

    OpenInHexView();
    Fill(hex::g_state.names[3], sizeof(hex::g_state.names[3]));
    EXPECT_TRUE(mock::g_image_drop != nullptr && mock::g_image_drop(Payload("X.BMP"), 0, 0));
    img::g_state.pixels = static_cast<u32*>(mm::KMalloc(4096));
    img::g_state.alloc_w = img::g_state.alloc_h = 32;
    img::g_state.disp_w = 32;
    img::g_state.disp_h = 2; // smaller than the allocation: all of it counts
    std::memcpy(reinterpret_cast<char*>(img::g_state.pixels) + 4000, mock::kMarker, sizeof(mock::kMarker));
    Fill(img::g_state.status, sizeof(img::g_state.status));
    files::g_state.quick_look.Open();
    files::g_state.quick_look.Populate(mock::kMarker, mock::kMarker, "Disk", false, 12,
                                       reinterpret_cast<const u8*>(mock::kMarker), sizeof(mock::kMarker) - 1);
    Fill(files::g_ql_cache.crumb, sizeof(files::g_ql_cache.crumb));
    Fill(files::g_clip.path, sizeof(files::g_clip.path));

    // The setup must have landed, or the zeros below say nothing.
    EXPECT_TRUE(HexLeft() >= 2 && ImageLeft() >= 2 && FilesLeft() >= 4);
    mock::g_dirty_frees = 0;

    drivers::video::CompositorLock(); // the hooks run under it (login.cpp)
    core::ScrubDesktopAppState();
    drivers::video::CompositorUnlock();

    EXPECT_EQ(HexLeft(), 0u);
    EXPECT_EQ(ImageLeft(), 0u);
    EXPECT_EQ(FilesLeft(), 0u);
    EXPECT_EQ(mock::g_dirty_frees, 0u);
    EXPECT_FALSE(mock::g_visible[1]);
    EXPECT_FALSE(mock::g_visible[2]);
    EXPECT_FALSE(files::g_state.quick_look.open);
}

void TestAFailedReadLeavesNothing()
{
    mock::g_read_fails = true;
    mock::g_dirty_frees = 0;
    std::strcpy(hex::g_state.names[0], "A.TXT");
    hex::g_state.count = 1;
    EXPECT_FALSE(hex::LoadCurrent()); // the load the painter runs
    OpenInHexView();                  // the one behind the Open dialog
    EXPECT_EQ(mock::g_dirty_frees, 0u);
    mock::g_read_fails = false;
    core::ScrubDesktopAppState();
}

// Signing in runs the scrub too: the viewers must list the disk again by
// themselves when the new user opens them.
void TestTheNextUserGetsAFreshList()
{
    core::ScrubDesktopAppState();
    EXPECT_EQ(hex::g_state.count, 0u);
    EXPECT_EQ(img::g_state.count, 0u);
    EXPECT_TRUE(hex::g_state.needs_load); // what the next paint acts on
    EXPECT_TRUE(img::g_state.needs_decode);
    EXPECT_TRUE(hex::LoadCurrent());
    EXPECT_TRUE(std::strcmp(hex::g_state.names[0], "ROOT.TXT") == 0);
    EXPECT_TRUE(img::DecodeCurrent(64, 64));
    EXPECT_EQ(img::g_state.count, 1u);
    core::ScrubDesktopAppState();
}

void TestLoadAcrossASwitchIsDropped()
{
    // Same calls, no switch: they do commit.
    mock::g_switch_during_io = false;
    OpenInHexView();
    EXPECT_TRUE(hex::g_state.bytes != nullptr);
    hex::FreeBytes();
    hex::StatusSet("");
    mock::g_notes_opened = 0;
    EXPECT_TRUE(apps::notes::NotesOnDrop(Payload("A.TXT"), 0, 0));
    EXPECT_EQ(mock::g_notes_opened, 1u);

    mock::g_switch_during_io = true;
    std::memset(img::g_state.names, 0, sizeof(img::g_state.names));
    img::g_state.drop_path[0] = '\0';
    img::g_state.count = 0;
    mock::g_dirty_frees = 0;
    mock::g_notes_opened = 0;
    OpenInHexView();
    EXPECT_EQ(HexLeft(), 0u);
    EXPECT_TRUE(hex::g_state.bytes == nullptr);
    EXPECT_EQ(mock::g_dirty_frees, 0u);
    EXPECT_FALSE(mock::g_image_drop(Payload("X.BMP"), 0, 0));
    EXPECT_EQ(ImageLeft(), 0u);
    EXPECT_FALSE(apps::notes::NotesOnDrop(Payload("A.TXT"), 0, 0));
    EXPECT_EQ(mock::g_notes_opened, 0u);
    EXPECT_EQ(mock::g_lock_depth, 0u);
}

} // namespace

int main()
{
    TestNothingIsLeft();
    TestAFailedReadLeavesNothing();
    TestTheNextUserGetsAFreshList();
    TestLoadAcrossASwitchIsDropped();
    return ::duetos_host_test::finish_main("test_app_logout_scrub");
}
