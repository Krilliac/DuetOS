// Deep Pass FIX-dp-apps-logout regression suite (behavioral + contract):
//   dual:s02:4+2 / db:s02:02: CancelPendingDownloadLocked scrubs g_pending_dl_body + calls DialogDismiss()
//   db:s02:00: deferred logout teardown in BrowserTick / BrowserMouseInput click+mouseup / ActivateTab
//   db:s03:00, db:s04:00: boot self-tests skip pre-existing fixture paths + NotesPersistSelfTest DeleteAtPathIf
//   db:s03:01: real NotesReplaceAll preserves 100% of untouched tail when expansion hits kBufCap
//   db:s03:02: real TrashSelectedFat32 / PermDeleteSelectedTrash fail closed on slot_pos==0 and bad pending_idx
//   db:s03:03: Settings Date & Time retains NtpQueryReceipt across poll/timeout
//   db:s03:04, db:s04:01: real user_scope.cpp FatWriteAtomic rollback, lone .TMP, >64 KiB fallback, RecoverFatBackup
//   db:s03:05, db:s04:02: UserScopedPath SHA-256 + foreign .BAK recovered before CheckExistingDocOwner
//   db:s04:03: TrashPermDeleteIf / TrashEmpty identity-checked deletes
//   gm:s02:03: AssistantWorker clears assistant_in_flight only when epoch current
//   gm:s03:00: ImageView ConsumeBytes rejects re-parsed width/height mismatch
//   gm:s03:01: Files regular-file TrashJobKind::Move screens canary/persistence
//   gm:s04:00: TaskMan kill-confirm dialog and DrawAbiPeers use FmtU64Plain

#include "apps/user_scope.h"
#include "arch/x86_64/serial.h"
#include "crypto/wipe.h"
#include "fs/fat32.h"
#include "host_test_helper.h"
#include "security/auth.h"
#include "security/login.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace
{

std::string UpperPath(const char* path)
{
    std::string out;
    if (path == nullptr)
        return out;
    while (*path == '/')
        ++path;
    for (; *path != '\0'; ++path)
    {
        char c = *path;
        if (c >= 'a' && c <= 'z')
            c = static_cast<char>(c - ('a' - 'A'));
        out.push_back(c);
    }
    return out;
}

struct FakeFatFile
{
    std::vector<duetos::u8> bytes;
    duetos::u64 slot_pos = 0;
    duetos::u64 slot_gen = 0;
    duetos::u8 attrs = 0;
};

duetos::fs::fat32::Volume g_fake_vol{};
bool g_mount_vol = true;
duetos::u64 g_next_slot = 10;
duetos::u64 g_next_gen = 1;
std::map<std::string, FakeFatFile> g_fat_files;
int g_fail_rename_count = 0;
int g_fail_rename_after = -1; // >=0: fail the N-th rename call (0-based)
int g_rename_calls = 0;
int g_replace_calls = 0;
int g_delete_if_calls = 0;
bool g_last_replace_had_dst = false;
duetos::u64 g_last_replace_len = 0;

void ResetFakeFat()
{
    g_mount_vol = true;
    g_next_slot = 10;
    g_next_gen = 1;
    g_fat_files.clear();
    g_fail_rename_count = 0;
    g_fail_rename_after = -1;
    g_rename_calls = 0;
    g_replace_calls = 0;
    g_delete_if_calls = 0;
    g_last_replace_had_dst = false;
    g_last_replace_len = 0;
}

void SeedFatFile(const char* path, const void* data, std::size_t len)
{
    FakeFatFile f{};
    const auto* p = static_cast<const duetos::u8*>(data);
    f.bytes.assign(p, p + len);
    f.slot_pos = g_next_slot++;
    f.slot_gen = g_next_gen++;
    g_fat_files[UpperPath(path)] = std::move(f);
}

duetos::fs::fat32::DirEntry ToDirEntry(const FakeFatFile& f)
{
    duetos::fs::fat32::DirEntry e{};
    e.size_bytes = static_cast<duetos::u32>(f.bytes.size());
    e.attributes = f.attrs;
    e.slot_pos = f.slot_pos;
    e.slot_gen = f.slot_gen;
    return e;
}

std::string ReadFatStr(const char* path)
{
    const auto it = g_fat_files.find(UpperPath(path));
    if (it == g_fat_files.end())
        return {};
    return std::string(reinterpret_cast<const char*>(it->second.bytes.data()), it->second.bytes.size());
}

} // namespace

namespace duetos::core
{
[[noreturn]] void Panic(const char* msg, const char* detail)
{
    std::fprintf(stderr, "PANIC: %s (%s)\n", msg ? msg : "", detail ? detail : "");
    std::abort();
}

AuthSessionSnapshot AuthCurrentSessionUser(char* out_user, u32 out_cap)
{
    if (out_user != nullptr && out_cap > 0)
        out_user[0] = '\0';
    return AuthSessionSnapshot{};
}

bool LoginDesktopBoundGeneration(u64* out_generation)
{
    if (out_generation != nullptr)
        *out_generation = 0;
    return false;
}

int g_follow_session_calls = 0;
bool g_follow_session_result = false;

bool LoginDesktopFollowSession()
{
    ++g_follow_session_calls;
    return g_follow_session_result;
}
} // namespace duetos::core

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 index)
{
    return (g_mount_vol && index == 0) ? &g_fake_vol : nullptr;
}

bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    const auto it = g_fat_files.find(UpperPath(path));
    if (it == g_fat_files.end())
        return false;
    if (out != nullptr)
        *out = ToDirEntry(it->second);
    return true;
}

i64 Fat32ReadAt(const Volume*, const DirEntry* e, u64 offset, void* out, u64 len)
{
    if (e == nullptr || out == nullptr)
        return -1;
    for (const auto& kv : g_fat_files)
    {
        if (kv.second.slot_pos == e->slot_pos && kv.second.slot_gen == e->slot_gen)
        {
            if (offset >= kv.second.bytes.size())
                return 0;
            const u64 avail = kv.second.bytes.size() - offset;
            const u64 take = (len < avail) ? len : avail;
            std::memcpy(out, kv.second.bytes.data() + offset, take);
            return static_cast<i64>(take);
        }
    }
    return -1;
}

i64 Fat32CreateAtPath(const Volume*, const char* path, const void* buf, u64 len)
{
    const std::string key = UpperPath(path);
    if (g_fat_files.count(key) != 0)
        return -1;
    SeedFatFile(path, buf, static_cast<std::size_t>(len));
    return static_cast<i64>(len);
}

bool Fat32RenameAtPath(const Volume*, const char* src_path, const char* dst_path)
{
    const int call_idx = g_rename_calls++;
    if (g_fail_rename_after >= 0 && call_idx == g_fail_rename_after)
        return false;
    if (g_fail_rename_count > 0)
    {
        --g_fail_rename_count;
        return false;
    }
    const std::string skey = UpperPath(src_path);
    const std::string dkey = UpperPath(dst_path);
    const auto sit = g_fat_files.find(skey);
    if (sit == g_fat_files.end() || g_fat_files.count(dkey) != 0)
        return false;
    if (sit->second.bytes.size() > 65536u)
        return false; // mirrors FAT32 kRenameMax bounce cap
    FakeFatFile moved = std::move(sit->second);
    moved.slot_pos = g_next_slot++;
    moved.slot_gen = g_next_gen++;
    g_fat_files.erase(sit);
    g_fat_files[dkey] = std::move(moved);
    return true;
}

Fat32GuardedStatus Fat32DeleteAtPathIf(const Volume* v, const char* path, Fat32MutationAllowFn allow, void* ctx)
{
    ++g_delete_if_calls;
    const std::string key = UpperPath(path);
    const auto it = g_fat_files.find(key);
    if (it == g_fat_files.end())
        return Fat32GuardedStatus::Failed;
    const DirEntry e = ToDirEntry(it->second);
    if (allow != nullptr && !allow(v, e, ctx))
        return Fat32GuardedStatus::Vetoed;
    g_fat_files.erase(it);
    return Fat32GuardedStatus::Ok;
}

Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume*, const char* final_path, const char* staging_path,
                                                   const void* buf, u64 len)
{
    ++g_replace_calls;
    const std::string fkey = UpperPath(final_path);
    const std::string skey = UpperPath(staging_path);
    g_last_replace_had_dst = (g_fat_files.count(fkey) != 0);
    g_last_replace_len = len;
    g_fat_files.erase(skey);
    g_fat_files.erase(fkey);
    SeedFatFile(final_path, buf, static_cast<std::size_t>(len));
    return Fat32ReplaceStatus::Committed;
}

bool Fat32MkdirAtPath(const Volume*, const char* path)
{
    const std::string key = UpperPath(path);
    if (g_fat_files.count(key) != 0)
        return false;
    FakeFatFile d{};
    d.attrs = 0x10;
    d.slot_pos = g_next_slot++;
    d.slot_gen = g_next_gen++;
    g_fat_files[key] = std::move(d);
    return true;
}
} // namespace duetos::fs::fat32

// ---- Real NotesReplaceAll harness (db:s03:01) ----
namespace duetos::apps::notes
{
namespace detail
{
inline constexpr u32 kBufCap = 4096;
inline constexpr i32 kNoSelection = -1;
char g_buf[kBufCap] = {};
u32 g_len = 0;
u32 g_cursor = 0;
i32 g_sel_anchor = kNoSelection;
bool g_dirty = false;
} // namespace detail

#include "dp_apps_notes_replace_all.inc"
} // namespace duetos::apps::notes

// ---- Real drivers::video stubs for files + browser ----
namespace duetos::drivers::video
{
enum class NotifyKind : duetos::u8
{
    Info = 0,
    Warning = 1,
    Error = 2,
};

int g_dialog_dismiss_calls = 0;
int g_notify_calls = 0;

void DialogDismiss()
{
    ++g_dialog_dismiss_calls;
}

void NotifyShowKind(const char*, NotifyKind)
{
    ++g_notify_calls;
}
} // namespace duetos::drivers::video

// ---- Real TrashSelectedFat32 harness (db:s03:02) ----
namespace duetos::apps::files
{
namespace fpath
{
enum class PathStatus : duetos::u8
{
    Ok = 0,
};
} // namespace fpath

enum class Mode : duetos::u8
{
    Fat32 = 1,
    Trash = 2,
};

enum class TrashJobKind : duetos::u8
{
    Move = 0,
    RmDir = 1,
};

inline constexpr u32 kFat32PathCap = 128;

struct FilesState
{
    Mode pending_mode = Mode::Fat32;
    u32 pending_idx = 0;
    u32 fat_count = 0;
    u32 fat_selection = 0;
    u64 pending_slot_pos = 0;
    u64 pending_slot_gen = 0;
    char pending_name[sizeof(duetos::fs::fat32::DirEntry::name)] = {};
    duetos::fs::fat32::DirEntry fat_entries[8] = {};
};

FilesState g_state{};
int g_kicked_trash_jobs = 0;
int g_files_notifies = 0;

u32 FilteredToRaw(u32 sel)
{
    return sel;
}

int FilesNameCmpCi(const char* a, const char* b)
{
    while (*a != '\0' && *b != '\0')
    {
        char ca = (*a >= 'a' && *a <= 'z') ? static_cast<char>(*a - 32) : *a;
        char cb = (*b >= 'a' && *b <= 'z') ? static_cast<char>(*b - 32) : *b;
        if (ca != cb)
            return static_cast<int>(ca) - static_cast<int>(cb);
        ++a;
        ++b;
    }
    return static_cast<int>(*a) - static_cast<int>(*b);
}

fpath::PathStatus BuildFat32EntryPath(const char* name, char* out, u32 cap)
{
    std::snprintf(out, cap, "/%s", name ? name : "");
    return fpath::PathStatus::Ok;
}

const char* PathStatusMessage(fpath::PathStatus, const char* fallback)
{
    return fallback;
}

bool FatTargetProtected(const char*)
{
    return false;
}

void KickTrashJob(TrashJobKind, const char*, const duetos::fs::fat32::DirEntry*)
{
    ++g_kicked_trash_jobs;
}

#include "dp_apps_files_trash_selected.inc"

} // namespace duetos::apps::files

// ---- Real browser logout/download harness (dual:s02:4+2, db:s02:00) ----
namespace duetos::mm
{
void KFree(void* p)
{
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::web
{
struct Node
{
    int dummy;
};
struct Document
{
    int dummy;
};
struct JsDomContext
{
    int dummy;
};

int g_timer_return = 1;
bool g_set_logout_in_timer = false;
bool g_set_logout_in_mousedown = false;
bool g_set_logout_in_click = false;
bool g_set_logout_in_mouseup = false;
bool g_dirty_after_js = true;
int g_consume_dirty_calls = 0;
bool* g_logout_flag_ptr = nullptr;

int JsDomContextRunTimers(JsDomContext*, u64)
{
    if (g_set_logout_in_timer && g_logout_flag_ptr != nullptr)
        *g_logout_flag_ptr = true;
    return g_timer_return;
}

void JsDomContextDispatchEvent(JsDomContext*, Node*, const char* ev)
{
    if (g_logout_flag_ptr == nullptr)
        return;
    if (std::strcmp(ev, "mousedown") == 0 && g_set_logout_in_mousedown)
        *g_logout_flag_ptr = true;
    if (std::strcmp(ev, "mouseup") == 0 && g_set_logout_in_mouseup)
        *g_logout_flag_ptr = true;
}

bool JsDomContextDispatchClick(JsDomContext*, Node*)
{
    if (g_set_logout_in_click && g_logout_flag_ptr != nullptr)
        *g_logout_flag_ptr = true;
    return false;
}

bool JsDomContextConsumeDirty(JsDomContext*)
{
    ++g_consume_dirty_calls;
    return g_dirty_after_js;
}
} // namespace duetos::web

namespace duetos::apps::browser
{
inline constexpr u32 kUrlCap = 256;

enum class Mode : u8
{
    View = 0,
};

enum class ImagePrewarm : u8
{
    Defer = 0,
};

struct PendingDownload
{
    u8* data;
    u32 len;
    u32 epoch;
    char filename[68];
    bool active;
};

struct Tab
{
    u32 id = 1;
    u32 scrollY = 0;
    char url[kUrlCap] = {};
};

struct TabStrip
{
    u32 count = 2;
    u32 active = 0;
    Tab tabs[4] = {};
    void Select(u32 idx) { active = idx; }
};

struct BrowserPriv
{
    bool armed = false;
    bool IsArmed() const { return armed; }
    void OnNavigation(bool) { armed = false; }
};

struct BrowserState
{
    Mode mode = Mode::View;
    bool fetch_in_flight = false;
    u32 scroll_y = 0;
    u32 history_count = 0;
    u32 history_idx = 0;
    u32 render_viewport_w = 800;
    bool history_replay = false;
    char url[kUrlCap] = {};
    u32 url_len = 0;
    duetos::web::JsDomContext* page_ctx = nullptr;
    duetos::web::Document* page_doc = nullptr;
};

PendingDownload g_pending_dl = {};
char g_pending_dl_body[128] = {};
bool g_logout_teardown_pending = false;
bool g_priv_reload_pending = false;
bool g_img_arrived = false;
bool g_priv_confirm = false;
u32 g_pending_restore_scroll_y = 0;
BrowserPriv g_priv{};
TabStrip g_tabs{};
BrowserState g_state{};
duetos::web::Document g_doc{};
duetos::web::JsDomContext g_ctx{};

int g_teardown_calls = 0;
int g_relayout_calls = 0;
int g_save_tab_calls = 0;
int g_kick_img_calls = 0;
int g_follow_href_calls = 0;
int g_restore_tab_calls = 0;
int g_reload_calls = 0;
// What waited for the fetch token (review R2-5): calls, and what they report.
int g_pending_tab_calls = 0;
int g_queued_start_calls = 0;
int g_queued_starts_before_tab = -1;
bool g_pending_tab_result = false;
bool g_queued_start_result = false;
char g_queued_nav[kUrlCap] = {};
char g_notice[128] = {};
bool g_new_tab_pending = false;

void ResetBrowserHarness()
{
    g_pending_dl = {};
    std::memset(g_pending_dl_body, 0, sizeof(g_pending_dl_body));
    g_logout_teardown_pending = false;
    g_priv_reload_pending = false;
    g_img_arrived = false;
    g_priv_confirm = false;
    g_pending_restore_scroll_y = 0;
    g_priv = {};
    g_tabs = {};
    g_tabs.count = 2;
    g_tabs.active = 0;
    g_tabs.tabs[0].id = 1;
    g_tabs.tabs[1].id = 2;
    g_state = {};
    g_state.page_ctx = &g_ctx;
    g_state.page_doc = &g_doc;
    g_teardown_calls = 0;
    g_relayout_calls = 0;
    g_save_tab_calls = 0;
    g_kick_img_calls = 0;
    g_follow_href_calls = 0;
    g_restore_tab_calls = 0;
    g_reload_calls = 0;
    g_pending_tab_calls = 0;
    g_queued_start_calls = 0;
    g_queued_starts_before_tab = -1;
    g_pending_tab_result = false;
    g_queued_start_result = false;
    g_queued_nav[0] = '\0';
    g_new_tab_pending = false;
    duetos::core::g_follow_session_calls = 0;
    duetos::core::g_follow_session_result = false;
    duetos::drivers::video::g_dialog_dismiss_calls = 0;
    duetos::web::g_timer_return = 1;
    duetos::web::g_set_logout_in_timer = false;
    duetos::web::g_set_logout_in_mousedown = false;
    duetos::web::g_set_logout_in_click = false;
    duetos::web::g_set_logout_in_mouseup = false;
    duetos::web::g_dirty_after_js = true;
    duetos::web::g_consume_dirty_calls = 0;
    duetos::web::g_logout_flag_ptr = &g_logout_teardown_pending;
}

void CompleteDeferredLogoutTeardownLocked()
{
    ++g_teardown_calls;
    g_logout_teardown_pending = false;
    g_state.page_ctx = nullptr;
    g_state.page_doc = nullptr;
}

bool OpenPendingNewTabLocked()
{
    ++g_pending_tab_calls;
    g_queued_starts_before_tab = g_queued_start_calls;
    return g_pending_tab_result;
}

bool StartQueuedNavigationLocked()
{
    ++g_queued_start_calls;
    return g_queued_start_result;
}

void Reload()
{
    ++g_reload_calls;
}
bool MaybeReflowForDockChange()
{
    return false;
}
bool RelayoutFromDoc(duetos::web::Document*, u32, ImagePrewarm = ImagePrewarm::Defer)
{
    ++g_relayout_calls;
    return true;
}
u32 ActiveTabHandleId()
{
    return g_tabs.tabs[g_tabs.active].id;
}
void SaveActiveTabRuntime(u32)
{
    ++g_save_tab_calls;
}
void KickImageFetch()
{
    ++g_kick_img_calls;
}
void PrivBindingTeardownCurrent() {}
void EnsureActiveTabVisible() {}
bool RestoreTabRuntime(u32)
{
    ++g_restore_tab_calls;
    return true;
}
void ShowBlankTab() {}
void RenderWelcomePage() {}
void StartFetch(const char*) {}
void FollowHref(const char*)
{
    ++g_follow_href_calls;
}
void StrCopyCap(char* dst, u32 cap, const char* src)
{
    if (cap == 0)
        return;
    u32 i = 0;
    for (; i + 1 < cap && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}
u32 StrLen(const char* s)
{
    u32 n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}
bool StrEqI(const char* a, const char* b)
{
    return std::strcmp(a, b) == 0;
}

#include "dp_apps_browser_activate_tab.inc"
#include "dp_apps_browser_cancel_dl.inc"
#include "dp_apps_browser_tick.inc"

void RunExtractedClickSpan(duetos::web::Node* n, const char* href)
{
    bool prevented = false;
#include "dp_apps_browser_click_span.inc"
}

void RunExtractedMouseUpSpan(duetos::web::Node* n)
{
#include "dp_apps_browser_mouseup_span.inc"
}

} // namespace duetos::apps::browser

namespace
{

std::string ReadSrc(const char* rel)
{
    std::ifstream in(std::string(DUETOS_SOURCE_DIR) + "/" + rel, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string FuncBody(const std::string& src, const std::string& sig)
{
    const std::string needle = "\n" + sig + "\n{";
    const std::size_t at = src.find(needle);
    if (at == std::string::npos)
        return {};
    const std::size_t open = at + needle.size() - 1;
    int depth = 0;
    for (std::size_t i = open; i < src.size(); ++i)
    {
        if (src[i] == '{')
            ++depth;
        else if (src[i] == '}' && --depth == 0)
            return src.substr(open, i - open + 1);
    }
    return {};
}

bool Has(const std::string& s, const char* needle)
{
    return s.find(needle) != std::string::npos;
}

bool Before(const std::string& s, const char* a, const char* b)
{
    const std::size_t pa = s.find(a);
    const std::size_t pb = s.find(b);
    return pa != std::string::npos && pb != std::string::npos && pa < pb;
}

void TestCancelPendingDownloadBehavior()
{
    using namespace duetos::apps::browser;
    ResetBrowserHarness();
    duetos::u8* body = static_cast<duetos::u8*>(std::malloc(16));
    std::memset(body, 0x5A, 16);
    g_pending_dl.data = body;
    g_pending_dl.len = 16;
    g_pending_dl.epoch = 3;
    std::strcpy(g_pending_dl.filename, "SECRET.PDF");
    g_pending_dl.active = true;
    std::strcpy(g_pending_dl_body, "Save download: SECRET.PDF");

    CancelPendingDownloadLocked();

    EXPECT_FALSE(g_pending_dl.active);
    EXPECT_EQ(duetos::drivers::video::g_dialog_dismiss_calls, 1);
    bool body_zeroed = true;
    for (char c : g_pending_dl_body)
        body_zeroed = body_zeroed && (c == '\0');
    EXPECT_TRUE(body_zeroed);

    // Inactive cancel still scrubs g_pending_dl_body but does not dismiss an unrelated dialog.
    ResetBrowserHarness();
    std::strcpy(g_pending_dl_body, "Save download: LEFTOVER.BIN");
    CancelPendingDownloadLocked();
    EXPECT_EQ(duetos::drivers::video::g_dialog_dismiss_calls, 0);
    body_zeroed = true;
    for (char c : g_pending_dl_body)
        body_zeroed = body_zeroed && (c == '\0');
    EXPECT_TRUE(body_zeroed);
}

void TestBrowserDeferredLogoutBehavior()
{
    using namespace duetos::apps::browser;
    duetos::web::Node node{};

    // BrowserTick: timer callback triggers logout and returns non-zero.
    ResetBrowserHarness();
    duetos::web::g_set_logout_in_timer = true;
    duetos::web::g_timer_return = 1;
    EXPECT_TRUE(BrowserTick(100));
    EXPECT_EQ(g_teardown_calls, 1);
    EXPECT_EQ(g_relayout_calls, 0);
    EXPECT_EQ(g_save_tab_calls, 0);
    EXPECT_EQ(g_kick_img_calls, 0);

    // BrowserTick: timer callback triggers logout and returns 0.
    ResetBrowserHarness();
    duetos::web::g_set_logout_in_timer = true;
    duetos::web::g_timer_return = 0;
    EXPECT_TRUE(BrowserTick(100));
    EXPECT_EQ(g_teardown_calls, 1);
    EXPECT_EQ(g_kick_img_calls, 0);

    // BrowserMouseInput click span: mousedown triggers logout.
    ResetBrowserHarness();
    duetos::web::g_set_logout_in_mousedown = true;
    RunExtractedClickSpan(&node, "https://example.invalid");
    EXPECT_EQ(g_teardown_calls, 1);
    EXPECT_EQ(g_relayout_calls, 0);
    EXPECT_EQ(g_save_tab_calls, 0);
    EXPECT_EQ(g_follow_href_calls, 0);

    // BrowserMouseInput click span: click triggers logout.
    ResetBrowserHarness();
    duetos::web::g_set_logout_in_click = true;
    RunExtractedClickSpan(&node, "https://example.invalid");
    EXPECT_EQ(g_teardown_calls, 1);
    EXPECT_EQ(g_relayout_calls, 0);
    EXPECT_EQ(g_save_tab_calls, 0);
    EXPECT_EQ(g_follow_href_calls, 0);

    // BrowserMouseInput mouseup span: mouseup triggers logout.
    ResetBrowserHarness();
    duetos::web::g_set_logout_in_mouseup = true;
    RunExtractedMouseUpSpan(&node);
    EXPECT_EQ(g_teardown_calls, 1);
    EXPECT_EQ(g_relayout_calls, 0);
    EXPECT_EQ(g_save_tab_calls, 0);

    // ActivateTab: deferred teardown runs before switching/saving outgoing tab.
    ResetBrowserHarness();
    g_state.fetch_in_flight = false;
    g_logout_teardown_pending = true;
    ActivateTab(1, true);
    EXPECT_EQ(g_teardown_calls, 1);
    EXPECT_EQ(g_save_tab_calls, 0);
    EXPECT_EQ(g_restore_tab_calls, 0);
}

// R2-5: the real BrowserTick is what starts an address or a tab that waited
// for the fetch token. Never while a navigation owns it; the tab first.
void TestBrowserTickStartsWhatWaitedForTheFetchToken()
{
    using namespace duetos::apps::browser;

    ResetBrowserHarness();
    g_state.fetch_in_flight = true;
    g_pending_tab_result = true;
    g_queued_start_result = true;
    EXPECT_FALSE(BrowserTick(100));
    EXPECT_EQ(g_pending_tab_calls, 0);
    EXPECT_EQ(g_queued_start_calls, 0);

    g_state.fetch_in_flight = false;
    EXPECT_TRUE(BrowserTick(100));
    EXPECT_EQ(g_pending_tab_calls, 1);
    EXPECT_EQ(g_queued_start_calls, 1);
    EXPECT_EQ(g_queued_starts_before_tab, 0);
    EXPECT_EQ(g_relayout_calls, 0); // the old page's timers did not run this tick

    // Either one alone is a change to repaint.
    ResetBrowserHarness();
    g_queued_start_result = true;
    EXPECT_TRUE(BrowserTick(100));
    EXPECT_EQ(g_queued_start_calls, 1);
    EXPECT_EQ(g_relayout_calls, 0);
    ResetBrowserHarness();
    g_pending_tab_result = true;
    EXPECT_TRUE(BrowserTick(100));
    EXPECT_EQ(g_pending_tab_calls, 1);
    EXPECT_EQ(g_relayout_calls, 0);

    // Nothing waited: both were asked once and the tick went on to the page.
    ResetBrowserHarness();
    EXPECT_TRUE(BrowserTick(100));
    EXPECT_EQ(g_pending_tab_calls, 1);
    EXPECT_EQ(g_queued_start_calls, 1);
    EXPECT_TRUE(g_relayout_calls > 0);

    // The session is followed before anything that waited is started, and a
    // session that changed meanwhile starts nothing (review R3-2). With nothing
    // waiting the tick does not ask.
    EXPECT_EQ(duetos::core::g_follow_session_calls, 0);
    ResetBrowserHarness();
    std::strcpy(g_queued_nav, "https://b.example");
    g_queued_start_result = true;
    EXPECT_TRUE(BrowserTick(100));
    EXPECT_EQ(duetos::core::g_follow_session_calls, 1);
    EXPECT_EQ(g_queued_start_calls, 1);
    ResetBrowserHarness();
    g_new_tab_pending = true;
    g_pending_tab_result = true;
    g_queued_start_result = true;
    duetos::core::g_follow_session_result = true;
    EXPECT_TRUE(BrowserTick(100));
    EXPECT_EQ(duetos::core::g_follow_session_calls, 1);
    EXPECT_EQ(g_pending_tab_calls, 0);
    EXPECT_EQ(g_queued_start_calls, 0);

    // A logout teardown that was waiting for the token too comes first.
    ResetBrowserHarness();
    g_logout_teardown_pending = true;
    g_queued_start_result = true;
    EXPECT_TRUE(BrowserTick(100));
    EXPECT_EQ(g_teardown_calls, 1);
    EXPECT_EQ(g_queued_start_calls, 0);
    EXPECT_EQ(g_pending_tab_calls, 0);
}

void TestFatWriteAtomicBehavior()
{
    using duetos::apps::user_scope::CheckExistingDocOwner;
    using duetos::apps::user_scope::FatWriteAtomic;
    using duetos::apps::user_scope::RecoverFatBackup;

    // Rollback on tmp -> dst rename failure leaves old document intact.
    ResetFakeFat();
    const char old_doc[] = "#duetos-owner:alice\nold-body";
    const char new_doc[] = "#duetos-owner:alice\nnew-body";
    SeedFatFile("NOTES/DOC.TXT", old_doc, sizeof(old_doc) - 1);
    g_fail_rename_after = 1; // call 0: dst->.BAK succeeds, call 1: tmp->dst fails, call 2: .BAK->dst rollback
    EXPECT_FALSE(
        FatWriteAtomic("NOTES/DOC.TMP", "NOTES/DOC.TXT", new_doc, static_cast<duetos::u32>(sizeof(new_doc) - 1)));
    EXPECT_EQ(ReadFatStr("NOTES/DOC.TXT"), std::string(old_doc));
    EXPECT_EQ(g_fat_files.count(UpperPath("NOTES/DOC.BAK")), static_cast<std::size_t>(0));

    // Missing dst + lone .TMP fails closed and retains .TMP.
    ResetFakeFat();
    SeedFatFile("NOTES/DOC.TMP", new_doc, sizeof(new_doc) - 1);
    EXPECT_FALSE(
        FatWriteAtomic("NOTES/DOC.TMP", "NOTES/DOC.TXT", old_doc, static_cast<duetos::u32>(sizeof(old_doc) - 1)));
    EXPECT_EQ(ReadFatStr("NOTES/DOC.TMP"), std::string(new_doc));
    EXPECT_EQ(g_fat_files.count(UpperPath("NOTES/DOC.TXT")), static_cast<std::size_t>(0));

    // Missing dst + foreign .BAK: RecoverFatBackup restores it, then CheckExistingDocOwner refuses bob.
    ResetFakeFat();
    SeedFatFile("NOTES/DOC.BAK", old_doc, sizeof(old_doc) - 1);
    EXPECT_TRUE(RecoverFatBackup("NOTES/DOC.TXT"));
    EXPECT_EQ(ReadFatStr("NOTES/DOC.TXT"), std::string(old_doc));
    EXPECT_FALSE(CheckExistingDocOwner("NOTES/DOC.TXT", "bob"));
    EXPECT_TRUE(CheckExistingDocOwner("NOTES/DOC.TXT", "alice"));

    // >64 KiB new file (missing dst) routes through Fat32ReplaceAtPathPreservingOld.
    ResetFakeFat();
    std::string big(70000, 'Z');
    EXPECT_TRUE(FatWriteAtomic("NOTES/BIG.TMP", "NOTES/BIG.TXT", big.data(), static_cast<duetos::u32>(big.size())));
    EXPECT_EQ(g_replace_calls, 1);
    EXPECT_FALSE(g_last_replace_had_dst);
    EXPECT_EQ(g_last_replace_len, static_cast<duetos::u64>(big.size()));
    EXPECT_EQ(ReadFatStr("NOTES/BIG.TXT").size(), big.size());

    // >64 KiB update over small existing file routes through Fat32ReplaceAtPathPreservingOld.
    ResetFakeFat();
    SeedFatFile("NOTES/BIG.TXT", old_doc, sizeof(old_doc) - 1);
    EXPECT_TRUE(FatWriteAtomic("NOTES/BIG.TMP", "NOTES/BIG.TXT", big.data(), static_cast<duetos::u32>(big.size())));
    EXPECT_EQ(g_replace_calls, 1);
    EXPECT_TRUE(g_last_replace_had_dst);
    EXPECT_EQ(ReadFatStr("NOTES/BIG.TXT").size(), big.size());

    // Small update over >64 KiB existing file routes through Fat32ReplaceAtPathPreservingOld.
    ResetFakeFat();
    SeedFatFile("NOTES/BIG.TXT", big.data(), big.size());
    EXPECT_TRUE(
        FatWriteAtomic("NOTES/BIG.TMP", "NOTES/BIG.TXT", new_doc, static_cast<duetos::u32>(sizeof(new_doc) - 1)));
    EXPECT_EQ(g_replace_calls, 1);
    EXPECT_EQ(ReadFatStr("NOTES/BIG.TXT"), std::string(new_doc));
}

void TestNotesReplaceAllBehavior()
{
    using namespace duetos::apps::notes;
    constexpr const char kTail[] = "TAIL_END_X";
    constexpr duetos::u32 kTailLen = sizeof(kTail) - 1;
    std::memset(detail::g_buf, 'a', detail::kBufCap - kTailLen);
    std::memcpy(detail::g_buf + detail::kBufCap - kTailLen, kTail, kTailLen);
    detail::g_len = detail::kBufCap;
    detail::g_cursor = 0;
    detail::g_sel_anchor = detail::kNoSelection;
    detail::g_dirty = false;

    const duetos::u32 replaced = NotesReplaceAll("a", "bb");
    EXPECT_TRUE(replaced == 0); // cannot expand even once while keeping 100% of untouched tail

    // With 1 spare byte, exactly 1 replacement succeeds and the entire tail stays intact.
    detail::g_len = detail::kBufCap - 1;
    std::memcpy(detail::g_buf + detail::g_len - kTailLen, kTail, kTailLen);
    const duetos::u32 replaced_one = NotesReplaceAll("a", "bb");
    EXPECT_EQ(replaced_one, 1u);
    EXPECT_EQ(detail::g_len, detail::kBufCap);
    EXPECT_EQ(std::memcmp(detail::g_buf + detail::g_len - kTailLen, kTail, kTailLen), 0);
    EXPECT_EQ(detail::g_buf[0], 'b');
    EXPECT_EQ(detail::g_buf[1], 'b');
}

void TestFilesTrashSelectedPendingIdentityBehavior()
{
    using namespace duetos::apps::files;
    g_state = {};
    g_state.pending_mode = Mode::Fat32;
    g_state.pending_idx = 0;
    g_state.fat_count = 1;
    g_state.fat_selection = 0;
    std::strcpy(g_state.fat_entries[0].name, "VICTIM.TXT");
    g_state.fat_entries[0].slot_pos = 11;
    g_state.fat_entries[0].slot_gen = 3;
    std::strcpy(g_state.pending_name, "VICTIM.TXT");

    // slot_pos == 0 must fail closed.
    g_kicked_trash_jobs = 0;
    g_state.pending_slot_pos = 0;
    g_state.pending_slot_gen = 0;
    EXPECT_TRUE(TrashSelectedFat32());
    EXPECT_EQ(g_kicked_trash_jobs, 0);

    // Out-of-range pending_idx must fail closed (never fall back to fat_selection).
    g_kicked_trash_jobs = 0;
    g_state.pending_idx = 5;
    g_state.pending_slot_pos = 11;
    g_state.pending_slot_gen = 3;
    EXPECT_TRUE(TrashSelectedFat32());
    EXPECT_EQ(g_kicked_trash_jobs, 0);

    // Matching armed identity proceeds.
    g_kicked_trash_jobs = 0;
    g_state.pending_idx = 0;
    EXPECT_TRUE(TrashSelectedFat32());
    EXPECT_EQ(g_kicked_trash_jobs, 1);
}

void TestUserScopeCollisionResistance()
{
    using duetos::apps::user_scope::kUserScopePathCap;
    using duetos::apps::user_scope::UserScopedPath;
    char a[kUserScopePathCap] = {};
    char b[kUserScopePathCap] = {};
    EXPECT_TRUE(UserScopedPath("NOTES", "u2wzx", false, a, sizeof(a)));
    EXPECT_TRUE(UserScopedPath("NOTES", "ud6cd", false, b, sizeof(b)));
    EXPECT_TRUE(std::strcmp(a, b) != 0);
    EXPECT_TRUE(UserScopedPath("CALENDAR", "gwzx", false, a, sizeof(a)));
    EXPECT_TRUE(UserScopedPath("CALENDAR", "16cd", false, b, sizeof(b)));
    EXPECT_TRUE(std::strcmp(a, b) != 0);
    EXPECT_EQ(std::strlen(a), static_cast<std::size_t>(77));
}

void TestRemainingSourceContracts()
{
    // db:s03:04/s04:02: RecoverFatBackup before CheckExistingDocOwner in NotesSave and SaveBookmarks.
    const std::string notes_save = FuncBody(ReadSrc("kernel/apps/notes_persist.cpp"), "bool NotesSave()");
    EXPECT_TRUE(!notes_save.empty());
    EXPECT_TRUE(Before(notes_save, "RecoverFatBackup(dst)", "CheckExistingDocOwner(dst, user)"));

    const std::string browser_src = ReadSrc("kernel/apps/browser.cpp");
    const std::string save_bm = FuncBody(browser_src, "bool SaveBookmarks()");
    EXPECT_TRUE(!save_bm.empty());
    EXPECT_TRUE(Before(save_bm, "RecoverFatBackup(dst)", "CheckExistingDocOwner(dst, user)"));

    // db:s03:00: NotesPersistSelfTest cleans kTestFile via Fat32DeleteAtPathIf (not unconditional delete).
    const std::string np_self = FuncBody(ReadSrc("kernel/apps/notes_persist.cpp"), "void NotesPersistSelfTest()");
    EXPECT_TRUE(!np_self.empty());
    EXPECT_TRUE(Has(np_self, "Fat32LookupPath(v, kTestTmp, &pre)"));
    EXPECT_FALSE(Has(np_self, "Fat32DeleteAtPath(v, kTestFile)"));
    EXPECT_TRUE(Has(np_self, "Fat32DeleteAtPathIf("));

    const std::string shot = FuncBody(ReadSrc("kernel/apps/screenshot.cpp"), "void ScreenshotSelfTest()");
    const std::size_t lookup_pos = shot.find("Fat32LookupPath(v, kTestPath, &pre)");
    EXPECT_TRUE(lookup_pos != std::string::npos && shot.find("fs_skip = true;", lookup_pos) != std::string::npos);

    const std::string tr = ReadSrc("kernel/apps/trash.cpp");
    EXPECT_TRUE(Has(FuncBody(tr, "void TrashSelfTest()"), "Fat32LookupPath(v, kTestName, &pre)"));
    EXPECT_TRUE(Has(FuncBody(tr, "bool StreamedRoundTrip(const fat::Volume* v, bool* skipped)"),
                    "Fat32LookupPath(v, kName, &pre)"));

    // gm:s02:03 / NITs: AssistantWorker clears assistant_in_flight only under current epoch; SaveDownloadAs logs source URL.
    const std::string assist_w = FuncBody(browser_src, "void AssistantWorker(void* arg_v)");
    EXPECT_TRUE(!assist_w.empty());
    EXPECT_TRUE(Before(assist_w, "if (FetchEpochCurrentLocked(job->epoch))", "g_state.assistant_in_flight = false;"));
    EXPECT_FALSE(Before(assist_w, "else", "g_state.assistant_in_flight = false;"));

    const std::string dl_confirm = FuncBody(
        browser_src,
        "bool QueueDownloadConfirm(u8* raw, u32 got, const char* filename, u32 epoch, const char* source_url)");
    EXPECT_TRUE(!dl_confirm.empty());
    EXPECT_TRUE(Has(dl_confirm, "g_pending_dl.url"));

    // gm:s04:00, gm:s03:00, db:s03:03, db:s03:02/gm:s03:01/db:s04:03
    const std::string taskman = ReadSrc("kernel/apps/taskman.cpp");
    EXPECT_TRUE(
        Has(FuncBody(taskman, "void OpenKillDialogForSelected()"), "FmtU64Plain(r.owner_pid, num, sizeof(num))"));
    EXPECT_TRUE(Has(taskman, "FmtU64Plain(listed, foot, sizeof(foot))"));
    const std::string iv = ReadSrc("kernel/apps/imageview.cpp");
    EXPECT_TRUE(Has(FuncBody(iv, "bool ConsumeBytes(DecodeCtx* c, const u8* data, u64 len)"),
                    "c->info.width != c->expected_width"));
    const std::string dt = ReadSrc("kernel/apps/settings_datetime.cpp");
    EXPECT_TRUE(Has(dt, "NetNtpResultRead(receipt)") && !Has(dt, "NetNtpResultRead()"));
    const std::string files = ReadSrc("kernel/apps/files.cpp");
    EXPECT_TRUE(Has(FuncBody(files, "void ClickSort()"), "ClearPending();"));
    EXPECT_TRUE(Has(FuncBody(files, "void TrashJobWorker(void* /*arg*/)"), "TrashMoveScreened("));
    EXPECT_TRUE(Has(FuncBody(tr, "u32 TrashEmpty(const fat::Volume* v)"), "DeleteIfSame("));
}

} // namespace

int main()
{
    TestCancelPendingDownloadBehavior();
    TestBrowserDeferredLogoutBehavior();
    TestBrowserTickStartsWhatWaitedForTheFetchToken();
    TestFatWriteAtomicBehavior();
    TestNotesReplaceAllBehavior();
    TestFilesTrashSelectedPendingIdentityBehavior();
    TestUserScopeCollisionResistance();
    TestRemainingSourceContracts();
    return duetos_host_test::finish_main("dp_apps_regressions");
}
