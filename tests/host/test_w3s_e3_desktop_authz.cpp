// Deep-pass wave 3, lane w3s-e3 (E-S6, E-S7, E-S8, E-S13, E-S18).
//
// Compiled verbatim from the kernel sources via host_kernel_function():
//   kernel/apps/settings.cpp          DoRebootShim / DoShutdownShim (+ gate)
//   kernel/apps/settings_datetime.cpp OnRtcSetResult, Key (S / N), ParseDateTime
//   kernel/apps/files.cpp             EmptyTrashAll, KickTrashJob,
//                                     PermDeleteSelectedTrash,
//                                     CreateFat32EntryFromDialog,
//                                     OnFat32RenameDialogResult (+ gate)
//   kernel/apps/notes_persist.cpp     NotesSave, NotesLoad and helpers;
//                                     NotesSaveAndAnnounce, AskThenSave,
//                                     OnSaveConfirm, SaveConfirmed (+ gate)
//   kernel/apps/files.cpp             TrashJobWorker, ForgetRemovedFat32Tree,
//                                     ClipFat32Raw, PasteFat32 (+ the clip slot)
//   kernel/apps/notes.cpp             NotesResetForLogout, NotesOnDrop, PushUndo
//   kernel/apps/notes_persist.cpp     LoadFromPath, StageLoadFromPath,
//                                     ReplaceOrAsk, OnReplaceConfirm,
//                                     DropPendingLoad, NotesLoadFile / Bytes
//   kernel/security/login.cpp         HandDesktopTo, SubmitAndHandOver,
//                                     LoginDesktopFollowSession,
//                                     LoginFeedKeyFromSerial
//   kernel/apps/browser.cpp           BrowserCertVerify, Reset/TakeVerifiedSpki,
//                                     OnSetCookie
//
// E-S6 / E-S13 / E-S8: the shell gates reboot / shutdown and the FAT
// mutators on admin, but Settings and Files did the same things for any
// desktop user. A Guest desktop must not reach RtcWrite or a FAT32 mutation;
// a local admin must. Reboot / shut down belong to whoever is signed in at
// the machine (owner decision 2026-12-22); a COM1 or drsh session gives the
// desktop no power right.
// E-S7: the next user inherited the previous user's Notes buffer and
// cookie jar, and Notes saved every user's text to one shared NOTES.TXT.
// The state belongs to one auth session: a shell `su` in the desktop
// Terminal replaces the Local session without the gate, and must not hand
// either user's state to the other (gate(alice) -> su bob -> logout ->
// gate(alice) scrubs).
// E-S18: the browser's "last verified SPKI" record was one global slot, so
// a handshake on another task could hand its pin to this connection.
#include "host_test_helper.h"
#include "util/types.h"
#include "proc/path_grants.h"
#include "time/realtime_floor.h"

#include <cctype>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

int g_klog_warns = 0;
#define KLOG_INFO(...) ((void)0)
#define KLOG_WARN(...) (++g_klog_warns)
#define KLOG_DEBUG_S(...) ((void)0)

namespace duetos::apps::browser
{
int g_browser_http_purge_calls = 0;
u64 g_browser_http_purge_last_gen = 0;
void BrowserPurgeHttpState(u64 session_generation)
{
    ++g_browser_http_purge_calls;
    g_browser_http_purge_last_gen = session_generation;
}
int g_browser_resets = 0;
void BrowserResetForLogout()
{
    ++g_browser_resets;
}
} // namespace duetos::apps::browser

// The other desktop apps' logout hooks (login.cpp kDesktopScrubHooks): recording
// stand-ins, each app's own scrub has its own test. g_scrub_hook_calls counts
// calls so a test can tell the table ran every row.
int g_scrub_hook_calls = 0;
int g_calendar_loads = 0;
namespace duetos::apps::calendar
{
void CalendarResetForLogout()
{
    ++g_scrub_hook_calls;
}
bool CalendarLoad()
{
    ++g_calendar_loads;
    return false;
}
} // namespace duetos::apps::calendar
namespace duetos::apps::hexview
{
void HexViewResetForLogout()
{
    ++g_scrub_hook_calls;
}
} // namespace duetos::apps::hexview
namespace duetos::apps::imageview
{
void ImageViewResetForLogout()
{
    ++g_scrub_hook_calls;
}
} // namespace duetos::apps::imageview
namespace duetos::apps::terminal
{
void TerminalResetForLogout()
{
    ++g_scrub_hook_calls;
}
} // namespace duetos::apps::terminal
namespace duetos::apps::calculator
{
void CalculatorResetForLogout()
{
    ++g_scrub_hook_calls;
}
} // namespace duetos::apps::calculator
namespace duetos::apps::notify_center
{
void NotifyCenterResetForLogout()
{
    ++g_scrub_hook_calls;
}
} // namespace duetos::apps::notify_center
namespace duetos::drivers::video
{
void WindowClipboardClear()
{
    ++g_scrub_hook_calls;
}
// Its behaviour: test_login_text_mode_gate.cpp.
void ConsoleResetForLogout()
{
    ++g_scrub_hook_calls;
}
// The shell overlays' rows (start menus, Quick Launcher); their behaviour is
// covered by test_shell_overlay_handover.cpp.
void DuetStartMenuResetForLogout()
{
    ++g_scrub_hook_calls;
}
void QuickLauncherResetForLogout()
{
    ++g_scrub_hook_calls;
}
void AeroStartMenuResetForLogout()
{
    ++g_scrub_hook_calls;
}
void DialogOpenerCameBack() {}
void DialogCancelForSessionChange()
{
    ++g_scrub_hook_calls;
}
} // namespace duetos::drivers::video

namespace duetos::core
{
// Defined further down from login.cpp; NotesSave / NotesLoad call it.
bool LoginDesktopFollowSession();
} // namespace duetos::core

using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// ---------------------------------------------------------------
// Shared fakes: auth, notify, compositor, serial.
// ---------------------------------------------------------------
namespace duetos::core
{
// Counts desktop handover wipes of the shell command history (ScrubDesktopState).
int g_history_wipes = 0;
void ShellHistorySecureWipe()
{
    ++g_history_wipes;
}
enum class AuthChannel : u8
{
    Local = 0,
    Serial = 1,
    Remote = 2,
};
enum class AuthRole : u8
{
    Guest = 0,
    User = 1,
    Admin = 2,
};
struct AuthSessionSnapshot
{
    bool active;
    AuthRole role;
    AuthChannel channel;
    u64 generation;
};
constexpr u32 kAuthNameMax = 32;

AuthSessionSnapshot g_session{};
char g_session_name[kAuthNameMax] = {};
bool g_bump_generation_on_name_read = false;

void SetSession(bool active, AuthRole role, AuthChannel channel, const char* name)
{
    g_session.active = active;
    g_session.role = role;
    g_session.channel = channel;
    ++g_session.generation;
    std::strncpy(g_session_name, active ? name : "", kAuthNameMax - 1);
}

bool AuthLocalConsoleIsAdmin()
{
    return g_session.active && g_session.channel == AuthChannel::Local && g_session.role == AuthRole::Admin;
}
// security/auth.h AuthSnapshotMayPowerOnLine on the Local line: any session
// opened at the machine, never a COM1 or drsh one (test_auth_snapshot_as runs
// the real rule).
bool AuthLocalConsoleMayPower()
{
    return g_session.active && g_session.channel == AuthChannel::Local;
}
AuthSessionSnapshot AuthCurrentSession()
{
    return g_session;
}
AuthSessionSnapshot AuthCurrentSessionUser(char* out_user, u32 out_cap)
{
    // One snapshot: the name and the generation describe one session (the
    // real one copies both under g_auth_lock). A write landing during the
    // copy in the old code is not modelled here: there is no window left.
    const AuthSessionSnapshot snapshot = g_session;
    if (out_user != nullptr && out_cap != 0)
    {
        std::strncpy(out_user, snapshot.active ? g_session_name : "", out_cap - 1);
        out_user[out_cap - 1] = '\0';
    }
    return snapshot;
}
const char* AuthCurrentUserName()
{
    // Models a session write landing during the caller's copy.
    if (g_bump_generation_on_name_read)
        ++g_session.generation;
    return g_session.active ? g_session_name : "";
}
constexpr bool AuthSnapshotOwnedByLine(const AuthSessionSnapshot& snapshot, AuthChannel line)
{
    return snapshot.active && snapshot.channel == line;
}
inline bool StrEqual(const char* a, const char* b)
{
    return std::strcmp(a, b) == 0;
}
} // namespace duetos::core

namespace duetos::drivers::video
{
enum class NotifyKind : u8
{
    Info = 0,
    Success = 1,
    Warning = 2,
    Error = 3,
};
enum class DialogResult : u8
{
    Ok = 0,
    Cancel = 1,
};
std::vector<std::string> g_notes_shown;
int g_lock_depth = 0;
void NotifyShowKind(const char* msg, NotifyKind)
{
    g_notes_shown.emplace_back(msg);
}
void NotifyShow(const char* msg)
{
    g_notes_shown.emplace_back(msg);
}
void CompositorLock()
{
    ++g_lock_depth;
}
void CompositorUnlock()
{
    --g_lock_depth;
}
void SoundCueError() {}

// One MessageBox at a time, as dialog.cpp: the test resolves it by calling
// the stored callback (which runs without the compositor lock).
using DialogResultFn = void (*)(DialogResult result, const char* text, void* user);
struct FakeBox
{
    int opens = 0;
    bool refuse = false;
    DialogResultFn cb = nullptr;
    void* user = nullptr;
    std::string title;
    std::string body;
    std::string ok_label;
};
FakeBox g_box;
bool MessageBoxOpen(const char* title, const char* body, DialogResultFn cb, void* user, const char* ok_label = nullptr,
                    const char* /*cancel_label*/ = nullptr)
{
    if (g_box.refuse)
        return false;
    ++g_box.opens;
    g_box.cb = cb;
    g_box.user = user;
    g_box.title = title;
    g_box.body = body;
    g_box.ok_label = (ok_label != nullptr) ? ok_label : "";
    return true;
}
using WindowHandle = u32;
constexpr WindowHandle kWindowInvalid = 0xFFFFFFFFu;
void WindowInvalidate(WindowHandle) {}
void WindowRaise(WindowHandle) {}

// dnd.h: what a drop target is handed (Notes' NotesOnDrop).
constexpr u32 kDndPayloadMax = 31;
enum class DndKind : u8
{
    None = 0,
    FileEntry = 1,
    Bookmark = 2,
    Text = 3,
};
struct DndPayload
{
    DndKind kind;
    u8 _pad[3];
    char text[kDndPayloadMax + 1];
};
} // namespace duetos::drivers::video

namespace duetos::arch
{
void SerialWrite(const char*) {}
u64 g_ticks = 1000;
u64 TimerTicks()
{
    return g_ticks;
}
} // namespace duetos::arch

namespace
{
void ResetCommon()
{
    duetos::drivers::video::g_notes_shown.clear();
    duetos::drivers::video::g_lock_depth = 0;
}
void AsGuest()
{
    duetos::core::SetSession(true, duetos::core::AuthRole::Guest, duetos::core::AuthChannel::Local, "guest");
}
void AsLocalAdmin()
{
    duetos::core::SetSession(true, duetos::core::AuthRole::Admin, duetos::core::AuthChannel::Local, "admin");
}
void AsSerialAdmin()
{
    duetos::core::SetSession(true, duetos::core::AuthRole::Admin, duetos::core::AuthChannel::Serial, "admin");
}
} // namespace

// ---------------------------------------------------------------
// E-S6: Settings REBOOT / SHUTDOWN.
// ---------------------------------------------------------------
namespace duetos::apps::settings
{
int g_reboots = 0;
int g_shutdowns = 0;
void DoShutdown()
{
    ++g_shutdowns;
}
void DoReboot()
{
    ++g_reboots;
}
#include "w3s_e3_settings_power_allowed.inc"
#include "w3s_e3_settings_shutdown_shim.inc"
#include "w3s_e3_settings_reboot_shim.inc"
} // namespace duetos::apps::settings

namespace
{
void TestSettingsPowerNeedsLocalSession()
{
    using namespace duetos::apps::settings;
    ResetCommon();
    g_reboots = 0;
    g_shutdowns = 0;
    // A COM1 admin session does not give the desktop power rights.
    AsSerialAdmin();
    DoRebootShim();
    DoShutdownShim();
    EXPECT_EQ(g_reboots, 0);
    EXPECT_EQ(g_shutdowns, 0);
    EXPECT_EQ(duetos::drivers::video::g_notes_shown.size(), static_cast<size_t>(2));

    // Signed in at the machine is enough; no admin role needed.
    AsGuest();
    DoRebootShim();
    DoShutdownShim();
    EXPECT_EQ(g_reboots, 1);
    EXPECT_EQ(g_shutdowns, 1);

    AsLocalAdmin();
    DoRebootShim();
    DoShutdownShim();
    EXPECT_EQ(g_reboots, 2);
    EXPECT_EQ(g_shutdowns, 2);
    EXPECT_EQ(duetos::drivers::video::g_notes_shown.size(), static_cast<size_t>(2));
}
} // namespace

// ---------------------------------------------------------------
// E-S13: Settings RTC set (the dialog's commit point).
// ---------------------------------------------------------------
namespace duetos::arch
{
struct RtcTime
{
    u8 hour;
    u8 minute;
    u8 second;
    u8 day;
    u8 month;
    u16 year;
};
int g_rtc_writes = 0;
RtcTime g_rtc_last{};
bool RtcWrite(const RtcTime* in)
{
    ++g_rtc_writes;
    g_rtc_last = *in;
    return true;
}
} // namespace duetos::arch

namespace duetos::apps::settings
{
#include "w3s_e3_dt_parse.inc"
#include "w3s_e3_dt_rtc_allowed.inc"
#include "w3s_e3_dt_on_rtc_set.inc"
} // namespace duetos::apps::settings

namespace
{
void TestRtcSetNeedsAdmin()
{
    using duetos::drivers::video::DialogResult;
    ResetCommon();
    duetos::arch::g_rtc_writes = 0;
    AsGuest();
    duetos::apps::settings::OnRtcSetResult(DialogResult::Ok, "2026-01-02 03:04:05", nullptr);
    EXPECT_EQ(duetos::arch::g_rtc_writes, 0);
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);

    AsSerialAdmin();
    duetos::apps::settings::OnRtcSetResult(DialogResult::Ok, "2026-01-02 03:04:05", nullptr);
    EXPECT_EQ(duetos::arch::g_rtc_writes, 0);

    AsLocalAdmin();
    duetos::apps::settings::OnRtcSetResult(DialogResult::Ok, "2026-01-02 03:04:05", nullptr);
    EXPECT_EQ(duetos::arch::g_rtc_writes, 1);
    EXPECT_EQ(duetos::arch::g_rtc_last.year, 2026);
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);
}
} // namespace

// The panel keys: S opens the RTC dialog, N toggles NTP (its ON leg writes
// the RTC). Timezone keys stay open to every user (display offset only).
namespace duetos::time
{
i32 g_tz_minutes = 0;
i32 TimezoneOffsetMinutes()
{
    return g_tz_minutes;
}
void SetTimezoneOffsetMinutes(i32 minutes)
{
    g_tz_minutes = minutes;
}
// LSEC-sec-crypto: the NTP apply path checks the SNTP time against the RTC
// (real NtpStepAllowed from time/realtime_floor.h). The fake RTC reads the
// same instant as the fake SNTP reply, so the step is plausible.
constexpr u64 kFakeNowUnix = 1800000000ull;
u64 RealtimeFiletime()
{
    return (kFiletimeToUnixOffsetSecs + kFakeNowUnix) * kFiletimeTicksPerSecond;
}
u64 RealtimeUnixFloored()
{
    return kFakeNowUnix;
}
} // namespace duetos::time

namespace duetos::arch
{
void RtcRead(RtcTime* out)
{
    *out = RtcTime{1, 2, 3, 4, 5, 2026};
}
} // namespace duetos::arch

namespace duetos::drivers::video
{
int g_inputbox_opens = 0;
void InputBoxOpen(const char*, const char*, const char*, void (*)(DialogResult, const char*, void*), void*)
{
    ++g_inputbox_opens;
}
} // namespace duetos::drivers::video

namespace duetos::net
{
struct Ipv4Address
{
    u8 octets[4];
};
constexpr u32 kInvalidNetInterfaceIndex = 0xFFFFFFFFu;
struct Ipv4InterfaceConfig
{
    u32 unused;
};
bool Ipv4ConfigForTargetRead(const Ipv4Address&, u32* iface, Ipv4InterfaceConfig*)
{
    *iface = 0;
    return true;
}
struct NtpQueryReceipt
{
    u64 transaction;
};
inline constexpr NtpQueryReceipt kInvalidNtpQueryReceipt{0};
inline bool NtpQueryReceiptIsValid(NtpQueryReceipt r)
{
    return r.transaction != 0;
}
int g_ntp_queries = 0;
NtpQueryReceipt g_ntp_last_receipt{0};
bool NetNtpQuery(u32, const Ipv4Address&, NtpQueryReceipt* out_receipt = nullptr)
{
    ++g_ntp_queries;
    g_ntp_last_receipt = NtpQueryReceipt{static_cast<u64>(g_ntp_queries)};
    if (out_receipt != nullptr)
        *out_receipt = g_ntp_last_receipt;
    return true;
}
struct NtpResult
{
    bool synced;
    u64 unix_secs;
};
NtpResult NetNtpResultRead()
{
    return {true, 1800000000ull};
}
NtpResult NetNtpResultRead(NtpQueryReceipt r)
{
    if (r.transaction == 0 || r.transaction != g_ntp_last_receipt.transaction)
        return {false, 0ull};
    return {true, 1800000000ull};
}
} // namespace duetos::net

namespace duetos::sched
{
void SchedSleepTicks(u64) {}
} // namespace duetos::sched

namespace duetos::apps::settings
{
bool g_ntp_enabled = false;
char g_ntp_status[40] = "NTP: OFF";
void SetNtpStatusOn(const char* detail)
{
    std::snprintf(g_ntp_status, sizeof(g_ntp_status), "NTP: ON (%s)", detail);
}
#include "w3s_e3_dt_key.inc"
} // namespace duetos::apps::settings

namespace
{
void TestClockKeysNeedAdmin()
{
    using duetos::apps::settings::g_ntp_enabled;
    using duetos::apps::settings::Key;
    ResetCommon();
    duetos::arch::g_rtc_writes = 0;
    duetos::drivers::video::g_inputbox_opens = 0;
    duetos::net::g_ntp_queries = 0;
    g_ntp_enabled = false;

    AsGuest();
    EXPECT_TRUE(Key('s'));
    EXPECT_TRUE(Key('n'));
    AsSerialAdmin();
    EXPECT_TRUE(Key('S'));
    EXPECT_TRUE(Key('N'));
    EXPECT_EQ(duetos::drivers::video::g_inputbox_opens, 0);
    EXPECT_FALSE(g_ntp_enabled);
    EXPECT_EQ(duetos::net::g_ntp_queries, 0);
    EXPECT_EQ(duetos::arch::g_rtc_writes, 0);
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);

    // The timezone is a display offset, not the clock: any user.
    AsGuest();
    duetos::time::g_tz_minutes = 0;
    EXPECT_TRUE(Key(']'));
    EXPECT_EQ(duetos::time::g_tz_minutes, 60);
    duetos::time::g_tz_minutes = 0;

    AsLocalAdmin();
    EXPECT_TRUE(Key('s'));
    EXPECT_EQ(duetos::drivers::video::g_inputbox_opens, 1);
    EXPECT_TRUE(Key('n'));
    EXPECT_TRUE(g_ntp_enabled);
    EXPECT_EQ(duetos::net::g_ntp_queries, 1);
    EXPECT_EQ(duetos::arch::g_rtc_writes, 1);
    EXPECT_TRUE(Key('n'));
    EXPECT_FALSE(g_ntp_enabled);
    EXPECT_EQ(duetos::arch::g_rtc_writes, 1);
}
} // namespace

// ---------------------------------------------------------------
// E-S8: Files FAT32 mutations (create, rename, trash / restore job,
// delete forever, empty trash).
// ---------------------------------------------------------------
namespace duetos::fs::fat32
{
struct Volume
{
    int unused;
};
struct DirEntry
{
    char name[64];
    u8 attributes;
    u32 first_cluster;
    u32 size_bytes;
    u64 slot_pos;
    u64 slot_gen;
};
constexpr u32 kMaxDirEntries = 8;
Volume g_volume{};
bool g_volume_mounted = true;
const Volume* Fat32Volume(u32)
{
    return g_volume_mounted ? &g_volume : nullptr;
}
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return false;
}
std::map<std::string, std::string> g_files; // path -> bytes ("<dir>" for a directory)
// File incarnations: every create / rename gives the path a fresh slot
// identity (never 0, as fat32.h); a file planted straight into g_files gets
// one on its first lookup.
std::map<std::string, u64> g_slots;
u64 g_next_slot = 0x1000u;
u64 SlotOf(const std::string& path)
{
    const auto it = g_slots.find(path);
    if (it != g_slots.end())
        return it->second;
    return g_slots[path] = ++g_next_slot;
}
int g_fat_ops = 0;
int g_lookups = 0;
void (*g_on_lookup)() = nullptr; // models a session change while Files holds no lock
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    ++g_lookups;
    if (g_on_lookup != nullptr)
        g_on_lookup();
    const auto it = g_files.find(path);
    if (it == g_files.end())
        return false;
    if (out != nullptr)
    {
        out->attributes = (it->second == "<dir>") ? 0x10 : 0;
        out->size_bytes = (it->second == "<dir>") ? 0 : static_cast<u32>(it->second.size());
        out->slot_pos = SlotOf(path);
        out->slot_gen = 1;
    }
    return true;
}
// Reads the file whose incarnation `e` names (as the driver follows the
// entry, not the path).
i64 Fat32ReadFile(const Volume*, const DirEntry* e, void* out, u64 cap)
{
    for (const auto& slot : g_slots)
    {
        if (slot.second != e->slot_pos)
            continue;
        const auto it = g_files.find(slot.first);
        if (it == g_files.end() || it->second == "<dir>")
            return -1;
        const u64 n = (it->second.size() < cap) ? it->second.size() : cap;
        std::memcpy(out, it->second.data(), static_cast<size_t>(n));
        return static_cast<i64>(n);
    }
    return -1;
}
i64 Fat32ReadAt(const Volume*, const DirEntry* e, u64 offset, void* out, u64 cap)
{
    for (const auto& slot : g_slots)
    {
        if (slot.second != e->slot_pos)
            continue;
        const auto it = g_files.find(slot.first);
        if (it == g_files.end() || it->second == "<dir>")
            return -1;
        if (offset >= it->second.size())
            return 0;
        const u64 avail = it->second.size() - offset;
        const u64 n = (avail < cap) ? avail : cap;
        std::memcpy(out, it->second.data() + static_cast<size_t>(offset), static_cast<size_t>(n));
        return static_cast<i64>(n);
    }
    return -1;
}
bool Fat32DeleteAtPath(const Volume*, const char* path)
{
    ++g_fat_ops;
    g_slots.erase(path);
    return g_files.erase(path) == 1;
}
i64 Fat32CreateAtPath(const Volume*, const char* path, const void* data, u64 len)
{
    ++g_fat_ops;
    g_files[path] = (data != nullptr) ? std::string(static_cast<const char*>(data), static_cast<size_t>(len)) : "";
    g_slots[path] = ++g_next_slot;
    return static_cast<i64>(len);
}
// fat32.h Fat32RenameAtPathOverwriteIf: `allow` sees the source and an
// existing destination file; a veto changes nothing.
using Fat32MutationAllowFn = bool (*)(const Volume* v, const DirEntry& e, void* ctx);
enum class Fat32GuardedStatus : u8
{
    Ok,
    Vetoed,
    Failed,
};
Fat32GuardedStatus Fat32RenameAtPathOverwriteIf(const Volume* v, const char* src, const char* dst,
                                                Fat32MutationAllowFn allow, void* ctx)
{
    ++g_fat_ops;
    const auto from = g_files.find(src);
    if (from == g_files.end() || from->second == "<dir>")
        return Fat32GuardedStatus::Failed;
    DirEntry e{};
    e.slot_pos = SlotOf(src);
    e.slot_gen = 1;
    if (allow != nullptr && !allow(v, e, ctx))
        return Fat32GuardedStatus::Vetoed;
    const auto to = g_files.find(dst);
    if (to != g_files.end())
    {
        if (to->second == "<dir>")
            return Fat32GuardedStatus::Failed;
        e.slot_pos = SlotOf(dst);
        if (allow != nullptr && !allow(v, e, ctx))
            return Fat32GuardedStatus::Vetoed;
    }
    const std::string bytes = from->second;
    g_files.erase(src);
    g_slots.erase(src);
    g_files[dst] = bytes;
    g_slots[dst] = ++g_next_slot;
    return Fat32GuardedStatus::Ok;
}
bool Fat32RenameAtPath(const Volume*, const char* from, const char* to)
{
    ++g_fat_ops;
    const auto it = g_files.find(from);
    if (it == g_files.end() || g_files.count(to) != 0)
        return false;
    g_files[to] = it->second;
    g_files.erase(it);
    return true;
}
bool Fat32MkdirAtPath(const Volume*, const char* path)
{
    ++g_fat_ops;
    g_files[path] = "<dir>";
    return true;
}
} // namespace duetos::fs::fat32

namespace duetos::apps::trash
{
int g_empty_calls = 0;
int g_perm_deletes = 0;
u32 TrashEmpty(const duetos::fs::fat32::Volume*)
{
    ++g_empty_calls;
    return 1;
}
bool TrashPermDelete(const duetos::fs::fat32::Volume*, const char*)
{
    ++g_perm_deletes;
    return true;
}
bool TrashPermDeleteIf(const duetos::fs::fat32::Volume*, const char*, const duetos::fs::fat32::DirEntry*)
{
    ++g_perm_deletes;
    return true;
}
// The verbs the Files worker runs (trash.h): every one reports g_job_rc.
enum class MoveResult : u8
{
    Ok = 0,
    Collision = 1,
    Failed = 2,
    NotEmpty = 3,
    Blocked = 4,
    TooBig = 5,
    IntoItself = 6,
    Partial = 7,
    PathTooLong = 8,
};
using TreeScreenFn = bool (*)(const char* src_path, const char* dst_path, void* ctx);
MoveResult g_job_rc = MoveResult::Ok;
int g_job_verbs = 0;
// The screen predicate the Files worker handed a verb (L05 fix cycle 3):
// the canary / persistence rule for folder trees and for a restore target
// is only as good as the function passed here, so the fakes keep it.
struct ScreenSeen
{
    int calls = 0;
    TreeScreenFn fn = nullptr;
};
ScreenSeen g_restore_screen;
ScreenSeen g_dir_copy_screen;
ScreenSeen g_dir_move_screen;
ScreenSeen g_dir_remove_screen;
MoveResult SawScreen(ScreenSeen* seen, TreeScreenFn fn)
{
    ++seen->calls;
    seen->fn = fn;
    ++g_job_verbs;
    return g_job_rc;
}
MoveResult TrashMove(const duetos::fs::fat32::Volume*, const char*, const duetos::fs::fat32::DirEntry*)
{
    ++g_job_verbs;
    return g_job_rc;
}
MoveResult TrashMoveScreened(const duetos::fs::fat32::Volume*, const char*, const duetos::fs::fat32::DirEntry*,
                             TreeScreenFn screen, void* = nullptr)
{
    ++g_job_verbs;
    if (screen != nullptr && screen(nullptr, nullptr, nullptr))
        return MoveResult::Blocked;
    return g_job_rc;
}
MoveResult TrashRestoreScreened(const duetos::fs::fat32::Volume*, const char*, TreeScreenFn screen, void* = nullptr)
{
    return SawScreen(&g_restore_screen, screen);
}
MoveResult FileCopy(const duetos::fs::fat32::Volume*, const char*, const duetos::fs::fat32::DirEntry*, const char*)
{
    ++g_job_verbs;
    return g_job_rc;
}
MoveResult FileMove(const duetos::fs::fat32::Volume*, const char*, const duetos::fs::fat32::DirEntry*, const char*)
{
    ++g_job_verbs;
    return g_job_rc;
}
MoveResult DirCopy(const duetos::fs::fat32::Volume*, const char*, const duetos::fs::fat32::DirEntry*, const char*,
                   TreeScreenFn screen, void* = nullptr)
{
    return SawScreen(&g_dir_copy_screen, screen);
}
MoveResult DirMove(const duetos::fs::fat32::Volume*, const char*, const duetos::fs::fat32::DirEntry*, const char*,
                   TreeScreenFn screen, void* = nullptr)
{
    return SawScreen(&g_dir_move_screen, screen);
}
MoveResult DirRemoveTree(const duetos::fs::fat32::Volume*, const char*, const duetos::fs::fat32::DirEntry*,
                         TreeScreenFn screen, void* = nullptr)
{
    return SawScreen(&g_dir_remove_screen, screen);
}
} // namespace duetos::apps::trash

namespace duetos::security
{
std::string g_canary_path; // empty: no canary file
bool CanaryMatchesPath(const char* path)
{
    return !g_canary_path.empty() && g_canary_path == path;
}
bool CanaryMatchesSuspiciousExtension(const char*)
{
    return false;
}
enum class PersistenceMode : u8
{
    Allow,
    Deny,
};
PersistenceMode g_persist_mode = PersistenceMode::Allow;
std::string g_persist_path; // empty: no persistence-protected path
PersistenceMode PersistenceModeRead()
{
    return g_persist_mode;
}
bool PersistenceMatchesPath(const char* path)
{
    return !g_persist_path.empty() && g_persist_path == path;
}
} // namespace duetos::security

namespace duetos::apps::files
{
namespace fs = duetos::fs;
namespace ux
{
enum class RenameRejectReason : u8
{
    Ok,
    Invalid,
    Collision,
    PathOverflow,
    SameName,
    ReadOnlyFs,
};
constexpr u32 kFilesNameMaxLen = 63;
RenameRejectReason ValidateNewFilename(const char* name, u32 = kFilesNameMaxLen)
{
    return (name[0] == '?') ? RenameRejectReason::Invalid : RenameRejectReason::Ok;
}
const char* RenameRejectMessage(RenameRejectReason)
{
    return "rename rejected";
}
bool StrEqCi(const char* a, const char* b, u32 = 4096U)
{
    return std::strcmp(a, b) == 0;
}
RenameRejectReason ValidateRenameRequest(const char*, const char*, const char* const*, u32, bool, bool, bool, bool,
                                         bool, u32)
{
    return RenameRejectReason::Ok;
}
u32 ClampSelection(u32 sel, u32 count)
{
    return (count == 0) ? 0 : (sel < count ? sel : count - 1);
}
} // namespace ux
namespace fpath
{
enum class PathStatus : u8
{
    Ok,
    Invalid,
    InexactName,
};
bool NameMayBeTruncated(const char*, u32)
{
    return false;
}
} // namespace fpath
constexpr u32 kFatMax = 8;
constexpr u32 kFat32PathCap = 256;
constexpr u32 kMaxDepth = 4;
constexpr u32 kFatHistMax = 4;
enum class Mode : u8
{
    Ramfs,
    Fat32,
    Trash,
};
// Quick Look's own scrub is test_app_logout_scrub.cpp's subject.
struct QuickLookState
{
    char name[64];
};
struct QuickLookCacheKey
{
    char crumb[128];
};
QuickLookCacheKey g_ql_cache{};
#include "w3s_e3_files_pending_enum.inc"
struct FilesState
{
    Mode mode;
    Pending pending;
    char pending_ramfs_name[64];
    QuickLookState quick_look;
    duetos::fs::fat32::DirEntry fat_entries[kFatMax];
    u32 fat_count;
    u32 fat_depth;
    u32 fat_selection;
    duetos::fs::fat32::DirEntry trash_entries[kFatMax];
    u32 trash_count;
    u32 trash_selection;
    u32 pending_idx;
    Mode pending_mode;
    char pending_name[sizeof(duetos::fs::fat32::DirEntry::name)];
    u64 pending_slot_pos;
    u64 pending_slot_gen;
    // Folder path stack and back / forward history (ForgetRemovedFat32Dir).
    u32 fat_path_clusters[kMaxDepth];
    struct Fat32HistEntry
    {
        u32 cluster;
    };
    Fat32HistEntry fat_hist[kFatHistMax];
    u32 fat_hist_len;
    u32 fat_hist_pos;
};
FilesState g_state{};
int FilesNameCmpCi(const char* a, const char* b)
{
    auto lo = [](char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c; };
    while (*a != '\0' && *b != '\0')
    {
        const int d = static_cast<int>(lo(*a)) - static_cast<int>(lo(*b));
        if (d != 0)
            return d;
        ++a;
        ++b;
    }
    return static_cast<int>(lo(*a)) - static_cast<int>(lo(*b));
}
int g_rescans = 0;
void RescanTrash()
{
    ++g_rescans;
}
u32 ModeCount()
{
    return g_state.trash_count;
}
u32 FilteredToRaw(u32 vis_idx)
{
    return vis_idx;
}
bool RawToFiltered(u32 raw_idx, u32* vis_out)
{
    *vis_out = raw_idx;
    return true;
}
u32 Fat32CurrentCluster()
{
    return 2;
}
u32 StageFat32Entries(u32, u32, duetos::fs::fat32::DirEntry*, u32)
{
    return 0;
}
void CommitFat32Entries(const duetos::fs::fat32::DirEntry*, u32) {}
int g_trash_commits = 0;
u32 StageTrashEntries(duetos::fs::fat32::DirEntry*, u32)
{
    return 0;
}
void CommitTrashEntries(const duetos::fs::fat32::DirEntry*, u32)
{
    ++g_trash_commits;
}
int g_fat_rescans = 0;
void RescanFat32()
{
    ++g_fat_rescans;
}
u32 ModeSelection()
{
    return g_state.fat_selection;
}
void ModeSelectionSet(u32 v)
{
    g_state.fat_selection = v;
}
// The real clip slot (session binding, listed entry), compiled verbatim.
#include "w3s_e3_files_clip.inc"
// The folder being browsed, as a path prefix ("/" = the volume root).
std::string g_browsed_prefix = "/";
fpath::PathStatus BuildFat32EntryPath(const char* name, char* out, u32 out_cap, bool = true)
{
    std::snprintf(out, out_cap, "%s%s", g_browsed_prefix.c_str(), name);
    return fpath::PathStatus::Ok;
}
const char* PathStatusMessage(fpath::PathStatus, const char* overflow_msg)
{
    return overflow_msg;
}
int g_refreshes = 0;
void RefreshFat32OutsideLock(const char*)
{
    ++g_refreshes;
}
bool g_rename_active = false;
char g_rename_old_name[64] = {};
u32 g_rename_cluster = 2;
u32 g_rename_raw_row = 0;
enum class TrashJobKind : u8
{
    Move,
    Restore,
    Copy,
    MoveTo,
    RmDir,
};
struct TrashJob
{
    char path[256];
    char dst[256];
    TrashJobKind kind;
    duetos::fs::fat32::DirEntry expect;
};
struct TrashSlot
{
    int starts = 0;
    int finishes = 0;
    TrashJob last{};
    bool TryStart(const TrashJob& job)
    {
        ++starts;
        last = job;
        return true;
    }
    void Abort() {}
    const TrashJob& Current() const { return last; }
    void Finish() { ++finishes; }
};
TrashSlot g_trash_slot;
void TrashJobWorker(void*); // the real one, compiled below; SchedCreate never runs it
namespace sched
{
struct CreateResult
{
    bool created;
};
CreateResult SchedCreate(void (*)(void*), void*, const char*)
{
    return {true};
}
void SchedExit() {}
} // namespace sched
} // namespace duetos::apps::files

namespace duetos::apps::files
{
#include "w3s_e3_files_fat_allowed.inc"
#include "w3s_e3_files_fat_protected.inc"
#include "w3s_e3_files_pub_fat_allowed.inc"
#include "w3s_e3_files_pub_fat_protected.inc"
#include "w3s_e3_files_forget_dir.inc"
#include "w3s_e3_files_forget_tree.inc"
#include "w3s_e3_files_screen_new.inc"
#include "w3s_e3_files_screen_both.inc"
#include "w3s_e3_files_same_parent.inc"
#include "w3s_e3_files_trash_worker.inc"
#include "w3s_e3_files_kick_trash.inc"
#include "w3s_e3_files_clip_raw.inc"
#include "w3s_e3_files_paste.inc"
#include "w3s_e3_files_copy_selection.inc"
#include "w3s_e3_files_pub_paste.inc"
#include "w3s_e3_files_clear_pending.inc"
#include "w3s_e3_files_reset_logout.inc"
#include "w3s_e3_files_empty_trash.inc"
#include "w3s_e3_files_perm_delete.inc"
#include "w3s_e3_files_create_entry.inc"
#include "w3s_e3_files_rename_result.inc"
} // namespace duetos::apps::files

namespace
{
void TestFilesFatMutationNeedsAdmin()
{
    using namespace duetos::apps::files;
    ResetCommon();
    duetos::apps::trash::g_empty_calls = 0;
    g_trash_slot.starts = 0;
    AsGuest();
    EmptyTrashAll();
    EXPECT_EQ(duetos::apps::trash::g_empty_calls, 0);
    EXPECT_FALSE(KickTrashJob(TrashJobKind::Move, "/A.TXT", nullptr));
    EXPECT_FALSE(KickTrashJob(TrashJobKind::Restore, "A.TXT", nullptr));
    // L05: paste (copy / move) and folder delete share the same admin gate.
    EXPECT_FALSE(KickTrashJob(TrashJobKind::Copy, "/A.TXT", nullptr, "/SUB/A.TXT"));
    EXPECT_FALSE(KickTrashJob(TrashJobKind::MoveTo, "/A.TXT", nullptr, "/SUB/A.TXT"));
    EXPECT_FALSE(KickTrashJob(TrashJobKind::RmDir, "/SUB", nullptr));
    EXPECT_EQ(g_trash_slot.starts, 0);

    AsSerialAdmin();
    EmptyTrashAll();
    EXPECT_EQ(duetos::apps::trash::g_empty_calls, 0);

    AsLocalAdmin();
    EmptyTrashAll();
    EXPECT_EQ(duetos::apps::trash::g_empty_calls, 1);
    EXPECT_TRUE(KickTrashJob(TrashJobKind::Move, "/A.TXT", nullptr));
    EXPECT_EQ(g_trash_slot.starts, 1);
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);
}

void TestFilesPermDeleteNeedsAdmin()
{
    using namespace duetos::apps::files;
    ResetCommon();
    duetos::apps::trash::g_perm_deletes = 0;
    g_state.trash_count = 1;
    g_state.trash_selection = 0;
    g_state.pending_idx = 0;
    g_state.pending_mode = Mode::Trash;
    g_state.trash_entries[0].slot_pos = 42;
    g_state.trash_entries[0].slot_gen = 7;
    g_state.pending_slot_pos = 42;
    g_state.pending_slot_gen = 7;
    std::strcpy(g_state.pending_name, "OLD.TXT");
    std::strcpy(g_state.trash_entries[0].name, "OLD.TXT");
    AsGuest();
    EXPECT_TRUE(PermDeleteSelectedTrash()); // handled: refused with a toast
    AsSerialAdmin();
    EXPECT_TRUE(PermDeleteSelectedTrash());
    EXPECT_EQ(duetos::apps::trash::g_perm_deletes, 0);
    AsLocalAdmin();
    EXPECT_TRUE(PermDeleteSelectedTrash());
    EXPECT_EQ(duetos::apps::trash::g_perm_deletes, 1);
    // db:s03:02: slot_pos == 0 or out-of-range pending_idx must fail closed.
    duetos::apps::trash::g_perm_deletes = 0;
    g_state.pending_slot_pos = 0;
    g_state.pending_slot_gen = 0;
    EXPECT_TRUE(PermDeleteSelectedTrash());
    EXPECT_EQ(duetos::apps::trash::g_perm_deletes, 0);
    g_state.pending_slot_pos = 42;
    g_state.pending_slot_gen = 7;
    g_state.pending_idx = 5;
    EXPECT_TRUE(PermDeleteSelectedTrash());
    EXPECT_EQ(duetos::apps::trash::g_perm_deletes, 0);
}

// rv-4: the two-step delete prompt is armed without an admin check, and its
// confirm checks only the session current at that moment. Armed by one user
// and left behind the gate, it was committed by the next user's first 'y'.
void TestFilesArmedDeleteDoesNotOutliveItsSession()
{
    using namespace duetos::apps::files;
    ResetCommon();
    duetos::apps::trash::g_perm_deletes = 0;
    g_state.trash_count = 1;
    g_state.trash_selection = 0;
    g_state.pending = Pending::PermDeleteFromTrash;
    g_state.pending_idx = 0;
    g_state.pending_mode = Mode::Trash;
    g_state.trash_entries[0].slot_pos = 42;
    g_state.trash_entries[0].slot_gen = 7;
    g_state.pending_slot_pos = 42;
    g_state.pending_slot_gen = 7;
    std::strcpy(g_state.pending_name, "OLD.TXT");
    std::strcpy(g_state.trash_entries[0].name, "OLD.TXT");
    AsGuest();
    FilesResetForLogout(); // the desktop is handed to the next user
    AsLocalAdmin();
    EXPECT_TRUE(g_state.pending == Pending::None);
    EXPECT_TRUE(g_state.pending_name[0] == '\0');
    (void)PermDeleteSelectedTrash(); // the admin's 'y': nothing is armed, nothing to handle
    EXPECT_EQ(duetos::apps::trash::g_perm_deletes, 0);
    g_state.trash_count = 0;
}

void TestFilesCreateNeedsAdmin()
{
    namespace fat = duetos::fs::fat32;
    using duetos::drivers::video::DialogResult;
    using namespace duetos::apps::files;
    ResetCommon();
    fat::g_files.clear();
    AsGuest();
    CreateFat32EntryFromDialog(DialogResult::Ok, "NEW.TXT", false);
    CreateFat32EntryFromDialog(DialogResult::Ok, "DIR", true);
    AsSerialAdmin();
    CreateFat32EntryFromDialog(DialogResult::Ok, "NEW.TXT", false);
    EXPECT_TRUE(fat::g_files.empty());
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);
    AsLocalAdmin();
    CreateFat32EntryFromDialog(DialogResult::Ok, "NEW.TXT", false);
    CreateFat32EntryFromDialog(DialogResult::Ok, "DIR", true);
    EXPECT_EQ(fat::g_files.count("/NEW.TXT"), static_cast<size_t>(1));
    EXPECT_EQ(fat::g_files["/DIR"], std::string("<dir>"));
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);
}

void ArmRename(const char* old_name)
{
    using namespace duetos::apps::files;
    g_state.mode = Mode::Fat32;
    g_state.fat_count = 1;
    std::strcpy(g_state.fat_entries[0].name, old_name);
    g_state.fat_entries[0].attributes = 0;
    g_rename_active = true;
    g_rename_raw_row = 0;
    g_rename_cluster = Fat32CurrentCluster();
    std::strcpy(g_rename_old_name, old_name);
}

void TestFilesRenameNeedsAdmin()
{
    namespace fat = duetos::fs::fat32;
    using duetos::drivers::video::DialogResult;
    using namespace duetos::apps::files;
    ResetCommon();
    fat::g_files.clear();
    fat::g_files["/A.TXT"] = "a";
    fat::g_lookups = 0;
    AsGuest();
    ArmRename("A.TXT");
    OnFat32RenameDialogResult(DialogResult::Ok, "B.TXT", nullptr);
    EXPECT_FALSE(g_rename_active);
    EXPECT_EQ(fat::g_lookups, 0); // refused under the lock, before any FAT32 work
    AsSerialAdmin();
    ArmRename("A.TXT");
    OnFat32RenameDialogResult(DialogResult::Ok, "B.TXT", nullptr);
    EXPECT_EQ(fat::g_files.count("/A.TXT"), static_cast<size_t>(1));
    EXPECT_EQ(fat::g_files.count("/B.TXT"), static_cast<size_t>(0));
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);
    AsLocalAdmin();
    ArmRename("A.TXT");
    OnFat32RenameDialogResult(DialogResult::Ok, "B.TXT", nullptr);
    EXPECT_EQ(fat::g_files.count("/A.TXT"), static_cast<size_t>(0));
    EXPECT_EQ(fat::g_files.count("/B.TXT"), static_cast<size_t>(1));
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);

    // The admin logs out while the lock is dropped for the FAT32 work: the
    // re-check at the mutation refuses.
    ArmRename("B.TXT");
    fat::g_on_lookup = []() { AsGuest(); };
    OnFat32RenameDialogResult(DialogResult::Ok, "C.TXT", nullptr);
    fat::g_on_lookup = nullptr;
    EXPECT_EQ(fat::g_files.count("/B.TXT"), static_cast<size_t>(1));
    EXPECT_EQ(fat::g_files.count("/C.TXT"), static_cast<size_t>(0));
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);
}

// L05: RENAME on a folder row is handed to the Files worker, which screens the
// whole tree and then renames the folder in place. It never takes the
// regular-file rename path, and it needs the same admin rule.
void TestFilesFolderRenameGoesToWorker()
{
    namespace fat = duetos::fs::fat32;
    using duetos::drivers::video::DialogResult;
    using namespace duetos::apps::files;
    ResetCommon();
    fat::g_files.clear();
    fat::g_files["/DIR"] = "<dir>";
    g_trash_slot.starts = 0;

    AsGuest();
    ArmRename("DIR");
    g_state.fat_entries[0].attributes = 0x10;
    OnFat32RenameDialogResult(DialogResult::Ok, "DIR2", nullptr);
    EXPECT_EQ(g_trash_slot.starts, 0);

    AsLocalAdmin();
    ArmRename("DIR");
    g_state.fat_entries[0].attributes = 0x10;
    OnFat32RenameDialogResult(DialogResult::Ok, "DIR2", nullptr);
    EXPECT_EQ(g_trash_slot.starts, 1); // pre-fix: renamed inline as if it were a file
    EXPECT_TRUE(g_trash_slot.last.kind == TrashJobKind::MoveTo);
    EXPECT_EQ(std::strcmp(g_trash_slot.last.path, "/DIR"), 0);
    EXPECT_EQ(std::strcmp(g_trash_slot.last.dst, "/DIR2"), 0);
    EXPECT_TRUE((g_trash_slot.last.expect.attributes & 0x10) != 0);
    // Nothing was renamed on this thread; the worker does the move.
    EXPECT_EQ(fat::g_files.count("/DIR"), static_cast<size_t>(1));
    EXPECT_EQ(fat::g_files.count("/DIR2"), static_cast<size_t>(0));
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);
    g_state.fat_entries[0].attributes = 0;
}

// One worker run of a folder job on /A/SRC (cluster 50) while the user is
// browsing /A/SRC/SUB (path stack 50 -> 77) with one history entry.
void RunFolderJob(duetos::apps::files::TrashJobKind kind, const char* dst, duetos::apps::trash::MoveResult rc)
{
    using namespace duetos::apps::files;
    ResetCommon();
    g_refreshes = 0;
    g_trash_commits = 0;
    g_fat_rescans = 0;
    g_trash_slot.finishes = 0;
    g_state.mode = Mode::Fat32;
    g_state.fat_depth = 2;
    g_state.fat_path_clusters[0] = 50;
    g_state.fat_path_clusters[1] = 77;
    g_state.fat_hist[0].cluster = 77;
    g_state.fat_hist_len = 1;
    g_state.fat_hist_pos = 0;
    TrashJob job{};
    std::strcpy(job.path, "/A/SRC");
    std::strcpy(job.dst, dst);
    job.kind = kind;
    job.expect.attributes = 0x10;
    job.expect.first_cluster = 50;
    g_trash_slot.last = job;
    g_clip.live = true;
    g_clip.cut = true;
    std::strcpy(g_clip.path, "/A/SRC");
    duetos::apps::trash::g_job_rc = rc;
    TrashJobWorker(nullptr);
    duetos::apps::trash::g_job_rc = duetos::apps::trash::MoveResult::Ok;
}

std::string LastToast()
{
    const auto& shown = duetos::drivers::video::g_notes_shown;
    return shown.empty() ? std::string() : shown.back();
}

// L05 fix cycle 1: a folder delete that stops part-way has already taken
// entries and subfolders away (trash.cpp TreeRemoveHeld), and a folder move
// that the device failed shows under both names. Files must list again and drop every path-stack /
// history frame that may point at a freed cluster, and say what is left.
// Pre-fix the worker did that only on Ok: the listing stayed stale and the
// toast was the plain "failed" one.
void TestFilesWorkerRelistsAfterPartialFolderRemove()
{
    using namespace duetos::apps::files;
    using duetos::apps::trash::MoveResult;

    RunFolderJob(TrashJobKind::RmDir, "", MoveResult::Partial);
    EXPECT_EQ(g_refreshes, 1);
    EXPECT_EQ(g_trash_commits, 1);
    EXPECT_EQ(g_state.fat_depth, 0u); // out of the half-removed tree
    EXPECT_EQ(g_state.fat_hist_len, 0u);
    EXPECT_EQ(g_fat_rescans, 1);
    EXPECT_EQ(LastToast(), std::string("delete: stopped part-way - part of the folder is left"));
    EXPECT_EQ(g_trash_slot.finishes, 1);
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);

    // A move the device failed: one folder under two names.
    RunFolderJob(TrashJobKind::MoveTo, "/B/SRC", MoveResult::Partial);
    EXPECT_EQ(g_refreshes, 1);
    EXPECT_EQ(g_state.fat_depth, 0u);
    EXPECT_EQ(g_state.fat_hist_len, 0u);
    EXPECT_FALSE(g_clip.live); // a second paste would only collide
    EXPECT_EQ(LastToast(), std::string("disk error: folder shows twice, disk is read-only until restart"));

    // A rename (same parent) says so, instead of "rename failed".
    RunFolderJob(TrashJobKind::MoveTo, "/A/NEW", MoveResult::Partial);
    EXPECT_EQ(g_refreshes, 1);
    EXPECT_EQ(LastToast(), std::string("disk error: folder shows twice, disk is read-only until restart"));

    // A refusal before anything changed leaves the view where it was.
    RunFolderJob(TrashJobKind::RmDir, "", MoveResult::Failed);
    EXPECT_EQ(g_refreshes, 0);
    EXPECT_EQ(g_trash_commits, 0);
    EXPECT_EQ(g_state.fat_depth, 2u);
    EXPECT_EQ(g_state.fat_hist_len, 1u);
    EXPECT_EQ(LastToast(), std::string("delete: folder delete failed"));
    RunFolderJob(TrashJobKind::MoveTo, "/B/SRC", MoveResult::Blocked);
    EXPECT_EQ(g_refreshes, 0);
    EXPECT_EQ(g_state.fat_depth, 2u);
    EXPECT_TRUE(g_clip.live);

    // Success is unchanged.
    RunFolderJob(TrashJobKind::RmDir, "", MoveResult::Ok);
    EXPECT_EQ(g_refreshes, 1);
    EXPECT_EQ(g_state.fat_depth, 0u);
    EXPECT_EQ(LastToast(), std::string("folder deleted"));
    EXPECT_EQ(g_trash_slot.finishes, 1);

    g_state.fat_depth = 0;
    g_state.fat_hist_len = 0;
    g_clip.live = false;
}

// L05 fix cycle 3: this lane made a folder delete recursive and added
// folder copy / move, so "a folder holding a canary or persistence-protected
// entry is not deleted or moved, and nothing is copied or restored into a
// protected path" is pinned where Files wires it: the worker must hand each
// verb the right predicate (TreeScreenNewPath / TreeScreenBothPaths, both
// compiled from files.cpp). Passing nullptr, or a predicate that lets
// everything through, fails this test.
void TestFilesWorkerScreensFolderVerbsAndRestore()
{
    namespace sec = duetos::security;
    namespace trash = duetos::apps::trash;
    using namespace duetos::apps::files;
    using trash::MoveResult;
    constexpr const char kCanary[] = "/A/SRC/SEED.DAT";     // a canary inside the folder
    constexpr const char kPlain[] = "/A/SRC/PLAIN.TXT";     // an ordinary entry
    constexpr const char kGuarded[] = "/B/SRC/AUTORUN.INF"; // persistence-protected (Deny mode)
    constexpr const char kFree[] = "/B/SRC/PLAIN.TXT";      // an ordinary place
    sec::g_canary_path = kCanary;
    sec::g_persist_path = kGuarded;
    sec::g_persist_mode = sec::PersistenceMode::Deny;
    trash::g_restore_screen = trash::ScreenSeen{};
    trash::g_dir_copy_screen = trash::ScreenSeen{};
    trash::g_dir_move_screen = trash::ScreenSeen{};
    trash::g_dir_remove_screen = trash::ScreenSeen{};

    // Folder delete: an entry that may not be taken away stops it.
    RunFolderJob(TrashJobKind::RmDir, "", MoveResult::Ok);
    const trash::TreeScreenFn remove_fn = trash::g_dir_remove_screen.fn;
    EXPECT_EQ(trash::g_dir_remove_screen.calls, 1);
    EXPECT_TRUE(remove_fn != nullptr);
    if (remove_fn != nullptr)
    {
        EXPECT_TRUE(remove_fn(kCanary, nullptr, nullptr));
        EXPECT_TRUE(remove_fn(kGuarded, nullptr, nullptr));
        EXPECT_FALSE(remove_fn(kPlain, nullptr, nullptr));
        EXPECT_TRUE(remove_fn(kPlain, kGuarded, nullptr));
    }

    // Folder move (and rename): neither a protected source entry nor a
    // protected new path.
    RunFolderJob(TrashJobKind::MoveTo, "/B/SRC", MoveResult::Ok);
    const trash::TreeScreenFn move_fn = trash::g_dir_move_screen.fn;
    EXPECT_EQ(trash::g_dir_move_screen.calls, 1);
    EXPECT_TRUE(move_fn != nullptr);
    if (move_fn != nullptr)
    {
        EXPECT_TRUE(move_fn(kCanary, kFree, nullptr));
        EXPECT_TRUE(move_fn(kPlain, kGuarded, nullptr));
        EXPECT_TRUE(move_fn(kPlain, kCanary, nullptr));
        EXPECT_FALSE(move_fn(kPlain, kFree, nullptr));
    }

    // Folder copy only writes: reading a canary is fine, a protected new
    // path is not.
    RunFolderJob(TrashJobKind::Copy, "/B/SRC", MoveResult::Ok);
    const trash::TreeScreenFn copy_fn = trash::g_dir_copy_screen.fn;
    EXPECT_EQ(trash::g_dir_copy_screen.calls, 1);
    EXPECT_TRUE(copy_fn != nullptr);
    if (copy_fn != nullptr)
    {
        EXPECT_FALSE(copy_fn(kCanary, kFree, nullptr));
        EXPECT_TRUE(copy_fn(kPlain, kGuarded, nullptr));
        EXPECT_TRUE(copy_fn(kPlain, kCanary, nullptr));
        EXPECT_FALSE(copy_fn(kPlain, kFree, nullptr));
    }

    // Restore: the target comes from the item's origin record, so it gets
    // the rule a paste target gets. Pre-fix the worker called the
    // unscreened TrashRestore.
    RunFolderJob(TrashJobKind::Restore, "", MoveResult::Ok);
    const trash::TreeScreenFn restore_fn = trash::g_restore_screen.fn;
    EXPECT_EQ(trash::g_restore_screen.calls, 1);
    EXPECT_TRUE(restore_fn != nullptr);
    if (restore_fn != nullptr)
    {
        EXPECT_TRUE(restore_fn("TRASH/AUTORUN.INF", kGuarded, nullptr));
        EXPECT_TRUE(restore_fn("TRASH/SEED.DAT", kCanary, nullptr));
        EXPECT_FALSE(restore_fn("TRASH/PLAIN.TXT", kFree, nullptr));
    }
    EXPECT_EQ(LastToast(), std::string("restored"));
    // A refused restore says why and where the item is; nothing is listed again.
    RunFolderJob(TrashJobKind::Restore, "", MoveResult::Blocked);
    EXPECT_EQ(LastToast(), std::string("restore: blocked (its old place is protected); still in trash"));
    EXPECT_EQ(g_refreshes, 0);
    EXPECT_EQ(g_trash_commits, 0);
    EXPECT_EQ(g_trash_slot.finishes, 1);

    // With persistence in Allow mode only the canary still counts.
    sec::g_persist_mode = sec::PersistenceMode::Allow;
    if (move_fn != nullptr && copy_fn != nullptr)
    {
        EXPECT_FALSE(move_fn(kPlain, kGuarded, nullptr));
        EXPECT_FALSE(copy_fn(kPlain, kGuarded, nullptr));
        EXPECT_TRUE(move_fn(kCanary, kFree, nullptr));
    }

    // A rename that changes letter case only is an ordinary one.
    RunFolderJob(TrashJobKind::MoveTo, "/A/src", MoveResult::Ok);
    EXPECT_EQ(LastToast(), std::string("folder renamed"));
    EXPECT_EQ(g_refreshes, 1);
    // A folder whose entries would get too long a path: said as such.
    RunFolderJob(TrashJobKind::MoveTo, "/A/LONG", MoveResult::PathTooLong);
    EXPECT_EQ(LastToast(), std::string("folder: a path inside would be too long; nothing changed"));
    EXPECT_EQ(g_refreshes, 0);
    RunFolderJob(TrashJobKind::MoveTo, "/A/SRC/SUB/SRC", MoveResult::IntoItself);
    EXPECT_EQ(LastToast(), std::string("paste: a folder cannot go inside itself"));

    sec::g_canary_path.clear();
    sec::g_persist_path.clear();
    g_state.fat_depth = 0;
    g_state.fat_hist_len = 0;
    g_clip = FilesClip{};
}

// L05 fix cycle 4: a single-file copy / move is screened once more by the
// worker (PasteFat32 screened it when the job was queued; the persistence
// mode may have changed since). A refusal runs no trash verb, changes no
// listing and says so with the paste text; an allowed job still runs.
void RunFileJob(duetos::apps::files::TrashJobKind kind, const char* path, const char* dst)
{
    using namespace duetos::apps::files;
    ResetCommon();
    g_refreshes = 0;
    g_trash_commits = 0;
    g_trash_slot.finishes = 0;
    g_state.mode = Mode::Fat32;
    g_state.fat_depth = 0;
    g_state.fat_hist_len = 0;
    TrashJob job{};
    std::strcpy(job.path, path);
    std::strcpy(job.dst, dst);
    job.kind = kind;
    job.expect.attributes = 0x20;
    job.expect.first_cluster = 60;
    g_trash_slot.last = job;
    g_clip = FilesClip{};
    duetos::apps::trash::g_job_rc = duetos::apps::trash::MoveResult::Ok;
    TrashJobWorker(nullptr);
}

void TestFilesWorkerScreensSingleFileAgain()
{
    namespace sec = duetos::security;
    namespace trash = duetos::apps::trash;
    using namespace duetos::apps::files;
    const char* const kBlockedPaste = "paste: blocked (protected or canary path)";
    sec::g_canary_path = "/A/SEED.DAT";
    sec::g_persist_path = "/B/AUTORUN.INF";
    sec::g_persist_mode = sec::PersistenceMode::Deny;
    trash::g_job_verbs = 0;

    // Copy into a protected path: refused before any verb.
    RunFileJob(TrashJobKind::Copy, "/A/PLAIN.TXT", "/B/AUTORUN.INF");
    EXPECT_EQ(trash::g_job_verbs, 0);
    EXPECT_EQ(LastToast(), std::string(kBlockedPaste));
    EXPECT_EQ(g_refreshes, 0);
    EXPECT_EQ(g_trash_commits, 0);
    EXPECT_EQ(g_trash_slot.finishes, 1);
    // Move into a protected path, and move of a canary file away.
    RunFileJob(TrashJobKind::MoveTo, "/A/PLAIN.TXT", "/B/AUTORUN.INF");
    EXPECT_EQ(trash::g_job_verbs, 0);
    EXPECT_EQ(LastToast(), std::string(kBlockedPaste));
    RunFileJob(TrashJobKind::MoveTo, "/A/SEED.DAT", "/B/PLAIN.TXT");
    EXPECT_EQ(trash::g_job_verbs, 0);
    EXPECT_EQ(LastToast(), std::string(kBlockedPaste));
    EXPECT_EQ(g_refreshes, 0);

    // A copy only reads its source, so a canary source is fine; an
    // ordinary move runs too.
    RunFileJob(TrashJobKind::Copy, "/A/SEED.DAT", "/B/PLAIN.TXT");
    EXPECT_EQ(trash::g_job_verbs, 1);
    EXPECT_EQ(LastToast(), std::string("copied"));
    RunFileJob(TrashJobKind::MoveTo, "/A/PLAIN.TXT", "/B/PLAIN.TXT");
    EXPECT_EQ(trash::g_job_verbs, 2);
    EXPECT_EQ(LastToast(), std::string("moved"));

    // With persistence in Allow mode the protected path is writable again.
    sec::g_persist_mode = sec::PersistenceMode::Allow;
    RunFileJob(TrashJobKind::Copy, "/A/PLAIN.TXT", "/B/AUTORUN.INF");
    EXPECT_EQ(trash::g_job_verbs, 3);
    EXPECT_EQ(LastToast(), std::string("copied"));

    sec::g_canary_path.clear();
    sec::g_persist_path.clear();
    g_clip = FilesClip{};
}

// L05 fix cycle 3: the copy / cut selection names a file the previous user
// picked. A paste from another session already refuses it; the handover
// scrub (FilesResetForLogout, called by login.cpp ScrubDesktopState, which
// TestLogoutScrubsFilesClip drives) also wipes the path itself.
void TestFilesClipScrub()
{
    using namespace duetos::apps::files;
    g_clip = FilesClip{};
    g_clip.live = true;
    g_clip.cut = true;
    g_clip.session_generation = 77;
    std::memset(g_clip.path, 'S', sizeof(g_clip.path) - 1);
    g_clip.entry.first_cluster = 50;
    g_clip.entry.attributes = 0x10;
    FilesResetForLogout();
    EXPECT_FALSE(g_clip.live);
    EXPECT_FALSE(g_clip.cut);
    EXPECT_EQ(g_clip.session_generation, 0u);
    EXPECT_EQ(g_clip.entry.first_cluster, 0u);
    EXPECT_TRUE(g_clip.entry.attributes == 0);
    bool wiped = true;
    for (char c : g_clip.path)
        wiped = wiped && c == '\0';
    EXPECT_TRUE(wiped);
}

// The disk view lists /A.TXT (a file) and /DIR (a folder at cluster 50);
// the clip is empty, nothing is protected and no job has started.
void ListTwoForClip()
{
    namespace fat = duetos::fs::fat32;
    using namespace duetos::apps::files;
    ResetCommon();
    duetos::security::g_canary_path.clear();
    duetos::security::g_persist_path.clear();
    duetos::security::g_persist_mode = duetos::security::PersistenceMode::Allow;
    g_browsed_prefix = "/";
    g_clip = FilesClip{};
    g_trash_slot.starts = 0;
    g_trash_slot.last = TrashJob{};
    g_state.mode = Mode::Fat32;
    g_state.fat_count = 2;
    g_state.fat_selection = 0;
    g_state.fat_depth = 0;
    g_state.fat_entries[0] = fat::DirEntry{};
    std::strcpy(g_state.fat_entries[0].name, "A.TXT");
    g_state.fat_entries[0].slot_pos = 0x7001u;
    g_state.fat_entries[0].slot_gen = 4;
    g_state.fat_entries[1] = fat::DirEntry{};
    std::strcpy(g_state.fat_entries[1].name, "DIR");
    g_state.fat_entries[1].attributes = 0x10;
    g_state.fat_entries[1].first_cluster = 50;
}

// The user walks into /SUB (cluster 60), or deeper.
void BrowseInto(const char* prefix, u32 depth, u32 c0, u32 c1)
{
    using namespace duetos::apps::files;
    g_browsed_prefix = prefix;
    g_state.fat_depth = depth;
    g_state.fat_path_clusters[0] = c0;
    g_state.fat_path_clusters[1] = c1;
}

// L05 fix cycle 2: cut / copy / paste of a regular file. trash::FileCopy /
// FileMove take no screen (the worker only asks the rule once more before
// it calls them, TestFilesWorkerScreensSingleFileAgain), so ClipFat32Raw
// and PasteFat32 are where the canary / persistence-deny rule is first
// applied to a regular file, and the only place the clip is tied to the
// auth session that made it. Removing any of those checks in files.cpp fails this test.
void TestFilesClipAndPasteRules()
{
    using namespace duetos::apps::files;
    namespace sec = duetos::security;
    const char* const kBlockedPaste = "paste: blocked (protected or canary path)";

    // Cut of a canary file is refused: nothing is remembered.
    ListTwoForClip();
    AsLocalAdmin();
    sec::g_canary_path = "/A.TXT";
    EXPECT_TRUE(FilesCopySelection(/*cut=*/true));
    EXPECT_FALSE(g_clip.live);
    EXPECT_EQ(g_clip.path[0], '\0');
    EXPECT_EQ(LastToast(), std::string("cut: blocked (protected or canary file)"));
    // The same for a persistence-protected path, only while the rule is Deny.
    ListTwoForClip();
    sec::g_persist_path = "/A.TXT";
    sec::g_persist_mode = sec::PersistenceMode::Deny;
    EXPECT_TRUE(ClipFat32Raw(0, /*cut=*/true));
    EXPECT_FALSE(g_clip.live);
    sec::g_persist_mode = sec::PersistenceMode::Allow;
    EXPECT_TRUE(ClipFat32Raw(0, /*cut=*/true));
    EXPECT_TRUE(g_clip.live);

    // Paste into a protected destination is refused (canary, then
    // persistence Deny): no job starts and the clip is kept.
    ListTwoForClip();
    EXPECT_TRUE(FilesCopySelection(/*cut=*/false));
    EXPECT_TRUE(g_clip.live);
    EXPECT_FALSE(g_clip.cut);
    BrowseInto("/SUB/", 1, 60, 0);
    sec::g_canary_path = "/SUB/A.TXT";
    EXPECT_TRUE(FilesPaste());
    EXPECT_EQ(g_trash_slot.starts, 0);
    EXPECT_EQ(LastToast(), std::string(kBlockedPaste));
    EXPECT_TRUE(g_clip.live);
    sec::g_canary_path.clear();
    sec::g_persist_path = "/SUB/A.TXT";
    sec::g_persist_mode = sec::PersistenceMode::Deny;
    EXPECT_TRUE(PasteFat32());
    EXPECT_EQ(g_trash_slot.starts, 0);
    EXPECT_EQ(LastToast(), std::string(kBlockedPaste));

    // A cut source that became a canary after it was clipped stays put.
    ListTwoForClip();
    EXPECT_TRUE(FilesCopySelection(/*cut=*/true));
    EXPECT_TRUE(g_clip.live);
    BrowseInto("/SUB/", 1, 60, 0);
    sec::g_canary_path = "/A.TXT";
    EXPECT_TRUE(FilesPaste());
    EXPECT_EQ(g_trash_slot.starts, 0);
    EXPECT_EQ(LastToast(), std::string(kBlockedPaste));
    sec::g_canary_path.clear();

    // A clip made in another session (here: a second admin) is cleared and
    // refused; the path does not stay behind for the next user.
    ListTwoForClip();
    EXPECT_TRUE(FilesCopySelection(/*cut=*/false));
    EXPECT_EQ(g_clip.session_generation, duetos::core::g_session.generation);
    BrowseInto("/SUB/", 1, 60, 0);
    AsLocalAdmin();
    EXPECT_TRUE(FilesPaste());
    EXPECT_EQ(g_trash_slot.starts, 0);
    EXPECT_EQ(LastToast(), std::string("paste: clipboard was from another session"));
    EXPECT_FALSE(g_clip.live);
    EXPECT_EQ(g_clip.path[0], '\0');
    EXPECT_EQ(g_clip.entry.slot_pos, 0u);
    EXPECT_TRUE(FilesPaste());
    EXPECT_EQ(g_trash_slot.starts, 0);
    EXPECT_EQ(LastToast(), std::string("paste: nothing copied"));

    // A folder is not pasted into itself or into a folder inside it.
    ListTwoForClip();
    g_state.fat_selection = 1;
    EXPECT_TRUE(FilesCopySelection(/*cut=*/false));
    EXPECT_TRUE(g_clip.live);
    BrowseInto("/DIR/", 1, 50, 0);
    EXPECT_TRUE(FilesPaste());
    EXPECT_EQ(g_trash_slot.starts, 0);
    EXPECT_EQ(LastToast(), std::string("paste: a folder cannot go inside itself"));
    BrowseInto("/DIR/SUB/", 2, 50, 77);
    EXPECT_TRUE(FilesPaste());
    EXPECT_EQ(g_trash_slot.starts, 0);
    EXPECT_EQ(LastToast(), std::string("paste: a folder cannot go inside itself"));
    // Into another folder it goes to the worker with the listed entry.
    BrowseInto("/SUB/", 1, 60, 0);
    EXPECT_TRUE(FilesPaste());
    EXPECT_EQ(g_trash_slot.starts, 1);
    EXPECT_TRUE(g_trash_slot.last.kind == TrashJobKind::Copy);
    EXPECT_EQ(std::strcmp(g_trash_slot.last.path, "/DIR"), 0);
    EXPECT_EQ(std::strcmp(g_trash_slot.last.dst, "/SUB/DIR"), 0);
    EXPECT_EQ(g_trash_slot.last.expect.first_cluster, 50u);

    // Pasting where the file already is changes nothing.
    ListTwoForClip();
    EXPECT_TRUE(FilesCopySelection(/*cut=*/true));
    EXPECT_TRUE(FilesPaste());
    EXPECT_EQ(g_trash_slot.starts, 0);
    EXPECT_EQ(LastToast(), std::string("paste: already in this folder"));

    // A guest, a plain user and a COM1 admin may remember a file (nothing
    // touches the disk), but their paste starts no job.
    const struct
    {
        duetos::core::AuthRole role;
        duetos::core::AuthChannel channel;
    } kRefused[] = {{duetos::core::AuthRole::Guest, duetos::core::AuthChannel::Local},
                    {duetos::core::AuthRole::User, duetos::core::AuthChannel::Local},
                    {duetos::core::AuthRole::Admin, duetos::core::AuthChannel::Serial}};
    for (const auto& who : kRefused)
    {
        ListTwoForClip();
        duetos::core::SetSession(true, who.role, who.channel, "bob");
        EXPECT_TRUE(FilesCopySelection(/*cut=*/true));
        BrowseInto("/SUB/", 1, 60, 0);
        EXPECT_TRUE(FilesPaste());
        EXPECT_EQ(g_trash_slot.starts, 0);
        EXPECT_EQ(LastToast(), std::string("files: changing the disk requires admin"));
    }

    // A local admin: copy, then cut, reach the worker with the kind, the
    // source path, the destination in the browsed folder and the identity
    // of the listed entry.
    ListTwoForClip();
    AsLocalAdmin();
    EXPECT_TRUE(FilesCopySelection(/*cut=*/false));
    BrowseInto("/SUB/", 1, 60, 0);
    EXPECT_TRUE(FilesPaste());
    EXPECT_EQ(g_trash_slot.starts, 1);
    EXPECT_TRUE(g_trash_slot.last.kind == TrashJobKind::Copy);
    EXPECT_EQ(std::strcmp(g_trash_slot.last.path, "/A.TXT"), 0);
    EXPECT_EQ(std::strcmp(g_trash_slot.last.dst, "/SUB/A.TXT"), 0);
    EXPECT_EQ(g_trash_slot.last.expect.slot_pos, 0x7001u);
    EXPECT_EQ(g_trash_slot.last.expect.slot_gen, 4u);
    EXPECT_EQ(LastToast(), std::string("copying..."));
    ListTwoForClip();
    EXPECT_TRUE(FilesCopySelection(/*cut=*/true));
    EXPECT_TRUE(g_clip.cut);
    BrowseInto("/SUB/", 1, 60, 0);
    EXPECT_TRUE(FilesPaste());
    EXPECT_EQ(g_trash_slot.starts, 1);
    EXPECT_TRUE(g_trash_slot.last.kind == TrashJobKind::MoveTo);
    EXPECT_EQ(std::strcmp(g_trash_slot.last.path, "/A.TXT"), 0);
    EXPECT_EQ(std::strcmp(g_trash_slot.last.dst, "/SUB/A.TXT"), 0);
    EXPECT_EQ(g_trash_slot.last.expect.slot_pos, 0x7001u);
    EXPECT_EQ(LastToast(), std::string("moving..."));

    // Outside the disk view the keys are not Files' to handle.
    ListTwoForClip();
    g_state.mode = Mode::Trash;
    EXPECT_FALSE(FilesCopySelection(/*cut=*/false));
    EXPECT_FALSE(FilesPaste());
    EXPECT_FALSE(g_clip.live);
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);

    ListTwoForClip();
    g_state.fat_count = 0;
}
} // namespace

// ---------------------------------------------------------------
// E-S7 / E-S8: Notes per-user document and logout scrub.
// ---------------------------------------------------------------
#include "apps/notes_internal.h"
#include "apps/user_scope.h"

// The real per-user session lookup (user_scope.cpp), lifted: Notes' and
// Calendar's DesktopSessionUser delegate to it.
namespace duetos::core
{
[[noreturn]] void Panic(const char* msg, const char* detail)
{
    std::fprintf(stderr, "PANIC: %s (%s)\n", msg ? msg : "", detail ? detail : "");
    std::abort();
}
} // namespace duetos::core

namespace duetos::apps::user_scope
{
#include "w3s_e3_user_scope_session_user.inc"
bool RecoverFatBackup(const char*)
{
    return true;
}
bool CheckExistingDocOwner(const char* path, const char* expected_user)
{
    namespace fat = duetos::fs::fat32;
    const auto it = fat::g_files.find(path);
    if (it == fat::g_files.end() || it->second == "<dir>")
        return true;
    const char* body = nullptr;
    u32 body_len = 0;
    bool had_hdr = false;
    return VerifyAndStripDocOwner(expected_user, it->second.data(), static_cast<u32>(it->second.size()), &body,
                                  &body_len, &had_hdr);
}
bool FatWriteAtomic(const char* tmp, const char* dst, const char* data, u32 len)
{
    namespace fat = duetos::fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
        return false;
    fat::DirEntry e{};
    if (fat::Fat32LookupPath(v, tmp, &e))
        (void)fat::Fat32DeleteAtPath(v, tmp);
    if (fat::Fat32CreateAtPath(v, tmp, data, len) != static_cast<i64>(len))
        return false;
    if (fat::Fat32LookupPath(v, dst, &e) && !fat::Fat32DeleteAtPath(v, dst))
        return false;
    return fat::Fat32RenameAtPath(v, tmp, dst);
}
} // namespace duetos::apps::user_scope

namespace duetos::apps::notes
{
namespace detail
{
char g_buf[kBufCap] = {};
u32 g_len = 0;
u32 g_cursor = 0;
bool g_dirty = false;
i32 g_sel_anchor = kNoSelection;
DocState g_doc{};
u32 g_save_epoch = 0;
u32 g_save_refusals = 0;
#include "w3s_e3_notes_user_path.inc"
#include "w3s_e3_notes_desktop_user.inc"
#include "w3s_e3_notes_save_atomic.inc"
} // namespace detail

using detail::g_buf;
using detail::g_cursor;
using detail::g_dirty;
using detail::g_len;
using detail::g_sel_anchor;
using detail::kBufCap;
using detail::kNoSelection;

constexpr u32 kUndoCap = 16;
struct UndoFrame
{
    char buf[kBufCap];
    u32 len;
    u32 cursor;
    i32 sel_anchor;
    u64 tick;
    u32 save_epoch;
    bool dirty;
    bool barrier;
    detail::DocState doc;
};
UndoFrame g_undo[kUndoCap] = {};
u32 g_undo_count = 0;
constexpr u64 kUndoCoalesceTicks = 25;
char g_find_query[64] = {};
u32 g_find_query_len = 0;
bool g_find_bar_open = false;
bool g_find_bar_focused = false;
u32 g_view_top = 0;

duetos::drivers::video::WindowHandle NotesWindow()
{
    return duetos::drivers::video::kWindowInvalid;
}

// The load side, compiled verbatim (L05 fix cycle 2): the undo push, the
// FAT32 stage, the commit, the pending-load slot, the ask before unsaved
// edits are discarded and its dialog callback.
#include "w3s_e3_notes_push_undo.inc"
void AutoScrollIntoView() {}
#include "w3s_e3_notes_undo.inc"
#include "w3s_e3_notes_pending_load.inc"
namespace detail
{
#include "w3s_e3_notes_push_undo_snapshot.inc"
#include "w3s_e3_notes_stage_load.inc"
#include "w3s_e3_notes_apply_staged.inc"
#include "w3s_e3_notes_drop_pending_load.inc"
#include "w3s_e3_notes_announce_load.inc"
} // namespace detail
#include "w3s_e3_notes_on_replace_confirm.inc"
namespace detail
{
#include "w3s_e3_notes_replace_or_ask.inc"
} // namespace detail
#include "w3s_e3_notes_load_from_path.inc"

#include "w3s_e3_notes_save.inc"
#include "w3s_e3_notes_load.inc"
#include "w3s_e3_notes_load_file.inc"
#include "w3s_e3_notes_load_bytes.inc"
#include "w3s_e3_notes_on_drop.inc"

// The confirmed save of an opened file, compiled verbatim: the pending-save
// slot, the admin / protected-path gate, the ask, the dialog callback and
// the temp + guarded-rename write.
#include "w3s_e3_notes_pending_save.inc"
namespace detail
{
#include "w3s_e3_notes_drop_pending_save.inc"
#include "w3s_e3_notes_rebind_undo.inc"
} // namespace detail
#include "w3s_e3_notes_write_allowed.inc"
#include "w3s_e3_notes_announce_save.inc"
#include "w3s_e3_notes_on_save_confirm.inc"
#include "w3s_e3_notes_prompt_append.inc"
#include "w3s_e3_notes_ask_then_save.inc"
#include "w3s_e3_notes_overwrite_ctx.inc"
#include "w3s_e3_notes_allow_overwrite.inc"
#include "w3s_e3_notes_same_volume_path.inc"
namespace detail
{
#include "w3s_e3_notes_save_confirmed.inc"
} // namespace detail
#include "w3s_e3_notes_save_and_announce.inc"
#include "w3s_e3_notes_reset.inc"
} // namespace duetos::apps::notes

namespace
{
std::string ExpectedNotesPath(const char* user)
{
    char out[duetos::apps::user_scope::kUserScopePathCap] = {};
    (void)duetos::apps::user_scope::UserScopedPath("NOTES", user, false, out, sizeof(out));
    return std::string(out);
}
std::string Owned(const char* user, const char* body)
{
    return std::string("#duetos-owner:") + user + "\n" + body;
}

void SetNotesText(const char* text)
{
    using namespace duetos::apps::notes::detail;
    g_len = static_cast<u32>(std::strlen(text));
    std::memcpy(g_buf, text, g_len);
}

void TestNotesSavesPerUser()
{
    namespace fat = duetos::fs::fat32;
    using duetos::apps::notes::NotesLoad;
    using duetos::apps::notes::NotesSave;
    using duetos::core::AuthChannel;
    using duetos::core::AuthRole;
    fat::g_files.clear();
    fat::g_fat_ops = 0;

    // No session, or a COM1 session: the desktop has no user to save for.
    duetos::core::SetSession(false, AuthRole::Guest, AuthChannel::Local, "");
    SetNotesText("orphan");
    EXPECT_FALSE(NotesSave());
    duetos::core::SetSession(true, AuthRole::User, AuthChannel::Serial, "alice");
    EXPECT_FALSE(NotesSave());
    EXPECT_EQ(fat::g_fat_ops, 0);
    EXPECT_TRUE(fat::g_files.empty());

    // Each SetSession models a new session; the follow call binds the
    // (scrubbed) document to it before the user types.
    duetos::core::SetSession(true, AuthRole::User, AuthChannel::Local, "alice");
    (void)duetos::core::LoginDesktopFollowSession();
    SetNotesText("alice's notes");
    EXPECT_TRUE(NotesSave());
    duetos::core::SetSession(true, AuthRole::Guest, AuthChannel::Local, "bob");
    (void)duetos::core::LoginDesktopFollowSession();
    SetNotesText("bob was here");
    EXPECT_TRUE(NotesSave());
    // Each user writes only their own file; the shared NOTES.TXT is gone.
    EXPECT_EQ(fat::g_files.count("NOTES.TXT"), static_cast<size_t>(0));
    EXPECT_EQ(fat::g_files[ExpectedNotesPath("alice")], Owned("alice", "alice's notes"));
    EXPECT_EQ(fat::g_files[ExpectedNotesPath("bob")], Owned("bob", "bob was here"));
    EXPECT_EQ(fat::g_files[duetos::apps::notes::detail::kUserNotesDir], std::string("<dir>"));
    EXPECT_EQ(fat::g_files.size(), static_cast<size_t>(3)); // dir + two documents, no temp left

    // A name is any printable ASCII; it never becomes a path component.
    duetos::core::SetSession(true, AuthRole::User, AuthChannel::Local, "../a/b:c");
    (void)duetos::core::LoginDesktopFollowSession();
    EXPECT_TRUE(NotesSave());
    EXPECT_EQ(fat::g_files.count(ExpectedNotesPath("../a/b:c")), static_cast<size_t>(1));

    // The name is copied with its generation under one auth-lock hold
    // (AuthCurrentSessionUser): there is no window left in which a session
    // change lands during the copy and pairs one session's name with
    // another's, so no refusal path models it any more. The copy is the
    // session's own name, and a non-Local session yields nothing.
    {
        char who[duetos::core::kAuthNameMax] = {};
        EXPECT_TRUE(duetos::apps::notes::detail::DesktopSessionUser(who, sizeof(who)));
        EXPECT_EQ(std::string(who), std::string("../a/b:c"));
        duetos::core::SetSession(true, AuthRole::User, AuthChannel::Serial, "../a/b:c");
        EXPECT_FALSE(duetos::apps::notes::detail::DesktopSessionUser(who, sizeof(who)));
        EXPECT_EQ(std::string(who), std::string(""));
        duetos::core::SetSession(true, AuthRole::User, AuthChannel::Local, "../a/b:c");
    }

    // Ctrl+O loads the session user's own document (the real load path:
    // the previous user's buffer is scrubbed, so nothing is asked).
    duetos::core::SetSession(true, AuthRole::Guest, AuthChannel::Local, "bob");
    EXPECT_TRUE(NotesLoad());
    EXPECT_EQ(std::string(duetos::apps::notes::detail::g_buf, duetos::apps::notes::detail::g_len),
              std::string("bob was here"));
    EXPECT_TRUE(duetos::apps::notes::detail::g_doc.origin == duetos::apps::notes::detail::DocOrigin::UserNotes);

    // Alice is typing; bob runs `su bob` in the desktop Terminal and saves:
    // alice's text is dropped, never written to bob's document.
    duetos::core::SetSession(true, AuthRole::User, AuthChannel::Local, "alice");
    (void)duetos::core::LoginDesktopFollowSession();
    SetNotesText("alice secret");
    duetos::core::SetSession(true, AuthRole::Guest, AuthChannel::Local, "bob");
    EXPECT_FALSE(NotesSave());
    EXPECT_EQ(fat::g_files[ExpectedNotesPath("bob")], Owned("bob", "bob was here"));
    EXPECT_EQ(duetos::apps::notes::detail::g_len, 0u);
    EXPECT_EQ(duetos::apps::notes::detail::g_buf[0], '\0');
    // The document is bob's now: his next save goes through.
    SetNotesText("bob again");
    EXPECT_TRUE(NotesSave());
    EXPECT_EQ(fat::g_files[ExpectedNotesPath("bob")], Owned("bob", "bob again"));
}

// L05: a file opened from Files (or a lossy load) is never written into the
// user's own notes, with a live desktop session. On the unfixed NotesSave
// this wrote README's text over alice's document and reported success.
void TestNotesNeverSavesAnOpenedFileIntoUserNotes()
{
    namespace fat = duetos::fs::fat32;
    namespace nd = duetos::apps::notes::detail;
    using duetos::apps::notes::NotesSave;
    using duetos::core::AuthChannel;
    using duetos::core::AuthRole;
    fat::g_files.clear();
    duetos::core::SetSession(true, AuthRole::Admin, AuthChannel::Local, "alice");
    (void)duetos::core::LoginDesktopFollowSession();
    nd::g_doc = nd::DocState{};
    SetNotesText("alice's own notes");
    EXPECT_TRUE(NotesSave());
    const u32 epoch_after_own_save = nd::g_save_epoch;
    EXPECT_EQ(fat::g_files[ExpectedNotesPath("alice")], Owned("alice", "alice's own notes"));

    // Files opened README.TXT: the buffer now holds that file (External).
    fat::g_files["README.TXT"] = "readme body";
    nd::SetDocState(&nd::g_doc, nd::DocOrigin::External, "README.TXT", false);
    SetNotesText("readme body EDITED");
    const u32 refusals = nd::g_save_refusals;
    const int ops = fat::g_fat_ops;
    EXPECT_FALSE(NotesSave());
    EXPECT_EQ(nd::g_save_refusals, refusals + 1);
    EXPECT_EQ(fat::g_fat_ops, ops); // refused before any FAT32 work
    EXPECT_EQ(fat::g_files[ExpectedNotesPath("alice")], Owned("alice", "alice's own notes"));
    EXPECT_EQ(fat::g_files["README.TXT"], std::string("readme body"));
    EXPECT_EQ(nd::g_save_epoch, epoch_after_own_save);

    // L05: the same for a file Save can write back (opened from a FAT32
    // path). The unasked save still writes nothing, neither the file nor
    // the user's notes: that file is saved only after the Overwrite dialog.
    nd::SetDocFile(&nd::g_doc, "README.TXT", false, 0x2000u, 3u);
    EXPECT_TRUE(nd::SaveNeedsAsk(nd::g_doc) == nd::SaveAsk::OverwriteFile);
    EXPECT_FALSE(NotesSave());
    EXPECT_EQ(nd::g_save_refusals, refusals + 2);
    EXPECT_EQ(fat::g_fat_ops, ops);
    EXPECT_EQ(fat::g_files[ExpectedNotesPath("alice")], Owned("alice", "alice's own notes"));
    EXPECT_EQ(fat::g_files["README.TXT"], std::string("readme body"));

    // A truncated / filtered load of the user's own notes: refused too.
    nd::SetDocState(&nd::g_doc, nd::DocOrigin::UserNotes, nullptr, true);
    SetNotesText("first 4 KiB only");
    EXPECT_FALSE(NotesSave());
    EXPECT_EQ(nd::g_save_refusals, refusals + 3);
    EXPECT_EQ(fat::g_files[ExpectedNotesPath("alice")], Owned("alice", "alice's own notes"));

    // Ctrl+N (a new user document) saves normally again.
    nd::SetDocState(&nd::g_doc, nd::DocOrigin::UserNotes, nullptr, false);
    SetNotesText("fresh");
    EXPECT_TRUE(NotesSave());
    EXPECT_EQ(fat::g_files[ExpectedNotesPath("alice")], Owned("alice", "fresh"));
    EXPECT_EQ(nd::g_save_epoch, epoch_after_own_save + 1);

    // Logout scrubs the opened file's identity (live + every undo frame)
    // and the staged copy of a load still waiting on its dialog.
    nd::SetDocFile(&nd::g_doc, "SECRET/PLAN.TXT", true, 0x3000u, 9u);
    nd::SetDocState(&duetos::apps::notes::g_undo[3].doc, nd::DocOrigin::External, "SECRET/OLD.TXT", false);
    duetos::apps::notes::g_undo[3].dirty = true;
    duetos::apps::notes::g_pending_load.live = true;
    duetos::apps::notes::g_pending_load.len = 6;
    std::memcpy(duetos::apps::notes::g_pending_load.buf, "staged", 6);
    nd::SetDocState(&duetos::apps::notes::g_pending_load.doc, nd::DocOrigin::External, "SECRET/NEXT.TXT", false);
    duetos::apps::notes::g_pending_save.live = true;
    duetos::apps::notes::g_pending_save.doc = nd::g_doc;
    duetos::apps::notes::NotesResetForLogout();
    EXPECT_FALSE(nd::g_doc.writable);
    EXPECT_EQ(nd::g_doc.slot_pos, 0u);
    // A save waiting on its dialog holds the path: dropped with the session.
    EXPECT_FALSE(duetos::apps::notes::g_pending_save.live);
    EXPECT_EQ(duetos::apps::notes::g_pending_save.doc.path[0], '\0');
    EXPECT_TRUE(nd::g_doc.origin == nd::DocOrigin::UserNotes);
    EXPECT_FALSE(nd::g_doc.lossy);
    EXPECT_EQ(nd::g_doc.path[0], '\0');
    EXPECT_EQ(duetos::apps::notes::g_undo[3].doc.path[0], '\0');
    EXPECT_TRUE(duetos::apps::notes::g_undo[3].doc.origin == nd::DocOrigin::UserNotes);
    EXPECT_FALSE(duetos::apps::notes::g_undo[3].dirty);
    EXPECT_FALSE(duetos::apps::notes::g_pending_load.live);
    EXPECT_EQ(duetos::apps::notes::g_pending_load.buf[0], '\0');
    EXPECT_EQ(duetos::apps::notes::g_pending_load.len, 0u);
    EXPECT_EQ(duetos::apps::notes::g_pending_load.doc.path[0], '\0');
}

constexpr const char kOpened[] = "DOCS/README.TXT";
constexpr const char kOpenedBody[] = "readme body";
constexpr const char kEdited[] = "readme body EDITED";

std::string TempPathOf(const char* user)
{
    std::string p = ExpectedNotesPath(user);
    p.replace(p.size() - 3, 3, "TMP");
    return p;
}

// Session `name` / `role` on `channel` has DOCS/README.TXT open in Notes
// (opened from Files: External, writable, with the file's identity) and
// has edited it. Nothing is pending and no FAT32 write has been counted.
void OpenReadmeAndEdit(const char* name, duetos::core::AuthRole role, duetos::core::AuthChannel channel)
{
    namespace fat = duetos::fs::fat32;
    namespace nd = duetos::apps::notes::detail;
    ResetCommon();
    duetos::security::g_canary_path.clear();
    duetos::drivers::video::g_box = duetos::drivers::video::FakeBox{};
    fat::g_files.clear();
    fat::g_slots.clear();
    duetos::core::SetSession(true, role, channel, name);
    (void)duetos::core::LoginDesktopFollowSession(); // binds the (scrubbed) document to this session
    nd::DropPendingSave();
    fat::g_files[kOpened] = kOpenedBody;
    fat::DirEntry e{};
    EXPECT_TRUE(fat::Fat32LookupPath(fat::Fat32Volume(0), kOpened, &e));
    nd::SetDocFile(&nd::g_doc, kOpened, false, e.slot_pos, e.slot_gen);
    SetNotesText(kEdited);
    nd::g_dirty = true;
    fat::g_fat_ops = 0;
}

void Confirm(duetos::drivers::video::DialogResult result)
{
    const duetos::drivers::video::FakeBox& box = duetos::drivers::video::g_box;
    EXPECT_TRUE(box.cb != nullptr);
    if (box.cb != nullptr)
        box.cb(result, nullptr, box.user);
}

// Nothing reached the disk: no FAT32 mutation ran, the opened file holds
// its old bytes, and neither the user's notes nor a temp appeared.
void ExpectNothingWritten(const char* user)
{
    namespace fat = duetos::fs::fat32;
    EXPECT_EQ(fat::g_fat_ops, 0);
    EXPECT_EQ(fat::g_files[kOpened], std::string(kOpenedBody));
    EXPECT_EQ(fat::g_files.count(ExpectedNotesPath(user)), static_cast<size_t>(0));
    EXPECT_EQ(fat::g_files.count(TempPathOf(user)), static_cast<size_t>(0));
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);
}

// L05 fix cycle 1: saving an opened file back is a FAT32 write to a path
// the user picked, from the desktop. It follows Files' rule: a local-console
// admin, never a canary / persistence-protected path, checked when the
// dialog is asked for AND again at the write, for the same session and the
// same document. Removing either gate call in notes_persist.cpp
// (AskThenSave / OnSaveConfirm -> OpenedFileWriteAllowed) fails this test.
void TestNotesOpenedFileSaveBackNeedsAdmin()
{
    namespace fat = duetos::fs::fat32;
    namespace nd = duetos::apps::notes::detail;
    namespace video = duetos::drivers::video;
    using duetos::apps::notes::g_pending_save;
    using duetos::apps::notes::NotesSaveAndAnnounce;
    using duetos::core::AuthChannel;
    using duetos::core::AuthRole;
    using video::DialogResult;

    // A guest, a plain user and a COM1 admin get no dialog and no write.
    const struct
    {
        AuthRole role;
        AuthChannel channel;
    } kRefused[] = {{AuthRole::Guest, AuthChannel::Local},
                    {AuthRole::User, AuthChannel::Local},
                    {AuthRole::Admin, AuthChannel::Serial}};
    for (const auto& who : kRefused)
    {
        OpenReadmeAndEdit("bob", who.role, who.channel);
        EXPECT_FALSE(NotesSaveAndAnnounce());
        EXPECT_EQ(video::g_box.opens, 0);
        EXPECT_FALSE(g_pending_save.live);
        ExpectNothingWritten("bob");
        // The refusal names Notes and says how the text can be kept.
        EXPECT_EQ(LastToast(), std::string("notes: saving this file needs admin - Ctrl+N and paste to keep a copy"));
        EXPECT_TRUE(nd::g_dirty);
    }

    // A local admin is asked first; nothing is written until Overwrite.
    OpenReadmeAndEdit("alice", AuthRole::Admin, AuthChannel::Local);
    EXPECT_FALSE(NotesSaveAndAnnounce()); // asked, not saved yet
    EXPECT_EQ(video::g_box.opens, 1);
    EXPECT_EQ(video::g_box.title, std::string("OVERWRITE FILE?"));
    EXPECT_TRUE(video::g_box.body.find(kOpened) != std::string::npos);
    EXPECT_EQ(video::g_box.ok_label, std::string("Overwrite"));
    EXPECT_TRUE(g_pending_save.live);
    ExpectNothingWritten("alice");
    // Overwrite: the text lands in the opened file itself, not in the
    // user's NOTES/<hex>.TXT, and the staging temp is gone.
    Confirm(DialogResult::Ok);
    EXPECT_EQ(fat::g_files[kOpened], std::string(kEdited));
    EXPECT_EQ(fat::g_files.count(ExpectedNotesPath("alice")), static_cast<size_t>(0));
    EXPECT_EQ(fat::g_files.count(TempPathOf("alice")), static_cast<size_t>(0));
    EXPECT_FALSE(nd::g_dirty);
    EXPECT_FALSE(g_pending_save.live);
    EXPECT_EQ(LastToast(), std::string("notes: saved"));
    EXPECT_EQ(video::g_lock_depth, 0);
    // The document follows the file to its new identity: a second save
    // (asked again) goes through instead of "replaced on disk".
    SetNotesText("second edit");
    nd::g_dirty = true;
    EXPECT_FALSE(NotesSaveAndAnnounce());
    EXPECT_EQ(video::g_box.opens, 2);
    Confirm(DialogResult::Ok);
    EXPECT_EQ(fat::g_files[kOpened], std::string("second edit"));

    // Cancel writes nothing.
    OpenReadmeAndEdit("alice", AuthRole::Admin, AuthChannel::Local);
    EXPECT_FALSE(NotesSaveAndAnnounce());
    Confirm(DialogResult::Cancel);
    ExpectNothingWritten("alice");
    EXPECT_TRUE(nd::g_dirty);
    EXPECT_FALSE(g_pending_save.live);

    // Admin when asked, no longer admin at the write (the same session
    // slot, so only the gate at the commit can refuse): nothing written.
    OpenReadmeAndEdit("alice", AuthRole::Admin, AuthChannel::Local);
    EXPECT_FALSE(NotesSaveAndAnnounce());
    EXPECT_EQ(video::g_box.opens, 1);
    duetos::core::g_session.role = AuthRole::Guest;
    Confirm(DialogResult::Ok);
    ExpectNothingWritten("alice");
    EXPECT_TRUE(nd::g_dirty);
    EXPECT_FALSE(g_pending_save.live);

    // The session changed while the dialog was up (a guest logged in; then
    // a second admin): the confirm belongs to the old session.
    // It is dropped without a word: the new user gets no toast about a
    // save they never asked for (OnSaveConfirm's same-session term; without
    // it the refusal comes later, as "needs admin" / "save failed").
    OpenReadmeAndEdit("alice", AuthRole::Admin, AuthChannel::Local);
    EXPECT_FALSE(NotesSaveAndAnnounce());
    AsGuest();
    size_t toasts = video::g_notes_shown.size();
    Confirm(DialogResult::Ok);
    EXPECT_EQ(video::g_notes_shown.size(), toasts);
    EXPECT_FALSE(g_pending_save.live);
    ExpectNothingWritten("alice");
    ExpectNothingWritten("guest");
    OpenReadmeAndEdit("alice", AuthRole::Admin, AuthChannel::Local);
    EXPECT_FALSE(NotesSaveAndAnnounce());
    AsLocalAdmin(); // another admin's session: still not the one that asked
    toasts = video::g_notes_shown.size();
    Confirm(DialogResult::Ok);
    EXPECT_EQ(video::g_notes_shown.size(), toasts);
    EXPECT_FALSE(g_pending_save.live);
    ExpectNothingWritten("alice");
    ExpectNothingWritten("admin");

    // A canary / protected path is refused before the dialog ...
    // (The document path is bare, "DOCS/README.TXT"; the rule judges it
    // in the '/'-led spelling the registries use.)
    const std::string opened_led = std::string("/") + kOpened;
    OpenReadmeAndEdit("alice", AuthRole::Admin, AuthChannel::Local);
    duetos::security::g_canary_path = opened_led;
    EXPECT_FALSE(NotesSaveAndAnnounce());
    EXPECT_EQ(video::g_box.opens, 0);
    EXPECT_FALSE(g_pending_save.live);
    ExpectNothingWritten("alice");
    EXPECT_EQ(LastToast(), std::string("notes: save blocked (protected or canary path)"));
    // ... and at the write, when it became protected while the dialog was up.
    OpenReadmeAndEdit("alice", AuthRole::Admin, AuthChannel::Local);
    EXPECT_FALSE(NotesSaveAndAnnounce());
    EXPECT_EQ(video::g_box.opens, 1);
    duetos::security::g_canary_path = opened_led;
    Confirm(DialogResult::Ok);
    ExpectNothingWritten("alice");
    duetos::security::g_canary_path.clear();

    // Another document is live when the dialog is answered: neither file
    // is written.
    OpenReadmeAndEdit("alice", AuthRole::Admin, AuthChannel::Local);
    fat::g_files["DOCS/OTHER.TXT"] = "other body";
    EXPECT_FALSE(NotesSaveAndAnnounce());
    fat::DirEntry other{};
    EXPECT_TRUE(fat::Fat32LookupPath(fat::Fat32Volume(0), "DOCS/OTHER.TXT", &other));
    nd::SetDocFile(&nd::g_doc, "DOCS/OTHER.TXT", false, other.slot_pos, other.slot_gen);
    fat::g_fat_ops = 0;
    Confirm(DialogResult::Ok);
    ExpectNothingWritten("alice");
    EXPECT_EQ(fat::g_files["DOCS/OTHER.TXT"], std::string("other body"));

    // The path names a different file by the time of the write (deleted
    // and created again behind Notes): the newcomer is kept, no temp stays.
    OpenReadmeAndEdit("alice", AuthRole::Admin, AuthChannel::Local);
    EXPECT_FALSE(NotesSaveAndAnnounce());
    EXPECT_TRUE(fat::Fat32DeleteAtPath(fat::Fat32Volume(0), kOpened));
    (void)fat::Fat32CreateAtPath(fat::Fat32Volume(0), kOpened, "newcomer", 8);
    Confirm(DialogResult::Ok);
    EXPECT_EQ(fat::g_files[kOpened], std::string("newcomer"));
    EXPECT_EQ(fat::g_files.count(TempPathOf("alice")), static_cast<size_t>(0));
    EXPECT_TRUE(nd::g_dirty);
    EXPECT_EQ(LastToast(), std::string("notes: not saved - the file was replaced on disk since it was opened"));

    // An unknown identity (0: the lookup after an earlier save failed) is
    // no licence to overwrite whatever has the name now. Pre-fix
    // AllowOverwrite let this through.
    OpenReadmeAndEdit("alice", AuthRole::Admin, AuthChannel::Local);
    nd::g_doc.slot_pos = 0;
    nd::g_doc.slot_gen = 0;
    EXPECT_FALSE(NotesSaveAndAnnounce());
    EXPECT_EQ(video::g_box.opens, 1);
    Confirm(DialogResult::Ok);
    EXPECT_EQ(fat::g_files[kOpened], std::string(kOpenedBody));
    EXPECT_EQ(fat::g_files.count(TempPathOf("alice")), static_cast<size_t>(0));
    EXPECT_TRUE(nd::g_dirty);

    // A file deleted since it was opened is simply written again.
    OpenReadmeAndEdit("alice", AuthRole::Admin, AuthChannel::Local);
    EXPECT_FALSE(NotesSaveAndAnnounce());
    EXPECT_TRUE(fat::Fat32DeleteAtPath(fat::Fat32Volume(0), kOpened));
    Confirm(DialogResult::Ok);
    EXPECT_EQ(fat::g_files[kOpened], std::string(kEdited));
    EXPECT_FALSE(nd::g_dirty);

    // L05 fix cycle 3: the opened file is the session user's own staging
    // temp (NOTES/<8 hex>.TMP opened from Files, spelled as Files spells
    // it). Staging would delete it as a "stale temp" before the identity-
    // checked replace. Refused before any FAT32 call; pre-fix the opened
    // file was deleted and the text landed under another spelling.
    for (const bool files_spelling : {false, true})
    {
        OpenReadmeAndEdit("alice", AuthRole::Admin, AuthChannel::Local);
        const std::string own_tmp = TempPathOf("alice");
        fat::g_files[nd::kUserNotesDir] = "<dir>";
        fat::g_files[own_tmp] = "temp body";
        std::string opened_as = own_tmp;
        if (files_spelling)
        {
            for (char& c : opened_as)
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            opened_as = "/" + opened_as;
        }
        fat::DirEntry tmp_e{};
        EXPECT_TRUE(fat::Fat32LookupPath(fat::Fat32Volume(0), own_tmp.c_str(), &tmp_e));
        nd::SetDocFile(&nd::g_doc, opened_as.c_str(), false, tmp_e.slot_pos, tmp_e.slot_gen);
        fat::g_fat_ops = 0;
        EXPECT_FALSE(NotesSaveAndAnnounce());
        EXPECT_EQ(video::g_box.opens, 1);
        Confirm(DialogResult::Ok);
        EXPECT_EQ(fat::g_fat_ops, 0);
        EXPECT_EQ(fat::g_files[own_tmp], std::string("temp body"));
        EXPECT_EQ(fat::g_files.size(), static_cast<size_t>(3)); // DOCS/README.TXT, NOTES, the temp
        EXPECT_TRUE(nd::g_dirty);
        EXPECT_EQ(LastToast(),
                  std::string("notes: this is the save's own temp file - Ctrl+N and paste to keep a copy"));
        EXPECT_EQ(video::g_lock_depth, 0);
    }

    // A second Ctrl+S while the dialog is up asks nothing new.
    OpenReadmeAndEdit("alice", AuthRole::Admin, AuthChannel::Local);
    EXPECT_FALSE(NotesSaveAndAnnounce());
    EXPECT_FALSE(NotesSaveAndAnnounce());
    EXPECT_EQ(video::g_box.opens, 1);
    ExpectNothingWritten("alice");
    nd::DropPendingSave();

    // The user's own notes need no admin and no dialog.
    OpenReadmeAndEdit("bob", AuthRole::Guest, AuthChannel::Local);
    nd::g_doc = nd::DocState{};
    SetNotesText("bob's own");
    EXPECT_TRUE(NotesSaveAndAnnounce());
    EXPECT_EQ(video::g_box.opens, 0);
    EXPECT_EQ(fat::g_files[ExpectedNotesPath("bob")], Owned("bob", "bob's own"));
    EXPECT_EQ(fat::g_files[kOpened], std::string(kOpenedBody));

    nd::g_doc = nd::DocState{};
    nd::g_dirty = false;
    fat::g_files.clear();
    fat::g_slots.clear();
}

constexpr const char kUnsaved[] = "unsaved words";

std::string NotesText()
{
    namespace nd = duetos::apps::notes::detail;
    return std::string(nd::g_buf, nd::g_len);
}

// Session `name` (a plain local user: loading needs no admin) has typed
// kUnsaved into its own notes and not saved. DOCS/README.TXT exists.
void TypeUnsaved(const char* name)
{
    namespace fat = duetos::fs::fat32;
    namespace nd = duetos::apps::notes::detail;
    ResetCommon();
    duetos::drivers::video::g_box = duetos::drivers::video::FakeBox{};
    fat::g_files.clear();
    fat::g_slots.clear();
    duetos::core::SetSession(true, duetos::core::AuthRole::User, duetos::core::AuthChannel::Local, name);
    (void)duetos::core::LoginDesktopFollowSession(); // binds the (scrubbed) document to this session
    nd::DropPendingLoad();
    nd::DropPendingSave();
    nd::g_doc = nd::DocState{};
    duetos::apps::notes::g_undo_count = 0;
    SetNotesText(kUnsaved);
    nd::g_dirty = true;
    fat::g_files[kOpened] = kOpenedBody;
}

// The unsaved text is still the live document, untouched.
void ExpectUnsavedKept()
{
    namespace nd = duetos::apps::notes::detail;
    EXPECT_EQ(NotesText(), std::string(kUnsaved));
    EXPECT_TRUE(nd::g_dirty);
    EXPECT_TRUE(nd::g_doc.origin == nd::DocOrigin::UserNotes);
    EXPECT_EQ(nd::g_doc.path[0], '\0');
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);
}

void ExpectNoPendingLoad()
{
    const auto& p = duetos::apps::notes::g_pending_load;
    EXPECT_FALSE(p.live);
    EXPECT_EQ(p.len, 0u);
    EXPECT_EQ(p.buf[0], '\0'); // the staged copy is scrubbed, not left behind
    EXPECT_EQ(p.doc.path[0], '\0');
}

// L05 fix cycle 2 (owner decision 1): a load never discards unsaved edits
// unasked. The real ReplaceOrAsk / OnReplaceConfirm / DropPendingLoad run
// here against the MessageBox fake, reached through every UI load: Files'
// open (NotesLoadFile), a drop (NotesOnDrop), Ctrl+O (NotesLoad) and a
// read-only byte open (NotesLoadBytes). Removing the dirty check in
// ReplaceOrAsk, or the Ok / session checks in OnReplaceConfirm, fails this
// test.
void TestNotesLoadAsksBeforeDiscardingUnsavedEdits()
{
    namespace fat = duetos::fs::fat32;
    namespace nd = duetos::apps::notes::detail;
    namespace notes = duetos::apps::notes;
    namespace video = duetos::drivers::video;
    using duetos::core::AuthChannel;
    using duetos::core::AuthRole;
    using video::DialogResult;

    // Dirty buffer: the open asks, and nothing is replaced until Discard.
    TypeUnsaved("bob");
    EXPECT_FALSE(notes::NotesLoadFile(kOpened)); // asked, not loaded yet
    EXPECT_EQ(video::g_box.opens, 1);
    EXPECT_EQ(video::g_box.title, std::string("UNSAVED CHANGES"));
    EXPECT_EQ(video::g_box.ok_label, std::string("Discard"));
    EXPECT_TRUE(notes::g_pending_load.live);
    EXPECT_EQ(notes::g_undo_count, 0u);
    ExpectUnsavedKept();
    Confirm(DialogResult::Ok);
    EXPECT_EQ(NotesText(), std::string(kOpenedBody));
    EXPECT_FALSE(nd::g_dirty);
    EXPECT_TRUE(nd::g_doc.origin == nd::DocOrigin::External);
    EXPECT_EQ(std::strcmp(nd::g_doc.path, kOpened), 0);
    EXPECT_EQ(LastToast(), std::string("notes: unsaved edits replaced - Ctrl+Z restores them"));
    ExpectNoPendingLoad();
    // The discarded edits are one Ctrl+Z away, still marked unsaved.
    EXPECT_EQ(notes::g_undo_count, 1u);
    EXPECT_EQ(std::string(notes::g_undo[0].buf, notes::g_undo[0].len), std::string(kUnsaved));
    EXPECT_TRUE(notes::g_undo[0].dirty);
    EXPECT_TRUE(notes::g_undo[0].barrier);
    EXPECT_EQ(video::g_lock_depth, 0);

    // Cancel keeps the edits and forgets the staged file.
    TypeUnsaved("bob");
    EXPECT_FALSE(notes::NotesLoadFile(kOpened));
    EXPECT_EQ(video::g_box.opens, 1);
    Confirm(DialogResult::Cancel);
    ExpectUnsavedKept();
    ExpectNoPendingLoad();
    EXPECT_EQ(notes::g_undo_count, 0u);

    // The session changed while the dialog was up: the Discard belongs to
    // the old session and loads nothing.
    TypeUnsaved("bob");
    EXPECT_FALSE(notes::NotesLoadFile(kOpened));
    duetos::core::SetSession(true, AuthRole::User, AuthChannel::Local, "carol");
    Confirm(DialogResult::Ok);
    EXPECT_EQ(NotesText(), std::string(kUnsaved)); // not replaced by the staged file
    EXPECT_EQ(nd::g_doc.path[0], '\0');
    EXPECT_EQ(notes::g_undo_count, 0u);
    ExpectNoPendingLoad();

    // A clean buffer is replaced at once, with no dialog.
    TypeUnsaved("bob");
    nd::g_dirty = false;
    EXPECT_TRUE(notes::NotesLoadFile(kOpened));
    EXPECT_EQ(video::g_box.opens, 0);
    EXPECT_EQ(NotesText(), std::string(kOpenedBody));
    EXPECT_EQ(std::strcmp(nd::g_doc.path, kOpened), 0);
    EXPECT_EQ(LastToast(), std::string("opened in notes - Save asks before overwriting it"));
    ExpectNoPendingLoad();

    // A second load while the first waits on its dialog is refused; the
    // dialog still loads the file it asked about.
    TypeUnsaved("bob");
    fat::g_files["DOCS/OTHER.TXT"] = "other body";
    EXPECT_FALSE(notes::NotesLoadFile(kOpened));
    EXPECT_FALSE(notes::NotesLoadFile("DOCS/OTHER.TXT"));
    EXPECT_EQ(video::g_box.opens, 1);
    EXPECT_EQ(LastToast(), std::string("notes: answer the unsaved-changes prompt first"));
    EXPECT_TRUE(notes::g_pending_load.live);
    EXPECT_EQ(std::strcmp(notes::g_pending_load.doc.path, kOpened), 0);
    ExpectUnsavedKept();
    Confirm(DialogResult::Ok);
    EXPECT_EQ(NotesText(), std::string(kOpenedBody));

    // Another dialog is already open (MessageBoxOpen refuses): the edits
    // are kept and nothing stays staged.
    TypeUnsaved("bob");
    video::g_box.refuse = true;
    EXPECT_FALSE(notes::NotesLoadFile(kOpened));
    EXPECT_EQ(video::g_box.opens, 0);
    EXPECT_EQ(LastToast(), std::string("notes: unsaved changes kept - close the open dialog and retry"));
    ExpectUnsavedKept();
    ExpectNoPendingLoad();
    video::g_box.refuse = false;

    // A file dropped on Notes goes through the same ask.
    TypeUnsaved("bob");
    video::DndPayload drop{};
    drop.kind = video::DndKind::FileEntry;
    std::strcpy(drop.text, kOpened);
    EXPECT_TRUE(notes::NotesOnDrop(drop, 0, 0)); // consumed: staged and asked
    EXPECT_EQ(video::g_box.opens, 1);
    EXPECT_TRUE(notes::g_pending_load.live);
    ExpectUnsavedKept();
    Confirm(DialogResult::Cancel);
    ExpectUnsavedKept();
    ExpectNoPendingLoad();
    EXPECT_TRUE(notes::NotesOnDrop(drop, 0, 0));
    EXPECT_EQ(video::g_box.opens, 2);
    Confirm(DialogResult::Ok);
    EXPECT_EQ(NotesText(), std::string(kOpenedBody));
    EXPECT_TRUE(nd::g_doc.writable); // a dropped file is saved back like an opened one
    EXPECT_EQ(std::strcmp(nd::g_doc.path, kOpened), 0);
    // A drop that is not a .TXT, or names no file, changes nothing.
    TypeUnsaved("bob");
    std::strcpy(drop.text, "DOCS/README.BIN");
    EXPECT_FALSE(notes::NotesOnDrop(drop, 0, 0));
    std::strcpy(drop.text, "DOCS/MISSING.TXT");
    EXPECT_FALSE(notes::NotesOnDrop(drop, 0, 0));
    EXPECT_EQ(LastToast(), std::string("notes: load failed"));
    drop.kind = video::DndKind::Text;
    std::strcpy(drop.text, kOpened);
    EXPECT_FALSE(notes::NotesOnDrop(drop, 0, 0));
    EXPECT_EQ(video::g_box.opens, 0);
    ExpectUnsavedKept();
    ExpectNoPendingLoad();

    // Ctrl+O (the user's own saved notes) over unsaved edits asks too.
    TypeUnsaved("bob");
    fat::g_files[ExpectedNotesPath("bob")] = "bob's saved notes";
    EXPECT_FALSE(notes::NotesLoad());
    EXPECT_EQ(video::g_box.opens, 1);
    ExpectUnsavedKept();
    Confirm(DialogResult::Ok);
    EXPECT_EQ(NotesText(), std::string("bob's saved notes"));
    EXPECT_TRUE(nd::g_doc.origin == nd::DocOrigin::UserNotes);

    // So does a read-only byte open from Files (RAM / DuetFS / trash peek);
    // the silent boot self-test variant never asks.
    TypeUnsaved("bob");
    const u8 bytes[] = {'r', 'a', 'm', ' ', 'f', 'i', 'l', 'e'};
    EXPECT_FALSE(notes::NotesLoadBytes("motd", bytes, sizeof(bytes), sizeof(bytes), /*interactive=*/true));
    EXPECT_EQ(video::g_box.opens, 1);
    ExpectUnsavedKept();
    Confirm(DialogResult::Ok);
    EXPECT_EQ(NotesText(), std::string("ram file"));
    EXPECT_TRUE(nd::SaveNeedsAsk(nd::g_doc) == nd::SaveAsk::ReadOnly);

    // The previous user's unsaved edits are never offered to the next one:
    // they are scrubbed, so the load commits with nothing to ask about and
    // the undo ring does not hold them.
    TypeUnsaved("bob");
    duetos::core::SetSession(true, AuthRole::User, AuthChannel::Local, "carol");
    EXPECT_TRUE(notes::NotesLoadFile(kOpened));
    EXPECT_EQ(video::g_box.opens, 0);
    EXPECT_EQ(NotesText(), std::string(kOpenedBody));
    EXPECT_EQ(notes::g_undo_count, 1u);
    EXPECT_EQ(notes::g_undo[0].len, 0u);
    EXPECT_EQ(notes::g_undo[0].buf[0], '\0');

    nd::DropPendingLoad();
    nd::g_doc = nd::DocState{};
    nd::g_dirty = false;
    nd::g_len = 0;
    notes::g_undo_count = 0;
    fat::g_files.clear();
    fat::g_slots.clear();
}

// L05 fix cycle 3: a file larger than the Notes buffer is read only up to
// the cap, so the truncation shows in the directory entry's size, not in
// the byte count read. StageLoadFromPath must hand FilterLoadedText the
// on-disk size; passing the count read loads a cut file as if it were whole
// (and the next save silently drops the rest).
void TestNotesLoadFlagsAFileLargerThanTheBuffer()
{
    namespace fat = duetos::fs::fat32;
    namespace nd = duetos::apps::notes::detail;
    namespace notes = duetos::apps::notes;
    TypeUnsaved("bob");
    nd::g_dirty = false; // nothing to ask about
    fat::g_files["DOCS/BIG.TXT"] = std::string(nd::kBufCap + 904u, 'a');
    EXPECT_TRUE(notes::NotesLoadFile("DOCS/BIG.TXT"));
    EXPECT_EQ(nd::g_len, nd::kBufCap);
    EXPECT_TRUE(nd::g_doc.lossy);
    EXPECT_TRUE(nd::SaveNeedsAsk(nd::g_doc) == nd::SaveAsk::OverwriteFile);
    // Exactly the buffer size fits whole.
    fat::g_files["DOCS/FULL.TXT"] = std::string(nd::kBufCap, 'b');
    EXPECT_TRUE(notes::NotesLoadFile("DOCS/FULL.TXT"));
    EXPECT_EQ(nd::g_len, nd::kBufCap);
    EXPECT_FALSE(nd::g_doc.lossy);

    nd::DropPendingLoad();
    nd::g_doc = nd::DocState{};
    nd::g_dirty = false;
    nd::g_len = 0;
    notes::g_undo_count = 0;
    fat::g_files.clear();
    fat::g_slots.clear();
}

// L05 fix cycle 3: Ctrl+Z past an open brings back the previous text AND
// the document it belonged to (NotesUndo restores the frame's identity).
// Without that, file A's text sits under file B's identity and the next
// save writes A's text into B.
void TestNotesUndoPastAnOpenRestoresTheDocument()
{
    namespace fat = duetos::fs::fat32;
    namespace nd = duetos::apps::notes::detail;
    namespace notes = duetos::apps::notes;
    namespace video = duetos::drivers::video;
    using duetos::core::AuthChannel;
    using duetos::core::AuthRole;
    constexpr const char kOther[] = "DOCS/OTHER.TXT";

    OpenReadmeAndEdit("alice", AuthRole::Admin, AuthChannel::Local); // file A, text kEdited
    nd::DropPendingLoad();
    notes::g_undo_count = 0;
    nd::g_dirty = false; // as saved: opening B asks nothing
    const nd::DocState doc_a = nd::g_doc;
    fat::g_files[kOther] = "other body";
    EXPECT_TRUE(notes::NotesLoadFile(kOther));
    EXPECT_EQ(NotesText(), std::string("other body"));
    EXPECT_EQ(std::strcmp(nd::g_doc.path, kOther), 0);

    EXPECT_TRUE(notes::NotesUndo());
    EXPECT_EQ(NotesText(), std::string(kEdited));
    EXPECT_EQ(std::strcmp(nd::g_doc.path, kOpened), 0);
    EXPECT_TRUE(nd::DocSame(nd::g_doc, doc_a));

    // The save after the undo asks about, and writes, file A.
    SetNotesText("A edited again");
    nd::g_dirty = true;
    fat::g_fat_ops = 0;
    EXPECT_FALSE(notes::NotesSaveAndAnnounce());
    EXPECT_EQ(video::g_box.opens, 1);
    EXPECT_TRUE(video::g_box.body.find(kOpened) != std::string::npos);
    EXPECT_TRUE(video::g_box.body.find(kOther) == std::string::npos);
    Confirm(video::DialogResult::Ok);
    EXPECT_EQ(fat::g_files[kOpened], std::string("A edited again"));
    EXPECT_EQ(fat::g_files[kOther], std::string("other body"));

    nd::DropPendingSave();
    nd::g_doc = nd::DocState{};
    nd::g_dirty = false;
    nd::g_len = 0;
    notes::g_undo_count = 0;
    fat::g_files.clear();
    fat::g_slots.clear();
}
} // namespace

// ---------------------------------------------------------------
// E-S7: the desktop state follows the session (gate and shell `su`).
// ---------------------------------------------------------------
namespace duetos::net
{
int g_jar_clears = 0;
int g_jar_saves = 0;
bool g_jar_save_ok = true;
void CookieJarClear()
{
    ++g_jar_clears;
}
bool CookieJarSave()
{
    ++g_jar_saves;
    return g_jar_save_ok;
}
} // namespace duetos::net

namespace duetos::security
{
bool LoginSessionOwnedBySerial(bool keyboard_seen, bool serial_seen)
{
    return serial_seen && !keyboard_seen;
}
} // namespace duetos::security

namespace duetos::core
{
constexpr u32 kUsernameFieldMax = kAuthNameMax;
constexpr u8 kChannelKeyboard = 0x01u;
constexpr u8 kChannelSerial = 0x02u;
enum class LoginMode : u8
{
    Tty,
    Gui,
};
enum class Field : u8
{
    Username = 0,
    Password = 1,
};
struct LoginState
{
    char username[kUsernameFieldMax];
    LoginMode mode;
    Field focus;
    bool locked;
    u8 input_channels;
    char desktop_owner[kUsernameFieldMax];
    u64 desktop_generation;
    bool desktop_bound;
    u64 gate_generation;
};
LoginState g_login{};
bool g_gate_active = false;
bool LoginActiveLoad()
{
    return g_gate_active;
}
enum class SubmitOutcome : u8
{
    Opened,
    NeedNewPassword,
    NewPasswordWeak,
    Failed,
};
SubmitOutcome g_next_outcome = SubmitOutcome::Failed;
// Line the faked gate login opens its session on (Remote = typed over drsh).
AuthChannel g_next_open_channel = AuthChannel::Local;
// Models AuthLogin: an accepted submit writes the session slot.
SubmitOutcome SubmitCredentialsOrChange()
{
    if (g_next_outcome == SubmitOutcome::Opened)
        SetSession(true, AuthRole::User, g_next_open_channel, g_login.username);
    return g_next_outcome;
}
bool AuthIsAuthenticated()
{
    return g_session.active;
}
void AuthMarkSessionSerialConsole()
{
    g_session.channel = AuthChannel::Serial;
    ++g_session.generation;
}
#include "w3s_e3_login_copy_name.inc"
#include "w3s_e3_login_scrub_hook_struct.inc"
#include "w3s_e3_login_scrub_hook_table.inc"
#include "w3s_e3_login_scrub_app_state.inc"
#include "w3s_e3_login_scrub.inc"
#include "w3s_e3_login_bind.inc"
#include "w3s_e3_login_hand_desktop.inc"
#include "w3s_e3_login_submit_hand_over.inc"
#include "w3s_e3_login_follow.inc"
// The serial-pump key feed; the fake FeedKeyImpl submits the form.
int g_feed_key_impl_calls = 0;
// The line the dispatching task is bound to (Remote = drsh desktop reader).
AuthChannel g_dispatch_channel = AuthChannel::Local;
AuthChannel DesktopInputChannel()
{
    return g_dispatch_channel;
}
bool FeedKeyImpl(u16)
{
    ++g_feed_key_impl_calls;
    return SubmitAndHandOver() != SubmitOutcome::Opened;
}
#include "w3s_e3_login_feed_serial.inc"
#include "w3s_e3_login_feed_key.inc"
// The mouse reader's gate clicks: the real focus setters, with a counting repaint.
int g_gui_repaints = 0;
void GuiRepaint()
{
    ++g_gui_repaints;
}
#include "w3s_e3_login_focus_username.inc"
#include "w3s_e3_login_focus_password.inc"
} // namespace duetos::core

namespace
{
namespace notes = duetos::apps::notes;

void ResetGate()
{
    duetos::core::g_login = duetos::core::LoginState{};
    duetos::core::g_gate_active = false;
    duetos::net::g_jar_clears = 0;
    duetos::net::g_jar_saves = 0;
    duetos::net::g_jar_save_ok = true;
    duetos::apps::browser::g_browser_http_purge_calls = 0;
    duetos::apps::browser::g_browser_http_purge_last_gen = 0;
    g_scrub_hook_calls = 0;
    duetos::core::g_history_wipes = 0;
    duetos::core::g_next_open_channel = duetos::core::AuthChannel::Local;
    duetos::core::g_dispatch_channel = duetos::core::AuthChannel::Local;
    duetos::core::g_feed_key_impl_calls = 0;
    duetos::apps::browser::g_browser_resets = 0;
    g_calendar_loads = 0;
    g_klog_warns = 0;
}

// The gate comes up (LoginStart): `locked` for the screen lock.
void RaiseGate(bool locked)
{
    duetos::core::g_login.locked = locked;
    duetos::core::g_login.gate_generation = duetos::core::g_session.generation;
    duetos::core::g_gate_active = true;
}

void Admit(const char* user, duetos::core::SubmitOutcome outcome)
{
    std::strncpy(duetos::core::g_login.username, user, duetos::core::kUsernameFieldMax - 1);
    duetos::core::g_next_outcome = outcome;
    (void)duetos::core::SubmitAndHandOver();
    if (outcome == duetos::core::SubmitOutcome::Opened)
    {
        duetos::core::g_gate_active = false;
        duetos::core::g_login.locked = false;
    }
}

void Su(const char* user)
{
    duetos::core::SetSession(true, duetos::core::AuthRole::User, duetos::core::AuthChannel::Local, user);
}

void Logout()
{
    duetos::core::SetSession(false, duetos::core::AuthRole::Guest, duetos::core::AuthChannel::Local, "");
    RaiseGate(false);
}

bool NotesEmpty()
{
    return notes::g_len == 0 && notes::g_buf[0] == '\0';
}

void TestGateHandsDesktopToNewSession()
{
    using duetos::core::SubmitOutcome;
    ResetGate();

    // First login after boot: the jar loaded from disk has no known owner.
    SetNotesText("left over");
    notes::g_undo_count = 1;
    std::memcpy(notes::g_undo[0].buf, "undo secret", 11);
    std::memcpy(notes::g_find_query, "secret", 6);
    notes::g_find_query_len = 6;
    RaiseGate(false);
    Admit("alice", SubmitOutcome::Opened);
    EXPECT_EQ(duetos::net::g_jar_clears, 1);
    EXPECT_EQ(duetos::apps::browser::g_browser_http_purge_calls, 1);
    EXPECT_EQ(duetos::apps::browser::g_browser_http_purge_last_gen, duetos::core::g_session.generation);
    EXPECT_EQ(duetos::net::g_jar_saves, 1);
    EXPECT_EQ(notes::g_len, 0u);
    EXPECT_EQ(notes::g_undo_count, 0u);
    EXPECT_EQ(notes::g_find_query_len, 0u);
    bool scrubbed = notes::g_buf[0] == '\0' && notes::g_undo[0].buf[0] == '\0' && notes::g_find_query[0] == '\0';
    EXPECT_TRUE(scrubbed);

    // Alice locks the screen and unlocks it: her state stays.
    SetNotesText("alice's draft");
    RaiseGate(true);
    Admit("alice", SubmitOutcome::Failed);
    Admit("alice", SubmitOutcome::NeedNewPassword);
    EXPECT_EQ(duetos::net::g_jar_clears, 1);
    Admit("alice", SubmitOutcome::Opened);
    EXPECT_EQ(duetos::net::g_jar_clears, 1);
    EXPECT_EQ(notes::g_len, static_cast<u32>(std::strlen("alice's draft")));

    // Alice logs out and back in: the session ended, so she starts empty.
    Logout();
    Admit("alice", SubmitOutcome::Opened);
    EXPECT_EQ(duetos::net::g_jar_clears, 2);
    EXPECT_TRUE(NotesEmpty());

    // Bob signs in after a logout: nothing of Alice's reaches him.
    SetNotesText("alice again");
    Logout();
    Admit("bob", SubmitOutcome::Opened);
    EXPECT_EQ(duetos::net::g_jar_clears, 3);
    EXPECT_EQ(duetos::apps::browser::g_browser_http_purge_calls, 3);
    EXPECT_EQ(duetos::apps::browser::g_browser_http_purge_last_gen, duetos::core::g_session.generation);
    EXPECT_TRUE(NotesEmpty());
}

void TestSuOutsideTheGateHandsNothingOver()
{
    using duetos::core::LoginDesktopFollowSession;
    using duetos::core::SubmitOutcome;
    ResetGate();
    RaiseGate(false);
    Admit("alice", SubmitOutcome::Opened);
    const int clears_after_alice = duetos::net::g_jar_clears;

    // Reviewer case: gate(alice) -> su bob -> logout -> gate(alice). With no
    // desktop use in between, the gate itself must scrub bob's state.
    SetNotesText("alice's notes");
    Su("bob");
    SetNotesText("bob's notes (typed with no follow check run)");
    Logout();
    Admit("alice", SubmitOutcome::Opened);
    EXPECT_EQ(duetos::net::g_jar_clears, clears_after_alice + 1);
    EXPECT_TRUE(NotesEmpty());

    // gate(alice) -> su bob -> desktop use: alice's state is dropped at once.
    SetNotesText("alice's notes");
    Su("bob");
    const int resets_before = duetos::apps::browser::g_browser_resets;
    const int hooks_before = g_scrub_hook_calls;
    const int loads_before = g_calendar_loads;
    EXPECT_TRUE(LoginDesktopFollowSession());
    EXPECT_TRUE(NotesEmpty());
    EXPECT_EQ(duetos::net::g_jar_clears, clears_after_alice + 2);
    EXPECT_EQ(duetos::apps::browser::g_browser_http_purge_calls, clears_after_alice + 2);
    // The handover ran the whole scrub table (browser reset, per-app hooks) and
    // loaded the new session user's calendar.
    EXPECT_EQ(duetos::apps::browser::g_browser_resets, resets_before + 1);
    EXPECT_TRUE(g_scrub_hook_calls > hooks_before);
    EXPECT_TRUE(g_calendar_loads > loads_before);
    EXPECT_EQ(duetos::apps::browser::g_browser_http_purge_last_gen, duetos::core::g_session.generation);
    EXPECT_FALSE(LoginDesktopFollowSession()); // bound to bob's session now
    EXPECT_EQ(duetos::net::g_jar_clears, clears_after_alice + 2);

    // gate(alice) -> su bob -> lock -> bob unlocks: the lock interrupted
    // bob's session, not the one the state was bound to at the gate.
    Logout();
    Admit("alice", SubmitOutcome::Opened);
    const int clears = duetos::net::g_jar_clears;
    SetNotesText("alice's notes");
    Su("bob");
    RaiseGate(true);
    Admit("bob", SubmitOutcome::Opened);
    EXPECT_EQ(duetos::net::g_jar_clears, clears + 1);
    EXPECT_TRUE(NotesEmpty());

    // gate(alice) -> su bob -> su alice -> lock -> alice unlocks: the same
    // account, but bob held the session in between; his state is dropped.
    Logout();
    Admit("alice", SubmitOutcome::Opened);
    const int clears2 = duetos::net::g_jar_clears;
    Su("bob");
    SetNotesText("bob's notes");
    Su("alice");
    RaiseGate(true);
    Admit("alice", SubmitOutcome::Opened);
    EXPECT_EQ(duetos::net::g_jar_clears, clears2 + 1);
    EXPECT_TRUE(NotesEmpty());

    // While the gate is up, the follow check leaves the decision to it.
    RaiseGate(true);
    Su("carol");
    SetNotesText("kept until the gate decides");
    EXPECT_FALSE(LoginDesktopFollowSession());
    EXPECT_FALSE(NotesEmpty());
}

// L05 fix cycle 3: the Files copy / cut selection goes with the session, on
// a shell `su` followed by desktop use and at the gate alike (login.cpp
// ScrubDesktopState -> FilesResetForLogout). Pre-fix the previous user's
// clipped path stayed in memory until the next paste.
void TestLogoutScrubsFilesClip()
{
    using duetos::apps::files::FilesClip;
    using duetos::apps::files::g_clip;
    using duetos::core::LoginDesktopFollowSession;
    using duetos::core::SubmitOutcome;
    const auto clip_secret = []()
    {
        g_clip = FilesClip{};
        g_clip.live = true;
        g_clip.cut = true;
        g_clip.session_generation = duetos::core::g_session.generation;
        std::strcpy(g_clip.path, "/SECRET/PLAN.TXT");
    };
    const auto clip_wiped = []()
    {
        bool wiped = !g_clip.live;
        for (char c : g_clip.path)
            wiped = wiped && c == '\0';
        return wiped;
    };
    ResetGate();
    RaiseGate(false);
    Admit("alice", SubmitOutcome::Opened);
    clip_secret();
    Su("bob");
    EXPECT_TRUE(LoginDesktopFollowSession());
    EXPECT_TRUE(clip_wiped());

    clip_secret();
    Logout();
    Admit("carol", SubmitOutcome::Opened);
    EXPECT_TRUE(clip_wiped());
    g_clip = FilesClip{};
}

void TestFollowBindsQuietlyBeforeAnyAdmission()
{
    using duetos::core::LoginDesktopFollowSession;
    // No gate admission since boot (boot self-tests, autologin=1): the first
    // use binds without dropping; a later session change drops.
    ResetGate();
    duetos::core::SetSession(false, duetos::core::AuthRole::Guest, duetos::core::AuthChannel::Local, "");
    SetNotesText("boot self-test text");
    EXPECT_FALSE(LoginDesktopFollowSession());
    EXPECT_EQ(duetos::net::g_jar_clears, 0);
    EXPECT_FALSE(NotesEmpty());
    Su("dave");
    EXPECT_TRUE(LoginDesktopFollowSession());
    EXPECT_EQ(duetos::net::g_jar_clears, 1);
    EXPECT_TRUE(NotesEmpty());
}

// A drsh desktop client (Remote line) must not reach the gate form at all:
// not even a no-op key may leave a mark that a later local login inherits, and
// a Remote submit must not open any session. Local input still works.
void TestGateDropsRemoteInput()
{
    using duetos::core::AuthChannel;
    using duetos::core::SubmitOutcome;
    ResetGate();
    duetos::core::SetSession(false, duetos::core::AuthRole::Guest, AuthChannel::Local, "");
    RaiseGate(true);
    std::strncpy(duetos::core::g_login.username, "frank", duetos::core::kUsernameFieldMax - 1);
    duetos::core::g_next_outcome = SubmitOutcome::Opened;

    // Remote key (a no-op Backspace) and a Remote submit: dropped, gate stays up.
    duetos::core::g_dispatch_channel = AuthChannel::Remote;
    EXPECT_TRUE(duetos::core::LoginFeedKey(0x08));
    EXPECT_TRUE(duetos::core::LoginFeedKey('\n'));
    EXPECT_EQ(duetos::core::g_feed_key_impl_calls, 0);
    EXPECT_FALSE(duetos::core::g_session.active);
    EXPECT_TRUE(duetos::core::g_gate_active);

    // The local user then logs in at the physical keyboard: Local session.
    duetos::core::g_dispatch_channel = AuthChannel::Local;
    EXPECT_FALSE(duetos::core::LoginFeedKey('\n'));
    EXPECT_EQ(duetos::core::g_feed_key_impl_calls, 1);
    EXPECT_TRUE(duetos::core::g_session.active);
    EXPECT_TRUE(duetos::core::g_session.channel == AuthChannel::Local);
}

// A drsh client's click on the gate must not move the focus: with the
// username field focused, the rest of the password the local user is typing
// would be drawn in clear text (and sent over the desktop stream).
void TestGateFocusIgnoresRemoteClick()
{
    using duetos::core::AuthChannel;
    using duetos::core::Field;
    ResetGate();
    RaiseGate(true);
    duetos::core::g_login.mode = duetos::core::LoginMode::Gui;
    duetos::core::g_login.focus = Field::Password;
    duetos::core::g_gui_repaints = 0;

    duetos::core::g_dispatch_channel = AuthChannel::Remote;
    duetos::core::LoginFocusUsername();
    EXPECT_TRUE(duetos::core::g_login.focus == Field::Password);
    EXPECT_EQ(duetos::core::g_gui_repaints, 0);
    duetos::core::g_login.focus = Field::Username;
    duetos::core::LoginFocusPassword();
    EXPECT_TRUE(duetos::core::g_login.focus == Field::Username);
    EXPECT_EQ(duetos::core::g_gui_repaints, 0);

    // A COM1-bound task is not the local console either.
    duetos::core::g_dispatch_channel = AuthChannel::Serial;
    duetos::core::LoginFocusPassword();
    EXPECT_TRUE(duetos::core::g_login.focus == Field::Username);

    // The local mouse still moves it, both ways.
    duetos::core::g_dispatch_channel = AuthChannel::Local;
    duetos::core::LoginFocusPassword();
    EXPECT_TRUE(duetos::core::g_login.focus == Field::Password);
    duetos::core::LoginFocusUsername();
    EXPECT_TRUE(duetos::core::g_login.focus == Field::Username);
    EXPECT_EQ(duetos::core::g_gui_repaints, 2);
}

void TestSerialAdmissionKeepsBinding()
{
    using duetos::core::LoginDesktopFollowSession;
    using duetos::core::SubmitOutcome;
    // A session admitted from COM1 keystrokes is re-marked Serial right
    // after the handover; that write is not a new session.
    ResetGate();
    RaiseGate(true);
    std::strncpy(duetos::core::g_login.username, "erin", duetos::core::kUsernameFieldMax - 1);
    duetos::core::g_next_outcome = SubmitOutcome::Opened;
    EXPECT_FALSE(duetos::core::LoginFeedKeyFromSerial('\n'));
    EXPECT_TRUE(duetos::core::g_session.channel == duetos::core::AuthChannel::Serial);
    duetos::core::g_gate_active = false;
    duetos::core::g_login.locked = false;
    const int clears = duetos::net::g_jar_clears;
    SetNotesText("erin's notes");
    EXPECT_FALSE(LoginDesktopFollowSession());
    EXPECT_EQ(duetos::net::g_jar_clears, clears);
    EXPECT_FALSE(NotesEmpty());
}
} // namespace

// ---------------------------------------------------------------
// E-S18: per-task verified-SPKI record.
// ---------------------------------------------------------------
namespace duetos::sync
{
struct SpinLock
{
    int held = 0;
};
struct SpinLockGuard
{
    explicit SpinLockGuard(SpinLock& l) : m_lock(l) { ++m_lock.held; }
    ~SpinLockGuard() { --m_lock.held; }
    SpinLock& m_lock;
};
} // namespace duetos::sync

namespace duetos::apps::browser
{
namespace priv
{
struct SpkiPin
{
    u8 sha256[32] = {};
};
} // namespace priv
namespace net::x509
{
bool g_leaf_key_short = false;
bool g_refuse = false;
bool Verify(const u8*, u32, const u8* const*, const u32*, u32, const char*, u64)
{
    return !g_leaf_key_short && !g_refuse;
}
bool CertificateRsaKeyTooShort(const u8*, u32)
{
    return g_leaf_key_short;
}
} // namespace net::x509
namespace sched
{
u64 g_current_task = 0;
u64 CurrentTaskId()
{
    return g_current_task;
}
} // namespace sched
i64 NowUnix()
{
    return 1800000000;
}
// The pin of a fake leaf is its first byte.
bool ExtractLeafSpkiPin(const u8* leaf_der, u32 leaf_len, priv::SpkiPin* out)
{
    if (leaf_len == 0)
        return false;
    out->sha256[0] = leaf_der[0];
    return true;
}
#include "w3s_e3_browser_str_eqi.inc"
#include "w3s_e3_browser_str_copy_cap.inc"
duetos::sync::SpinLock g_tls_verify_lock;
bool g_last_verified_spki_valid = false;
u64 g_last_verified_task = 0;
char g_last_verified_host[256] = {};
priv::SpkiPin g_last_verified_spki{};
u64 g_last_short_key_task = 0;
#include "w3s_e3_browser_cert_verify.inc"
#include "w3s_e3_browser_reset_spki.inc"
#include "w3s_e3_browser_take_spki.inc"
#include "w3s_e3_browser_take_short_key.inc"
// FetchUrl's Set-Cookie sink (mirrors browser.cpp's CookieCtx).
namespace net
{
int g_cookies_set = 0;
u64 g_jar_epoch = 1;
void CookieSetFromHeader(const char*, const char*, const char*, i64, bool, bool, bool)
{
    ++g_cookies_set;
}
bool CookieSetFromHeaderIfEpoch(u64 expected_epoch, const char*, const char*, const char*, i64, bool, bool, bool)
{
    if (expected_epoch != g_jar_epoch)
        return false;
    ++g_cookies_set;
    return true;
}
} // namespace net
struct CookieCtx
{
    const char* host;
    const char* path;
    i64 now;
    bool https;
    bool same_site;
    bool top_level_nav;
    u64 session_generation;
    // Redirect-chain state added to browser.cpp's CookieCtx (BuildHopCookies).
    bool have_hop = false;
    bool hop_https = false;
    char hop_host[256] = {};
    u64 jar_epoch = 1;
};
#include "w3s_e3_browser_on_set_cookie.inc"
} // namespace duetos::apps::browser

namespace
{
void Handshake(u64 task, u8 leaf_byte)
{
    using namespace duetos::apps::browser;
    sched::g_current_task = task;
    const u8 leaf[1] = {leaf_byte};
    EXPECT_TRUE(BrowserCertVerify(leaf, 1, nullptr, nullptr, 0, "claude.ai", nullptr));
}

// A fetch alice started finishes after the desktop changed hands: its
// Set-Cookie never reaches the jar the next session uses.
void TestLateSetCookieIsDropped()
{
    using namespace duetos::apps::browser;
    net::g_cookies_set = 0;
    duetos::core::SetSession(true, duetos::core::AuthRole::User, duetos::core::AuthChannel::Local, "alice");
    CookieCtx ctx{"example.com", "/", 0, true, true, true, duetos::core::g_session.generation};
    OnSetCookie("sid=1", &ctx);
    EXPECT_EQ(net::g_cookies_set, 1);
    duetos::core::SetSession(true, duetos::core::AuthRole::User, duetos::core::AuthChannel::Local, "bob");
    OnSetCookie("sid=2", &ctx);
    EXPECT_EQ(net::g_cookies_set, 1);
}

void TestSpkiRecordIsPerTask()
{
    using namespace duetos::apps::browser;
    priv::SpkiPin pin{};

    // One connection alone reads back its own pin.
    sched::g_current_task = 7;
    ResetVerifiedSpki();
    Handshake(7, 0xA1);
    sched::g_current_task = 7;
    EXPECT_TRUE(TakeVerifiedSpki("claude.ai", &pin));
    EXPECT_EQ(pin.sha256[0], 0xA1);

    // Task 7 (main fetch) and task 9 (image worker) handshake with the same
    // host; 9's verify lands last. 7 must not receive 9's pin.
    sched::g_current_task = 7;
    ResetVerifiedSpki();
    Handshake(7, 0xA1);
    sched::g_current_task = 9;
    ResetVerifiedSpki();
    Handshake(9, 0xB2);
    pin = priv::SpkiPin{};
    sched::g_current_task = 7;
    EXPECT_FALSE(TakeVerifiedSpki("claude.ai", &pin));
    EXPECT_EQ(pin.sha256[0], 0);
    // 7 lost the race; it neither read nor destroyed 9's record.
    sched::g_current_task = 9;
    EXPECT_TRUE(TakeVerifiedSpki("claude.ai", &pin));
    EXPECT_EQ(pin.sha256[0], 0xB2);
    // The record is consumed.
    EXPECT_FALSE(TakeVerifiedSpki("claude.ai", &pin));

    // Another task starting its handshake (Reset) leaves 9's record alone.
    Handshake(9, 0xC3);
    sched::g_current_task = 7;
    ResetVerifiedSpki();
    sched::g_current_task = 9;
    pin = priv::SpkiPin{};
    EXPECT_TRUE(TakeVerifiedSpki("claude.ai", &pin));
    EXPECT_EQ(pin.sha256[0], 0xC3);
    EXPECT_EQ(g_tls_verify_lock.held, 0);
}

// rsa-minimum-modulus: "the key is too short" is told only to the task whose
// chain was refused for it, and once.
void TestShortKeyReasonIsPerTask()
{
    using namespace duetos::apps::browser;
    const u8 leaf[1] = {0xD4};
    const auto refused = [&] { return !BrowserCertVerify(leaf, 1, nullptr, nullptr, 0, "claude.ai", nullptr); };
    sched::g_current_task = 7;
    ResetVerifiedSpki();
    net::x509::g_leaf_key_short = true;
    EXPECT_TRUE(refused());
    sched::g_current_task = 9;
    EXPECT_FALSE(TakeShortKeyRefusal());
    sched::g_current_task = 7;
    EXPECT_TRUE(TakeShortKeyRefusal());
    EXPECT_FALSE(TakeShortKeyRefusal());

    // The next handshake starts clean, and another refusal has its own reason.
    EXPECT_TRUE(refused());
    ResetVerifiedSpki();
    EXPECT_FALSE(TakeShortKeyRefusal());
    EXPECT_TRUE(refused());
    net::x509::g_leaf_key_short = false;
    net::x509::g_refuse = true;
    EXPECT_TRUE(refused());
    EXPECT_FALSE(TakeShortKeyRefusal());

    // Task 9's refusal for another reason does not take task 7's away.
    sched::g_current_task = 7;
    net::x509::g_refuse = false;
    net::x509::g_leaf_key_short = true;
    EXPECT_TRUE(refused());
    net::x509::g_leaf_key_short = false;
    net::x509::g_refuse = true;
    sched::g_current_task = 9;
    EXPECT_TRUE(refused());
    EXPECT_FALSE(TakeShortKeyRefusal());
    sched::g_current_task = 7;
    EXPECT_TRUE(TakeShortKeyRefusal());
    net::x509::g_refuse = false;
    EXPECT_EQ(g_tls_verify_lock.held, 0);
}
} // namespace

// ---------------------------------------------------------------
// E-S6 (menu_dispatch.cpp): Start menu / Aero REBOOT and SHUT DOWN
// require AuthLocalConsoleMayPower.
// ---------------------------------------------------------------
namespace duetos::core
{
int g_menu_session_saves = 0;
int g_menu_reboots = 0;
int g_menu_halts = 0;
void SessionRestoreSave()
{
    ++g_menu_session_saves;
}
void KernelReboot()
{
    ++g_menu_reboots;
}
void KernelHalt()
{
    ++g_menu_halts;
}
#include "w3s_e3_menu_reboot.inc"
#include "w3s_e3_menu_shutdown.inc"
} // namespace duetos::core

namespace
{
void TestMenuPowerNeedsLocalSession()
{
    using namespace duetos::core;
    ResetCommon();
    g_menu_session_saves = 0;
    g_menu_reboots = 0;
    g_menu_halts = 0;

    // A COM1 admin session grants the desktop menu no power rights.
    AsSerialAdmin();
    MenuReboot();
    MenuShutdown();
    EXPECT_EQ(g_menu_session_saves, 0);
    EXPECT_EQ(g_menu_reboots, 0);
    EXPECT_EQ(g_menu_halts, 0);
    EXPECT_EQ(duetos::drivers::video::g_notes_shown.size(), static_cast<size_t>(2));

    // Signed in at the machine is enough; no admin role needed.
    AsGuest();
    MenuReboot();
    MenuShutdown();
    EXPECT_EQ(g_menu_reboots, 1);
    EXPECT_EQ(g_menu_halts, 1);

    AsLocalAdmin();
    MenuReboot();
    MenuShutdown();
    // The menu no longer saves the session itself: KernelReboot / KernelHalt
    // run the "session-restore" shutdown hook (power/shutdown_hooks.cpp, L03).
    EXPECT_EQ(g_menu_session_saves, 0);
    EXPECT_EQ(g_menu_reboots, 2);
    EXPECT_EQ(g_menu_halts, 2);
}

// A screen unlock typed over the drsh desktop channel opens a Remote session,
// which is not the Local session the desktop state belongs to: the state is
// scrubbed (fail closed), and every handover wipes the shell history.
void TestRemoteUnlockScrubsLocalDesktop()
{
    using duetos::core::SubmitOutcome;
    ResetGate();
    RaiseGate(false);
    Admit("alice", SubmitOutcome::Opened);
    EXPECT_EQ(duetos::core::g_history_wipes, 1);
    SetNotesText("alice's draft");

    // Local unlock keeps the draft and does not wipe history again.
    RaiseGate(true);
    Admit("alice", SubmitOutcome::Opened);
    EXPECT_EQ(duetos::net::g_jar_clears, 1);
    EXPECT_EQ(duetos::core::g_history_wipes, 1);
    EXPECT_FALSE(NotesEmpty());

    // The same unlock typed over drsh: the session is Remote -> scrub.
    RaiseGate(true);
    duetos::core::g_next_open_channel = duetos::core::AuthChannel::Remote;
    Admit("alice", SubmitOutcome::Opened);
    EXPECT_EQ(duetos::net::g_jar_clears, 2);
    EXPECT_EQ(duetos::core::g_history_wipes, 2);
    EXPECT_TRUE(NotesEmpty());
}

void TestScrubWarnsOnCookieJarSaveFailure()
{
    ResetGate();
    duetos::net::g_jar_save_ok = true;
    duetos::core::ScrubDesktopState();
    EXPECT_EQ(duetos::net::g_jar_saves, 1);
    EXPECT_EQ(g_klog_warns, 0);

    ResetGate();
    duetos::net::g_jar_save_ok = false;
    duetos::core::ScrubDesktopState();
    EXPECT_EQ(duetos::net::g_jar_saves, 1);
    EXPECT_EQ(g_klog_warns, 1);
}
} // namespace

int main()
{
    TestSettingsPowerNeedsLocalSession();
    TestMenuPowerNeedsLocalSession();
    TestRtcSetNeedsAdmin();
    TestClockKeysNeedAdmin();
    TestFilesFatMutationNeedsAdmin();
    TestFilesPermDeleteNeedsAdmin();
    TestFilesCreateNeedsAdmin();
    TestFilesRenameNeedsAdmin();
    TestFilesFolderRenameGoesToWorker();
    TestFilesWorkerRelistsAfterPartialFolderRemove();
    TestFilesWorkerScreensFolderVerbsAndRestore();
    TestFilesWorkerScreensSingleFileAgain();
    TestFilesClipScrub();
    TestFilesArmedDeleteDoesNotOutliveItsSession();
    TestFilesClipAndPasteRules();
    TestRemoteUnlockScrubsLocalDesktop();
    TestNotesSavesPerUser();
    TestNotesNeverSavesAnOpenedFileIntoUserNotes();
    TestNotesOpenedFileSaveBackNeedsAdmin();
    TestNotesLoadAsksBeforeDiscardingUnsavedEdits();
    TestNotesLoadFlagsAFileLargerThanTheBuffer();
    TestNotesUndoPastAnOpenRestoresTheDocument();
    TestGateHandsDesktopToNewSession();
    TestSuOutsideTheGateHandsNothingOver();
    TestLogoutScrubsFilesClip();
    TestFollowBindsQuietlyBeforeAnyAdmission();
    TestSerialAdmissionKeepsBinding();
    TestGateDropsRemoteInput();
    TestGateFocusIgnoresRemoteClick();
    TestScrubWarnsOnCookieJarSaveFailure();
    TestLateSetCookieIsDropped();
    TestSpkiRecordIsPerTask();
    TestShortKeyReasonIsPerTask();
    return duetos_host_test::finish_main("w3s_e3_desktop_authz");
}
