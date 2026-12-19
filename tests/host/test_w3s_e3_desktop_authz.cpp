// Deep-pass wave 3, lane w3s-e3 (E-S6, E-S7, E-S8, E-S13, E-S18).
//
// Compiled verbatim from the kernel sources via host_kernel_function():
//   kernel/apps/settings.cpp          DoRebootShim / DoShutdownShim (+ gate)
//   kernel/apps/settings_datetime.cpp OnRtcSetResult, Key (S / N), ParseDateTime
//   kernel/apps/files.cpp             EmptyTrashAll, KickTrashJob,
//                                     PermDeleteSelectedTrash,
//                                     CreateFat32EntryFromDialog,
//                                     OnFat32RenameDialogResult (+ gate)
//   kernel/apps/notes_persist.cpp     NotesSave, NotesLoad and helpers
//   kernel/apps/notes.cpp             NotesResetForLogout
//   kernel/security/login.cpp         HandDesktopTo, SubmitAndHandOver,
//                                     LoginDesktopFollowSession,
//                                     LoginFeedKeyFromSerial
//   kernel/apps/browser.cpp           BrowserCertVerify, Reset/TakeVerifiedSpki,
//                                     OnSetCookie
//
// E-S6 / E-S13 / E-S8: the shell gates reboot / shutdown and the FAT
// mutators on admin, but Settings and Files did the same things for any
// desktop user. A Guest desktop must not reach KernelReboot, RtcWrite or a
// FAT32 mutation; a local admin must.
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

#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

int g_klog_warns = 0;
#define KLOG_INFO(...) ((void)0)
#define KLOG_WARN(...) (++g_klog_warns)

namespace duetos::apps::browser
{
int g_browser_http_purge_calls = 0;
u64 g_browser_http_purge_last_gen = 0;
void BrowserPurgeHttpState(u64 session_generation)
{
    ++g_browser_http_purge_calls;
    g_browser_http_purge_last_gen = session_generation;
}
} // namespace duetos::apps::browser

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
AuthSessionSnapshot AuthCurrentSession()
{
    return g_session;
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
} // namespace duetos::drivers::video

namespace duetos::arch
{
void SerialWrite(const char*) {}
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
void TestSettingsPowerNeedsAdmin()
{
    using namespace duetos::apps::settings;
    ResetCommon();
    g_reboots = 0;
    g_shutdowns = 0;
    AsGuest();
    DoRebootShim();
    DoShutdownShim();
    EXPECT_EQ(g_reboots, 0);
    EXPECT_EQ(g_shutdowns, 0);
    EXPECT_EQ(duetos::drivers::video::g_notes_shown.size(), static_cast<size_t>(2));

    // A COM1 admin session does not give the desktop power rights.
    AsSerialAdmin();
    DoRebootShim();
    EXPECT_EQ(g_reboots, 0);

    AsLocalAdmin();
    DoRebootShim();
    DoShutdownShim();
    EXPECT_EQ(g_reboots, 1);
    EXPECT_EQ(g_shutdowns, 1);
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
int g_ntp_queries = 0;
bool NetNtpQuery(u32, const Ipv4Address&)
{
    ++g_ntp_queries;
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
} // namespace duetos::net

namespace duetos::sched
{
void SchedSleepTicks(u64) {}
} // namespace duetos::sched

namespace duetos::apps::settings
{
bool g_ntp_enabled = false;
char g_ntp_status[40] = "NTP: OFF";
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
    u32 size_bytes;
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
        out->attributes = (it->second == "<dir>") ? 0x10 : 0;
    return true;
}
bool Fat32DeleteAtPath(const Volume*, const char* path)
{
    ++g_fat_ops;
    return g_files.erase(path) == 1;
}
i64 Fat32CreateAtPath(const Volume*, const char* path, const void* data, u64 len)
{
    ++g_fat_ops;
    g_files[path] = (data != nullptr) ? std::string(static_cast<const char*>(data), static_cast<size_t>(len)) : "";
    return static_cast<i64>(len);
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
} // namespace duetos::apps::trash

namespace duetos::security
{
bool CanaryMatchesPath(const char*)
{
    return false;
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
PersistenceMode PersistenceModeRead()
{
    return PersistenceMode::Allow;
}
bool PersistenceMatchesPath(const char*)
{
    return false;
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
enum class Mode : u8
{
    Ramfs,
    Fat32,
    Trash,
};
struct FilesState
{
    Mode mode;
    duetos::fs::fat32::DirEntry fat_entries[kFatMax];
    u32 fat_count;
    u32 fat_depth;
    u32 fat_selection;
    duetos::fs::fat32::DirEntry trash_entries[kFatMax];
    u32 trash_count;
    u32 trash_selection;
    u32 pending_idx;
};
FilesState g_state{};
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
fpath::PathStatus BuildFat32EntryPath(const char* name, char* out, u32 out_cap, bool = true)
{
    std::snprintf(out, out_cap, "/%s", name);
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
};
struct TrashJob
{
    char path[256];
    TrashJobKind kind;
    duetos::fs::fat32::DirEntry expect;
};
struct TrashSlot
{
    int starts = 0;
    bool TryStart(const TrashJob&)
    {
        ++starts;
        return true;
    }
    void Abort() {}
};
TrashSlot g_trash_slot;
void TrashJobWorker(void*) {}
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
} // namespace sched
} // namespace duetos::apps::files

namespace duetos::apps::files
{
#include "w3s_e3_files_fat_allowed.inc"
#include "w3s_e3_files_kick_trash.inc"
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
    std::strcpy(g_state.trash_entries[0].name, "OLD.TXT");
    AsGuest();
    EXPECT_TRUE(PermDeleteSelectedTrash()); // handled: refused with a toast
    AsSerialAdmin();
    EXPECT_TRUE(PermDeleteSelectedTrash());
    EXPECT_EQ(duetos::apps::trash::g_perm_deletes, 0);
    AsLocalAdmin();
    EXPECT_TRUE(PermDeleteSelectedTrash());
    EXPECT_EQ(duetos::apps::trash::g_perm_deletes, 1);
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
} // namespace

// ---------------------------------------------------------------
// E-S7 / E-S8: Notes per-user document and logout scrub.
// ---------------------------------------------------------------
#include "apps/notes_internal.h"

namespace duetos::apps::notes
{
namespace detail
{
char g_buf[kBufCap] = {};
u32 g_len = 0;
u32 g_cursor = 0;
bool g_dirty = false;
i32 g_sel_anchor = kNoSelection;
const char kSaveFile[] = "NOTES.TXT";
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

std::vector<std::string> g_loaded_paths;
bool LoadFromPath(const char* path)
{
    g_loaded_paths.emplace_back(path);
    return true;
}

constexpr u32 kUndoCap = 16;
struct UndoFrame
{
    char buf[kBufCap];
    u32 len;
    u32 cursor;
    i32 sel_anchor;
    u64 tick;
};
UndoFrame g_undo[kUndoCap] = {};
u32 g_undo_count = 0;
char g_find_query[64] = {};
u32 g_find_query_len = 0;
bool g_find_bar_open = false;
bool g_find_bar_focused = false;
u32 g_view_top = 0;

#include "w3s_e3_notes_save.inc"
#include "w3s_e3_notes_load.inc"
#include "w3s_e3_notes_reset.inc"
} // namespace duetos::apps::notes

namespace
{
std::string ExpectedNotesPath(const char* user)
{
    u32 h = 0x811C9DC5u;
    for (const char* p = user; *p != '\0'; ++p)
    {
        h ^= static_cast<u8>(*p);
        h *= 0x01000193u;
    }
    char hex[9];
    std::snprintf(hex, sizeof(hex), "%08X", h);
    return std::string("NOTES/") + hex + ".TXT";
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
    EXPECT_EQ(fat::g_files[ExpectedNotesPath("alice")], std::string("alice's notes"));
    EXPECT_EQ(fat::g_files[ExpectedNotesPath("bob")], std::string("bob was here"));
    EXPECT_EQ(fat::g_files[duetos::apps::notes::detail::kUserNotesDir], std::string("<dir>"));
    EXPECT_EQ(fat::g_files.size(), static_cast<size_t>(3)); // dir + two documents, no temp left

    // A name is any printable ASCII; it never becomes a path component.
    duetos::core::SetSession(true, AuthRole::User, AuthChannel::Local, "../a/b:c");
    (void)duetos::core::LoginDesktopFollowSession();
    EXPECT_TRUE(NotesSave());
    EXPECT_EQ(fat::g_files.count(ExpectedNotesPath("../a/b:c")), static_cast<size_t>(1));

    // A session change during the name copy is refused, not mixed.
    duetos::core::g_bump_generation_on_name_read = true;
    EXPECT_FALSE(NotesSave());
    duetos::core::g_bump_generation_on_name_read = false;

    duetos::apps::notes::g_loaded_paths.clear();
    duetos::core::SetSession(true, AuthRole::Guest, AuthChannel::Local, "bob");
    EXPECT_TRUE(NotesLoad());
    EXPECT_EQ(duetos::apps::notes::g_loaded_paths.size(), static_cast<size_t>(1));
    if (!duetos::apps::notes::g_loaded_paths.empty())
        EXPECT_EQ(duetos::apps::notes::g_loaded_paths[0], ExpectedNotesPath("bob"));

    // Alice is typing; bob runs `su bob` in the desktop Terminal and saves:
    // alice's text is dropped, never written to bob's document.
    duetos::core::SetSession(true, AuthRole::User, AuthChannel::Local, "alice");
    (void)duetos::core::LoginDesktopFollowSession();
    SetNotesText("alice secret");
    duetos::core::SetSession(true, AuthRole::Guest, AuthChannel::Local, "bob");
    EXPECT_FALSE(NotesSave());
    EXPECT_EQ(fat::g_files[ExpectedNotesPath("bob")], std::string("bob was here"));
    EXPECT_EQ(duetos::apps::notes::detail::g_len, 0u);
    EXPECT_EQ(duetos::apps::notes::detail::g_buf[0], '\0');
    // The document is bob's now: his next save goes through.
    SetNotesText("bob again");
    EXPECT_TRUE(NotesSave());
    EXPECT_EQ(fat::g_files[ExpectedNotesPath("bob")], std::string("bob again"));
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
struct LoginState
{
    char username[kUsernameFieldMax];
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
// Models AuthLogin: an accepted submit writes the session slot.
SubmitOutcome SubmitCredentialsOrChange()
{
    if (g_next_outcome == SubmitOutcome::Opened)
        SetSession(true, AuthRole::User, AuthChannel::Local, g_login.username);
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
#include "w3s_e3_login_scrub.inc"
#include "w3s_e3_login_bind.inc"
#include "w3s_e3_login_hand_desktop.inc"
#include "w3s_e3_login_submit_hand_over.inc"
#include "w3s_e3_login_follow.inc"
// The serial-pump key feed; the fake FeedKeyImpl submits the form.
bool FeedKeyImpl(u16)
{
    return SubmitAndHandOver() != SubmitOutcome::Opened;
}
#include "w3s_e3_login_feed_serial.inc"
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
    EXPECT_TRUE(LoginDesktopFollowSession());
    EXPECT_TRUE(NotesEmpty());
    EXPECT_EQ(duetos::net::g_jar_clears, clears_after_alice + 2);
    EXPECT_EQ(duetos::apps::browser::g_browser_http_purge_calls, clears_after_alice + 2);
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
bool Verify(const u8*, u32, const u8* const*, const u32*, u32, const char*, u64)
{
    return true;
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
#include "w3s_e3_browser_cert_verify.inc"
#include "w3s_e3_browser_reset_spki.inc"
#include "w3s_e3_browser_take_spki.inc"
// FetchUrl's Set-Cookie sink (mirrors browser.cpp's CookieCtx).
namespace net
{
int g_cookies_set = 0;
void CookieSetFromHeader(const char*, const char*, const char*, i64, bool, bool, bool)
{
    ++g_cookies_set;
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
} // namespace

// ---------------------------------------------------------------
// E-S6 (menu_dispatch.cpp): Start menu / Aero REBOOT and SHUT DOWN
// require AuthLocalConsoleIsAdmin.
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
void TestMenuPowerNeedsAdmin()
{
    using namespace duetos::core;
    ResetCommon();
    g_menu_session_saves = 0;
    g_menu_reboots = 0;
    g_menu_halts = 0;

    AsGuest();
    MenuReboot();
    MenuShutdown();
    EXPECT_EQ(g_menu_session_saves, 0);
    EXPECT_EQ(g_menu_reboots, 0);
    EXPECT_EQ(g_menu_halts, 0);
    EXPECT_EQ(duetos::drivers::video::g_notes_shown.size(), static_cast<size_t>(2));

    // A COM1 admin session grants the desktop menu no power rights.
    AsSerialAdmin();
    MenuReboot();
    MenuShutdown();
    EXPECT_EQ(g_menu_reboots, 0);
    EXPECT_EQ(g_menu_halts, 0);

    AsLocalAdmin();
    MenuReboot();
    MenuShutdown();
    EXPECT_EQ(g_menu_session_saves, 2);
    EXPECT_EQ(g_menu_reboots, 1);
    EXPECT_EQ(g_menu_halts, 1);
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
    TestSettingsPowerNeedsAdmin();
    TestMenuPowerNeedsAdmin();
    TestRtcSetNeedsAdmin();
    TestClockKeysNeedAdmin();
    TestFilesFatMutationNeedsAdmin();
    TestFilesPermDeleteNeedsAdmin();
    TestFilesCreateNeedsAdmin();
    TestFilesRenameNeedsAdmin();
    TestNotesSavesPerUser();
    TestGateHandsDesktopToNewSession();
    TestSuOutsideTheGateHandsNothingOver();
    TestFollowBindsQuietlyBeforeAnyAdmission();
    TestSerialAdmissionKeepsBinding();
    TestScrubWarnsOnCookieJarSaveFailure();
    TestLateSetCookieIsDropped();
    TestSpkiRecordIsPerTask();
    return duetos_host_test::finish_main("w3s_e3_desktop_authz");
}
