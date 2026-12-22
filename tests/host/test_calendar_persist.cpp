// Covers the per-user save/load path of kernel/apps/calendar.cpp (cut out at
// build time) over the real kernel/apps/user_scope.cpp and an in-memory FAT32
// volume.
//
// The calendar file is the only copy of the user's events, so: an interrupted
// save must load the old or the new document, and a save must never replace a
// file whose contents the in-memory table does not hold.

#include "apps/calendar.h"
#include "apps/user_scope.h"
#include "crypto/sha256.h"
#include "drivers/video/notify.h"
#include "fs/fat32.h"
#include "security/auth.h"
#include "security/login.h"

#include "host_test_helper.h"

#include <cstdio>
#include <cstdlib>

#include <cctype>
#include <map>
#include <set>
#include <string>

using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

struct FakeFile
{
    std::string bytes;
    u8 attrs = 0x20;
    u64 slot = 0;
};

std::map<std::string, FakeFile> g_files;
std::set<u64> g_unreadable; // slots whose data clusters fail to read
u64 g_next_slot = 1;
duetos::fs::fat32::Volume g_volume{};

std::string Upper(const char* path)
{
    std::string out(path);
    for (char& c : out)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return out;
}

void Seed(const std::string& path, const std::string& bytes)
{
    g_files[Upper(path.c_str())] = FakeFile{bytes, 0x20, g_next_slot++};
}

// Number of files on the volume whose contents are exactly `bytes`.
u32 CopiesOf(const std::string& bytes)
{
    u32 n = 0;
    for (const auto& kv : g_files)
        n += (kv.second.bytes == bytes) ? 1u : 0u;
    return n;
}

void ResetVolume()
{
    g_files.clear();
    g_unreadable.clear();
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
    std::snprintf(out_user, out_cap, "alice");
    return AuthSessionSnapshot{true, AuthRole{}, AuthChannel::Local, 1};
}
bool LoginDesktopBoundGeneration(u64* out_generation)
{
    *out_generation = 1;
    return true;
}
bool LoginDesktopFollowSession()
{
    return false;
}
} // namespace duetos::core

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::drivers::video
{
// Toasts do not stack: the last one raised is the one the user sees.
std::string g_toast;
void NotifyShowKind(const char* text, NotifyKind)
{
    g_toast = text;
}
void CompositorUnlock() {}
} // namespace duetos::drivers::video

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 index)
{
    return index == 0 ? &g_volume : nullptr;
}

bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    const auto it = g_files.find(Upper(path));
    if (it == g_files.end())
        return false;
    DirEntry e{};
    e.size_bytes = static_cast<u32>(it->second.bytes.size());
    e.attributes = it->second.attrs;
    e.slot_pos = it->second.slot;
    e.slot_gen = it->second.slot;
    *out = e;
    return true;
}

i64 Fat32ReadAt(const Volume*, const DirEntry* e, u64 offset, void* out, u64 len)
{
    if (g_unreadable.count(e->slot_pos) != 0)
        return -1;
    for (const auto& kv : g_files)
    {
        if (kv.second.slot != e->slot_pos)
            continue;
        if (offset >= kv.second.bytes.size())
            return 0;
        const u64 avail = kv.second.bytes.size() - offset;
        const u64 take = (len < avail) ? len : avail;
        std::memcpy(out, kv.second.bytes.data() + offset, take);
        return static_cast<i64>(take);
    }
    return -1;
}

i64 Fat32ReadFile(const Volume* v, const DirEntry* e, void* out, u64 max)
{
    return Fat32ReadAt(v, e, 0, out, max);
}

i64 Fat32CreateAtPath(const Volume*, const char* path, const void* buf, u64 len)
{
    if (g_files.count(Upper(path)) != 0)
        return -1;
    Seed(path, std::string(static_cast<const char*>(buf), static_cast<std::size_t>(len)));
    return static_cast<i64>(len);
}

bool Fat32RenameAtPath(const Volume*, const char* src_path, const char* dst_path)
{
    const auto src = g_files.find(Upper(src_path));
    if (src == g_files.end() || g_files.count(Upper(dst_path)) != 0)
        return false;
    FakeFile moved = src->second;
    g_files.erase(src);
    g_files[Upper(dst_path)] = moved;
    return true;
}

Fat32GuardedStatus Fat32DeleteAtPathIf(const Volume*, const char* path, Fat32MutationAllowFn, void*)
{
    return g_files.erase(Upper(path)) != 0 ? Fat32GuardedStatus::Ok : Fat32GuardedStatus::Failed;
}

Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume*, const char* final_path, const char*, const void* buf,
                                                   u64 len)
{
    Seed(final_path, std::string(static_cast<const char*>(buf), static_cast<std::size_t>(len)));
    return Fat32ReplaceStatus::Committed;
}

bool Fat32MkdirAtPath(const Volume*, const char* path)
{
    g_files[Upper(path)] = FakeFile{"", 0x10, g_next_slot++};
    return true;
}
} // namespace duetos::fs::fat32

// ---- The calendar's event table and the real persistence code ----
namespace duetos::apps::calendar
{

namespace fat = duetos::fs::fat32;

// kMaxEvents and kEventTextCap are the shipped ones, from apps/calendar.h.
#include "calendar_persist_stored_event.inc"

struct
{
    u32 sel_year, sel_month, sel_day;
    bool initialised;
} g_state = {};

StoredEvent g_events[kMaxEvents] = {};
u32 g_event_count = 0;
bool g_table_from_file = false;
u8 g_document_digest[duetos::crypto::kSha256DigestBytes] = {};
char g_kept_aside = 0;
bool g_aside_full = false;
duetos::u16 g_missing_kept = 0;
char g_footer_text[96] = {};

#include "calendar_persist_valid_date.inc"
#include "calendar_persist_add_event.inc"
#include "calendar_persist_first_event_text.inc"

namespace
{
#include "calendar_persist_constants.inc"
#include "calendar_persist_emit.inc"
#include "calendar_persist_parse_u32.inc"
#include "calendar_persist_serialise.inc"
#include "calendar_persist_save_paths.inc"
#include "calendar_persist_read_document.inc"
#include "calendar_persist_parse_document.inc"
#include "calendar_persist_load_path.inc"
#include "calendar_persist_aside_name.inc"
#include "calendar_persist_set_aside.inc"
#include "calendar_persist_prepare_save.inc"
#include "calendar_persist_scrub_slot.inc"
#include "calendar_persist_footer.inc"
} // namespace

#include "calendar_persist_reset.inc"

#include "calendar_persist_save.inc"
#include "calendar_persist_load.inc"
#include "calendar_persist_announce.inc"

u32 CalendarWindow()
{
    return 1;
}

} // namespace duetos::apps::calendar

namespace
{

using duetos::apps::calendar::CalendarLoad;
using duetos::apps::calendar::CalendarSave;
using duetos::apps::calendar::g_event_count;
using duetos::apps::calendar::g_events;

constexpr const char* kOld = "2026-05-07\tdentist\n2026-06-01\trent\n";

std::string UserFile(bool temp)
{
    char path[duetos::apps::user_scope::kUserScopePathCap];
    EXPECT_TRUE(duetos::apps::user_scope::UserScopedPath("CALENDAR", "alice", temp, path, sizeof(path)));
    return path;
}

std::string Sibling(const char* ext)
{
    std::string p = UserFile(false);
    return p.substr(0, p.size() - 3) + ext;
}

std::string Contents(const std::string& path)
{
    const auto it = g_files.find(Upper(path.c_str()));
    return it == g_files.end() ? std::string() : it->second.bytes;
}

// A new session starts from an empty table, as after a logout scrub.
void NewSession()
{
    g_event_count = 0;
    duetos::apps::calendar::g_table_from_file = false;
}

void AddOne()
{
    EXPECT_TRUE(duetos::apps::calendar::CalendarAddEvent(2027, 1, 2, "new"));
}

// The real Ctrl+S calendar branch of core/boot_tasks.cpp, window active.
void CtrlSOnCalendar()
{
    using duetos::arch::SerialWrite;
    const u32 active = duetos::apps::calendar::CalendarWindow();
    for (int once = 0; once < 1; ++once)
    {
#include "calendar_persist_ctrl_s.inc"
    }
}
}

// What the calendar window shows under the month grid.
bool FooterSays(const char* text)
{
    duetos::apps::calendar::RefreshFooterText();
    return std::string(duetos::apps::calendar::g_footer_text).find(text) != std::string::npos;
}

bool ToastSays(const char* text)
{
    return duetos::drivers::video::g_toast.find(text) != std::string::npos;
}

// What is left on screen after Ctrl+S must say what happened to the file.
void CtrlSTellsTheUserWhereTheOldFileWent()
{
    ResetVolume();
    NewSession();
    AddOne();
    CtrlSOnCalendar();
    EXPECT_TRUE(ToastSays("calendar saved"));
    EXPECT_FALSE(ToastSays(".BD"));

    NewSession(); // never loaded: the file on disk is not the table's
    AddOne();
    CtrlSOnCalendar();
    EXPECT_TRUE(ToastSays("calendar saved"));
    EXPECT_TRUE(ToastSays(".BD0"));

    CtrlSOnCalendar(); // nothing set aside this time
    EXPECT_FALSE(ToastSays(".BD"));
}

void RoundTripLeavesNoCopies()
{
    ResetVolume();
    NewSession();
    AddOne();
    EXPECT_TRUE(CalendarSave());
    NewSession();
    EXPECT_TRUE(CalendarLoad());
    EXPECT_EQ(g_event_count, 1u);
    AddOne();
    EXPECT_TRUE(CalendarSave());
    // CALENDAR/ and the document: no temp, backup or set-aside file.
    EXPECT_EQ(g_files.size(), 2u);
}

// Power loss between "document -> .BAK" and "temp -> document".
void InterruptedSaveLoadsTheBackup()
{
    ResetVolume();
    NewSession();
    Seed(Sibling("BAK"), kOld);
    EXPECT_TRUE(CalendarLoad());
    EXPECT_EQ(g_event_count, 2u);
    EXPECT_TRUE(Contents(UserFile(false)) == kOld);
}

// Power loss during the very first save: only the staged temp exists.
void InterruptedFirstSaveDoesNotBlockLaterSaves()
{
    ResetVolume();
    NewSession();
    Seed(UserFile(true), "2026-05-07\tden");
    EXPECT_FALSE(CalendarLoad());
    AddOne();
    EXPECT_TRUE(CalendarSave());
    EXPECT_EQ(CopiesOf("2026-05-07\tden"), 1u);
    EXPECT_TRUE(Contents(UserFile(false)) == "2027-01-02\tnew\n");
}

void UnreadableFileSurvivesSaves()
{
    ResetVolume();
    NewSession();
    Seed(UserFile(false), kOld);
    g_unreadable.insert(g_files[Upper(UserFile(false).c_str())].slot);
    EXPECT_FALSE(CalendarLoad());
    AddOne();
    EXPECT_TRUE(CalendarSave());
    EXPECT_TRUE(CalendarSave());
    EXPECT_EQ(CopiesOf(kOld), 1u);
}

void DamagedFileSurvivesSaves()
{
    const char* damaged = "2026-05-07\tdentist\n\x01\x02 not an event\n2026-06-01\trent\n";
    ResetVolume();
    NewSession();
    Seed(UserFile(false), damaged);
    EXPECT_TRUE(CalendarLoad()); // the good lines are still shown
    EXPECT_EQ(g_event_count, 2u);
    EXPECT_TRUE(CalendarSave());
    EXPECT_TRUE(CalendarSave());
    EXPECT_EQ(CopiesOf(damaged), 1u);
}

// A file edited after the load (from Files or Notes) still parses whole, but
// holds something the table does not.
void FileChangedOnDiskSurvivesSaves()
{
    const std::string added = std::string(kOld) + "2026-07-01\tadded in notes\n";
    ResetVolume();
    NewSession();
    Seed(UserFile(false), kOld);
    EXPECT_TRUE(CalendarLoad());
    Seed(UserFile(false), added);
    CtrlSOnCalendar();
    EXPECT_EQ(CopiesOf(added), 1u);
    EXPECT_TRUE(ToastSays(".BD0"));

    // The same after a save, with an edit that keeps the length.
    std::string edited = Contents(UserFile(false));
    edited[edited.find("dentist")] = 'D';
    Seed(UserFile(false), edited);
    CtrlSOnCalendar();
    EXPECT_EQ(CopiesOf(edited), 1u);
    EXPECT_TRUE(ToastSays(".BD1"));

    CtrlSOnCalendar(); // untouched since our own save: nothing to keep
    EXPECT_FALSE(ToastSays(".BD"));
}

// A readable file that appeared after the (failed) load is not the table's.
void UnloadedFileSurvivesSaves()
{
    ResetVolume();
    NewSession();
    EXPECT_FALSE(CalendarLoad());
    Seed(UserFile(false), kOld);
    AddOne();
    EXPECT_TRUE(CalendarSave());
    EXPECT_EQ(CopiesOf(kOld), 1u);
}

void NoFreeAsideNameRefusesTheSave()
{
    const char* damaged = "garbage\n";
    ResetVolume();
    NewSession();
    Seed(UserFile(false), damaged);
    for (char n = '0'; n <= '9'; ++n)
    {
        const std::string ext = std::string("BD") + n;
        Seed(Sibling(ext.c_str()), "older");
    }
    (void)CalendarLoad();
    AddOne();
    EXPECT_FALSE(CalendarSave());
    EXPECT_TRUE(Contents(UserFile(false)) == damaged);
    // The user has to clean something up, so the toast has to say what.
    CtrlSOnCalendar();
    EXPECT_TRUE(ToastSays("too many kept .BD files"));
    // With a name free again the reason is gone.
    g_files.erase(Upper(Sibling("BD3").c_str()));
    CtrlSOnCalendar();
    EXPECT_TRUE(ToastSays("calendar saved"));
    EXPECT_FALSE(ToastSays("too many"));
}

// Power loss (or a full disk) after the document was set aside: an empty
// calendar has to say where the earlier file went.
void MissingDocumentNamesTheKeptFile()
{
    ResetVolume();
    NewSession();
    EXPECT_FALSE(CalendarLoad()); // a user with no calendar at all
    EXPECT_FALSE(FooterSays(".BD"));

    Seed(Sibling("BD4"), kOld);
    EXPECT_FALSE(CalendarLoad());
    EXPECT_TRUE(FooterSays("EARLIER FILE KEPT AS .BD4"));

    // A save takes the first free name, so once the user has deleted one the
    // digits say nothing about age: every kept file has to be listed.
    Seed(Sibling("BD7"), "older");
    EXPECT_FALSE(CalendarLoad());
    EXPECT_TRUE(FooterSays("KEPT AS .BD4,7"));
    for (char n = '1'; n <= '9'; ++n)
        Seed(Sibling((std::string("BD") + n).c_str()), "older");
    Seed(UserFile(false), "garbage\n"); // set aside into the freed .BD0
    (void)CalendarLoad();
    AddOne();
    EXPECT_TRUE(CalendarSave());
    g_files.erase(Upper(UserFile(false).c_str()));
    EXPECT_FALSE(CalendarLoad());
    EXPECT_TRUE(FooterSays("KEPT AS .BD0,1,2,3,4,5,6,7,8,9"));

    duetos::apps::calendar::CalendarResetForLogout(); // not the next user's news
    EXPECT_FALSE(FooterSays(".BD"));

    EXPECT_FALSE(CalendarLoad());
    AddOne();
    EXPECT_TRUE(CalendarSave()); // there is a document again
    EXPECT_FALSE(FooterSays(".BD"));
    EXPECT_TRUE(CalendarLoad());
    EXPECT_FALSE(FooterSays(".BD"));
}

// Every slot used, every text at the cap: the whole table must come back,
// and the file must count as the table's own (no set-aside copy).
void FullTableOfLongestEventsRoundTrips()
{
    using duetos::apps::calendar::kEventTextCap;
    using duetos::apps::calendar::kMaxEvents;
    ResetVolume();
    NewSession();
    const std::string longest(kEventTextCap, 'x');
    for (u32 i = 0; i < kMaxEvents; ++i)
        EXPECT_TRUE(duetos::apps::calendar::CalendarAddEvent(2027, static_cast<u8>(1 + i / 28),
                                                             static_cast<u8>(1 + i % 28), longest.c_str()));
    EXPECT_TRUE(CalendarSave());
    NewSession();
    EXPECT_TRUE(CalendarLoad());
    EXPECT_EQ(g_event_count, kMaxEvents);
    EXPECT_TRUE(longest == g_events[kMaxEvents - 1].text);
    EXPECT_TRUE(CalendarSave());
    // CALENDAR/ and the document: no temp, backup or set-aside file.
    EXPECT_EQ(g_files.size(), 2u);
}

} // namespace

int main()
{
    RoundTripLeavesNoCopies();
    InterruptedSaveLoadsTheBackup();
    InterruptedFirstSaveDoesNotBlockLaterSaves();
    UnreadableFileSurvivesSaves();
    DamagedFileSurvivesSaves();
    UnloadedFileSurvivesSaves();
    FileChangedOnDiskSurvivesSaves();
    NoFreeAsideNameRefusesTheSave();
    CtrlSTellsTheUserWhereTheOldFileWent();
    MissingDocumentNamesTheKeptFile();
    FullTableOfLongestEventsRoundTrips();
    return ::duetos_host_test::finish_main("calendar_persist");
}
