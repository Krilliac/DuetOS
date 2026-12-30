// Orderly shutdown marks FAT32 volumes clean (kernel/power/shutdown_hooks.cpp,
// kernel/fs/fat32*.cpp).
//
// Runs the platform's real shutdown hooks against the real FAT32 driver on a
// journalled fake disk. Rules under test:
//   - after a reboot / power-off the FAT[1] clean bit is set and the next mount
//     has nothing to complain about;
//   - a power cut at ANY point leaves the volume marked dirty, or marked clean
//     and really sound and complete;
//   - nothing writes to the volume after it was marked clean;
//   - a volume that was mounted dirty, lost a flush, or is busy stays dirty;
//   - the S3 storage flush neither marks clean nor freezes anything.

#include "drivers/storage/ahci.h"
#include "drivers/storage/nvme.h"
#include "fat32_sparse_disk.h"
#include "fs/quota_policy.h"
#include "fs/system_reserved.h"
#include "fs/system_volume.h"
#include "host_test_helper.h"
#include "log/klog_persist.h"
#include "power/shutdown.h"
#include "power/suspend.h"
#include "subsystems/win32/registry.h"

#include <atomic>
#include <chrono>
#include <thread>

namespace duetos::fs::gpt
{
struct Disk;
u32 GptDiskCount()
{
    return 0u;
}
bool GptProbe(u32, u32*)
{
    return false;
}
void GptProbeAllBlockDevices() {}
const Disk* GptDisk(u32)
{
    return nullptr;
}
} // namespace duetos::fs::gpt

namespace
{
struct HookRow
{
    std::string name;
    duetos::power::ShutdownPhase phase;
    duetos::power::ShutdownHook fn;
};
std::vector<HookRow> g_hooks;
std::string g_serial;
duetos::u64 g_writes_at_controller_off = 0;
duetos::u32 g_registry_saves = 0;
bool g_clean_at_controller_off = false;

void NoteControllerOff()
{
    g_writes_at_controller_off = fat32_sparse::g_disk.write_calls;
    g_clean_at_controller_off = fat32_sparse::RawVolume(fat32_sparse::g_disk.media).CleanBit();
}
} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    g_serial += s;
}
} // namespace duetos::arch

namespace duetos::sched
{
void SchedYield() {}
} // namespace duetos::sched

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::abort();
}
void RandomFillBytes(void* buf, u64 len)
{
    std::memset(buf, 0x5A, static_cast<std::size_t>(len));
}
// The writers that run in the Filesystem phase. This one and the disk quota
// save below really write, as the kernel's do.
void SessionRestoreSave()
{
    const fs::fat32::Volume* v = fs::fat32::Fat32Volume(0);
    if (v != nullptr)
        (void)fs::fat32::Fat32CreateAtPath(v, "SESSION.CFG", "session", 7);
}
bool KlogPersistFlush()
{
    return true;
}
} // namespace duetos::core

namespace duetos::subsystems::win32::registry
{
HiveSaveResult RegistryHiveSave()
{
    ++g_registry_saves;
    return HiveSaveResult::Saved;
}
} // namespace duetos::subsystems::win32::registry

namespace duetos::fs::quota
{
bool QuotaPolicyFlush()
{
    const fat32::Volume* v = fat32::Fat32Volume(0);
    if (v == nullptr)
        return true;
    SystemFileWriteScope scope(v);
    return fat32::Fat32CreateAtPath(v, "QUOTA.TMP", "DQ1\n", 4) == 4 &&
           fat32::Fat32RenameAtPathOverwrite(v, "QUOTA.TMP", "QUOTA.DAT");
}
} // namespace duetos::fs::quota

namespace duetos::drivers::storage
{
const char* BlockDeviceName(u32)
{
    return "sparse0";
}
void NvmeShutdownPrepare(power::ShutdownKind)
{
    NoteControllerOff();
}
void AhciShutdownPrepare(power::ShutdownKind) {}
} // namespace duetos::drivers::storage

namespace duetos::drivers::tpm
{
bool TpmPresent()
{
    return false;
}
void TpmShutdownPrepare(power::ShutdownKind) {}
} // namespace duetos::drivers::tpm

namespace duetos::drivers::watchdog
{
bool WatchdogRequested()
{
    return false;
}
void WatchdogDisarm() {}
} // namespace duetos::drivers::watchdog

// The registry itself has its own test (test_power_shutdown.cpp): record the
// platform's table and run it by phase, once per case.
namespace duetos::power
{
bool PowerShutdownRegister(const char* name, ShutdownPhase phase, ShutdownHook hook)
{
    g_hooks.push_back({name, phase, hook});
    return true;
}
u32 PowerFlushStorage()
{
    return 0;
}
void PowerSuspendSetStorageFlush(SuspendStorageFlushFn) {}
} // namespace duetos::power

namespace
{

using namespace duetos;
using namespace duetos::fs::fat32;
using fat32_sparse::CheckVolume;
using fat32_sparse::g_disk;
using fat32_sparse::RawCheck;
using fat32_sparse::RawVolume;

#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

void RunPhases(bool shutdown)
{
    using power::ShutdownPhase;
    for (ShutdownPhase phase : {ShutdownPhase::Filesystem, ShutdownPhase::BlockFlush, ShutdownPhase::ControllerOff})
    {
        if (phase == ShutdownPhase::ControllerOff && !shutdown)
            return; // PowerFlushStorage (S3) stops here
        for (const HookRow& h : g_hooks)
        {
            if (h.phase == phase)
                h.fn(power::ShutdownKind::PowerOff);
        }
    }
}

const Volume* Mount()
{
    u32 idx = 99u;
    return Fat32Probe(0, &idx) ? Fat32Volume(idx) : nullptr;
}

// The machine lost power: forget the mount without letting it write.
void DropMount()
{
    const u32 gen = g_disk.generation;
    g_disk.generation = gen + 1u;
    (void)Fat32ForgetVolume(0);
    (void)Fat32Shutdown();
}

const Volume* FreshVolume()
{
    DropMount();
    fat32_sparse::ResetDisk(1024u * 1024u); // 512 MiB, 4 KiB clusters
    g_serial.clear();
    if (!Fat32Format(0, g_disk.sectors))
        return nullptr;
    const Volume* v = Mount();
    g_disk.log.clear();
    return v;
}

// A few thousand bytes, so files span clusters.
std::string Text(char c, std::size_t n)
{
    return std::string(n, c);
}

bool Put(const Volume* v, const char* path, const std::string& data)
{
    return Fat32CreateAtPath(v, path, data.data(), data.size()) == static_cast<i64>(data.size());
}

void SomeWork(const Volume* v)
{
    EXPECT_TRUE(Put(v, "A.TXT", Text('a', 9000)));
    EXPECT_TRUE(Put(v, "GONE.TXT", Text('g', 5000)));
    EXPECT_TRUE(Fat32MkdirAtPath(v, "DIR"));
    EXPECT_TRUE(Put(v, "DIR/B.TXT", Text('b', 100)));
    EXPECT_TRUE(Fat32RenameAtPath(v, "DIR/B.TXT", "DIR/C.TXT"));
    EXPECT_TRUE(Fat32DeleteAtPath(v, "GONE.TXT"));
}

bool Contains(const std::string& text, const char* what)
{
    return text.find(what) != std::string::npos;
}

void ShutdownMarksClean()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    SomeWork(v);
    EXPECT_FALSE(RawVolume(g_disk.media).CleanBit()); // in use
    RunPhases(true);
    const RawVolume raw(g_disk.media);
    EXPECT_TRUE(raw.CleanBit(0)); // the bug: nothing ever set it
    EXPECT_TRUE(raw.CleanBit(1));
    EXPECT_TRUE(g_clean_at_controller_off); // before any controller goes offline
    EXPECT_TRUE(g_disk.log.empty());
    const RawCheck state = CheckVolume(g_disk.media);
    EXPECT_TRUE(state.Sound());
    EXPECT_EQ(state.entries.count("/SESSION.CFG"), std::size_t{1}); // later hooks' files are covered
    EXPECT_EQ(state.entries.count("/QUOTA.DAT"), std::size_t{1});   // usage is saved before the freeze
    // The next boot has nothing to report.
    DropMount();
    v = Mount();
    REQUIRE(v != nullptr);
    EXPECT_FALSE(Contains(g_disk.log, "not cleanly unmounted"));
    EXPECT_TRUE(CheckVolume(g_disk.media).entries == state.entries);
    // And is an ordinary writable mount.
    EXPECT_TRUE(Put(v, "NEXT.TXT", "next"));
    EXPECT_FALSE(RawVolume(g_disk.media).CleanBit());
}

// The 1 Hz log writer and running programs do not stop for a shutdown.
void NothingIsWrittenAfterTheCleanMark()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    SomeWork(v);
    RunPhases(true);
    const u64 writes = g_disk.write_calls;
    EXPECT_EQ(writes, g_writes_at_controller_off);
    EXPECT_FALSE(Put(v, "LATE.TXT", "late"));
    EXPECT_TRUE(Fat32AppendAtPath(v, "A.TXT", "late", 4) < 0);
    EXPECT_FALSE(Fat32DeleteAtPath(v, "A.TXT"));
    EXPECT_FALSE(Fat32MkdirAtPath(v, "LATEDIR"));
    EXPECT_FALSE(Fat32RenameAtPath(v, "A.TXT", "Z.TXT"));
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(v, "A.TXT", &e)); // reads still work
    EXPECT_TRUE(Fat32WriteInPlace(v, &e, 0, "late", 4) < 0);
    EXPECT_EQ(g_disk.write_calls, writes);
    EXPECT_TRUE(RawVolume(g_disk.media).CleanBit());
}

void SuspendLeavesTheVolumeInUse()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    SomeWork(v);
    RunPhases(false);
    EXPECT_FALSE(RawVolume(g_disk.media).CleanBit());
    EXPECT_TRUE(Put(v, "RESUMED.TXT", "x"));
}

void DirtyMountStaysDirty()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    SomeWork(v);
    DropMount(); // crash
    v = Mount();
    REQUIRE(v != nullptr);
    EXPECT_TRUE(Contains(g_disk.log, "not cleanly unmounted"));
    EXPECT_TRUE(Put(v, "MORE.TXT", "more"));
    RunPhases(true);
    EXPECT_FALSE(RawVolume(g_disk.media).CleanBit());
    // It cannot be marked clean, but what it wrote is made durable all the same.
    DropMount();
    v = Mount();
    REQUIRE(v != nullptr);
    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "MORE.TXT", &e));
    EXPECT_EQ(Fat32WriteInPlace(v, &e, 0, "last", 4), i64{4});
    const u32 epoch = g_disk.epoch;
    EXPECT_EQ(Fat32FreezeForShutdown().dirty, 1u);
    EXPECT_TRUE(g_disk.epoch > epoch);
}

void FailedFlushStaysDirty()
{
    // Fail each flush of the shutdown in turn, until one run has no failure.
    for (u32 n = 1; n < 40u; ++n)
    {
        const Volume* v = FreshVolume();
        REQUIRE(v != nullptr);
        SomeWork(v);
        g_disk.journal_on = true;
        const fat32_sparse::Media before = g_disk.media;
        g_disk.fail_flush_at = n;
        RunPhases(true);
        const bool failed = g_disk.fail_flush_at == 0u;
        g_disk.fail_flush_at = 0;
        fat32_sparse::PowerCutImages(before, g_disk.journal,
                                     [&](const fat32_sparse::Media& img, const std::string& what)
                                     {
                                         const RawCheck c = CheckVolume(img);
                                         if (RawVolume(img).CleanBit() && !c.Sound())
                                         {
                                             std::printf("flush %u fails, %s: %s\n", n, what.c_str(), c.Text().c_str());
                                             EXPECT_TRUE(c.Sound());
                                         }
                                     });
        if (!failed)
        {
            EXPECT_TRUE(n > 1u);
            return;
        }
    }
    EXPECT_TRUE(false); // never ran out of flushes to fail
}

// Cut the power after every write of a whole session, first mutation to
// shutdown: marked clean must mean "as it was" or "as it ended".
void PowerCutAnywhere()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    const fat32_sparse::Media before = g_disk.media;
    const RawCheck old_state = CheckVolume(before);
    EXPECT_TRUE(old_state.Sound());
    g_disk.journal_on = true;
    SomeWork(v);
    RunPhases(true);
    g_disk.journal_on = false;
    const RawCheck new_state = CheckVolume(g_disk.media);
    EXPECT_TRUE(new_state.Sound());
    u32 images = 0;
    u32 clean = 0;
    u32 clean_final = 0;
    fat32_sparse::PowerCutImages(before, g_disk.journal,
                                 [&](const fat32_sparse::Media& img, const std::string& what)
                                 {
                                     ++images;
                                     if (!RawVolume(img).CleanBit())
                                         return;
                                     ++clean;
                                     const RawCheck c = CheckVolume(img);
                                     const bool final = c.entries == new_state.entries;
                                     clean_final += final ? 1u : 0u;
                                     const bool ok = c.Sound() && (final || c.entries == old_state.entries);
                                     if (!ok)
                                         std::printf("%s: marked clean but %s\n", what.c_str(), c.Text().c_str());
                                     EXPECT_TRUE(ok);
                                 });
    std::printf("power cut: %u images, %u marked clean, %u of them after the shutdown\n", images, clean, clean_final);
    EXPECT_TRUE(images > 50u);
    EXPECT_TRUE(clean_final > 0u);
}

// Overwriting bytes in place changes no metadata, so the volume stays marked
// clean, but the bytes must be on the media before the close-out says so.
void InPlaceDataIsFlushed(bool shutdown)
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    REQUIRE(Put(v, "A.TXT", Text('a', 9000)));
    REQUIRE(Fat32ForgetVolume(0));
    EXPECT_TRUE(RawVolume(g_disk.media).CleanBit());
    for (const bool flush_fails : {false, true})
    {
        v = Mount();
        REQUIRE(v != nullptr);
        DirEntry e{};
        REQUIRE(Fat32LookupPath(v, "A.TXT", &e));
        g_disk.journal.clear();
        g_disk.journal_on = true;
        EXPECT_EQ(Fat32WriteInPlace(v, &e, 10, "new", 3), i64{3});
        g_disk.journal_on = false;
        REQUIRE(!g_disk.journal.empty());
        EXPECT_EQ(g_disk.epoch, g_disk.journal.back().epoch); // still in the write cache
        g_disk.fail_flush_at = flush_fails ? 1u : 0u;
        if (shutdown)
        {
            const Fat32FreezeResult r = Fat32FreezeForShutdown();
            EXPECT_EQ(r.clean, flush_fails ? 0u : 1u);
            EXPECT_EQ(r.dirty, flush_fails ? 1u : 0u);
        }
        else
        {
            EXPECT_TRUE(Fat32ForgetVolume(0));
        }
        if (flush_fails)
            EXPECT_EQ(g_disk.fail_flush_at, 0u);
        else
            EXPECT_TRUE(g_disk.epoch > g_disk.journal.back().epoch); // the bug: no flush at all
        g_disk.fail_flush_at = 0;
        EXPECT_TRUE(CheckVolume(g_disk.media).Sound());
        DropMount();
    }
}

// A frozen volume is still mounted: probing its disk again must not mount it a
// second time, writable.
void FrozenVolumeIsNotMountedTwice()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    SomeWork(v);
    RunPhases(true);
    const u32 count = Fat32VolumeCount();
    EXPECT_TRUE(Mount() == v); // the bug: a second slot
    EXPECT_EQ(Fat32VolumeCount(), count);
    EXPECT_FALSE(Put(v, "LATE.TXT", "late"));
    EXPECT_TRUE(RawVolume(g_disk.media).CleanBit());
}

// `mkfs` of a mounted disk: the new file system starts out marked clean, so the
// mount of the old one, which knows it has cleared the bit, must not live on.
void FormatEndsTheOldMount(bool frozen)
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    SomeWork(v);
    if (frozen)
        RunPhases(true);
    REQUIRE(Fat32Format(0, g_disk.sectors));
    EXPECT_TRUE(RawVolume(g_disk.media).CleanBit());
    v = Mount();
    REQUIRE(v != nullptr);
    EXPECT_EQ(Fat32VolumeCount(), 1u);
    DirEntry e{};
    EXPECT_FALSE(Fat32LookupPath(v, "A.TXT", &e));
    EXPECT_TRUE(Put(v, "NEW.TXT", "new"));
    EXPECT_FALSE(RawVolume(g_disk.media).CleanBit()); // in use: a crash now must be seen
    EXPECT_TRUE(CheckVolume(g_disk.media).Sound());
    EXPECT_TRUE(Fat32ForgetVolume(0));
    EXPECT_TRUE(RawVolume(g_disk.media).CleanBit());
}

std::atomic<u64> g_held_pos{0};
bool Held(u64 pos, u64)
{
    const u64 want = g_held_pos.load();
    return want != 0 && pos == want;
}

// A file deleted while a program still has it open keeps its clusters until
// the last close. At shutdown there is no later close: free them, then certify.
void UnlinkedOpenFileIsFreed()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    REQUIRE(Put(v, "OPEN.TMP", Text('o', 20000)));
    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "OPEN.TMP", &e));
    g_held_pos.store(e.slot_pos);
    EXPECT_TRUE(Fat32DeleteAtPath(v, "OPEN.TMP"));
    EXPECT_EQ(CheckVolume(g_disk.media).lost, 5u); // still held
    RunPhases(true);
    const RawCheck c = CheckVolume(g_disk.media);
    EXPECT_TRUE(c.Sound());
    EXPECT_TRUE(RawVolume(g_disk.media).CleanBit());
    g_held_pos.store(0);
}

// A task stuck inside a FAT32 call must not hang the reboot, and its volume
// must not be called clean.
void BusyVolumeStaysDirty()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    SomeWork(v);
    std::atomic<int> stage{0};
    std::thread holder(
        [&]
        {
            internal::Fat32VolumeGuard guard(v);
            stage = 1;
            while (stage != 2)
                std::this_thread::yield();
        });
    while (stage != 1)
        std::this_thread::yield();
    const auto t0 = std::chrono::steady_clock::now();
    for (const HookRow& h : g_hooks)
    {
        if (h.phase == power::ShutdownPhase::ControllerOff)
            h.fn(power::ShutdownKind::Reboot);
    }
    const auto waited = std::chrono::steady_clock::now() - t0;
    stage = 2;
    holder.join();
    EXPECT_TRUE(waited < std::chrono::seconds(5));
    EXPECT_FALSE(RawVolume(g_disk.media).CleanBit());
}

} // namespace

namespace
{
// Registry changes reach the disk up to some seconds late, so every way to
// switch the machine off, restart it or put it to sleep saves them first.
void RegistryIsSavedFirst()
{
    (void)Mount();
    g_registry_saves = 0;
    RunPhases(false);
    EXPECT_EQ(g_registry_saves, 1u);
    RunPhases(true);
    EXPECT_EQ(g_registry_saves, 2u);
}
} // namespace

int main()
{
    power::PowerShutdownInit();
    RegistryIsSavedFirst();
    EXPECT_TRUE(Fat32RegisterIdentityProbe(&Held));
    ShutdownMarksClean();
    NothingIsWrittenAfterTheCleanMark();
    SuspendLeavesTheVolumeInUse();
    DirtyMountStaysDirty();
    FailedFlushStaysDirty();
    PowerCutAnywhere();
    InPlaceDataIsFlushed(false);
    InPlaceDataIsFlushed(true);
    FrozenVolumeIsNotMountedTwice();
    FormatEndsTheOldMount(false);
    FormatEndsTheOldMount(true);
    UnlinkedOpenFileIsFreed();
    BusyVolumeStaysDirty();
    EXPECT_EQ(g_disk.bad_transfers, 0u);
    return ::duetos_host_test::finish_main("fat32_clean_shutdown");
}
