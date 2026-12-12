// Hosted ASan + UBSan test, wave-2 lane w2k (B-B13, B-B14): boot-path A/B
// slot accounting against the persisted ESP record. kernel/fs/updater.cpp
// and kernel/fs/boot_slot.cpp are compiled verbatim over a minimal
// in-memory ESP (path -> bytes).
//
// B13: the first heartbeat used to run MarkHealthy on the in-RAM state
// (Default() plus the cmdline slot) and persist it over
// /boot/duetos-slot.cfg, wiping installed_epoch (the anti-rollback floor)
// and the pending record on every boot. The confirm step must load the
// record first.
//
// B14: nothing in production ever decremented tries_remaining, so a pending
// kernel that hung after GRUB loaded it was selected forever. Each boot now
// charges an attempt before the health mark; once the budget is spent GRUB
// boots the active slot and that boot rolls the install back.
//
// Review: a persist failure after the slot record landed (grub.cfg or the
// flush failed) must be retried by re-persisting the charged record, not by
// re-running the attempt (which reloads the record and charges again).
// BootSlotTransition is extracted from kernel/diag/heartbeat.cpp.

#include "crypto_host_shims.h"
#include "fs/boot_slot.h"
#include "fs/fat32.h"
#include "fs/installer.h"
#include "fs/updater.h"
#include "host_test_helper.h"
#include "log/klog.h"

#include <cstring>
#include <map>
#include <string>
#include <vector>

using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

namespace bs = duetos::fs::boot_slot;
namespace upd = duetos::fs::updater;
namespace fat = duetos::fs::fat32;

fat::Volume g_esp{};
std::map<std::string, std::vector<u8>> g_files;

std::string FileText(const char* path)
{
    const auto it = g_files.find(path);
    return it == g_files.end() ? std::string() : std::string(it->second.begin(), it->second.end());
}

} // namespace

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace duetos::fs::fat32
{
bool Fat32VolumeIsReadOnly(const Volume* v)
{
    return v == nullptr || v->read_only;
}
bool Fat32LookupPath(const Volume* v, const char* path, DirEntry* out)
{
    if (v != &g_esp)
        return false;
    const std::string p(path);
    *out = DirEntry{};
    if (p == "/boot" || p == "/boot/grub" || p == "/EFI" || p == "/EFI/BOOT")
    {
        out->attributes = 0x10;
        return true;
    }
    const auto it = g_files.find(p);
    if (it == g_files.end())
        return false;
    out->attributes = 0x20;
    out->size_bytes = static_cast<u32>(it->second.size());
    std::strncpy(out->name, p.c_str(), sizeof(out->name) - 1);
    return true;
}
i64 Fat32ReadFile(const Volume*, const DirEntry* e, void* out, u64 max)
{
    const auto it = g_files.find(e->name);
    if (it == g_files.end())
        return -1;
    const u64 take = it->second.size() < max ? it->second.size() : max;
    std::memcpy(out, it->second.data(), take);
    return static_cast<i64>(take);
}
bool Fat32MkdirAtPath(const Volume*, const char*)
{
    return true;
}
} // namespace duetos::fs::fat32

namespace duetos::fs::installer
{
bool StageFileVerified(const fat32::Volume* vol, const char* path, const u8* bytes, u64 len)
{
    if (vol != &g_esp || vol->read_only)
        return false;
    g_files[path] = std::vector<u8>(bytes, bytes + len);
    return true;
}
// Same two artefacts as the kernel bridge, in the same order: the slot
// record, then grub.cfg regenerated from it. g_fail_grub_writes > 0 fails
// that many grub.cfg writes after the record already landed.
int g_fail_grub_writes = 0;
bool PersistSlotState(const fat32::Volume* vol, const boot_slot::State& state)
{
    struct Ctx
    {
        const fat32::Volume* vol;
    } ctx{vol};
    auto save_fn = +[](void* c, const u8* buf, u64 len) -> bool
    { return StageFileVerified(static_cast<Ctx*>(c)->vol, boot_slot::kSlotStateFilePath, buf, len); };
    if (!boot_slot::SaveVia(save_fn, &ctx, state))
        return false;
    if (g_fail_grub_writes > 0)
    {
        --g_fail_grub_writes;
        return false;
    }
    u8 cfg[boot_slot::kGrubCfgCapacity];
    const u64 n = boot_slot::GrubCfgGenerate(state, cfg, sizeof(cfg));
    return n != 0 && StageFileVerified(vol, boot_slot::kGrubCfgPath, cfg, n);
}
// Same contract as the kernel helper: grub.cfg equals what PersistSlotState
// would write for `state`, or none is managed.
bool BootSlotGrubCfgCurrent(const fat32::Volume*, const boot_slot::State& state)
{
    u8 cfg[boot_slot::kGrubCfgCapacity];
    const u64 n = boot_slot::GrubCfgGenerate(state, cfg, sizeof(cfg));
    const auto it = g_files.find(boot_slot::kGrubCfgPath);
    // No grub.cfg models a volume without /boot/grub (nothing managed).
    return it == g_files.end() || it->second == std::vector<u8>(cfg, cfg + n);
}
} // namespace duetos::fs::installer

namespace duetos::core
{
#include "w2k_boot_slot_transition.inc"
} // namespace duetos::core

namespace
{

void SeedRecord(const bs::State& st)
{
    g_files.clear();
    g_esp = fat::Volume{};
    EXPECT_TRUE(duetos::fs::installer::PersistSlotState(&g_esp, st));
}

bs::State Disk()
{
    bs::State st{};
    EXPECT_TRUE(upd::UpdaterLoadEspState(&g_esp, &st));
    return st;
}

// Kernel start: in-RAM state is Default() with `active` overridden from the
// cmdline `slot=` (boot_bringup.cpp does exactly this).
void BootKernel(bs::Slot cmdline_slot)
{
    bs::State ram = bs::Default();
    if (cmdline_slot != bs::Slot::kInvalid)
        ram.active = cmdline_slot;
    bs::SetCurrentState(ram);
}

// B13: steady-state boot of slot A with an installed epoch keeps the floor.
void TestHealthyBootKeepsEpoch()
{
    bs::State rec = bs::Default();
    rec.installed_epoch = 5;
    SeedRecord(rec);
    BootKernel(bs::Slot::kA);
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kA), upd::UpdateStatus::Ok);
    EXPECT_EQ(upd::UpdaterConfirmBootHealthy(&g_esp, bs::Slot::kA), upd::UpdateStatus::Ok);
    const bs::State d = Disk();
    EXPECT_EQ(d.installed_epoch, 5u);
    EXPECT_TRUE(d.active == bs::Slot::kA);
    EXPECT_EQ(bs::CurrentState().installed_epoch, 5u);
}

// B13: a healthy boot of the pending slot promotes it WITH its epoch, and a
// boot of the active slot while B is pending keeps the pending record.
void TestPendingPromotionCarriesEpoch()
{
    SeedRecord(bs::BeginInstallWithEpoch(
        []
        {
            bs::State s = bs::Default();
            s.installed_epoch = 5;
            return s;
        }(),
        bs::Slot::kB, 6));
    BootKernel(bs::Slot::kB);
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kB), upd::UpdateStatus::Ok);
    EXPECT_EQ(upd::UpdaterConfirmBootHealthy(&g_esp, bs::Slot::kB), upd::UpdateStatus::Ok);
    bs::State d = Disk();
    EXPECT_TRUE(d.active == bs::Slot::kB);
    EXPECT_TRUE(d.pending == bs::Slot::kInvalid);
    EXPECT_EQ(d.installed_epoch, 6u);
    EXPECT_EQ(d.tries_remaining, 3u);

    // No slot= on the cmdline (dev / legacy entry): the running slot is
    // unknown, so nothing is charged or confirmed and the record stays put
    // (the confirm must not demote it back to A either).
    BootKernel(bs::Slot::kInvalid);
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kInvalid), upd::UpdateStatus::RunningSlotUnknown);
    EXPECT_EQ(upd::UpdaterConfirmBootHealthy(&g_esp, bs::Slot::kInvalid), upd::UpdateStatus::RunningSlotUnknown);
    d = Disk();
    EXPECT_TRUE(d.active == bs::Slot::kB);
    EXPECT_EQ(d.installed_epoch, 6u);
}

// Review item 7: a boot whose slot= is missing (legacy entry) or names a
// slot the record does not expect never promotes the pending install.
void TestUnknownRunningSlotNeverPromotes()
{
    SeedRecord(bs::BeginInstallWithEpoch(bs::Default(), bs::Slot::kB, 4));
    const std::vector<u8> before = g_files[bs::kSlotStateFilePath];
    BootKernel(bs::Slot::kInvalid);
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kInvalid), upd::UpdateStatus::RunningSlotUnknown);
    EXPECT_EQ(upd::UpdaterConfirmBootHealthy(&g_esp, bs::Slot::kInvalid), upd::UpdateStatus::RunningSlotUnknown);
    EXPECT_TRUE(g_files[bs::kSlotStateFilePath] == before);
    bs::State d = Disk();
    EXPECT_TRUE(d.active == bs::Slot::kA);
    EXPECT_TRUE(d.pending == bs::Slot::kB);
    EXPECT_EQ(d.installed_epoch, 0u);

    // slot=b against a record that expects only A (no install pending).
    SeedRecord(bs::Default());
    BootKernel(bs::Slot::kB);
    EXPECT_EQ(upd::UpdaterConfirmBootHealthy(&g_esp, bs::Slot::kB), upd::UpdateStatus::RunningSlotUnknown);
    d = Disk();
    EXPECT_TRUE(d.active == bs::Slot::kA);
    EXPECT_TRUE(d.last_healthy == bs::Slot::kA);
}

// Review item 5: a crash between the state-file commit and the grub.cfg
// regenerate leaves the old `set default`. The next boot attempt sees the
// record unchanged but grub.cfg stale, and rewrites grub.cfg.
void TestStaleGrubCfgIsReconciled()
{
    // Record: B pending with no tries left (GRUB should default to A) ...
    bs::State rec = bs::BeginInstall(bs::Default(), bs::Slot::kB);
    rec.tries_remaining = 0;
    SeedRecord(rec);
    // ... but grub.cfg is still the one generated while B had tries.
    u8 stale[bs::kGrubCfgCapacity];
    const u64 n = bs::GrubCfgGenerate(bs::BeginInstall(bs::Default(), bs::Slot::kB), stale, sizeof(stale));
    g_files[bs::kGrubCfgPath] = std::vector<u8>(stale, stale + n);
    EXPECT_TRUE(FileText(bs::kGrubCfgPath).find("set default=1") != std::string::npos);
    BootKernel(bs::Slot::kB); // GRUB still picked B; its budget is spent
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kB), upd::UpdateStatus::Ok);
    EXPECT_EQ(Disk().tries_remaining, 0u);
    EXPECT_TRUE(FileText(bs::kGrubCfgPath).find("set default=0") != std::string::npos);
}

// B14: pending B with 3 tries hangs before its health mark three times.
// GRUB then boots A, and that boot rolls the install back.
void TestHangingPendingKernelRunsOutOfTries()
{
    SeedRecord(bs::BeginInstallWithEpoch(bs::Default(), bs::Slot::kB, 2));
    EXPECT_TRUE(FileText(bs::kGrubCfgPath).find("set default=1") != std::string::npos);
    for (u32 boot = 0; boot < 3; ++boot)
    {
        BootKernel(bs::Slot::kB);
        EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kB), upd::UpdateStatus::Ok);
        // ... hang: no UpdaterConfirmBootHealthy.
    }
    bs::State d = Disk();
    EXPECT_TRUE(d.pending == bs::Slot::kB);
    EXPECT_EQ(d.tries_remaining, 0u);
    EXPECT_TRUE(FileText(bs::kGrubCfgPath).find("set default=0") != std::string::npos);

    BootKernel(bs::Slot::kA);
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kA), upd::UpdateStatus::Ok);
    EXPECT_EQ(upd::UpdaterConfirmBootHealthy(&g_esp, bs::Slot::kA), upd::UpdateStatus::Ok);
    d = Disk();
    EXPECT_TRUE(d.active == bs::Slot::kA);
    EXPECT_TRUE(d.pending == bs::Slot::kInvalid);
    EXPECT_EQ(d.pending_epoch, 0u);
}

// B14: a pending kernel that comes up healthy on its second attempt is
// promoted and gets a full budget back.
void TestPendingHealthyOnSecondAttempt()
{
    SeedRecord(bs::BeginInstall(bs::Default(), bs::Slot::kB));
    BootKernel(bs::Slot::kB);
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kB), upd::UpdateStatus::Ok);
    BootKernel(bs::Slot::kB);
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kB), upd::UpdateStatus::Ok);
    EXPECT_EQ(Disk().tries_remaining, 1u);
    EXPECT_EQ(upd::UpdaterConfirmBootHealthy(&g_esp, bs::Slot::kB), upd::UpdateStatus::Ok);
    const bs::State d = Disk();
    EXPECT_TRUE(d.active == bs::Slot::kB);
    EXPECT_TRUE(d.pending == bs::Slot::kInvalid);
    EXPECT_EQ(d.tries_remaining, 3u);
}

// No ESP record at all (fresh dev volume): RAM-only accounting, then the
// confirm writes a record derived from the cmdline slot.
void TestNoRecordFallsBackToRam()
{
    g_files.clear();
    g_esp = fat::Volume{};
    BootKernel(bs::Slot::kB);
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kB), upd::UpdateStatus::Ok);
    EXPECT_TRUE(g_files.empty());
    EXPECT_EQ(upd::UpdaterConfirmBootHealthy(&g_esp, bs::Slot::kB), upd::UpdateStatus::Ok);
    EXPECT_TRUE(Disk().active == bs::Slot::kB);
    EXPECT_EQ(upd::UpdaterConfirmBootHealthy(nullptr, bs::Slot::kB), upd::UpdateStatus::PersistStateFailed);
}

} // namespace

// Review: grub.cfg write fails on the attempt and on the first retry, then
// succeeds. The heartbeat retries (BootSlotTransition) must charge exactly
// one try in total.
void TestPersistRetryChargesOnce()
{
    SeedRecord(bs::BeginInstall(bs::Default(), bs::Slot::kB)); // tries 3
    BootKernel(bs::Slot::kB);
    bool retry_pending = false;
    bs::State retry_state{};
    bs::State st{};
    duetos::fs::installer::g_fail_grub_writes = 2;
    EXPECT_EQ(duetos::core::BootSlotTransition(&g_esp, bs::Slot::kB, false, &retry_pending, &retry_state, &st),
              upd::UpdateStatus::PersistStateFailed);
    EXPECT_TRUE(retry_pending);
    EXPECT_EQ(duetos::core::BootSlotTransition(&g_esp, bs::Slot::kB, false, &retry_pending, &retry_state, &st),
              upd::UpdateStatus::PersistStateFailed);
    EXPECT_EQ(duetos::core::BootSlotTransition(&g_esp, bs::Slot::kB, false, &retry_pending, &retry_state, &st),
              upd::UpdateStatus::Ok);
    EXPECT_FALSE(retry_pending);
    const bs::State d = Disk();
    EXPECT_TRUE(d.pending == bs::Slot::kB);
    EXPECT_EQ(d.tries_remaining, 2u);
    EXPECT_EQ(st.tries_remaining, 2u);
    EXPECT_TRUE(FileText(bs::kGrubCfgPath).find("set default=1") != std::string::npos);
    duetos::fs::installer::g_fail_grub_writes = 0;
}

int main()
{
    TestHealthyBootKeepsEpoch();
    TestPendingPromotionCarriesEpoch();
    TestHangingPendingKernelRunsOutOfTries();
    TestPendingHealthyOnSecondAttempt();
    TestNoRecordFallsBackToRam();
    TestUnknownRunningSlotNeverPromotes();
    TestStaleGrubCfgIsReconciled();
    TestPersistRetryChargesOnce();
    return duetos_host_test::finish_main("w2k_boot_slot_accounting");
}
