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
//
// grubenv (round 6): GRUB spends a try from /boot/grub/grubenv before it
// boots the pending entry, so a pending kernel that dies before storage
// mounts still runs out. The generated grub.cfg is executed by a small
// interpreter for exactly the GRUB script subset the generator emits (set,
// load_env, save_env, `[ -n ]` / `[ = ]` ifs, multiboot2), and grubenv is
// checked byte for byte (grub-editenv 2.12 lists and rewrites the same
// block). tools/test/bootslot-grubenv-smoke.sh runs the real GRUB.

#include "boot_slot_spinlock_shim.h"
#include "crypto_host_shims.h"
#include "fs/boot_slot.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h" // kAttrDirectory (BootSlotLayoutPresent)
#include "fs/installer.h"
#include "fs/updater.h"
#include "host_test_helper.h"
#include "log/klog.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using duetos::i32;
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
int g_unselected_warns = 0;
int g_read_only_warns = 0;
void Log(LogLevel level, const char*, const char* message, const char*, u32)
{
    if (level == LogLevel::Warn && std::strstr(message, "no ESP selected") != nullptr)
        ++g_unselected_warns;
    if (level == LogLevel::Warn && std::strstr(message, "ESP is read-only") != nullptr)
        ++g_read_only_warns;
}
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
// Registered volumes for BootSlotLayoutPresent: g_esp when g_esp_registered,
// plus one foreign volume with no files.
bool g_esp_registered = true;
Volume g_other{};
u32 Fat32VolumeCount()
{
    return g_esp_registered ? 2u : 1u;
}
const Volume* Fat32Volume(u32 index)
{
    if (index == 0)
        return &g_other;
    return (index == 1 && g_esp_registered) ? &g_esp : nullptr;
}
// The latched ESP (fs/system_volume.h); nullptr models "none selected".
const Volume* g_selected_esp = nullptr;
const Volume* Fat32EspVolume()
{
    return g_selected_esp;
}
bool g_lock_busy = false;
bool Fat32BeginBestEffort(u64)
{
    return !g_lock_busy;
}
void Fat32EndBestEffort() {}
bool Fat32BeginBestEffortForVolume(const Volume*, u64)
{
    return !g_lock_busy;
}
void Fat32EndBestEffortForVolume(const Volume*) {}
Fat32TryStatus Fat32TryAcquireEspVolume(u64, const Volume** out_vol)
{
    if (out_vol != nullptr)
        *out_vol = nullptr;
    if (g_selected_esp == nullptr)
        return Fat32TryStatus::None;
    if (g_lock_busy)
        return Fat32TryStatus::Busy;
    if (g_selected_esp->read_only)
        return Fat32TryStatus::ReadOnly;
    if (out_vol != nullptr)
        *out_vol = g_selected_esp;
    return Fat32TryStatus::Ok;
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
// Same three artefacts as the kernel bridge, in the same order: the slot
// record, grub.cfg regenerated from it, then grubenv. g_fail_grub_writes > 0
// fails that many grub.cfg writes after the record already landed;
// g_persist_stop = N (1 or 2) models a crash, or a failed write, after the
// first N artefacts of the next persist.
int g_fail_grub_writes = 0;
int g_persist_stop = 0;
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
    const int stop = g_persist_stop;
    g_persist_stop = 0;
    if (stop == 1)
        return false;
    if (g_fail_grub_writes > 0)
    {
        --g_fail_grub_writes;
        return false;
    }
    u8 cfg[boot_slot::kGrubCfgCapacity];
    const u64 n = boot_slot::GrubCfgGenerate(state, cfg, sizeof(cfg));
    if (n == 0 || !StageFileVerified(vol, boot_slot::kGrubCfgPath, cfg, n))
        return false;
    if (stop == 2)
        return false;
    u8 env[boot_slot::kGrubEnvBytes];
    return boot_slot::GrubEnvGenerate(state, env, sizeof(env)) == boot_slot::kGrubEnvBytes &&
           StageFileVerified(vol, boot_slot::kGrubEnvPath, env, sizeof(env));
}
// The boot-time staging repair is exercised against the real FAT32 driver in
// test_system_reserved_w2r; this in-memory ESP never holds a half-promoted file.
bool RecoverBootSlotFiles(const fat32::Volume*)
{
    return true;
}
// Same contract as the kernel helper: grub.cfg (and grubenv, with no live
// loader counter) equal what PersistSlotState would write, or none is managed.
bool BootSlotGrubCfgCurrent(const fat32::Volume*, const boot_slot::State& state)
{
    u8 cfg[boot_slot::kGrubCfgCapacity];
    const u64 n = boot_slot::GrubCfgGenerate(state, cfg, sizeof(cfg));
    const auto it = g_files.find(boot_slot::kGrubCfgPath);
    // No grub.cfg models a volume without /boot/grub (nothing managed).
    if (it == g_files.end())
        return true;
    if (it->second != std::vector<u8>(cfg, cfg + n))
        return false;
    if ((state.pending == boot_slot::Slot::kA || state.pending == boot_slot::Slot::kB) && state.tries_remaining > 0)
        return true;
    u8 env[boot_slot::kGrubEnvBytes];
    boot_slot::GrubEnvGenerate(state, env, sizeof(env));
    const auto env_it = g_files.find(boot_slot::kGrubEnvPath);
    return env_it != g_files.end() && env_it->second == std::vector<u8>(env, env + sizeof(env));
}
#include "w2k_boot_slot_layout_present.inc"
#include "w2k_boot_slot_layout_present_best_effort.inc"
} // namespace duetos::fs::installer

namespace duetos::core
{
#include "w2k_boot_slot_transition.inc"
#include "w2k_boot_slot_no_volume.inc"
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

namespace
{

// ---- Minimal GRUB-script interpreter for the generated grub.cfg ----------
// Covers the generator's subset only; anything else is ignored like a
// harmless command (insmod, set root, search, boot). A construct this does
// not understand makes the test fail rather than guess.

std::string Trim(const std::string& x)
{
    const auto b = x.find_first_not_of(" \t");
    if (b == std::string::npos)
        return std::string();
    const auto e = x.find_last_not_of(" \t");
    return x.substr(b, e - b + 1);
}

std::vector<std::string> SplitCommands(const std::string& line)
{
    std::vector<std::string> out;
    std::string cur;
    for (char c : line)
    {
        if (c == ';')
        {
            out.push_back(Trim(cur));
            cur.clear();
        }
        else
        {
            cur += c;
        }
    }
    if (!Trim(cur).empty())
        out.push_back(Trim(cur));
    return out;
}

struct GrubSim
{
    std::map<std::string, std::string> env;
    char default_entry = '?';
    std::string booted_cmdline;
    bool error = false;
    // GRUB functions defined at top level, and whether the running entry has
    // called the heap-headroom function since its last `multiboot2`.
    std::set<std::string> functions;
    bool headroom = false;

    std::string Var(const std::string& name) const
    {
        const auto it = env.find(name);
        return it == env.end() ? std::string() : it->second;
    }

    // `[ -n "${v}" ]` and `[ "${v}" = "N" ]`.
    bool Cond(const std::string& c)
    {
        if (c.rfind("[ -n \"${", 0) == 0)
        {
            const auto close = c.find("}\"");
            return !Var(c.substr(8, close - 8)).empty();
        }
        if (c.rfind("[ \"${", 0) == 0)
        {
            const auto close = c.find("}\"");
            const std::string var = c.substr(5, close - 5);
            const auto q1 = c.find(" = \"");
            const auto q2 = c.rfind("\" ]");
            if (q1 == std::string::npos || q2 == std::string::npos)
            {
                error = true;
                return false;
            }
            return Var(var) == c.substr(q1 + 4, q2 - q1 - 4);
        }
        error = true;
        return false;
    }

    // `${name}` expansion plus double-quote removal, as GRUB does for a word.
    std::string Expand(const std::string& word) const
    {
        std::string out;
        for (size_t i = 0; i < word.size(); ++i)
        {
            if (word[i] == '"')
                continue;
            if (word[i] == '$' && i + 1 < word.size() && word[i + 1] == '{')
            {
                const auto close = word.find('}', i);
                out += Var(word.substr(i + 2, close - i - 2));
                i = close;
                continue;
            }
            out += word[i];
        }
        return out;
    }

    // Whitespace-separated words; double quotes group (and are kept for
    // Expand to strip).
    static std::vector<std::string> Words(const std::string& cmd)
    {
        std::vector<std::string> out;
        std::string cur;
        bool quoted = false;
        for (char c : cmd)
        {
            if (c == '"')
                quoted = !quoted;
            if ((c == ' ' || c == '\t') && !quoted)
            {
                if (!cur.empty())
                    out.push_back(cur);
                cur.clear();
                continue;
            }
            cur += c;
        }
        if (!cur.empty())
            out.push_back(cur);
        return out;
    }

    // Devices: the one grub.cfg was read from ("cfgdev", the initial $root)
    // holds g_files. Every other device -- including the `(hd0,gpt1)` an
    // entry's root clause names -- is modelled as a DIFFERENT disk with no
    // files, so a path that silently follows $root after `set root` misses
    // grubenv and the test sees it.
    std::vector<u8>* Resolve(const std::string& path)
    {
        std::string dev = Var("root");
        std::string rel = path;
        if (!path.empty() && path[0] == '(')
        {
            const auto close = path.find(')');
            dev = path.substr(1, close - 1);
            rel = path.substr(close + 1);
        }
        if (!dev.empty() && dev[0] == '(')
            dev = dev.substr(1, dev.size() - 2);
        if (dev != "cfgdev")
            return nullptr;
        const auto it = g_files.find(rel);
        return it == g_files.end() ? nullptr : &it->second;
    }

    // GRUB's envblk: header, name=value lines, '#' padding; save_env
    // rewrites the file in place at its existing size.
    void LoadEnv(const std::string& path, const std::string& var)
    {
        const std::vector<u8>* f = Resolve(path);
        const std::string text = f == nullptr ? std::string() : std::string(f->begin(), f->end());
        if (text.rfind("# GRUB Environment Block\n", 0) != 0)
            return; // GRUB prints an error and leaves the variable unset
        std::istringstream in(text);
        std::string line;
        while (std::getline(in, line))
        {
            if (line.rfind(var + "=", 0) == 0)
                env[var] = line.substr(var.size() + 1);
        }
    }
    void SaveEnv(const std::string& path, const std::string& var)
    {
        std::vector<u8>* f = Resolve(path);
        if (f == nullptr || f->size() < 64)
            return; // GRUB refuses: no existing block to rewrite
        const u64 size = f->size();
        std::string block = "# GRUB Environment Block\n" + var + "=" + Var(var) + "\n";
        block.append(size - block.size(), '#');
        f->assign(block.begin(), block.end());
    }

    void Run(const std::string& cmd)
    {
        if (cmd.empty())
            return;
        if (cmd.rfind("set ", 0) == 0)
        {
            const auto eq = cmd.find('=');
            const std::string name = cmd.substr(4, eq - 4);
            const std::string value = Expand(cmd.substr(eq + 1));
            if (name == "default")
                default_entry = value.empty() ? '?' : value[0];
            env[name] = value;
        }
        else if (cmd.rfind("load_env -f ", 0) == 0 || cmd.rfind("save_env -f ", 0) == 0)
        {
            const std::vector<std::string> w = Words(cmd);
            if (w.size() != 4)
            {
                error = true;
                return;
            }
            if (cmd[0] == 'l')
                LoadEnv(Expand(w[2]), w[3]);
            else
                SaveEnv(Expand(w[2]), w[3]);
        }
        else if (cmd.rfind("multiboot2 ", 0) == 0)
        {
            booted_cmdline = cmd.substr(11);
            headroom = false;
        }
        else if (cmd.rfind("insmod ", 0) == 0 || cmd.rfind("unset ", 0) == 0)
        {
            // Module loads and variable unsets do not affect slot selection.
        }
        else if (cmd == "duetos_heap_headroom")
        {
            // A call must name a function the cfg defined earlier.
            if (functions.count(cmd) == 0)
                error = true;
            headroom = true;
        }
        else if (cmd == "boot")
        {
            // Every entry must reserve GRUB heap headroom after multiboot2.
            if (!headroom)
                error = true;
        }
    }

    // One-line `if COND; then CMD; ...; fi`.
    void RunLine(const std::string& line)
    {
        if (line.rfind("if ", 0) == 0 && line.size() > 4 && line.compare(line.size() - 2, 2, "fi") == 0)
        {
            const std::vector<std::string> parts = SplitCommands(line.substr(3));
            if (parts.size() < 3 || parts[1].rfind("then ", 0) != 0 || parts.back() != "fi")
            {
                error = true;
                return;
            }
            if (!Cond(parts[0]))
                return;
            Run(parts[1].substr(5));
            for (size_t i = 2; i + 1 < parts.size(); ++i)
                Run(parts[i]);
            return;
        }
        for (const std::string& c : SplitCommands(line))
            Run(c);
    }
};

// Kernel paths GRUB cannot load (missing or not a valid ELF).
std::set<std::string> g_broken_kernels;

// Boot GRUB on g_files' grub.cfg: returns the booted kernel cmdline
// ("<path> slot=x"), applying any save_env to g_files.
std::string GrubBoot()
{
    GrubSim sim;
    sim.env["root"] = "cfgdev";
    std::istringstream in(FileText(bs::kGrubCfgPath));
    std::string raw;
    std::vector<std::vector<std::string>> entries;
    std::vector<bool> skip; // multi-line if stack: true = skipping
    bool in_entry = false;
    bool in_function = false;
    while (std::getline(in, raw))
    {
        const std::string line = Trim(raw);
        if (line.empty() || line[0] == '#')
            continue;
        if (in_function)
        {
            // Function bodies only matter to real GRUB (heap headroom); skip
            // to the closing brace.
            in_function = (line != "}");
            continue;
        }
        if (!in_entry && line.rfind("function ", 0) == 0 && line.back() == '{')
        {
            sim.functions.insert(Trim(line.substr(9, line.size() - 10)));
            in_function = true;
            continue;
        }
        if (in_entry)
        {
            if (line == "}")
                in_entry = false;
            else
                entries.back().push_back(line);
            continue;
        }
        if (line.rfind("menuentry ", 0) == 0)
        {
            entries.emplace_back();
            in_entry = true;
            continue;
        }
        const bool skipping = !skip.empty() && skip.back();
        if (line.rfind("if ", 0) == 0 && line.compare(line.size() - 4, 4, "then") == 0)
        {
            const std::string cond = Trim(line.substr(3, line.size() - 3 - 4));
            skip.push_back(skipping || !sim.Cond(cond.substr(0, cond.size() - 1)));
            continue;
        }
        if (line == "fi")
        {
            EXPECT_FALSE(skip.empty());
            if (!skip.empty())
                skip.pop_back();
            continue;
        }
        if (!skipping)
            sim.RunLine(line);
    }
    EXPECT_TRUE(skip.empty());
    // GRUB boots `default`; when that entry fails (here: its multiboot2
    // kernel is in g_broken_kernels), it tries each entry of `fallback` in
    // order. Every entry it enters runs its commands, save_env included.
    std::vector<u32> order{static_cast<u32>(sim.default_entry - '0')};
    std::istringstream fb(sim.Var("fallback"));
    for (std::string tok; fb >> tok;)
        order.push_back(static_cast<u32>(std::stoul(tok)));
    for (const u32 idx : order)
    {
        EXPECT_TRUE(idx < entries.size());
        if (idx >= entries.size())
            return std::string();
        sim.booted_cmdline.clear();
        for (const std::string& line : entries[idx])
            sim.RunLine(line);
        EXPECT_FALSE(sim.error);
        const std::string kernel = sim.booted_cmdline.substr(0, sim.booted_cmdline.find(' '));
        if (g_broken_kernels.count(kernel) == 0)
            return sim.booted_cmdline;
    }
    return std::string(); // nothing bootable: GRUB stops at its menu
}

const std::string kBootA = "/boot/duetos-kernel-a.elf slot=a";
const std::string kBootB = "/boot/duetos-kernel-b.elf slot=b";

std::string ExpectedEnv(const char* vars)
{
    std::string e = std::string("# GRUB Environment Block\n") + vars;
    e.append(1024 - e.size(), '#');
    return e;
}

i32 LoaderTries(const std::string& text)
{
    return bs::GrubEnvLoaderTries(reinterpret_cast<const u8*>(text.data()), text.size());
}

// grubenv bytes: exactly 1024, GRUB's header, one counter line while an
// install is pending (clamped to the loader budget), '#' padding.
void TestGrubEnvBytes()
{
    u8 env[bs::kGrubEnvBytes];
    bs::State pend = bs::BeginInstall(bs::Default(), bs::Slot::kB);
    EXPECT_EQ(bs::GrubEnvGenerate(pend, env, sizeof(env)), 1024u);
    EXPECT_TRUE(std::string(env, env + 1024) == ExpectedEnv("duetos_tries=3\n"));
    pend.tries_remaining = 200;
    EXPECT_EQ(bs::GrubEnvGenerate(pend, env, sizeof(env)), 1024u);
    EXPECT_TRUE(std::string(env, env + 1024) == ExpectedEnv("duetos_tries=3\n"));
    pend.tries_remaining = 0;
    EXPECT_EQ(bs::GrubEnvGenerate(pend, env, sizeof(env)), 1024u);
    EXPECT_TRUE(std::string(env, env + 1024) == ExpectedEnv("duetos_tries=0\n"));
    EXPECT_EQ(bs::GrubEnvGenerate(bs::Default(), env, sizeof(env)), 1024u);
    EXPECT_TRUE(std::string(env, env + 1024) == ExpectedEnv(""));
    EXPECT_EQ(bs::GrubEnvGenerate(pend, env, 1023), 0u);

    EXPECT_EQ(LoaderTries(ExpectedEnv("duetos_tries=2\n")), 2);
    EXPECT_EQ(LoaderTries(ExpectedEnv("other=1\nduetos_tries=0\n")), 0);
    EXPECT_EQ(LoaderTries(ExpectedEnv("")), -1);
    EXPECT_EQ(LoaderTries(ExpectedEnv("duetos_tries=\n")), -1);
    EXPECT_EQ(LoaderTries(ExpectedEnv("duetos_tries=x\n")), -1);
    EXPECT_EQ(LoaderTries(ExpectedEnv("DUETOS_TRIES=1\n")), -1);
    EXPECT_EQ(LoaderTries(ExpectedEnv("duetos_tries=256\n")), -1);
    EXPECT_EQ(LoaderTries("# GRUB Environment Block\nduetos_tries=1"), -1); // no line end
    EXPECT_EQ(LoaderTries("# not a GRUB block\nduetos_tries=1\n"), -1);
}

// grub.cfg text: the counter script appears only while a pending install
// has budget, and only the pending entry spends from it, before multiboot2.
void TestGrubCfgCounterText()
{
    u8 cfg[bs::kGrubCfgCapacity];
    const bs::State pend = bs::BeginInstall(bs::Default(), bs::Slot::kB);
    u64 n = bs::GrubCfgGenerate(pend, cfg, sizeof(cfg));
    EXPECT_TRUE(n != 0);
    const std::string text(cfg, cfg + n);
    // Fail safe: the static default is the ACTIVE slot; only a counter of
    // 1..budget picks the pending one. One fixed grubenv path for both.
    EXPECT_TRUE(text.find("set default=0\nset fallback=\"2\"\n"
                          "set duetos_env=\"(${root})/boot/grub/grubenv\"\n"
                          "load_env -f \"${duetos_env}\" duetos_tries\n"
                          "if [ \"${duetos_tries}\" = \"1\" ]; then set default=1; set fallback=\"0 2\"; fi\n"
                          "if [ \"${duetos_tries}\" = \"2\" ]; then set default=1; set fallback=\"0 2\"; fi\n"
                          "if [ \"${duetos_tries}\" = \"3\" ]; then set default=1; set fallback=\"0 2\"; fi\n") !=
                std::string::npos);
    const auto entry_a = text.find("menuentry \"DuetOS (slot a)\"");
    const auto entry_b = text.find("menuentry \"DuetOS (slot b)\"");
    const auto spend = text.find("    if [ \"${duetos_tries}\" = \"1\" ]; then set duetos_tries=0; "
                                 "save_env -f \"${duetos_env}\" duetos_tries; fi\n"
                                 "    if [ \"${duetos_tries}\" = \"2\" ]; then set duetos_tries=1; "
                                 "save_env -f \"${duetos_env}\" duetos_tries; fi\n"
                                 "    if [ \"${duetos_tries}\" = \"3\" ]; then set duetos_tries=2; "
                                 "save_env -f \"${duetos_env}\" duetos_tries; fi\n"
                                 "    multiboot2 /boot/duetos-kernel-b.elf slot=b\n");
    EXPECT_TRUE(entry_a < entry_b && entry_b < spend && spend != std::string::npos);
    EXPECT_EQ(text.find("save_env"), text.find("save_env", entry_b));

    // No install, or one whose budget the record already spent: no counter.
    n = bs::GrubCfgGenerate(bs::Default(), cfg, sizeof(cfg));
    EXPECT_TRUE(n != 0 && std::string(cfg, cfg + n).find("duetos_tries") == std::string::npos);
    bs::State spent = pend;
    spent.tries_remaining = 0;
    n = bs::GrubCfgGenerate(spent, cfg, sizeof(cfg));
    EXPECT_TRUE(n != 0 && std::string(cfg, cfg + n).find("duetos_tries") == std::string::npos);
    // A pending A over active B mirrors it; the default-root installer cfg
    // (search clauses) still fits its capacity with the counter.
    bs::State pend_a = bs::BeginInstall(bs::Default(), bs::Slot::kB);
    pend_a = bs::MarkHealthy(pend_a, bs::Slot::kB);
    pend_a = bs::BeginInstall(pend_a, bs::Slot::kA);
    n = bs::GrubCfgGenerate(pend_a, cfg, sizeof(cfg));
    EXPECT_TRUE(n != 0 && std::string(cfg, cfg + n)
                                  .find("set default=1\nset fallback=\"2\"\n"
                                        "set duetos_env=\"(${root})/boot/grub/grubenv\"\n"
                                        "load_env -f \"${duetos_env}\" duetos_tries\n"
                                        "if [ \"${duetos_tries}\" = \"1\" ]; then set default=0; "
                                        "set fallback=\"1 2\"; fi\n") != std::string::npos);
    bs::GrubRootConfig root{"(hd0,gpt1)", "(hd0,gpt2)", "0123-ABCD", "4567-EF01", true};
    u8 big[bs::kGrubCfgWithRootCapacity];
    EXPECT_TRUE(bs::GrubCfgGenerateWithRoot(pend, &root, big, sizeof(big)) != 0);
}

// The fix: pending B dies before storage mounts (the kernel never charges).
// GRUB alone spends the three tries, then boots A, and A's charge folds
// GRUB's 0 in and rolls the install back.
void TestPreStorageCrashFallsBack()
{
    SeedRecord(bs::BeginInstallWithEpoch(bs::Default(), bs::Slot::kB, 7));
    EXPECT_TRUE(FileText(bs::kGrubEnvPath) == ExpectedEnv("duetos_tries=3\n"));
    for (u32 boot = 0; boot < 3; ++boot)
        EXPECT_TRUE(GrubBoot() == kBootB); // ... panics before storage
    EXPECT_TRUE(FileText(bs::kGrubEnvPath) == ExpectedEnv("duetos_tries=0\n"));
    EXPECT_EQ(Disk().tries_remaining, 3u); // the kernel never saw those boots
    EXPECT_TRUE(GrubBoot() == kBootA);
    BootKernel(bs::Slot::kA);
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kA), upd::UpdateStatus::Ok);
    const bs::State d = Disk();
    EXPECT_TRUE(d.active == bs::Slot::kA && d.pending == bs::Slot::kInvalid);
    EXPECT_EQ(d.pending_epoch, 0u);
    EXPECT_TRUE(FileText(bs::kGrubEnvPath) == ExpectedEnv(""));
    EXPECT_TRUE(GrubBoot() == kBootA);
}

// GRUB and the kernel both see a boot that reaches storage; it is charged
// once. A pre-storage death in between is still counted.
void TestLoaderAndKernelChargeOnce()
{
    SeedRecord(bs::BeginInstall(bs::Default(), bs::Slot::kB));
    EXPECT_TRUE(GrubBoot() == kBootB); // dies before storage: GRUB 3 -> 2
    EXPECT_TRUE(GrubBoot() == kBootB); // GRUB 2 -> 1, kernel reaches storage
    BootKernel(bs::Slot::kB);
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kB), upd::UpdateStatus::Ok);
    EXPECT_EQ(Disk().tries_remaining, 1u); // min(3 - 1, 1): two attempts spent
    EXPECT_TRUE(FileText(bs::kGrubEnvPath) == ExpectedEnv("duetos_tries=1\n"));
    // This boot comes up healthy: promoted, counter cleared, no script.
    EXPECT_EQ(upd::UpdaterConfirmBootHealthy(&g_esp, bs::Slot::kB), upd::UpdateStatus::Ok);
    const bs::State d = Disk();
    EXPECT_TRUE(d.active == bs::Slot::kB && d.pending == bs::Slot::kInvalid);
    EXPECT_TRUE(FileText(bs::kGrubEnvPath) == ExpectedEnv(""));
    EXPECT_TRUE(FileText(bs::kGrubCfgPath).find("load_env") == std::string::npos);
    EXPECT_TRUE(GrubBoot() == kBootB);

    // Every boot reaches storage and hangs: exactly three attempts.
    SeedRecord(bs::BeginInstall(bs::Default(), bs::Slot::kB));
    for (u32 boot = 0; boot < 3; ++boot)
    {
        EXPECT_TRUE(GrubBoot() == kBootB);
        BootKernel(bs::Slot::kB);
        EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kB), upd::UpdateStatus::Ok);
        EXPECT_EQ(Disk().tries_remaining, 2u - boot);
    }
    EXPECT_TRUE(GrubBoot() == kBootA);
}

// grubenv carries no MAC. A forged or stale value only ever chooses between
// the record's two slots and never raises the record's budget.
void TestForgedGrubEnvOnlyLowers()
{
    SeedRecord(bs::BeginInstall(bs::Default(), bs::Slot::kB));
    const std::string high = ExpectedEnv("duetos_tries=9\n");
    g_files[bs::kGrubEnvPath].assign(high.begin(), high.end());
    EXPECT_TRUE(GrubBoot() == kBootA); // above the budget: active slot
    BootKernel(bs::Slot::kA);
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kA), upd::UpdateStatus::Ok);
    EXPECT_EQ(Disk().tries_remaining, 2u); // charged once, not raised
    EXPECT_TRUE(FileText(bs::kGrubEnvPath) == ExpectedEnv("duetos_tries=2\n"));
    EXPECT_TRUE(GrubBoot() == kBootB);

    // Missing grubenv (an install from before the counter): fail safe to
    // the active slot; its charge recreates the counter, and the pending
    // slot boots next.
    SeedRecord(bs::BeginInstall(bs::Default(), bs::Slot::kB));
    g_files.erase(bs::kGrubEnvPath);
    EXPECT_TRUE(GrubBoot() == kBootA);
    BootKernel(bs::Slot::kA);
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kA), upd::UpdateStatus::Ok);
    EXPECT_EQ(Disk().tries_remaining, 2u);
    EXPECT_TRUE(FileText(bs::kGrubEnvPath) == ExpectedEnv("duetos_tries=2\n"));
    EXPECT_TRUE(GrubBoot() == kBootB);

    // Pure fold rules.
    const bs::State cur = bs::BeginInstall(bs::Default(), bs::Slot::kB);
    EXPECT_EQ(bs::BeginBootAttemptWithLoaderTries(cur, bs::Slot::kB, -1).tries_remaining, 2u);
    EXPECT_EQ(bs::BeginBootAttemptWithLoaderTries(cur, bs::Slot::kB, 2).tries_remaining, 2u);
    EXPECT_EQ(bs::BeginBootAttemptWithLoaderTries(cur, bs::Slot::kB, 0).tries_remaining, 0u);
    EXPECT_TRUE(bs::BeginBootAttemptWithLoaderTries(cur, bs::Slot::kA, 0).pending == bs::Slot::kInvalid);
    const bs::State unknown = bs::BeginBootAttemptWithLoaderTries(cur, bs::Slot::kInvalid, 1);
    EXPECT_TRUE(unknown.pending == bs::Slot::kB && unknown.tries_remaining == 1u);
    EXPECT_EQ(bs::BeginBootAttemptWithLoaderTries(bs::Default(), bs::Slot::kA, 0).tries_remaining, 3u);
}

// A persist writes record -> grub.cfg -> grubenv. Every crash window (or a
// failed later write) must leave a disk GRUB boots safely: never the pending
// slot without a live counter, which would loop with no save_env.
void TestInstallCrashWindows()
{
    for (int stop = 1; stop <= 2; ++stop)
    {
        SeedRecord(bs::Default());
        duetos::fs::installer::g_persist_stop = stop;
        EXPECT_FALSE(duetos::fs::installer::PersistSlotState(&g_esp, bs::BeginInstall(bs::Default(), bs::Slot::kB)));
        EXPECT_TRUE(Disk().pending == bs::Slot::kB);
        // stop 1: old grub.cfg; stop 2: pending grub.cfg + the old grubenv
        // with no counter. Both boot the active slot ...
        EXPECT_TRUE(GrubBoot() == kBootA);
        BootKernel(bs::Slot::kA);
        EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kA), upd::UpdateStatus::Ok);
        // ... whose charge completes the persist, and the install proceeds
        // with GRUB counting.
        EXPECT_EQ(Disk().tries_remaining, 2u);
        EXPECT_TRUE(FileText(bs::kGrubEnvPath) == ExpectedEnv("duetos_tries=2\n"));
        EXPECT_TRUE(GrubBoot() == kBootB);
        EXPECT_TRUE(FileText(bs::kGrubEnvPath) == ExpectedEnv("duetos_tries=1\n"));
    }
}

void TestClearCrashWindows()
{
    for (int stop = 1; stop <= 2; ++stop)
    {
        // Confirm: B came up healthy; the persist dies part-way.
        SeedRecord(bs::BeginInstall(bs::Default(), bs::Slot::kB));
        EXPECT_TRUE(GrubBoot() == kBootB); // GRUB 3 -> 2
        BootKernel(bs::Slot::kB);
        EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kB), upd::UpdateStatus::Ok);
        duetos::fs::installer::g_persist_stop = stop;
        EXPECT_TRUE(upd::UpdaterConfirmBootHealthy(&g_esp, bs::Slot::kB) != upd::UpdateStatus::Ok);
        EXPECT_TRUE(Disk().active == bs::Slot::kB && Disk().pending == bs::Slot::kInvalid);
        // stop 1: old pending cfg + live counter -> B (the new active);
        // stop 2: new cfg without load_env -> B. The next boot reconciles.
        EXPECT_TRUE(GrubBoot() == kBootB);
        BootKernel(bs::Slot::kB);
        EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kB), upd::UpdateStatus::Ok);
        EXPECT_TRUE(FileText(bs::kGrubCfgPath).find("load_env") == std::string::npos);
        EXPECT_TRUE(FileText(bs::kGrubEnvPath) == ExpectedEnv(""));
        EXPECT_TRUE(GrubBoot() == kBootB);

        // Rollback: GRUB spent the budget, A boots and rolls back; the
        // persist dies part-way. A stays the boot slot in every window.
        SeedRecord(bs::BeginInstall(bs::Default(), bs::Slot::kB));
        for (u32 boot = 0; boot < 3; ++boot)
            EXPECT_TRUE(GrubBoot() == kBootB);
        EXPECT_TRUE(GrubBoot() == kBootA);
        BootKernel(bs::Slot::kA);
        duetos::fs::installer::g_persist_stop = stop;
        EXPECT_TRUE(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kA) != upd::UpdateStatus::Ok);
        EXPECT_TRUE(Disk().pending == bs::Slot::kInvalid);
        EXPECT_TRUE(GrubBoot() == kBootA);
        BootKernel(bs::Slot::kA);
        EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kA), upd::UpdateStatus::Ok);
        EXPECT_TRUE(FileText(bs::kGrubEnvPath) == ExpectedEnv(""));
        EXPECT_TRUE(GrubBoot() == kBootA);
    }
}

// A slot entry GRUB cannot load (here: kernel A missing, as in a kernel-B-
// only install) makes GRUB walk `fallback`. It must never reach the pending
// slot without spending a try: pending B boots at most budget times, then
// GRUB goes to the legacy entry.
void TestGrubFallbackNeverBootsPendingUncharged()
{
    const std::string kLegacy = "/boot/duetos-kernel.elf";
    g_broken_kernels = {"/boot/duetos-kernel-a.elf"};
    SeedRecord(bs::BeginInstall(bs::Default(), bs::Slot::kB));
    for (u32 boot = 0; boot < 3; ++boot)
        EXPECT_TRUE(GrubBoot() == kBootB); // each one spends a try in GRUB
    EXPECT_TRUE(FileText(bs::kGrubEnvPath) == ExpectedEnv("duetos_tries=0\n"));
    for (u32 boot = 0; boot < 2; ++boot)
        EXPECT_TRUE(GrubBoot() == kLegacy); // budget spent: never B again

    // No counter at all (crash window): the active entry fails, legacy boots.
    SeedRecord(bs::BeginInstall(bs::Default(), bs::Slot::kB));
    g_files.erase(bs::kGrubEnvPath);
    EXPECT_TRUE(GrubBoot() == kLegacy);
    // Record already spent (no counter script): same.
    bs::State spent = bs::BeginInstall(bs::Default(), bs::Slot::kB);
    spent.tries_remaining = 0;
    SeedRecord(spent);
    EXPECT_TRUE(GrubBoot() == kLegacy);

    // A try GRUB granted but whose kernel fails to load is still spent, and
    // the counter branch's fallback is the active slot.
    g_broken_kernels = {"/boot/duetos-kernel-b.elf"};
    SeedRecord(bs::BeginInstall(bs::Default(), bs::Slot::kB));
    EXPECT_TRUE(GrubBoot() == kBootA);
    EXPECT_TRUE(FileText(bs::kGrubEnvPath) == ExpectedEnv("duetos_tries=2\n"));
    // No install in flight: the other slot holds a rolled-back (or a
    // superseded) image, never a fallback. Active A fails -> legacy.
    bs::State rolled_back = bs::BeginInstall(bs::Default(), bs::Slot::kB);
    rolled_back = bs::Rollback(rolled_back);
    EXPECT_TRUE(rolled_back.active == bs::Slot::kA && rolled_back.pending == bs::Slot::kInvalid);
    SeedRecord(rolled_back);
    g_broken_kernels = {"/boot/duetos-kernel-a.elf"};
    EXPECT_TRUE(GrubBoot() == kLegacy);
    bs::State promoted = bs::MarkHealthy(bs::BeginInstall(bs::Default(), bs::Slot::kB), bs::Slot::kB);
    SeedRecord(promoted); // active B; A is the superseded image
    g_broken_kernels = {"/boot/duetos-kernel-b.elf"};
    EXPECT_TRUE(GrubBoot() == kLegacy);
    g_broken_kernels.clear();
}

// No ESP selected. No slot record anywhere: a dev / ISO boot, done (RAM
// only). A slot record on some volume the selection did not pick: not
// charged, record untouched, WARN + probe once, retried.
void TestUnselectedEspIsNotCharged()
{
    namespace fat = duetos::fs::fat32;
    SeedRecord(bs::BeginInstall(bs::Default(), bs::Slot::kB));
    const std::vector<u8> before = g_files[bs::kSlotStateFilePath];
    fat::g_esp_registered = false;
    EXPECT_TRUE(duetos::core::BootSlotNoVolumeHandled());
    fat::g_esp_registered = true;
    EXPECT_FALSE(duetos::core::BootSlotNoVolumeHandled());
    EXPECT_FALSE(duetos::core::BootSlotNoVolumeHandled());
    EXPECT_EQ(duetos::core::g_unselected_warns, 1); // WARN (+ probe) once per boot
    EXPECT_TRUE(g_files[bs::kSlotStateFilePath] == before);
    fat::g_lock_busy = true; // contended lock: retry, never "done"
    EXPECT_FALSE(duetos::core::BootSlotNoVolumeHandled());
    fat::g_lock_busy = false;
    g_files.erase(bs::kSlotStateFilePath); // record gone: a dev boot again
    EXPECT_TRUE(duetos::core::BootSlotNoVolumeHandled());

    // Selected but read-only ESP (FindBootSlotVolume refuses it): done, with
    // its own WARN once -- not "no ESP selected", not retried every beat.
    SeedRecord(bs::BeginInstall(bs::Default(), bs::Slot::kB));
    const std::map<std::string, std::vector<u8>> files_before = g_files;
    g_esp.read_only = true;
    fat::g_selected_esp = &g_esp;
    const int unselected_before = duetos::core::g_unselected_warns;
    // Contended ESP volume lock must retry (false), never block or silently succeed.
    fat::g_lock_busy = true;
    EXPECT_FALSE(duetos::core::BootSlotNoVolumeHandled());
    EXPECT_EQ(duetos::core::g_read_only_warns, 0);
    fat::g_lock_busy = false;
    EXPECT_TRUE(duetos::core::BootSlotNoVolumeHandled());
    EXPECT_TRUE(duetos::core::BootSlotNoVolumeHandled());
    EXPECT_EQ(duetos::core::g_read_only_warns, 1);
    EXPECT_EQ(duetos::core::g_unselected_warns, unselected_before);
    EXPECT_TRUE(g_files == files_before); // record, grub.cfg, grubenv untouched
    fat::g_selected_esp = nullptr;
    g_esp.read_only = false;
}

// Item 2: a slot record that existed but no longer loads (damaged final file,
// a staging copy only, or slot kernels with no record at all) must never be
// rebuilt from Default(): that resets installed_epoch (the anti-rollback
// floor) and drops a pending install. Every automatic writer and every
// update path refuses with InvalidSlotState and writes nothing; only
// UpdaterRollback re-seeds, explicitly.
void SeedLostRecordFixture(const char* flavour)
{
    g_files.clear();
    g_esp.read_only = false;
    const std::vector<u8> elf = {0x7f, 'E', 'L', 'F'};
    g_files["/boot/duetos-kernel-a.elf"] = elf;
    g_files["/boot/duetos-kernel-b.elf"] = elf;
    const std::string kind(flavour);
    if (kind == "junk-record")
    {
        const std::string junk = "\x01\x02 not a slot record";
        // The fixture must really be unparsable, or the test proves nothing.
        bs::State probe{};
        EXPECT_FALSE(bs::Parse(reinterpret_cast<const u8*>(junk.data()), junk.size(), &probe));
        g_files[bs::kSlotStateFilePath].assign(junk.begin(), junk.end());
    }
    // "no-record": kernels only.
    // RAM carries the real anti-rollback floor; a write of Default() would drop it.
    bs::State ram = bs::BeginInstallWithEpoch(bs::Default(), bs::Slot::kB, 9);
    ram.installed_epoch = 8;
    bs::SetCurrentState(ram);
}

void CheckLostRecordRefusals(const char* flavour)
{
    SeedLostRecordFixture(flavour);
    const auto files_before = g_files;
    bs::State out{};
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kA, &out), upd::UpdateStatus::InvalidSlotState);
    EXPECT_EQ(upd::UpdaterConfirmBootHealthy(&g_esp, bs::Slot::kA, &out), upd::UpdateStatus::InvalidSlotState);
    EXPECT_EQ(upd::UpdaterConfirmHealthy(&g_esp, bs::Slot::kA, &out), upd::UpdateStatus::InvalidSlotState);
    EXPECT_TRUE(g_files == files_before); // no record, grub.cfg or grubenv written
    EXPECT_EQ(bs::CurrentState().installed_epoch, 8u);
    EXPECT_TRUE(bs::CurrentState().pending == bs::Slot::kB);

    // The heartbeat treats the refusal as terminal for the boot: no retry.
    bool retry_pending = false;
    bs::State retry_state{};
    bs::State st{};
    EXPECT_EQ(duetos::core::BootSlotTransition(&g_esp, bs::Slot::kA, false, &retry_pending, &retry_state, &st),
              upd::UpdateStatus::InvalidSlotState);
    EXPECT_FALSE(retry_pending);
    EXPECT_TRUE(g_files == files_before);

    // The shell's record loader reports the loss too.
    bs::State rec{};
    EXPECT_FALSE(upd::UpdaterResolveEspRecord(&g_esp, &rec));
    EXPECT_FALSE(rec.valid);
}

void TestLostRecordNeverReseeded()
{
    CheckLostRecordRefusals("junk-record");
    CheckLostRecordRefusals("no-record");

    // The explicit operator re-seed still works and writes a whole record.
    SeedLostRecordFixture("junk-record");
    bs::State out{};
    EXPECT_EQ(upd::UpdaterRollback(&g_esp, &out), upd::UpdateStatus::Ok);
    bs::State d{};
    EXPECT_TRUE(upd::UpdaterLoadEspState(&g_esp, &d) && d.valid);
    EXPECT_TRUE(upd::UpdaterResolveEspRecord(&g_esp, &d));

    // A fresh ESP (no record, no kernels) is not a lost record.
    g_files.clear();
    bs::State fresh{};
    EXPECT_TRUE(upd::UpdaterResolveEspRecord(&g_esp, &fresh));
    EXPECT_TRUE(fresh.valid);
}

// Installed-disk GRUB 2.12 EFI heap headroom: the kernel-generated grub.cfg
// must carry the same pad function as boot/grub/grub.cfg and call it between
// `multiboot2` and `boot` in every entry (OVMF #UD at RIP ~0x2129 otherwise).
const char kExpectedPayloadLine[] = "    set gfxpayload=1280x800x32,1280x720x32,1024x768x32,1024x768,auto";
const char kExpectedPadLine[] =
    "    set duetos_heap_pad=\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"; "
    "for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; "
    "do set duetos_heap_pad=\"${duetos_heap_pad}${duetos_heap_pad}\"; done; "
    "unset duetos_heap_pad; unset duetos_heap_i";

void CheckHeadroomShape(const char* label, const u8* buf, u64 len, u64 cap)
{
    if (len == 0)
    {
        std::fprintf(stderr, "FAIL heap-headroom [%s]: generator returned 0\n", label);
        EXPECT_TRUE(len != 0);
        return;
    }
    EXPECT_TRUE(len < cap);
    std::vector<std::string> lines;
    std::istringstream ss(std::string(reinterpret_cast<const char*>(buf), static_cast<size_t>(len)));
    for (std::string l; std::getline(ss, l);)
        lines.push_back(l);
    size_t first_entry = lines.size();
    size_t def_at = lines.size();
    int defs = 0;
    int mb2 = 0;
    bool video = false;
    bool modes = false;
    bool shape_ok = true;
    for (size_t i = 0; i < lines.size(); ++i)
    {
        const std::string t = Trim(lines[i]);
        if (t.rfind("menuentry ", 0) == 0 && first_entry == lines.size())
            first_entry = i;
        if (lines[i] == "function duetos_heap_headroom {")
        {
            ++defs;
            def_at = i;
            // The video mode list first, the heap pad last (see boot/grub/grub.cfg).
            shape_ok = shape_ok && i + 3 < lines.size() && lines[i + 1] == kExpectedPayloadLine &&
                       lines[i + 2] == kExpectedPadLine && lines[i + 3] == "}";
        }
        if (i < first_entry && t == "insmod all_video")
            video = true;
        if (i < first_entry && t == "set gfxmode=1280x800x32,1280x720x32,1024x768x32,1024x768,auto")
            modes = true;
        if (t.rfind("multiboot2 ", 0) == 0)
        {
            ++mb2;
            shape_ok = shape_ok && i + 2 < lines.size() && Trim(lines[i + 1]) == "duetos_heap_headroom" &&
                       Trim(lines[i + 2]) == "boot";
        }
    }
    if (!shape_ok || defs != 1 || mb2 != 3 || def_at >= first_entry || !video || !modes)
        std::fprintf(stderr,
                     "FAIL heap-headroom [%s]: shape_ok=%d defs=%d mb2=%d def_at=%zu first=%zu video=%d modes=%d\n",
                     label, shape_ok ? 1 : 0, defs, mb2, def_at, first_entry, video ? 1 : 0, modes ? 1 : 0);
    EXPECT_TRUE(shape_ok);
    EXPECT_EQ(defs, 1);
    EXPECT_EQ(mb2, 3);
    EXPECT_TRUE(def_at < first_entry);
    EXPECT_TRUE(video && modes);
}

void TestGeneratedCfgReservesHeapHeadroom()
{
    bs::State states[4] = {bs::Default(), bs::Default(), bs::BeginInstall(bs::Default(), bs::Slot::kB),
                           bs::BeginInstall(bs::Default(), bs::Slot::kA)};
    states[1].active = bs::Slot::kB;
    states[1].last_healthy = bs::Slot::kB;
    states[3].tries_remaining = 0;
    bs::GrubRootConfig root{"(hd1,gpt1)", "(hd1,gpt2)", "CAFE-BABE", "DEAD-BEEF", true};
    for (const bs::State& st : states)
    {
        std::vector<u8> plain(bs::kGrubCfgCapacity);
        CheckHeadroomShape("plain", plain.data(), bs::GrubCfgGenerate(st, plain.data(), plain.size()), plain.size());
        std::vector<u8> rooted(bs::kGrubCfgWithRootCapacity);
        CheckHeadroomShape("with-root", rooted.data(),
                           bs::GrubCfgGenerateWithRoot(st, &root, rooted.data(), rooted.size()), rooted.size());
    }
}

// Migration: an install whose grub.cfg predates the headroom function is
// rewritten by the next boot-attempt accounting.
void TestOldGrubCfgIsRewrittenWithHeadroom()
{
    SeedRecord(bs::Default());
    const std::string old_cfg =
        "menuentry \"DuetOS (slot A)\" {\n    multiboot2 /boot/duetos-kernel-a.elf slot=a\n    boot\n}\n";
    g_files[bs::kGrubCfgPath].assign(old_cfg.begin(), old_cfg.end());
    BootKernel(bs::Slot::kA);
    EXPECT_EQ(upd::UpdaterBeginBootAttempt(&g_esp, bs::Slot::kA), upd::UpdateStatus::Ok);
    const std::string cfg = FileText(bs::kGrubCfgPath);
    EXPECT_TRUE(cfg.find("\n    duetos_heap_headroom\n    boot\n") != std::string::npos);
    EXPECT_TRUE(cfg.find("function duetos_heap_headroom {") != std::string::npos);
}

// w3u-bf: g_current had no lock, so a reader racing two SetCurrentState
// writers could copy a State mixed from both (or race under TSan). Every
// snapshot must equal one whole written State.
bool SameState(const bs::State& a, const bs::State& b)
{
    return a.active == b.active && a.pending == b.pending && a.last_healthy == b.last_healthy &&
           a.tries_remaining == b.tries_remaining && a.valid == b.valid && a.installed_epoch == b.installed_epoch &&
           a.pending_epoch == b.pending_epoch;
}

void TestCurrentStateNeverTorn()
{
    bs::State x{};
    x.active = bs::Slot::kA;
    x.pending = bs::Slot::kB;
    x.last_healthy = bs::Slot::kA;
    x.tries_remaining = 3;
    x.valid = true;
    x.installed_epoch = 111;
    x.pending_epoch = 222;
    bs::State y{};
    y.active = bs::Slot::kB;
    y.pending = bs::Slot::kInvalid;
    y.last_healthy = bs::Slot::kB;
    y.tries_remaining = 1;
    y.valid = true;
    y.installed_epoch = 333;
    y.pending_epoch = 0;
    bs::SetCurrentState(x);
    constexpr int kIters = 200000;
    std::atomic<bool> stop{false};
    std::atomic<u64> torn{0};
    std::atomic<u64> reads{0};
    std::thread wx(
        [&]
        {
            for (int i = 0; i < kIters; ++i)
            {
                bs::SetCurrentState(x);
                bs::SetCurrentState(y);
            }
        });
    std::thread wy(
        [&]
        {
            for (int i = 0; i < kIters; ++i)
            {
                bs::SetCurrentState(y);
                bs::SetCurrentState(x);
            }
        });
    std::thread reader(
        [&]
        {
            while (!stop.load(std::memory_order_acquire))
            {
                const bs::State s = bs::CurrentState();
                if (!SameState(s, x) && !SameState(s, y))
                    torn.fetch_add(1, std::memory_order_relaxed);
                reads.fetch_add(1, std::memory_order_relaxed);
            }
        });
    wx.join();
    wy.join();
    stop.store(true, std::memory_order_release);
    reader.join();
    EXPECT_EQ(torn.load(), 0u);
    EXPECT_TRUE(reads.load() > 0u);
}

} // namespace

// W2K_GRUB_DUMP_DIR=<dir>: write the ESP boot files the installer persists
// for "slot B just installed over A" (the installer's default-root grub.cfg,
// grubenv, the slot record) for tools/test/bootslot-grubenv-smoke.sh, which
// boots them under the real GRUB.
int DumpEspBootFiles(const char* dir)
{
    const bs::State st = bs::BeginInstall(bs::Default(), bs::Slot::kB);
    bs::GrubRootConfig root{"(hd0,gpt1)", "(hd0,gpt2)", nullptr, nullptr, true}; // installer GenerateGrubCfg
    u8 cfg[bs::kGrubCfgWithRootCapacity];
    u8 env[bs::kGrubEnvBytes];
    u8 rec[256];
    const u64 cfg_n = bs::GrubCfgGenerateWithRoot(st, &root, cfg, sizeof(cfg));
    const u64 env_n = bs::GrubEnvGenerate(st, env, sizeof(env));
    const u64 rec_n = bs::Serialise(st, rec, sizeof(rec));
    const struct
    {
        const char* name;
        const u8* data;
        u64 len;
    } files[] = {{"grub.cfg", cfg, cfg_n}, {"grubenv", env, env_n}, {"duetos-slot.cfg", rec, rec_n}};
    for (const auto& f : files)
    {
        if (f.len == 0)
            return 1;
        const std::string path = std::string(dir) + "/" + f.name;
        FILE* out = std::fopen(path.c_str(), "wb");
        if (out == nullptr || std::fwrite(f.data, 1, f.len, out) != f.len)
            return 1;
        std::fclose(out);
    }
    return 0;
}

int main()
{
    if (const char* dump = std::getenv("W2K_GRUB_DUMP_DIR"))
        return DumpEspBootFiles(dump);
    TestHealthyBootKeepsEpoch();
    TestPendingPromotionCarriesEpoch();
    TestHangingPendingKernelRunsOutOfTries();
    TestPendingHealthyOnSecondAttempt();
    TestNoRecordFallsBackToRam();
    TestUnknownRunningSlotNeverPromotes();
    TestStaleGrubCfgIsReconciled();
    TestPersistRetryChargesOnce();
    TestGrubEnvBytes();
    TestGrubCfgCounterText();
    TestPreStorageCrashFallsBack();
    TestLoaderAndKernelChargeOnce();
    TestForgedGrubEnvOnlyLowers();
    TestInstallCrashWindows();
    TestClearCrashWindows();
    TestUnselectedEspIsNotCharged();
    TestGrubFallbackNeverBootsPendingUncharged();
    TestGeneratedCfgReservesHeapHeadroom();
    TestOldGrubCfgIsRewrittenWithHeadroom();
    TestLostRecordNeverReseeded();
    TestCurrentStateNeverTorn();
    return duetos_host_test::finish_main("w2k_boot_slot_accounting");
}
