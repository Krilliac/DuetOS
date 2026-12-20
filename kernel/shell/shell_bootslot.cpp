/*
 * DuetOS — kernel shell: A/B boot-slot commands.
 *
 * `slotinfo`        — print current slot state (active, pending,
 *                     last_healthy, tries_remaining, source).
 * `bootslot ...`    — administer the A/B layout:
 *     install <a|b> <kernel-path>   stage a kernel into the named slot
 *                                   and flip `pending` so the next boot
 *                                   tries it. Requires admin.
 *     rollback                      force `Rollback`: restore
 *                                   `last_healthy`, clear pending.
 *                                   Requires admin.
 *     force-fail                    test-only: write tries_remaining=0
 *                                   and reboot, so the bootloader path
 *                                   exercises rollback. Requires admin.
 *
 * `update apply <esp-path>` — verify a signed DUPK bundle against the
 *                     compiled-in release keys and stage it into the
 *                     inactive slot. Requires admin; refused while an
 *                     install is pending or the running slot is unknown.
 *
 * Persistence: every state-changing subcommand starts from the
 * persisted ESP record (the in-RAM copy only when the ESP has none:
 * saving the RAM copy over the record would reset the anti-rollback
 * epoch and drop a pending install) and routes through the shared
 * FAT32 bridge `installer::PersistSlotState`, which writes
 * /boot/duetos-slot.cfg AND regenerates /boot/grub/grub.cfg (on
 * ESP volumes) so GRUB's `set default` tracks the change.
 * Read-only commands (`slotinfo`) pull from the in-RAM
 * CurrentState only — they don't touch disk.
 */

#include "shell/shell_internal.h"

#include "drivers/video/console.h"
#include "fs/boot_slot.h"
#include "fs/fat32.h"
#include "fs/installer.h"
#include "fs/updater.h"
#include "mm/kheap.h"
#include "power/reboot.h"
#include "security/seal_update_floor.h"
#include "security/update_floor.h"
#include "util/build_config.h"

namespace duetos::core::shell::internal
{

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteln;
namespace bs = ::duetos::fs::boot_slot;

bool PersistSlotState(const bs::State& st)
{
    const auto* vol = ::duetos::fs::installer::FindBootSlotVolume();
    if (vol == nullptr)
    {
        ConsoleWriteln("BOOTSLOT: no volume with an ESP /boot layout — state kept in RAM only (not persisted)");
        return false;
    }
    if (!::duetos::fs::installer::PersistSlotState(vol, st))
    {
        ConsoleWriteln("BOOTSLOT: persist write failed");
        return false;
    }
    return true;
}

// The record a state-changing subcommand transitions from: the ESP's
// /boot/duetos-slot.cfg when it holds one (after the boot-time staging
// recovery), else the in-RAM state. `*record_lost` is set when the ESP shows a
// record existed but it no longer loads; the returned state is then not a
// record and install / force-fail must refuse (persisting it would reset the
// anti-rollback epoch). `rollback` is the explicit re-seed.
bs::State LoadSlotRecord(bool* record_lost)
{
    *record_lost = false;
    const auto* vol = ::duetos::fs::installer::FindBootSlotVolume();
    bs::State rec{};
    if (vol != nullptr)
    {
        if (!::duetos::fs::updater::UpdaterResolveEspRecord(vol, &rec))
        {
            *record_lost = true;
            return rec;
        }
        if (rec.valid)
            return rec;
    }
    return bs::CurrentState();
}

constexpr const char kRecordLostMsg[] =
    "BOOTSLOT: the boot-slot record on the ESP is lost or unreadable; refusing to rebuild it. "
    "BOOTSLOT ROLLBACK re-seeds it (the anti-rollback epoch restarts).";

bs::Slot SlotFromArg(const char* arg)
{
    if (arg == nullptr || arg[1] != '\0')
        return bs::Slot::kInvalid;
    const char c = (arg[0] >= 'A' && arg[0] <= 'Z') ? char(arg[0] + ('a' - 'A')) : arg[0];
    if (c == 'a')
        return bs::Slot::kA;
    if (c == 'b')
        return bs::Slot::kB;
    return bs::Slot::kInvalid;
}

void PrintSlot(const char* label, bs::Slot s)
{
    ConsoleWrite(label);
    ConsoleWrite("=");
    ConsoleWriteln(bs::Name(s));
}

} // namespace

void CmdSlotinfo()
{
    const auto st = bs::CurrentState();
    ConsoleWriteln("boot-slot state (in-RAM):");
    PrintSlot("  running      ", bs::BootRunningSlot());
    PrintSlot("  active       ", st.active);
    PrintSlot("  pending      ", st.pending);
    PrintSlot("  last_healthy ", st.last_healthy);
    ConsoleWrite("  tries_remaining=");
    WriteU64Dec(static_cast<u64>(st.tries_remaining));
    ConsoleWriteln("");
    ConsoleWrite("  epoch        =");
    WriteU64Dec(st.installed_epoch);
    ConsoleWriteln("");
    ConsoleWrite("  pending_epoch=");
    WriteU64Dec(st.pending_epoch);
    ConsoleWriteln("");
    ConsoleWrite("  valid        =");
    ConsoleWriteln(st.valid ? "true" : "false");
    ConsoleWrite("  state-file path=");
    ConsoleWriteln(bs::kSlotStateFilePath);
    ConsoleWrite("  kernel image   =");
    const char* p = bs::SlotKernelPath(st.active);
    ConsoleWriteln(p != nullptr ? p : "(invalid)");
}

void CmdBootslot(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("BOOTSLOT: USAGE: BOOTSLOT { install <a|b> <path> | rollback | force-fail }");
        return;
    }
    const char* sub = argv[1];

    if (StrEq(sub, "install"))
    {
        if (!RequireAdmin("BOOTSLOT"))
            return;
        if (argc < 4)
        {
            ConsoleWriteln("BOOTSLOT INSTALL: USAGE: BOOTSLOT INSTALL <a|b> <kernel-path>");
            return;
        }
        const bs::Slot target = SlotFromArg(argv[2]);
        if (target == bs::Slot::kInvalid)
        {
            ConsoleWriteln("BOOTSLOT INSTALL: slot must be 'a' or 'b'");
            return;
        }
        // We don't copy the kernel ELF here — that's the installer's
        // job, and may run from a different context (live-update,
        // duet-pkg). What we do is flip the state file so the next
        // boot tries `target` first. The caller is expected to have
        // staged the kernel image at the canonical SlotKernelPath
        // before invoking this command; we log the path for the
        // operator's benefit.
        bool record_lost = false;
        const auto cur = LoadSlotRecord(&record_lost);
        if (record_lost)
        {
            ConsoleWriteln(kRecordLostMsg);
            return;
        }
        const auto next = bs::BeginInstall(cur, target);
        if (!next.valid)
        {
            ConsoleWriteln("BOOTSLOT INSTALL: BeginInstall rejected");
            return;
        }
        bs::SetCurrentState(next);
        if (!PersistSlotState(next))
            return;
        ConsoleWrite("BOOTSLOT: install staged. pending=");
        ConsoleWrite(bs::Name(target));
        ConsoleWrite(" image=");
        ConsoleWriteln(argv[3]);
        return;
    }

    if (StrEq(sub, "rollback"))
    {
        if (!RequireAdmin("BOOTSLOT"))
            return;
        bool record_lost = false;
        auto cur = LoadSlotRecord(&record_lost);
        if (record_lost)
        {
            ConsoleWriteln("BOOTSLOT ROLLBACK: re-seeding a lost boot-slot record (anti-rollback epoch restarts)");
            cur = bs::Default();
        }
        const auto next = bs::Rollback(cur);
        bs::SetCurrentState(next);
        if (!PersistSlotState(next))
            return;
        ConsoleWrite("BOOTSLOT: rolled back. active=");
        ConsoleWriteln(bs::Name(next.active));
        return;
    }

    if (StrEq(sub, "force-fail"))
    {
        if (!RequireAdmin("BOOTSLOT"))
            return;
        // Test-only: simulate a botched install by zeroing
        // tries_remaining for the current pending slot, then
        // rebooting. The bootloader is expected to observe
        // tries_remaining=0 and roll back to last_healthy on the
        // next boot. Useful for end-to-end rollback verification
        // from inside a running system.
        bool record_lost = false;
        auto cur = LoadSlotRecord(&record_lost);
        if (record_lost)
        {
            ConsoleWriteln(kRecordLostMsg);
            return;
        }
        cur.tries_remaining = 0;
        bs::SetCurrentState(cur);
        if (!PersistSlotState(cur))
            return;
        ConsoleWriteln("BOOTSLOT: tries_remaining=0; rebooting to exercise rollback");
        ::duetos::core::KernelReboot();
    }

    ConsoleWrite("BOOTSLOT: unknown subcommand '");
    ConsoleWrite(sub);
    ConsoleWriteln("'");
}

void CmdUpdate(u32 argc, char** argv)
{
    namespace upd = ::duetos::fs::updater;

    if (argc < 2)
    {
        ConsoleWriteln(
            "UPDATE: USAGE: UPDATE { status | apply <esp-path> | commit | rollback | floor-reset confirm | selftest }");
        return;
    }
    const char* sub = argv[1];

    if (StrEq(sub, "status"))
    {
        const auto mem_st = bs::CurrentState();
        const auto* vol = ::duetos::fs::installer::FindBootSlotVolume();
        ConsoleWriteln("system updater status:");
        PrintSlot("  active        ", mem_st.active);
        PrintSlot("  pending       ", mem_st.pending);
        PrintSlot("  last_healthy  ", mem_st.last_healthy);
        ConsoleWrite("  tries_left    =");
        WriteU64Dec(static_cast<u64>(mem_st.tries_remaining));
        ConsoleWriteln("");
        ConsoleWrite("  epoch         =");
        WriteU64Dec(mem_st.installed_epoch);
        ConsoleWriteln("");
        ConsoleWrite("  pending_epoch =");
        WriteU64Dec(mem_st.pending_epoch);
        ConsoleWriteln("");
        if (vol == nullptr)
        {
            ConsoleWriteln("  esp_volume    =(none)");
            return;
        }
        bs::State disk_st{};
        if (upd::UpdaterLoadEspState(vol, &disk_st) && disk_st.valid)
        {
            ConsoleWrite("  esp_on_disk   =active:");
            ConsoleWrite(bs::Name(disk_st.active));
            ConsoleWrite(" pending:");
            ConsoleWrite(bs::Name(disk_st.pending));
            ConsoleWrite(" epoch:");
            WriteU64Dec(disk_st.installed_epoch);
            ConsoleWriteln("");
        }
        else
        {
            ConsoleWriteln("  esp_on_disk   =(no state file yet)");
        }
        return;
    }

    if (StrEq(sub, "commit"))
    {
        if (!RequireAdmin("UPDATE"))
            return;
        const auto* vol = ::duetos::fs::installer::FindBootSlotVolume();
        if (vol == nullptr)
        {
            ConsoleWriteln("UPDATE COMMIT: no writable FAT32 ESP volume found");
            return;
        }
        bs::State next{};
        // Promotes only the slot this kernel booted (B41): committing on
        // the old slot while another is pending fails PendingNotRunning.
        const upd::UpdateStatus st = upd::UpdaterConfirmHealthy(vol, bs::BootRunningSlot(), &next);
        if (st != upd::UpdateStatus::Ok)
        {
            ConsoleWrite("UPDATE COMMIT: failed — ");
            ConsoleWriteln(upd::UpdateStatusName(st));
            return;
        }
        ConsoleWrite("UPDATE COMMIT: confirmed healthy. active=");
        ConsoleWrite(bs::Name(next.active));
        ConsoleWrite(" epoch=");
        WriteU64Dec(next.installed_epoch);
        ConsoleWriteln("");
        return;
    }

    if (StrEq(sub, "rollback"))
    {
        if (!RequireAdmin("UPDATE"))
            return;
        const auto* vol = ::duetos::fs::installer::FindBootSlotVolume();
        if (vol == nullptr)
        {
            ConsoleWriteln("UPDATE ROLLBACK: no writable FAT32 ESP volume found");
            return;
        }
        bs::State next{};
        const upd::UpdateStatus st = upd::UpdaterRollback(vol, &next);
        if (st != upd::UpdateStatus::Ok)
        {
            ConsoleWrite("UPDATE ROLLBACK: failed — ");
            ConsoleWriteln(upd::UpdateStatusName(st));
            return;
        }
        ConsoleWrite("UPDATE ROLLBACK: restored active=");
        ConsoleWrite(bs::Name(next.active));
        ConsoleWrite(" epoch=");
        WriteU64Dec(next.installed_epoch);
        ConsoleWriteln("");
        return;
    }

    if (StrEq(sub, "apply"))
    {
        if (!RequireAdmin("UPDATE"))
            return;
        if (argc < 3)
        {
            ConsoleWriteln("UPDATE APPLY: USAGE: UPDATE APPLY <path-on-esp>");
            return;
        }
        if (upd::UpdaterReleaseKeyCount() == 0)
        {
            ConsoleWriteln("UPDATE APPLY: refused - this kernel was built without a release signing key");
            return;
        }
        const auto* vol = ::duetos::fs::installer::FindBootSlotVolume();
        if (vol == nullptr)
        {
            ConsoleWriteln("UPDATE APPLY: no writable FAT32 ESP volume found");
            return;
        }
        // GAP: the bundle must sit on the boot-slot volume (FAT32 path) - revisit
        // when the updater reads through the VFS (USB stick / DuetFS sources).
        ::duetos::fs::fat32::DirEntry entry{};
        if (!::duetos::fs::fat32::Fat32LookupPath(vol, argv[2], &entry) || (entry.attributes & 0x10u) != 0)
        {
            ConsoleWriteln("UPDATE APPLY: bundle not found on the ESP");
            return;
        }
        const u64 size = entry.size_bytes;
        if (size < upd::kBundleHeaderSize || size > upd::kMaxBundleSize)
        {
            ConsoleWrite("UPDATE APPLY: bundle size out of range (max bytes ");
            WriteU64Dec(upd::kMaxBundleSize);
            ConsoleWriteln(")");
            return;
        }
        // GAP: one contiguous KMalloc of up to kMaxBundleSize; a fragmented heap
        // refuses large bundles (out of memory) rather than staging a partial one.
        auto* buf = static_cast<u8*>(::duetos::mm::KMalloc(size));
        if (buf == nullptr)
        {
            ConsoleWriteln("UPDATE APPLY: out of memory for the bundle");
            return;
        }
        const i64 got = ::duetos::fs::fat32::Fat32ReadFile(vol, &entry, buf, size);
        const bool read_ok = got >= 0 && static_cast<u64>(got) == size;
        upd::UpdateApplyResult res{};
        upd::UpdateStatus st = upd::UpdateStatus::InvalidArgs;
        if (read_ok)
        {
            // Floor: never below what this boot already trusts, even if the
            // ESP record was reset.
            st = upd::UpdaterApplyBundleFromReleaseKeys(vol, bs::BootRunningSlot(), buf, size,
                                                        bs::CurrentState().installed_epoch, &res);
        }
        ::duetos::mm::KFree(buf);
        if (!read_ok)
        {
            ConsoleWriteln("UPDATE APPLY: bundle read failed");
            return;
        }
        if (st == upd::UpdateStatus::InvalidSlotState)
        {
            ConsoleWriteln("UPDATE APPLY: refused - an install is pending; UPDATE COMMIT or UPDATE ROLLBACK first");
            return;
        }
        if (st == upd::UpdateStatus::RunningSlotUnknown)
        {
            ConsoleWriteln("UPDATE APPLY: refused - this boot is not running the active slot (no slot= or mismatch)");
            return;
        }
        if (st == upd::UpdateStatus::EpochFloorRaiseFailed)
        {
            ConsoleWriteln("UPDATE APPLY: refused - the durable anti-rollback floor could not be raised; nothing was "
                           "staged");
            return;
        }
        if (st != upd::UpdateStatus::Ok)
        {
            ConsoleWrite("UPDATE APPLY: refused - ");
            ConsoleWriteln(upd::UpdateStatusName(st));
            return;
        }
        if (res.resulting_state.valid)
            bs::SetCurrentState(res.resulting_state);
        ConsoleWrite("UPDATE APPLY: staged slot=");
        ConsoleWrite(bs::Name(res.target_slot));
        ConsoleWrite(" epoch=");
        WriteU64Dec(res.applied_epoch);
        ConsoleWrite(res.efi_updated ? " efi=updated" : " efi=unchanged");
        ConsoleWriteln("; reboot to try it, then UPDATE COMMIT");
        return;
    }

    if (StrEq(sub, "floor-reset"))
    {
        // Repairs a Tampered / RolledBack durable update floor (UPDFLOOR.DAT), e.g. after
        // the seal key was re-provisioned. Same authority as `tpm baseline reseal`:
        // admin session on the LOCAL console, never COM1 or drsh.
        if (!RequireAdmin("UPDATE"))
            return;
        if (ShellLineChannel() != ::duetos::core::AuthChannel::Local)
        {
            ShellSetExit(1);
            ConsoleWriteln("UPDATE FLOOR-RESET: DENIED: needs the local console (physical presence)");
            return;
        }
        if (argc < 3 || !StrEq(argv[2], "confirm"))
        {
            ConsoleWriteln("UPDATE FLOOR-RESET: USAGE: UPDATE FLOOR-RESET CONFIRM [FLOOR-EPOCH]");
            return;
        }
        if (!RequireLocalPresence("UPDATE FLOOR-RESET"))
            return;
        // Seed: max(compiled-in epoch of the running image, ESP record epoch, operator value). The ESP
        // record is attacker-editable, so it can only raise the seed; the image epoch is the floor of
        // the floor. SealUpdateFloorReset additionally raises it to the floor of an older authentic
        // record that was put back, so a reset never lowers a floor that was once applied.
        u64 given = 0;
        if (argc >= 4 && !ParseU64Str(argv[3], &given))
        {
            ShellSetExit(1);
            ConsoleWriteln("UPDATE FLOOR-RESET: FLOOR-EPOCH is not a number");
            return;
        }
        u64 floor = ::duetos::security::update_floor::ResetFloorSeed(::duetos::core::kImageEpoch,
                                                                     bs::CurrentState().installed_epoch, given);
        ConsoleWrite("UPDATE FLOOR-RESET: proposed floor epoch ");
        WriteU64Dec(floor);
        ConsoleWrite(" (image ");
        WriteU64Dec(::duetos::core::kImageEpoch);
        ConsoleWrite(", esp record ");
        WriteU64Dec(bs::CurrentState().installed_epoch);
        ConsoleWrite(", operator ");
        WriteU64Dec(given);
        ConsoleWriteln(")");
        switch (::duetos::security::SealUpdateFloorReset(floor, &floor))
        {
        case ::duetos::security::FloorResetResult::Done:
            ConsoleWrite("UPDATE FLOOR-RESET: durable floor re-established at epoch ");
            WriteU64Dec(floor);
            ConsoleWriteln("");
            return;
        case ::duetos::security::FloorResetResult::NotRegistered:
            ConsoleWriteln("UPDATE FLOOR-RESET: no durable floor this boot (needs a TPM and an unlocked seal store)");
            return;
        case ::duetos::security::FloorResetResult::NotNeeded:
            ConsoleWriteln("UPDATE FLOOR-RESET: the durable floor is healthy; nothing to repair");
            return;
        case ::duetos::security::FloorResetResult::Failed:
            break;
        }
        ShellSetExit(1);
        ConsoleWriteln("UPDATE FLOOR-RESET: failed");
        return;
    }

    if (StrEq(sub, "selftest"))
    {
        if (!RequireAdmin("UPDATE"))
            return;
        upd::UpdaterSelfTest();
        ConsoleWriteln("UPDATE: selftest PASS");
        return;
    }

    ConsoleWrite("UPDATE: unknown subcommand '");
    ConsoleWrite(sub);
    ConsoleWriteln("' (expected: status | apply | commit | rollback | floor-reset | selftest)");
}

} // namespace duetos::core::shell::internal
