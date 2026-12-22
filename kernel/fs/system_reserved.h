#pragma once

#include "util/types.h"

/*
 * DuetOS system-reserved paths - the files that decide how the machine
 * boots and what it trusts, and the kernel-internal write scope that alone
 * may change them.
 *
 * Reserved on every FAT32 volume that carries the DuetOS ownership marker,
 * plus the selected system volume and ESP (fs/system_volume.h). Every
 * marker volume is gated whether or not selection picked it, so a
 * probe-order surprise or the window before selection never leaves a
 * DuetOS boot chain ungated; a foreign writable volume (a user's own boot
 * stick) is not gated:
 *   - `/boot` and everything below it (grub.cfg, duetos-slot.cfg, the
 *     staged kernels, the installer sentinel);
 *   - `/EFI` and everything below it (the firmware-loaded
 *     /EFI/BOOT/BOOTX64.EFI the installer / updater stage);
 *   - the root files GUARD.DAT, TPMBASE.DAT, SEALKEY.DAT, AUTH.DUE,
 *     AUTH.DUET, RBAC.DUE, RBAC.DUET, SYSVOL.DAT and QUOTA.DAT (8.3 and long form), plus
 *     any temp / staging name built from one of them (`GUARD.DAT.tmp`,
 *     `GUARD.DAT~`, ...).
 *
 * Enforcement lives INSIDE the FAT32 mutators (create, write, append,
 * truncate, delete, rename source and target, mkdir, rmdir, replace), so
 * every front-end - the Linux syscalls, the native / Win32 `/disk/<idx>/`
 * routes in file_route.cpp, the kernel shell, in-kernel apps - hits the same
 * gate. A per-call-site check would be the whitelist-incompleteness shape
 * CLAUDE.md warns about: the next front-end would forget it.
 *
 * Only a caller holding a `SystemFileWriteScope` on the volume may mutate a
 * reserved path. The scope is for the kernel's own system-file writers
 * (security/guard.cpp, drivers/tpm/tpm_baseline_boot.cpp, the installer /
 * updater A/B slot writers). Syscall handlers, subsystem thunks and
 * fs/file_route.cpp must never construct one: doing so would hand a guest
 * binary the authority to rewrite the boot chain. tests/host/
 * test_system_reserved_w2r.cpp scans those TUs and fails if one does.
 *
 * Context: kernel only. Never include from userland/libs.
 */

namespace duetos::fs::fat32
{
struct Volume;
}

namespace duetos::fs
{

/// Root-directory files the predicate reserves (case-insensitive). A name
/// that starts with one of these followed by '.', '~' or ' ' is a temp /
/// staging copy of it and is reserved too.
inline constexpr const char* kSystemReservedRootFiles[] = {
    "GUARD.DAT",    // security/guard.cpp exception allowlist
    "TPMBASE.DAT",  // drivers/tpm baseline store
    "SEALKEY.DAT",  // sealed install root key (sealing lane, slice 4)
    "AUTH.DUE",     // durable auth store, 8.3 form (sealing lane, slice 4)
    "AUTH.DUET",    // durable auth store, long form
    "RBAC.DUE",     // durable RBAC store, 8.3 form (W4-2)
    "RBAC.DUET",    // durable / legacy RBAC store, long form
    "UPDFLOOR.DAT", // durable update anti-rollback floor (security/update_floor.h)
    "SYSVOL.DAT",   // install record that selects the system volume / ESP (fs/system_volume.h)
    "AUDIT.LOG",    // security/privilege/audit.cpp privilege audit trail (db:s36:00)
    "QUOTA.DAT",    // disk quota limits and usage (fs/quota_policy.h)
};

/// Top-level directories reserved together with everything below them
/// (case-insensitive). Every path the installer and updater stage on the
/// ESP / system volume lies under one of these (audited: /boot/**,
/// /EFI/BOOT/BOOTX64.EFI and their MakeStagingPath ".tmp" siblings).
inline constexpr const char* kSystemReservedTopDirs[] = {
    "boot", // grub.cfg, duetos-slot.cfg, slot kernels, .duetos-installed
    "EFI",  // /EFI/BOOT/BOOTX64.EFI (UEFI removable-media loader)
};

namespace system_reserved_detail
{

inline char AsciiUpper(char c)
{
    return (c >= 'a' && c <= 'z') ? static_cast<char>(c - ('a' - 'A')) : c;
}

inline bool IsSeparator(char c)
{
    return c == '/' || c == '\\';
}

/// Length of the segment [seg, seg+len) without trailing dots and spaces.
/// Windows and UEFI firmware drop them when resolving a name ("EFI." and
/// "boot " name the same directory as "EFI" / "boot"), so the reserved
/// names must match those shapes too. An all-dot / all-space segment keeps
/// its length (it names nothing reserved).
inline u32 SegTrimmedLen(const char* seg, u32 len)
{
    u32 n = len;
    while (n > 0 && (seg[n - 1] == '.' || seg[n - 1] == ' '))
        --n;
    return n == 0 ? len : n;
}

/// Case-insensitive compare of the segment [seg, seg+len) with `lit`'s first
/// `lit_len` bytes.
inline bool SegPrefixIEq(const char* seg, u32 len, const char* lit, u32 lit_len)
{
    if (len < lit_len)
        return false;
    for (u32 i = 0; i < lit_len; ++i)
    {
        if (AsciiUpper(seg[i]) != AsciiUpper(lit[i]))
            return false;
    }
    return true;
}

inline u32 LitLen(const char* s)
{
    u32 n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

inline bool SegIsReservedTopDir(const char* seg, u32 len)
{
    for (const char* name : kSystemReservedTopDirs)
    {
        const u32 n = LitLen(name);
        if (len == n && SegPrefixIEq(seg, len, name, n))
            return true;
    }
    return false;
}

inline bool SegIsReservedRootFile(const char* seg, u32 len)
{
    for (const char* name : kSystemReservedRootFiles)
    {
        const u32 n = LitLen(name);
        if (!SegPrefixIEq(seg, len, name, n))
            continue;
        if (len == n)
            return true;
        const char next = seg[n];
        if (next == '.' || next == '~' || next == ' ')
            return true;
    }
    return false;
}

} // namespace system_reserved_detail

/// Pure shape test, no volume: is `path` (volume-relative; a leading '/' is
/// optional; '/' and '\\' both separate) a system-reserved path?
///
/// Segments compare case-insensitively and only whole segments match
/// ("/bootx" and "/GUARD.DATA" are not reserved). Empty and "." segments are
/// skipped and ".." pops (clamped at the root). The path is reserved when ANY
/// prefix of that walk is: "/boot/..", "/x/../boot/grub.cfg" and
/// "/GUARD.DAT/.." all count, so a mutator that resolves components one at a
/// time can never be steered through a reserved directory. A walk deeper
/// than the stack fails closed (reserved). nullptr is not a path (false).
inline bool PathIsSystemReservedShape(const char* path)
{
    using namespace system_reserved_detail;
    if (path == nullptr)
        return false;
    constexpr u32 kMaxDepth = 128;
    // Only depth 1 decides (the root file / top directory); deeper levels
    // just need their count, so the stack holds the first segment alone.
    const char* first_seg = nullptr;
    u32 first_len = 0;
    u32 depth = 0;
    const char* p = path;
    while (*p != '\0')
    {
        while (IsSeparator(*p))
            ++p;
        if (*p == '\0')
            break;
        const char* seg = p;
        u32 len = 0;
        while (seg[len] != '\0' && !IsSeparator(seg[len]))
            ++len;
        p = seg + len;
        if (len == 1 && seg[0] == '.')
            continue;
        if (len == 2 && seg[0] == '.' && seg[1] == '.')
        {
            if (depth > 0)
                --depth;
            if (depth == 0)
                first_seg = nullptr;
            continue;
        }
        if (depth >= kMaxDepth)
            return true;
        len = SegTrimmedLen(seg, len);
        if (depth == 0)
        {
            first_seg = seg;
            first_len = len;
        }
        ++depth;
        if (first_seg != nullptr && SegIsReservedTopDir(first_seg, first_len))
            return true;
        if (depth == 1 && SegIsReservedRootFile(seg, len))
            return true;
    }
    return false;
}

/// Volume-qualified predicate: true iff `volume_index` names a registered,
/// writable FAT32 volume the gate covers (ownership marker, or the selected
/// system volume / ESP) and `path` is reserved on it. This is what the
/// FAT32 mutators enforce; front-ends may call it to report a precise error
/// before reaching the mutator.
bool IsSystemReservedPath(u32 volume_index, const char* path);

/// Kernel-internal write scope for the system-reserved files of one volume.
///
/// While alive, the constructing task holds `volume`'s FAT32 volume lock (the
/// same recursive per-volume mutex every mutator takes) and the volume is
/// marked "system write in progress". Because the lock is exclusive, only
/// FAT32 calls made by this task inside the scope see the mark: another task
/// blocks on the lock until the scope ends and then finds it cleared. Nests
/// (a depth count); a null volume is a no-op scope.
///
/// Ownership: borrows `volume` (the registry owns it). Not copyable, not
/// movable. Thread affinity: task context only (it may sleep on the volume
/// mutex); construct and destroy on the same task, never in IRQ context and
/// never with a spinlock held.
class SystemFileWriteScope
{
  public:
    explicit SystemFileWriteScope(const fat32::Volume* volume);
    ~SystemFileWriteScope();
    SystemFileWriteScope(const SystemFileWriteScope&) = delete;
    SystemFileWriteScope& operator=(const SystemFileWriteScope&) = delete;
    SystemFileWriteScope(SystemFileWriteScope&&) = delete;
    SystemFileWriteScope& operator=(SystemFileWriteScope&&) = delete;

  private:
    const fat32::Volume* m_volume = nullptr;
    u32 m_slot = 0;
    bool m_ownsLock = false;
};

} // namespace duetos::fs
