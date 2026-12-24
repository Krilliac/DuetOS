/*
 * DuetOS - kernel shell: `mount` attach / detach forms (LG-netfs U7/U8).
 *
 *   mount -t fat32|vfat|exfat [-o ro] <block-handle> <mount-point>
 *   mount -t nfs [-o ro|rw] <a.b.c.d>:<export> <mount-point>
 *   mount -t smb2 [-o ro|rw] //[<domain>;]<user>@<a.b.c.d>/<share> <mount-point> <password>
 *   mount -u <mount-point>
 *
 * The production caller of VfsMountForeignFat32ReadOnly,
 * VfsMountForeignExfatReadOnly, VfsMountNfsExport and VfsMountSmb2Share. The
 * dispatcher runs it only after RequireAdmin("MOUNT"). Foreign block volumes
 * are read-only with no read-write option; NFS and SMB2 are read-only unless
 * `-o rw` is given and are outbound clients (nothing listens). `mount -u`
 * detaches only mounts this command made (known by mount_seq, not by path), so
 * it can never drop the system volume, a boot mount or an install's mounts.
 *
 * SMB2: direct TCP to port 445 (net/smb2_tcp.h), NTLMv2 with signing required
 * (the client refuses guest sessions and unsigned replies). The password word
 * is masked as it is typed and the line never enters history
 * (shell_secret_line.h); it is used in place from argv and never copied. The
 * mount is refused until the kernel RNG is seeded, because the NTLMv2 client
 * challenge must be unpredictable.
 *
 * State: a small table of attached mounts and the NFS / SMB2 socket sessions
 * they own (a mounted client's transport points at its session, so the
 * session lives in static storage until `mount -u`). One sleeping lock
 * serializes attach/detach from concurrent shells. Task context only.
 */

#include "shell/shell_internal.h"

#include "crypto/wipe.h"
#include "drivers/video/console.h"
#include "fs/exfat.h"
#include "fs/fat32.h"
#include "fs/mount.h"
#include "fs/mount_request.h"
#include "net/netfs_sleep_lock.h"
#include "net/nfs.h"
#include "net/nfs_transport.h"
#include "net/smb2.h"
#include "net/smb2_tcp.h"
#include "util/random.h"

namespace duetos::core::shell::internal
{

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteln;
using duetos::fs::FsType;
using duetos::fs::MountEntry;
using duetos::fs::MountId;
using duetos::fs::MountRequest;
using duetos::fs::MountRequestKind;

constexpr u32 kMaxAttached = 8u;

struct AttachedMount
{
    bool in_use = false;
    FsType type = FsType::Ramfs;
    char mount_point[64] = {};
    u32 mount_seq = 0u;     // MountEntry::mount_seq of the mount this row made
    u32 device_handle = 0u; // fat32 / exfat: block-layer handle
    u32 entry_handle = 0u;  // MountEntry::block_handle (volume index; exFAT index + 1)
    u64 incarnation = 0u;   // fat32 / exfat: the volume mount this one holds a claim on
    u32 nfs_handle = 0u;    // nfs: NFS registry handle
    u32 session_idx = 0u;   // nfs: index into g_nfs_sessions; smb2: into g_smb2_sessions
    u32 smb2_handle = 0u;   // smb2: SMB2 registry handle
};

AttachedMount g_attached[kMaxAttached] = {};
duetos::net::nfs::NfsSocketSession g_nfs_sessions[duetos::net::nfs::kNfsMaxMounts] = {};
bool g_nfs_session_used[duetos::net::nfs::kNfsMaxMounts] = {};
duetos::net::smb2::Smb2TcpSession g_smb2_sessions[duetos::net::smb2::kSmb2MaxMounts] = {};
bool g_smb2_session_used[duetos::net::smb2::kSmb2MaxMounts] = {};
constinit duetos::net::NetfsSleepLock g_attach_lock = {};

bool PathEq(const char* a, const char* b)
{
    u32 i = 0u;
    while (a[i] != '\0' && a[i] == b[i])
    {
        ++i;
    }
    return a[i] == b[i];
}

void CopyPath(char* dst, u32 cap, const char* src)
{
    u32 i = 0u;
    while (src[i] != '\0' && i + 1u < cap)
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

i32 FindAttached(const char* mount_point)
{
    for (u32 i = 0u; i < kMaxAttached; ++i)
    {
        if (g_attached[i].in_use && PathEq(g_attached[i].mount_point, mount_point))
        {
            return static_cast<i32>(i);
        }
    }
    return -1;
}

i32 FreeAttachedSlot()
{
    for (u32 i = 0u; i < kMaxAttached; ++i)
    {
        if (!g_attached[i].in_use)
        {
            return static_cast<i32>(i);
        }
    }
    return -1;
}

struct FindMountCtx
{
    MountId id;
    u32 mount_seq;
};

/// mount_seq of the live mount `id`, or 0.
u32 MountSeqOf(MountId id)
{
    FindMountCtx ctx{id, 0u};
    duetos::fs::VfsMountEnumerate(
        [](const MountEntry& e, MountId entry_id, void* cookie) -> bool
        {
            auto* c = static_cast<FindMountCtx*>(cookie);
            if (entry_id != c->id)
            {
                return true;
            }
            c->mount_seq = e.mount_seq;
            return false;
        },
        &ctx);
    return ctx.mount_seq;
}

/// MountId of the mount `a` made, or kInvalidMountId when it is gone. Goes by
/// mount_seq: another mount may have taken the path since.
MountId LiveMountOf(const AttachedMount& a)
{
    FindMountCtx ctx{duetos::fs::kInvalidMountId, a.mount_seq};
    if (a.mount_seq == 0u)
    {
        return ctx.id;
    }
    duetos::fs::VfsMountEnumerate(
        [](const MountEntry& e, MountId id, void* cookie) -> bool
        {
            auto* c = static_cast<FindMountCtx*>(cookie);
            if (e.mount_seq != c->mount_seq)
            {
                return true;
            }
            c->id = id;
            return false;
        },
        &ctx);
    return ctx.id;
}

/// "a.b.c.d" into `label` (at least 16 bytes).
void FormatIpv4(const u8 ip[4], char* label)
{
    u32 n = 0u;
    for (u32 i = 0u; i < 4u; ++i)
    {
        u32 v = ip[i];
        char digits[3] = {};
        u32 nd = 0u;
        do
        {
            digits[nd++] = static_cast<char>('0' + (v % 10u));
            v /= 10u;
        } while (v != 0u && nd < 3u);
        while (nd > 0u)
        {
            label[n++] = digits[--nd];
        }
        if (i != 3u)
        {
            label[n++] = '.';
        }
    }
    label[n] = '\0';
}

void AttachForeign(const MountRequest& req)
{
    const i32 slot = FreeAttachedSlot();
    if (slot < 0)
    {
        ConsoleWriteln("MOUNT: attach table full (mount -u one first)");
        return;
    }
    const MountId id = (req.type == FsType::Fat32)
                           ? duetos::fs::VfsMountForeignFat32ReadOnly(req.mount_point, req.block_handle)
                           : duetos::fs::VfsMountForeignExfatReadOnly(req.mount_point, req.block_handle);
    if (id == duetos::fs::kInvalidMountId)
    {
        ConsoleWriteln("MOUNT: refused (bad block handle, not a valid volume, or mount point in use)");
        return;
    }
    const MountEntry* e = duetos::fs::VfsMountFind(req.mount_point);
    AttachedMount& a = g_attached[static_cast<u32>(slot)];
    a = AttachedMount{};
    a.in_use = true;
    a.type = req.type;
    CopyPath(a.mount_point, sizeof(a.mount_point), req.mount_point);
    a.mount_seq = MountSeqOf(id);
    a.device_handle = req.block_handle;
    a.entry_handle = (e != nullptr) ? e->block_handle : 0u;
    a.incarnation = (e != nullptr) ? e->expected_mount_incarnation : 0u;
    ConsoleWrite("MOUNT: ");
    ConsoleWrite(req.mount_point);
    ConsoleWriteln(req.type == FsType::Fat32 ? " type=fat32 (ro)" : " type=exfat (ro)");
}

void AttachNfs(const MountRequest& req)
{
#if defined(DUETOS_HOST_TEST)
    (void)req;
    ConsoleWriteln("MOUNT: NFS needs the kernel socket backend");
#else
    namespace nfs = duetos::net::nfs;
    const i32 slot = FreeAttachedSlot();
    u32 sidx = nfs::kNfsMaxMounts;
    for (u32 i = 0u; i < nfs::kNfsMaxMounts; ++i)
    {
        if (!g_nfs_session_used[i])
        {
            sidx = i;
            break;
        }
    }
    if (slot < 0 || sidx == nfs::kNfsMaxMounts)
    {
        ConsoleWriteln("MOUNT: no free NFS session (mount -u one first)");
        return;
    }

    duetos::net::Ipv4Address ip{};
    for (u32 i = 0u; i < 4u; ++i)
    {
        ip.octets[i] = req.server_ip[i];
    }
    char label[16] = {};
    FormatIpv4(req.server_ip, label);
    char name[16] = {'s', 'h', 'e', 'l', 'l', '-', 'n', 'f', 's', static_cast<char>('0' + sidx), '\0'};

    nfs::NfsSocketSession* sess = &g_nfs_sessions[sidx];
    *sess = nfs::NfsSocketSession{};
    const nfs::NfsNetOps ops = nfs::MakeKernelNfsNetOps();
    nfs::NfsTransportConfig cfg{};
    const bool ro = !req.read_write;
    const u32 h = nfs::NfsMountWithSession(sess, ops, ip, label, name, req.mount_point, req.export_path, cfg, ro);
    if (h == nfs::kNfsInvalidHandle)
    {
        nfs::NfsSocketSessionClose(sess);
        ConsoleWriteln("MOUNT: NFS mount failed (server unreachable, export refused, or registry full)");
        return;
    }
    const MountId id = duetos::fs::VfsMountNfsExport(req.mount_point, h, !req.read_write);
    if (id == duetos::fs::kInvalidMountId)
    {
        (void)nfs::NfsUnregisterMount(h);
        nfs::NfsSocketSessionClose(sess);
        ConsoleWriteln("MOUNT: refused (mount point in use or invalid)");
        return;
    }
    g_nfs_session_used[sidx] = true;
    AttachedMount& a = g_attached[static_cast<u32>(slot)];
    a = AttachedMount{};
    a.in_use = true;
    a.type = FsType::Nfs3;
    CopyPath(a.mount_point, sizeof(a.mount_point), req.mount_point);
    a.mount_seq = MountSeqOf(id);
    a.nfs_handle = h;
    a.session_idx = sidx;
    ConsoleWrite("MOUNT: ");
    ConsoleWrite(req.mount_point);
    ConsoleWrite(" type=nfs3 server=");
    ConsoleWrite(label);
    ConsoleWriteln(ro ? " (ro)" : " (rw)");
#endif
}

const char* Smb2FailureText(duetos::net::smb2::Smb2TcpMountError e, duetos::net::smb2::Smb2Error ce)
{
    using duetos::net::smb2::Smb2Error;
    using duetos::net::smb2::Smb2TcpMountError;
    if (ce == Smb2Error::kEncryptionRequired)
    {
        return "MOUNT: SMB2 refused: the share requires SMB3 encryption (not supported)";
    }
    if (ce != Smb2Error::kNone)
    {
        return "MOUNT: SMB2 refused: server could not sign the session (guest/anonymous, downgrade, or bad signature)";
    }
    switch (e)
    {
    case Smb2TcpMountError::kConnect:
        return "MOUNT: SMB2 server unreachable (TCP 445)";
    case Smb2TcpMountError::kNegotiate:
        return "MOUNT: SMB2 negotiate failed";
    case Smb2TcpMountError::kAuth:
        return "MOUNT: SMB2 logon failed (user, domain or password)";
    case Smb2TcpMountError::kTreeConnect:
        return "MOUNT: SMB2 share refused";
    case Smb2TcpMountError::kRegistry:
        return "MOUNT: SMB2 mount table full";
    default:
        return "MOUNT: SMB2 mount failed";
    }
}

void AttachSmb2(const MountRequest& req)
{
#if defined(DUETOS_HOST_TEST)
    (void)req;
    ConsoleWriteln("MOUNT: SMB2 needs the kernel socket backend");
#else
    namespace smb2 = duetos::net::smb2;
    if (!duetos::core::RandomIsSeeded())
    {
        ConsoleWriteln("MOUNT: SMB2 refused: the kernel RNG is not seeded yet (NTLMv2 needs a random challenge)");
        return;
    }
    const i32 slot = FreeAttachedSlot();
    u32 sidx = smb2::kSmb2MaxMounts;
    for (u32 i = 0u; i < smb2::kSmb2MaxMounts; ++i)
    {
        if (!g_smb2_session_used[i])
        {
            sidx = i;
            break;
        }
    }
    if (slot < 0 || sidx == smb2::kSmb2MaxMounts)
    {
        ConsoleWriteln("MOUNT: no free SMB2 session (mount -u one first)");
        return;
    }

    char label[16] = {};
    FormatIpv4(req.server_ip, label);
    char name[16] = {'s', 'h', 'e', 'l', 'l', '-', 's', 'm', 'b', static_cast<char>('0' + sidx), '\0'};

    smb2::Smb2TcpMountParams params{};
    params.name = name;
    params.mount_point = req.mount_point;
    params.server_label = label;
    params.share = req.share;
    for (u32 i = 0u; i < 4u; ++i)
    {
        params.server_ip.octets[i] = req.server_ip[i];
    }
    params.read_only = !req.read_write;

    smb2::Smb2Credentials creds{};
    creds.username = req.user;
    creds.domain = req.domain;
    creds.password = req.password;
    duetos::core::RandomFillBytes(creds.client_challenge, sizeof(creds.client_challenge));

    smb2::Smb2TcpSession* sess = &g_smb2_sessions[sidx];
    *sess = smb2::Smb2TcpSession{};
    smb2::Smb2TcpMountError err = smb2::Smb2TcpMountError::kNone;
    smb2::Smb2Error client_err = smb2::Smb2Error::kNone;
    const u32 h = smb2::Smb2TcpMount(sess, duetos::net::nfs::MakeKernelNfsNetOps(), params, creds, &err, &client_err);
    duetos::crypto::VolatileZero(creds.client_challenge, sizeof(creds.client_challenge));
    if (h == smb2::kSmb2InvalidHandle)
    {
        ConsoleWriteln(Smb2FailureText(err, client_err));
        return;
    }
    const MountId id = duetos::fs::VfsMountSmb2Share(req.mount_point, h, !req.read_write);
    if (id == duetos::fs::kInvalidMountId)
    {
        (void)smb2::Smb2UnregisterMount(h);
        smb2::Smb2TcpClose(sess);
        ConsoleWriteln("MOUNT: refused (mount point in use or invalid)");
        return;
    }
    g_smb2_session_used[sidx] = true;
    AttachedMount& a = g_attached[static_cast<u32>(slot)];
    a = AttachedMount{};
    a.in_use = true;
    a.type = FsType::Smb2;
    CopyPath(a.mount_point, sizeof(a.mount_point), req.mount_point);
    a.mount_seq = MountSeqOf(id);
    a.smb2_handle = h;
    a.session_idx = sidx;
    ConsoleWrite("MOUNT: ");
    ConsoleWrite(req.mount_point);
    ConsoleWrite(" type=smb2 server=");
    ConsoleWrite(label);
    ConsoleWrite(" share=");
    ConsoleWrite(req.share);
    ConsoleWriteln(req.read_write ? " (rw)" : " (ro)");
#endif
}

/// Drops the mount if it is still there, then closes what it stood on.
void Release(AttachedMount& a)
{
    const MountId id = LiveMountOf(a);
    if (a.type == FsType::Smb2)
    {
        // Drop the VFS entry first so no new lookup reaches the share, then
        // unregister (it waits for an in-flight call and wipes the session
        // keys), and only then close the socket the client was using.
        if (id != duetos::fs::kInvalidMountId)
        {
            (void)duetos::fs::VfsUmount(id);
        }
        (void)duetos::net::smb2::Smb2UnregisterMount(a.smb2_handle);
        if (a.session_idx < duetos::net::smb2::kSmb2MaxMounts)
        {
            duetos::net::smb2::Smb2TcpClose(&g_smb2_sessions[a.session_idx]);
            g_smb2_session_used[a.session_idx] = false;
        }
    }
    else if (a.type == FsType::Nfs3)
    {
        // Same order as SMB2: no new lookup, then unregister (waits for the RPC
        // in flight), then close the socket it was using.
        if (id != duetos::fs::kInvalidMountId)
        {
            (void)duetos::fs::VfsUmount(id);
        }
        (void)duetos::net::nfs::NfsUnregisterMount(a.nfs_handle);
        if (a.session_idx < duetos::net::nfs::kNfsMaxMounts)
        {
            duetos::net::nfs::NfsSocketSessionClose(&g_nfs_sessions[a.session_idx]);
            g_nfs_session_used[a.session_idx] = false;
        }
    }
    else
    {
        if (id != duetos::fs::kInvalidMountId)
        {
            (void)duetos::fs::VfsUmount(id);
        }
        // The backend forgets the volume with the last claim: another mount
        // point may share it.
        if (a.type == FsType::Fat32)
        {
            (void)duetos::fs::fat32::Fat32ReleaseForeignVolume(a.entry_handle, a.incarnation);
        }
        else if (a.entry_handle != 0u)
        {
            // exFAT entry handles are volume index + 1.
            (void)duetos::fs::exfat::ExfatReleaseForeignVolume(a.entry_handle - 1u, a.incarnation);
        }
    }
    a = AttachedMount{};
}

/// Clears the rows whose mount somebody else removed: `install --replace`
/// unmounts whatever is on the disk it erases. Such a row would block its path
/// for good.
void DropVanished()
{
    for (AttachedMount& a : g_attached)
    {
        if (a.in_use && LiveMountOf(a) == duetos::fs::kInvalidMountId)
        {
            Release(a);
        }
    }
}

void Detach(const MountRequest& req)
{
    const i32 slot = FindAttached(req.mount_point);
    if (slot < 0)
    {
        ConsoleWriteln("MOUNT: not attached by `mount -t` (system and boot mounts are not detachable here)");
        return;
    }
    Release(g_attached[static_cast<u32>(slot)]);
    ConsoleWrite("MOUNT: detached ");
    ConsoleWriteln(req.mount_point);
}

} // namespace

void CmdMountAttach(u32 argc, char** argv)
{
    MountRequest req{};
    if (!duetos::fs::ParseMountRequest(argc, argv, &req))
    {
        ConsoleWriteln("MOUNT: usage: mount -t fat32|vfat|exfat [-o ro] <block-handle> <mount-point>");
        ConsoleWriteln("              mount -t nfs [-o ro|rw] <a.b.c.d>:<export> <mount-point>");
        ConsoleWriteln("              mount -t smb2 [-o ro|rw] //[<domain>;]<user>@<a.b.c.d>/<share> <mount-point> "
                       "<password>");
        ConsoleWriteln("              mount -u <mount-point>");
        return;
    }
    duetos::net::NetfsSleepLockAcquire(g_attach_lock);
    DropVanished();
    if (req.kind == MountRequestKind::Detach)
    {
        Detach(req);
    }
    else if (FindAttached(req.mount_point) >= 0)
    {
        ConsoleWriteln("MOUNT: mount point already attached");
    }
    else if (req.type == FsType::Nfs3)
    {
        AttachNfs(req);
    }
    else if (req.type == FsType::Smb2)
    {
        AttachSmb2(req);
    }
    else
    {
        AttachForeign(req);
    }
    duetos::net::NetfsSleepLockRelease(g_attach_lock);
}

} // namespace duetos::core::shell::internal
