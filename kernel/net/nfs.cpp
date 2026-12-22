#include "net/nfs.h"

#include "arch/x86_64/serial.h"
#include "net/netfs_list_guard.h"
#include "net/netfs_sleep_lock.h"
#include "debug/probes.h"
#include "util/compiler.h"

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "sync/spinlock.h"
#endif

namespace duetos::net::nfs
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define NFS_NOINLINE __declspec(noinline)
#else
#define NFS_NOINLINE __attribute__((noinline))
#endif

constexpr u32 kDefaultIoBufBytes = kRpcMaxRecordBytes + kRpcRecordMarkBytes;
constexpr u32 kNfsIoChunkBytes = 32768u;
constexpr u32 kMaxWireAuthFlavors = 64u;
constexpr u32 kMaxNseconds = 1000000000u;
constexpr u32 kLoopbackFhMagic = 0x444E4633u; // "DNF3"
constexpr u32 kLoopbackFhBytes = 16u;
// READDIRPLUS replies NfsListDirStream follows before it reports an
// incomplete listing (-1). Each reply is capped at 8 KiB, so the cap allows
// about 512 MiB of directory data; it only bounds a server that never ends.
constexpr u32 kNfsMaxDirPages = 65536u;

// Per-mount static wire buffers + serialized standalone fallback (zero heap,
// keeps all stack frames < 2048 B and prevents cross-mount data races).
u8 g_nfs_mount_io_bufs[kNfsMaxMounts][kDefaultIoBufBytes] = {};
bool g_nfs_mount_busy[kNfsMaxMounts] = {};
// Set while NfsUnregisterMount waits for the slot: new calls fail and a running
// listing stops at its next page. Guarded by g_nfs_mount_lock.
bool g_nfs_mount_going_away[kNfsMaxMounts] = {};
// One sleeping lock per mount slot, held by MountSnapshotGuard for the whole
// operation (transport I/O included). A second caller on a busy slot waits on
// it instead of failing (BS25). Lock order: slot lock, then g_nfs_mount_lock.
constinit duetos::net::NetfsSleepLock g_nfs_mount_io_locks[kNfsMaxMounts] = {};
u8 g_nfs_fallback_io_buf[kDefaultIoBufBytes] = {};
bool g_nfs_fallback_io_busy = false;

// Bounded NFS mount registry (`kNfsMaxMounts = 4`).
NfsMountInfo g_nfs_mounts[kNfsMaxMounts] = {};
u32 g_nfs_mount_count = 0u;
u32 g_nfs_mount_gen_seq = 1u;

// Generation-tagged mount handles (same layout as the SMB2 registry): the low
// kNfsHandleSlotBits bits hold slot + 1 (so a handle is never
// kNfsInvalidHandle), the rest a per-slot generation bumped on every register.
// A handle kept past NfsUnregisterMount (an open fd's VfsNode) then never
// reaches a later mount that reuses the slot. g_nfs_mount_handles[i] is the
// slot's live handle (0 = free); it is written only under g_nfs_mount_lock.
constexpr u32 kNfsHandleSlotBits = 3u;
static_assert(kNfsMaxMounts < (1u << kNfsHandleSlotBits), "slot + 1 must fit the handle's slot bits");
u32 g_nfs_mount_handles[kNfsMaxMounts] = {};
u32 g_nfs_mount_slot_gens[kNfsMaxMounts] = {};

/// Slot index named by `handle`'s slot bits (no liveness check).
inline bool NfsHandleSlot(u32 handle, u32* idx)
{
    const u32 slot = handle & ((1u << kNfsHandleSlotBits) - 1u);
    if (slot == 0u || slot > kNfsMaxMounts)
    {
        return false;
    }
    *idx = slot - 1u;
    return true;
}

// Static loopback server for NfsSelfTest (never placed on stack).
NfsLoopbackServer g_nfs_selftest_srv = {};

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
struct NfsRegistryLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

constinit NfsRegistryLock g_nfs_mount_lock = {};

class NfsLockGuard
{
  public:
    explicit NfsLockGuard(NfsRegistryLock& lock) : m_lock(lock)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange(&m_lock.state, 1) != 0)
        {
            _mm_pause();
        }
#else
        while (__atomic_exchange_n(&m_lock.state, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
#endif
    }

    ~NfsLockGuard()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    NfsLockGuard(const NfsLockGuard&) = delete;
    NfsLockGuard& operator=(const NfsLockGuard&) = delete;

  private:
    NfsRegistryLock& m_lock;
};
#else
constinit sync::SpinLock g_nfs_mount_lock = {};
using NfsLockGuard = sync::SpinLockGuard;
#endif

// ---------------------------------------------------------------------------
// Low-Level Freestanding Helpers
// ---------------------------------------------------------------------------

inline u32 LoadBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24u) | (static_cast<u32>(p[1]) << 16u) | (static_cast<u32>(p[2]) << 8u) |
           static_cast<u32>(p[3]);
}

inline u64 LoadBe64(const u8* p)
{
    return (static_cast<u64>(LoadBe32(p)) << 32u) | static_cast<u64>(LoadBe32(p + 4u));
}

inline void StoreBe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>((v >> 24u) & 0xFFu);
    p[1] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

inline void StoreBe64(u8* p, u64 v)
{
    StoreBe32(p, static_cast<u32>((v >> 32u) & 0xFFFFFFFFu));
    StoreBe32(p + 4u, static_cast<u32>(v & 0xFFFFFFFFu));
}

inline void CopyBytes(u8* dst, const u8* src, usize n)
{
    if (n == 0u)
    {
        return;
    }
    for (usize i = 0u; i < n; ++i)
    {
        dst[i] = src[i];
    }
}

inline void ZeroBytes(u8* dst, usize n)
{
    if (n == 0u)
    {
        return;
    }
    for (usize i = 0u; i < n; ++i)
    {
        dst[i] = 0u;
    }
}

inline bool BytesEq(const u8* a, const u8* b, usize n)
{
    for (usize i = 0u; i < n; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

inline usize LocalStrLen(const char* s)
{
    if (s == nullptr)
    {
        return 0u;
    }
    usize n = 0u;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

inline void CopyStrCapped(char* dst, usize cap, const char* src)
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    usize i = 0u;
    if (src != nullptr)
    {
        while (src[i] != '\0' && i + 1u < cap)
        {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

inline bool StrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    usize i = 0u;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
        {
            return false;
        }
        ++i;
    }
    return a[i] == b[i];
}

inline usize XdrPadBytes(usize len)
{
    return (4u - (len & 3u)) & 3u;
}

inline bool IsDotOrDotDot(const char* name)
{
    if (name == nullptr)
    {
        return false;
    }
    if (name[0] == '.' && name[1] == '\0')
    {
        return true;
    }
    if (name[0] == '.' && name[1] == '.' && name[2] == '\0')
    {
        return true;
    }
    return false;
}

inline bool IsValidWireComponentName(const char* name, usize len, bool allow_dots)
{
    if (name == nullptr || len == 0u || len >= kNfsMaxNameBytes)
    {
        return false;
    }
    for (usize i = 0u; i < len; ++i)
    {
        if (name[i] == '/' || name[i] == '\0')
        {
            return false;
        }
    }
    if (!allow_dots)
    {
        if (len == 1u && name[0] == '.')
        {
            return false;
        }
        if (len == 2u && name[0] == '.' && name[1] == '.')
        {
            return false;
        }
    }
    return true;
}

class ClientIoBufLease
{
  public:
    ClientIoBufLease() = default;
    ~ClientIoBufLease()
    {
        if (m_owns_fallback)
        {
            NfsLockGuard guard(g_nfs_mount_lock);
            g_nfs_fallback_io_busy = false;
        }
    }

    bool Acquire(const NfsClient* client)
    {
        if (client == nullptr)
        {
            return false;
        }
        if (client->io_buf != nullptr && client->io_buf_cap >= 1024u)
        {
            m_buf = client->io_buf;
            m_cap = client->io_buf_cap;
            return true;
        }
        NfsLockGuard guard(g_nfs_mount_lock);
        if (g_nfs_fallback_io_busy)
        {
            return false;
        }
        g_nfs_fallback_io_busy = true;
        m_owns_fallback = true;
        m_buf = g_nfs_fallback_io_buf;
        m_cap = sizeof(g_nfs_fallback_io_buf);
        return true;
    }

    u8* Buf() const { return m_buf; }
    usize Cap() const { return m_cap; }

    ClientIoBufLease(const ClientIoBufLease&) = delete;
    ClientIoBufLease& operator=(const ClientIoBufLease&) = delete;

  private:
    u8* m_buf = nullptr;
    usize m_cap = 0u;
    bool m_owns_fallback = false;
};

NfsTransport SelectTransport(const NfsClient* client, u32 program)
{
    if (program == kMountProgram && client->mount_transport.read != nullptr && client->mount_transport.write != nullptr)
    {
        return client->mount_transport;
    }
    return client->transport;
}

bool WriteAll(const NfsTransport& tr, const u8* buf, usize len)
{
    if (tr.write == nullptr)
    {
        return false;
    }
    usize sent = 0u;
    while (sent < len)
    {
        const usize rem = len - sent;
        const u32 chunk = static_cast<u32>((rem > 0x7FFFFFFFu) ? 0x7FFFFFFFu : rem);
        const i64 n = tr.write(tr.ctx, buf + sent, chunk);
        if (n <= 0 || static_cast<usize>(n) > static_cast<usize>(chunk))
        {
            return false;
        }
        sent += static_cast<usize>(n);
    }
    return true;
}

bool ReadExact(const NfsTransport& tr, u8* buf, usize len)
{
    if (tr.read == nullptr)
    {
        return false;
    }
    usize got = 0u;
    while (got < len)
    {
        const usize rem = len - got;
        const u32 chunk = static_cast<u32>((rem > 0x7FFFFFFFu) ? 0x7FFFFFFFu : rem);
        const i64 n = tr.read(tr.ctx, buf + got, chunk);
        if (n <= 0 || static_cast<usize>(n) > static_cast<usize>(chunk))
        {
            return false;
        }
        got += static_cast<usize>(n);
    }
    return true;
}

// ---------------------------------------------------------------------------
// Internal RPC Call / Reply Transport Engine
// ---------------------------------------------------------------------------

bool BeginRpcCall(NfsClient* client, u32 program, u32 version, u32 procedure, u8* io, usize io_cap, XdrWriter* out_w,
                  u32* out_xid, usize* out_msg_offset)
{
    if (client == nullptr || io == nullptr || out_w == nullptr || out_xid == nullptr || out_msg_offset == nullptr)
    {
        return false;
    }

    const usize prefix = client->use_record_marking ? kRpcRecordMarkBytes : 0u;
    if (io_cap <= prefix)
    {
        return false;
    }
    usize max_msg = io_cap - prefix;
    if (max_msg > kRpcMaxRecordBytes)
    {
        max_msg = kRpcMaxRecordBytes;
    }

    XdrWriterInit(out_w, io + prefix, max_msg);
    *out_msg_offset = prefix;

    u8 auth_buf[kRpcMaxAuthBodyBytes] = {};
    u32 cred_len = 0u;
    const u8* cred_body = nullptr;
    if (client->auth_flavor == kAuthFlavorSys)
    {
        if (!RpcEncodeAuthSysBody(client->auth_sys, auth_buf, sizeof(auth_buf), &cred_len))
        {
            return false;
        }
        cred_body = auth_buf;
    }
    else if (client->auth_flavor != kAuthFlavorNone)
    {
        return false;
    }

    const u32 xid = ++client->next_xid;
    RpcCallHeader hdr{};
    hdr.xid = xid;
    hdr.program = program;
    hdr.version = version;
    hdr.procedure = procedure;
    hdr.cred_flavor = client->auth_flavor;
    hdr.cred_body = cred_body;
    hdr.cred_len = cred_len;
    hdr.verf_flavor = kAuthFlavorNone;
    hdr.verf_body = nullptr;
    hdr.verf_len = 0u;

    if (!RpcEncodeCallHeader(out_w, hdr))
    {
        return false;
    }
    *out_xid = xid;
    return true;
}

bool TransactRpc(NfsClient* client, u32 program, u32 expected_xid, u8* io, usize io_cap, usize msg_offset,
                 usize msg_len, XdrReader* out_reader)
{
    if (client == nullptr || io == nullptr || out_reader == nullptr)
    {
        return false;
    }
    if (msg_len == 0u || msg_len > kRpcMaxRecordBytes || msg_offset > io_cap || msg_len > io_cap - msg_offset)
    {
        return false;
    }

    const NfsTransport tr = SelectTransport(client, program);
    if (tr.read == nullptr || tr.write == nullptr)
    {
        return false;
    }

    // Send call
    if (client->use_record_marking)
    {
        if (msg_offset < kRpcRecordMarkBytes)
        {
            return false;
        }
        u8* rm_ptr = io + (msg_offset - kRpcRecordMarkBytes);
        if (!RpcEncodeRecordMark(static_cast<u32>(msg_len), true, rm_ptr))
        {
            return false;
        }
        if (!WriteAll(tr, rm_ptr, kRpcRecordMarkBytes + msg_len))
        {
            return false;
        }
    }
    else
    {
        if (!WriteAll(tr, io + msg_offset, msg_len))
        {
            return false;
        }
    }

    // Receive reply into io[0 .. rx_cap)
    const usize rx_cap = (io_cap > kRpcMaxRecordBytes) ? kRpcMaxRecordBytes : io_cap;
    usize rx_len = 0u;
    if (client->use_record_marking)
    {
        bool got_last = false;
        for (u32 frag = 0u; frag < kRpcMaxFragments; ++frag)
        {
            u8 rm_hdr[kRpcRecordMarkBytes] = {};
            if (!ReadExact(tr, rm_hdr, sizeof(rm_hdr)))
            {
                return false;
            }
            u32 frag_len = 0u;
            bool last_frag = false;
            if (!RpcDecodeRecordMark(rm_hdr, &frag_len, &last_frag))
            {
                return false;
            }
            if (frag_len == 0u && !last_frag)
            {
                return false; // Reject empty non-terminal fragment loops
            }
            if (static_cast<usize>(frag_len) > rx_cap - rx_len)
            {
                return false;
            }
            if (frag_len > 0u && !ReadExact(tr, io + rx_len, frag_len))
            {
                return false;
            }
            rx_len += static_cast<usize>(frag_len);
            if (last_frag)
            {
                got_last = true;
                break;
            }
        }
        if (!got_last || rx_len == 0u)
        {
            return false;
        }
    }
    else
    {
        const u32 max_read = static_cast<u32>(rx_cap);
        const i64 n = tr.read(tr.ctx, io, max_read);
        if (n <= 0 || static_cast<usize>(n) > rx_cap)
        {
            return false;
        }
        rx_len = static_cast<usize>(n);
    }

    // Decode & strictly validate ONC-RPC v2 reply header
    XdrReaderInit(out_reader, io, rx_len);
    RpcReplyHeader rep{};
    if (!RpcDecodeReplyHeader(out_reader, &rep))
    {
        return false;
    }

    client->last_reply_stat = rep.reply_stat;
    client->last_accept_stat = rep.accept_stat;
    client->last_reject_stat = rep.reject_stat;
    client->last_auth_stat = rep.auth_stat;

    if (rep.xid != expected_xid)
    {
        return false;
    }
    if (rep.reply_stat != kRpcReplyAccepted || rep.accept_stat != kRpcAcceptSuccess)
    {
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Internal NFSv3 Wire Sub-Decoders (RFC 1813 §2.5)
// ---------------------------------------------------------------------------

bool DecodeNfsTime3(XdrReader* r, NfsTime3* out)
{
    if (r == nullptr || out == nullptr)
    {
        return false;
    }
    const usize saved = r->pos;
    u32 sec = 0u;
    u32 nsec = 0u;
    if (!XdrDecodeU32(r, &sec) || !XdrDecodeU32(r, &nsec) || nsec >= kMaxNseconds)
    {
        r->pos = saved;
        return false;
    }
    out->seconds = sec;
    out->nseconds = nsec;
    return true;
}

bool EncodeNfsTime3(XdrWriter* w, const NfsTime3& t)
{
    if (t.nseconds >= kMaxNseconds)
    {
        return false;
    }
    return XdrEncodeU32(w, t.seconds) && XdrEncodeU32(w, t.nseconds);
}

bool DecodePreOpAttr(XdrReader* r)
{
    bool follows = false;
    if (!XdrDecodeBool(r, &follows))
    {
        return false;
    }
    if (!follows)
    {
        return true;
    }
    u64 size = 0u;
    NfsTime3 mtime{};
    NfsTime3 ctime{};
    return XdrDecodeU64(r, &size) && DecodeNfsTime3(r, &mtime) && DecodeNfsTime3(r, &ctime);
}

bool DecodePostOpAttr(XdrReader* r, bool* out_has, NfsFattr3* out_attr)
{
    bool follows = false;
    if (!XdrDecodeBool(r, &follows))
    {
        return false;
    }
    if (out_has != nullptr)
    {
        *out_has = follows;
    }
    if (!follows)
    {
        return true;
    }
    NfsFattr3 tmp{};
    if (!NfsDecodeFattr3(r, &tmp))
    {
        return false;
    }
    if (out_attr != nullptr)
    {
        *out_attr = tmp;
    }
    return true;
}

bool DecodeWccData(XdrReader* r, bool* out_has_post, NfsFattr3* out_post)
{
    return DecodePreOpAttr(r) && DecodePostOpAttr(r, out_has_post, out_post);
}

bool DecodePostOpFh3(XdrReader* r, bool* out_has_fh, NfsFileHandle* out_fh)
{
    bool follows = false;
    if (!XdrDecodeBool(r, &follows))
    {
        return false;
    }
    if (out_has_fh != nullptr)
    {
        *out_has_fh = follows;
    }
    if (!follows)
    {
        return true;
    }
    NfsFileHandle tmp{};
    if (!NfsDecodeFileHandle(r, &tmp))
    {
        return false;
    }
    if (out_fh != nullptr)
    {
        *out_fh = tmp;
    }
    return true;
}

bool EncodePostOpAttr(XdrWriter* w, bool present, const NfsFattr3* attr)
{
    if (!present || attr == nullptr)
    {
        return XdrEncodeBool(w, false);
    }
    return XdrEncodeBool(w, true) && NfsEncodeFattr3(w, *attr);
}

bool EncodeWccData(XdrWriter* w, bool has_post, const NfsFattr3* post_attr)
{
    return XdrEncodeBool(w, false) && EncodePostOpAttr(w, has_post, post_attr);
}

bool EncodePostOpFh3(XdrWriter* w, bool present, const NfsFileHandle* fh)
{
    if (!present || fh == nullptr)
    {
        return XdrEncodeBool(w, false);
    }
    return XdrEncodeBool(w, true) && NfsEncodeFileHandle(w, *fh);
}

// ---------------------------------------------------------------------------
// Path Resolution & Registry Snapshot Helpers
// ---------------------------------------------------------------------------

struct MountSnapshot
{
    NfsClient client = {};
    bool read_only = false;
    u32 generation = 0u;
    u32 slot_idx = 0u;
};

/// RAII lease on a mount slot: binds its exclusive per-mount I/O buffer,
/// serializes concurrent RPCs on the same slot without holding `g_nfs_mount_lock`
/// across transport I/O, and always commits + clears busy on scope exit.
/// A second caller on the same slot sleeps on the slot lock until the first
/// releases (BS25); it fails only if the mount is gone or read-only for a
/// mutation. Task context only (the slot lock may sleep). Not re-entrant: one
/// guard per slot per call chain. Owned by the calling stack frame; not
/// copyable or movable.
class MountSnapshotGuard
{
  public:
    MountSnapshotGuard() = default;

    ~MountSnapshotGuard() { Release(); }

    bool Acquire(u32 handle, bool require_writable = false)
    {
        u32 idx = 0u;
        if (!NfsHandleSlot(handle, &idx))
        {
            return false;
        }
        // Wait for any in-flight operation on this slot. The slot lock is a
        // sleeping lock taken before (never under) g_nfs_mount_lock.
        duetos::net::NetfsSleepLockAcquire(g_nfs_mount_io_locks[idx]);
        {
            NfsLockGuard guard(g_nfs_mount_lock);
            // Unmounted (or unmounted while we waited), read-only for a
            // mutation, or marked busy by a reset path: fail, do not wait.
            // A stale handle (an earlier generation of this slot) is unusable.
            const bool usable = g_nfs_mounts[idx].in_use && g_nfs_mount_handles[idx] == handle &&
                                !g_nfs_mount_busy[idx] && !g_nfs_mount_going_away[idx] &&
                                !(require_writable && g_nfs_mounts[idx].read_only);
            if (usable)
            {
                g_nfs_mount_busy[idx] = true;
                snap.client = g_nfs_mounts[idx].client;
                if (snap.client.io_buf == nullptr || snap.client.io_buf_cap < 1024u)
                {
                    snap.client.io_buf = g_nfs_mount_io_bufs[idx];
                    snap.client.io_buf_cap = sizeof(g_nfs_mount_io_bufs[idx]);
                }
                snap.read_only = g_nfs_mounts[idx].read_only;
                snap.generation = g_nfs_mounts[idx].generation;
                snap.slot_idx = idx;
                m_active = true;
            }
        }
        if (!m_active)
        {
            duetos::net::NetfsSleepLockRelease(g_nfs_mount_io_locks[idx]);
            return false;
        }
        return true;
    }

    void Release()
    {
        if (!m_active)
        {
            return;
        }
        m_active = false;
        if (snap.slot_idx >= kNfsMaxMounts)
        {
            return;
        }
        {
            NfsLockGuard guard(g_nfs_mount_lock);
            if (g_nfs_mounts[snap.slot_idx].in_use && g_nfs_mounts[snap.slot_idx].generation == snap.generation)
            {
                g_nfs_mounts[snap.slot_idx].client.next_xid = snap.client.next_xid;
                g_nfs_mounts[snap.slot_idx].client.last_reply_stat = snap.client.last_reply_stat;
                g_nfs_mounts[snap.slot_idx].client.last_accept_stat = snap.client.last_accept_stat;
                g_nfs_mounts[snap.slot_idx].client.last_reject_stat = snap.client.last_reject_stat;
                g_nfs_mounts[snap.slot_idx].client.last_auth_stat = snap.client.last_auth_stat;
                g_nfs_mounts[snap.slot_idx].client.last_mount_stat = snap.client.last_mount_stat;
                g_nfs_mounts[snap.slot_idx].client.last_nfs_stat = snap.client.last_nfs_stat;
            }
            g_nfs_mount_busy[snap.slot_idx] = false;
        }
        duetos::net::NetfsSleepLockRelease(g_nfs_mount_io_locks[snap.slot_idx]);
    }

    MountSnapshotGuard(const MountSnapshotGuard&) = delete;
    MountSnapshotGuard& operator=(const MountSnapshotGuard&) = delete;

    MountSnapshot snap = {};

  private:
    bool m_active = false;
};

/// Parse next non-empty path component, rejecting `..` and overlong names.
/// Advances `*cursor` past the component. Returns:
///   1 = extracted component into `comp`,
///   0 = reached end of path cleanly,
///  -1 = malformed path (`..`, component >= 256, backslash, etc.).
i32 NextPathComponent(const char** cursor, char comp[kNfsMaxNameBytes])
{
    if (cursor == nullptr || *cursor == nullptr || comp == nullptr)
    {
        return -1;
    }
    const char* p = *cursor;
    while (true)
    {
        while (*p == '/')
        {
            ++p;
        }
        if (*p == '\0')
        {
            *cursor = p;
            return 0;
        }
        usize len = 0u;
        while (p[len] != '\0' && p[len] != '/')
        {
            if (p[len] == '\\' || len + 1u >= kNfsMaxNameBytes)
            {
                return -1;
            }
            comp[len] = p[len];
            ++len;
        }
        comp[len] = '\0';
        p += len;
        if (len == 1u && comp[0] == '.')
        {
            continue; // Skip "."
        }
        if (len == 2u && comp[0] == '.' && comp[1] == '.')
        {
            return -1; // Fail-closed on ".." traversal
        }
        *cursor = p;
        return 1;
    }
}

bool ValidatePathString(const char* subpath)
{
    if (subpath == nullptr)
    {
        return false;
    }
    usize n = 0u;
    while (subpath[n] != '\0')
    {
        if (n + 1u >= kNfsMaxPathBytes || subpath[n] == '\\')
        {
            return false;
        }
        ++n;
    }
    return true;
}

bool ResolvePathFh(NfsClient* client, const char* subpath, NfsFileHandle* out_fh, bool* out_is_root,
                   char out_leaf[kNfsMaxNameBytes], bool* out_known_dir = nullptr)
{
    if (client == nullptr || !client->mounted || out_fh == nullptr || !ValidatePathString(subpath))
    {
        return false;
    }

    NfsFileHandle cur = client->root_fh;
    const char* p = subpath;
    char comp[kNfsMaxNameBytes] = {};
    u32 depth = 0u;
    bool is_root = true;
    bool known_dir = true;
    if (out_leaf != nullptr)
    {
        out_leaf[0] = '\0';
    }

    while (true)
    {
        const i32 rc = NextPathComponent(&p, comp);
        if (rc < 0)
        {
            return false;
        }
        if (rc == 0)
        {
            break;
        }
        if (depth >= kNfsMaxPathDepth)
        {
            return false;
        }
        ++depth;
        is_root = false;

        NfsLookupResult lres{};
        if (!NfsLookup(client, cur, comp, &lres))
        {
            return false;
        }
        cur = lres.object_fh;
        known_dir = lres.has_obj_attrs && (lres.obj_attrs.type == NfsFileType::Directory);
        if (out_leaf != nullptr)
        {
            CopyStrCapped(out_leaf, kNfsMaxNameBytes, comp);
        }
    }

    *out_fh = cur;
    if (out_is_root != nullptr)
    {
        *out_is_root = is_root;
    }
    if (out_known_dir != nullptr)
    {
        *out_known_dir = known_dir;
    }
    return true;
}

bool ResolveParentAndLeaf(NfsClient* client, const char* subpath, NfsFileHandle* out_parent_fh,
                          char out_leaf[kNfsMaxNameBytes])
{
    if (client == nullptr || !client->mounted || out_parent_fh == nullptr || out_leaf == nullptr ||
        !ValidatePathString(subpath))
    {
        return false;
    }

    NfsFileHandle cur = client->root_fh;
    const char* p = subpath;
    char prev_comp[kNfsMaxNameBytes] = {};
    char next_comp[kNfsMaxNameBytes] = {};
    bool have_prev = false;
    u32 depth = 0u;

    while (true)
    {
        const i32 rc = NextPathComponent(&p, next_comp);
        if (rc < 0)
        {
            return false;
        }
        if (rc == 0)
        {
            break;
        }
        if (depth >= kNfsMaxPathDepth)
        {
            return false;
        }
        if (have_prev)
        {
            NfsLookupResult lres{};
            if (!NfsLookup(client, cur, prev_comp, &lres))
            {
                return false;
            }
            if (lres.has_obj_attrs && lres.obj_attrs.type != NfsFileType::Directory)
            {
                return false;
            }
            cur = lres.object_fh;
        }
        CopyStrCapped(prev_comp, kNfsMaxNameBytes, next_comp);
        have_prev = true;
        ++depth;
    }

    if (!have_prev || prev_comp[0] == '\0')
    {
        return false; // Root path has no leaf component
    }

    *out_parent_fh = cur;
    CopyStrCapped(out_leaf, kNfsMaxNameBytes, prev_comp);
    return true;
}

// ---------------------------------------------------------------------------
// Synthetic Loopback NFSv3 / MOUNT v3 Server Internals
// ---------------------------------------------------------------------------

void LoopbackMakeFh(const NfsLoopbackServer* srv, u32 idx, NfsFileHandle* out)
{
    *out = NfsFileHandle{};
    out->len = kLoopbackFhBytes;
    StoreBe32(out->data, kLoopbackFhMagic);
    StoreBe32(out->data + 4u, idx);
    StoreBe32(out->data + 8u, srv->entries[idx].generation);
    StoreBe32(out->data + 12u, static_cast<u32>(srv->entries[idx].fileid & 0xFFFFFFFFu));
}

i32 LoopbackResolveFh(const NfsLoopbackServer* srv, const NfsFileHandle& fh)
{
    if (srv == nullptr || fh.len != kLoopbackFhBytes)
    {
        return -1;
    }
    if (LoadBe32(fh.data) != kLoopbackFhMagic)
    {
        return -1;
    }
    const u32 idx = LoadBe32(fh.data + 4u);
    const u32 gen = LoadBe32(fh.data + 8u);
    const u32 fid = LoadBe32(fh.data + 12u);
    if (idx >= kNfsLoopbackMaxEntries || !srv->entries[idx].in_use)
    {
        return -1;
    }
    if (srv->entries[idx].generation != gen || static_cast<u32>(srv->entries[idx].fileid & 0xFFFFFFFFu) != fid)
    {
        return -1;
    }
    return static_cast<i32>(idx);
}

void LoopbackBuildFattr(const NfsLoopbackEntry& e, NfsFattr3* out)
{
    *out = NfsFattr3{};
    out->type = e.is_dir ? NfsFileType::Directory : NfsFileType::Regular;
    out->mode = e.mode;
    out->nlink = e.is_dir ? 2u : 1u;
    out->uid = e.uid;
    out->gid = e.gid;
    out->size = e.is_dir ? 4096u : static_cast<u64>(e.size);
    out->used = out->size;
    out->rdev_major = 0u;
    out->rdev_minor = 0u;
    out->fsid = 0x2001u;
    out->fileid = e.fileid;
    out->atime = NfsTime3{e.mtime_sec, 0u};
    out->mtime = NfsTime3{e.mtime_sec, 0u};
    out->ctime = NfsTime3{e.mtime_sec, 0u};
}

i32 LoopbackFindChild(const NfsLoopbackServer* srv, i32 parent_idx, const char* name)
{
    if (srv == nullptr || name == nullptr)
    {
        return -1;
    }
    for (u32 i = 1u; i < kNfsLoopbackMaxEntries; ++i)
    {
        if (srv->entries[i].in_use && srv->entries[i].parent_idx == parent_idx && StrEq(srv->entries[i].name, name))
        {
            return static_cast<i32>(i);
        }
    }
    return -1;
}

i32 LoopbackAllocEntry(NfsLoopbackServer* srv, i32 parent_idx, const char* name, bool is_dir, u32 mode)
{
    if (srv == nullptr || name == nullptr || name[0] == '\0')
    {
        return -1;
    }
    for (u32 i = 1u; i < kNfsLoopbackMaxEntries; ++i)
    {
        if (!srv->entries[i].in_use)
        {
            const u32 next_gen = srv->entries[i].generation + 1u;
            srv->entries[i] = NfsLoopbackEntry{};
            srv->entries[i].in_use = true;
            srv->entries[i].is_dir = is_dir;
            srv->entries[i].parent_idx = parent_idx;
            srv->entries[i].generation = next_gen;
            srv->entries[i].fileid = srv->next_fileid++;
            srv->entries[i].mode = mode;
            srv->entries[i].uid = 1000u;
            srv->entries[i].gid = 1000u;
            srv->entries[i].mtime_sec = 1700000000u;
            CopyStrCapped(srv->entries[i].name, sizeof(srv->entries[i].name), name);
            return static_cast<i32>(i);
        }
    }
    return -1;
}

bool LoopbackQueueReply(NfsLoopbackServer* srv, const u8* payload, usize len)
{
    if (srv == nullptr || payload == nullptr || len == 0u)
    {
        return false;
    }
    if (!srv->use_record_marking)
    {
        if (len > kNfsLoopbackBufBytes - srv->tx_len)
        {
            return false;
        }
        CopyBytes(srv->tx_buf + srv->tx_len, payload, len);
        srv->tx_len += len;
        return true;
    }

    if (srv->force_multi_fragment_reply && len > 24u)
    {
        // Split into 3 fragments: 12 B, 12 B, remainder.
        const usize splits[3] = {12u, 12u, len - 24u};
        const usize needed = len + 3u * kRpcRecordMarkBytes;
        if (needed > kNfsLoopbackBufBytes - srv->tx_len)
        {
            return false;
        }
        usize src_off = 0u;
        for (u32 i = 0u; i < 3u; ++i)
        {
            const bool last = (i == 2u);
            u8 rm[kRpcRecordMarkBytes] = {};
            if (!RpcEncodeRecordMark(static_cast<u32>(splits[i]), last, rm))
            {
                return false;
            }
            CopyBytes(srv->tx_buf + srv->tx_len, rm, kRpcRecordMarkBytes);
            srv->tx_len += kRpcRecordMarkBytes;
            CopyBytes(srv->tx_buf + srv->tx_len, payload + src_off, splits[i]);
            srv->tx_len += splits[i];
            src_off += splits[i];
        }
        return true;
    }

    if (len + kRpcRecordMarkBytes > kNfsLoopbackBufBytes - srv->tx_len)
    {
        return false;
    }
    u8 rm[kRpcRecordMarkBytes] = {};
    if (!RpcEncodeRecordMark(static_cast<u32>(len), true, rm))
    {
        return false;
    }
    CopyBytes(srv->tx_buf + srv->tx_len, rm, kRpcRecordMarkBytes);
    srv->tx_len += kRpcRecordMarkBytes;
    CopyBytes(srv->tx_buf + srv->tx_len, payload, len);
    srv->tx_len += len;
    return true;
}

bool EncodeAcceptedReplyPrefix(XdrWriter* w, u32 xid, u32 accept_stat)
{
    return XdrEncodeU32(w, xid) && XdrEncodeU32(w, kRpcMsgReply) && XdrEncodeU32(w, kRpcReplyAccepted) &&
           RpcEncodeOpaqueAuth(w, kAuthFlavorNone, nullptr, 0u) && XdrEncodeU32(w, accept_stat);
}

bool EncodeDeniedReply(XdrWriter* w, u32 xid, u32 reject_stat, u32 detail_a, u32 detail_b, bool two_details)
{
    if (!XdrEncodeU32(w, xid) || !XdrEncodeU32(w, kRpcMsgReply) || !XdrEncodeU32(w, kRpcReplyDenied) ||
        !XdrEncodeU32(w, reject_stat) || !XdrEncodeU32(w, detail_a))
    {
        return false;
    }
    return two_details ? XdrEncodeU32(w, detail_b) : true;
}

void LoopbackHandleMountProc(NfsLoopbackServer* srv, u32 xid, u32 proc, XdrReader* req, XdrWriter* rep)
{
    if (proc == kMountProcNull)
    {
        if (EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptSuccess))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    if (proc == kMountProcMnt)
    {
        char dirpath[kNfsMaxPathBytes] = {};
        if (!XdrDecodeString(req, dirpath, sizeof(dirpath), kNfsWireMaxPathBytes))
        {
            if (EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptGarbageArgs))
            {
                (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
            }
            return;
        }
        if (!EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptSuccess))
        {
            return;
        }
        if (!StrEq(dirpath, srv->export_path))
        {
            if (XdrEncodeU32(rep, kMnt3ErrNoEnt))
            {
                (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
            }
            return;
        }
        NfsFileHandle root_fh{};
        LoopbackMakeFh(srv, 0u, &root_fh);
        ++srv->active_mounts;
        bool ok = XdrEncodeU32(rep, kMnt3Ok) && NfsEncodeFileHandle(rep, root_fh);
        if (srv->require_auth_sys)
        {
            ok = ok && XdrEncodeU32(rep, 1u) && XdrEncodeU32(rep, kAuthFlavorSys);
        }
        else
        {
            ok = ok && XdrEncodeU32(rep, 2u) && XdrEncodeU32(rep, kAuthFlavorSys) && XdrEncodeU32(rep, kAuthFlavorNone);
        }
        if (ok)
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    if (proc == kMountProcUmnt)
    {
        char dirpath[kNfsMaxPathBytes] = {};
        if (!XdrDecodeString(req, dirpath, sizeof(dirpath), kNfsWireMaxPathBytes))
        {
            if (EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptGarbageArgs))
            {
                (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
            }
            return;
        }
        if (StrEq(dirpath, srv->export_path) && srv->active_mounts > 0u)
        {
            --srv->active_mounts;
        }
        if (EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptSuccess))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    if (EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptProcUnavail))
    {
        (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
    }
}

NFS_NOINLINE void LoopbackHandleNfsReadDirPlus(NfsLoopbackServer* srv, u32 xid, XdrReader* req, XdrWriter* rep)
{
    NfsFileHandle dir_fh{};
    u64 cookie = 0u;
    u8 cookieverf[kNfsCookieVerfBytes] = {};
    u32 dircount = 0u;
    u32 maxcount = 0u;
    if (!NfsDecodeFileHandle(req, &dir_fh) || !XdrDecodeU64(req, &cookie) ||
        !XdrDecodeFixedOpaque(req, cookieverf, sizeof(cookieverf)) || !XdrDecodeU32(req, &dircount) ||
        !XdrDecodeU32(req, &maxcount))
    {
        if (EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptGarbageArgs))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }

    if (!EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptSuccess))
    {
        return;
    }
    const usize body_start = rep->pos;
    const i32 dir_idx = LoopbackResolveFh(srv, dir_fh);
    if (dir_idx < 0)
    {
        if (XdrEncodeU32(rep, kNfs3ErrStale) && EncodePostOpAttr(rep, false, nullptr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    const u32 dir_u = static_cast<u32>(dir_idx);
    if (!srv->entries[dir_u].is_dir)
    {
        NfsFattr3 da{};
        LoopbackBuildFattr(srv->entries[dir_u], &da);
        if (XdrEncodeU32(rep, kNfs3ErrNotDir) && EncodePostOpAttr(rep, true, &da))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    NfsFattr3 dir_attr{};
    LoopbackBuildFattr(srv->entries[dir_u], &dir_attr);
    if (cookie != 0u && !BytesEq(cookieverf, srv->dir_verf, sizeof(cookieverf)))
    {
        if (XdrEncodeU32(rep, kNfs3ErrBadCookie) && EncodePostOpAttr(rep, true, &dir_attr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }

    const usize limit_bytes = (maxcount > 0u && static_cast<usize>(maxcount) < (rep->cap - body_start))
                                  ? static_cast<usize>(maxcount)
                                  : (rep->cap - body_start);

    if (!XdrEncodeU32(rep, kNfs3Ok) || !EncodePostOpAttr(rep, true, &dir_attr) ||
        !XdrEncodeFixedOpaque(rep, srv->dir_verf, sizeof(srv->dir_verf)))
    {
        return;
    }

    // Iterate synthetic "." (cookie=1), ".." (cookie=2), and children (cookie=3+i).
    bool eof = true;
    u32 emitted = 0u;
    const u32 total_slots = 2u + kNfsLoopbackMaxEntries;
    for (u32 step = 0u; step < total_slots; ++step)
    {
        const u64 ent_cookie = static_cast<u64>(step) + 1u;
        if (ent_cookie <= cookie)
        {
            continue;
        }
        const char* ent_name = nullptr;
        u32 target_idx = 0u;
        if (step == 0u)
        {
            ent_name = ".";
            target_idx = dir_u;
        }
        else if (step == 1u)
        {
            ent_name = "..";
            target_idx = (srv->entries[dir_u].parent_idx >= 0) ? static_cast<u32>(srv->entries[dir_u].parent_idx) : 0u;
        }
        else
        {
            const u32 slot = step - 2u;
            if (slot == 0u || !srv->entries[slot].in_use || srv->entries[slot].parent_idx != dir_idx)
            {
                continue;
            }
            ent_name = srv->entries[slot].name;
            target_idx = slot;
        }

        const usize saved_pos = rep->pos;
        NfsFattr3 ent_attr{};
        LoopbackBuildFattr(srv->entries[target_idx], &ent_attr);
        NfsFileHandle ent_fh{};
        LoopbackMakeFh(srv, target_idx, &ent_fh);

        const bool wrote = XdrEncodeBool(rep, true) && XdrEncodeU64(rep, srv->entries[target_idx].fileid) &&
                           XdrEncodeString(rep, ent_name, kNfsMaxNameBytes - 1u) && XdrEncodeU64(rep, ent_cookie) &&
                           EncodePostOpAttr(rep, true, &ent_attr) && EncodePostOpFh3(rep, true, &ent_fh);

        // Must leave room for terminating false + eof bool (8 bytes) within limit_bytes.
        if (!wrote || (rep->pos - body_start) + 8u > limit_bytes)
        {
            rep->pos = saved_pos;
            if (emitted == 0u)
            {
                rep->pos = body_start;
                if (XdrEncodeU32(rep, kNfs3ErrTooSmall) && EncodePostOpAttr(rep, true, &dir_attr))
                {
                    (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
                }
                return;
            }
            eof = false;
            break;
        }
        ++emitted;
    }

    if (XdrEncodeBool(rep, false) && XdrEncodeBool(rep, eof))
    {
        (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
    }
}

NFS_NOINLINE void LoopbackHandleNfsGetAttr(NfsLoopbackServer* srv, u32 xid, XdrReader* req, XdrWriter* rep)
{
    NfsFileHandle fh{};
    if (!NfsDecodeFileHandle(req, &fh))
    {
        if (EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptGarbageArgs))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    if (!EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptSuccess))
    {
        return;
    }
    const i32 idx = LoopbackResolveFh(srv, fh);
    if (idx < 0)
    {
        if (XdrEncodeU32(rep, kNfs3ErrStale))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    NfsFattr3 attr{};
    LoopbackBuildFattr(srv->entries[static_cast<u32>(idx)], &attr);
    if (XdrEncodeU32(rep, kNfs3Ok) && NfsEncodeFattr3(rep, attr))
    {
        (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
    }
}

NFS_NOINLINE void LoopbackHandleNfsLookup(NfsLoopbackServer* srv, u32 xid, XdrReader* req, XdrWriter* rep)
{
    NfsFileHandle dir_fh{};
    char name[kNfsMaxNameBytes] = {};
    if (!NfsDecodeFileHandle(req, &dir_fh) || !XdrDecodeString(req, name, sizeof(name), kNfsMaxNameBytes - 1u))
    {
        if (EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptGarbageArgs))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    if (!EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptSuccess))
    {
        return;
    }
    const i32 dir_idx = LoopbackResolveFh(srv, dir_fh);
    if (dir_idx < 0)
    {
        if (XdrEncodeU32(rep, kNfs3ErrStale) && EncodePostOpAttr(rep, false, nullptr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    const u32 dir_u = static_cast<u32>(dir_idx);
    NfsFattr3 dir_attr{};
    LoopbackBuildFattr(srv->entries[dir_u], &dir_attr);
    if (!srv->entries[dir_u].is_dir)
    {
        if (XdrEncodeU32(rep, kNfs3ErrNotDir) && EncodePostOpAttr(rep, true, &dir_attr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    const i32 child_idx = LoopbackFindChild(srv, dir_idx, name);
    if (child_idx < 0)
    {
        if (XdrEncodeU32(rep, kNfs3ErrNoEnt) && EncodePostOpAttr(rep, true, &dir_attr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    const u32 child_u = static_cast<u32>(child_idx);
    NfsFileHandle child_fh{};
    LoopbackMakeFh(srv, child_u, &child_fh);
    NfsFattr3 child_attr{};
    LoopbackBuildFattr(srv->entries[child_u], &child_attr);
    if (XdrEncodeU32(rep, kNfs3Ok) && NfsEncodeFileHandle(rep, child_fh) && EncodePostOpAttr(rep, true, &child_attr) &&
        EncodePostOpAttr(rep, true, &dir_attr))
    {
        (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
    }
}

NFS_NOINLINE void LoopbackHandleNfsRead(NfsLoopbackServer* srv, u32 xid, XdrReader* req, XdrWriter* rep)
{
    NfsFileHandle fh{};
    u64 offset = 0u;
    u32 count = 0u;
    if (!NfsDecodeFileHandle(req, &fh) || !XdrDecodeU64(req, &offset) || !XdrDecodeU32(req, &count))
    {
        if (EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptGarbageArgs))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    if (!EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptSuccess))
    {
        return;
    }
    const i32 idx = LoopbackResolveFh(srv, fh);
    if (idx < 0)
    {
        if (XdrEncodeU32(rep, kNfs3ErrStale) && EncodePostOpAttr(rep, false, nullptr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    const u32 idx_u = static_cast<u32>(idx);
    NfsFattr3 attr{};
    LoopbackBuildFattr(srv->entries[idx_u], &attr);
    if (srv->entries[idx_u].is_dir)
    {
        if (XdrEncodeU32(rep, kNfs3ErrIsDir) && EncodePostOpAttr(rep, true, &attr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    u32 to_read = 0u;
    bool eof = true;
    const u64 fsize = static_cast<u64>(srv->entries[idx_u].size);
    if (offset < fsize)
    {
        const u64 avail = fsize - offset;
        to_read = (static_cast<u64>(count) < avail) ? count : static_cast<u32>(avail);
        eof = (offset + static_cast<u64>(to_read) >= fsize);
    }
    const u8* src = (to_read > 0u) ? (srv->entries[idx_u].data + static_cast<usize>(offset)) : nullptr;
    if (XdrEncodeU32(rep, kNfs3Ok) && EncodePostOpAttr(rep, true, &attr) && XdrEncodeU32(rep, to_read) &&
        XdrEncodeBool(rep, eof) && XdrEncodeOpaque(rep, src, to_read, kRpcMaxRecordBytes))
    {
        (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
    }
}

NFS_NOINLINE void LoopbackHandleNfsWrite(NfsLoopbackServer* srv, u32 xid, XdrReader* req, XdrWriter* rep)
{
    NfsFileHandle fh{};
    u64 offset = 0u;
    u32 count = 0u;
    u32 stable = 0u;
    const u8* data = nullptr;
    u32 data_len = 0u;
    if (!NfsDecodeFileHandle(req, &fh) || !XdrDecodeU64(req, &offset) || !XdrDecodeU32(req, &count) ||
        !XdrDecodeU32(req, &stable) || stable > 2u || !XdrDecodeOpaqueView(req, kRpcMaxRecordBytes, &data, &data_len) ||
        data_len != count)
    {
        if (EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptGarbageArgs))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    if (!EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptSuccess))
    {
        return;
    }
    const i32 idx = LoopbackResolveFh(srv, fh);
    if (idx < 0)
    {
        if (XdrEncodeU32(rep, kNfs3ErrStale) && EncodeWccData(rep, false, nullptr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    const u32 idx_u = static_cast<u32>(idx);
    NfsFattr3 attr{};
    LoopbackBuildFattr(srv->entries[idx_u], &attr);
    if (srv->entries[idx_u].is_dir)
    {
        if (XdrEncodeU32(rep, kNfs3ErrIsDir) && EncodeWccData(rep, true, &attr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    if (offset > kNfsLoopbackMaxFileBytes || count > kNfsLoopbackMaxFileBytes - static_cast<u32>(offset))
    {
        if (XdrEncodeU32(rep, kNfs3ErrFBig) && EncodeWccData(rep, true, &attr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    const u32 off32 = static_cast<u32>(offset);
    if (off32 > srv->entries[idx_u].size)
    {
        ZeroBytes(srv->entries[idx_u].data + srv->entries[idx_u].size, off32 - srv->entries[idx_u].size);
    }
    if (count > 0u)
    {
        CopyBytes(srv->entries[idx_u].data + off32, data, count);
    }
    if (off32 + count > srv->entries[idx_u].size)
    {
        srv->entries[idx_u].size = off32 + count;
    }
    ++srv->entries[idx_u].mtime_sec;
    LoopbackBuildFattr(srv->entries[idx_u], &attr);

    if (XdrEncodeU32(rep, kNfs3Ok) && EncodeWccData(rep, true, &attr) && XdrEncodeU32(rep, count) &&
        XdrEncodeU32(rep, static_cast<u32>(NfsStableHow::FileSync)) &&
        XdrEncodeFixedOpaque(rep, srv->write_verf, sizeof(srv->write_verf)))
    {
        (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
    }
}

NFS_NOINLINE void LoopbackHandleNfsCreate(NfsLoopbackServer* srv, u32 xid, XdrReader* req, XdrWriter* rep)
{
    NfsFileHandle dir_fh{};
    char name[kNfsMaxNameBytes] = {};
    u32 cmode = 0u;
    NfsSattr3 sattr{};
    u8 cverf[kNfsCreateVerfBytes] = {};
    bool parse_ok = NfsDecodeFileHandle(req, &dir_fh) &&
                    XdrDecodeString(req, name, sizeof(name), kNfsMaxNameBytes - 1u) && XdrDecodeU32(req, &cmode) &&
                    cmode <= 2u;
    if (parse_ok)
    {
        if (cmode == static_cast<u32>(NfsCreateMode::Exclusive))
        {
            parse_ok = XdrDecodeFixedOpaque(req, cverf, sizeof(cverf));
        }
        else
        {
            parse_ok = NfsDecodeSattr3(req, &sattr);
        }
    }
    if (!parse_ok || !IsValidWireComponentName(name, LocalStrLen(name), false))
    {
        if (EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptGarbageArgs))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    if (!EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptSuccess))
    {
        return;
    }
    const i32 dir_idx = LoopbackResolveFh(srv, dir_fh);
    if (dir_idx < 0)
    {
        if (XdrEncodeU32(rep, kNfs3ErrStale) && EncodeWccData(rep, false, nullptr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    const u32 dir_u = static_cast<u32>(dir_idx);
    NfsFattr3 dir_attr{};
    LoopbackBuildFattr(srv->entries[dir_u], &dir_attr);
    if (!srv->entries[dir_u].is_dir)
    {
        if (XdrEncodeU32(rep, kNfs3ErrNotDir) && EncodeWccData(rep, true, &dir_attr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }

    i32 slot = LoopbackFindChild(srv, dir_idx, name);
    if (slot >= 0)
    {
        const u32 slot_u = static_cast<u32>(slot);
        if (cmode == static_cast<u32>(NfsCreateMode::Guarded) || cmode == static_cast<u32>(NfsCreateMode::Exclusive))
        {
            if (XdrEncodeU32(rep, kNfs3ErrExist) && EncodeWccData(rep, true, &dir_attr))
            {
                (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
            }
            return;
        }
        if (srv->entries[slot_u].is_dir)
        {
            if (XdrEncodeU32(rep, kNfs3ErrIsDir) && EncodeWccData(rep, true, &dir_attr))
            {
                (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
            }
            return;
        }
        if (sattr.set_size && sattr.size == 0u)
        {
            srv->entries[slot_u].size = 0u;
        }
    }
    else
    {
        const u32 fmode = sattr.set_mode ? sattr.mode : 0644u;
        slot = LoopbackAllocEntry(srv, dir_idx, name, false, fmode);
        if (slot < 0)
        {
            if (XdrEncodeU32(rep, kNfs3ErrNoSpc) && EncodeWccData(rep, true, &dir_attr))
            {
                (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
            }
            return;
        }
        const u32 slot_u = static_cast<u32>(slot);
        if (sattr.set_uid)
        {
            srv->entries[slot_u].uid = sattr.uid;
        }
        if (sattr.set_gid)
        {
            srv->entries[slot_u].gid = sattr.gid;
        }
    }

    const u32 slot_u = static_cast<u32>(slot);
    NfsFileHandle child_fh{};
    LoopbackMakeFh(srv, slot_u, &child_fh);
    NfsFattr3 child_attr{};
    LoopbackBuildFattr(srv->entries[slot_u], &child_attr);
    ++srv->entries[dir_u].mtime_sec;
    LoopbackBuildFattr(srv->entries[dir_u], &dir_attr);

    if (XdrEncodeU32(rep, kNfs3Ok) && EncodePostOpFh3(rep, true, &child_fh) &&
        EncodePostOpAttr(rep, true, &child_attr) && EncodeWccData(rep, true, &dir_attr))
    {
        (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
    }
}

NFS_NOINLINE void LoopbackHandleNfsRemove(NfsLoopbackServer* srv, u32 xid, XdrReader* req, XdrWriter* rep)
{
    NfsFileHandle dir_fh{};
    char name[kNfsMaxNameBytes] = {};
    if (!NfsDecodeFileHandle(req, &dir_fh) || !XdrDecodeString(req, name, sizeof(name), kNfsMaxNameBytes - 1u) ||
        !IsValidWireComponentName(name, LocalStrLen(name), false))
    {
        if (EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptGarbageArgs))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    if (!EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptSuccess))
    {
        return;
    }
    const i32 dir_idx = LoopbackResolveFh(srv, dir_fh);
    if (dir_idx < 0)
    {
        if (XdrEncodeU32(rep, kNfs3ErrStale) && EncodeWccData(rep, false, nullptr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    const u32 dir_u = static_cast<u32>(dir_idx);
    NfsFattr3 dir_attr{};
    LoopbackBuildFattr(srv->entries[dir_u], &dir_attr);
    if (!srv->entries[dir_u].is_dir)
    {
        if (XdrEncodeU32(rep, kNfs3ErrNotDir) && EncodeWccData(rep, true, &dir_attr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    const i32 child_idx = LoopbackFindChild(srv, dir_idx, name);
    if (child_idx < 0)
    {
        if (XdrEncodeU32(rep, kNfs3ErrNoEnt) && EncodeWccData(rep, true, &dir_attr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    const u32 child_u = static_cast<u32>(child_idx);
    if (srv->entries[child_u].is_dir)
    {
        if (XdrEncodeU32(rep, kNfs3ErrIsDir) && EncodeWccData(rep, true, &dir_attr))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    srv->entries[child_u].in_use = false;
    ++srv->entries[child_u].generation;
    ++srv->entries[dir_u].mtime_sec;
    LoopbackBuildFattr(srv->entries[dir_u], &dir_attr);
    if (XdrEncodeU32(rep, kNfs3Ok) && EncodeWccData(rep, true, &dir_attr))
    {
        (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
    }
}

void LoopbackHandleNfsProc(NfsLoopbackServer* srv, u32 xid, u32 proc, XdrReader* req, XdrWriter* rep)
{
    if (proc == kNfsProcNull)
    {
        if (EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptSuccess))
        {
            (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
        }
        return;
    }
    if (proc == kNfsProcGetAttr)
    {
        LoopbackHandleNfsGetAttr(srv, xid, req, rep);
        return;
    }
    if (proc == kNfsProcLookup)
    {
        LoopbackHandleNfsLookup(srv, xid, req, rep);
        return;
    }
    if (proc == kNfsProcRead)
    {
        LoopbackHandleNfsRead(srv, xid, req, rep);
        return;
    }
    if (proc == kNfsProcWrite)
    {
        LoopbackHandleNfsWrite(srv, xid, req, rep);
        return;
    }
    if (proc == kNfsProcCreate)
    {
        LoopbackHandleNfsCreate(srv, xid, req, rep);
        return;
    }
    if (proc == kNfsProcRemove)
    {
        LoopbackHandleNfsRemove(srv, xid, req, rep);
        return;
    }
    if (proc == kNfsProcReadDirPlus)
    {
        LoopbackHandleNfsReadDirPlus(srv, xid, req, rep);
        return;
    }

    if (EncodeAcceptedReplyPrefix(rep, xid, kRpcAcceptProcUnavail))
    {
        (void)LoopbackQueueReply(srv, rep->buf, rep->pos);
    }
}

void LoopbackHandleRpcMessage(NfsLoopbackServer* srv, const u8* msg, usize msg_len)
{
    XdrReader req{};
    XdrReaderInit(&req, msg, msg_len);

    u32 xid = 0u;
    u32 mtype = 0u;
    u32 rpcvers = 0u;
    u32 prog = 0u;
    u32 vers = 0u;
    u32 proc = 0u;
    RpcOpaqueAuthView cred{};
    RpcOpaqueAuthView verf{};
    if (!XdrDecodeU32(&req, &xid) || !XdrDecodeU32(&req, &mtype) || mtype != kRpcMsgCall ||
        !XdrDecodeU32(&req, &rpcvers))
    {
        return;
    }

    XdrWriter rep{};
    XdrWriterInit(&rep, srv->reply_scratch, sizeof(srv->reply_scratch));

    if (rpcvers != kRpcVersion2)
    {
        if (EncodeDeniedReply(&rep, xid, kRpcRejectRpcMismatch, kRpcVersion2, kRpcVersion2, true))
        {
            (void)LoopbackQueueReply(srv, rep.buf, rep.pos);
        }
        return;
    }

    if (!XdrDecodeU32(&req, &prog) || !XdrDecodeU32(&req, &vers) || !XdrDecodeU32(&req, &proc) ||
        !RpcDecodeOpaqueAuth(&req, &cred) || !RpcDecodeOpaqueAuth(&req, &verf))
    {
        if (EncodeAcceptedReplyPrefix(&rep, xid, kRpcAcceptGarbageArgs))
        {
            (void)LoopbackQueueReply(srv, rep.buf, rep.pos);
        }
        return;
    }

    if (srv->require_auth_sys)
    {
        if (cred.flavor != kAuthFlavorSys)
        {
            if (EncodeDeniedReply(&rep, xid, kRpcRejectAuthError, kRpcAuthTooWeak, 0u, false))
            {
                (void)LoopbackQueueReply(srv, rep.buf, rep.pos);
            }
            return;
        }
        RpcAuthSys parsed_auth{};
        if (!RpcDecodeAuthSysBody(cred.body, cred.body_len, &parsed_auth))
        {
            if (EncodeDeniedReply(&rep, xid, kRpcRejectAuthError, kRpcAuthBadCred, 0u, false))
            {
                (void)LoopbackQueueReply(srv, rep.buf, rep.pos);
            }
            return;
        }
    }

    if (prog == kMountProgram)
    {
        if (vers != kMountVersion3)
        {
            if (EncodeAcceptedReplyPrefix(&rep, xid, kRpcAcceptProgMismatch) && XdrEncodeU32(&rep, kMountVersion3) &&
                XdrEncodeU32(&rep, kMountVersion3))
            {
                (void)LoopbackQueueReply(srv, rep.buf, rep.pos);
            }
            return;
        }
        LoopbackHandleMountProc(srv, xid, proc, &req, &rep);
        return;
    }

    if (prog == kNfsProgram)
    {
        if (vers != kNfsVersion3)
        {
            if (EncodeAcceptedReplyPrefix(&rep, xid, kRpcAcceptProgMismatch) && XdrEncodeU32(&rep, kNfsVersion3) &&
                XdrEncodeU32(&rep, kNfsVersion3))
            {
                (void)LoopbackQueueReply(srv, rep.buf, rep.pos);
            }
            return;
        }
        LoopbackHandleNfsProc(srv, xid, proc, &req, &rep);
        return;
    }

    if (EncodeAcceptedReplyPrefix(&rep, xid, kRpcAcceptProgUnavail))
    {
        (void)LoopbackQueueReply(srv, rep.buf, rep.pos);
    }
}

i64 LoopbackTransportWrite(void* ctx, const u8* buf, u32 len)
{
    auto* srv = static_cast<NfsLoopbackServer*>(ctx);
    if (srv == nullptr || (len > 0u && buf == nullptr))
    {
        return -1;
    }

    if (!srv->use_record_marking)
    {
        if (len == 0u || len > kNfsLoopbackBufBytes)
        {
            return -1;
        }
        LoopbackHandleRpcMessage(srv, buf, len);
        return static_cast<i64>(len);
    }

    if (static_cast<usize>(len) > kNfsLoopbackBufBytes - srv->rx_len)
    {
        srv->rx_len = 0u;
        srv->req_len = 0u;
        return -1;
    }
    CopyBytes(srv->rx_buf + srv->rx_len, buf, len);
    srv->rx_len += static_cast<usize>(len);

    while (srv->rx_len >= kRpcRecordMarkBytes)
    {
        u32 frag_len = 0u;
        bool last_frag = false;
        if (!RpcDecodeRecordMark(srv->rx_buf, &frag_len, &last_frag) || frag_len > kNfsLoopbackBufBytes)
        {
            srv->rx_len = 0u;
            srv->req_len = 0u;
            return -1;
        }
        const usize frame_len = kRpcRecordMarkBytes + static_cast<usize>(frag_len);
        if (srv->rx_len < frame_len)
        {
            break;
        }
        if (static_cast<usize>(frag_len) > kNfsLoopbackBufBytes - srv->req_len)
        {
            srv->rx_len = 0u;
            srv->req_len = 0u;
            return -1;
        }
        CopyBytes(srv->req_buf + srv->req_len, srv->rx_buf + kRpcRecordMarkBytes, frag_len);
        srv->req_len += static_cast<usize>(frag_len);

        const usize rem = srv->rx_len - frame_len;
        for (usize i = 0u; i < rem; ++i)
        {
            srv->rx_buf[i] = srv->rx_buf[frame_len + i];
        }
        srv->rx_len = rem;

        if (last_frag)
        {
            const usize total_req = srv->req_len;
            srv->req_len = 0u;
            LoopbackHandleRpcMessage(srv, srv->req_buf, total_req);
        }
    }

    return static_cast<i64>(len);
}

i64 LoopbackTransportRead(void* ctx, u8* buf, u32 len)
{
    auto* srv = static_cast<NfsLoopbackServer*>(ctx);
    if (srv == nullptr || buf == nullptr)
    {
        return -1;
    }
    if (srv->tx_pos >= srv->tx_len)
    {
        return 0;
    }
    const usize avail = srv->tx_len - srv->tx_pos;
    const usize take = (static_cast<usize>(len) < avail) ? static_cast<usize>(len) : avail;
    CopyBytes(buf, srv->tx_buf + srv->tx_pos, take);
    srv->tx_pos += take;
    if (srv->tx_pos == srv->tx_len)
    {
        srv->tx_pos = 0u;
        srv->tx_len = 0u;
    }
    return static_cast<i64>(take);
}

i32 LoopbackEnsureParentDir(NfsLoopbackServer* srv, const char* rel_path, char out_leaf[64])
{
    if (srv == nullptr || rel_path == nullptr || out_leaf == nullptr)
    {
        return -1;
    }
    i32 cur = 0; // root
    const char* p = rel_path;
    char prev[64] = {};
    char comp[64] = {};
    bool have_prev = false;

    while (true)
    {
        while (*p == '/')
        {
            ++p;
        }
        if (*p == '\0')
        {
            break;
        }
        usize len = 0u;
        while (p[len] != '\0' && p[len] != '/')
        {
            if (len + 1u >= sizeof(comp))
            {
                return -1;
            }
            comp[len] = p[len];
            ++len;
        }
        comp[len] = '\0';
        p += len;
        if (have_prev)
        {
            const i32 child = LoopbackFindChild(srv, cur, prev);
            if (child < 0 || !srv->entries[static_cast<u32>(child)].is_dir)
            {
                return -1;
            }
            cur = child;
        }
        CopyStrCapped(prev, sizeof(prev), comp);
        have_prev = true;
    }

    if (!have_prev || prev[0] == '\0')
    {
        return -1;
    }
    CopyStrCapped(out_leaf, 64u, prev);
    return cur;
}

void EmitSelftestPass(const char* detail)
{
    arch::SerialWrite("[nfs-selftest] PASS (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
}

void EmitSelftestFail(const char* detail)
{
    arch::SerialWrite("[nfs-selftest] FAIL (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2001u);
}

NFS_NOINLINE bool SelftestCheckXdrAndRpc()
{
    u8 buf[256] = {};
    XdrWriter w{};
    XdrWriterInit(&w, buf, sizeof(buf));
    if (!XdrEncodeU32(&w, 0x12345678u) || !XdrEncodeI32(&w, -42) || !XdrEncodeU64(&w, 0x0102030405060708ULL) ||
        !XdrEncodeBool(&w, true) || !XdrEncodeString(&w, "duet", 32u))
    {
        return false;
    }

    // Also test non-4-aligned string ("abc" -> 1 pad byte)
    const usize pad_str_off = w.pos;
    if (!XdrEncodeString(&w, "abc", 32u))
    {
        return false;
    }

    XdrReader r{};
    XdrReaderInit(&r, buf, w.pos);
    u32 u = 0u;
    i32 iv = 0;
    u64 u6 = 0u;
    bool bv = false;
    char s1[16] = {};
    char s2[16] = {};
    if (!XdrDecodeU32(&r, &u) || u != 0x12345678u || !XdrDecodeI32(&r, &iv) || iv != -42 || !XdrDecodeU64(&r, &u6) ||
        u6 != 0x0102030405060708ULL || !XdrDecodeBool(&r, &bv) || !bv || !XdrDecodeString(&r, s1, sizeof(s1), 32u) ||
        !StrEq(s1, "duet") || !XdrDecodeString(&r, s2, sizeof(s2), 32u) || !StrEq(s2, "abc") ||
        XdrReaderRemaining(&r) != 0u)
    {
        return false;
    }

    // Corrupt padding byte of "abc" and ensure strict rejection
    buf[pad_str_off + 7u] = 0x5Au;
    XdrReaderInit(&r, buf + pad_str_off, 8u);
    if (XdrDecodeString(&r, s2, sizeof(s2), 32u))
    {
        return false;
    }

    // Verify Record Marking & AUTH_SYS round-trip
    u8 rm[kRpcRecordMarkBytes] = {};
    u32 flen = 0u;
    bool flast = false;
    if (!RpcEncodeRecordMark(512u, true, rm) || !RpcDecodeRecordMark(rm, &flen, &flast) || flen != 512u || !flast)
    {
        return false;
    }

    RpcAuthSys auth{};
    auth.stamp = 7u;
    CopyStrCapped(auth.machine_name, sizeof(auth.machine_name), "duetos");
    auth.uid = 1000u;
    auth.gid = 1000u;
    auth.gids[0] = 27u;
    auth.gid_count = 1u;
    u32 auth_len = 0u;
    RpcAuthSys dec_auth{};
    if (!RpcEncodeAuthSysBody(auth, buf, sizeof(buf), &auth_len) || !RpcDecodeAuthSysBody(buf, auth_len, &dec_auth) ||
        dec_auth.uid != 1000u || dec_auth.gid_count != 1u || dec_auth.gids[0] != 27u ||
        !StrEq(dec_auth.machine_name, "duetos"))
    {
        return false;
    }

    return true;
}

NFS_NOINLINE const char* SelftestCheckLoopbackAndRegistry()
{
    const u32 baseline_mounts = NfsMountCount();
    u32 mount_h = kNfsInvalidHandle;

    struct CleanupGuard
    {
        u32* mh;
        ~CleanupGuard()
        {
            if (*mh != kNfsInvalidHandle)
            {
                (void)NfsUnregisterMount(*mh);
                *mh = kNfsInvalidHandle;
            }
            ZeroBytes(reinterpret_cast<u8*>(&g_nfs_selftest_srv), sizeof(g_nfs_selftest_srv));
        }
    };
    CleanupGuard guard{&mount_h};

    NfsLoopbackInit(&g_nfs_selftest_srv, "/export/duet", true);
    g_nfs_selftest_srv.require_auth_sys = true;
    static constexpr u8 kSeed[] = "Hello DuetOS NFSv3!";
    if (!NfsLoopbackAddFile(&g_nfs_selftest_srv, "readme.txt", kSeed, static_cast<u32>(sizeof(kSeed) - 1u)) ||
        !NfsLoopbackAddDir(&g_nfs_selftest_srv, "docs"))
    {
        return "loopback-seed";
    }

    NfsClient client{};
    NfsClientInit(&client, NfsLoopbackTransport(&g_nfs_selftest_srv), true);
    RpcAuthSys auth{};
    auth.stamp = 1u;
    CopyStrCapped(auth.machine_name, sizeof(auth.machine_name), "duetos-host");
    auth.uid = 1000u;
    auth.gid = 1000u;
    if (!NfsClientSetAuthSys(&client, auth))
    {
        return "auth-sys-set";
    }

    NfsMountResult mres{};
    if (!NfsMountExport(&client, "/export/duet", &mres) || mres.status != kMnt3Ok || !client.mounted)
    {
        return "mount-export";
    }
    if (!NfsNull(&client))
    {
        return "nfs-null";
    }

    mount_h = NfsRegisterMount("selftest", "/nfs/selftest", "loopback", "/export/duet", client, false);
    if (mount_h == kNfsInvalidHandle)
    {
        return "register-mount";
    }

    NfsDirEntry st{};
    if (!NfsStatPath(mount_h, "/readme.txt", &st) || st.is_dir || st.size_bytes != (sizeof(kSeed) - 1u))
    {
        return "stat-file";
    }

    u8 rbuf[64] = {};
    const i64 nread = NfsReadFile(mount_h, "/readme.txt", 0u, rbuf, sizeof(rbuf));
    if (nread != static_cast<i64>(sizeof(kSeed) - 1u) || !BytesEq(rbuf, kSeed, sizeof(kSeed) - 1u))
    {
        return "read-file";
    }

    static constexpr u8 kPayload[] = "wave20-nfs3-ok";
    if (!NfsCreateFile(mount_h, "/docs/note.txt", 0644u, NfsCreateMode::Guarded))
    {
        return "create-file";
    }
    const i64 nwr = NfsWriteFile(mount_h, "/docs/note.txt", 0u, kPayload, sizeof(kPayload) - 1u, false);
    const i64 nre = NfsReadFile(mount_h, "/docs/note.txt", 0u, rbuf, sizeof(rbuf));
    if (nwr != static_cast<i64>(sizeof(kPayload) - 1u) || nre != nwr || !BytesEq(rbuf, kPayload, sizeof(kPayload) - 1u))
    {
        return "write-read-roundtrip";
    }

    u32 dir_count = 0u;
    auto count_cb = [](const NfsDirEntry&, void* c) -> bool
    {
        ++(*static_cast<u32*>(c));
        return true;
    };
    const i32 listed = NfsListDirStream(mount_h, "/", count_cb, &dir_count);
    if (listed < 2 || dir_count < 2u)
    {
        return "readdirplus";
    }

    if (!NfsRemoveFile(mount_h, "/docs/note.txt"))
    {
        return "remove-file";
    }
    if (NfsStatPath(mount_h, "/docs/note.txt", &st))
    {
        return "remove-verify";
    }

    const bool unreg_ok = NfsUnregisterMount(mount_h);
    mount_h = kNfsInvalidHandle;
    const bool umnt_ok = NfsUnmountExport(&client, "/export/duet");
    if (!unreg_ok || !umnt_ok || NfsMountCount() != baseline_mounts || g_nfs_selftest_srv.active_mounts != 0u)
    {
        return "teardown-restore";
    }

    return nullptr;
}

} // namespace

// ===========================================================================
// XDR (RFC 4506) Encoder / Decoder
// ===========================================================================

void XdrWriterInit(XdrWriter* w, u8* buf, usize cap)
{
    if (w == nullptr)
    {
        return;
    }
    w->buf = buf;
    w->cap = cap;
    w->pos = 0u;
}

void XdrReaderInit(XdrReader* r, const u8* buf, usize len)
{
    if (r == nullptr)
    {
        return;
    }
    r->buf = buf;
    r->len = len;
    r->pos = 0u;
}

usize XdrReaderRemaining(const XdrReader* r)
{
    if (r == nullptr || r->pos > r->len)
    {
        return 0u;
    }
    return r->len - r->pos;
}

bool XdrEncodeU32(XdrWriter* w, u32 value)
{
    if (w == nullptr || w->buf == nullptr || w->pos > w->cap || w->cap - w->pos < 4u)
    {
        return false;
    }
    StoreBe32(w->buf + w->pos, value);
    w->pos += 4u;
    return true;
}

bool XdrEncodeI32(XdrWriter* w, i32 value)
{
    return XdrEncodeU32(w, static_cast<u32>(value));
}

bool XdrEncodeU64(XdrWriter* w, u64 value)
{
    if (w == nullptr || w->buf == nullptr || w->pos > w->cap || w->cap - w->pos < 8u)
    {
        return false;
    }
    StoreBe64(w->buf + w->pos, value);
    w->pos += 8u;
    return true;
}

bool XdrEncodeI64(XdrWriter* w, i64 value)
{
    return XdrEncodeU64(w, static_cast<u64>(value));
}

bool XdrEncodeBool(XdrWriter* w, bool value)
{
    return XdrEncodeU32(w, value ? 1u : 0u);
}

bool XdrEncodeFixedOpaque(XdrWriter* w, const u8* data, usize len)
{
    if (w == nullptr || w->buf == nullptr || w->pos > w->cap)
    {
        return false;
    }
    if (len > 0u && data == nullptr)
    {
        return false;
    }
    const usize pad = XdrPadBytes(len);
    const usize rem = w->cap - w->pos;
    if (len > rem || pad > rem - len)
    {
        return false;
    }
    if (len > 0u)
    {
        CopyBytes(w->buf + w->pos, data, len);
    }
    if (pad > 0u)
    {
        ZeroBytes(w->buf + w->pos + len, pad);
    }
    w->pos += len + pad;
    return true;
}

bool XdrEncodeOpaque(XdrWriter* w, const u8* data, usize len, u32 max_len)
{
    if (w == nullptr || w->buf == nullptr || w->pos > w->cap)
    {
        return false;
    }
    if (len > static_cast<usize>(max_len) || (len > 0u && data == nullptr))
    {
        return false;
    }
    const usize pad = XdrPadBytes(len);
    const usize rem = w->cap - w->pos;
    if (rem < 4u || len > rem - 4u || pad > (rem - 4u) - len)
    {
        return false;
    }
    StoreBe32(w->buf + w->pos, static_cast<u32>(len));
    w->pos += 4u;
    if (len > 0u)
    {
        CopyBytes(w->buf + w->pos, data, len);
    }
    if (pad > 0u)
    {
        ZeroBytes(w->buf + w->pos + len, pad);
    }
    w->pos += len + pad;
    return true;
}

bool XdrEncodeStringN(XdrWriter* w, const char* str, usize len, u32 max_len)
{
    if (len > 0u && str == nullptr)
    {
        return false;
    }
    for (usize i = 0u; i < len; ++i)
    {
        if (str[i] == '\0')
        {
            return false;
        }
    }
    return XdrEncodeOpaque(w, reinterpret_cast<const u8*>(str), len, max_len);
}

bool XdrEncodeString(XdrWriter* w, const char* str, u32 max_len)
{
    if (str == nullptr)
    {
        return false;
    }
    const usize len = LocalStrLen(str);
    return XdrEncodeStringN(w, str, len, max_len);
}

bool XdrDecodeU32(XdrReader* r, u32* out)
{
    if (r == nullptr || r->buf == nullptr || out == nullptr || r->pos > r->len || r->len - r->pos < 4u)
    {
        return false;
    }
    *out = LoadBe32(r->buf + r->pos);
    r->pos += 4u;
    return true;
}

bool XdrDecodeI32(XdrReader* r, i32* out)
{
    if (out == nullptr)
    {
        return false;
    }
    u32 raw = 0u;
    if (!XdrDecodeU32(r, &raw))
    {
        return false;
    }
    *out = static_cast<i32>(raw);
    return true;
}

bool XdrDecodeU64(XdrReader* r, u64* out)
{
    if (r == nullptr || r->buf == nullptr || out == nullptr || r->pos > r->len || r->len - r->pos < 8u)
    {
        return false;
    }
    *out = LoadBe64(r->buf + r->pos);
    r->pos += 8u;
    return true;
}

bool XdrDecodeI64(XdrReader* r, i64* out)
{
    if (out == nullptr)
    {
        return false;
    }
    u64 raw = 0u;
    if (!XdrDecodeU64(r, &raw))
    {
        return false;
    }
    *out = static_cast<i64>(raw);
    return true;
}

bool XdrDecodeBool(XdrReader* r, bool* out)
{
    if (r == nullptr || out == nullptr)
    {
        return false;
    }
    const usize saved = r->pos;
    u32 v = 0u;
    if (!XdrDecodeU32(r, &v) || v > 1u)
    {
        r->pos = saved;
        return false;
    }
    *out = (v != 0u);
    return true;
}

bool XdrDecodeFixedOpaque(XdrReader* r, u8* out, usize len)
{
    if (r == nullptr || r->buf == nullptr || r->pos > r->len)
    {
        return false;
    }
    if (len > 0u && out == nullptr)
    {
        return false;
    }
    const usize pad = XdrPadBytes(len);
    const usize rem = r->len - r->pos;
    if (len > rem || pad > rem - len)
    {
        return false;
    }
    for (usize i = 0u; i < pad; ++i)
    {
        if (r->buf[r->pos + len + i] != 0u)
        {
            return false;
        }
    }
    if (len > 0u)
    {
        CopyBytes(out, r->buf + r->pos, len);
    }
    r->pos += len + pad;
    return true;
}

bool XdrDecodeOpaqueView(XdrReader* r, u32 max_len, const u8** out_data, u32* out_len)
{
    if (r == nullptr || r->buf == nullptr || r->pos > r->len || out_data == nullptr || out_len == nullptr)
    {
        return false;
    }
    const usize saved = r->pos;
    u32 n = 0u;
    if (!XdrDecodeU32(r, &n) || n > max_len)
    {
        r->pos = saved;
        return false;
    }
    const usize n_sz = static_cast<usize>(n);
    const usize pad = XdrPadBytes(n_sz);
    const usize rem = r->len - r->pos;
    if (n_sz > rem || pad > rem - n_sz)
    {
        r->pos = saved;
        return false;
    }
    for (usize i = 0u; i < pad; ++i)
    {
        if (r->buf[r->pos + n_sz + i] != 0u)
        {
            r->pos = saved;
            return false;
        }
    }
    *out_data = (n > 0u) ? (r->buf + r->pos) : nullptr;
    *out_len = n;
    r->pos += n_sz + pad;
    return true;
}

bool XdrDecodeOpaqueCopy(XdrReader* r, u8* out, u32 out_cap, u32 max_len, u32* out_len)
{
    if (r == nullptr || out_len == nullptr)
    {
        return false;
    }
    const usize saved = r->pos;
    const u8* ptr = nullptr;
    u32 n = 0u;
    if (!XdrDecodeOpaqueView(r, max_len, &ptr, &n))
    {
        return false;
    }
    if (n > out_cap || (n > 0u && out == nullptr))
    {
        r->pos = saved;
        return false;
    }
    if (n > 0u)
    {
        CopyBytes(out, ptr, n);
    }
    *out_len = n;
    return true;
}

bool XdrDecodeString(XdrReader* r, char* out, usize out_cap, u32 max_len, u32* out_len)
{
    if (r == nullptr || out == nullptr || out_cap == 0u)
    {
        return false;
    }
    const usize saved = r->pos;
    const u8* ptr = nullptr;
    u32 n = 0u;
    if (!XdrDecodeOpaqueView(r, max_len, &ptr, &n))
    {
        return false;
    }
    if (static_cast<usize>(n) >= out_cap)
    {
        r->pos = saved;
        return false;
    }
    for (u32 i = 0u; i < n; ++i)
    {
        if (ptr[i] == 0u)
        {
            r->pos = saved;
            return false;
        }
    }
    for (u32 i = 0u; i < n; ++i)
    {
        out[i] = static_cast<char>(ptr[i]);
    }
    out[n] = '\0';
    if (out_len != nullptr)
    {
        *out_len = n;
    }
    return true;
}

// ===========================================================================
// ONC-RPC v2 (RFC 5531) Framing & Auth Codecs
// ===========================================================================

bool RpcEncodeRecordMark(u32 frag_len, bool last_frag, u8 out[kRpcRecordMarkBytes])
{
    if (out == nullptr || frag_len > kRpcMaxRecordBytes)
    {
        return false;
    }
    const u32 word = (last_frag ? kRpcRecordLastFragBit : 0u) | (frag_len & kRpcRecordLenMask);
    StoreBe32(out, word);
    return true;
}

bool RpcDecodeRecordMark(const u8 hdr[kRpcRecordMarkBytes], u32* out_frag_len, bool* out_last_frag)
{
    if (hdr == nullptr || out_frag_len == nullptr || out_last_frag == nullptr)
    {
        return false;
    }
    const u32 word = LoadBe32(hdr);
    const u32 flen = word & kRpcRecordLenMask;
    if (flen > kRpcMaxRecordBytes)
    {
        return false;
    }
    *out_frag_len = flen;
    *out_last_frag = ((word & kRpcRecordLastFragBit) != 0u);
    return true;
}

bool RpcEncodeAuthSysBody(const RpcAuthSys& auth, u8* out, usize out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || auth.gid_count > kRpcMaxAuxGids)
    {
        return false;
    }
    const usize cap = (out_cap > kRpcMaxAuthBodyBytes) ? kRpcMaxAuthBodyBytes : out_cap;
    XdrWriter w{};
    XdrWriterInit(&w, out, cap);
    if (!XdrEncodeU32(&w, auth.stamp) || !XdrEncodeString(&w, auth.machine_name, kRpcMaxMachineNameBytes - 1u) ||
        !XdrEncodeU32(&w, auth.uid) || !XdrEncodeU32(&w, auth.gid) || !XdrEncodeU32(&w, auth.gid_count))
    {
        return false;
    }
    for (u32 i = 0u; i < auth.gid_count; ++i)
    {
        if (!XdrEncodeU32(&w, auth.gids[i]))
        {
            return false;
        }
    }
    *out_len = static_cast<u32>(w.pos);
    return true;
}

bool RpcDecodeAuthSysBody(const u8* body, u32 body_len, RpcAuthSys* out)
{
    if (body == nullptr || out == nullptr || body_len == 0u || body_len > kRpcMaxAuthBodyBytes)
    {
        return false;
    }
    RpcAuthSys tmp{};
    XdrReader r{};
    XdrReaderInit(&r, body, body_len);
    if (!XdrDecodeU32(&r, &tmp.stamp) ||
        !XdrDecodeString(&r, tmp.machine_name, sizeof(tmp.machine_name), kRpcMaxMachineNameBytes - 1u) ||
        !XdrDecodeU32(&r, &tmp.uid) || !XdrDecodeU32(&r, &tmp.gid) || !XdrDecodeU32(&r, &tmp.gid_count) ||
        tmp.gid_count > kRpcMaxAuxGids)
    {
        return false;
    }
    for (u32 i = 0u; i < tmp.gid_count; ++i)
    {
        if (!XdrDecodeU32(&r, &tmp.gids[i]))
        {
            return false;
        }
    }
    if (XdrReaderRemaining(&r) != 0u)
    {
        return false;
    }
    *out = tmp;
    return true;
}

bool RpcEncodeOpaqueAuth(XdrWriter* w, u32 flavor, const u8* body, u32 body_len)
{
    if (w == nullptr || body_len > kRpcMaxAuthBodyBytes)
    {
        return false;
    }
    if (flavor == kAuthFlavorNone && body_len != 0u)
    {
        return false;
    }
    const usize saved = w->pos;
    if (!XdrEncodeU32(w, flavor) || !XdrEncodeOpaque(w, body, body_len, kRpcMaxAuthBodyBytes))
    {
        w->pos = saved;
        return false;
    }
    return true;
}

bool RpcDecodeOpaqueAuth(XdrReader* r, RpcOpaqueAuthView* out)
{
    if (r == nullptr || out == nullptr)
    {
        return false;
    }
    const usize saved = r->pos;
    u32 flavor = 0u;
    const u8* body = nullptr;
    u32 body_len = 0u;
    if (!XdrDecodeU32(r, &flavor) || !XdrDecodeOpaqueView(r, kRpcMaxAuthBodyBytes, &body, &body_len))
    {
        r->pos = saved;
        return false;
    }
    if (flavor == kAuthFlavorNone && body_len != 0u)
    {
        r->pos = saved;
        return false;
    }
    out->flavor = flavor;
    out->body = body;
    out->body_len = body_len;
    return true;
}

bool RpcEncodeCallHeader(XdrWriter* w, const RpcCallHeader& hdr)
{
    if (w == nullptr)
    {
        return false;
    }
    const usize saved = w->pos;
    if (!XdrEncodeU32(w, hdr.xid) || !XdrEncodeU32(w, kRpcMsgCall) || !XdrEncodeU32(w, kRpcVersion2) ||
        !XdrEncodeU32(w, hdr.program) || !XdrEncodeU32(w, hdr.version) || !XdrEncodeU32(w, hdr.procedure) ||
        !RpcEncodeOpaqueAuth(w, hdr.cred_flavor, hdr.cred_body, hdr.cred_len) ||
        !RpcEncodeOpaqueAuth(w, hdr.verf_flavor, hdr.verf_body, hdr.verf_len))
    {
        w->pos = saved;
        return false;
    }
    return true;
}

bool RpcDecodeReplyHeader(XdrReader* r, RpcReplyHeader* out)
{
    if (r == nullptr || out == nullptr)
    {
        return false;
    }
    const usize saved = r->pos;
    RpcReplyHeader tmp{};
    u32 mtype = 0u;
    if (!XdrDecodeU32(r, &tmp.xid) || !XdrDecodeU32(r, &mtype) || mtype != kRpcMsgReply ||
        !XdrDecodeU32(r, &tmp.reply_stat))
    {
        r->pos = saved;
        return false;
    }

    if (tmp.reply_stat == kRpcReplyAccepted)
    {
        if (!RpcDecodeOpaqueAuth(r, &tmp.verf) || !XdrDecodeU32(r, &tmp.accept_stat) ||
            tmp.accept_stat > kRpcAcceptSystemErr)
        {
            r->pos = saved;
            return false;
        }
        if (tmp.accept_stat == kRpcAcceptProgMismatch)
        {
            if (!XdrDecodeU32(r, &tmp.mismatch_low) || !XdrDecodeU32(r, &tmp.mismatch_high))
            {
                r->pos = saved;
                return false;
            }
        }
    }
    else if (tmp.reply_stat == kRpcReplyDenied)
    {
        if (!XdrDecodeU32(r, &tmp.reject_stat) || tmp.reject_stat > kRpcRejectAuthError)
        {
            r->pos = saved;
            return false;
        }
        if (tmp.reject_stat == kRpcRejectRpcMismatch)
        {
            if (!XdrDecodeU32(r, &tmp.mismatch_low) || !XdrDecodeU32(r, &tmp.mismatch_high))
            {
                r->pos = saved;
                return false;
            }
        }
        else
        {
            if (!XdrDecodeU32(r, &tmp.auth_stat))
            {
                r->pos = saved;
                return false;
            }
        }
    }
    else
    {
        r->pos = saved;
        return false;
    }

    *out = tmp;
    return true;
}

// ===========================================================================
// NFSv3 Core Wire Codecs
// ===========================================================================

bool NfsEncodeFileHandle(XdrWriter* w, const NfsFileHandle& fh)
{
    if (fh.len == 0u || fh.len > kNfsMaxFileHandleBytes)
    {
        return false;
    }
    return XdrEncodeOpaque(w, fh.data, fh.len, kNfsMaxFileHandleBytes);
}

bool NfsDecodeFileHandle(XdrReader* r, NfsFileHandle* out)
{
    if (r == nullptr || out == nullptr)
    {
        return false;
    }
    const usize saved = r->pos;
    NfsFileHandle tmp{};
    if (!XdrDecodeOpaqueCopy(r, tmp.data, kNfsMaxFileHandleBytes, kNfsMaxFileHandleBytes, &tmp.len) || tmp.len == 0u)
    {
        r->pos = saved;
        return false;
    }
    *out = tmp;
    return true;
}

bool NfsEncodeFattr3(XdrWriter* w, const NfsFattr3& attr)
{
    const u32 ftype = static_cast<u32>(attr.type);
    if (ftype < static_cast<u32>(NfsFileType::Regular) || ftype > static_cast<u32>(NfsFileType::Fifo))
    {
        return false;
    }
    return XdrEncodeU32(w, ftype) && XdrEncodeU32(w, attr.mode) && XdrEncodeU32(w, attr.nlink) &&
           XdrEncodeU32(w, attr.uid) && XdrEncodeU32(w, attr.gid) && XdrEncodeU64(w, attr.size) &&
           XdrEncodeU64(w, attr.used) && XdrEncodeU32(w, attr.rdev_major) && XdrEncodeU32(w, attr.rdev_minor) &&
           XdrEncodeU64(w, attr.fsid) && XdrEncodeU64(w, attr.fileid) && EncodeNfsTime3(w, attr.atime) &&
           EncodeNfsTime3(w, attr.mtime) && EncodeNfsTime3(w, attr.ctime);
}

bool NfsDecodeFattr3(XdrReader* r, NfsFattr3* out)
{
    if (r == nullptr || out == nullptr)
    {
        return false;
    }
    const usize saved = r->pos;
    NfsFattr3 tmp{};
    u32 ftype = 0u;
    if (!XdrDecodeU32(r, &ftype) || ftype < static_cast<u32>(NfsFileType::Regular) ||
        ftype > static_cast<u32>(NfsFileType::Fifo))
    {
        r->pos = saved;
        return false;
    }
    tmp.type = static_cast<NfsFileType>(ftype);
    if (!XdrDecodeU32(r, &tmp.mode) || !XdrDecodeU32(r, &tmp.nlink) || !XdrDecodeU32(r, &tmp.uid) ||
        !XdrDecodeU32(r, &tmp.gid) || !XdrDecodeU64(r, &tmp.size) || !XdrDecodeU64(r, &tmp.used) ||
        !XdrDecodeU32(r, &tmp.rdev_major) || !XdrDecodeU32(r, &tmp.rdev_minor) || !XdrDecodeU64(r, &tmp.fsid) ||
        !XdrDecodeU64(r, &tmp.fileid) || !DecodeNfsTime3(r, &tmp.atime) || !DecodeNfsTime3(r, &tmp.mtime) ||
        !DecodeNfsTime3(r, &tmp.ctime))
    {
        r->pos = saved;
        return false;
    }
    *out = tmp;
    return true;
}

bool NfsEncodeSattr3(XdrWriter* w, const NfsSattr3& sattr)
{
    if (w == nullptr || sattr.atime_how > 2u || sattr.mtime_how > 2u)
    {
        return false;
    }
    if (!XdrEncodeBool(w, sattr.set_mode) || (sattr.set_mode && !XdrEncodeU32(w, sattr.mode)))
    {
        return false;
    }
    if (!XdrEncodeBool(w, sattr.set_uid) || (sattr.set_uid && !XdrEncodeU32(w, sattr.uid)))
    {
        return false;
    }
    if (!XdrEncodeBool(w, sattr.set_gid) || (sattr.set_gid && !XdrEncodeU32(w, sattr.gid)))
    {
        return false;
    }
    if (!XdrEncodeBool(w, sattr.set_size) || (sattr.set_size && !XdrEncodeU64(w, sattr.size)))
    {
        return false;
    }
    if (!XdrEncodeU32(w, sattr.atime_how) || (sattr.atime_how == 2u && !EncodeNfsTime3(w, sattr.atime)))
    {
        return false;
    }
    if (!XdrEncodeU32(w, sattr.mtime_how) || (sattr.mtime_how == 2u && !EncodeNfsTime3(w, sattr.mtime)))
    {
        return false;
    }
    return true;
}

bool NfsDecodeSattr3(XdrReader* r, NfsSattr3* out)
{
    if (r == nullptr || out == nullptr)
    {
        return false;
    }
    const usize saved = r->pos;
    NfsSattr3 tmp{};
    if (!XdrDecodeBool(r, &tmp.set_mode) || (tmp.set_mode && !XdrDecodeU32(r, &tmp.mode)) ||
        !XdrDecodeBool(r, &tmp.set_uid) || (tmp.set_uid && !XdrDecodeU32(r, &tmp.uid)) ||
        !XdrDecodeBool(r, &tmp.set_gid) || (tmp.set_gid && !XdrDecodeU32(r, &tmp.gid)) ||
        !XdrDecodeBool(r, &tmp.set_size) || (tmp.set_size && !XdrDecodeU64(r, &tmp.size)) ||
        !XdrDecodeU32(r, &tmp.atime_how) || tmp.atime_how > 2u ||
        (tmp.atime_how == 2u && !DecodeNfsTime3(r, &tmp.atime)) || !XdrDecodeU32(r, &tmp.mtime_how) ||
        tmp.mtime_how > 2u || (tmp.mtime_how == 2u && !DecodeNfsTime3(r, &tmp.mtime)))
    {
        r->pos = saved;
        return false;
    }
    *out = tmp;
    return true;
}

// ===========================================================================
// NFSv3 / MOUNT v3 Client Session & Procedures
// ===========================================================================

void NfsClientInit(NfsClient* client, const NfsTransport& transport, bool use_record_marking)
{
    if (client == nullptr)
    {
        return;
    }
    *client = NfsClient{};
    client->transport = transport;
    client->auth_flavor = kAuthFlavorNone;
    client->next_xid = 0x2000u;
    client->use_record_marking = use_record_marking;
}

void NfsClientSetMountTransport(NfsClient* client, const NfsTransport& mount_transport)
{
    if (client == nullptr)
    {
        return;
    }
    client->mount_transport = mount_transport;
}

void NfsClientSetAuthNone(NfsClient* client)
{
    if (client == nullptr)
    {
        return;
    }
    client->auth_flavor = kAuthFlavorNone;
    client->auth_sys = RpcAuthSys{};
}

bool NfsClientSetAuthSys(NfsClient* client, const RpcAuthSys& auth_sys)
{
    if (client == nullptr || auth_sys.gid_count > kRpcMaxAuxGids)
    {
        return false;
    }
    client->auth_flavor = kAuthFlavorSys;
    client->auth_sys = auth_sys;
    client->auth_sys.machine_name[kRpcMaxMachineNameBytes - 1u] = '\0';
    return true;
}

bool NfsMountNull(NfsClient* client)
{
    ClientIoBufLease io_lease{};
    if (!io_lease.Acquire(client))
    {
        return false;
    }
    u8* const io = io_lease.Buf();
    const usize io_cap = io_lease.Cap();
    XdrWriter w{};
    u32 xid = 0u;
    usize msg_off = 0u;
    if (!BeginRpcCall(client, kMountProgram, kMountVersion3, kMountProcNull, io, io_cap, &w, &xid, &msg_off))
    {
        return false;
    }
    XdrReader r{};
    if (!TransactRpc(client, kMountProgram, xid, io, io_cap, msg_off, w.pos, &r))
    {
        return false;
    }
    return XdrReaderRemaining(&r) == 0u;
}

bool NfsMountExport(NfsClient* client, const char* export_path, NfsMountResult* out)
{
    if (client == nullptr || export_path == nullptr || export_path[0] != '/')
    {
        return false;
    }
    if (out != nullptr)
    {
        *out = NfsMountResult{};
    }

    ClientIoBufLease io_lease{};
    if (!io_lease.Acquire(client))
    {
        return false;
    }
    u8* const io = io_lease.Buf();
    const usize io_cap = io_lease.Cap();

    XdrWriter w{};
    u32 xid = 0u;
    usize msg_off = 0u;
    if (!BeginRpcCall(client, kMountProgram, kMountVersion3, kMountProcMnt, io, io_cap, &w, &xid, &msg_off) ||
        !XdrEncodeString(&w, export_path, kNfsWireMaxPathBytes))
    {
        return false;
    }

    XdrReader r{};
    if (!TransactRpc(client, kMountProgram, xid, io, io_cap, msg_off, w.pos, &r))
    {
        return false;
    }

    u32 status = 0u;
    if (!XdrDecodeU32(&r, &status))
    {
        return false;
    }
    client->last_mount_stat = status;
    if (out != nullptr)
    {
        out->status = status;
    }
    if (status != kMnt3Ok)
    {
        return false;
    }

    NfsFileHandle root_fh{};
    u32 flavor_count = 0u;
    if (!NfsDecodeFileHandle(&r, &root_fh) || !XdrDecodeU32(&r, &flavor_count) || flavor_count > kMaxWireAuthFlavors)
    {
        return false;
    }

    u32 saved_flavors = 0u;
    for (u32 i = 0u; i < flavor_count; ++i)
    {
        u32 flav = 0u;
        if (!XdrDecodeU32(&r, &flav))
        {
            return false;
        }
        if (out != nullptr && saved_flavors < kNfsMaxMountAuthFlavors)
        {
            out->auth_flavors[saved_flavors++] = flav;
        }
    }
    if (XdrReaderRemaining(&r) != 0u)
    {
        return false;
    }

    client->root_fh = root_fh;
    client->mounted = true;
    if (out != nullptr)
    {
        out->root_fh = root_fh;
        out->auth_flavor_count = saved_flavors;
    }
    return true;
}

bool NfsUnmountExport(NfsClient* client, const char* export_path)
{
    if (client == nullptr || export_path == nullptr || export_path[0] != '/')
    {
        return false;
    }
    ClientIoBufLease io_lease{};
    if (!io_lease.Acquire(client))
    {
        return false;
    }
    u8* const io = io_lease.Buf();
    const usize io_cap = io_lease.Cap();

    XdrWriter w{};
    u32 xid = 0u;
    usize msg_off = 0u;
    if (!BeginRpcCall(client, kMountProgram, kMountVersion3, kMountProcUmnt, io, io_cap, &w, &xid, &msg_off) ||
        !XdrEncodeString(&w, export_path, kNfsWireMaxPathBytes))
    {
        return false;
    }

    XdrReader r{};
    if (!TransactRpc(client, kMountProgram, xid, io, io_cap, msg_off, w.pos, &r))
    {
        return false;
    }
    if (XdrReaderRemaining(&r) != 0u)
    {
        return false;
    }
    client->mounted = false;
    client->root_fh = NfsFileHandle{};
    return true;
}

bool NfsNull(NfsClient* client)
{
    ClientIoBufLease io_lease{};
    if (!io_lease.Acquire(client))
    {
        return false;
    }
    u8* const io = io_lease.Buf();
    const usize io_cap = io_lease.Cap();
    XdrWriter w{};
    u32 xid = 0u;
    usize msg_off = 0u;
    if (!BeginRpcCall(client, kNfsProgram, kNfsVersion3, kNfsProcNull, io, io_cap, &w, &xid, &msg_off))
    {
        return false;
    }
    XdrReader r{};
    if (!TransactRpc(client, kNfsProgram, xid, io, io_cap, msg_off, w.pos, &r))
    {
        return false;
    }
    return XdrReaderRemaining(&r) == 0u;
}

bool NfsGetAttr(NfsClient* client, const NfsFileHandle& fh, NfsFattr3* out)
{
    if (client == nullptr || out == nullptr)
    {
        return false;
    }
    *out = NfsFattr3{};
    ClientIoBufLease io_lease{};
    if (!io_lease.Acquire(client))
    {
        return false;
    }
    u8* const io = io_lease.Buf();
    const usize io_cap = io_lease.Cap();
    XdrWriter w{};
    u32 xid = 0u;
    usize msg_off = 0u;
    if (!BeginRpcCall(client, kNfsProgram, kNfsVersion3, kNfsProcGetAttr, io, io_cap, &w, &xid, &msg_off) ||
        !NfsEncodeFileHandle(&w, fh))
    {
        return false;
    }
    XdrReader r{};
    if (!TransactRpc(client, kNfsProgram, xid, io, io_cap, msg_off, w.pos, &r))
    {
        return false;
    }

    u32 status = 0u;
    if (!XdrDecodeU32(&r, &status))
    {
        return false;
    }
    client->last_nfs_stat = status;
    if (status != kNfs3Ok)
    {
        return false;
    }
    NfsFattr3 attr{};
    if (!NfsDecodeFattr3(&r, &attr) || XdrReaderRemaining(&r) != 0u)
    {
        return false;
    }
    *out = attr;
    return true;
}

bool NfsLookup(NfsClient* client, const NfsFileHandle& dir_fh, const char* name, NfsLookupResult* out)
{
    if (client == nullptr || out == nullptr || !IsValidWireComponentName(name, LocalStrLen(name), false))
    {
        return false;
    }
    *out = NfsLookupResult{};
    ClientIoBufLease io_lease{};
    if (!io_lease.Acquire(client))
    {
        return false;
    }
    u8* const io = io_lease.Buf();
    const usize io_cap = io_lease.Cap();
    XdrWriter w{};
    u32 xid = 0u;
    usize msg_off = 0u;
    if (!BeginRpcCall(client, kNfsProgram, kNfsVersion3, kNfsProcLookup, io, io_cap, &w, &xid, &msg_off) ||
        !NfsEncodeFileHandle(&w, dir_fh) || !XdrEncodeString(&w, name, kNfsMaxNameBytes - 1u))
    {
        return false;
    }
    XdrReader r{};
    if (!TransactRpc(client, kNfsProgram, xid, io, io_cap, msg_off, w.pos, &r))
    {
        return false;
    }

    u32 status = 0u;
    if (!XdrDecodeU32(&r, &status))
    {
        return false;
    }
    client->last_nfs_stat = status;
    out->status = status;
    if (status != kNfs3Ok)
    {
        (void)DecodePostOpAttr(&r, &out->has_dir_attrs, &out->dir_attrs);
        return false;
    }

    if (!NfsDecodeFileHandle(&r, &out->object_fh) || !DecodePostOpAttr(&r, &out->has_obj_attrs, &out->obj_attrs) ||
        !DecodePostOpAttr(&r, &out->has_dir_attrs, &out->dir_attrs) || XdrReaderRemaining(&r) != 0u)
    {
        return false;
    }
    return true;
}

bool NfsRead(NfsClient* client, const NfsFileHandle& fh, u64 offset, u8* out_buf, u32 max_len, NfsReadResult* out)
{
    if (client == nullptr || out == nullptr || max_len > kRpcMaxRecordBytes || (max_len > 0u && out_buf == nullptr))
    {
        return false;
    }
    *out = NfsReadResult{};
    ClientIoBufLease io_lease{};
    if (!io_lease.Acquire(client))
    {
        return false;
    }
    u8* const io = io_lease.Buf();
    const usize io_cap = io_lease.Cap();
    XdrWriter w{};
    u32 xid = 0u;
    usize msg_off = 0u;
    if (!BeginRpcCall(client, kNfsProgram, kNfsVersion3, kNfsProcRead, io, io_cap, &w, &xid, &msg_off) ||
        !NfsEncodeFileHandle(&w, fh) || !XdrEncodeU64(&w, offset) || !XdrEncodeU32(&w, max_len))
    {
        return false;
    }
    XdrReader r{};
    if (!TransactRpc(client, kNfsProgram, xid, io, io_cap, msg_off, w.pos, &r))
    {
        return false;
    }

    u32 status = 0u;
    if (!XdrDecodeU32(&r, &status))
    {
        return false;
    }
    client->last_nfs_stat = status;
    out->status = status;
    if (!DecodePostOpAttr(&r, &out->has_attrs, &out->attrs))
    {
        return false;
    }
    if (status != kNfs3Ok)
    {
        return false;
    }

    u32 count = 0u;
    bool eof = false;
    const u8* data_ptr = nullptr;
    u32 data_len = 0u;
    if (!XdrDecodeU32(&r, &count) || !XdrDecodeBool(&r, &eof) ||
        !XdrDecodeOpaqueView(&r, max_len, &data_ptr, &data_len) || count != data_len || count > max_len ||
        XdrReaderRemaining(&r) != 0u)
    {
        return false;
    }
    if (data_len > 0u)
    {
        CopyBytes(out_buf, data_ptr, data_len);
    }
    out->count = count;
    out->eof = eof;
    return true;
}

bool NfsWrite(NfsClient* client, const NfsFileHandle& fh, u64 offset, const u8* data, u32 len, NfsStableHow stable,
              NfsWriteResult* out)
{
    const u32 stable_u = static_cast<u32>(stable);
    if (client == nullptr || out == nullptr || stable_u > 2u || len > kRpcMaxRecordBytes ||
        (len > 0u && data == nullptr))
    {
        return false;
    }
    *out = NfsWriteResult{};
    ClientIoBufLease io_lease{};
    if (!io_lease.Acquire(client))
    {
        return false;
    }
    u8* const io = io_lease.Buf();
    const usize io_cap = io_lease.Cap();
    XdrWriter w{};
    u32 xid = 0u;
    usize msg_off = 0u;
    if (!BeginRpcCall(client, kNfsProgram, kNfsVersion3, kNfsProcWrite, io, io_cap, &w, &xid, &msg_off) ||
        !NfsEncodeFileHandle(&w, fh) || !XdrEncodeU64(&w, offset) || !XdrEncodeU32(&w, len) ||
        !XdrEncodeU32(&w, stable_u) || !XdrEncodeOpaque(&w, data, len, kRpcMaxRecordBytes))
    {
        return false;
    }
    XdrReader r{};
    if (!TransactRpc(client, kNfsProgram, xid, io, io_cap, msg_off, w.pos, &r))
    {
        return false;
    }

    u32 status = 0u;
    if (!XdrDecodeU32(&r, &status))
    {
        return false;
    }
    client->last_nfs_stat = status;
    out->status = status;
    if (!DecodeWccData(&r, &out->has_attrs, &out->attrs))
    {
        return false;
    }
    if (status != kNfs3Ok)
    {
        return false;
    }

    u32 written = 0u;
    u32 committed = 0u;
    if (!XdrDecodeU32(&r, &written) || written > len || !XdrDecodeU32(&r, &committed) || committed > 2u ||
        !XdrDecodeFixedOpaque(&r, out->verf, sizeof(out->verf)) || XdrReaderRemaining(&r) != 0u)
    {
        return false;
    }
    out->count = written;
    out->committed = static_cast<NfsStableHow>(committed);
    return true;
}

bool NfsCreate(NfsClient* client, const NfsFileHandle& dir_fh, const char* name, NfsCreateMode mode,
               const NfsSattr3& sattr, const u8 create_verf[kNfsCreateVerfBytes], NfsCreateResult* out)
{
    const u32 mode_u = static_cast<u32>(mode);
    if (client == nullptr || out == nullptr || mode_u > 2u || !IsValidWireComponentName(name, LocalStrLen(name), false))
    {
        return false;
    }
    *out = NfsCreateResult{};
    ClientIoBufLease io_lease{};
    if (!io_lease.Acquire(client))
    {
        return false;
    }
    u8* const io = io_lease.Buf();
    const usize io_cap = io_lease.Cap();
    XdrWriter w{};
    u32 xid = 0u;
    usize msg_off = 0u;
    if (!BeginRpcCall(client, kNfsProgram, kNfsVersion3, kNfsProcCreate, io, io_cap, &w, &xid, &msg_off) ||
        !NfsEncodeFileHandle(&w, dir_fh) || !XdrEncodeString(&w, name, kNfsMaxNameBytes - 1u) ||
        !XdrEncodeU32(&w, mode_u))
    {
        return false;
    }
    if (mode == NfsCreateMode::Exclusive)
    {
        const u8 zero_verf[kNfsCreateVerfBytes] = {};
        if (!XdrEncodeFixedOpaque(&w, create_verf != nullptr ? create_verf : zero_verf, kNfsCreateVerfBytes))
        {
            return false;
        }
    }
    else
    {
        if (!NfsEncodeSattr3(&w, sattr))
        {
            return false;
        }
    }

    XdrReader r{};
    if (!TransactRpc(client, kNfsProgram, xid, io, io_cap, msg_off, w.pos, &r))
    {
        return false;
    }

    u32 status = 0u;
    if (!XdrDecodeU32(&r, &status))
    {
        return false;
    }
    client->last_nfs_stat = status;
    out->status = status;
    if (status != kNfs3Ok)
    {
        (void)DecodeWccData(&r, nullptr, nullptr);
        return false;
    }

    if (!DecodePostOpFh3(&r, &out->has_fh, &out->fh) || !DecodePostOpAttr(&r, &out->has_attrs, &out->attrs) ||
        !DecodeWccData(&r, nullptr, nullptr) || XdrReaderRemaining(&r) != 0u)
    {
        return false;
    }
    return true;
}

bool NfsRemove(NfsClient* client, const NfsFileHandle& dir_fh, const char* name)
{
    if (client == nullptr || !IsValidWireComponentName(name, LocalStrLen(name), false))
    {
        return false;
    }
    ClientIoBufLease io_lease{};
    if (!io_lease.Acquire(client))
    {
        return false;
    }
    u8* const io = io_lease.Buf();
    const usize io_cap = io_lease.Cap();
    XdrWriter w{};
    u32 xid = 0u;
    usize msg_off = 0u;
    if (!BeginRpcCall(client, kNfsProgram, kNfsVersion3, kNfsProcRemove, io, io_cap, &w, &xid, &msg_off) ||
        !NfsEncodeFileHandle(&w, dir_fh) || !XdrEncodeString(&w, name, kNfsMaxNameBytes - 1u))
    {
        return false;
    }
    XdrReader r{};
    if (!TransactRpc(client, kNfsProgram, xid, io, io_cap, msg_off, w.pos, &r))
    {
        return false;
    }

    u32 status = 0u;
    if (!XdrDecodeU32(&r, &status))
    {
        return false;
    }
    client->last_nfs_stat = status;
    if (!DecodeWccData(&r, nullptr, nullptr))
    {
        return false;
    }
    return (status == kNfs3Ok) && (XdrReaderRemaining(&r) == 0u);
}

bool NfsReadDirPlus(NfsClient* client, const NfsFileHandle& dir_fh, u64 cookie, u8 cookieverf[kNfsCookieVerfBytes],
                    u32 dircount, u32 maxcount, NfsDirEntryCallback cb, void* user_cookie, u64* out_last_cookie,
                    bool* out_eof, u32* out_count)
{
    if (client == nullptr || cookieverf == nullptr || out_eof == nullptr || maxcount == 0u)
    {
        return false;
    }
    *out_eof = false;
    if (out_last_cookie != nullptr)
    {
        *out_last_cookie = cookie;
    }
    if (out_count != nullptr)
    {
        *out_count = 0u;
    }

    ClientIoBufLease io_lease{};
    if (!io_lease.Acquire(client))
    {
        return false;
    }
    u8* const io = io_lease.Buf();
    const usize io_cap = io_lease.Cap();
    const u32 capped_max = (maxcount > kRpcMaxRecordBytes) ? kRpcMaxRecordBytes : maxcount;
    const u32 capped_dir = (dircount == 0u || dircount > capped_max) ? capped_max : dircount;

    XdrWriter w{};
    u32 xid = 0u;
    usize msg_off = 0u;
    if (!BeginRpcCall(client, kNfsProgram, kNfsVersion3, kNfsProcReadDirPlus, io, io_cap, &w, &xid, &msg_off) ||
        !NfsEncodeFileHandle(&w, dir_fh) || !XdrEncodeU64(&w, cookie) ||
        !XdrEncodeFixedOpaque(&w, cookieverf, kNfsCookieVerfBytes) || !XdrEncodeU32(&w, capped_dir) ||
        !XdrEncodeU32(&w, capped_max))
    {
        return false;
    }

    XdrReader r{};
    if (!TransactRpc(client, kNfsProgram, xid, io, io_cap, msg_off, w.pos, &r))
    {
        return false;
    }

    u32 status = 0u;
    if (!XdrDecodeU32(&r, &status))
    {
        return false;
    }
    client->last_nfs_stat = status;
    if (!DecodePostOpAttr(&r, nullptr, nullptr))
    {
        return false;
    }
    if (status != kNfs3Ok)
    {
        return false;
    }

    u8 new_verf[kNfsCookieVerfBytes] = {};
    if (!XdrDecodeFixedOpaque(&r, new_verf, sizeof(new_verf)))
    {
        return false;
    }
    CopyBytes(cookieverf, new_verf, kNfsCookieVerfBytes);

    u32 count = 0u;
    u64 last_cookie = cookie;
    bool stopped = false;

    for (u32 iter = 0u; iter < kNfsMaxDirEntriesPerCall; ++iter)
    {
        bool follows = false;
        if (!XdrDecodeBool(&r, &follows))
        {
            return false;
        }
        if (!follows)
        {
            bool eof = false;
            if (!XdrDecodeBool(&r, &eof) || XdrReaderRemaining(&r) != 0u)
            {
                return false;
            }
            *out_eof = eof;
            if (out_last_cookie != nullptr)
            {
                *out_last_cookie = last_cookie;
            }
            if (out_count != nullptr)
            {
                *out_count = count;
            }
            return true;
        }

        NfsDirEntry ent{};
        u32 name_len = 0u;
        if (!XdrDecodeU64(&r, &ent.fileid) ||
            !XdrDecodeString(&r, ent.name, sizeof(ent.name), kNfsMaxNameBytes - 1u, &name_len) ||
            !IsValidWireComponentName(ent.name, name_len, true) || !XdrDecodeU64(&r, &ent.cookie) ||
            !DecodePostOpAttr(&r, &ent.has_attrs, &ent.attrs) || !DecodePostOpFh3(&r, &ent.has_fh, &ent.fh))
        {
            return false;
        }
        ent.is_dir = ent.has_attrs && (ent.attrs.type == NfsFileType::Directory);
        ent.size_bytes = ent.has_attrs ? (ent.is_dir ? 0u : ent.attrs.size) : 0u;
        last_cookie = ent.cookie;
        ++count;

        if (!stopped && cb != nullptr)
        {
            if (!cb(ent, user_cookie))
            {
                stopped = true;
            }
        }
    }

    // Exceeded kNfsMaxDirEntriesPerCall without terminating false -> hostile reply.
    return false;
}

// ===========================================================================
// Bounded NFS Mount Registry (`kNfsMaxMounts = 4`) & VFS-Ready Helpers
// ===========================================================================

u32 NfsRegisterMount(const char* name, const char* mount_point, const char* server, const char* export_path,
                     const NfsClient& client, bool read_only)
{
    if (name == nullptr || name[0] == '\0' || mount_point == nullptr || mount_point[0] != '/' ||
        export_path == nullptr || export_path[0] != '/' || !client.mounted || client.root_fh.len == 0u ||
        client.root_fh.len > kNfsMaxFileHandleBytes)
    {
        return kNfsInvalidHandle;
    }

    NfsLockGuard guard(g_nfs_mount_lock);
    for (u32 i = 0u; i < kNfsMaxMounts; ++i)
    {
        if (g_nfs_mounts[i].in_use &&
            (StrEq(g_nfs_mounts[i].name, name) || StrEq(g_nfs_mounts[i].mount_point, mount_point)))
        {
            return kNfsInvalidHandle;
        }
    }
    for (u32 i = 0u; i < kNfsMaxMounts; ++i)
    {
        if (!g_nfs_mounts[i].in_use && !g_nfs_mount_busy[i])
        {
            g_nfs_mounts[i] = NfsMountInfo{};
            g_nfs_mounts[i].in_use = true;
            g_nfs_mounts[i].read_only = read_only;
            g_nfs_mounts[i].generation = g_nfs_mount_gen_seq++;
            CopyStrCapped(g_nfs_mounts[i].name, sizeof(g_nfs_mounts[i].name), name);
            CopyStrCapped(g_nfs_mounts[i].mount_point, sizeof(g_nfs_mounts[i].mount_point), mount_point);
            CopyStrCapped(g_nfs_mounts[i].server, sizeof(g_nfs_mounts[i].server), server);
            CopyStrCapped(g_nfs_mounts[i].export_path, sizeof(g_nfs_mounts[i].export_path), export_path);
            g_nfs_mounts[i].client = client;
            ++g_nfs_mount_count;
            const u32 handle = (++g_nfs_mount_slot_gens[i] << kNfsHandleSlotBits) | (i + 1u);
            g_nfs_mount_handles[i] = handle;
            return handle;
        }
    }
    return kNfsInvalidHandle;
}

bool NfsUnregisterMount(u32 handle)
{
    u32 idx = 0u;
    if (!NfsHandleSlot(handle, &idx))
    {
        return false;
    }
    {
        NfsLockGuard guard(g_nfs_mount_lock);
        // A stale handle (an earlier generation of this slot) unregisters nothing.
        if (!g_nfs_mounts[idx].in_use || g_nfs_mount_handles[idx] != handle)
        {
            return false;
        }
        g_nfs_mount_going_away[idx] = true;
        // Under the lock the mount is registered, so its transport is alive.
        const NfsTransport& tr = g_nfs_mounts[idx].client.transport;
        if (tr.stop_retries != nullptr)
        {
            tr.stop_retries(tr.ctx);
        }
    }
    // The call in flight still uses the slot's wire buffer and the caller's
    // socket session, which the caller closes after this returns.
    duetos::net::NetfsSleepLockAcquire(g_nfs_mount_io_locks[idx]);
    bool removed = false;
    {
        NfsLockGuard guard(g_nfs_mount_lock);
        // A second unregister of the same handle may have won while we waited.
        if (g_nfs_mounts[idx].in_use && g_nfs_mount_handles[idx] == handle)
        {
            g_nfs_mounts[idx] = NfsMountInfo{};
            g_nfs_mount_handles[idx] = 0u;
            g_nfs_mount_going_away[idx] = false;
            if (g_nfs_mount_count > 0u)
            {
                --g_nfs_mount_count;
            }
            removed = true;
        }
    }
    duetos::net::NetfsSleepLockRelease(g_nfs_mount_io_locks[idx]);
    return removed;
}

const NfsMountInfo* NfsGetMount(u32 handle)
{
    u32 idx = 0u;
    if (!NfsHandleSlot(handle, &idx))
    {
        return nullptr;
    }
    NfsLockGuard guard(g_nfs_mount_lock);
    return (g_nfs_mounts[idx].in_use && g_nfs_mount_handles[idx] == handle) ? &g_nfs_mounts[idx] : nullptr;
}

NfsMountInfo* NfsGetMountMut(u32 handle)
{
    u32 idx = 0u;
    if (!NfsHandleSlot(handle, &idx))
    {
        return nullptr;
    }
    NfsLockGuard guard(g_nfs_mount_lock);
    return (g_nfs_mounts[idx].in_use && g_nfs_mount_handles[idx] == handle) ? &g_nfs_mounts[idx] : nullptr;
}

u32 NfsMountHandleAt(u32 slot)
{
    if (slot >= kNfsMaxMounts)
    {
        return kNfsInvalidHandle;
    }
    NfsLockGuard guard(g_nfs_mount_lock);
    return g_nfs_mounts[slot].in_use ? g_nfs_mount_handles[slot] : kNfsInvalidHandle;
}

u32 NfsMountCount()
{
    NfsLockGuard guard(g_nfs_mount_lock);
    return g_nfs_mount_count;
}

void NfsResetMounts()
{
    NfsLockGuard guard(g_nfs_mount_lock);
    for (u32 i = 0u; i < kNfsMaxMounts; ++i)
    {
        g_nfs_mounts[i] = NfsMountInfo{};
        g_nfs_mount_handles[i] = 0u;
        g_nfs_mount_busy[i] = false;
        g_nfs_mount_going_away[i] = false;
    }
    g_nfs_fallback_io_busy = false;
    g_nfs_mount_count = 0u;
}

bool NfsStatPath(u32 handle, const char* subpath, NfsDirEntry* out)
{
    if (out == nullptr)
    {
        return false;
    }
    *out = NfsDirEntry{};

    MountSnapshotGuard lease{};
    if (!lease.Acquire(handle))
    {
        return false;
    }

    NfsFileHandle fh{};
    bool is_root = false;
    char leaf[kNfsMaxNameBytes] = {};
    if (!ResolvePathFh(&lease.snap.client, subpath, &fh, &is_root, leaf))
    {
        return false;
    }

    NfsFattr3 attr{};
    const bool ok = NfsGetAttr(&lease.snap.client, fh, &attr);
    if (!ok)
    {
        return false;
    }

    CopyStrCapped(out->name, sizeof(out->name), is_root ? "" : leaf);
    out->fileid = attr.fileid;
    out->has_attrs = true;
    out->attrs = attr;
    out->has_fh = true;
    out->fh = fh;
    out->is_dir = (attr.type == NfsFileType::Directory);
    out->size_bytes = out->is_dir ? 0u : attr.size;
    return true;
}

i64 NfsReadFile(u32 handle, const char* subpath, u64 offset, u8* out_buf, usize max_bytes)
{
    if (max_bytes > 0u && out_buf == nullptr)
    {
        return -1;
    }
    MountSnapshotGuard lease{};
    if (!lease.Acquire(handle))
    {
        return -1;
    }

    NfsFileHandle fh{};
    bool is_root = false;
    bool known_dir = false;
    if (!ResolvePathFh(&lease.snap.client, subpath, &fh, &is_root, nullptr, &known_dir) || is_root || known_dir)
    {
        return -1;
    }

    usize total = 0u;
    bool ok = true;
    while (total < max_bytes)
    {
        if (offset > (0xFFFFFFFFFFFFFFFFULL - static_cast<u64>(total)))
        {
            ok = false;
            break;
        }
        const usize rem = max_bytes - total;
        const u32 want = static_cast<u32>((rem > kNfsIoChunkBytes) ? kNfsIoChunkBytes : rem);
        NfsReadResult rres{};
        if (!NfsRead(&lease.snap.client, fh, offset + static_cast<u64>(total), out_buf + total, want, &rres) ||
            rres.count > want)
        {
            ok = false;
            break;
        }
        total += static_cast<usize>(rres.count);
        if (rres.eof || rres.count == 0u)
        {
            break;
        }
    }

    // A chunk that fails after earlier chunks landed is a short read: report
    // the bytes delivered; -1 only when nothing was read (BS7).
    return (ok || total > 0u) ? static_cast<i64>(total) : -1;
}

i64 NfsWriteFile(u32 handle, const char* subpath, u64 offset, const u8* data, usize len, bool create_if_missing)
{
    if (len > 0u && data == nullptr)
    {
        return -1;
    }
    MountSnapshotGuard lease{};
    if (!lease.Acquire(handle, /*require_writable=*/true))
    {
        return -1;
    }

    NfsFileHandle parent_fh{};
    char leaf[kNfsMaxNameBytes] = {};
    if (!ResolveParentAndLeaf(&lease.snap.client, subpath, &parent_fh, leaf))
    {
        return -1;
    }

    NfsFileHandle file_fh{};
    NfsLookupResult lres{};
    if (NfsLookup(&lease.snap.client, parent_fh, leaf, &lres))
    {
        if (lres.has_obj_attrs && lres.obj_attrs.type == NfsFileType::Directory)
        {
            return -1;
        }
        file_fh = lres.object_fh;
    }
    else if (create_if_missing && lease.snap.client.last_nfs_stat == kNfs3ErrNoEnt)
    {
        NfsSattr3 sattr{};
        sattr.set_mode = true;
        sattr.mode = 0644u;
        NfsCreateResult cres{};
        if (!NfsCreate(&lease.snap.client, parent_fh, leaf, NfsCreateMode::Unchecked, sattr, nullptr, &cres))
        {
            return -1;
        }
        if (cres.has_fh)
        {
            file_fh = cres.fh;
        }
        else if (NfsLookup(&lease.snap.client, parent_fh, leaf, &lres))
        {
            file_fh = lres.object_fh;
        }
        else
        {
            return -1;
        }
    }
    else
    {
        return -1;
    }

    usize total = 0u;
    bool ok = true;
    while (total < len)
    {
        if (offset > (0xFFFFFFFFFFFFFFFFULL - static_cast<u64>(total)))
        {
            ok = false;
            break;
        }
        const usize rem = len - total;
        const u32 want = static_cast<u32>((rem > kNfsIoChunkBytes) ? kNfsIoChunkBytes : rem);
        NfsWriteResult wres{};
        // Every chunk is sent FILE_SYNC, and RFC 1813 3.3.7 requires the
        // server to answer FILE_SYNC then. A weaker `committed` means the
        // bytes may still be lost on a server crash, so the chunk is not
        // counted as written (BS26). No COMMIT retry: a server that ignores
        // FILE_SYNC is non-conforming.
        if (!NfsWrite(&lease.snap.client, file_fh, offset + static_cast<u64>(total), data + total, want,
                      NfsStableHow::FileSync, &wres) ||
            wres.count == 0u || wres.count > want || wres.committed != NfsStableHow::FileSync)
        {
            ok = false;
            break;
        }
        total += static_cast<usize>(wres.count);
    }

    // Earlier chunks are on stable storage even if a later one failed: report
    // them so the VFS commits the real size; -1 only when nothing landed (BS7).
    return (ok || total > 0u) ? static_cast<i64>(total) : -1;
}

bool NfsCreateFile(u32 handle, const char* subpath, u32 mode, NfsCreateMode create_mode)
{
    MountSnapshotGuard lease{};
    if (!lease.Acquire(handle, /*require_writable=*/true))
    {
        return false;
    }

    NfsFileHandle parent_fh{};
    char leaf[kNfsMaxNameBytes] = {};
    if (!ResolveParentAndLeaf(&lease.snap.client, subpath, &parent_fh, leaf))
    {
        return false;
    }

    NfsSattr3 sattr{};
    sattr.set_mode = true;
    sattr.mode = mode;
    u8 verf[kNfsCreateVerfBytes] = {0x44u, 0x55u, 0x45u, 0x54u, 0x00u, 0x00u, 0x20u, 0x01u};
    NfsCreateResult cres{};
    return NfsCreate(&lease.snap.client, parent_fh, leaf, create_mode, sattr, verf, &cres);
}

bool NfsRemoveFile(u32 handle, const char* subpath)
{
    MountSnapshotGuard lease{};
    if (!lease.Acquire(handle, /*require_writable=*/true))
    {
        return false;
    }

    NfsFileHandle parent_fh{};
    char leaf[kNfsMaxNameBytes] = {};
    if (!ResolveParentAndLeaf(&lease.snap.client, subpath, &parent_fh, leaf))
    {
        return false;
    }

    return NfsRemove(&lease.snap.client, parent_fh, leaf);
}

// True once NfsUnregisterMount waits for `slot`.
static bool NfsSlotGoingAway(u32 slot)
{
    NfsLockGuard guard(g_nfs_mount_lock);
    return g_nfs_mount_going_away[slot];
}

i32 NfsListDirStream(u32 handle, const char* subpath, NfsDirEntryCallback cb, void* cookie)
{
    MountSnapshotGuard lease{};
    if (!lease.Acquire(handle))
    {
        return -1;
    }

    NfsFileHandle dir_fh{};
    if (!ResolvePathFh(&lease.snap.client, subpath, &dir_fh, nullptr, nullptr))
    {
        return -1;
    }

    struct FilterCtx
    {
        NfsDirEntryCallback user_cb;
        void* user_cookie;
        u32 delivered;
        bool stopped;
    };
    FilterCtx fctx{cb, cookie, 0u, false};

    auto filter_cb = [](const NfsDirEntry& entry, void* c) -> bool
    {
        auto* fc = static_cast<FilterCtx*>(c);
        if (IsDotOrDotDot(entry.name))
        {
            return true;
        }
        ++fc->delivered;
        if (fc->user_cb != nullptr && !fc->user_cb(entry, fc->user_cookie))
        {
            fc->stopped = true;
            return false;
        }
        return true;
    };

    u64 dir_cookie = 0u;
    u8 cookieverf[kNfsCookieVerfBytes] = {};
    bool ok = true;
    bool complete = false;
    // Page until the server reports eof (BS27). A reply that makes no
    // progress without eof, a server that never ends (cookies that come round
    // again, NetfsListGuard, kNfsMaxDirPages) or an unregister yields an
    // incomplete listing: report -1 rather than a silently truncated success
    // count.
    const NfsTransport& tr = lease.snap.client.transport;
    duetos::net::NetfsListGuard list_guard(tr.monotonic_ticks, tr.ctx);
    // Cookies are opaque and need not grow. One earlier cookie, moved forward at
    // page 1, 2, 4, 8, ..., meets any cycle within a few of its rounds.
    u64 cycle_cookie = 0u;
    u32 cycle_pages = 0u;
    u32 cycle_limit = 1u;
    for (u32 page = 0u; page < kNfsMaxDirPages && !fctx.stopped; ++page)
    {
        u64 next_cookie = dir_cookie;
        bool eof = false;
        u32 parsed = 0u;
        if (!NfsReadDirPlus(&lease.snap.client, dir_fh, dir_cookie, cookieverf, 4096u, 8192u, filter_cb, &fctx,
                            &next_cookie, &eof, &parsed))
        {
            ok = false;
            break;
        }
        if (eof)
        {
            complete = true;
            break;
        }
        if (parsed == 0u || next_cookie == dir_cookie || next_cookie == cycle_cookie ||
            !list_guard.MayContinue(fctx.delivered) || NfsSlotGoingAway(lease.snap.slot_idx))
        {
            break;
        }
        if (++cycle_pages == cycle_limit)
        {
            cycle_cookie = next_cookie;
            cycle_pages = 0u;
            cycle_limit *= 2u;
        }
        dir_cookie = next_cookie;
    }

    return (ok && (complete || fctx.stopped)) ? static_cast<i32>(fctx.delivered) : -1;
}

// ===========================================================================
// Synthetic In-Memory Loopback NFSv3 / MOUNT v3 Server Public API
// ===========================================================================

void NfsLoopbackInit(NfsLoopbackServer* srv, const char* export_path, bool use_record_marking)
{
    if (srv == nullptr)
    {
        return;
    }
    ZeroBytes(reinterpret_cast<u8*>(srv), sizeof(*srv));
    CopyStrCapped(srv->export_path, sizeof(srv->export_path), export_path != nullptr ? export_path : "/export");
    srv->use_record_marking = use_record_marking;
    srv->next_fileid = 2u;

    static constexpr u8 kDirVerf[kNfsCookieVerfBytes] = {0xD0u, 0xE7u, 0x00u, 0x03u, 0x00u, 0x00u, 0x20u, 0x01u};
    static constexpr u8 kWrVerf[kNfsWriteVerfBytes] = {0x57u, 0x52u, 0x4Du, 0x33u, 0x20u, 0x26u, 0x00u, 0x01u};
    CopyBytes(srv->dir_verf, kDirVerf, kNfsCookieVerfBytes);
    CopyBytes(srv->write_verf, kWrVerf, kNfsWriteVerfBytes);

    // Slot 0 is always the exported root directory.
    srv->entries[0].in_use = true;
    srv->entries[0].is_dir = true;
    srv->entries[0].parent_idx = -1;
    srv->entries[0].generation = 1u;
    srv->entries[0].fileid = 1u;
    srv->entries[0].mode = 0755u;
    srv->entries[0].uid = 0u;
    srv->entries[0].gid = 0u;
    srv->entries[0].mtime_sec = 1700000000u;
}

bool NfsLoopbackAddDir(NfsLoopbackServer* srv, const char* rel_path)
{
    char leaf[64] = {};
    const i32 parent = LoopbackEnsureParentDir(srv, rel_path, leaf);
    if (parent < 0 || LoopbackFindChild(srv, parent, leaf) >= 0)
    {
        return false;
    }
    return LoopbackAllocEntry(srv, parent, leaf, true, 0755u) >= 0;
}

bool NfsLoopbackAddFile(NfsLoopbackServer* srv, const char* rel_path, const u8* data, u32 len)
{
    if (len > kNfsLoopbackMaxFileBytes || (len > 0u && data == nullptr))
    {
        return false;
    }
    char leaf[64] = {};
    const i32 parent = LoopbackEnsureParentDir(srv, rel_path, leaf);
    if (parent < 0 || LoopbackFindChild(srv, parent, leaf) >= 0)
    {
        return false;
    }
    const i32 slot = LoopbackAllocEntry(srv, parent, leaf, false, 0644u);
    if (slot < 0)
    {
        return false;
    }
    const u32 slot_u = static_cast<u32>(slot);
    if (len > 0u)
    {
        CopyBytes(srv->entries[slot_u].data, data, len);
    }
    srv->entries[slot_u].size = len;
    return true;
}

NfsTransport NfsLoopbackTransport(NfsLoopbackServer* srv)
{
    return NfsTransport{&LoopbackTransportRead, &LoopbackTransportWrite, srv};
}

// ===========================================================================
// Boot-Time Self-Test
// ===========================================================================

NFS_NOINLINE void NfsSelfTest()
{
    if (!SelftestCheckXdrAndRpc())
    {
        EmitSelftestFail("xdr-rpc-codec");
        return;
    }

    const char* err = SelftestCheckLoopbackAndRegistry();
    if (err != nullptr)
    {
        EmitSelftestFail(err);
        return;
    }

    EmitSelftestPass("xdr+onc-rpc-v2+mount-v3+nfsv3-crud+readdirplus+registry");
}

} // namespace duetos::net::nfs
