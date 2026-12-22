#include "net/smb2.h"

#include "arch/x86_64/serial.h"
#include "crypto/aes_cmac.h"
#include "crypto/sha512.h"
#include "crypto/wipe.h"
#include "debug/probes.h"
#include "net/netfs_list_guard.h"
#include "net/netfs_sleep_lock.h"
#include "util/compiler.h"

namespace duetos::net::smb2
{

namespace
{

using duetos::crypto::ConstTimeEqual;
using duetos::crypto::ConstTimeIsZero;
using duetos::crypto::ScopeWipe;
using duetos::crypto::Sha512Ctx;
using duetos::crypto::Sha512Final;
using duetos::crypto::Sha512Init;
using duetos::crypto::Sha512Update;
using duetos::crypto::VolatileZero;

#if defined(_MSC_VER) && !defined(__clang__)
#define SMB2_NOINLINE __declspec(noinline)
#else
#define SMB2_NOINLINE __attribute__((noinline))
#endif

constexpr u8 kSmb2Magic[4] = {0xFEu, 'S', 'M', 'B'};
constexpr u8 kSmb2TransformMagic[4] = {0xFDu, 'S', 'M', 'B'};
constexpr u32 kDefaultIoBufBytes = kSmb2MaxPacketBytes + kSmb2NetbiosHeaderBytes;
// QUERY_DIRECTORY replies Smb2ListDirStream follows before it reports an
// incomplete listing (-1). Each reply asks for at most 4 KiB, so the cap allows
// about 256 MiB of directory data; it only bounds a server that never ends.
constexpr u32 kSmb2MaxDirPages = 65536u;

// Wire buffer for standalone clients that bring no `io_buf` (zero heap, keeps
// all stack frames < 4 KiB). Leased exclusively per client by Smb2IoBufLease.
u8 g_smb2_default_io_buf[kDefaultIoBufBytes] = {};
constinit duetos::net::NetfsTaggedLock g_smb2_default_io_lock = {};

// Bounded mount table (`kSmb2MaxMounts = 4`).
Smb2MountInfo g_smb2_mounts[kSmb2MaxMounts] = {};
u32 g_smb2_mount_count = 0u;

// Per-mount wire buffers: a registered session always uses its own slot's
// buffer, so calls on different mounts never alias one buffer (BS8).
u8 g_smb2_mount_io_bufs[kSmb2MaxMounts][kDefaultIoBufBytes] = {};
// Per-slot sleeping locks, held for a whole VFS-facing call (transport I/O
// included) and by unregister, so same-mount calls are serialized and a
// session is never wiped under an in-flight call (BS8). The registry lock
// serializes register/unregister/reset. Lock order: registry, then slot.
constinit duetos::net::NetfsSleepLock g_smb2_mount_locks[kSmb2MaxMounts] = {};
constinit duetos::net::NetfsSleepLock g_smb2_registry_lock = {};

// Generation-tagged mount handles: the low kSmb2HandleSlotBits bits hold
// slot + 1 (so a handle is never kSmb2InvalidHandle), the rest a per-slot
// generation bumped on every register. A handle kept past Smb2UnregisterMount
// (an open fd's VfsNode) then never reaches a later mount that reuses the
// slot. g_smb2_mount_handles[i] is the slot's live handle (0 = free); it is
// written only under g_smb2_mount_locks[i].
constexpr u32 kSmb2HandleSlotBits = 3u;
static_assert(kSmb2MaxMounts < (1u << kSmb2HandleSlotBits), "slot + 1 must fit the handle's slot bits");
u32 g_smb2_mount_handles[kSmb2MaxMounts] = {};
u32 g_smb2_mount_gens[kSmb2MaxMounts] = {};
// Set while Smb2UnregisterMount waits for the slot: new calls fail and a running
// listing stops at its next page. Written under g_smb2_registry_lock.
constinit duetos::net::NetfsFlag g_smb2_mount_going_away[kSmb2MaxMounts] = {};

/// Slot index named by `handle`'s slot bits (no liveness check).
inline bool Smb2HandleSlot(u32 handle, u32* idx)
{
    const u32 slot = handle & ((1u << kSmb2HandleSlotBits) - 1u);
    if (slot == 0u || slot > kSmb2MaxMounts)
    {
        return false;
    }
    *idx = slot - 1u;
    return true;
}

inline u16 LoadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

inline u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

inline u64 LoadLe64(const u8* p)
{
    return static_cast<u64>(LoadLe32(p)) | (static_cast<u64>(LoadLe32(p + 4u)) << 32u);
}

inline void StoreLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

inline void StoreLe64(u8* p, u64 v)
{
    StoreLe32(p, static_cast<u32>(v & 0xFFFFFFFFu));
    StoreLe32(p + 4u, static_cast<u32>((v >> 32u) & 0xFFFFFFFFu));
}

inline void CopyBytes(u8* dst, const u8* src, usize n)
{
    for (usize i = 0; i < n; ++i)
    {
        dst[i] = src[i];
    }
}

inline void ZeroBytes(u8* dst, usize n)
{
    for (usize i = 0; i < n; ++i)
    {
        dst[i] = 0u;
    }
}

inline bool BytesEq(const u8* a, const u8* b, usize n)
{
    for (usize i = 0; i < n; ++i)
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

inline char ToLowerAscii(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

inline bool StrIEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    usize i = 0u;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (ToLowerAscii(a[i]) != ToLowerAscii(b[i]))
        {
            return false;
        }
        ++i;
    }
    return a[i] == b[i];
}

/// Scoped lease on a client's wire buffer. A client with its own `io_buf`
/// (every registered mount) uses it directly. A standalone client gets the
/// module fallback buffer exclusively: another client waits until the holder's
/// outermost lease ends, while the holder may re-enter (session setup issues a
/// best-effort LOGOFF inside its own lease). Task context only (may sleep).
/// Owned by the calling stack frame; not copyable or movable.
class Smb2IoBufLease
{
  public:
    Smb2IoBufLease() = default;
    ~Smb2IoBufLease()
    {
        if (m_owns_fallback)
        {
            duetos::net::NetfsTaggedLockRelease(g_smb2_default_io_lock);
        }
    }

    bool Acquire(const Smb2Client* client, u8** out_buf, usize* out_cap)
    {
        if (client == nullptr || out_buf == nullptr || out_cap == nullptr || m_owns_fallback)
        {
            return false;
        }
        if (client->io_buf != nullptr && client->io_buf_cap >= 4096u)
        {
            *out_buf = client->io_buf;
            *out_cap = client->io_buf_cap;
            return true;
        }
        duetos::net::NetfsTaggedLockAcquire(g_smb2_default_io_lock, client);
        m_owns_fallback = true;
        *out_buf = g_smb2_default_io_buf;
        *out_cap = sizeof(g_smb2_default_io_buf);
        return true;
    }

    Smb2IoBufLease(const Smb2IoBufLease&) = delete;
    Smb2IoBufLease& operator=(const Smb2IoBufLease&) = delete;

  private:
    bool m_owns_fallback = false;
};

/// Scoped exclusive hold on one mount slot for a VFS-facing call. A second
/// caller on the same slot sleeps until the first releases; a slot that is
/// unmounted (also while waiting) or read-only for a mutation yields nullptr.
/// The returned pointer is valid only while the lease is held. Task context
/// only. Not re-entrant: one lease per slot per call chain.
class Smb2MountLease
{
  public:
    Smb2MountLease() = default;
    ~Smb2MountLease() { Release(); }

    Smb2MountInfo* Acquire(u32 handle, bool require_writable = false)
    {
        u32 idx = 0u;
        if (m_active || !Smb2HandleSlot(handle, &idx))
        {
            return nullptr;
        }
        duetos::net::NetfsSleepLockAcquire(g_smb2_mount_locks[idx]);
        Smb2MountInfo* m = &g_smb2_mounts[idx];
        if (!m->in_use || g_smb2_mount_handles[idx] != handle || (require_writable && m->read_only) ||
            duetos::net::NetfsFlagGet(g_smb2_mount_going_away[idx]))
        {
            duetos::net::NetfsSleepLockRelease(g_smb2_mount_locks[idx]);
            return nullptr;
        }
        m_idx = idx;
        m_active = true;
        return m;
    }

    void Release()
    {
        if (!m_active)
        {
            return;
        }
        m_active = false;
        duetos::net::NetfsSleepLockRelease(g_smb2_mount_locks[m_idx]);
    }

    /// True once an unregister waits for this slot.
    bool GoingAway() const { return m_active && duetos::net::NetfsFlagGet(g_smb2_mount_going_away[m_idx]); }

    Smb2MountLease(const Smb2MountLease&) = delete;
    Smb2MountLease& operator=(const Smb2MountLease&) = delete;

  private:
    u32 m_idx = 0u;
    bool m_active = false;
};

bool WriteAll(const Smb2Transport& tr, const u8* buf, usize len)
{
    if (tr.write == nullptr)
    {
        return false;
    }
    usize sent = 0u;
    while (sent < len)
    {
        const u32 chunk = static_cast<u32>((len - sent > 0x7FFFFFFFu) ? 0x7FFFFFFFu : (len - sent));
        const i64 n = tr.write(tr.ctx, buf + sent, chunk);
        if (n <= 0)
        {
            return false;
        }
        sent += static_cast<usize>(n);
    }
    return true;
}

bool ReadExact(const Smb2Transport& tr, u8* buf, usize len)
{
    if (tr.read == nullptr)
    {
        return false;
    }
    usize got = 0u;
    while (got < len)
    {
        const u32 chunk = static_cast<u32>((len - got > 0x7FFFFFFFu) ? 0x7FFFFFFFu : (len - got));
        const i64 n = tr.read(tr.ctx, buf + got, chunk);
        if (n <= 0)
        {
            return false;
        }
        got += static_cast<usize>(n);
    }
    return true;
}

void LogSigningFailure(const char* what, u16 command)
{
    arch::SerialWrite("[smb2] ");
    arch::SerialWrite(what);
    arch::SerialWrite(" (cmd=");
    arch::SerialWriteHex(command);
    arch::SerialWrite(")\n");
}

// Signs `pkt` in place (flag + signature) when the session has signing on.
bool SendSmb2Packet(Smb2Client* client, u8* pkt, usize pkt_len, bool update_preauth)
{
    if (client == nullptr || pkt == nullptr || pkt_len < kSmb2HeaderBytes || pkt_len > kSmb2MaxPacketBytes)
    {
        return false;
    }
    if (client->signing_active &&
        !Smb2SignPacket(client->signing_alg, client->signing_key, pkt, pkt_len, &client->signing_cmac))
    {
        return false;
    }
    u8 nb[kSmb2NetbiosHeaderBytes] = {};
    if (!Smb2EncodeNetbiosHeader(static_cast<u32>(pkt_len), nb))
    {
        return false;
    }
    if (!WriteAll(client->transport, nb, sizeof(nb)) || !WriteAll(client->transport, pkt, pkt_len))
    {
        return false;
    }
    if (update_preauth)
    {
        Smb2PreauthHashUpdate(client->preauth_hash, pkt, pkt_len);
    }
    return true;
}

// The response stream can no longer be trusted to line up with requests:
// drop the session (no LOGOFF, the stream is out of step) so callers cannot
// reuse the connection.
void MarkConnectionDead(Smb2Client* client, const char* why)
{
    LogSigningFailure(why, 0u);
    Smb2ClientWipeKeys(client);
    client->negotiated = false;
    client->session_id = 0u;
    client->tree_id = 0u;
    client->last_error = Smb2Error::kConnectionDesync;
}

// Reads one response for `expected_message_id`. Interim async responses
// (SMB2_FLAGS_ASYNC_COMMAND + STATUS_PENDING, unsigned by spec, MS-SMB2
// sec. 3.3.4.2) are skipped (at most kSmb2MaxInterimResponses) and the final
// response, which must carry the same AsyncId, is returned after it verifies.
bool RecvSmb2Packet(Smb2Client* client, u64 expected_message_id, u8* rx_buf, usize rx_cap, usize* out_len,
                    Smb2Header* out_hdr)
{
    if (client == nullptr || rx_buf == nullptr || out_len == nullptr || out_hdr == nullptr)
    {
        return false;
    }
    u32 interims = 0u;
    bool have_async_id = false;
    u64 async_id = 0u;
    for (;;)
    {
        u8 nb[kSmb2NetbiosHeaderBytes] = {};
        if (!ReadExact(client->transport, nb, sizeof(nb)))
        {
            return false;
        }
        u32 payload_len = 0u;
        if (!Smb2DecodeNetbiosHeader(nb, &payload_len))
        {
            return false;
        }
        if (payload_len < 4u || static_cast<usize>(payload_len) > rx_cap)
        {
            return false;
        }
        if (!ReadExact(client->transport, rx_buf, payload_len))
        {
            return false;
        }
        if (BytesEq(rx_buf, kSmb2TransformMagic, 4u))
        {
            // GAP: SMB3 encryption - transform headers are not implemented, so an
            // encrypted response cannot be read. Revisit with SMB3 encryption.
            client->last_error = Smb2Error::kEncryptionRequired;
            LogSigningFailure("encrypted (transform header) response; SMB3 encryption unsupported", 0u);
            return false;
        }
        if (payload_len < kSmb2HeaderBytes || !Smb2DecodeHeader(rx_buf, payload_len, out_hdr))
        {
            return false;
        }
        if (out_hdr->message_id == kSmb2UnsolicitedMessageId && out_hdr->command == kCmdOplockBreak &&
            (out_hdr->flags & kSmb2FlagServerToRedir) != 0u)
        {
            // Unsolicited oplock/lease break notification (MessageId all-ones,
            // unsigned by spec, MS-SMB2 sec. 3.2.5.1.3). This client never
            // requests oplocks or leases, so it is dropped, bounded like interims.
            if (++interims > kSmb2MaxInterimResponses)
            {
                MarkConnectionDead(client, "too many interim/break messages; connection marked dead");
                return false;
            }
            continue;
        }
        if ((out_hdr->flags & kSmb2FlagServerToRedir) == 0u || out_hdr->next_command != 0u ||
            out_hdr->message_id != expected_message_id)
        {
            return false;
        }
        const bool is_async = (out_hdr->flags & kSmb2FlagAsyncCommand) != 0u;
        if (is_async && out_hdr->status == kStatusPending)
        {
            // Interim response: nothing in it is used, so it needs no signature.
            if (++interims > kSmb2MaxInterimResponses || (have_async_id && out_hdr->async_id != async_id))
            {
                // The real final response is still queued behind this: out of step.
                MarkConnectionDead(client, "interim flood or AsyncId change; connection marked dead");
                return false;
            }
            have_async_id = true;
            async_id = out_hdr->async_id;
            continue;
        }
        if (have_async_id && (!is_async || out_hdr->async_id != async_id))
        {
            // Final response does not belong to the pending async operation.
            MarkConnectionDead(client, "final response AsyncId mismatch; connection marked dead");
            return false;
        }
        // Integrity check before anything (including NTSTATUS) is trusted.
        if (client->signing_active)
        {
            if ((out_hdr->flags & kSmb2FlagSigned) == 0u)
            {
                client->last_error = Smb2Error::kUnsignedResponse;
                LogSigningFailure("unsigned response on a signed session rejected", out_hdr->command);
                return false;
            }
            if (!Smb2VerifyPacketSignature(client->signing_alg, client->signing_key, rx_buf, payload_len,
                                           &client->signing_cmac))
            {
                client->last_error = Smb2Error::kBadSignature;
                LogSigningFailure("response signature mismatch rejected", out_hdr->command);
                return false;
            }
        }
        client->last_status = out_hdr->status;
        *out_len = payload_len;
        return true;
    }
}

bool PosixToSmb2Path(const char* posix, char* out, usize out_cap)
{
    if (out == nullptr || out_cap == 0u)
    {
        return false;
    }
    out[0] = '\0';
    if (posix == nullptr || posix[0] == '\0')
    {
        return true;
    }

    usize i = 0u;
    while (posix[i] == '/')
    {
        ++i;
    }
    usize w = 0u;
    while (posix[i] != '\0')
    {
        while (posix[i] == '/')
        {
            ++i;
        }
        if (posix[i] == '\0')
        {
            break;
        }
        const usize start = i;
        while (posix[i] != '\0' && posix[i] != '/')
        {
            ++i;
        }
        const usize len = i - start;
        if (len == 1u && posix[start] == '.')
        {
            continue;
        }
        if (len == 2u && posix[start] == '.' && posix[start + 1u] == '.')
        {
            out[0] = '\0';
            return false;
        }
        if (w > 0u)
        {
            if (w + 1u >= out_cap)
            {
                out[0] = '\0';
                return false;
            }
            out[w++] = '\\';
        }
        if (len >= out_cap - w)
        {
            out[0] = '\0';
            return false;
        }
        for (usize k = 0; k < len; ++k)
        {
            out[w++] = posix[start + k];
        }
    }
    out[w] = '\0';
    return true;
}

} // namespace

// ===========================================================================
// Low-Level Framing & PDU Codecs
// ===========================================================================

bool Smb2ValidateSlice(usize pkt_len, u64 offset, u64 length, usize min_offset)
{
    if (length == 0u)
    {
        return offset <= pkt_len;
    }
    if (offset < min_offset || offset > pkt_len)
    {
        return false;
    }
    return length <= (static_cast<u64>(pkt_len) - offset);
}

bool Smb2EncodeNetbiosHeader(u32 payload_len, u8 out[kSmb2NetbiosHeaderBytes])
{
    if (out == nullptr || payload_len == 0u || payload_len > kSmb2MaxPacketBytes)
    {
        return false;
    }
    out[0] = 0x00u;
    out[1] = static_cast<u8>((payload_len >> 16u) & 0xFFu);
    out[2] = static_cast<u8>((payload_len >> 8u) & 0xFFu);
    out[3] = static_cast<u8>(payload_len & 0xFFu);
    return true;
}

bool Smb2DecodeNetbiosHeader(const u8 hdr[kSmb2NetbiosHeaderBytes], u32* out_payload_len)
{
    if (hdr == nullptr || out_payload_len == nullptr)
    {
        return false;
    }
    if (hdr[0] != 0x00u)
    {
        return false;
    }
    const u32 len = (static_cast<u32>(hdr[1]) << 16u) | (static_cast<u32>(hdr[2]) << 8u) | static_cast<u32>(hdr[3]);
    if (len == 0u || len > kSmb2MaxPacketBytes)
    {
        return false;
    }
    *out_payload_len = len;
    return true;
}

bool Smb2EncodeHeader(const Smb2Header& hdr, u8* out, usize out_cap)
{
    if (out == nullptr || out_cap < kSmb2HeaderBytes)
    {
        return false;
    }
    CopyBytes(out, kSmb2Magic, 4u);
    StoreLe16(out + 4u, static_cast<u16>(kSmb2HeaderBytes));
    StoreLe16(out + 6u, hdr.credit_charge);
    StoreLe32(out + 8u, hdr.status);
    StoreLe16(out + 12u, hdr.command);
    StoreLe16(out + 14u, hdr.credits);
    StoreLe32(out + 16u, hdr.flags);
    StoreLe32(out + 20u, hdr.next_command);
    StoreLe64(out + 24u, hdr.message_id);
    if ((hdr.flags & kSmb2FlagAsyncCommand) != 0u)
    {
        StoreLe64(out + 32u, hdr.async_id); // async header: AsyncId replaces ProcessId/TreeId
    }
    else
    {
        StoreLe32(out + 32u, hdr.process_id);
        StoreLe32(out + 36u, hdr.tree_id);
    }
    StoreLe64(out + 40u, hdr.session_id);
    CopyBytes(out + 48u, hdr.signature, 16u);
    return true;
}

bool Smb2DecodeHeader(const u8* buf, usize buf_len, Smb2Header* out)
{
    if (buf == nullptr || out == nullptr || buf_len < kSmb2HeaderBytes)
    {
        return false;
    }
    if (!BytesEq(buf, kSmb2Magic, 4u))
    {
        return false;
    }
    if (LoadLe16(buf + 4u) != kSmb2HeaderBytes)
    {
        return false;
    }
    const u32 next_cmd = LoadLe32(buf + 20u);
    if (next_cmd != 0u)
    {
        return false;
    }

    *out = Smb2Header{};
    out->credit_charge = LoadLe16(buf + 6u);
    out->status = LoadLe32(buf + 8u);
    out->command = LoadLe16(buf + 12u);
    out->credits = LoadLe16(buf + 14u);
    out->flags = LoadLe32(buf + 16u);
    out->next_command = next_cmd;
    out->message_id = LoadLe64(buf + 24u);
    if ((out->flags & kSmb2FlagAsyncCommand) != 0u)
    {
        out->async_id = LoadLe64(buf + 32u);
    }
    else
    {
        out->process_id = LoadLe32(buf + 32u);
        out->tree_id = LoadLe32(buf + 36u);
    }
    out->session_id = LoadLe64(buf + 40u);
    CopyBytes(out->signature, buf + 48u, 16u);
    return true;
}

bool Smb2DecodeNegotiateResponse(const u8* pkt, usize pkt_len, Smb2NegotiateResult* out)
{
    if (pkt == nullptr || out == nullptr || pkt_len < kSmb2HeaderBytes + 64u)
    {
        return false;
    }
    *out = Smb2NegotiateResult{};
    const u8* body = pkt + kSmb2HeaderBytes;
    if (LoadLe16(body) != 65u)
    {
        return false;
    }

    out->security_mode = LoadLe16(body + 2u);
    out->dialect = LoadLe16(body + 4u);
    const u16 neg_ctx_count = LoadLe16(body + 6u);
    CopyBytes(out->server_guid, body + 8u, 16u);
    out->capabilities = LoadLe32(body + 24u);
    out->max_transact_size = LoadLe32(body + 28u);
    out->max_read_size = LoadLe32(body + 32u);
    out->max_write_size = LoadLe32(body + 36u);
    out->system_time = LoadLe64(body + 40u);

    const u16 sec_off = LoadLe16(body + 56u);
    const u16 sec_len = LoadLe16(body + 58u);
    if (sec_len > 0u && !Smb2ValidateSlice(pkt_len, sec_off, sec_len, kSmb2HeaderBytes + 64u))
    {
        return false;
    }

    if (out->dialect == kDialectSmb311 && neg_ctx_count > 0u)
    {
        const u32 neg_ctx_off = LoadLe32(body + 60u);
        if (neg_ctx_off < kSmb2HeaderBytes + 64u || neg_ctx_off > pkt_len)
        {
            return false;
        }
        usize pos = neg_ctx_off;
        for (u16 i = 0; i < neg_ctx_count; ++i)
        {
            if (i > 0u)
            {
                // Pad to 8-byte boundary between contexts (MS-SMB2 §2.2.4).
                const usize rem = pos & 7u;
                if (rem != 0u)
                {
                    const usize pad = 8u - rem;
                    if (pad > pkt_len - pos)
                    {
                        return false;
                    }
                    pos += pad;
                }
            }
            if (pkt_len - pos < 8u)
            {
                return false;
            }
            const u16 ctx_type = LoadLe16(pkt + pos);
            const u16 data_len = LoadLe16(pkt + pos + 2u);
            pos += 8u;
            if (data_len > pkt_len - pos)
            {
                return false;
            }
            if (ctx_type == kNegCtxPreauthIntegrity)
            {
                if (data_len < 6u)
                {
                    return false;
                }
                const u16 hash_count = LoadLe16(pkt + pos);
                const u16 salt_len = LoadLe16(pkt + pos + 2u);
                if (hash_count != 1u || (4u + static_cast<usize>(hash_count) * 2u + salt_len) > data_len)
                {
                    return false;
                }
                out->preauth_hash_alg = LoadLe16(pkt + pos + 4u);
                out->has_preauth_context = true;
            }
            pos += data_len;
        }
    }

    return true;
}

bool Smb2DecodeSessionSetupResponse(const u8* pkt, usize pkt_len, u16* out_session_flags, const u8** out_sec_buf,
                                    usize* out_sec_len)
{
    if (pkt == nullptr || pkt_len < kSmb2HeaderBytes + 8u)
    {
        return false;
    }
    const u8* body = pkt + kSmb2HeaderBytes;
    if (LoadLe16(body) != 9u)
    {
        return false;
    }
    const u16 sflags = LoadLe16(body + 2u);
    const u16 sec_off = LoadLe16(body + 4u);
    const u16 sec_len = LoadLe16(body + 6u);
    if (!Smb2ValidateSlice(pkt_len, sec_off, sec_len, kSmb2HeaderBytes + 8u))
    {
        return false;
    }
    if (out_session_flags != nullptr)
    {
        *out_session_flags = sflags;
    }
    if (out_sec_buf != nullptr)
    {
        *out_sec_buf = (sec_len > 0u) ? (pkt + sec_off) : nullptr;
    }
    if (out_sec_len != nullptr)
    {
        *out_sec_len = sec_len;
    }
    return true;
}

bool Smb2DecodeTreeConnectResponse(const u8* pkt, usize pkt_len, u8* out_share_type, u32* out_share_flags,
                                   u32* out_capabilities, u32* out_max_access)
{
    if (pkt == nullptr || pkt_len < kSmb2HeaderBytes + 16u)
    {
        return false;
    }
    const u8* body = pkt + kSmb2HeaderBytes;
    if (LoadLe16(body) != 16u)
    {
        return false;
    }
    if (out_share_type != nullptr)
    {
        *out_share_type = body[2];
    }
    if (out_share_flags != nullptr)
    {
        *out_share_flags = LoadLe32(body + 4u);
    }
    if (out_capabilities != nullptr)
    {
        *out_capabilities = LoadLe32(body + 8u);
    }
    if (out_max_access != nullptr)
    {
        *out_max_access = LoadLe32(body + 12u);
    }
    return true;
}

bool Smb2DecodeCreateResponse(const u8* pkt, usize pkt_len, Smb2CreateResult* out)
{
    if (pkt == nullptr || out == nullptr || pkt_len < kSmb2HeaderBytes + 88u)
    {
        return false;
    }
    const u8* body = pkt + kSmb2HeaderBytes;
    if (LoadLe16(body) != 89u)
    {
        return false;
    }
    const u32 ctx_off = LoadLe32(body + 80u);
    const u32 ctx_len = LoadLe32(body + 84u);
    if (ctx_len > 0u && !Smb2ValidateSlice(pkt_len, ctx_off, ctx_len, kSmb2HeaderBytes + 88u))
    {
        return false;
    }
    *out = Smb2CreateResult{};
    out->create_action = LoadLe32(body + 4u);
    out->allocation_size = LoadLe64(body + 40u);
    out->end_of_file = LoadLe64(body + 48u);
    out->file_attributes = LoadLe32(body + 56u);
    out->file_id.persistent = LoadLe64(body + 64u);
    out->file_id.volatile_id = LoadLe64(body + 72u);
    return true;
}

bool Smb2DecodeReadResponse(const u8* pkt, usize pkt_len, const u8** out_data, usize* out_len)
{
    if (pkt == nullptr || out_data == nullptr || out_len == nullptr || pkt_len < kSmb2HeaderBytes + 16u)
    {
        return false;
    }
    const u8* body = pkt + kSmb2HeaderBytes;
    if (LoadLe16(body) != 17u)
    {
        return false;
    }
    const u8 data_off = body[2];
    const u32 data_len = LoadLe32(body + 4u);
    if (!Smb2ValidateSlice(pkt_len, data_off, data_len, kSmb2HeaderBytes + 16u))
    {
        return false;
    }
    *out_data = (data_len > 0u) ? (pkt + data_off) : nullptr;
    *out_len = data_len;
    return true;
}

bool Smb2DecodeWriteResponse(const u8* pkt, usize pkt_len, u32* out_written)
{
    if (pkt == nullptr || out_written == nullptr || pkt_len < kSmb2HeaderBytes + 16u)
    {
        return false;
    }
    const u8* body = pkt + kSmb2HeaderBytes;
    if (LoadLe16(body) != 17u)
    {
        return false;
    }
    *out_written = LoadLe32(body + 4u);
    return true;
}

bool Smb2DecodeQueryDirResponse(const u8* pkt, usize pkt_len, const u8** out_buf, usize* out_len)
{
    if (pkt == nullptr || out_buf == nullptr || out_len == nullptr || pkt_len < kSmb2HeaderBytes + 8u)
    {
        return false;
    }
    const u8* body = pkt + kSmb2HeaderBytes;
    if (LoadLe16(body) != 9u)
    {
        return false;
    }
    const u16 off = LoadLe16(body + 2u);
    const u32 len = LoadLe32(body + 4u);
    if (!Smb2ValidateSlice(pkt_len, off, len, kSmb2HeaderBytes + 8u))
    {
        return false;
    }
    *out_buf = (len > 0u) ? (pkt + off) : nullptr;
    *out_len = len;
    return true;
}

bool Smb2DecodeQueryInfoResponse(const u8* pkt, usize pkt_len, const u8** out_buf, usize* out_len)
{
    if (pkt == nullptr || out_buf == nullptr || out_len == nullptr || pkt_len < kSmb2HeaderBytes + 8u)
    {
        return false;
    }
    const u8* body = pkt + kSmb2HeaderBytes;
    if (LoadLe16(body) != 9u)
    {
        return false;
    }
    const u16 off = LoadLe16(body + 2u);
    const u32 len = LoadLe32(body + 4u);
    if (!Smb2ValidateSlice(pkt_len, off, len, kSmb2HeaderBytes + 8u))
    {
        return false;
    }
    *out_buf = (len > 0u) ? (pkt + off) : nullptr;
    *out_len = len;
    return true;
}

bool Smb2ParseFileIdBothDirInfo(const u8* buf, usize buf_len, Smb2DirEntryCallback cb, void* cookie, u32* out_parsed)
{
    if (out_parsed != nullptr)
    {
        *out_parsed = 0u;
    }
    if (buf_len == 0u)
    {
        return true;
    }
    if (buf == nullptr)
    {
        return false;
    }

    constexpr usize kFixedEntryBytes = 104u;
    usize pos = 0u;
    u32 count = 0u;
    for (u32 iter = 0; iter < 4096u; ++iter)
    {
        if (pos > buf_len || (buf_len - pos) < kFixedEntryBytes)
        {
            return false;
        }
        const u8* e = buf + pos;
        const u32 next_off = LoadLe32(e);
        const u64 eof = LoadLe64(e + 40u);
        const u32 attrs = LoadLe32(e + 56u);
        const u32 name_len = LoadLe32(e + 60u);

        if ((name_len & 1u) != 0u || name_len > (buf_len - pos - kFixedEntryBytes))
        {
            return false;
        }
        if (next_off != 0u)
        {
            if (next_off < kFixedEntryBytes || next_off > (buf_len - pos))
            {
                return false;
            }
            if (name_len > next_off - kFixedEntryBytes)
            {
                return false;
            }
        }

        Smb2DirEntry item{};
        const usize max_utf16_bytes = (sizeof(item.name) - 1u) * 2u;
        const usize decode_bytes = (name_len <= max_utf16_bytes) ? name_len : max_utf16_bytes;
        if (!Utf16LeToAscii(e + kFixedEntryBytes, decode_bytes, item.name, sizeof(item.name), nullptr))
        {
            return false;
        }
        item.size_bytes = eof;
        item.attributes = attrs;
        item.is_dir = (attrs & kFileAttrDirectory) != 0u;
        ++count;

        if (cb != nullptr && !cb(item, cookie))
        {
            break;
        }
        if (next_off == 0u)
        {
            break;
        }
        pos += next_off;
    }

    if (out_parsed != nullptr)
    {
        *out_parsed = count;
    }
    return true;
}

void Smb2PreauthHashUpdate(u8 hash[kSmb2PreauthHashBytes], const u8* msg, usize msg_len)
{
    if (hash == nullptr || (msg_len > 0u && msg == nullptr))
    {
        return;
    }
    Sha512Ctx ctx{};
    Sha512Init(ctx);
    Sha512Update(ctx, hash, kSmb2PreauthHashBytes);
    if (msg_len > 0u)
    {
        // Sha512Update takes u32 length; chunk safely if needed.
        usize off = 0u;
        while (off < msg_len)
        {
            const u32 step = static_cast<u32>((msg_len - off > 0x40000000u) ? 0x40000000u : (msg_len - off));
            Sha512Update(ctx, msg + off, step);
            off += step;
        }
    }
    Sha512Final(ctx, hash);
}

// ===========================================================================
// SMB2/SMB3 Client Operations
// ===========================================================================

void Smb2ClientInit(Smb2Client* client, const Smb2Transport& transport)
{
    if (client == nullptr)
    {
        return;
    }
    *client = Smb2Client{};
    client->transport = transport;
    // Deterministic non-zero client GUID for SMB 2.1+ / 3.1.1.
    for (u32 i = 0; i < 16u; ++i)
    {
        client->client_guid[i] = static_cast<u8>(0xD0u + i);
    }
}

void Smb2ClientWipeKeys(Smb2Client* client)
{
    if (client == nullptr)
    {
        return;
    }
    VolatileZero(client->session_key, sizeof(client->session_key));
    VolatileZero(client->preauth_hash, sizeof(client->preauth_hash));
    VolatileZero(client->signing_key, sizeof(client->signing_key));
    duetos::crypto::AesCmac128Wipe(client->signing_cmac);
    client->signing_alg = Smb2SigningAlg::kNone;
    client->signing_active = false;
    client->authenticated = false;
    client->tree_connected = false;
}

bool Smb2Negotiate(Smb2Client* client, const u16* dialects, u16 dialect_count)
{
    if (client == nullptr)
    {
        return false;
    }
    static constexpr u16 kDefaultDialects[5] = {kDialectSmb202, kDialectSmb210, kDialectSmb300, kDialectSmb302,
                                                kDialectSmb311};
    if (dialects == nullptr || dialect_count == 0u)
    {
        dialects = kDefaultDialects;
        dialect_count = 5u;
    }
    if (dialect_count > 16u)
    {
        return false;
    }

    bool offer_311 = false;
    for (u16 i = 0; i < dialect_count; ++i)
    {
        if (dialects[i] == kDialectSmb311)
        {
            offer_311 = true;
            break;
        }
    }

    Smb2IoBufLease io_lease{};

    u8* io = nullptr;
    usize io_cap = 0u;
    if (!io_lease.Acquire(client, &io, &io_cap) || io_cap < 2048u)
    {
        return false;
    }

    // A (re)negotiate starts a new connection: drop any previous session keys
    // and signing state so nothing below is signed with a stale key.
    Smb2ClientWipeKeys(client);
    client->negotiated = false;
    client->last_error = Smb2Error::kNone;
    client->session_id = 0u;
    client->tree_id = 0u;
    ZeroBytes(client->preauth_hash, sizeof(client->preauth_hash));

    Smb2Header hdr{};
    hdr.command = kCmdNegotiate;
    hdr.credits = 1u;
    hdr.message_id = client->next_message_id++;
    if (!Smb2EncodeHeader(hdr, io, io_cap))
    {
        return false;
    }

    u8* body = io + kSmb2HeaderBytes;
    ZeroBytes(body, 36u + static_cast<usize>(dialect_count) * 2u + 64u);
    StoreLe16(body, 36u); // StructureSize
    StoreLe16(body + 2u, dialect_count);
    StoreLe16(body + 4u, kSecModeSigningEnabled | kSecModeSigningRequired); // SecurityMode
    StoreLe32(body + 8u, kSmb2ClientCapabilities);
    CopyBytes(body + 12u, client->client_guid, 16u);

    usize pkt_len = kSmb2HeaderBytes + 36u;
    for (u16 i = 0; i < dialect_count; ++i)
    {
        StoreLe16(io + pkt_len, dialects[i]);
        pkt_len += 2u;
    }

    if (offer_311)
    {
        // Pad to 8-byte boundary for NegotiateContextOffset.
        while ((pkt_len & 7u) != 0u)
        {
            io[pkt_len++] = 0u;
        }
        const u32 neg_ctx_off = static_cast<u32>(pkt_len);
        StoreLe32(body + 28u, neg_ctx_off);
        StoreLe16(body + 32u, 1u); // 1 context: SMB2_PREAUTH_INTEGRITY_CAPABILITIES

        constexpr u16 kSaltLen = 32u;
        constexpr u16 kCtxDataLen = 4u + 2u + kSaltLen; // 38 bytes
        StoreLe16(io + pkt_len, kNegCtxPreauthIntegrity);
        StoreLe16(io + pkt_len + 2u, kCtxDataLen);
        StoreLe32(io + pkt_len + 4u, 0u);
        pkt_len += 8u;
        StoreLe16(io + pkt_len, 1u); // HashAlgorithmCount
        StoreLe16(io + pkt_len + 2u, kSaltLen);
        StoreLe16(io + pkt_len + 4u, kPreauthHashSha512);
        pkt_len += 6u;
        for (u16 i = 0; i < kSaltLen; ++i)
        {
            io[pkt_len++] = static_cast<u8>(0xA5u ^ i);
        }
    }

    if (!SendSmb2Packet(client, io, pkt_len, offer_311))
    {
        return false;
    }

    usize rx_len = 0u;
    Smb2Header rx_hdr{};
    if (!RecvSmb2Packet(client, hdr.message_id, io, io_cap, &rx_len, &rx_hdr))
    {
        return false;
    }
    if (rx_hdr.command != kCmdNegotiate || rx_hdr.status != kStatusSuccess)
    {
        return false;
    }

    Smb2NegotiateResult res{};
    if (!Smb2DecodeNegotiateResponse(io, rx_len, &res))
    {
        return false;
    }
    bool dialect_offered = false;
    for (u16 i = 0; i < dialect_count; ++i)
    {
        if (dialects[i] == res.dialect)
        {
            dialect_offered = true;
            break;
        }
    }
    if (!dialect_offered ||
        (res.dialect != kDialectSmb202 && res.dialect != kDialectSmb210 && res.dialect != kDialectSmb300 &&
         res.dialect != kDialectSmb302 && res.dialect != kDialectSmb311))
    {
        return false;
    }
    if (res.dialect == kDialectSmb311)
    {
        if (!res.has_preauth_context || res.preauth_hash_alg != kPreauthHashSha512)
        {
            return false;
        }
        Smb2PreauthHashUpdate(client->preauth_hash, io, rx_len);
    }
    else
    {
        ZeroBytes(client->preauth_hash, sizeof(client->preauth_hash));
    }

    client->dialect = res.dialect;
    client->security_mode = res.security_mode;
    client->capabilities = res.capabilities;
    CopyBytes(client->server_guid, res.server_guid, 16u);
    for (u16 i = 0; i < dialect_count; ++i)
    {
        client->offered_dialects[i] = dialects[i];
    }
    client->offered_dialect_count = dialect_count;
    client->negotiate_validated = false;
    client->max_transact_size = (res.max_transact_size > 0u) ? res.max_transact_size : 65536u;
    client->max_read_size = (res.max_read_size > 0u) ? res.max_read_size : 65536u;
    client->max_write_size = (res.max_write_size > 0u) ? res.max_write_size : 65536u;
    client->negotiated = true;
    return true;
}

namespace
{

// Log a refused/torn-down session off the server. Signed with `key` when one
// was derived (the server requires signed requests on such a session). The
// reply is read to keep the stream in step and otherwise ignored.
void BestEffortLogoff(Smb2Client* client, u64 session_id, Smb2SigningAlg alg, const u8* key)
{
    Smb2IoBufLease io_lease{};
    u8* io = nullptr;
    usize io_cap = 0u;
    if (session_id != 0u && io_lease.Acquire(client, &io, &io_cap) && io_cap >= kSmb2HeaderBytes + 4u)
    {
        const bool saved_active = client->signing_active;
        client->signing_active = false; // sign manually below, verify nothing
        Smb2Header hdr{};
        hdr.command = kCmdLogoff;
        hdr.credits = 1u;
        hdr.message_id = client->next_message_id++;
        hdr.session_id = session_id;
        if (Smb2EncodeHeader(hdr, io, io_cap))
        {
            StoreLe16(io + kSmb2HeaderBytes, 4u);
            StoreLe16(io + kSmb2HeaderBytes + 2u, 0u);
            const usize len = kSmb2HeaderBytes + 4u;
            const bool signed_ok =
                (alg == Smb2SigningAlg::kNone || key == nullptr) || Smb2SignPacket(alg, key, io, len);
            if (signed_ok && SendSmb2Packet(client, io, len, false))
            {
                const u32 saved_status = client->last_status;
                usize rx_len = 0u;
                Smb2Header rx_hdr{};
                (void)RecvSmb2Packet(client, hdr.message_id, io, io_cap, &rx_len, &rx_hdr);
                client->last_status = saved_status;
            }
        }
        client->signing_active = saved_active;
    }
    client->session_id = 0u;
}

} // namespace

SMB2_NOINLINE bool Smb2SessionSetupNtlmv2(Smb2Client* client, const Smb2Credentials& creds)
{
    if (client == nullptr || !client->negotiated)
    {
        return false;
    }

    Smb2IoBufLease io_lease{};

    u8* io = nullptr;
    usize io_cap = 0u;
    if (!io_lease.Acquire(client, &io, &io_cap) || io_cap < 8192u)
    {
        return false;
    }

    // Carve non-overlapping slices out of io_buf so stack frame stays small (< 1.5 KiB).
    u8* wire_buf = io; // [0..4096)
    const usize wire_cap = 4096u;
    u8* neg_ntlm = io + 4096u; // [4096..4224)
    const usize neg_ntlm_cap = 128u;
    u8* chal_ntlm = io + 4224u; // [4224..5248)
    const usize chal_ntlm_cap = 1024u;
    u8* auth_ntlm = io + 5248u; // [5248..6784)
    const usize auth_ntlm_cap = 1536u;
    u8* spnego_buf = io + 6784u; // [6784..8192)
    const usize spnego_cap = 1408u;

    const bool is_311 = (client->dialect == kDialectSmb311);

    // A new SESSION_SETUP replaces any previous session: its requests are never
    // signed with a stale key and the client is not "authenticated" until the
    // final response verifies.
    VolatileZero(client->session_key, sizeof(client->session_key));
    VolatileZero(client->signing_key, sizeof(client->signing_key));
    duetos::crypto::AesCmac128Wipe(client->signing_cmac);
    client->signing_alg = Smb2SigningAlg::kNone;
    client->signing_active = false;
    client->authenticated = false;
    client->tree_connected = false;
    client->negotiate_validated = false;
    client->last_error = Smb2Error::kNone;

    // --- Round 1: NTLMSSP Type 1 Negotiate wrapped in SPNEGO negTokenInit ---
    usize neg_ntlm_len = 0u;
    if (!NtlmBuildNegotiate(kNtlmDefaultClientFlags, neg_ntlm, neg_ntlm_cap, &neg_ntlm_len))
    {
        return false;
    }
    usize spnego1_len = 0u;
    if (!SpnegoWrapNegTokenInit(neg_ntlm, neg_ntlm_len, spnego_buf, spnego_cap, &spnego1_len))
    {
        return false;
    }

    const u64 msg_id_1 = client->next_message_id++;
    {
        Smb2Header hdr{};
        hdr.command = kCmdSessionSetup;
        hdr.credits = 1u;
        hdr.message_id = msg_id_1;
        hdr.session_id = 0u;
        if (!Smb2EncodeHeader(hdr, wire_buf, wire_cap))
        {
            return false;
        }
        const usize sec_off = kSmb2HeaderBytes + 24u;
        if (sec_off + spnego1_len > wire_cap)
        {
            return false;
        }
        u8* body = wire_buf + kSmb2HeaderBytes;
        ZeroBytes(body, 24u);
        StoreLe16(body, 25u);                                                        // StructureSize
        body[2] = 0u;                                                                // Flags
        body[3] = static_cast<u8>(kSecModeSigningEnabled | kSecModeSigningRequired); // SecurityMode
        StoreLe32(body + 4u, 0x00000001u);
        StoreLe16(body + 12u, static_cast<u16>(sec_off));
        StoreLe16(body + 14u, static_cast<u16>(spnego1_len));
        CopyBytes(wire_buf + sec_off, spnego_buf, spnego1_len);
        if (!SendSmb2Packet(client, wire_buf, sec_off + spnego1_len, is_311))
        {
            return false;
        }
    }

    // Receive Type 2 Challenge (STATUS_MORE_PROCESSING_REQUIRED).
    usize rx1_len = 0u;
    Smb2Header rx1_hdr{};
    if (!RecvSmb2Packet(client, msg_id_1, wire_buf, wire_cap, &rx1_len, &rx1_hdr))
    {
        return false;
    }
    if (rx1_hdr.command != kCmdSessionSetup || rx1_hdr.status != kStatusMoreProcessingRequired)
    {
        return false;
    }
    if (is_311)
    {
        Smb2PreauthHashUpdate(client->preauth_hash, wire_buf, rx1_len);
    }
    client->session_id = rx1_hdr.session_id;

    const u8* rx1_sec = nullptr;
    usize rx1_sec_len = 0u;
    if (!Smb2DecodeSessionSetupResponse(wire_buf, rx1_len, nullptr, &rx1_sec, &rx1_sec_len) || rx1_sec == nullptr)
    {
        return false;
    }

    const u8* chal_slice = nullptr;
    usize chal_slice_len = 0u;
    if (!SpnegoUnwrapToken(rx1_sec, rx1_sec_len, &chal_slice, &chal_slice_len) || chal_slice == nullptr ||
        chal_slice_len > chal_ntlm_cap)
    {
        return false;
    }
    CopyBytes(chal_ntlm, chal_slice, chal_slice_len);

    NtlmChallengeInfo chal_info{};
    if (!NtlmParseChallenge(chal_ntlm, chal_slice_len, &chal_info))
    {
        return false;
    }

    // --- Round 2: NTLMSSP Type 3 Authenticate wrapped in SPNEGO negTokenResp ---
    NtlmAuthParams auth_params{};
    auth_params.username = creds.username;
    auth_params.domain = creds.domain;
    auth_params.workstation = creds.workstation;
    auth_params.password = creds.password;
    CopyBytes(auth_params.client_challenge, creds.client_challenge, kNtlmChallengeBytes);
    auth_params.fallback_timestamp = creds.fallback_timestamp;
    auth_params.negotiate_msg = neg_ntlm;
    auth_params.negotiate_msg_len = neg_ntlm_len;
    auth_params.challenge_msg = chal_ntlm;
    auth_params.challenge_msg_len = chal_slice_len;
    auth_params.enable_key_exch = false;

    usize auth_ntlm_len = 0u;
    NtlmAuthResult auth_res{};
    ScopeWipe wipe_res{&auth_res, sizeof(auth_res)};
    if (!NtlmBuildAuthenticate(chal_info, auth_params, auth_ntlm, auth_ntlm_cap, &auth_ntlm_len, &auth_res))
    {
        return false;
    }

    usize spnego2_len = 0u;
    if (!SpnegoWrapNegTokenResp(auth_ntlm, auth_ntlm_len, false, 0u, false, spnego_buf, spnego_cap, &spnego2_len))
    {
        return false;
    }

    const u64 msg_id_2 = client->next_message_id++;
    {
        Smb2Header hdr{};
        hdr.command = kCmdSessionSetup;
        hdr.credits = 1u;
        hdr.message_id = msg_id_2;
        hdr.session_id = client->session_id;
        if (!Smb2EncodeHeader(hdr, wire_buf, wire_cap))
        {
            return false;
        }
        const usize sec_off = kSmb2HeaderBytes + 24u;
        if (sec_off + spnego2_len > wire_cap)
        {
            return false;
        }
        u8* body = wire_buf + kSmb2HeaderBytes;
        ZeroBytes(body, 24u);
        StoreLe16(body, 25u);
        body[2] = 0u;
        body[3] = static_cast<u8>(kSecModeSigningEnabled | kSecModeSigningRequired);
        StoreLe32(body + 4u, 0x00000001u);
        StoreLe16(body + 12u, static_cast<u16>(sec_off));
        StoreLe16(body + 14u, static_cast<u16>(spnego2_len));
        CopyBytes(wire_buf + sec_off, spnego_buf, spnego2_len);
        if (!SendSmb2Packet(client, wire_buf, sec_off + spnego2_len, is_311))
        {
            return false;
        }
    }

    // Receive final SESSION_SETUP response (STATUS_SUCCESS).
    usize rx2_len = 0u;
    Smb2Header rx2_hdr{};
    if (!RecvSmb2Packet(client, msg_id_2, wire_buf, wire_cap, &rx2_len, &rx2_hdr))
    {
        return false;
    }
    if (rx2_hdr.command != kCmdSessionSetup || rx2_hdr.status != kStatusSuccess)
    {
        return false;
    }

    // From here on the server holds an established session; every refusal
    // below logs it off (best effort) so it does not linger server-side.
    const u64 new_session_id = rx2_hdr.session_id;

    // Derive the signing key. For 3.1.1 the context is the preauth hash, which
    // now covers everything up to and including the final SESSION_SETUP request
    // (the final response is excluded, MS-SMB2 sec. 3.2.5.3.1).
    const bool server_requires = (client->security_mode & kSecModeSigningRequired) != 0u;
    if (ConstTimeIsZero(auth_res.exported_session_key, kNtlmSessionKeyBytes))
    {
        client->last_error = Smb2Error::kNoSessionKey;
        LogSigningFailure(server_requires ? "server requires signing but session key is empty; refusing session"
                                          : "empty session key, cannot sign; refusing session",
                          kCmdSessionSetup);
        BestEffortLogoff(client, new_session_id, Smb2SigningAlg::kNone, nullptr);
        return false;
    }
    u8 signing_key[kSmb2SigningKeyBytes] = {};
    ScopeWipe wipe_sk{signing_key, sizeof(signing_key)};
    Smb2SigningAlg alg = Smb2SigningAlg::kNone;
    if (!Smb2DeriveSigningKey(client->dialect, auth_res.exported_session_key, client->preauth_hash, signing_key, &alg))
    {
        client->last_error = Smb2Error::kSigningUnsupported;
        LogSigningFailure(server_requires ? "server requires signing but the dialect has no signing support; refusing"
                                          : "dialect has no signing support; refusing session",
                          kCmdSessionSetup);
        BestEffortLogoff(client, new_session_id, Smb2SigningAlg::kNone, nullptr);
        return false;
    }

    // Verify the final response before parsing it, on every dialect. MS-SMB2
    // sec. 3.3.5.5.3 step 12: the server MUST sign the final SESSION_SETUP
    // response unless the session is guest (IS_GUEST) or anonymous. Only those
    // legitimately come back unsigned, and they are refused below anyway.
    // (Servers tested only against Linux cifs, which never checks this
    // signature, may leave it unsigned; they fail here by design.)
    const bool rx2_signed = (rx2_hdr.flags & kSmb2FlagSigned) != 0u;
    if (!rx2_signed)
    {
        u16 unverified_flags = 0u;
        const bool guest = Smb2DecodeSessionSetupResponse(wire_buf, rx2_len, &unverified_flags, nullptr, nullptr) &&
                           (unverified_flags & (kSessionFlagIsGuest | kSessionFlagIsNull)) != 0u;
        client->last_error = guest ? Smb2Error::kNoSessionKey : Smb2Error::kUnsignedResponse;
        LogSigningFailure(guest ? "guest/anonymous session cannot be signed; refusing"
                                : "unsigned final SESSION_SETUP response rejected",
                          kCmdSessionSetup);
        BestEffortLogoff(client, new_session_id, alg, signing_key);
        return false;
    }
    if (!Smb2VerifyPacketSignature(alg, signing_key, wire_buf, rx2_len))
    {
        client->last_error = Smb2Error::kBadSignature;
        LogSigningFailure("final SESSION_SETUP response signature mismatch rejected", kCmdSessionSetup);
        BestEffortLogoff(client, new_session_id, alg, signing_key);
        return false;
    }

    u16 session_flags = 0u;
    if (!Smb2DecodeSessionSetupResponse(wire_buf, rx2_len, &session_flags, nullptr, nullptr))
    {
        BestEffortLogoff(client, new_session_id, alg, signing_key);
        return false;
    }
    if ((session_flags & (kSessionFlagIsGuest | kSessionFlagIsNull)) != 0u)
    {
        // A guest/anonymous session has no usable session key, so it cannot be
        // signed. Refuse rather than run an unprotected mount.
        client->last_error = Smb2Error::kNoSessionKey;
        LogSigningFailure("guest/anonymous session cannot be signed; refusing", kCmdSessionSetup);
        BestEffortLogoff(client, new_session_id, alg, signing_key);
        return false;
    }
    if ((session_flags & kSessionFlagEncryptData) != 0u)
    {
        // GAP: SMB3 encryption - transform headers (AES-CCM/GCM) are not
        // implemented; revisit when an SMB3 encryption slice lands.
        client->last_error = Smb2Error::kEncryptionRequired;
        LogSigningFailure("server requires SMB3 session encryption (unsupported); refusing", kCmdSessionSetup);
        BestEffortLogoff(client, new_session_id, alg, signing_key);
        return false;
    }

    client->session_id = rx2_hdr.session_id;
    CopyBytes(client->session_key, auth_res.exported_session_key, kNtlmSessionKeyBytes);
    CopyBytes(client->signing_key, signing_key, kSmb2SigningKeyBytes);
    client->signing_alg = alg;
    if (alg == Smb2SigningAlg::kAesCmac)
    {
        duetos::crypto::AesCmac128Init(client->signing_cmac, client->signing_key);
    }
    client->signing_active = true;
    client->authenticated = true;
    return true;
}

namespace
{

// MS-SMB2 sec. 3.2.5.14.12: signed FSCTL_VALIDATE_NEGOTIATE_INFO on the just
// connected tree. The response (signature verified by RecvSmb2Packet) must
// echo the Capabilities / ServerGuid / SecurityMode / Dialect this client saw
// in the NEGOTIATE response.
bool ValidateNegotiate(Smb2Client* client)
{
    if (!client->signing_active || client->offered_dialect_count == 0u || client->offered_dialect_count > 16u)
    {
        return false;
    }
    Smb2IoBufLease io_lease{};
    u8* io = nullptr;
    usize io_cap = 0u;
    if (!io_lease.Acquire(client, &io, &io_cap) || io_cap < 1024u)
    {
        return false;
    }

    Smb2Header hdr{};
    hdr.command = kCmdIoctl;
    hdr.credits = 1u;
    hdr.message_id = client->next_message_id++;
    hdr.session_id = client->session_id;
    hdr.tree_id = client->tree_id;
    if (!Smb2EncodeHeader(hdr, io, io_cap))
    {
        return false;
    }
    constexpr usize kIoctlFixed = 56u;
    const usize in_off = kSmb2HeaderBytes + kIoctlFixed; // 120
    const usize in_len = 24u + static_cast<usize>(client->offered_dialect_count) * 2u;
    u8* body = io + kSmb2HeaderBytes;
    ZeroBytes(body, kIoctlFixed + in_len);
    StoreLe16(body, 57u); // StructureSize
    StoreLe32(body + 4u, kFsctlValidateNegotiateInfo);
    StoreLe64(body + 8u, ~0ULL); // FileId = 0xFFFF... (no file)
    StoreLe64(body + 16u, ~0ULL);
    StoreLe32(body + 24u, static_cast<u32>(in_off));
    StoreLe32(body + 28u, static_cast<u32>(in_len));
    StoreLe32(body + 44u, kSmb2ValidateNegotiateRespBytes); // MaxOutputResponse
    StoreLe32(body + 48u, kIoctlFlagIsFsctl);
    u8* in = io + in_off;
    StoreLe32(in, kSmb2ClientCapabilities);
    CopyBytes(in + 4u, client->client_guid, 16u);
    StoreLe16(in + 20u, kSecModeSigningEnabled | kSecModeSigningRequired);
    StoreLe16(in + 22u, client->offered_dialect_count);
    for (u16 i = 0; i < client->offered_dialect_count; ++i)
    {
        StoreLe16(in + 24u + static_cast<usize>(i) * 2u, client->offered_dialects[i]);
    }
    if (!SendSmb2Packet(client, io, in_off + in_len, false))
    {
        return false;
    }

    usize rx_len = 0u;
    Smb2Header rx_hdr{};
    if (!RecvSmb2Packet(client, hdr.message_id, io, io_cap, &rx_len, &rx_hdr) || rx_hdr.command != kCmdIoctl)
    {
        return false;
    }
    if (rx_hdr.status != kStatusSuccess)
    {
        // A signed refusal from a genuine pre-3.0 server (it cannot be forged
        // without the session key). A 3.0 server MUST implement the FSCTL.
        const bool legacy_dialect = client->dialect == kDialectSmb202 || client->dialect == kDialectSmb210;
        const bool unsupported = rx_hdr.status == kStatusNotSupported || rx_hdr.status == kStatusInvalidDeviceRequest ||
                                 rx_hdr.status == kStatusFileClosed;
        if (legacy_dialect && unsupported)
        {
            client->negotiate_validated = true;
            return true;
        }
        return false;
    }
    if (rx_len < kSmb2HeaderBytes + 48u)
    {
        return false;
    }
    const u8* rb = io + kSmb2HeaderBytes;
    const u32 out_off = LoadLe32(rb + 32u);
    const u32 out_cnt = LoadLe32(rb + 36u);
    if (LoadLe16(rb) != 49u || LoadLe32(rb + 4u) != kFsctlValidateNegotiateInfo ||
        out_cnt != kSmb2ValidateNegotiateRespBytes ||
        !Smb2ValidateSlice(rx_len, out_off, out_cnt, kSmb2HeaderBytes + 48u))
    {
        return false;
    }
    const u8* out = io + out_off;
    if (LoadLe32(out) != client->capabilities || !BytesEq(out + 4u, client->server_guid, 16u) ||
        LoadLe16(out + 20u) != client->security_mode || LoadLe16(out + 22u) != client->dialect)
    {
        return false;
    }
    client->negotiate_validated = true;
    return true;
}

} // namespace

bool Smb2TreeConnect(Smb2Client* client, const char* unc_path)
{
    if (client == nullptr || !client->authenticated || unc_path == nullptr)
    {
        return false;
    }
    const usize path_chars = LocalStrLen(unc_path);
    if (path_chars < 4u || path_chars > 256u)
    {
        return false;
    }

    Smb2IoBufLease io_lease{};

    u8* io = nullptr;
    usize io_cap = 0u;
    if (!io_lease.Acquire(client, &io, &io_cap) || io_cap < 1024u)
    {
        return false;
    }

    Smb2Header hdr{};
    hdr.command = kCmdTreeConnect;
    hdr.credits = 1u;
    hdr.message_id = client->next_message_id++;
    hdr.session_id = client->session_id;
    if (!Smb2EncodeHeader(hdr, io, io_cap))
    {
        return false;
    }

    const usize path_off = kSmb2HeaderBytes + 8u;
    usize path_bytes = 0u;
    if (!AsciiToUtf16Le(unc_path, path_chars, false, io + path_off, io_cap - path_off, &path_bytes))
    {
        return false;
    }

    u8* body = io + kSmb2HeaderBytes;
    ZeroBytes(body, 8u);
    StoreLe16(body, 9u);
    StoreLe16(body + 4u, static_cast<u16>(path_off));
    StoreLe16(body + 6u, static_cast<u16>(path_bytes));

    if (!SendSmb2Packet(client, io, path_off + path_bytes, false))
    {
        return false;
    }

    usize rx_len = 0u;
    Smb2Header rx_hdr{};
    if (!RecvSmb2Packet(client, hdr.message_id, io, io_cap, &rx_len, &rx_hdr))
    {
        return false;
    }
    if (rx_hdr.command != kCmdTreeConnect || rx_hdr.status != kStatusSuccess)
    {
        return false;
    }
    u32 share_flags = 0u;
    if (!Smb2DecodeTreeConnectResponse(io, rx_len, nullptr, &share_flags, nullptr, nullptr))
    {
        return false;
    }
    if ((share_flags & kShareFlagEncryptData) != 0u)
    {
        // GAP: SMB3 encryption - see the session-flag refusal in SESSION_SETUP.
        client->last_error = Smb2Error::kEncryptionRequired;
        LogSigningFailure("share requires SMB3 encryption (unsupported); refusing", kCmdTreeConnect);
        // Release the tree the server just granted (best effort, signed).
        client->tree_id = rx_hdr.tree_id;
        client->tree_connected = true;
        if (!Smb2TreeDisconnect(client))
        {
            client->tree_id = 0u;
            client->tree_connected = false;
        }
        return false;
    }

    client->tree_id = rx_hdr.tree_id;
    client->tree_connected = true;

    // First tree on a pre-3.1.1 connection: prove the (unsigned) NEGOTIATE was
    // not rewritten. 3.1.1 is covered by the preauth hash in the signing key.
    if (client->dialect != kDialectSmb311 && !client->negotiate_validated && !ValidateNegotiate(client))
    {
        client->last_error = Smb2Error::kNegotiateValidationFailed;
        LogSigningFailure("negotiate validation failed (possible downgrade); session torn down", kCmdIoctl);
        BestEffortLogoff(client, client->session_id, client->signing_alg, client->signing_key);
        Smb2ClientWipeKeys(client);
        client->session_id = 0u;
        client->tree_id = 0u;
        client->negotiated = false;
        return false;
    }
    return true;
}

bool Smb2TreeDisconnect(Smb2Client* client)
{
    if (client == nullptr || !client->tree_connected)
    {
        return false;
    }
    Smb2IoBufLease io_lease{};
    u8* io = nullptr;
    usize io_cap = 0u;
    if (!io_lease.Acquire(client, &io, &io_cap) || io_cap < kSmb2HeaderBytes + 4u)
    {
        return false;
    }

    Smb2Header hdr{};
    hdr.command = kCmdTreeDisconnect;
    hdr.credits = 1u;
    hdr.message_id = client->next_message_id++;
    hdr.session_id = client->session_id;
    hdr.tree_id = client->tree_id;
    if (!Smb2EncodeHeader(hdr, io, io_cap))
    {
        return false;
    }
    StoreLe16(io + kSmb2HeaderBytes, 4u);
    StoreLe16(io + kSmb2HeaderBytes + 2u, 0u);

    if (!SendSmb2Packet(client, io, kSmb2HeaderBytes + 4u, false))
    {
        return false;
    }
    usize rx_len = 0u;
    Smb2Header rx_hdr{};
    if (!RecvSmb2Packet(client, hdr.message_id, io, io_cap, &rx_len, &rx_hdr))
    {
        return false;
    }
    if (rx_hdr.command != kCmdTreeDisconnect || rx_hdr.status != kStatusSuccess || rx_len < kSmb2HeaderBytes + 4u ||
        LoadLe16(io + kSmb2HeaderBytes) != 4u)
    {
        return false;
    }
    client->tree_id = 0u;
    client->tree_connected = false;
    return true;
}

bool Smb2Logoff(Smb2Client* client)
{
    if (client == nullptr || !client->authenticated)
    {
        return false;
    }
    Smb2IoBufLease io_lease{};
    u8* io = nullptr;
    usize io_cap = 0u;
    if (!io_lease.Acquire(client, &io, &io_cap) || io_cap < kSmb2HeaderBytes + 4u)
    {
        return false;
    }

    Smb2Header hdr{};
    hdr.command = kCmdLogoff;
    hdr.credits = 1u;
    hdr.message_id = client->next_message_id++;
    hdr.session_id = client->session_id;
    if (!Smb2EncodeHeader(hdr, io, io_cap))
    {
        return false;
    }
    StoreLe16(io + kSmb2HeaderBytes, 4u);
    StoreLe16(io + kSmb2HeaderBytes + 2u, 0u);

    if (!SendSmb2Packet(client, io, kSmb2HeaderBytes + 4u, false))
    {
        return false;
    }
    usize rx_len = 0u;
    Smb2Header rx_hdr{};
    if (!RecvSmb2Packet(client, hdr.message_id, io, io_cap, &rx_len, &rx_hdr))
    {
        return false;
    }
    if (rx_hdr.command != kCmdLogoff || rx_hdr.status != kStatusSuccess || rx_len < kSmb2HeaderBytes + 4u ||
        LoadLe16(io + kSmb2HeaderBytes) != 4u)
    {
        return false;
    }
    Smb2ClientWipeKeys(client);
    client->session_id = 0u;
    client->tree_id = 0u;
    client->authenticated = false;
    client->tree_connected = false;
    return true;
}

bool Smb2Echo(Smb2Client* client)
{
    if (client == nullptr || !client->negotiated)
    {
        return false;
    }
    Smb2IoBufLease io_lease{};
    u8* io = nullptr;
    usize io_cap = 0u;
    if (!io_lease.Acquire(client, &io, &io_cap) || io_cap < kSmb2HeaderBytes + 4u)
    {
        return false;
    }

    Smb2Header hdr{};
    hdr.command = kCmdEcho;
    hdr.credits = 1u;
    hdr.message_id = client->next_message_id++;
    hdr.session_id = client->session_id;
    if (!Smb2EncodeHeader(hdr, io, io_cap))
    {
        return false;
    }
    StoreLe16(io + kSmb2HeaderBytes, 4u);
    StoreLe16(io + kSmb2HeaderBytes + 2u, 0u);

    if (!SendSmb2Packet(client, io, kSmb2HeaderBytes + 4u, false))
    {
        return false;
    }
    usize rx_len = 0u;
    Smb2Header rx_hdr{};
    if (!RecvSmb2Packet(client, hdr.message_id, io, io_cap, &rx_len, &rx_hdr))
    {
        return false;
    }
    return rx_hdr.command == kCmdEcho && rx_hdr.status == kStatusSuccess && rx_len >= kSmb2HeaderBytes + 4u &&
           LoadLe16(io + kSmb2HeaderBytes) == 4u;
}

bool Smb2Create(Smb2Client* client, const char* path_bs, u32 desired_access, u32 file_attrs, u32 share_access,
                u32 create_disposition, u32 create_options, Smb2CreateResult* out)
{
    if (client == nullptr || !client->tree_connected || out == nullptr)
    {
        return false;
    }
    const char* name = (path_bs != nullptr) ? path_bs : "";
    const usize name_chars = LocalStrLen(name);
    if (name_chars > 256u)
    {
        return false;
    }

    Smb2IoBufLease io_lease{};

    u8* io = nullptr;
    usize io_cap = 0u;
    if (!io_lease.Acquire(client, &io, &io_cap) || io_cap < 1024u)
    {
        return false;
    }

    Smb2Header hdr{};
    hdr.command = kCmdCreate;
    hdr.credits = 1u;
    hdr.message_id = client->next_message_id++;
    hdr.session_id = client->session_id;
    hdr.tree_id = client->tree_id;
    if (!Smb2EncodeHeader(hdr, io, io_cap))
    {
        return false;
    }

    const usize name_off = kSmb2HeaderBytes + 56u; // 120
    usize name_bytes = 0u;
    if (!AsciiToUtf16Le(name, name_chars, false, io + name_off, io_cap - name_off, &name_bytes))
    {
        return false;
    }

    u8* body = io + kSmb2HeaderBytes;
    ZeroBytes(body, 56u);
    StoreLe16(body, 57u);     // StructureSize
    StoreLe32(body + 4u, 2u); // ImpersonationLevel = Impersonation
    StoreLe32(body + 24u, desired_access);
    StoreLe32(body + 28u, file_attrs);
    StoreLe32(body + 32u, share_access);
    StoreLe32(body + 36u, create_disposition);
    StoreLe32(body + 40u, create_options);
    StoreLe16(body + 44u, static_cast<u16>(name_off));
    StoreLe16(body + 46u, static_cast<u16>(name_bytes));

    usize pkt_len = name_off + name_bytes;
    if (name_bytes == 0u)
    {
        // MS-SMB2 §2.2.13 requires at least 1 byte of Buffer (minimum structure size 57).
        io[pkt_len++] = 0u;
    }

    if (!SendSmb2Packet(client, io, pkt_len, false))
    {
        return false;
    }
    usize rx_len = 0u;
    Smb2Header rx_hdr{};
    if (!RecvSmb2Packet(client, hdr.message_id, io, io_cap, &rx_len, &rx_hdr))
    {
        return false;
    }
    if (rx_hdr.command != kCmdCreate || rx_hdr.status != kStatusSuccess)
    {
        return false;
    }
    return Smb2DecodeCreateResponse(io, rx_len, out);
}

bool Smb2Close(Smb2Client* client, const Smb2FileId& file_id)
{
    if (client == nullptr || !client->tree_connected)
    {
        return false;
    }
    Smb2IoBufLease io_lease{};
    u8* io = nullptr;
    usize io_cap = 0u;
    if (!io_lease.Acquire(client, &io, &io_cap) || io_cap < kSmb2HeaderBytes + 60u)
    {
        return false;
    }

    Smb2Header hdr{};
    hdr.command = kCmdClose;
    hdr.credits = 1u;
    hdr.message_id = client->next_message_id++;
    hdr.session_id = client->session_id;
    hdr.tree_id = client->tree_id;
    if (!Smb2EncodeHeader(hdr, io, io_cap))
    {
        return false;
    }

    u8* body = io + kSmb2HeaderBytes;
    ZeroBytes(body, 24u);
    StoreLe16(body, 24u);
    StoreLe64(body + 8u, file_id.persistent);
    StoreLe64(body + 16u, file_id.volatile_id);

    if (!SendSmb2Packet(client, io, kSmb2HeaderBytes + 24u, false))
    {
        return false;
    }
    usize rx_len = 0u;
    Smb2Header rx_hdr{};
    if (!RecvSmb2Packet(client, hdr.message_id, io, io_cap, &rx_len, &rx_hdr))
    {
        return false;
    }
    return rx_hdr.command == kCmdClose && rx_hdr.status == kStatusSuccess && rx_len >= kSmb2HeaderBytes + 60u &&
           LoadLe16(io + kSmb2HeaderBytes) == 60u;
}

bool Smb2Read(Smb2Client* client, const Smb2FileId& file_id, u64 offset, u8* out_buf, u32 max_len, u32* out_read)
{
    if (out_read != nullptr)
    {
        *out_read = 0u;
    }
    if (client == nullptr || !client->tree_connected || (max_len > 0u && out_buf == nullptr) || out_read == nullptr)
    {
        return false;
    }
    if (max_len == 0u)
    {
        return true;
    }

    Smb2IoBufLease io_lease{};

    u8* io = nullptr;
    usize io_cap = 0u;
    if (!io_lease.Acquire(client, &io, &io_cap) || io_cap < kSmb2HeaderBytes + 64u)
    {
        return false;
    }

    const u32 cap_limit =
        static_cast<u32>((io_cap > kSmb2HeaderBytes + 128u) ? (io_cap - kSmb2HeaderBytes - 128u) : 0u);
    u32 req_len = max_len;
    if (req_len > client->max_read_size)
    {
        req_len = client->max_read_size;
    }
    if (req_len > cap_limit)
    {
        req_len = cap_limit;
    }
    if (req_len == 0u)
    {
        return false;
    }

    Smb2Header hdr{};
    hdr.command = kCmdRead;
    hdr.credits = 1u;
    hdr.message_id = client->next_message_id++;
    hdr.session_id = client->session_id;
    hdr.tree_id = client->tree_id;
    if (!Smb2EncodeHeader(hdr, io, io_cap))
    {
        return false;
    }

    u8* body = io + kSmb2HeaderBytes;
    ZeroBytes(body, 49u);
    StoreLe16(body, 49u);
    body[2] = 0x50u; // Padding (offset 80)
    StoreLe32(body + 4u, req_len);
    StoreLe64(body + 8u, offset);
    StoreLe64(body + 16u, file_id.persistent);
    StoreLe64(body + 24u, file_id.volatile_id);

    if (!SendSmb2Packet(client, io, kSmb2HeaderBytes + 49u, false))
    {
        return false;
    }
    usize rx_len = 0u;
    Smb2Header rx_hdr{};
    if (!RecvSmb2Packet(client, hdr.message_id, io, io_cap, &rx_len, &rx_hdr))
    {
        return false;
    }
    if (rx_hdr.command != kCmdRead)
    {
        return false;
    }
    if (rx_hdr.status == kStatusEndOfFile)
    {
        *out_read = 0u;
        return true;
    }
    if (rx_hdr.status != kStatusSuccess)
    {
        return false;
    }

    const u8* data = nullptr;
    usize data_len = 0u;
    if (!Smb2DecodeReadResponse(io, rx_len, &data, &data_len))
    {
        return false;
    }
    if (data_len > max_len)
    {
        return false;
    }
    if (data_len > 0u)
    {
        CopyBytes(out_buf, data, data_len);
    }
    *out_read = static_cast<u32>(data_len);
    return true;
}

bool Smb2Write(Smb2Client* client, const Smb2FileId& file_id, u64 offset, const u8* data, u32 len, u32* out_written)
{
    if (out_written != nullptr)
    {
        *out_written = 0u;
    }
    if (client == nullptr || !client->tree_connected || (len > 0u && data == nullptr) || out_written == nullptr)
    {
        return false;
    }

    Smb2IoBufLease io_lease{};

    u8* io = nullptr;
    usize io_cap = 0u;
    if (!io_lease.Acquire(client, &io, &io_cap) || io_cap < kSmb2HeaderBytes + 64u)
    {
        return false;
    }

    const usize data_off = kSmb2HeaderBytes + 48u; // 112
    const u32 max_fit = static_cast<u32>((io_cap > data_off) ? (io_cap - data_off) : 0u);
    u32 chunk = len;
    if (chunk > client->max_write_size)
    {
        chunk = client->max_write_size;
    }
    if (chunk > max_fit)
    {
        chunk = max_fit;
    }
    if (chunk > kSmb2MaxPacketBytes - data_off)
    {
        chunk = static_cast<u32>(kSmb2MaxPacketBytes - data_off);
    }

    Smb2Header hdr{};
    hdr.command = kCmdWrite;
    hdr.credits = 1u;
    hdr.message_id = client->next_message_id++;
    hdr.session_id = client->session_id;
    hdr.tree_id = client->tree_id;
    if (!Smb2EncodeHeader(hdr, io, io_cap))
    {
        return false;
    }

    u8* body = io + kSmb2HeaderBytes;
    ZeroBytes(body, 48u);
    StoreLe16(body, 49u);
    StoreLe16(body + 2u, static_cast<u16>(data_off));
    StoreLe32(body + 4u, chunk);
    StoreLe64(body + 8u, offset);
    StoreLe64(body + 16u, file_id.persistent);
    StoreLe64(body + 24u, file_id.volatile_id);
    if (chunk > 0u)
    {
        CopyBytes(io + data_off, data, chunk);
    }

    const usize pkt_len = (chunk > 0u) ? (data_off + chunk) : (data_off + 1u);
    if (chunk == 0u)
    {
        io[data_off] = 0u;
    }
    if (!SendSmb2Packet(client, io, pkt_len, false))
    {
        return false;
    }
    usize rx_len = 0u;
    Smb2Header rx_hdr{};
    if (!RecvSmb2Packet(client, hdr.message_id, io, io_cap, &rx_len, &rx_hdr))
    {
        return false;
    }
    if (rx_hdr.command != kCmdWrite || rx_hdr.status != kStatusSuccess)
    {
        return false;
    }
    u32 written = 0u;
    if (!Smb2DecodeWriteResponse(io, rx_len, &written) || written > chunk)
    {
        *out_written = 0u;
        return false;
    }
    *out_written = written;
    return true;
}

bool Smb2QueryDirectory(Smb2Client* client, const Smb2FileId& dir_id, const char* pattern, bool restart,
                        Smb2DirEntryCallback cb, void* cookie, u32* out_count)
{
    if (out_count != nullptr)
    {
        *out_count = 0u;
    }
    if (client == nullptr || !client->tree_connected)
    {
        return false;
    }
    const char* pat = (pattern != nullptr && pattern[0] != '\0') ? pattern : "*";
    const usize pat_chars = LocalStrLen(pat);
    if (pat_chars > 64u)
    {
        return false;
    }

    Smb2IoBufLease io_lease{};

    u8* io = nullptr;
    usize io_cap = 0u;
    if (!io_lease.Acquire(client, &io, &io_cap) || io_cap < 1024u)
    {
        return false;
    }

    Smb2Header hdr{};
    hdr.command = kCmdQueryDirectory;
    hdr.credits = 1u;
    hdr.message_id = client->next_message_id++;
    hdr.session_id = client->session_id;
    hdr.tree_id = client->tree_id;
    if (!Smb2EncodeHeader(hdr, io, io_cap))
    {
        return false;
    }

    const usize pat_off = kSmb2HeaderBytes + 32u; // 96
    usize pat_bytes = 0u;
    if (!AsciiToUtf16Le(pat, pat_chars, false, io + pat_off, io_cap - pat_off, &pat_bytes))
    {
        return false;
    }

    const u32 out_buf_len =
        static_cast<u32>((io_cap - kSmb2HeaderBytes - 64u > 4096u) ? 4096u : (io_cap - kSmb2HeaderBytes - 64u));
    u8* body = io + kSmb2HeaderBytes;
    ZeroBytes(body, 32u);
    StoreLe16(body, 33u);
    body[2] = kFileInfoClassIdBothDir;
    body[3] = restart ? kQueryDirRestartScans : 0u;
    StoreLe64(body + 8u, dir_id.persistent);
    StoreLe64(body + 16u, dir_id.volatile_id);
    StoreLe16(body + 24u, static_cast<u16>(pat_off));
    StoreLe16(body + 26u, static_cast<u16>(pat_bytes));
    StoreLe32(body + 28u, out_buf_len);

    if (!SendSmb2Packet(client, io, pat_off + pat_bytes, false))
    {
        return false;
    }

    usize rx_len = 0u;
    Smb2Header rx_hdr{};
    if (!RecvSmb2Packet(client, hdr.message_id, io, io_cap, &rx_len, &rx_hdr))
    {
        return false;
    }
    if (rx_hdr.command != kCmdQueryDirectory)
    {
        return false;
    }
    if (rx_hdr.status == kStatusNoMoreFiles)
    {
        return true;
    }
    if (rx_hdr.status != kStatusSuccess)
    {
        return false;
    }

    const u8* buf = nullptr;
    usize buf_len = 0u;
    if (!Smb2DecodeQueryDirResponse(io, rx_len, &buf, &buf_len))
    {
        return false;
    }
    return Smb2ParseFileIdBothDirInfo(buf, buf_len, cb, cookie, out_count);
}

bool Smb2QueryStandardInfo(Smb2Client* client, const Smb2FileId& file_id, Smb2StandardInfo* out)
{
    if (client == nullptr || !client->tree_connected || out == nullptr)
    {
        return false;
    }
    *out = Smb2StandardInfo{};

    Smb2IoBufLease io_lease{};

    u8* io = nullptr;
    usize io_cap = 0u;
    if (!io_lease.Acquire(client, &io, &io_cap) || io_cap < kSmb2HeaderBytes + 64u)
    {
        return false;
    }

    Smb2Header hdr{};
    hdr.command = kCmdQueryInfo;
    hdr.credits = 1u;
    hdr.message_id = client->next_message_id++;
    hdr.session_id = client->session_id;
    hdr.tree_id = client->tree_id;
    if (!Smb2EncodeHeader(hdr, io, io_cap))
    {
        return false;
    }

    u8* body = io + kSmb2HeaderBytes;
    ZeroBytes(body, 41u);
    StoreLe16(body, 41u);
    body[2] = kInfoTypeFile;
    body[3] = kFileInfoClassStandard;
    StoreLe32(body + 4u, 24u); // FileStandardInformation is 24 bytes
    StoreLe64(body + 24u, file_id.persistent);
    StoreLe64(body + 32u, file_id.volatile_id);

    if (!SendSmb2Packet(client, io, kSmb2HeaderBytes + 41u, false))
    {
        return false;
    }

    usize rx_len = 0u;
    Smb2Header rx_hdr{};
    if (!RecvSmb2Packet(client, hdr.message_id, io, io_cap, &rx_len, &rx_hdr))
    {
        return false;
    }
    if (rx_hdr.command != kCmdQueryInfo || rx_hdr.status != kStatusSuccess)
    {
        return false;
    }

    const u8* buf = nullptr;
    usize buf_len = 0u;
    if (!Smb2DecodeQueryInfoResponse(io, rx_len, &buf, &buf_len) || buf == nullptr || buf_len < 24u)
    {
        return false;
    }

    out->allocation_size = LoadLe64(buf);
    out->end_of_file = LoadLe64(buf + 8u);
    out->number_of_links = LoadLe32(buf + 16u);
    out->delete_pending = (buf[20] != 0u);
    out->is_directory = (buf[21] != 0u);
    return true;
}

// ===========================================================================
// Bounded Mount Registry (`kSmb2MaxMounts = 4`) & VFS Dispatch Helpers
// ===========================================================================

u32 Smb2RegisterMount(const char* name, const char* mount_point, const char* server, const char* share,
                      Smb2Client& client, bool read_only)
{
    if (name == nullptr || name[0] == '\0' || mount_point == nullptr || mount_point[0] != '/' || !client.tree_connected)
    {
        return kSmb2InvalidHandle;
    }
    struct RegistryHold
    {
        RegistryHold() { duetos::net::NetfsSleepLockAcquire(g_smb2_registry_lock); }
        ~RegistryHold() { duetos::net::NetfsSleepLockRelease(g_smb2_registry_lock); }
        RegistryHold(const RegistryHold&) = delete;
        RegistryHold& operator=(const RegistryHold&) = delete;
    } registry_hold;
    for (u32 i = 0; i < kSmb2MaxMounts; ++i)
    {
        if (g_smb2_mounts[i].in_use &&
            (StrEq(g_smb2_mounts[i].name, name) || StrEq(g_smb2_mounts[i].mount_point, mount_point)))
        {
            return kSmb2InvalidHandle;
        }
    }
    for (u32 i = 0; i < kSmb2MaxMounts; ++i)
    {
        if (!g_smb2_mounts[i].in_use)
        {
            duetos::net::NetfsSleepLockAcquire(g_smb2_mount_locks[i]);
            g_smb2_mounts[i] = Smb2MountInfo{};
            g_smb2_mounts[i].in_use = true;
            g_smb2_mounts[i].read_only = read_only;
            CopyStrCapped(g_smb2_mounts[i].name, sizeof(g_smb2_mounts[i].name), name);
            CopyStrCapped(g_smb2_mounts[i].mount_point, sizeof(g_smb2_mounts[i].mount_point), mount_point);
            CopyStrCapped(g_smb2_mounts[i].server, sizeof(g_smb2_mounts[i].server), server);
            CopyStrCapped(g_smb2_mounts[i].share, sizeof(g_smb2_mounts[i].share), share);
            g_smb2_mounts[i].client = client;
            // The slot owns its wire buffer; a caller-supplied io_buf may not
            // outlive the registration, and no two mounts may share one.
            g_smb2_mounts[i].client.io_buf = g_smb2_mount_io_bufs[i];
            g_smb2_mounts[i].client.io_buf_cap = sizeof(g_smb2_mount_io_bufs[i]);
            // Move semantics: the mount slot now owns the session; retire the
            // caller's copy so no second live copy of the keys remains.
            Smb2ClientWipeKeys(&client);
            client.session_id = 0u;
            client.tree_id = 0u;
            client.negotiated = false;
            ++g_smb2_mount_count;
            const u32 handle = (++g_smb2_mount_gens[i] << kSmb2HandleSlotBits) | (i + 1u);
            g_smb2_mount_handles[i] = handle;
            duetos::net::NetfsSleepLockRelease(g_smb2_mount_locks[i]);
            return handle;
        }
    }
    return kSmb2InvalidHandle;
}

bool Smb2UnregisterMount(u32 handle)
{
    u32 idx = 0u;
    if (!Smb2HandleSlot(handle, &idx))
    {
        return false;
    }
    // Waits for an in-flight call on the slot before wiping its session. A
    // listing stops after its current RPC. The registry lock keeps the slot's
    // handle as it is between the two checks.
    duetos::net::NetfsSleepLockAcquire(g_smb2_registry_lock);
    duetos::net::NetfsFlagSet(g_smb2_mount_going_away[idx],
                              g_smb2_mounts[idx].in_use && g_smb2_mount_handles[idx] == handle);
    duetos::net::NetfsSleepLockAcquire(g_smb2_mount_locks[idx]);
    // A stale handle (an earlier generation of this slot) unregisters nothing.
    const bool was_in_use = g_smb2_mounts[idx].in_use && g_smb2_mount_handles[idx] == handle;
    if (was_in_use)
    {
        Smb2ClientWipeKeys(&g_smb2_mounts[idx].client);
        g_smb2_mounts[idx] = Smb2MountInfo{};
        g_smb2_mount_handles[idx] = 0u;
        if (g_smb2_mount_count > 0u)
        {
            --g_smb2_mount_count;
        }
    }
    duetos::net::NetfsFlagSet(g_smb2_mount_going_away[idx], false);
    duetos::net::NetfsSleepLockRelease(g_smb2_mount_locks[idx]);
    duetos::net::NetfsSleepLockRelease(g_smb2_registry_lock);
    return was_in_use;
}

const Smb2MountInfo* Smb2GetMount(u32 handle)
{
    u32 idx = 0u;
    if (!Smb2HandleSlot(handle, &idx))
    {
        return nullptr;
    }
    return (g_smb2_mounts[idx].in_use && g_smb2_mount_handles[idx] == handle) ? &g_smb2_mounts[idx] : nullptr;
}

Smb2MountInfo* Smb2GetMountMut(u32 handle)
{
    u32 idx = 0u;
    if (!Smb2HandleSlot(handle, &idx))
    {
        return nullptr;
    }
    return (g_smb2_mounts[idx].in_use && g_smb2_mount_handles[idx] == handle) ? &g_smb2_mounts[idx] : nullptr;
}

bool Smb2MountReadOnly(u32 handle, bool* out_read_only)
{
    if (out_read_only == nullptr)
    {
        return false;
    }
    Smb2MountLease lease;
    const Smb2MountInfo* m = lease.Acquire(handle);
    if (m == nullptr)
    {
        return false;
    }
    *out_read_only = m->read_only;
    return true;
}

u32 Smb2MountCount()
{
    return g_smb2_mount_count;
}

void Smb2ResetMounts()
{
    duetos::net::NetfsSleepLockAcquire(g_smb2_registry_lock);
    for (u32 i = 0; i < kSmb2MaxMounts; ++i)
    {
        duetos::net::NetfsSleepLockAcquire(g_smb2_mount_locks[i]);
        if (g_smb2_mounts[i].in_use)
        {
            Smb2ClientWipeKeys(&g_smb2_mounts[i].client);
            g_smb2_mounts[i] = Smb2MountInfo{};
        }
        g_smb2_mount_handles[i] = 0u;
        duetos::net::NetfsSleepLockRelease(g_smb2_mount_locks[i]);
    }
    g_smb2_mount_count = 0u;
    duetos::net::NetfsSleepLockRelease(g_smb2_registry_lock);
}

bool Smb2StatPath(u32 handle, const char* subpath, Smb2DirEntry* out)
{
    if (out == nullptr)
    {
        return false;
    }
    *out = Smb2DirEntry{};
    Smb2MountLease lease{};
    Smb2MountInfo* m = lease.Acquire(handle);
    if (m == nullptr)
    {
        return false;
    }

    char smb_path[256] = {};
    if (!PosixToSmb2Path(subpath, smb_path, sizeof(smb_path)))
    {
        return false;
    }

    Smb2CreateResult cr{};
    if (!Smb2Create(&m->client, smb_path, kAccessFileReadAttr | kAccessSynchronize, 0u,
                    kShareAccessRead | kShareAccessWrite | kShareAccessDelete, kDispositionOpen, 0u, &cr))
    {
        return false;
    }

    Smb2StandardInfo std_info{};
    const bool have_info = Smb2QueryStandardInfo(&m->client, cr.file_id, &std_info);
    (void)Smb2Close(&m->client, cr.file_id);

    // Extract basename for DirEntry::name.
    const char* base = smb_path;
    for (usize i = 0; smb_path[i] != '\0'; ++i)
    {
        if (smb_path[i] == '\\')
        {
            base = smb_path + i + 1u;
        }
    }
    CopyStrCapped(out->name, sizeof(out->name), base);
    out->attributes = cr.file_attributes;
    out->is_dir = have_info ? std_info.is_directory : ((cr.file_attributes & kFileAttrDirectory) != 0u);
    out->size_bytes = out->is_dir ? 0u : (have_info ? std_info.end_of_file : cr.end_of_file);
    return true;
}

i64 Smb2ReadFile(u32 handle, const char* subpath, u64 offset, u8* out_buf, usize max_bytes)
{
    if (max_bytes > 0u && out_buf == nullptr)
    {
        return -1;
    }
    Smb2MountLease lease{};
    Smb2MountInfo* m = lease.Acquire(handle);
    if (m == nullptr)
    {
        return -1;
    }
    char smb_path[256] = {};
    if (!PosixToSmb2Path(subpath, smb_path, sizeof(smb_path)) || smb_path[0] == '\0')
    {
        return -1;
    }

    Smb2CreateResult cr{};
    if (!Smb2Create(&m->client, smb_path, kAccessFileReadData | kAccessFileReadAttr | kAccessSynchronize, 0u,
                    kShareAccessRead | kShareAccessWrite | kShareAccessDelete, kDispositionOpen,
                    kCreateOptionNonDirectoryFile, &cr))
    {
        return -1;
    }

    usize total = 0u;
    bool ok = true;
    while (total < max_bytes)
    {
        if (offset > (~0ULL - total))
        {
            ok = false;
            break;
        }
        const u32 want = static_cast<u32>((max_bytes - total > 32768u) ? 32768u : (max_bytes - total));
        u32 got = 0u;
        if (!Smb2Read(&m->client, cr.file_id, offset + total, out_buf + total, want, &got) || got > want)
        {
            ok = false;
            break;
        }
        if (got == 0u)
        {
            break;
        }
        total += got;
    }
    (void)Smb2Close(&m->client, cr.file_id);
    // A chunk that fails after earlier chunks arrived is a short read: report
    // the bytes delivered; -1 only when nothing was read (BS7).
    return (ok || total > 0u) ? static_cast<i64>(total) : -1;
}

i64 Smb2WriteFile(u32 handle, const char* subpath, u64 offset, const u8* data, usize len, bool create_if_missing)
{
    if (len > 0u && data == nullptr)
    {
        return -1;
    }
    Smb2MountLease lease{};
    Smb2MountInfo* m = lease.Acquire(handle, /*require_writable=*/true);
    if (m == nullptr)
    {
        return -1;
    }
    char smb_path[256] = {};
    if (!PosixToSmb2Path(subpath, smb_path, sizeof(smb_path)) || smb_path[0] == '\0')
    {
        return -1;
    }

    Smb2CreateResult cr{};
    const u32 disp = create_if_missing ? kDispositionOpenIf : kDispositionOpen;
    if (!Smb2Create(&m->client, smb_path, kAccessFileWriteData | kAccessFileReadAttr | kAccessSynchronize,
                    kFileAttrNormal, kShareAccessRead | kShareAccessWrite, disp, kCreateOptionNonDirectoryFile, &cr))
    {
        return -1;
    }

    usize total = 0u;
    bool ok = true;
    while (total < len)
    {
        if (offset > (~0ULL - total))
        {
            ok = false;
            break;
        }
        const u32 want = static_cast<u32>((len - total > 32768u) ? 32768u : (len - total));
        u32 written = 0u;
        if (!Smb2Write(&m->client, cr.file_id, offset + total, data + total, want, &written) || written == 0u ||
            written > want)
        {
            ok = false;
            break;
        }
        total += written;
    }
    (void)Smb2Close(&m->client, cr.file_id);
    // Bytes the server acknowledged before a later chunk failed are in the
    // file: report them so the VFS commits the real size; -1 only when
    // nothing landed (BS7).
    return (ok || total > 0u) ? static_cast<i64>(total) : -1;
}

i32 Smb2ListDirStream(u32 handle, const char* subpath, Smb2DirEntryCallback cb, void* cookie)
{
    Smb2MountLease lease{};
    Smb2MountInfo* m = lease.Acquire(handle);
    if (m == nullptr)
    {
        return -1;
    }
    char smb_path[256] = {};
    if (!PosixToSmb2Path(subpath, smb_path, sizeof(smb_path)))
    {
        return -1;
    }

    Smb2CreateResult cr{};
    if (!Smb2Create(&m->client, smb_path, kAccessFileReadData | kAccessFileReadAttr | kAccessSynchronize, 0u,
                    kShareAccessRead | kShareAccessWrite | kShareAccessDelete, kDispositionOpen,
                    kCreateOptionDirectoryFile, &cr))
    {
        return -1;
    }

    struct FilterCtx
    {
        Smb2DirEntryCallback user_cb;
        void* user_cookie;
        u32 delivered;
        bool stopped;
    };
    FilterCtx fctx{cb, cookie, 0u, false};

    auto filter_cb = [](const Smb2DirEntry& entry, void* c) -> bool
    {
        auto* fc = static_cast<FilterCtx*>(c);
        // Filter out "." and ".." entries.
        if (entry.name[0] == '.' && (entry.name[1] == '\0' || (entry.name[1] == '.' && entry.name[2] == '\0')))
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

    bool ok = true;
    bool complete = false;
    // Page until STATUS_NO_MORE_FILES (BS27). A success reply with no entries
    // makes no progress, a server that never ends is cut off (NetfsListGuard,
    // kSmb2MaxDirPages), and an unregister stops the listing; all report an
    // incomplete listing (-1) instead of a silently truncated success count.
    duetos::net::NetfsListGuard list_guard(m->client.transport.monotonic_ticks, m->client.transport.ctx);
    for (u32 page = 0; page < kSmb2MaxDirPages && !fctx.stopped; ++page)
    {
        u32 parsed = 0u;
        if (!Smb2QueryDirectory(&m->client, cr.file_id, "*", page == 0u, filter_cb, &fctx, &parsed))
        {
            ok = false;
            break;
        }
        if (m->client.last_status == kStatusNoMoreFiles)
        {
            complete = true;
            break;
        }
        if (parsed == 0u || !list_guard.MayContinue(fctx.delivered) || lease.GoingAway())
        {
            break;
        }
    }

    (void)Smb2Close(&m->client, cr.file_id);
    return (ok && (complete || fctx.stopped)) ? static_cast<i32>(fctx.delivered) : -1;
}

i32 Smb2ListDir(u32 handle, const char* subpath, Smb2DirEntry* out_entries, u32 max_entries)
{
    if (max_entries > 0u && out_entries == nullptr)
    {
        return -1;
    }
    struct CollectCtx
    {
        Smb2DirEntry* out;
        u32 cap;
        u32 count;
    };
    CollectCtx cctx{out_entries, max_entries, 0u};
    auto collect_cb = [](const Smb2DirEntry& entry, void* c) -> bool
    {
        auto* cc = static_cast<CollectCtx*>(c);
        if (cc->count >= cc->cap)
        {
            return false;
        }
        cc->out[cc->count++] = entry;
        return cc->count < cc->cap;
    };
    const i32 rc = Smb2ListDirStream(handle, subpath, collect_cb, &cctx);
    return (rc < 0) ? -1 : static_cast<i32>(cctx.count);
}

// ===========================================================================
// Synthetic Loopback SMB2/SMB3 Server (Zero Heap)
// ===========================================================================

namespace
{

// Responses on the authenticated session are signed (MS-SMB2 sec. 3.3.4.1.1) unless
// `allow_sign` is false (rejections of requests whose own signature failed).
void LoopbackQueueResponse(Smb2LoopbackServer* srv, const Smb2Header& req_hdr, u32 status, u64 session_id, u32 tree_id,
                           const u8* body, usize body_len, bool update_preauth, bool allow_sign = true)
{
    const usize pkt_len = kSmb2HeaderBytes + body_len;
    if (srv->tx_len + kSmb2NetbiosHeaderBytes + pkt_len > sizeof(srv->tx_buf))
    {
        return;
    }

    // Test knob: answer this command asynchronously - `interim_count` unsigned
    // STATUS_PENDING interim responses, then the final response with the same
    // AsyncId (MS-SMB2 sec. 3.3.4.2).
    const bool go_async = srv->interim_count > 0u && req_hdr.command == srv->interim_command;
    const u64 async_id = go_async ? srv->next_async_id++ : 0u;
    if (go_async)
    {
        constexpr usize kInterimLen = kSmb2HeaderBytes + 9u;
        for (u8 i = 0; i < srv->interim_count; ++i)
        {
            if (srv->tx_len + kSmb2NetbiosHeaderBytes + kInterimLen + kSmb2NetbiosHeaderBytes + pkt_len >
                sizeof(srv->tx_buf))
            {
                return;
            }
            u8* iframe = srv->tx_buf + srv->tx_len;
            (void)Smb2EncodeNetbiosHeader(static_cast<u32>(kInterimLen), iframe);
            Smb2Header ih{};
            ih.credit_charge = req_hdr.credit_charge;
            ih.status = kStatusPending;
            ih.command = req_hdr.command;
            ih.credits = 1u;
            ih.flags = kSmb2FlagServerToRedir | kSmb2FlagAsyncCommand;
            ih.message_id = req_hdr.message_id;
            ih.async_id = (srv->interim_async_skew == 2u && i == 1u) ? async_id + 1u : async_id;
            ih.session_id = session_id;
            u8* ipkt = iframe + kSmb2NetbiosHeaderBytes;
            (void)Smb2EncodeHeader(ih, ipkt, kInterimLen);
            ZeroBytes(ipkt + kSmb2HeaderBytes, 9u);
            StoreLe16(ipkt + kSmb2HeaderBytes, 9u);
            srv->tx_len += kSmb2NetbiosHeaderBytes + kInterimLen;
        }
    }

    u8* frame = srv->tx_buf + srv->tx_len;
    (void)Smb2EncodeNetbiosHeader(static_cast<u32>(pkt_len), frame);
    u8* pkt = frame + kSmb2NetbiosHeaderBytes;

    Smb2Header resp{};
    resp.credit_charge = req_hdr.credit_charge;
    resp.status = status;
    resp.command = req_hdr.command;
    resp.credits = 1u;
    const bool final_async = go_async && srv->interim_async_skew != 3u;
    resp.flags = kSmb2FlagServerToRedir | (final_async ? kSmb2FlagAsyncCommand : 0u);
    resp.message_id = req_hdr.message_id;
    resp.process_id = req_hdr.process_id;
    resp.tree_id = tree_id;
    resp.async_id = (final_async && srv->interim_async_skew == 1u) ? async_id + 1u : async_id;
    resp.session_id = session_id;
    (void)Smb2EncodeHeader(resp, pkt, pkt_len);
    if (body_len > 0u && body != nullptr)
    {
        CopyBytes(pkt + kSmb2HeaderBytes, body, body_len);
    }

    if (allow_sign && srv->signing_active && session_id != 0u && session_id == srv->active_session_id &&
        !Smb2SignPacket(srv->signing_alg, srv->signing_key, pkt, pkt_len))
    {
        return;
    }
    if (update_preauth)
    {
        Smb2PreauthHashUpdate(srv->preauth_hash, pkt, pkt_len);
    }
    srv->tx_len += kSmb2NetbiosHeaderBytes + pkt_len;
}

void LoopbackSendError(Smb2LoopbackServer* srv, const Smb2Header& req_hdr, u32 status)
{
    u8 err_body[9] = {};
    StoreLe16(err_body, 9u);
    LoopbackQueueResponse(srv, req_hdr, status, req_hdr.session_id, req_hdr.tree_id, err_body, sizeof(err_body), false);
}

i32 LoopbackFindFile(const Smb2LoopbackServer* srv, const char* path_bs)
{
    for (u32 i = 0; i < kLoopbackMaxFiles; ++i)
    {
        if (srv->files[i].in_use && StrIEq(srv->files[i].path, path_bs))
        {
            return static_cast<i32>(i);
        }
    }
    return -1;
}

Smb2LoopbackHandle* LoopbackFindHandle(Smb2LoopbackServer* srv, u64 persistent_id)
{
    for (u32 i = 0; i < 8u; ++i)
    {
        if (srv->handles[i].in_use && srv->handles[i].persistent_id == persistent_id)
        {
            return &srv->handles[i];
        }
    }
    return nullptr;
}

// On success writes SessionBaseKey (= ExportedSessionKey: KEY_EXCH is never
// negotiated by this server) into `out_session_key`.
bool LoopbackVerifyNtlmv2Auth(const Smb2LoopbackServer* srv, const u8* auth_msg, usize auth_len,
                              u8 out_session_key[kNtlmSessionKeyBytes])
{
    if (auth_len < 72u)
    {
        return false;
    }
    static constexpr u8 kSig[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0x00};
    if (!BytesEq(auth_msg, kSig, 8u) || LoadLe32(auth_msg + 8u) != kNtlmMsgAuthenticate)
    {
        return false;
    }

    const u16 nt_len = LoadLe16(auth_msg + 20u);
    const u32 nt_off = LoadLe32(auth_msg + 24u);
    const u16 dom_len = LoadLe16(auth_msg + 28u);
    const u32 dom_off = LoadLe32(auth_msg + 32u);
    const u16 usr_len = LoadLe16(auth_msg + 36u);
    const u32 usr_off = LoadLe32(auth_msg + 40u);

    if (nt_len < 48u || nt_off > auth_len || nt_len > auth_len - nt_off)
    {
        return false;
    }
    if (dom_off > auth_len || dom_len > auth_len - dom_off || usr_off > auth_len || usr_len > auth_len - usr_off)
    {
        return false;
    }

    char user[64] = {};
    char dom[64] = {};
    if (!Utf16LeToAscii(auth_msg + usr_off, usr_len, user, sizeof(user), nullptr) ||
        !Utf16LeToAscii(auth_msg + dom_off, dom_len, dom, sizeof(dom), nullptr))
    {
        return false;
    }
    if (!StrEq(user, srv->expected_user) || !StrEq(dom, srv->expected_domain))
    {
        return false;
    }

    // Recompute NTLMv2 NTProofStr independently.
    u8 rk[kMd5DigestBytes] = {};
    ScopeWipe wipe_rk{rk, sizeof(rk)};
    if (!Ntlmv2HashAscii(srv->expected_password, user, dom, rk))
    {
        return false;
    }

    const u8* client_proof = auth_msg + nt_off;
    const u8* temp = auth_msg + nt_off + kMd5DigestBytes;
    const usize temp_len = static_cast<usize>(nt_len) - kMd5DigestBytes;

    u8 expected_proof[kMd5DigestBytes] = {};
    ScopeWipe wipe_ep{expected_proof, sizeof(expected_proof)};
    HmacMd5Ctx hctx{};
    HmacMd5Init(hctx, rk, sizeof(rk));
    HmacMd5Update(hctx, srv->server_challenge, kNtlmChallengeBytes);
    HmacMd5Update(hctx, temp, temp_len);
    HmacMd5Final(hctx, expected_proof);

    if (!ConstTimeEqual(client_proof, expected_proof, kMd5DigestBytes))
    {
        return false;
    }

    // Loopback server does not advertise KEY_EXCH; reject unexpected KEY_EXCH or encrypted session key.
    const u16 enc_key_len = LoadLe16(auth_msg + 52u);
    const u32 auth_flags = LoadLe32(auth_msg + 60u);
    if ((auth_flags & kNtlmFlagKeyExch) != 0u || enc_key_len != 0u)
    {
        return false;
    }

    u8 sess_base_key[kNtlmSessionKeyBytes] = {};
    ScopeWipe wipe_sbk{sess_base_key, sizeof(sess_base_key)};
    HmacMd5(rk, sizeof(rk), expected_proof, sizeof(expected_proof), sess_base_key);

    // Verify MIC at offset 72..87 when present.
    if (auth_len >= 88u && srv->last_neg_ntlm_len > 0u && srv->last_chal_ntlm_len > 0u)
    {
        static constexpr u8 kZeros16[16] = {};
        u8 expected_mic[kNtlmMicBytes] = {};
        HmacMd5Ctx mctx{};
        HmacMd5Init(mctx, sess_base_key, sizeof(sess_base_key));
        HmacMd5Update(mctx, srv->last_neg_ntlm, srv->last_neg_ntlm_len);
        HmacMd5Update(mctx, srv->last_chal_ntlm, srv->last_chal_ntlm_len);
        HmacMd5Update(mctx, auth_msg, 72u);
        HmacMd5Update(mctx, kZeros16, 16u);
        HmacMd5Update(mctx, auth_msg + 88u, auth_len - 88u);
        HmacMd5Final(mctx, expected_mic);

        if (!ConstTimeEqual(auth_msg + 72u, expected_mic, kNtlmMicBytes))
        {
            return false;
        }
    }
    CopyBytes(out_session_key, sess_base_key, kNtlmSessionKeyBytes);
    return true;
}

SMB2_NOINLINE void LoopbackHandleQueryDir(Smb2LoopbackServer* srv, const Smb2Header& hdr, const u8* body,
                                          usize body_len)
{
    if (body_len < 32u || LoadLe16(body) != 33u)
    {
        LoopbackSendError(srv, hdr, kStatusInvalidParameter);
        return;
    }
    const u8 flags = body[3];
    const u64 fid = LoadLe64(body + 8u);
    Smb2LoopbackHandle* h = LoopbackFindHandle(srv, fid);
    if (h == nullptr || (h->file_idx >= 0 && !srv->files[h->file_idx].is_dir))
    {
        LoopbackSendError(srv, hdr, kStatusInvalidParameter);
        return;
    }
    if ((flags & kQueryDirRestartScans) != 0u)
    {
        h->dir_listed = false;
    }
    if (h->dir_listed)
    {
        LoopbackSendError(srv, hdr, kStatusNoMoreFiles);
        return;
    }
    h->dir_listed = true;

    const char* dir_prefix = (h->file_idx < 0) ? "" : srv->files[h->file_idx].path;
    const usize dir_prefix_len = LocalStrLen(dir_prefix);

    u8 resp[2048] = {};
    usize pos = 8u;
    usize prev_entry_pos = 0u;
    bool has_prev = false;

    auto append_dir_entry = [&](const char* name, bool is_dir, u64 size)
    {
        const usize nchars = LocalStrLen(name);
        const usize nbytes = nchars * 2u;
        usize rec_len = 104u + nbytes;
        rec_len = (rec_len + 7u) & ~static_cast<usize>(7u);
        if (pos + rec_len > sizeof(resp))
        {
            return;
        }
        if (has_prev)
        {
            StoreLe32(resp + prev_entry_pos, static_cast<u32>(pos - prev_entry_pos));
        }
        ZeroBytes(resp + pos, rec_len);
        StoreLe64(resp + pos + 40u, size);
        StoreLe64(resp + pos + 48u, size);
        StoreLe32(resp + pos + 56u, is_dir ? kFileAttrDirectory : kFileAttrNormal);
        StoreLe32(resp + pos + 60u, static_cast<u32>(nbytes));
        (void)AsciiToUtf16Le(name, nchars, false, resp + pos + 104u, nbytes, nullptr);
        prev_entry_pos = pos;
        has_prev = true;
        pos += rec_len;
    };

    append_dir_entry(".", true, 0u);
    append_dir_entry("..", true, 0u);

    for (u32 i = 0; i < kLoopbackMaxFiles; ++i)
    {
        if (!srv->files[i].in_use)
        {
            continue;
        }
        const char* p = srv->files[i].path;
        const char* child = nullptr;
        if (dir_prefix_len == 0u)
        {
            child = p;
        }
        else
        {
            bool pfx_match = true;
            for (usize k = 0; k < dir_prefix_len; ++k)
            {
                if (ToLowerAscii(p[k]) != ToLowerAscii(dir_prefix[k]))
                {
                    pfx_match = false;
                    break;
                }
            }
            if (pfx_match && p[dir_prefix_len] == '\\')
            {
                child = p + dir_prefix_len + 1u;
            }
        }
        if (child == nullptr || child[0] == '\0')
        {
            continue;
        }
        bool nested = false;
        for (usize k = 0; child[k] != '\0'; ++k)
        {
            if (child[k] == '\\')
            {
                nested = true;
                break;
            }
        }
        if (!nested)
        {
            append_dir_entry(child, srv->files[i].is_dir, srv->files[i].size);
        }
    }

    const usize data_len = pos - 8u;
    StoreLe16(resp, 9u);
    StoreLe16(resp + 2u, static_cast<u16>(kSmb2HeaderBytes + 8u));
    StoreLe32(resp + 4u, static_cast<u32>(data_len));
    LoopbackQueueResponse(srv, hdr, kStatusSuccess, hdr.session_id, hdr.tree_id, resp, pos, false);
}

// FSCTL_VALIDATE_NEGOTIATE_INFO server side (MS-SMB2 sec. 3.3.5.15.12): the
// request must repeat the client's NEGOTIATE exactly and select the same
// dialect, else the connection is "terminated" (unsigned ACCESS_DENIED here,
// which a signing client rejects).
SMB2_NOINLINE void LoopbackHandleIoctl(Smb2LoopbackServer* srv, const Smb2Header& hdr, const u8* pkt, usize pkt_len)
{
    const u8* body = pkt + kSmb2HeaderBytes;
    const usize body_len = pkt_len - kSmb2HeaderBytes;
    if (body_len < 56u || LoadLe16(body) != 57u || LoadLe32(body + 4u) != kFsctlValidateNegotiateInfo ||
        LoadLe32(body + 48u) != kIoctlFlagIsFsctl)
    {
        LoopbackSendError(srv, hdr, kStatusNotSupported);
        return;
    }
    u8 err_body[9] = {};
    StoreLe16(err_body, 9u);
    if (srv->negotiated_dialect == kDialectSmb311)
    {
        LoopbackQueueResponse(srv, hdr, kStatusAccessDenied, hdr.session_id, hdr.tree_id, err_body, sizeof(err_body),
                              false, false);
        return;
    }
    if (srv->validate_negotiate_reject_status != 0u)
    {
        LoopbackSendError(srv, hdr, srv->validate_negotiate_reject_status); // signed, like a real pre-3.0 server
        return;
    }
    const u32 in_off = LoadLe32(body + 24u);
    const u32 in_len = LoadLe32(body + 28u);
    bool ok = in_len >= 24u && Smb2ValidateSlice(pkt_len, in_off, in_len, kSmb2HeaderBytes + 56u);
    const u8* in = pkt + in_off;
    u16 dcount = 0u;
    if (ok)
    {
        dcount = LoadLe16(in + 22u);
        ok = dcount > 0u && dcount <= 16u && 24u + static_cast<usize>(dcount) * 2u <= in_len &&
             LoadLe32(in) == srv->client_capabilities && BytesEq(in + 4u, srv->client_guid, 16u) &&
             LoadLe16(in + 20u) == srv->client_security_mode;
    }
    u16 chosen = 0u;
    for (u16 i = 0; ok && i < dcount; ++i)
    {
        const u16 d = LoadLe16(in + 24u + static_cast<usize>(i) * 2u);
        if (d <= srv->max_dialect && d > chosen)
        {
            chosen = d;
        }
    }
    if (!ok || chosen != srv->negotiated_dialect)
    {
        LoopbackQueueResponse(srv, hdr, kStatusAccessDenied, hdr.session_id, hdr.tree_id, err_body, sizeof(err_body),
                              false, false);
        return;
    }
    u8 resp[48u + kSmb2ValidateNegotiateRespBytes] = {};
    StoreLe16(resp, 49u);
    StoreLe32(resp + 4u, kFsctlValidateNegotiateInfo);
    StoreLe64(resp + 8u, ~0ULL);
    StoreLe64(resp + 16u, ~0ULL);
    StoreLe32(resp + 32u, static_cast<u32>(kSmb2HeaderBytes + 48u)); // OutputOffset
    StoreLe32(resp + 36u, kSmb2ValidateNegotiateRespBytes);          // OutputCount
    u8* out = resp + 48u;
    StoreLe32(out, srv->server_capabilities);
    CopyBytes(out + 4u, srv->server_guid, 16u);
    StoreLe16(out + 20u, srv->security_mode);
    StoreLe16(out + 22u, srv->negotiated_dialect);
    LoopbackQueueResponse(srv, hdr, kStatusSuccess, hdr.session_id, hdr.tree_id, resp, sizeof(resp), false);
}

SMB2_NOINLINE void LoopbackHandlePacket(Smb2LoopbackServer* srv, u8* pkt, usize pkt_len)
{
    Smb2Header hdr{};
    if (!Smb2DecodeHeader(pkt, pkt_len, &hdr))
    {
        return;
    }
    const u8* body = pkt + kSmb2HeaderBytes;
    const usize body_len = pkt_len - kSmb2HeaderBytes;

    // MS-SMB2 sec. 3.3.5.2.4: on the signed session, verify a signed request; an
    // unsigned one is refused when either side required signing. Rejections go
    // out unsigned.
    if (srv->signing_active && hdr.session_id != 0u && hdr.session_id == srv->active_session_id)
    {
        const bool is_signed = (hdr.flags & kSmb2FlagSigned) != 0u;
        const bool required = srv->client_requires_signing || (srv->security_mode & kSecModeSigningRequired) != 0u;
        if ((is_signed && !Smb2VerifyPacketSignature(srv->signing_alg, srv->signing_key, pkt, pkt_len)) ||
            (!is_signed && required))
        {
            u8 err_body[9] = {};
            StoreLe16(err_body, 9u);
            LoopbackQueueResponse(srv, hdr, kStatusAccessDenied, hdr.session_id, hdr.tree_id, err_body,
                                  sizeof(err_body), false, false);
            return;
        }
    }

    if (hdr.command == kCmdNegotiate)
    {
        if (body_len < 36u || LoadLe16(body) != 36u)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        const u16 dcount = LoadLe16(body + 2u);
        if (36u + static_cast<usize>(dcount) * 2u > body_len)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        u16 chosen = 0u;
        for (u16 i = 0; i < dcount; ++i)
        {
            const u16 d = LoadLe16(body + 36u + static_cast<usize>(i) * 2u);
            if (d <= srv->max_dialect && d > chosen)
            {
                chosen = d;
            }
        }
        if (chosen == 0u)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        srv->negotiated_dialect = chosen;
        // A NEGOTIATE starts a new connection: drop the previous session.
        srv->authenticated = false;
        srv->tree_connected = false;
        srv->signing_active = false;
        srv->signing_alg = Smb2SigningAlg::kNone;
        VolatileZero(srv->signing_key, sizeof(srv->signing_key));
        srv->client_security_mode = LoadLe16(body + 4u);
        srv->client_capabilities = LoadLe32(body + 8u);
        CopyBytes(srv->client_guid, body + 12u, 16u);
        srv->client_dialect_count = (dcount > 16u) ? 16u : dcount;
        for (u16 i = 0; i < srv->client_dialect_count; ++i)
        {
            srv->client_dialects[i] = LoadLe16(body + 36u + static_cast<usize>(i) * 2u);
        }
        ZeroBytes(srv->preauth_hash, sizeof(srv->preauth_hash));
        const bool is_311 = (chosen == kDialectSmb311);
        if (is_311)
        {
            Smb2PreauthHashUpdate(srv->preauth_hash, pkt, pkt_len);
        }

        u8 resp[128] = {};
        StoreLe16(resp, 65u);
        StoreLe16(resp + 2u, srv->security_mode); // SecurityMode
        StoreLe16(resp + 4u, chosen);
        CopyBytes(resp + 8u, srv->server_guid, 16u);
        StoreLe32(resp + 24u, srv->server_capabilities);
        StoreLe32(resp + 28u, 65536u);
        StoreLe32(resp + 32u, 65536u);
        StoreLe32(resp + 36u, 65536u);
        StoreLe64(resp + 40u, srv->server_timestamp);
        usize rlen = 64u;
        if (is_311)
        {
            StoreLe16(resp + 6u, 1u); // NegotiateContextCount
            const u32 ctx_off = static_cast<u32>(kSmb2HeaderBytes + 64u);
            StoreLe32(resp + 60u, ctx_off);
            StoreLe16(resp + rlen, kNegCtxPreauthIntegrity);
            StoreLe16(resp + rlen + 2u, 38u);
            StoreLe32(resp + rlen + 4u, 0u);
            rlen += 8u;
            StoreLe16(resp + rlen, 1u);
            StoreLe16(resp + rlen + 2u, 32u);
            StoreLe16(resp + rlen + 4u, kPreauthHashSha512);
            rlen += 6u;
            for (u32 i = 0; i < 32u; ++i)
            {
                resp[rlen++] = static_cast<u8>(0x5Au ^ i);
            }
        }
        LoopbackQueueResponse(srv, hdr, kStatusSuccess, 0u, 0u, resp, rlen, is_311);
        return;
    }

    if (hdr.command == kCmdSessionSetup)
    {
        if (body_len < 24u || LoadLe16(body) != 25u)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        const u16 sec_off = LoadLe16(body + 12u);
        const u16 sec_len = LoadLe16(body + 14u);
        if (!Smb2ValidateSlice(pkt_len, sec_off, sec_len, kSmb2HeaderBytes + 24u))
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        const bool is_311 = (srv->negotiated_dialect == kDialectSmb311);
        if (is_311)
        {
            Smb2PreauthHashUpdate(srv->preauth_hash, pkt, pkt_len);
        }
        srv->client_requires_signing = (body[3] & kSecModeSigningRequired) != 0u;

        const u8* ntlm = nullptr;
        usize ntlm_len = 0u;
        if (!SpnegoUnwrapToken(pkt + sec_off, sec_len, &ntlm, &ntlm_len) || ntlm == nullptr || ntlm_len < 12u)
        {
            LoopbackSendError(srv, hdr, kStatusLogonFailure);
            return;
        }
        const u32 msg_type = LoadLe32(ntlm + 8u);
        if (msg_type == kNtlmMsgNegotiate)
        {
            if (ntlm_len <= sizeof(srv->last_neg_ntlm))
            {
                CopyBytes(srv->last_neg_ntlm, ntlm, ntlm_len);
                srv->last_neg_ntlm_len = ntlm_len;
            }
            usize chal_len = 0u;
            if (!NtlmBuildChallenge(kNtlmDefaultClientFlags & ~kNtlmFlagKeyExch, srv->server_challenge,
                                    srv->expected_domain, "DUETSRV", srv->server_timestamp, true, srv->last_chal_ntlm,
                                    sizeof(srv->last_chal_ntlm), &chal_len))
            {
                LoopbackSendError(srv, hdr, kStatusInvalidParameter);
                return;
            }
            srv->last_chal_ntlm_len = chal_len;

            u8 resp[768] = {};
            usize sp_len = 0u;
            if (!SpnegoWrapNegTokenResp(srv->last_chal_ntlm, chal_len, true, kSpnegoAcceptIncomplete, true, resp + 8u,
                                        sizeof(resp) - 8u, &sp_len))
            {
                LoopbackSendError(srv, hdr, kStatusInvalidParameter);
                return;
            }
            StoreLe16(resp, 9u);
            StoreLe16(resp + 4u, static_cast<u16>(kSmb2HeaderBytes + 8u));
            StoreLe16(resp + 6u, static_cast<u16>(sp_len));
            srv->active_session_id = 0x0000100000000001ULL;
            LoopbackQueueResponse(srv, hdr, kStatusMoreProcessingRequired, srv->active_session_id, 0u, resp,
                                  8u + sp_len, is_311);
            return;
        }
        if (msg_type == kNtlmMsgAuthenticate)
        {
            u8 session_key[kNtlmSessionKeyBytes] = {};
            ScopeWipe wipe_session_key{session_key, sizeof(session_key)};
            if (!LoopbackVerifyNtlmv2Auth(srv, ntlm, ntlm_len, session_key))
            {
                LoopbackSendError(srv, hdr, kStatusLogonFailure);
                return;
            }
            // 3.1.1: the preauth hash now includes this final request (hashed above).
            if (!Smb2DeriveSigningKey(srv->negotiated_dialect, session_key, srv->preauth_hash, srv->signing_key,
                                      &srv->signing_alg))
            {
                LoopbackSendError(srv, hdr, kStatusInvalidParameter);
                return;
            }
            srv->signing_active = true;
            srv->authenticated = true;
            u8 resp[64] = {};
            usize sp_len = 0u;
            (void)SpnegoWrapNegTokenResp(nullptr, 0u, true, kSpnegoAcceptCompleted, false, resp + 8u, sizeof(resp) - 8u,
                                         &sp_len);
            StoreLe16(resp, 9u);
            StoreLe16(resp + 2u, srv->encrypt_data_session ? kSessionFlagEncryptData : static_cast<u16>(0u));
            StoreLe16(resp + 4u, static_cast<u16>(kSmb2HeaderBytes + 8u));
            StoreLe16(resp + 6u, static_cast<u16>(sp_len));
            // Per MS-SMB2 §3.2.5.3.1, final STATUS_SUCCESS SESSION_SETUP response is NOT hashed.
            // It is signed with the new session's key (mandatory for 3.1.1).
            LoopbackQueueResponse(srv, hdr, kStatusSuccess, srv->active_session_id, 0u, resp, 8u + sp_len, false);
            return;
        }
        LoopbackSendError(srv, hdr, kStatusLogonFailure);
        return;
    }

    if (hdr.command == kCmdEcho)
    {
        u8 resp[4] = {};
        StoreLe16(resp, 4u);
        LoopbackQueueResponse(srv, hdr, kStatusSuccess, hdr.session_id, hdr.tree_id, resp, 4u, false);
        return;
    }

    if (!srv->authenticated || hdr.session_id != srv->active_session_id)
    {
        LoopbackSendError(srv, hdr, kStatusAccessDenied);
        return;
    }

    if (hdr.command == kCmdLogoff)
    {
        u8 resp[4] = {};
        StoreLe16(resp, 4u);
        LoopbackQueueResponse(srv, hdr, kStatusSuccess, hdr.session_id, 0u, resp, 4u, false); // signed
        srv->authenticated = false;
        srv->tree_connected = false;
        srv->signing_active = false;
        srv->signing_alg = Smb2SigningAlg::kNone;
        VolatileZero(srv->signing_key, sizeof(srv->signing_key));
        return;
    }

    if (hdr.command == kCmdTreeConnect)
    {
        if (body_len < 8u || LoadLe16(body) != 9u)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        const u16 poff = LoadLe16(body + 4u);
        const u16 plen = LoadLe16(body + 6u);
        if (!Smb2ValidateSlice(pkt_len, poff, plen, kSmb2HeaderBytes + 8u))
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        char unc[128] = {};
        if (!Utf16LeToAscii(pkt + poff, plen, unc, sizeof(unc), nullptr) || !StrIEq(unc, srv->expected_share))
        {
            LoopbackSendError(srv, hdr, kStatusBadNetworkName);
            return;
        }
        srv->active_tree_id = 0x00000007u;
        srv->tree_connected = true;
        u8 resp[16] = {};
        StoreLe16(resp, 16u);
        resp[2] = 0x01u; // SMB2_SHARE_TYPE_DISK
        StoreLe32(resp + 4u, srv->encrypt_data_share ? kShareFlagEncryptData : 0u);
        StoreLe32(resp + 12u, 0x001F01FFu);
        LoopbackQueueResponse(srv, hdr, kStatusSuccess, hdr.session_id, srv->active_tree_id, resp, 16u, false);
        return;
    }

    if (!srv->tree_connected || hdr.tree_id != srv->active_tree_id)
    {
        LoopbackSendError(srv, hdr, kStatusBadNetworkName);
        return;
    }

    if (hdr.command == kCmdTreeDisconnect)
    {
        srv->tree_connected = false;
        u8 resp[4] = {};
        StoreLe16(resp, 4u);
        LoopbackQueueResponse(srv, hdr, kStatusSuccess, hdr.session_id, hdr.tree_id, resp, 4u, false);
        return;
    }

    if (hdr.command == kCmdCreate)
    {
        if (body_len < 56u || LoadLe16(body) != 57u)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        const u32 disp = LoadLe32(body + 36u);
        const u32 opts = LoadLe32(body + 40u);
        const u16 noff = LoadLe16(body + 44u);
        const u16 nlen = LoadLe16(body + 46u);
        if (nlen > 0u && !Smb2ValidateSlice(pkt_len, noff, nlen, kSmb2HeaderBytes + 56u))
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        char path[64] = {};
        if (nlen > 0u && !Utf16LeToAscii(pkt + noff, nlen, path, sizeof(path), nullptr))
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }

        i32 fidx = -1;
        bool is_dir = false;
        u64 size = 0u;
        if (path[0] == '\0')
        {
            fidx = -1;
            is_dir = true;
            size = 0u;
        }
        else
        {
            fidx = LoopbackFindFile(srv, path);
            if (fidx < 0)
            {
                if (disp == kDispositionCreate || disp == kDispositionOpenIf || disp == kDispositionOverwriteIf)
                {
                    const bool want_dir = (opts & kCreateOptionDirectoryFile) != 0u;
                    for (u32 i = 0; i < kLoopbackMaxFiles; ++i)
                    {
                        if (!srv->files[i].in_use)
                        {
                            srv->files[i] = Smb2LoopbackFile{};
                            srv->files[i].in_use = true;
                            srv->files[i].is_dir = want_dir;
                            CopyStrCapped(srv->files[i].path, sizeof(srv->files[i].path), path);
                            fidx = static_cast<i32>(i);
                            break;
                        }
                    }
                }
                if (fidx < 0)
                {
                    LoopbackSendError(srv, hdr, kStatusObjectNameNotFound);
                    return;
                }
            }
            is_dir = srv->files[fidx].is_dir;
            size = srv->files[fidx].size;
        }

        if ((opts & kCreateOptionDirectoryFile) != 0u && !is_dir)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        if ((opts & kCreateOptionNonDirectoryFile) != 0u && is_dir)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }

        Smb2LoopbackHandle* slot = nullptr;
        for (u32 i = 0; i < 8u; ++i)
        {
            if (!srv->handles[i].in_use)
            {
                slot = &srv->handles[i];
                break;
            }
        }
        if (slot == nullptr)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        slot->in_use = true;
        slot->persistent_id = srv->next_file_id++;
        slot->file_idx = fidx;
        slot->dir_listed = false;

        u8 resp[88] = {};
        StoreLe16(resp, 89u);
        StoreLe32(resp + 4u, 1u); // FILE_OPENED
        StoreLe64(resp + 40u, size);
        StoreLe64(resp + 48u, size);
        StoreLe32(resp + 56u, is_dir ? kFileAttrDirectory : kFileAttrNormal);
        StoreLe64(resp + 64u, slot->persistent_id);
        StoreLe64(resp + 72u, slot->persistent_id ^ 0x55AAu);
        LoopbackQueueResponse(srv, hdr, kStatusSuccess, hdr.session_id, hdr.tree_id, resp, 88u, false);
        return;
    }

    if (hdr.command == kCmdClose)
    {
        if (body_len < 24u || LoadLe16(body) != 24u)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        const u64 fid = LoadLe64(body + 8u);
        Smb2LoopbackHandle* h = LoopbackFindHandle(srv, fid);
        if (h == nullptr)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        h->in_use = false;
        u8 resp[60] = {};
        StoreLe16(resp, 60u);
        LoopbackQueueResponse(srv, hdr, kStatusSuccess, hdr.session_id, hdr.tree_id, resp, 60u, false);
        return;
    }

    if (hdr.command == kCmdQueryInfo)
    {
        if (body_len < 40u || LoadLe16(body) != 41u)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        const u64 fid = LoadLe64(body + 24u);
        const Smb2LoopbackHandle* h = LoopbackFindHandle(srv, fid);
        if (h == nullptr)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        const bool is_dir = (h->file_idx < 0) ? true : srv->files[h->file_idx].is_dir;
        const u64 sz = (h->file_idx < 0 || is_dir) ? 0u : srv->files[h->file_idx].size;

        u8 resp[8u + 24u] = {};
        StoreLe16(resp, 9u);
        StoreLe16(resp + 2u, static_cast<u16>(kSmb2HeaderBytes + 8u));
        StoreLe32(resp + 4u, 24u);
        StoreLe64(resp + 8u, sz);
        StoreLe64(resp + 16u, sz);
        StoreLe32(resp + 24u, 1u);
        resp[28] = 0u;
        resp[29] = is_dir ? 1u : 0u;
        LoopbackQueueResponse(srv, hdr, kStatusSuccess, hdr.session_id, hdr.tree_id, resp, sizeof(resp), false);
        return;
    }

    if (hdr.command == kCmdRead)
    {
        if (body_len < 48u || LoadLe16(body) != 49u)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        const u32 req_len = LoadLe32(body + 4u);
        const u64 off = LoadLe64(body + 8u);
        const u64 fid = LoadLe64(body + 16u);
        const Smb2LoopbackHandle* h = LoopbackFindHandle(srv, fid);
        if (h == nullptr || h->file_idx < 0 || srv->files[h->file_idx].is_dir)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        const Smb2LoopbackFile& f = srv->files[h->file_idx];
        if (off >= f.size)
        {
            LoopbackSendError(srv, hdr, kStatusEndOfFile);
            return;
        }
        u32 avail = f.size - static_cast<u32>(off);
        if (avail > req_len)
        {
            avail = req_len;
        }
        u8 resp[16u + kLoopbackMaxFileBytes] = {};
        StoreLe16(resp, 17u);
        resp[2] = static_cast<u8>(kSmb2HeaderBytes + 16u);
        StoreLe32(resp + 4u, avail);
        CopyBytes(resp + 16u, f.data + off, avail);
        LoopbackQueueResponse(srv, hdr, kStatusSuccess, hdr.session_id, hdr.tree_id, resp, 16u + avail, false);
        return;
    }

    if (hdr.command == kCmdWrite)
    {
        if (body_len < 48u || LoadLe16(body) != 49u)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        const u16 doff = LoadLe16(body + 2u);
        const u32 dlen = LoadLe32(body + 4u);
        const u64 off = LoadLe64(body + 8u);
        const u64 fid = LoadLe64(body + 16u);
        if (!Smb2ValidateSlice(pkt_len, doff, dlen, kSmb2HeaderBytes + 48u))
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        Smb2LoopbackHandle* h = LoopbackFindHandle(srv, fid);
        if (h == nullptr || h->file_idx < 0 || srv->files[h->file_idx].is_dir)
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        Smb2LoopbackFile& f = srv->files[h->file_idx];
        if (off > kLoopbackMaxFileBytes || dlen > (kLoopbackMaxFileBytes - off))
        {
            LoopbackSendError(srv, hdr, kStatusInvalidParameter);
            return;
        }
        CopyBytes(f.data + off, pkt + doff, dlen);
        const u32 end = static_cast<u32>(off + dlen);
        if (end > f.size)
        {
            f.size = end;
        }
        u8 resp[16] = {};
        StoreLe16(resp, 17u);
        StoreLe32(resp + 4u, dlen);
        LoopbackQueueResponse(srv, hdr, kStatusSuccess, hdr.session_id, hdr.tree_id, resp, 16u, false);
        return;
    }

    if (hdr.command == kCmdQueryDirectory)
    {
        LoopbackHandleQueryDir(srv, hdr, body, body_len);
        return;
    }

    if (hdr.command == kCmdIoctl)
    {
        LoopbackHandleIoctl(srv, hdr, pkt, pkt_len);
        return;
    }

    LoopbackSendError(srv, hdr, kStatusInvalidParameter);
}

i64 LoopbackTransportWrite(void* ctx, const u8* buf, u32 len)
{
    auto* srv = static_cast<Smb2LoopbackServer*>(ctx);
    if (srv == nullptr || buf == nullptr)
    {
        return -1;
    }
    if (srv->rx_len + len > sizeof(srv->rx_buf))
    {
        return -1;
    }
    CopyBytes(srv->rx_buf + srv->rx_len, buf, len);
    srv->rx_len += len;

    while (srv->rx_len >= kSmb2NetbiosHeaderBytes)
    {
        u32 plen = 0u;
        if (!Smb2DecodeNetbiosHeader(srv->rx_buf, &plen))
        {
            srv->rx_len = 0u;
            return -1;
        }
        const usize frame_len = kSmb2NetbiosHeaderBytes + static_cast<usize>(plen);
        if (srv->rx_len < frame_len)
        {
            break;
        }
        LoopbackHandlePacket(srv, srv->rx_buf + kSmb2NetbiosHeaderBytes, plen);
        const usize rem = srv->rx_len - frame_len;
        for (usize i = 0; i < rem; ++i)
        {
            srv->rx_buf[i] = srv->rx_buf[frame_len + i];
        }
        srv->rx_len = rem;
    }
    return static_cast<i64>(len);
}

i64 LoopbackTransportRead(void* ctx, u8* buf, u32 len)
{
    auto* srv = static_cast<Smb2LoopbackServer*>(ctx);
    if (srv == nullptr || buf == nullptr)
    {
        return -1;
    }
    if (srv->tx_pos >= srv->tx_len)
    {
        return 0;
    }
    const usize avail = srv->tx_len - srv->tx_pos;
    const usize take = (len < avail) ? len : avail;
    CopyBytes(buf, srv->tx_buf + srv->tx_pos, take);
    srv->tx_pos += take;
    if (srv->tx_pos == srv->tx_len)
    {
        srv->tx_pos = 0u;
        srv->tx_len = 0u;
    }
    return static_cast<i64>(take);
}

void EmitSelftestPass(const char* detail)
{
    arch::SerialWrite("[smb2-selftest] PASS (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
}

void EmitSelftestFail(const char* detail)
{
    arch::SerialWrite("[smb2-selftest] FAIL (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x5B02u);
}

Smb2LoopbackServer g_smb2_selftest_srv = {};

// Self-test tamper shim: forwards to the loopback transport and, while armed,
// flips the last byte of every queued READ response (its data, after the
// server signed it) to model an on-path rewrite.
struct SelftestTamper
{
    Smb2LoopbackServer* srv = nullptr;
    bool armed = false;
    u32 flipped = 0u;
};
SelftestTamper g_smb2_selftest_tamper = {};

i64 SelftestTamperWrite(void* ctx, const u8* buf, u32 len)
{
    auto* t = static_cast<SelftestTamper*>(ctx);
    const i64 n = LoopbackTransportWrite(t->srv, buf, len);
    Smb2LoopbackServer* srv = t->srv;
    if (n > 0 && t->armed && srv->tx_len > srv->tx_pos + kSmb2NetbiosHeaderBytes + kSmb2HeaderBytes &&
        LoadLe16(srv->tx_buf + srv->tx_pos + kSmb2NetbiosHeaderBytes + 12u) == kCmdRead)
    {
        srv->tx_buf[srv->tx_len - 1u] ^= 0x01u;
        ++t->flipped;
    }
    return n;
}

i64 SelftestTamperRead(void* ctx, u8* buf, u32 len)
{
    return LoopbackTransportRead(static_cast<SelftestTamper*>(ctx)->srv, buf, len);
}

void LoopbackResetInPlace(Smb2LoopbackServer* srv)
{
    if (srv == nullptr)
    {
        return;
    }
    ZeroBytes(reinterpret_cast<u8*>(srv), sizeof(*srv));
    static constexpr u8 kDefaultChal[kNtlmChallengeBytes] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    CopyBytes(srv->server_challenge, kDefaultChal, kNtlmChallengeBytes);
    srv->server_timestamp = 0x01DB123456789ABCuLL;
    srv->next_file_id = 100u;
    srv->security_mode = kSecModeSigningEnabled;
    srv->server_capabilities = 0x00000001u;
    srv->interim_command = 0xFFFFu;
    srv->next_async_id = 1u;
    for (u32 i = 0; i < 16u; ++i)
    {
        srv->server_guid[i] = static_cast<u8>(0x40u + i * 3u);
    }
    for (u32 i = 0; i < 8u; ++i)
    {
        srv->handles[i].file_idx = -1;
    }
}

} // namespace

void Smb2LoopbackInit(Smb2LoopbackServer* srv, u16 max_dialect, const char* user, const char* domain,
                      const char* password, const char* unc_share)
{
    if (srv == nullptr)
    {
        return;
    }
    LoopbackResetInPlace(srv);
    srv->max_dialect = max_dialect;
    CopyStrCapped(srv->expected_user, sizeof(srv->expected_user), user);
    CopyStrCapped(srv->expected_domain, sizeof(srv->expected_domain), domain);
    CopyStrCapped(srv->expected_password, sizeof(srv->expected_password), password);
    CopyStrCapped(srv->expected_share, sizeof(srv->expected_share), unc_share);
}

bool Smb2LoopbackAddFile(Smb2LoopbackServer* srv, const char* path_bs, const u8* data, u32 len)
{
    if (srv == nullptr || path_bs == nullptr || path_bs[0] == '\0' || len > kLoopbackMaxFileBytes)
    {
        return false;
    }
    for (u32 i = 0; i < kLoopbackMaxFiles; ++i)
    {
        if (!srv->files[i].in_use)
        {
            srv->files[i] = Smb2LoopbackFile{};
            srv->files[i].in_use = true;
            srv->files[i].is_dir = false;
            CopyStrCapped(srv->files[i].path, sizeof(srv->files[i].path), path_bs);
            if (len > 0u && data != nullptr)
            {
                CopyBytes(srv->files[i].data, data, len);
            }
            srv->files[i].size = len;
            return true;
        }
    }
    return false;
}

bool Smb2LoopbackAddDir(Smb2LoopbackServer* srv, const char* path_bs)
{
    if (srv == nullptr || path_bs == nullptr || path_bs[0] == '\0')
    {
        return false;
    }
    for (u32 i = 0; i < kLoopbackMaxFiles; ++i)
    {
        if (!srv->files[i].in_use)
        {
            srv->files[i] = Smb2LoopbackFile{};
            srv->files[i].in_use = true;
            srv->files[i].is_dir = true;
            CopyStrCapped(srv->files[i].path, sizeof(srv->files[i].path), path_bs);
            return true;
        }
    }
    return false;
}

Smb2Transport Smb2LoopbackTransport(Smb2LoopbackServer* srv)
{
    return Smb2Transport{&LoopbackTransportRead, &LoopbackTransportWrite, srv};
}

// ===========================================================================
// Boot-Time Self-Test
// ===========================================================================

SMB2_NOINLINE void Smb2SelfTest()
{
    // 1. Verify RFC 1320 MD4("abc") and RFC 2202 HMAC-MD5 Case 2 ("Jefe").
    {
        static constexpr u8 kMd4AbcExp[16] = {0xA4, 0x48, 0x01, 0x7A, 0xAF, 0x21, 0xD8, 0x52,
                                              0x5F, 0xC1, 0x0A, 0xE8, 0x7A, 0xA6, 0x72, 0x9D};
        u8 d[16] = {};
        Md4Hash(reinterpret_cast<const u8*>("abc"), 3u, d);
        if (!BytesEq(d, kMd4AbcExp, 16u))
        {
            EmitSelftestFail("md4-rfc1320");
            return;
        }

        static constexpr u8 kHmacExp[16] = {0x75, 0x0C, 0x78, 0x3E, 0x6A, 0xB0, 0xB5, 0x03,
                                            0xEA, 0xA8, 0x6E, 0x31, 0x0A, 0x5D, 0xB7, 0x38};
        HmacMd5(reinterpret_cast<const u8*>("Jefe"), 4u, reinterpret_cast<const u8*>("what do ya want for nothing?"),
                28u, d);
        if (!BytesEq(d, kHmacExp, 16u))
        {
            EmitSelftestFail("hmac-md5-rfc2202");
            return;
        }
        if (!duetos::crypto::AesCmacSelfTest())
        {
            EmitSelftestFail("aes-cmac-rfc4493");
            return;
        }
    }

    // 2. Drive full SMB 3.1.1 handshake + NTLMv2 + SHA-512 preauth + file/dir round-trip.
    const u32 baseline_mounts = Smb2MountCount();
    Smb2Client client{};
    u32 h = kSmb2InvalidHandle;
    struct SelftestGuard
    {
        Smb2Client* cli;
        u32* mount_h;
        ~SelftestGuard()
        {
            if (*mount_h != kSmb2InvalidHandle)
            {
                (void)Smb2UnregisterMount(*mount_h);
                *mount_h = kSmb2InvalidHandle;
            }
            Smb2ClientWipeKeys(cli);
            LoopbackResetInPlace(&g_smb2_selftest_srv);
        }
    };
    SelftestGuard guard{&client, &h};

    Smb2LoopbackInit(&g_smb2_selftest_srv, kDialectSmb311, "User", "Domain", "Password", "\\\\duetsrv\\public");
    static constexpr u8 kSeedData[] = "Hello DuetOS SMB3!";
    if (!Smb2LoopbackAddFile(&g_smb2_selftest_srv, "readme.txt", kSeedData, sizeof(kSeedData) - 1u) ||
        !Smb2LoopbackAddDir(&g_smb2_selftest_srv, "docs"))
    {
        EmitSelftestFail("loopback-seed");
        return;
    }

    Smb2ClientInit(&client, Smb2LoopbackTransport(&g_smb2_selftest_srv));
    if (!Smb2Negotiate(&client) || client.dialect != kDialectSmb311)
    {
        EmitSelftestFail("negotiate-311");
        return;
    }

    Smb2Credentials creds{};
    creds.username = "User";
    creds.domain = "Domain";
    creds.password = "Password";
    if (!Smb2SessionSetupNtlmv2(&client, creds))
    {
        EmitSelftestFail("ntlmv2-session-setup");
        return;
    }

    // Client and server SHA-512 preauth integrity hashes must match byte-for-byte.
    if (!BytesEq(client.preauth_hash, g_smb2_selftest_srv.preauth_hash, kSmb2PreauthHashBytes))
    {
        EmitSelftestFail("preauth-sha512-mismatch");
        return;
    }
    if (!client.signing_active || client.signing_alg != Smb2SigningAlg::kAesCmac ||
        !BytesEq(client.signing_key, g_smb2_selftest_srv.signing_key, kSmb2SigningKeyBytes))
    {
        EmitSelftestFail("smb311-signing-key");
        return;
    }

    if (!Smb2TreeConnect(&client, "\\\\duetsrv\\public") || !Smb2Echo(&client))
    {
        EmitSelftestFail("tree-connect-echo");
        return;
    }

    h = Smb2RegisterMount("selftest", "/smb/selftest", "duetsrv", "public", client, false);
    if (h == kSmb2InvalidHandle)
    {
        EmitSelftestFail("register-mount");
        return;
    }

    // Stat + Read + Write + Re-read + QueryDir via registry helpers.
    Smb2DirEntry st{};
    if (!Smb2StatPath(h, "/readme.txt", &st) || st.is_dir || st.size_bytes != (sizeof(kSeedData) - 1u))
    {
        EmitSelftestFail("stat-file");
        return;
    }

    u8 rbuf[64] = {};
    const i64 nread = Smb2ReadFile(h, "/readme.txt", 0u, rbuf, sizeof(rbuf));
    if (nread != static_cast<i64>(sizeof(kSeedData) - 1u) || !BytesEq(rbuf, kSeedData, sizeof(kSeedData) - 1u))
    {
        EmitSelftestFail("read-file");
        return;
    }

    // A READ response rewritten after signing must be rejected, not returned.
    {
        Smb2MountInfo* tm = Smb2GetMountMut(h);
        if (tm == nullptr)
        {
            EmitSelftestFail("tamper-mount");
            return;
        }
        const Smb2Transport saved = tm->client.transport;
        g_smb2_selftest_tamper = SelftestTamper{&g_smb2_selftest_srv, true, 0u};
        tm->client.transport = Smb2Transport{&SelftestTamperRead, &SelftestTamperWrite, &g_smb2_selftest_tamper};
        const i64 tampered = Smb2ReadFile(h, "/readme.txt", 0u, rbuf, sizeof(rbuf));
        const Smb2Error tamper_err = tm->client.last_error;
        g_smb2_selftest_tamper.armed = false;
        tm->client.transport = saved;
        if (tampered >= 0 || g_smb2_selftest_tamper.flipped == 0u || tamper_err != Smb2Error::kBadSignature)
        {
            EmitSelftestFail("tampered-read-accepted");
            return;
        }
    }

    static constexpr u8 kWriteData[] = "wave19-smb3-ok";
    const i64 nwr = Smb2WriteFile(h, "/docs/note.txt", 0u, kWriteData, sizeof(kWriteData) - 1u, true);
    const i64 nre = Smb2ReadFile(h, "/docs/note.txt", 0u, rbuf, sizeof(rbuf));
    if (nwr != static_cast<i64>(sizeof(kWriteData) - 1u) || nre != nwr ||
        !BytesEq(rbuf, kWriteData, sizeof(kWriteData) - 1u))
    {
        EmitSelftestFail("write-read-roundtrip");
        return;
    }

    u32 dir_count = 0u;
    auto count_cb = [](const Smb2DirEntry&, void* c) -> bool
    {
        ++(*static_cast<u32*>(c));
        return true;
    };
    const i32 listed = Smb2ListDirStream(h, "/", count_cb, &dir_count);
    if (listed < 2 || dir_count < 2u)
    {
        EmitSelftestFail("query-dir");
        return;
    }

    // Cleanly disconnect, logoff, and restore mount registry state.
    Smb2MountInfo* m = Smb2GetMountMut(h);
    const bool tear_ok = (m != nullptr) && Smb2TreeDisconnect(&m->client) && Smb2Logoff(&m->client);
    const bool unreg_ok = Smb2UnregisterMount(h);
    h = kSmb2InvalidHandle;
    Smb2ClientWipeKeys(&client);
    LoopbackResetInPlace(&g_smb2_selftest_srv);

    if (!tear_ok || !unreg_ok || Smb2MountCount() != baseline_mounts)
    {
        EmitSelftestFail("teardown-restore");
        return;
    }

    EmitSelftestPass("md4+hmac-md5+aes-cmac+ntlmv2+smb311-preauth+signing+tamper-reject+io+dir");
}

} // namespace duetos::net::smb2
