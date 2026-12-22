#pragma once

#include "util/types.h"

/*
 * DuetOS — ONC-RPC v2 (RFC 5531) / XDR (RFC 4506) + NFSv3 (RFC 1813) + MOUNT v3
 * Client Protocol & Bounded Mount Registry.
 *
 * Implements:
 *   - Overflow-free XDR encoder/decoder with strict 4-byte padding verification,
 *     boolean {0,1} enforcement, and bounded opaque/string lengths
 *   - ONC-RPC v2 CALL/REPLY framing with optional RFC 5531 §11 4-byte Record
 *     Marking (multi-fragment reassembly, bounded <= 64 KiB), XID matching,
 *     AUTH_NONE & AUTH_SYS codecs, and strict accept_stat/reject_stat checks
 *   - MOUNT v3 (`MNT`=1, `UMNT`=3) + NFSv3 (`NULL`=0, `GETATTR`=1, `LOOKUP`=3,
 *     `READ`=6, `WRITE`=7, `CREATE`=8, `REMOVE`=12, `READDIRPLUS`=17)
 *   - Transport callback abstraction (`NfsTransport`) matching `Smb2Transport`
 *   - Bounded NFS mount registry (`kNfsMaxMounts = 4`) & VFS-ready helpers
 *     with fail-closed path validation and read-only enforcement
 *   - Synthetic in-memory loopback NFSv3/MOUNTv3 server + `NfsSelfTest()`
 *
 * Zero heap allocation; every kernel stack frame strictly < 2048 B.
 */

namespace duetos::net::nfs
{

// ---------------------------------------------------------------------------
// Protocol & Safety Bounds
// ---------------------------------------------------------------------------

inline constexpr u32 kRpcVersion2 = 2u;
inline constexpr u32 kRpcRecordMarkBytes = 4u;
inline constexpr u32 kRpcRecordLastFragBit = 0x80000000u;
inline constexpr u32 kRpcRecordLenMask = 0x7FFFFFFFu;
inline constexpr u32 kRpcMaxRecordBytes = 65536u; // 64 KiB kernel safety bound
inline constexpr u32 kRpcMaxFragments = 64u;
inline constexpr u32 kRpcMaxAuthBodyBytes = 400u; // RFC 5531 §8.2
inline constexpr u32 kRpcMaxAuxGids = 16u;        // RFC 5531 Appendix A
inline constexpr u32 kRpcMaxMachineNameBytes = 64u;

inline constexpr u32 kNfsMaxFileHandleBytes = 64u; // RFC 1813 NFS3_FHSIZE
inline constexpr u32 kNfsCookieVerfBytes = 8u;     // RFC 1813 NFS3_COOKIEVERFSIZE
inline constexpr u32 kNfsCreateVerfBytes = 8u;     // RFC 1813 NFS3_CREATEVERFSIZE
inline constexpr u32 kNfsWriteVerfBytes = 8u;      // RFC 1813 NFS3_WRITEVERFSIZE
inline constexpr u32 kNfsMaxNameBytes = 256u;      // 255 chars + NUL
inline constexpr u32 kNfsMaxPathBytes = 256u;      // 255 chars + NUL
inline constexpr u32 kNfsWireMaxPathBytes = 1024u; // RFC 1813 MNTPATHLEN
inline constexpr u32 kNfsMaxMountAuthFlavors = 16u;
inline constexpr u32 kNfsMaxDirEntriesPerCall = 512u;
inline constexpr u32 kNfsMaxPathDepth = 16u;

inline constexpr u32 kNfsMaxMounts = 4u;
inline constexpr u32 kNfsInvalidHandle = 0u;

// ONC-RPC Message Types (RFC 5531 §9)
inline constexpr u32 kRpcMsgCall = 0u;
inline constexpr u32 kRpcMsgReply = 1u;

// ONC-RPC Reply Status (RFC 5531 §9)
inline constexpr u32 kRpcReplyAccepted = 0u;
inline constexpr u32 kRpcReplyDenied = 1u;

// ONC-RPC Accept Status (RFC 5531 §9)
inline constexpr u32 kRpcAcceptSuccess = 0u;
inline constexpr u32 kRpcAcceptProgUnavail = 1u;
inline constexpr u32 kRpcAcceptProgMismatch = 2u;
inline constexpr u32 kRpcAcceptProcUnavail = 3u;
inline constexpr u32 kRpcAcceptGarbageArgs = 4u;
inline constexpr u32 kRpcAcceptSystemErr = 5u;

// ONC-RPC Reject Status (RFC 5531 §9)
inline constexpr u32 kRpcRejectRpcMismatch = 0u;
inline constexpr u32 kRpcRejectAuthError = 1u;

// ONC-RPC Auth Status (RFC 5531 §9)
inline constexpr u32 kRpcAuthOk = 0u;
inline constexpr u32 kRpcAuthBadCred = 1u;
inline constexpr u32 kRpcAuthRejectedCred = 2u;
inline constexpr u32 kRpcAuthBadVerf = 3u;
inline constexpr u32 kRpcAuthRejectedVerf = 4u;
inline constexpr u32 kRpcAuthTooWeak = 5u;
inline constexpr u32 kRpcAuthInvalidResp = 6u;
inline constexpr u32 kRpcAuthFailed = 7u;

// ONC-RPC Auth Flavors (RFC 5531 §8.2)
inline constexpr u32 kAuthFlavorNone = 0u;
inline constexpr u32 kAuthFlavorSys = 1u;

// ONC-RPC Program & Version Numbers (RFC 1813)
inline constexpr u32 kNfsProgram = 100003u;
inline constexpr u32 kNfsVersion3 = 3u;
inline constexpr u32 kMountProgram = 100005u;
inline constexpr u32 kMountVersion3 = 3u;

// MOUNT v3 Procedures (RFC 1813 Appendix I)
inline constexpr u32 kMountProcNull = 0u;
inline constexpr u32 kMountProcMnt = 1u;
inline constexpr u32 kMountProcUmnt = 3u;

// NFSv3 Procedures (RFC 1813 §3)
inline constexpr u32 kNfsProcNull = 0u;
inline constexpr u32 kNfsProcGetAttr = 1u;
inline constexpr u32 kNfsProcLookup = 3u;
inline constexpr u32 kNfsProcRead = 6u;
inline constexpr u32 kNfsProcWrite = 7u;
inline constexpr u32 kNfsProcCreate = 8u;
inline constexpr u32 kNfsProcRemove = 12u;
inline constexpr u32 kNfsProcReadDirPlus = 17u;

// MOUNT v3 Status Codes (RFC 1813 Appendix I)
inline constexpr u32 kMnt3Ok = 0u;
inline constexpr u32 kMnt3ErrPerm = 1u;
inline constexpr u32 kMnt3ErrNoEnt = 2u;
inline constexpr u32 kMnt3ErrIo = 5u;
inline constexpr u32 kMnt3ErrAcces = 13u;
inline constexpr u32 kMnt3ErrNotDir = 20u;
inline constexpr u32 kMnt3ErrInval = 22u;
inline constexpr u32 kMnt3ErrNameTooLong = 63u;
inline constexpr u32 kMnt3ErrNotSupp = 10004u;
inline constexpr u32 kMnt3ErrServerFault = 10006u;

// NFSv3 Status Codes (RFC 1813 §2.6)
inline constexpr u32 kNfs3Ok = 0u;
inline constexpr u32 kNfs3ErrPerm = 1u;
inline constexpr u32 kNfs3ErrNoEnt = 2u;
inline constexpr u32 kNfs3ErrIo = 5u;
inline constexpr u32 kNfs3ErrAcces = 13u;
inline constexpr u32 kNfs3ErrExist = 17u;
inline constexpr u32 kNfs3ErrNotDir = 20u;
inline constexpr u32 kNfs3ErrIsDir = 21u;
inline constexpr u32 kNfs3ErrInval = 22u;
inline constexpr u32 kNfs3ErrFBig = 27u;
inline constexpr u32 kNfs3ErrNoSpc = 28u;
inline constexpr u32 kNfs3ErrRofs = 30u;
inline constexpr u32 kNfs3ErrNameTooLong = 63u;
inline constexpr u32 kNfs3ErrNotEmpty = 66u;
inline constexpr u32 kNfs3ErrStale = 70u;
inline constexpr u32 kNfs3ErrBadHandle = 10001u;
inline constexpr u32 kNfs3ErrBadCookie = 10003u;
inline constexpr u32 kNfs3ErrNotSupp = 10004u;
inline constexpr u32 kNfs3ErrTooSmall = 10005u;
inline constexpr u32 kNfs3ErrServerFault = 10006u;

// NFSv3 File Types (RFC 1813 §2.5 ftype3)
enum class NfsFileType : u32
{
    Regular = 1u,
    Directory = 2u,
    Block = 3u,
    Char = 4u,
    Symlink = 5u,
    Socket = 6u,
    Fifo = 7u,
};

// NFSv3 Write Stability (RFC 1813 §3.3.7 stable_how)
enum class NfsStableHow : u32
{
    Unstable = 0u,
    DataSync = 1u,
    FileSync = 2u,
};

// NFSv3 Create Mode (RFC 1813 §3.3.8 createmode3)
enum class NfsCreateMode : u32
{
    Unchecked = 0u,
    Guarded = 1u,
    Exclusive = 2u,
};

// ---------------------------------------------------------------------------
// Transport Abstraction (matches Smb2Transport / HttpTransport)
// ---------------------------------------------------------------------------

struct NfsTransport
{
    i64 (*read)(void* ctx, u8* buf, u32 len);
    i64 (*write)(void* ctx, const u8* buf, u32 len);
    void* ctx;
    /// Clock behind the listing time limit (100 Hz ticks). Optional: without it
    /// a listing has no time limit (loopback and test transports).
    u64 (*monotonic_ticks)(void* ctx) = nullptr;
    /// NfsUnregisterMount asks a call in flight not to retry any more. Optional.
    /// Called from another task than the call's, under a spinlock: only set a flag.
    void (*stop_retries)(void* ctx) = nullptr;
};

// ---------------------------------------------------------------------------
// XDR (RFC 4506) Encoder / Decoder
// ---------------------------------------------------------------------------

struct XdrWriter
{
    u8* buf = nullptr;
    usize cap = 0u;
    usize pos = 0u;
};

struct XdrReader
{
    const u8* buf = nullptr;
    usize len = 0u;
    usize pos = 0u;
};

void XdrWriterInit(XdrWriter* w, u8* buf, usize cap);
void XdrReaderInit(XdrReader* r, const u8* buf, usize len);
usize XdrReaderRemaining(const XdrReader* r);

bool XdrEncodeU32(XdrWriter* w, u32 value);
bool XdrEncodeI32(XdrWriter* w, i32 value);
bool XdrEncodeU64(XdrWriter* w, u64 value);
bool XdrEncodeI64(XdrWriter* w, i64 value);
bool XdrEncodeBool(XdrWriter* w, bool value);
bool XdrEncodeFixedOpaque(XdrWriter* w, const u8* data, usize len);
bool XdrEncodeOpaque(XdrWriter* w, const u8* data, usize len, u32 max_len);
bool XdrEncodeString(XdrWriter* w, const char* str, u32 max_len);
bool XdrEncodeStringN(XdrWriter* w, const char* str, usize len, u32 max_len);

bool XdrDecodeU32(XdrReader* r, u32* out);
bool XdrDecodeI32(XdrReader* r, i32* out);
bool XdrDecodeU64(XdrReader* r, u64* out);
bool XdrDecodeI64(XdrReader* r, i64* out);
bool XdrDecodeBool(XdrReader* r, bool* out);
bool XdrDecodeFixedOpaque(XdrReader* r, u8* out, usize len);
bool XdrDecodeOpaqueView(XdrReader* r, u32 max_len, const u8** out_data, u32* out_len);
bool XdrDecodeOpaqueCopy(XdrReader* r, u8* out, u32 out_cap, u32 max_len, u32* out_len);
bool XdrDecodeString(XdrReader* r, char* out, usize out_cap, u32 max_len, u32* out_len = nullptr);

// ---------------------------------------------------------------------------
// ONC-RPC v2 (RFC 5531) Framing & Authentication Structures
// ---------------------------------------------------------------------------

struct RpcAuthSys
{
    u32 stamp = 0u;
    char machine_name[kRpcMaxMachineNameBytes] = {};
    u32 uid = 0u;
    u32 gid = 0u;
    u32 gids[kRpcMaxAuxGids] = {};
    u32 gid_count = 0u;
};

struct RpcOpaqueAuthView
{
    u32 flavor = kAuthFlavorNone;
    const u8* body = nullptr;
    u32 body_len = 0u;
};

struct RpcCallHeader
{
    u32 xid = 0u;
    u32 program = 0u;
    u32 version = 0u;
    u32 procedure = 0u;
    u32 cred_flavor = kAuthFlavorNone;
    const u8* cred_body = nullptr;
    u32 cred_len = 0u;
    u32 verf_flavor = kAuthFlavorNone;
    const u8* verf_body = nullptr;
    u32 verf_len = 0u;
};

struct RpcReplyHeader
{
    u32 xid = 0u;
    u32 reply_stat = 0u;
    u32 accept_stat = 0u;
    u32 reject_stat = 0u;
    u32 auth_stat = 0u;
    u32 mismatch_low = 0u;
    u32 mismatch_high = 0u;
    RpcOpaqueAuthView verf = {};
};

bool RpcEncodeRecordMark(u32 frag_len, bool last_frag, u8 out[kRpcRecordMarkBytes]);
bool RpcDecodeRecordMark(const u8 hdr[kRpcRecordMarkBytes], u32* out_frag_len, bool* out_last_frag);

bool RpcEncodeAuthSysBody(const RpcAuthSys& auth, u8* out, usize out_cap, u32* out_len);
bool RpcDecodeAuthSysBody(const u8* body, u32 body_len, RpcAuthSys* out);

bool RpcEncodeOpaqueAuth(XdrWriter* w, u32 flavor, const u8* body, u32 body_len);
bool RpcDecodeOpaqueAuth(XdrReader* r, RpcOpaqueAuthView* out);

bool RpcEncodeCallHeader(XdrWriter* w, const RpcCallHeader& hdr);
bool RpcDecodeReplyHeader(XdrReader* r, RpcReplyHeader* out);

// ---------------------------------------------------------------------------
// NFSv3 (RFC 1813) Core Data Types
// ---------------------------------------------------------------------------

struct NfsTime3
{
    u32 seconds = 0u;
    u32 nseconds = 0u;
};

struct NfsFileHandle
{
    u8 data[kNfsMaxFileHandleBytes] = {};
    u32 len = 0u;
};

struct NfsFattr3
{
    NfsFileType type = NfsFileType::Regular;
    u32 mode = 0u;
    u32 nlink = 0u;
    u32 uid = 0u;
    u32 gid = 0u;
    u64 size = 0u;
    u64 used = 0u;
    u32 rdev_major = 0u;
    u32 rdev_minor = 0u;
    u64 fsid = 0u;
    u64 fileid = 0u;
    NfsTime3 atime = {};
    NfsTime3 mtime = {};
    NfsTime3 ctime = {};
};

struct NfsSattr3
{
    bool set_mode = false;
    u32 mode = 0u;
    bool set_uid = false;
    u32 uid = 0u;
    bool set_gid = false;
    u32 gid = 0u;
    bool set_size = false;
    u64 size = 0u;
    u32 atime_how = 0u; // 0=DONT_CHANGE, 1=SERVER_TIME, 2=CLIENT_TIME
    NfsTime3 atime = {};
    u32 mtime_how = 0u;
    NfsTime3 mtime = {};
};

struct NfsMountResult
{
    u32 status = 0u;
    NfsFileHandle root_fh = {};
    u32 auth_flavors[kNfsMaxMountAuthFlavors] = {};
    u32 auth_flavor_count = 0u;
};

struct NfsLookupResult
{
    u32 status = 0u;
    NfsFileHandle object_fh = {};
    bool has_obj_attrs = false;
    NfsFattr3 obj_attrs = {};
    bool has_dir_attrs = false;
    NfsFattr3 dir_attrs = {};
};

struct NfsReadResult
{
    u32 status = 0u;
    u32 count = 0u;
    bool eof = false;
    bool has_attrs = false;
    NfsFattr3 attrs = {};
};

struct NfsWriteResult
{
    u32 status = 0u;
    u32 count = 0u;
    NfsStableHow committed = NfsStableHow::Unstable;
    u8 verf[kNfsWriteVerfBytes] = {};
    bool has_attrs = false;
    NfsFattr3 attrs = {};
};

struct NfsCreateResult
{
    u32 status = 0u;
    bool has_fh = false;
    NfsFileHandle fh = {};
    bool has_attrs = false;
    NfsFattr3 attrs = {};
};

struct NfsDirEntry
{
    char name[kNfsMaxNameBytes] = {};
    u64 fileid = 0u;
    u64 cookie = 0u;
    bool has_attrs = false;
    NfsFattr3 attrs = {};
    bool has_fh = false;
    NfsFileHandle fh = {};
    bool is_dir = false;
    u64 size_bytes = 0u;
};

using NfsDirEntryCallback = bool (*)(const NfsDirEntry& entry, void* cookie);

bool NfsEncodeFileHandle(XdrWriter* w, const NfsFileHandle& fh);
bool NfsDecodeFileHandle(XdrReader* r, NfsFileHandle* out);
bool NfsEncodeFattr3(XdrWriter* w, const NfsFattr3& attr);
bool NfsDecodeFattr3(XdrReader* r, NfsFattr3* out);
bool NfsEncodeSattr3(XdrWriter* w, const NfsSattr3& sattr);
bool NfsDecodeSattr3(XdrReader* r, NfsSattr3* out);

// ---------------------------------------------------------------------------
// NFSv3 / MOUNT v3 Client Session State
// ---------------------------------------------------------------------------

struct NfsClient
{
    NfsTransport transport = {};
    NfsTransport mount_transport = {}; // optional; falls back to `transport` if unset
    NfsFileHandle root_fh = {};
    u32 auth_flavor = kAuthFlavorNone;
    RpcAuthSys auth_sys = {};
    u32 next_xid = 0u;
    bool mounted = false;
    bool use_record_marking = false;
    u32 last_reply_stat = 0u;
    u32 last_accept_stat = 0u;
    u32 last_reject_stat = 0u;
    u32 last_auth_stat = 0u;
    u32 last_mount_stat = 0u;
    u32 last_nfs_stat = 0u;

    /// Optional caller-supplied wire I/O scratch buffer (if nullptr, uses
    /// module-internal static `.bss` buffer so `NfsClient` stays small).
    u8* io_buf = nullptr;
    usize io_buf_cap = 0u;
};

void NfsClientInit(NfsClient* client, const NfsTransport& transport, bool use_record_marking = true);
void NfsClientSetMountTransport(NfsClient* client, const NfsTransport& mount_transport);
void NfsClientSetAuthNone(NfsClient* client);
bool NfsClientSetAuthSys(NfsClient* client, const RpcAuthSys& auth_sys);

// MOUNT v3 RPC Procedures
bool NfsMountNull(NfsClient* client);
bool NfsMountExport(NfsClient* client, const char* export_path, NfsMountResult* out = nullptr);
bool NfsUnmountExport(NfsClient* client, const char* export_path);

// NFSv3 RPC Procedures
bool NfsNull(NfsClient* client);
bool NfsGetAttr(NfsClient* client, const NfsFileHandle& fh, NfsFattr3* out);
bool NfsLookup(NfsClient* client, const NfsFileHandle& dir_fh, const char* name, NfsLookupResult* out);
bool NfsRead(NfsClient* client, const NfsFileHandle& fh, u64 offset, u8* out_buf, u32 max_len, NfsReadResult* out);
bool NfsWrite(NfsClient* client, const NfsFileHandle& fh, u64 offset, const u8* data, u32 len, NfsStableHow stable,
              NfsWriteResult* out);
bool NfsCreate(NfsClient* client, const NfsFileHandle& dir_fh, const char* name, NfsCreateMode mode,
               const NfsSattr3& sattr, const u8 create_verf[kNfsCreateVerfBytes], NfsCreateResult* out);
bool NfsRemove(NfsClient* client, const NfsFileHandle& dir_fh, const char* name);
bool NfsReadDirPlus(NfsClient* client, const NfsFileHandle& dir_fh, u64 cookie, u8 cookieverf[kNfsCookieVerfBytes],
                    u32 dircount, u32 maxcount, NfsDirEntryCallback cb, void* user_cookie, u64* out_last_cookie,
                    bool* out_eof, u32* out_count = nullptr);

// ---------------------------------------------------------------------------
// Bounded NFS Mount Registry (`kNfsMaxMounts = 4`) & VFS-Ready Helpers
// ---------------------------------------------------------------------------

struct NfsMountInfo
{
    bool in_use = false;
    bool read_only = false;
    u32 generation = 0u;
    char name[48] = {};
    char mount_point[64] = {};
    char server[64] = {};
    char export_path[128] = {};
    NfsClient client = {};
};

/// Register a mounted NFSv3 client in the bounded mount table.
/// Returns an opaque generation-tagged mount handle (slot + 1 in the low 3 bits,
/// a per-slot generation above), or `kNfsInvalidHandle` (0) on error. A handle
/// kept past `NfsUnregisterMount` never resolves to a later mount that reuses
/// the slot.
u32 NfsRegisterMount(const char* name, const char* mount_point, const char* server, const char* export_path,
                     const NfsClient& client, bool read_only = false);

/// Unregister an NFS mount slot. Waits for the call in flight on it (a
/// directory listing stops after its current RPC); later calls on the handle
/// fail. False for a stale handle. Task context (may sleep).
bool NfsUnregisterMount(u32 handle);

const NfsMountInfo* NfsGetMount(u32 handle);
NfsMountInfo* NfsGetMountMut(u32 handle);
u32 NfsMountCount();

/// Live handle of registry slot `slot` (`0..kNfsMaxMounts-1`), or
/// `kNfsInvalidHandle` if the slot is free or out of range. For enumeration.
u32 NfsMountHandleAt(u32 slot);
void NfsResetMounts();

/// VFS-ready helpers accepting POSIX-style mount-relative paths ("/", "/dir/file.txt").
bool NfsStatPath(u32 handle, const char* subpath, NfsDirEntry* out);
i64 NfsReadFile(u32 handle, const char* subpath, u64 offset, u8* out_buf, usize max_bytes);
i64 NfsWriteFile(u32 handle, const char* subpath, u64 offset, const u8* data, usize len, bool create_if_missing = true);
bool NfsCreateFile(u32 handle, const char* subpath, u32 mode = 0644u,
                   NfsCreateMode create_mode = NfsCreateMode::Unchecked);
bool NfsRemoveFile(u32 handle, const char* subpath);
i32 NfsListDirStream(u32 handle, const char* subpath, NfsDirEntryCallback cb, void* cookie);

// ---------------------------------------------------------------------------
// Synthetic In-Memory Loopback NFSv3 / MOUNT v3 Server (zero heap)
// ---------------------------------------------------------------------------

inline constexpr u32 kNfsLoopbackMaxEntries = 16u;
inline constexpr u32 kNfsLoopbackMaxFileBytes = 512u;
inline constexpr u32 kNfsLoopbackBufBytes = 8192u;

struct NfsLoopbackEntry
{
    bool in_use = false;
    bool is_dir = false;
    i32 parent_idx = 0; // -1 for root entry (slot 0)
    u32 generation = 0u;
    u64 fileid = 0u;
    u32 mode = 0u;
    u32 uid = 0u;
    u32 gid = 0u;
    u32 mtime_sec = 0u;
    char name[64] = {};
    u8 data[kNfsLoopbackMaxFileBytes] = {};
    u32 size = 0u;
};

struct NfsLoopbackServer
{
    char export_path[128] = {};
    bool use_record_marking = false;
    bool require_auth_sys = false;
    bool force_multi_fragment_reply = false;
    u32 active_mounts = 0u;
    u64 next_fileid = 0u;
    u8 dir_verf[kNfsCookieVerfBytes] = {};
    u8 write_verf[kNfsWriteVerfBytes] = {};
    NfsLoopbackEntry entries[kNfsLoopbackMaxEntries] = {};

    // Request/response framing buffers (kept in caller/static struct, never on stack).
    u8 rx_buf[kNfsLoopbackBufBytes] = {};
    usize rx_len = 0u;
    u8 req_buf[kNfsLoopbackBufBytes] = {};
    usize req_len = 0u;
    u8 tx_buf[kNfsLoopbackBufBytes] = {};
    usize tx_len = 0u;
    usize tx_pos = 0u;
    u8 reply_scratch[kNfsLoopbackBufBytes] = {};
};

void NfsLoopbackInit(NfsLoopbackServer* srv, const char* export_path, bool use_record_marking = true);
bool NfsLoopbackAddDir(NfsLoopbackServer* srv, const char* rel_path);
bool NfsLoopbackAddFile(NfsLoopbackServer* srv, const char* rel_path, const u8* data, u32 len);
NfsTransport NfsLoopbackTransport(NfsLoopbackServer* srv);

/// Boot-time self-test: verifies XDR bounds/padding, ONC-RPC v2 RM & AUTH_SYS,
/// MOUNT v3 MNT/UMNT, NFSv3 NULL/GETATTR/LOOKUP/READ/CREATE/WRITE/READDIRPLUS/
/// REMOVE, and bounded mount registry restore.
/// Emits `[nfs-selftest] PASS (...)` or `[nfs-selftest] FAIL (...)` + probe 0x2001.
void NfsSelfTest();

} // namespace duetos::net::nfs
