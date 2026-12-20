#pragma once

#include "crypto/sha256.h"
#include "fs/pkg_index.h"
#include "fs/pkg_manager.h"
#include "net/rdp_server.h"
#include "security/session_switch.h"
#include "util/types.h"

/*
 * DuetOS — In-OS `duet-pkg` VFS Backing Store, Deterministic DB Persistence,
 * and Kernel-Synchronized `PkgDatabase` + `SessionManager` + `RdpServerSession`
 * Operations Bridge (Wave 22).
 *
 * Design highlights:
 *   - Generic `PkgVfsBackendOps` vtable (`write_file`, `read_file`,
 *     `remove_file`, `ctx`) decoupling package storage from any single FS.
 *   - Built-in RamVol-backed default backend (`#if !defined(DUETOS_HOST_TEST)`)
 *     persisting staged files under `/var/pkg/stage/<name>`, committed payloads
 *     under `/var/pkg/db/<name>`, and the binary package database manifest at
 *     `/var/pkg/installed.db`, using atomic temp-sibling write + `RamVolRename`
 *     so live files are never truncated in-place on OOM/quota error.
 *   - Transactional `PkgStoreOps` adapter (`MakePkgStoreOps`) implementing
 *     `stage_write`, `commit` (re-verifying staged SHA-256 digests before
 *     commit), `rollback` (including `.bak-<name>` restore on mid-commit
 *     failure), and `erase`, wiring directly into `InstallFromPlan`,
 *     `UpgradePackage`, and `RemovePackage`.
 *   - Deterministic little-endian binary DB serialization (`SavePkgDatabase` /
 *     `LoadPkgDatabase` + pure buffer `SerializePkgDatabase` /
 *     `DeserializePkgDatabase`) protected by magic (`DPKG`), format version,
 *     exact byte-length checks, and IEEE 802.3 CRC-32 verification; fails
 *     closed with zero mutation to `*out_db` on any truncation, corruption, or
 *     CRC mismatch.
 *   - Sleeping-mutex-guarded (`sync::AdaptiveMutex` in kernel task context,
 *     `std::mutex` in host tests) global kernel state bridge in BSS (IRQs stay
 *     enabled across RamVol I/O and crypto, strictly zero stack allocations
 *     > 2 KiB, never logs while holding locks; callbacks must not re-enter the
 *     global bridge) powering the `pkg` and `rdp` kernel shell commands.
 */

namespace duetos::fs::pkg
{

inline constexpr char kPkgStageDir[] = "/var/pkg/stage";
inline constexpr char kPkgDbDir[] = "/var/pkg/db";
inline constexpr char kPkgInstalledDbPath[] = "/var/pkg/installed.db";

inline constexpr u32 kPkgDbMagic = 0x474B5044u; // "DPKG" in little-endian bytes
inline constexpr u16 kPkgDbFormatVersion = 1u;
inline constexpr u32 kPkgDbHeaderBytes = 24u;
inline constexpr u32 kPkgDbTrailerBytes = 4u;
inline constexpr u32 kPkgDbMaxSerializedBytes = 16384u;
inline constexpr u32 kPkgVfsMaxPayloadBytes = 65536u;
inline constexpr u32 kPkgVfsPathMax = 128u;

enum class PkgDbIoStatus : u8
{
    Ok = 0u,
    InvalidArgs = 1u,
    BufferTooSmall = 2u,
    BackendReadFailed = 3u,
    BackendWriteFailed = 4u,
    Truncated = 5u,
    BadMagic = 6u,
    UnsupportedVersion = 7u,
    CrcMismatch = 8u,
    CorruptPayload = 9u,
};

/// Generic VFS storage vtable used by `PkgVfsStore`, `SavePkgDatabase`,
/// and `LoadPkgDatabase`.
struct PkgVfsBackendOps
{
    bool (*write_file)(const char* path, const u8* data, u32 len, void* ctx);
    bool (*read_file)(const char* path, u8* out_buf, u32 out_cap, u32* out_len, void* ctx);
    bool (*remove_file)(const char* path, void* ctx);
    void* ctx;
};

/// Transactional staging/commit/rollback/erase state backing `PkgStoreOps`.
/// Allocate in static/BSS storage in kernel code (~2.3 KiB, exceeds the 2 KiB
/// kernel stack budget); bulk payload transfers use a BSS scratch buffer.
struct PkgVfsStore
{
    PkgVfsBackendOps backend;
    char staged_names[kMaxPkgEntries][kMaxPkgNameLen];
    u8 staged_sha256[kMaxPkgEntries][crypto::kSha256DigestBytes];
    u32 staged_lens[kMaxPkgEntries];
    bool had_prev_db[kMaxPkgEntries];
    u32 staged_count;
    u32 touched_count;
    u32 total_stages;
    u32 total_commits;
    u32 total_rollbacks;
    u32 total_erases;
};

/// Snapshot of the global RDP server + session bridge state for `rdp status`.
struct RdpStatusSnapshot
{
    net::rdp::RdpServerState state;
    bool suspended;
    u16 desktop_width;
    u16 desktop_height;
    net::rdp::RdpPixelFormat pixel_format;
    u32 bound_sid;
    u32 active_sid;
    u32 foreground_sid;
    u32 live_sessions;
    u64 pdus_processed;
    u64 tiles_sent;
    u64 input_events_forwarded;
    u64 frame_exports_blocked;
    net::rdp::RdpServerStatus live_access_status;
};

/// Strict package-name validator (matches `pkg_index.cpp`: `[a-z0-9][a-z0-9._-]*`,
/// length 1..31, rejecting any slash, backslash, or dot traversal).
bool IsValidPkgVfsName(const char* name);

/// Format `/var/pkg/stage/<pkg_name>` into `out_path[0..out_cap)`.
bool FormatPkgStagePath(const char* pkg_name, char* out_path, u32 out_cap);

/// Format `/var/pkg/stage/.bak-<pkg_name>` into `out_path[0..out_cap)`.
/// Leading `.` is forbidden in valid package names so backups can never
/// collide with staged package names (e.g. `"foo"` vs `"foo.bak"`).
bool FormatPkgBackupPath(const char* pkg_name, char* out_path, u32 out_cap);

/// Format `/var/pkg/db/<pkg_name>` into `out_path[0..out_cap)`.
bool FormatPkgDbPath(const char* pkg_name, char* out_path, u32 out_cap);

#if !defined(DUETOS_HOST_TEST)
/// Built-in RamVol-backed VFS backend storing files under `/var/pkg/*`.
PkgVfsBackendOps GetRamVolPkgBackend();
#endif

/// Default VFS backend: RamVol on bare-metal kernel, bounded BSS in-memory VFS
/// store under `DUETOS_HOST_TEST`.
PkgVfsBackendOps GetDefaultPkgVfsBackend();

/// Initialize/reset a `PkgVfsStore` bound to `backend`.
void InitPkgVfsStore(PkgVfsStore* store, const PkgVfsBackendOps& backend);

/// Return a `PkgStoreOps` adapter wired directly into `InstallFromPlan`,
/// `UpgradePackage`, and `RemovePackage`.
PkgStoreOps MakePkgStoreOps(PkgVfsStore* store);

/// Read `/var/pkg/db/<pkg.name>` from `store.backend` and verify its size and
/// constant-time SHA-256 digest against `pkg`.
bool VerifyPkgFileInStore(const PkgVfsStore& store, const InstalledPkg& pkg);

/// Deterministic little-endian serialization of `db` with magic, version, and
/// trailing IEEE 802.3 CRC-32.
PkgDbIoStatus SerializePkgDatabase(const PkgDatabase& db, u8* out_buf, u32 out_cap, u32* out_len);

/// Fail-closed deserialization of a binary DB blob into `*out_db`. Validates
/// header, length, CRC-32, and all entry fields BEFORE mutating `*out_db`, and
/// recomputes package refcounts and `db.count`.
PkgDbIoStatus DeserializePkgDatabase(const u8* data, u32 len, PkgDatabase* out_db);

/// Serialize `db` and write the verified blob to `path` via `backend`.
PkgDbIoStatus SavePkgDatabase(const PkgDatabase& db, const PkgVfsBackendOps& backend,
                              const char* path = kPkgInstalledDbPath);

/// Read `path` via `backend` and fail-closed deserialize into `*out_db`.
PkgDbIoStatus LoadPkgDatabase(PkgDatabase* out_db, const PkgVfsBackendOps& backend,
                              const char* path = kPkgInstalledDbPath);

/// Human-readable status string helpers.
const char* PkgDbIoStatusName(PkgDbIoStatus st);
const char* PkgMgrStatusName(PkgMgrStatus st);
const char* RdpServerStateName(net::rdp::RdpServerState st);
const char* RdpServerStatusName(net::rdp::RdpServerStatus st);

// ---------------------------------------------------------------------------
// AdaptiveMutex-guarded global kernel PkgDatabase + SessionManager +
// RdpServerSession bridge (task context only, IRQs enabled across VFS/crypto,
// all large state in BSS, never logs under lock, callbacks non-reentrant).
// ---------------------------------------------------------------------------

/// Idempotently initialize the global bridge if not yet initialized.
void GlobalPkgRdpOpsInit();

/// Reset the global bridge (optionally installing `custom_backend`; nullptr
/// uses `GetDefaultPkgVfsBackend()`). When `seed_default_session` is true,
/// seeds an initial active operator session (`sid=1`, `uid=0`, `"admin"`) with
/// full package and remote-desktop capabilities.
void GlobalPkgRdpOpsReset(const PkgVfsBackendOps* custom_backend = nullptr, bool seed_default_session = true);

// Session bridge controls
security::session::SessionStatus GlobalOpsCreateSession(u32 uid, u32 gid, const char* username, u64 cap_mask,
                                                        u64 cap_ceiling, u32 desktop_id, u32* out_sid);
security::session::SessionStatus GlobalOpsSwitchSession(u32 target_sid, bool auth_token_verified);
security::session::SessionStatus GlobalOpsLockActiveSession();
security::session::SessionStatus GlobalOpsLowerCapCeiling(u32 sid, u64 new_ceiling);
bool GlobalOpsHasActiveCapability(u64 required_caps);
u32 GlobalOpsActiveSessionId();

// Package bridge controls
u32 GlobalPkgCount();
bool GlobalPkgGetInstalledAt(u32 ordinal, InstalledPkg* out_pkg);
bool GlobalPkgFind(const char* name, InstalledPkg* out_pkg);
bool GlobalPkgVerify(const char* name, bool* out_found = nullptr);
PkgMgrStatus GlobalPkgSetPinned(const char* name, bool pinned);
/// Remove `name` (and, with `force_cascade`, its reverse-dependency closure). installed.db is
/// saved without the removed packages BEFORE any payload is erased, so the on-disk database never
/// names an erased payload: a failed save returns StoreCommitFailed with nothing erased and the
/// in-memory database unchanged. A payload whose erase fails afterwards stays on disk unnamed;
/// `out_orphaned_payloads` counts those (the removal itself still succeeded).
PkgMgrStatus GlobalPkgRemove(const char* name, bool force_cascade, u32* out_removed = nullptr,
                             u32* out_orphaned_payloads = nullptr);
/// Install `target_name` (and its dependencies) from an Ed25519-signed index. The signature is
/// checked against the compiled-in Package-domain release keys (security/release_keys.h), matched
/// on `key_id`; the caller supplies no trust anchor. Empty key table: IndexNotVerified.
PkgMgrStatus GlobalPkgInstallFromSignedIndex(const u8* index_data, u32 index_len, const u8 key_id[kPkgIndexKeyIdBytes],
                                             const u8 sig[kPkgIndexSigBytes], const char* target_name,
                                             PkgPayloadProvider provider, void* provider_ctx,
                                             u32* out_installed_count = nullptr);
/// Lab builds only (DUETOS_LAB_BUILD): installs the self-signed demo packages. Release builds
/// return PkgMgrStatus::LabOnly and carry no demo key.
PkgMgrStatus GlobalPkgDemoSeed(u32* out_installed_count = nullptr);
PkgDbIoStatus GlobalPkgSaveDb();
PkgDbIoStatus GlobalPkgLoadDb();

// RDP server bridge controls
RdpStatusSnapshot GlobalRdpStatus();
net::rdp::RdpServerStatus GlobalRdpInit(u16 width, u16 height,
                                        net::rdp::RdpPixelFormat fmt = net::rdp::RdpPixelFormat::Bgra32);
net::rdp::RdpServerStatus GlobalRdpBind(u32 sid, bool auth_verified);
net::rdp::RdpServerStatus GlobalRdpLock();
/// Unlock `sid` (or the foreground locked session when `sid == kInvalidSessionId`)
/// after verified authentication. Streaming remains suspended until explicitly
/// re-bound via `GlobalRdpBind(sid, true)`.
net::rdp::RdpServerStatus GlobalRdpUnlock(u32 sid, bool auth_verified);
void GlobalRdpClose();
net::rdp::RdpServerStatus GlobalRdpCheckAccess();

// Transport-facing half of the bridge: what the TCP listener (net/rdp_listener.h) drives. Each
// call takes the ops lock; a sink runs under it and must not re-enter GlobalPkg*/GlobalRdp*.

/// Feed one complete client PDU to the global session and collect its response.
net::rdp::RdpServerStatus GlobalRdpProcessPdu(const u8* in_pdu, usize in_len, u8* out_resp, usize out_cap,
                                              usize* out_len);
/// ChannelsJoined -> Active. AuthRequired unless an admin bound an unlocked, verified session.
net::rdp::RdpServerStatus GlobalRdpActivate();
/// Start of a transport connection: back to Disconnected, TLS refused at negotiation.
void GlobalRdpTransportBegin();
/// Route decoded client input (nullptr detaches).
void GlobalRdpSetInputSink(net::rdp::RdpInputSink sink, void* ctx);
net::rdp::RdpServerState GlobalRdpState();
/// Encode the tiles that differ between `prev_fb` and `curr_fb` (same geometry and stride).
net::rdp::RdpServerStatus GlobalRdpScanTiles(u8* prev_fb, const u8* curr_fb, u16 fb_w, u16 fb_h, u32 fb_stride_bytes,
                                             net::rdp::RdpTileSink sink, void* sink_ctx);

/// Wave 22 boot self-test exercising `PkgVfsStore` transactional staging/commit/
/// rollback/erase, `SavePkgDatabase`/`LoadPkgDatabase` CRC-32 tamper detection,
/// and global `RdpServerSession` bind/lock/close ops. Emits
/// `[pkg-rdp-ops-selftest] PASS (...)\n` or FAIL + `KBP_PROBE_V(..., 0x2207u)`.
void PkgRdpOpsSelfTest();

} // namespace duetos::fs::pkg
