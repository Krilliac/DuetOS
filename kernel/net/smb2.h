#pragma once

#include "net/smb2_auth.h"
#include "net/smb2_sign.h"
#include "util/types.h"

/*
 * DuetOS — SMB2 / SMB3 Client Protocol (MS-SMB2) & Bounded Share Mount Registry.
 *
 * Implements:
 *   - NetBIOS session framing (4-byte BE header, bounded <= 64 KiB)
 *   - 64-byte SMB2 header & PDU codecs with strict overflow-free bounds checks
 *   - Dialects: SMB 2.0.2 (0x0202), 2.1 (0x0210), 3.0 (0x0300), 3.1.1 (0x0311)
 *     including SMB2_PREAUTH_INTEGRITY_CAPABILITIES negotiate context and
 *     SHA-512 preauth integrity hash chaining
 *   - Commands: NEGOTIATE, SESSION_SETUP (SPNEGO + NTLMv2), TREE_CONNECT,
 *     TREE_DISCONNECT, LOGOFF, CREATE, CLOSE, READ, WRITE, QUERY_DIRECTORY
 *     (FileIdBothDirectoryInformation), QUERY_INFO, ECHO
 *   - Message signing after SESSION_SETUP on every dialect (smb2_sign.h):
 *     HMAC-SHA256 (2.x), AES-128-CMAC + SP800-108 KDF (3.0, 3.0.2, 3.1.1);
 *     FSCTL_VALIDATE_NEGOTIATE_INFO downgrade check for pre-3.1.1 dialects;
 *     async interim (STATUS_PENDING) handling. See wiki/networking/SMB2-Client.md
 *   - Transport abstraction (`Smb2Transport`) matching `http::HttpTransport`
 *   - Bounded share mount registry (`kSmb2MaxMounts = 4`) for VFS `/smb/<name>`
 *   - Synthetic in-memory loopback SMB2/3 server + `Smb2SelfTest()`
 *
 * Zero heap allocation; all stack frames strictly < 4 KiB.
 */

namespace duetos::net::smb2
{

inline constexpr u32 kSmb2HeaderBytes = 64u;
inline constexpr u32 kSmb2NetbiosHeaderBytes = 4u;
inline constexpr u32 kSmb2MaxPacketBytes = 65536u; // 64 KiB kernel safety bound
inline constexpr u32 kSmb2PreauthHashBytes = 64u;  // SHA-512
inline constexpr u32 kSmb2MaxMounts = 4u;
inline constexpr u32 kSmb2InvalidHandle = 0u;
inline constexpr u32 kSmb2MaxNameBytes = 256u;

// SMB2 Dialect Revisions (MS-SMB2 §2.2.3)
inline constexpr u16 kDialectSmb202 = 0x0202u;
inline constexpr u16 kDialectSmb210 = 0x0210u;
inline constexpr u16 kDialectSmb300 = 0x0300u;
inline constexpr u16 kDialectSmb302 = 0x0302u; // offered by default; 3.0 signing path
inline constexpr u16 kDialectSmb311 = 0x0311u;

// Negotiate Context Types (MS-SMB2 §2.2.3.1)
inline constexpr u16 kNegCtxPreauthIntegrity = 0x0001u;
inline constexpr u16 kPreauthHashSha512 = 0x0001u;

// SMB2 Commands (MS-SMB2 §2.2.1.2)
inline constexpr u16 kCmdNegotiate = 0x0000u;
inline constexpr u16 kCmdSessionSetup = 0x0001u;
inline constexpr u16 kCmdLogoff = 0x0002u;
inline constexpr u16 kCmdTreeConnect = 0x0003u;
inline constexpr u16 kCmdTreeDisconnect = 0x0004u;
inline constexpr u16 kCmdCreate = 0x0005u;
inline constexpr u16 kCmdClose = 0x0006u;
inline constexpr u16 kCmdRead = 0x0008u;
inline constexpr u16 kCmdWrite = 0x0009u;
inline constexpr u16 kCmdIoctl = 0x000Bu;
inline constexpr u16 kCmdEcho = 0x000Du;
inline constexpr u16 kCmdQueryDirectory = 0x000Eu;
inline constexpr u16 kCmdQueryInfo = 0x0010u;
inline constexpr u16 kCmdOplockBreak = 0x0012u;
inline constexpr u64 kSmb2UnsolicitedMessageId = 0xFFFFFFFFFFFFFFFFULL; // oplock/lease break

// SMB2 Header Flags
inline constexpr u32 kSmb2FlagServerToRedir = 0x00000001u;
inline constexpr u32 kSmb2FlagAsyncCommand = 0x00000002u;
inline constexpr u32 kSmb2FlagSigned = 0x00000008u;

// Interim (STATUS_PENDING) responses tolerated per request before giving up.
inline constexpr u32 kSmb2MaxInterimResponses = 4u;

// Client NEGOTIATE Capabilities (MS-SMB2 sec. 2.2.3): only what is implemented,
// which is none of DFS, LEASING, LARGE_MTU, MULTI_CHANNEL, PERSISTENT_HANDLES,
// DIRECTORY_LEASING or ENCRYPTION (0x40, SMB3 encryption is not implemented).
inline constexpr u32 kGlobalCapEncryption = 0x00000040u;
inline constexpr u32 kSmb2ClientCapabilities = 0x00000000u;

// FSCTL_VALIDATE_NEGOTIATE_INFO (MS-SMB2 sec. 2.2.31.4 / 2.2.32.6)
inline constexpr u32 kFsctlValidateNegotiateInfo = 0x00140204u;
inline constexpr u32 kIoctlFlagIsFsctl = 0x00000001u;
inline constexpr u32 kSmb2ValidateNegotiateRespBytes = 24u;

// SecurityMode bits (NEGOTIATE u16 / SESSION_SETUP u8, MS-SMB2 sec. 2.2.3, sec. 2.2.5)
inline constexpr u16 kSecModeSigningEnabled = 0x0001u;
inline constexpr u16 kSecModeSigningRequired = 0x0002u;

// SESSION_SETUP response SessionFlags (MS-SMB2 sec. 2.2.6)
inline constexpr u16 kSessionFlagIsGuest = 0x0001u;
inline constexpr u16 kSessionFlagIsNull = 0x0002u;
inline constexpr u16 kSessionFlagEncryptData = 0x0004u;

// TREE_CONNECT response ShareFlags (MS-SMB2 sec. 2.2.10)
inline constexpr u32 kShareFlagEncryptData = 0x00008000u;

// Common NTSTATUS values
inline constexpr u32 kStatusSuccess = 0x00000000u;
inline constexpr u32 kStatusPending = 0x00000103u;
inline constexpr u32 kStatusNoMoreFiles = 0x80000006u;
inline constexpr u32 kStatusInvalidDeviceRequest = 0xC0000010u;
inline constexpr u32 kStatusNotSupported = 0xC00000BBu;
inline constexpr u32 kStatusFileClosed = 0xC0000128u;
inline constexpr u32 kStatusInvalidParameter = 0xC000000Du;
inline constexpr u32 kStatusEndOfFile = 0xC0000011u;
inline constexpr u32 kStatusMoreProcessingRequired = 0xC0000016u;
inline constexpr u32 kStatusAccessDenied = 0xC0000022u;
inline constexpr u32 kStatusObjectNameNotFound = 0xC0000034u;
inline constexpr u32 kStatusLogonFailure = 0xC000006Du;
inline constexpr u32 kStatusBadNetworkName = 0xC00000CCu;

// File attributes / Create constants
inline constexpr u32 kFileAttrReadOnly = 0x00000001u;
inline constexpr u32 kFileAttrDirectory = 0x00000010u;
inline constexpr u32 kFileAttrNormal = 0x00000080u;

inline constexpr u32 kAccessFileReadData = 0x00000001u;
inline constexpr u32 kAccessFileWriteData = 0x00000002u;
inline constexpr u32 kAccessFileReadAttr = 0x00000080u;
inline constexpr u32 kAccessSynchronize = 0x00100000u;
inline constexpr u32 kAccessGenericRead = 0x80000000u;
inline constexpr u32 kAccessGenericWrite = 0x40000000u;

inline constexpr u32 kShareAccessRead = 0x00000001u;
inline constexpr u32 kShareAccessWrite = 0x00000002u;
inline constexpr u32 kShareAccessDelete = 0x00000004u;

inline constexpr u32 kDispositionOpen = 1u;
inline constexpr u32 kDispositionCreate = 2u;
inline constexpr u32 kDispositionOpenIf = 3u;
inline constexpr u32 kDispositionOverwrite = 4u;
inline constexpr u32 kDispositionOverwriteIf = 5u;

inline constexpr u32 kCreateOptionDirectoryFile = 0x00000001u;
inline constexpr u32 kCreateOptionNonDirectoryFile = 0x00000040u;

inline constexpr u8 kFileInfoClassBasic = 0x04u;
inline constexpr u8 kFileInfoClassStandard = 0x05u;
inline constexpr u8 kFileInfoClassIdBothDir = 0x25u;
inline constexpr u8 kInfoTypeFile = 0x01u;

inline constexpr u8 kQueryDirRestartScans = 0x01u;

// ---------------------------------------------------------------------------
// Transport Abstraction (matches duetos::net::http::HttpTransport)
// ---------------------------------------------------------------------------

struct Smb2Transport
{
    i64 (*read)(void* ctx, u8* buf, u32 len);
    i64 (*write)(void* ctx, const u8* buf, u32 len);
    void* ctx;
    /// Clock behind the listing time limit (100 Hz ticks). Optional: without it
    /// a listing has no time limit (loopback and test transports).
    u64 (*monotonic_ticks)(void* ctx) = nullptr;
};

// ---------------------------------------------------------------------------
// Wire Header & Core Data Types
// ---------------------------------------------------------------------------

struct Smb2Header
{
    u16 credit_charge = 1u;
    u32 status = 0u;
    u16 command = 0u;
    u16 credits = 1u;
    u32 flags = 0u;
    u32 next_command = 0u;
    u64 message_id = 0u;
    u32 process_id = 0u; // sync header only
    u32 tree_id = 0u;    // sync header only
    u64 async_id = 0u;   // async header only (kSmb2FlagAsyncCommand)
    u64 session_id = 0u;
    u8 signature[16] = {};
};

struct Smb2FileId
{
    u64 persistent = 0u;
    u64 volatile_id = 0u;
};

struct Smb2NegotiateResult
{
    u16 security_mode = 0u;
    u16 dialect = 0u;
    u32 capabilities = 0u;
    u32 max_transact_size = 0u;
    u32 max_read_size = 0u;
    u32 max_write_size = 0u;
    u64 system_time = 0u;
    u8 server_guid[16] = {};
    u16 preauth_hash_alg = 0u;
    bool has_preauth_context = false;
};

struct Smb2CreateResult
{
    Smb2FileId file_id = {};
    u32 create_action = 0u;
    u64 allocation_size = 0u;
    u64 end_of_file = 0u;
    u32 file_attributes = 0u;
};

struct Smb2StandardInfo
{
    u64 allocation_size = 0u;
    u64 end_of_file = 0u;
    u32 number_of_links = 0u;
    bool delete_pending = false;
    bool is_directory = false;
};

struct Smb2DirEntry
{
    char name[kSmb2MaxNameBytes] = {};
    u64 size_bytes = 0u;
    u32 attributes = 0u;
    bool is_dir = false;
};

// ---------------------------------------------------------------------------
// Low-Level Framing & PDU Codecs (strict bounds + overflow guards)
// ---------------------------------------------------------------------------

bool Smb2ValidateSlice(usize pkt_len, u64 offset, u64 length, usize min_offset = kSmb2HeaderBytes);

bool Smb2EncodeNetbiosHeader(u32 payload_len, u8 out[kSmb2NetbiosHeaderBytes]);
bool Smb2DecodeNetbiosHeader(const u8 hdr[kSmb2NetbiosHeaderBytes], u32* out_payload_len);

bool Smb2EncodeHeader(const Smb2Header& hdr, u8* out, usize out_cap);
bool Smb2DecodeHeader(const u8* buf, usize buf_len, Smb2Header* out);

bool Smb2DecodeNegotiateResponse(const u8* pkt, usize pkt_len, Smb2NegotiateResult* out);
bool Smb2DecodeSessionSetupResponse(const u8* pkt, usize pkt_len, u16* out_session_flags, const u8** out_sec_buf,
                                    usize* out_sec_len);
bool Smb2DecodeTreeConnectResponse(const u8* pkt, usize pkt_len, u8* out_share_type, u32* out_share_flags,
                                   u32* out_capabilities, u32* out_max_access);
bool Smb2DecodeCreateResponse(const u8* pkt, usize pkt_len, Smb2CreateResult* out);
bool Smb2DecodeReadResponse(const u8* pkt, usize pkt_len, const u8** out_data, usize* out_len);
bool Smb2DecodeWriteResponse(const u8* pkt, usize pkt_len, u32* out_written);
bool Smb2DecodeQueryDirResponse(const u8* pkt, usize pkt_len, const u8** out_buf, usize* out_len);
bool Smb2DecodeQueryInfoResponse(const u8* pkt, usize pkt_len, const u8** out_buf, usize* out_len);

using Smb2DirEntryCallback = bool (*)(const Smb2DirEntry& entry, void* cookie);

/// Parse a `FileIdBothDirectoryInformation` (0x25) payload buffer, invoking `cb`
/// for each valid entry (rejecting truncated, looping, or overflowing offsets).
bool Smb2ParseFileIdBothDirInfo(const u8* buf, usize buf_len, Smb2DirEntryCallback cb, void* cookie,
                                u32* out_parsed = nullptr);

/// Update an SMB 3.1.1 SHA-512 preauth integrity hash: H = SHA-512(H || msg).
void Smb2PreauthHashUpdate(u8 hash[kSmb2PreauthHashBytes], const u8* msg, usize msg_len);

// ---------------------------------------------------------------------------
// SMB2/SMB3 Client Session State
// ---------------------------------------------------------------------------

/// The most recent signing / integrity failure on this client (sticky: it is
/// cleared only by Smb2Negotiate / Smb2SessionSetupNtlmv2, so a later
/// successful CLOSE does not hide why a READ failed).
enum class Smb2Error : u8
{
    kNone = 0,
    kNoSessionKey = 1,              // guest/anonymous session or empty session key: cannot sign
    kSigningUnsupported = 2,        // negotiated dialect has no signing algorithm here
    kUnsignedResponse = 3,          // response lacked SMB2_FLAGS_SIGNED on a signed session
    kBadSignature = 4,              // response signature did not verify
    kNegotiateValidationFailed = 5, // FSCTL_VALIDATE_NEGOTIATE_INFO mismatch / failure
    kEncryptionRequired = 6,        // session/share requires SMB3 encryption (not implemented)
    kConnectionDesync = 7,          // response stream out of step (interim flood / AsyncId mismatch); dead
};

/// Signing policy (client side, every dialect):
///   - The client always advertises SecurityMode = signing-enabled|required, so
///     the server also enforces signing on its side of the session.
///   - After SESSION_SETUP succeeds, every request is signed and every response
///     must carry SMB2_FLAGS_SIGNED with a valid signature or the call fails,
///     whether or not the server said it requires signing.
///   - The final SESSION_SETUP response is verified before it is parsed; for
///     3.1.1 it must be signed, for older dialects it is verified when flagged.
///   - Guest / anonymous sessions (no session key) are refused: signing would be
///     impossible and an unsigned IS_GUEST flag could be forged to disable it.
///   - Downgrade protection: 3.1.1 is covered by the preauth hash in the signing
///     key. Every older dialect sends a signed FSCTL_VALIDATE_NEGOTIATE_INFO right
///     after the first TREE_CONNECT; a mismatch tears the session down. A signed
///     "not supported" reply is accepted only on 2.0.2/2.1 (pre-3.0 servers).
///   - SMB3 encryption is not implemented: a session or share that requires it
///     is refused with Smb2Error::kEncryptionRequired.
struct Smb2Client
{
    Smb2Transport transport = {};
    u16 dialect = 0u;
    u16 security_mode = 0u;
    u32 capabilities = 0u;
    u32 max_transact_size = 65536u;
    u32 max_read_size = 65536u;
    u32 max_write_size = 65536u;
    u64 session_id = 0u;
    u32 tree_id = 0u;
    u64 next_message_id = 0u;
    u32 last_status = 0u;
    u8 session_key[kNtlmSessionKeyBytes] = {};
    u8 preauth_hash[kSmb2PreauthHashBytes] = {};
    u8 signing_key[kSmb2SigningKeyBytes] = {};
    Smb2SigningAlg signing_alg = Smb2SigningAlg::kNone;
    duetos::crypto::AesCmac128Key signing_cmac = {}; // expanded once per session (3.x)
    bool signing_active = false;
    Smb2Error last_error = Smb2Error::kNone;
    // Negotiate state replayed by FSCTL_VALIDATE_NEGOTIATE_INFO.
    u8 server_guid[16] = {};
    u16 offered_dialects[16] = {};
    u16 offered_dialect_count = 0u;
    bool negotiate_validated = false;
    u8 client_guid[16] = {};
    bool negotiated = false;
    bool authenticated = false;
    bool tree_connected = false;

    /// Optional caller-supplied wire I/O scratch buffer (if nullptr, uses
    /// module-internal static `.bss` buffer so `Smb2Client` stays small on stack).
    u8* io_buf = nullptr;
    usize io_buf_cap = 0u;
};

struct Smb2Credentials
{
    const char* username = nullptr;
    const char* domain = nullptr;
    const char* password = nullptr;
    const char* workstation = "DUETOS";
    u8 client_challenge[kNtlmChallengeBytes] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    u64 fallback_timestamp = 0x01DB000000000000ULL;
};

void Smb2ClientInit(Smb2Client* client, const Smb2Transport& transport);
/// Wipe session/signing keys and the preauth hash. Also drops the
/// authenticated / tree-connected / signing state so a wiped client fails
/// closed instead of continuing unsigned.
void Smb2ClientWipeKeys(Smb2Client* client);

/// Negotiate dialect. If `dialects == nullptr`, offers {0x0202, 0x0210, 0x0300, 0x0302, 0x0311}.
bool Smb2Negotiate(Smb2Client* client, const u16* dialects = nullptr, u16 dialect_count = 0u);

/// Perform full NTLMv2 (Type 1 -> Type 2 -> Type 3) SESSION_SETUP wrapped in SPNEGO,
/// then derive the signing key and turn signing on (see the policy above).
/// On a signing refusal returns false with `client->last_error` set.
bool Smb2SessionSetupNtlmv2(Smb2Client* client, const Smb2Credentials& creds);

/// Connect to UNC share path (e.g. "\\\\server\\share").
bool Smb2TreeConnect(Smb2Client* client, const char* unc_path);
bool Smb2TreeDisconnect(Smb2Client* client);
bool Smb2Logoff(Smb2Client* client);
bool Smb2Echo(Smb2Client* client);

bool Smb2Create(Smb2Client* client, const char* path_bs, u32 desired_access, u32 file_attrs, u32 share_access,
                u32 create_disposition, u32 create_options, Smb2CreateResult* out);
bool Smb2Close(Smb2Client* client, const Smb2FileId& file_id);
bool Smb2Read(Smb2Client* client, const Smb2FileId& file_id, u64 offset, u8* out_buf, u32 max_len, u32* out_read);
bool Smb2Write(Smb2Client* client, const Smb2FileId& file_id, u64 offset, const u8* data, u32 len, u32* out_written);
bool Smb2QueryDirectory(Smb2Client* client, const Smb2FileId& dir_id, const char* pattern, bool restart,
                        Smb2DirEntryCallback cb, void* cookie, u32* out_count = nullptr);
bool Smb2QueryStandardInfo(Smb2Client* client, const Smb2FileId& file_id, Smb2StandardInfo* out);

// ---------------------------------------------------------------------------
// Bounded SMB2 Mount Registry (`kSmb2MaxMounts = 4`) & VFS Dispatch Helpers
// ---------------------------------------------------------------------------

struct Smb2MountInfo
{
    bool in_use = false;
    bool read_only = false;
    char name[48] = {};
    char mount_point[64] = {};
    char server[64] = {};
    char share[64] = {};
    Smb2Client client = {};
};

/// Register an already-connected SMB2 client in the bounded mount table.
/// Returns an opaque, generation-tagged mount handle (never `kSmb2InvalidHandle`),
/// or `kSmb2InvalidHandle` (0) on error. A handle stops resolving once its mount
/// is unregistered, even after the slot is reused by a new mount.
/// Takes ownership on success: the session moves into the mount slot and the
/// caller's `client` is wiped (keys zeroed, not authenticated / tree-connected,
/// session_id 0), so exactly one live copy of the session/signing keys exists.
/// On failure the caller's client is left untouched.
u32 Smb2RegisterMount(const char* name, const char* mount_point, const char* server, const char* share,
                      Smb2Client& client, bool read_only = false);

/// Unregister an SMB2 mount slot (wipes stored session keys).
bool Smb2UnregisterMount(u32 handle);

/// Unlocked lookups: the result is valid only while nothing can unregister
/// the mount (self-tests, single-threaded setup). VFS paths use
/// Smb2MountReadOnly or the leased helpers below.
const Smb2MountInfo* Smb2GetMount(u32 handle);
Smb2MountInfo* Smb2GetMountMut(u32 handle);
/// Snapshot of a live mount's read-only flag, read under the mount's slot
/// lock (sleeps while a call on the mount is in flight; task context only).
/// False when `handle` names no live mount.
bool Smb2MountReadOnly(u32 handle, bool* out_read_only);
u32 Smb2MountCount();
void Smb2ResetMounts();

/// VFS-facing helpers accepting POSIX-style share-relative paths ("/", "/dir/file.txt").
bool Smb2StatPath(u32 handle, const char* subpath, Smb2DirEntry* out);
i64 Smb2ReadFile(u32 handle, const char* subpath, u64 offset, u8* out_buf, usize max_bytes);
i64 Smb2WriteFile(u32 handle, const char* subpath, u64 offset, const u8* data, usize len,
                  bool create_if_missing = true);
i32 Smb2ListDir(u32 handle, const char* subpath, Smb2DirEntry* out_entries, u32 max_entries);
i32 Smb2ListDirStream(u32 handle, const char* subpath, Smb2DirEntryCallback cb, void* cookie);

// ---------------------------------------------------------------------------
// Synthetic In-Memory Loopback SMB2/SMB3 Server (zero heap, for selftest/tests)
// ---------------------------------------------------------------------------

inline constexpr u32 kLoopbackMaxFiles = 8u;
inline constexpr u32 kLoopbackMaxFileBytes = 512u;
inline constexpr u32 kLoopbackBufBytes = 8192u;

struct Smb2LoopbackFile
{
    bool in_use = false;
    bool is_dir = false;
    char path[64] = {}; // backslash-delimited share-relative, e.g. "hello.txt", "sub", "sub\\note.txt"
    u8 data[kLoopbackMaxFileBytes] = {};
    u32 size = 0u;
};

struct Smb2LoopbackHandle
{
    bool in_use = false;
    u64 persistent_id = 0u;
    i32 file_idx = -1; // -1 = share root directory
    bool dir_listed = false;
};

struct Smb2LoopbackServer
{
    u16 max_dialect = kDialectSmb311;
    u16 negotiated_dialect = 0u;
    u64 active_session_id = 0u;
    u32 active_tree_id = 0u;
    bool authenticated = false;
    bool tree_connected = false;
    char expected_user[32] = {};
    char expected_domain[32] = {};
    char expected_password[32] = {};
    char expected_share[64] = {};
    u8 server_challenge[kNtlmChallengeBytes] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    u64 server_timestamp = 0x01DB123456789ABCuLL;
    u8 last_neg_ntlm[128] = {};
    usize last_neg_ntlm_len = 0u;
    u8 last_chal_ntlm[512] = {};
    usize last_chal_ntlm_len = 0u;
    u8 preauth_hash[kSmb2PreauthHashBytes] = {};
    u16 security_mode = kSecModeSigningEnabled; // advertised in NEGOTIATE
    bool client_requires_signing = false;       // from the client's SESSION_SETUP SecurityMode
    bool signing_active = false;                // set when the session is authenticated
    Smb2SigningAlg signing_alg = Smb2SigningAlg::kNone;
    u8 signing_key[kSmb2SigningKeyBytes] = {};
    u32 server_capabilities = 0x00000001u; // advertised in NEGOTIATE
    u8 server_guid[16] = {};
    // The client's NEGOTIATE request as received (checked by VALIDATE_NEGOTIATE_INFO).
    u32 client_capabilities = 0u;
    u16 client_security_mode = 0u;
    u8 client_guid[16] = {};
    u16 client_dialects[16] = {};
    u16 client_dialect_count = 0u;
    // Test knobs.
    u32 validate_negotiate_reject_status = 0u; // nonzero: answer the FSCTL (signed) with this NTSTATUS
    u8 interim_async_skew = 0u;                // 1: final AsyncId differs, 2: 2nd interim's differs, 3: final sent sync
    bool encrypt_data_session = false;         // set SMB2_SESSION_FLAG_ENCRYPT_DATA
    bool encrypt_data_share = false;           // set SMB2_SHAREFLAG_ENCRYPT_DATA
    u16 interim_command = 0xFFFFu;             // command answered async ...
    u8 interim_count = 0u;                     // ... after this many STATUS_PENDING interims
    u64 next_async_id = 1u;
    Smb2LoopbackFile files[kLoopbackMaxFiles] = {};
    Smb2LoopbackHandle handles[8] = {};
    u64 next_file_id = 100u;

    // Request/response stream buffers (kept in caller-owned / static struct, never on stack).
    u8 rx_buf[kLoopbackBufBytes] = {};
    usize rx_len = 0u;
    u8 tx_buf[kLoopbackBufBytes] = {};
    usize tx_len = 0u;
    usize tx_pos = 0u;
};

void Smb2LoopbackInit(Smb2LoopbackServer* srv, u16 max_dialect, const char* user, const char* domain,
                      const char* password, const char* unc_share);
bool Smb2LoopbackAddFile(Smb2LoopbackServer* srv, const char* path_bs, const u8* data, u32 len);
bool Smb2LoopbackAddDir(Smb2LoopbackServer* srv, const char* path_bs);
Smb2Transport Smb2LoopbackTransport(Smb2LoopbackServer* srv);

/// Boot-time self-test: verifies MD4/HMAC-MD5/NTLMv2, SMB 3.1.1 full handshake
/// + SHA-512 preauth hash match, TreeConnect, QueryDirectory, Create/Write/Read/Close,
/// Echo, TreeDisconnect, Logoff, and clean mount registry restore.
/// Emits `[smb2-selftest] PASS (...)`.
void Smb2SelfTest();

} // namespace duetos::net::smb2
