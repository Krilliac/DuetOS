#pragma once

#include "util/types.h"

/*
 * DuetOS — TPM 2.0 command / response marshalling.
 *
 * FREESTANDING on purpose. Pure functions over caller-owned byte
 * buffers — no kernel headers, no allocation, no globals — so
 * `tests/host/test_tpm_wire.cpp` can exercise every builder and parser
 * against synthetic buffers on the build host. The kernel-side callers
 * are `kernel/drivers/tpm/tpm.cpp` (command layer) and
 * `kernel/drivers/tpm/tpm_tis.cpp` (transport).
 *
 * Wire format follows TCG TPM 2.0 Library Part 2 (Structures) and
 * Part 3 (Commands), rev 1.59. Everything on the wire is BIG-endian,
 * which is the single most common source of TPM marshalling bugs and
 * the main reason this layer is tested rather than eyeballed.
 *
 * ==========================================================================
 * THE SEALING-ONLY RULE — read before adding a command code here
 * ==========================================================================
 *
 * DuetOS implements the SEALING half of TPM and never the IDENTITY half.
 *
 * IMPLEMENTED (this file marshals them):
 *   - Seal / unseal of local secrets, bound to a PCR policy
 *   - PCR extend + read
 *   - Hardware RNG
 *   - Non-exportable key storage, monotonic counters
 *
 * NEVER IMPLEMENTED (deliberate, not an oversight, not a TODO):
 *   - Endorsement-key (EK) export or EK-certificate reads
 *   - Attestation identity keys (AIKs)
 *   - Quote signing (TPM2_Quote) and every other signed-assertion
 *     command: Certify, CertifyCreation, GetSessionAuditDigest,
 *     GetTime, ActivateCredential, MakeCredential
 *
 * WHY: those commands, and only those commands, turn a TPM into a
 * stable remote-visible hardware identity. They are what enables
 * device fingerprinting and "only approved configurations get service"
 * lock-out. A TPM is a passive coprocessor with no network path of its
 * own; it cannot leak anything the OS does not choose to send. So the
 * defence is simply to never build the sender.
 *
 * HOW IT IS ENFORCED: `CommandAllowed()` below is an allow-list, and
 * both transports (`TpmTisTransact`, the CRB transacts) refuse any
 * command that fails `CommandBytesAllowed()`, which applies that list
 * plus an Owner-range check on every NV Index handle. A future
 * slice cannot quietly add quote signing by writing a builder — it
 * must also add the opcode to `kAllowedCommands`, in this file, under
 * this comment. That is the point: the decision has to be confronted,
 * in a diff, by a human.
 *
 * THE CONDITION THAT WOULD VOID THIS RULE: nothing about a hardware
 * generation, a vendor, a certification programme, or a piece of
 * software that "requires attestation to run" is sufficient. The rule
 * would only be revisited if DuetOS itself grew a use for a signed
 * assertion that never leaves the machine AND the project could show
 * that the same signed structure could not be replayed to a remote
 * verifier. Absent a proof of that second half, the answer is no —
 * "an app wants it" is precisely the demand the rule exists to refuse.
 *
 * See wiki/reference/Design-Decisions.md and wiki/security/TPM.md.
 */

namespace duetos::drivers::tpm::wire
{

// ---------------------------------------------------------------------------
// Structure tags (TPM_ST)
// ---------------------------------------------------------------------------

inline constexpr u16 kStNoSessions = 0x8001;
inline constexpr u16 kStSessions = 0x8002;

// ---------------------------------------------------------------------------
// Algorithm identifiers (TPM_ALG_ID). Only what we marshal.
// ---------------------------------------------------------------------------

inline constexpr u16 kAlgRsa = 0x0001;
inline constexpr u16 kAlgSha256 = 0x000B;
inline constexpr u16 kAlgKeyedHash = 0x0008;
inline constexpr u16 kAlgAes = 0x0006;
inline constexpr u16 kAlgEcc = 0x0023;
inline constexpr u16 kAlgCfb = 0x0043;
inline constexpr u16 kAlgNull = 0x0010;

// NIST P-256. The storage-primary curve: fast enough that deriving the
// parent on every seal/unseal is tolerable, unlike RSA-2048 keygen.
inline constexpr u16 kEccNistP256 = 0x0003;

// ---------------------------------------------------------------------------
// Permanent handles (TPM_RH) and session constants
// ---------------------------------------------------------------------------

inline constexpr u32 kRhOwner = 0x40000001;
inline constexpr u32 kRhNull = 0x40000007;
inline constexpr u32 kRsPw = 0x40000009; // password "session"

// NV Index handles DuetOS may touch: the Owner range of the TCG
// "Registry of Reserved TPM 2.0 Handles and Localities" v1.1 rev 1.00,
// Table 2 (01 80 00 00 .. 01 BF FF FF, "OS or application specific
// usages" per Table 3). The TPM-manufacturer (01 00..01 3F), platform
// (01 40..01 7F) and every TCG-assigned range (01 C0.., which holds the
// EK certificates) are outside it, so the NV commands below can never
// be pointed at an endorsement certificate. `CommandBytesAllowed`
// enforces this at the transport.
inline constexpr u32 kNvIndexOwnerFirst = 0x01800000;
inline constexpr u32 kNvIndexOwnerLast = 0x01BFFFFF;

inline constexpr bool NvIndexInOwnerRange(u32 handle)
{
    return handle >= kNvIndexOwnerFirst && handle <= kNvIndexOwnerLast;
}

inline constexpr u8 kSeHmac = 0x00;
inline constexpr u8 kSePolicy = 0x01;
inline constexpr u8 kSeTrial = 0x03;

inline constexpr u8 kSessionAttrContinue = 0x01;

// ---------------------------------------------------------------------------
// Startup types (TPM_SU)
// ---------------------------------------------------------------------------

inline constexpr u16 kSuClear = 0x0000;
inline constexpr u16 kSuState = 0x0001;

// ---------------------------------------------------------------------------
// Response codes (TPM_RC). Only the ones we branch on.
// ---------------------------------------------------------------------------

inline constexpr u32 kRcSuccess = 0x000;
inline constexpr u32 kRcInitialize = 0x100; // TPM not started yet
inline constexpr u32 kRcFailure = 0x101;    // self-test failed
inline constexpr u32 kRcPolicyFail = 0x99D; // PCR policy did not match

// NV-tier response codes (Part 2 TPM_RC, rev 1.59; values cross-checked
// against tpm2-tss tss2_tpm2_types.h). Format-one codes
// (bit 7 set) carry a handle/parameter/session number in bits 6 and
// 8..11; `NormalizeResponseCode` strips it so these base values can be
// compared directly. Format-zero codes (bit 7 clear) carry no number.
inline constexpr u32 kRcFmt1 = 0x080;
inline constexpr u32 kRcAttributes = kRcFmt1 + 0x002;
inline constexpr u32 kRcHierarchy = kRcFmt1 + 0x005;
inline constexpr u32 kRcHandle = kRcFmt1 + 0x00B;   // NV Index not defined
inline constexpr u32 kRcAuthFail = kRcFmt1 + 0x00E; // HMAC/password failed, DA counter incremented
inline constexpr u32 kRcSize = kRcFmt1 + 0x015;
inline constexpr u32 kRcBadAuth = kRcFmt1 + 0x022; // auth failed, no DA implications
inline constexpr u32 kRcNvRange = 0x146;
inline constexpr u32 kRcNvSize = 0x147;
inline constexpr u32 kRcNvLocked = 0x148;
inline constexpr u32 kRcNvAuthorization = 0x149;
inline constexpr u32 kRcNvUninitialized = 0x14A; // TPMA_NV_WRITTEN clear
inline constexpr u32 kRcNvSpace = 0x14B;         // insufficient NV for the allocation
inline constexpr u32 kRcNvDefined = 0x14C;       // Index already defined
inline constexpr u32 kRcWarn = 0x900;
inline constexpr u32 kRcYielded = kRcWarn + 0x008;
inline constexpr u32 kRcTesting = kRcWarn + 0x00A;
inline constexpr u32 kRcNvRate = kRcWarn + 0x020;  // NV wear-out rate limiting
inline constexpr u32 kRcLockout = kRcWarn + 0x021; // dictionary-attack lockout
inline constexpr u32 kRcRetry = kRcWarn + 0x022;
inline constexpr u32 kRcNvUnavailable = kRcWarn + 0x023; // NV not currently writable

/// Strip the handle/parameter/session number from a format-one response
/// code (Part 2 TPM_RC format one: error number in bits 0..5, P in bit 6,
/// number in bits 8..11). Format-zero codes are returned unchanged.
inline constexpr u32 NormalizeResponseCode(u32 rc)
{
    if ((rc & kRcFmt1) != 0)
        return kRcFmt1 | (rc & 0x3Fu);
    return rc;
}

// ---------------------------------------------------------------------------
// Sizes
// ---------------------------------------------------------------------------

inline constexpr u32 kSha256DigestSize = 32;
inline constexpr u32 kCommandHeaderSize = 10; // tag(2) + size(4) + code(4)
inline constexpr u32 kResponseHeaderSize = 10;

// A TPM 2.0 implementation must accept at least 1024-byte commands.
// Our largest is TPM2_Create with a sealed payload; 1280 covers it with
// room for the auth area and leaves the buffers stack-allocatable.
inline constexpr u32 kMaxCommandBytes = 1280;
inline constexpr u32 kMaxResponseBytes = 1280;

// Largest secret we will seal. Deliberately small: the sealing tier
// exists for keys (an FDE wrap key, a secrets-store KEK), not for bulk
// data. Keeps every buffer in this path stack-sized.
inline constexpr u32 kMaxSealedSecretBytes = 128;

// Maximum TPM2B_PRIVATE / TPM2B_PUBLIC payload sizes for a sealed object.
inline constexpr u32 kMaxPrivateBlobBytes = 512;
inline constexpr u32 kMaxPublicBlobBytes = 256;

// Minimum nonceCaller length required by TPM2_StartAuthSession (Part 3 §11.1).
inline constexpr u16 kMinNonceBytes = 16;

// PCR count for a TPM 2.0 platform profile: PCR 0..23.
inline constexpr u32 kPcrCount = 24;
inline constexpr u32 kPcrSelectBytes = 3; // ceil(24 / 8)
inline constexpr u32 kPcrSelectionWireBytes = 4 + 2 + 1 + kPcrSelectBytes;

// ---------------------------------------------------------------------------
// Object attributes (TPMA_OBJECT, TPM 2.0 Part 2 §8.3)
// ---------------------------------------------------------------------------

inline constexpr u32 kObjFixedTpm = 1u << 1;
inline constexpr u32 kObjFixedParent = 1u << 4;
inline constexpr u32 kObjSensitiveDataOrigin = 1u << 5;
inline constexpr u32 kObjUserWithAuth = 1u << 6;
inline constexpr u32 kObjAdminWithPolicy = 1u << 7;
inline constexpr u32 kObjNoDa = 1u << 10;
inline constexpr u32 kObjRestricted = 1u << 16;
inline constexpr u32 kObjDecrypt = 1u << 17;

// Standard ECC NIST P-256 Storage Root Key (SRK) primary attributes.
inline constexpr u32 kSrkObjectAttributes = kObjFixedTpm | kObjFixedParent | kObjSensitiveDataOrigin |
                                            kObjUserWithAuth | kObjNoDa | kObjRestricted | kObjDecrypt;

// PCR-policy-bound sealed data attributes.
// Note: `kObjUserWithAuth` is deliberately omitted so password auth
// (`TPM_RS_PW`) can never bypass the PCR policy on `TPM2_Unseal`.
inline constexpr u32 kSealedObjectAttributes = kObjFixedTpm | kObjFixedParent | kObjNoDa;

// ---------------------------------------------------------------------------
// Command codes (TPM_CC) — THE ALLOW-LIST
// ---------------------------------------------------------------------------
//
// Adding a constant here is not enough to make a command reachable; it
// must also appear in `kAllowedCommands` below, which is what the
// transport actually checks. The two are kept separate so that the
// identity-half opcodes can be written down as named, permanently
// refused constants rather than as folklore — a reader can grep for
// `kCcQuote` and find the refusal instead of finding nothing and
// assuming it was merely forgotten.

inline constexpr u32 kCcStartup = 0x00000144;
inline constexpr u32 kCcShutdown = 0x00000145; // TPM_SU_CLEAR only: see `CommandBytesAllowed`
inline constexpr u32 kCcSelfTest = 0x00000143;
inline constexpr u32 kCcGetCapability = 0x0000017A;
inline constexpr u32 kCcGetRandom = 0x0000017B;
inline constexpr u32 kCcPcrRead = 0x0000017E;
inline constexpr u32 kCcPcrExtend = 0x00000182;
inline constexpr u32 kCcCreatePrimary = 0x00000131;
inline constexpr u32 kCcCreate = 0x00000153;
inline constexpr u32 kCcLoad = 0x00000157;
inline constexpr u32 kCcUnseal = 0x0000015E;
inline constexpr u32 kCcStartAuthSession = 0x00000176;
inline constexpr u32 kCcPolicyPcr = 0x0000017F;
inline constexpr u32 kCcPolicyGetDigest = 0x00000189;
inline constexpr u32 kCcFlushContext = 0x00000165;

// Monotonic-counter half of the NV tier (Part 3 §31.3, §31.6, §31.8,
// §31.13). Reachable only for Owner-range NV indices: see
// `CommandBytesAllowed`.
inline constexpr u32 kCcNvDefineSpace = 0x0000012A;
inline constexpr u32 kCcNvIncrement = 0x00000134;
inline constexpr u32 kCcNvRead = 0x0000014E;
inline constexpr u32 kCcNvReadPublic = 0x00000169;

// --- Permanently refused: the identity half. Never add these to
// --- kAllowedCommands. See the file header for why, and for the only
// --- condition under which the rule would be revisited.
inline constexpr u32 kCcQuote = 0x00000158;
inline constexpr u32 kCcCertify = 0x00000148;
inline constexpr u32 kCcCertifyCreation = 0x0000014A;
inline constexpr u32 kCcActivateCredential = 0x00000147;
inline constexpr u32 kCcMakeCredential = 0x00000168;
inline constexpr u32 kCcGetTime = 0x0000014C;
inline constexpr u32 kCcGetSessionAuditDigest = 0x00000178;
inline constexpr u32 kCcNvCertify = 0x00000184; // signed assertion over NV contents

// The commands the transport will actually emit. Anything else is
// refused before a single byte reaches the FIFO.
inline constexpr u32 kAllowedCommands[] = {
    kCcStartup,          kCcSelfTest,        kCcGetCapability, kCcGetRandom,   kCcPcrRead,   kCcPcrExtend,
    kCcCreate,           kCcCreatePrimary,   kCcLoad,          kCcUnseal,      kCcPolicyPcr, kCcFlushContext,
    kCcStartAuthSession, kCcPolicyGetDigest, kCcNvDefineSpace, kCcNvIncrement, kCcNvRead,    kCcNvReadPublic,
    kCcShutdown,
};

inline constexpr u32 kAllowedCommandCount = sizeof(kAllowedCommands) / sizeof(kAllowedCommands[0]);

/// True iff `command_code` is on the sealing-half allow-list. The
/// transport calls this on every submission; a false answer is a
/// programming error in the kernel, not a runtime condition, so callers
/// treat it as `PermissionDenied` and log loudly.
inline constexpr bool CommandAllowed(u32 command_code)
{
    for (u32 i = 0; i < kAllowedCommandCount; ++i)
    {
        if (kAllowedCommands[i] == command_code)
            return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Big-endian cursors
// ---------------------------------------------------------------------------
//
// Both cursors are saturating rather than trapping: once `overflow` is
// set every further operation is a no-op and reads return zero. That
// lets a builder or parser run to completion and be checked once at the
// end, instead of threading a Result through twenty field writes.

class Writer
{
  public:
    constexpr Writer(u8* buffer, u32 capacity) : m_buf(buffer), m_cap(capacity) {}

    constexpr void U8(u8 v)
    {
        if (m_buf == nullptr || m_len >= m_cap || (m_cap - m_len) < 1)
        {
            m_overflow = true;
            return;
        }
        m_buf[m_len++] = v;
    }

    constexpr void U16(u16 v)
    {
        U8(static_cast<u8>(v >> 8));
        U8(static_cast<u8>(v));
    }

    constexpr void U32(u32 v)
    {
        U16(static_cast<u16>(v >> 16));
        U16(static_cast<u16>(v));
    }

    constexpr void Bytes(const u8* data, u32 length)
    {
        if (data == nullptr && length != 0)
        {
            m_overflow = true;
            return;
        }
        for (u32 i = 0; i < length; ++i)
            U8(data[i]);
    }

    /// TPM2B: a u16 length prefix followed by that many bytes.
    constexpr void Buffer2B(const u8* data, u16 length)
    {
        U16(length);
        Bytes(data, length);
    }

    /// Patch the commandSize field once the body length is known.
    constexpr void PatchU32At(u32 offset, u32 v)
    {
        if (m_buf == nullptr || offset > m_len || (m_len - offset) < 4)
        {
            m_overflow = true;
            return;
        }
        m_buf[offset + 0] = static_cast<u8>(v >> 24);
        m_buf[offset + 1] = static_cast<u8>(v >> 16);
        m_buf[offset + 2] = static_cast<u8>(v >> 8);
        m_buf[offset + 3] = static_cast<u8>(v);
    }

    /// Reserve a u16 size prefix for a composite TPM2B_* structure and
    /// return its offset for `EndSize16`.
    constexpr u32 BeginSize16()
    {
        const u32 offset = m_len;
        U16(0);
        return offset;
    }

    /// Back-patch a u16 size prefix reserved by `BeginSize16` with the
    /// number of bytes written after it.
    constexpr void EndSize16(u32 size_offset)
    {
        if (m_overflow)
            return;
        if (m_buf == nullptr || m_len < size_offset + 2 || (m_len - size_offset - 2) > 0xFFFFu)
        {
            m_overflow = true;
            return;
        }
        const u16 inner = static_cast<u16>(m_len - size_offset - 2);
        m_buf[size_offset + 0] = static_cast<u8>(inner >> 8);
        m_buf[size_offset + 1] = static_cast<u8>(inner);
    }

    constexpr u32 Length() const { return m_len; }
    constexpr bool Overflowed() const { return m_overflow; }

  private:
    u8* m_buf = nullptr;
    u32 m_cap = 0;
    u32 m_len = 0;
    bool m_overflow = false;
};

class Reader
{
  public:
    constexpr Reader(const u8* buffer, u32 length) : m_buf(buffer), m_len(length) {}

    constexpr u8 U8()
    {
        if (m_buf == nullptr || m_pos >= m_len)
        {
            m_overflow = true;
            return 0;
        }
        return m_buf[m_pos++];
    }

    constexpr u16 U16()
    {
        const u16 hi = U8();
        const u16 lo = U8();
        return static_cast<u16>((hi << 8) | lo);
    }

    constexpr u32 U32()
    {
        const u32 hi = U16();
        const u32 lo = U16();
        return (hi << 16) | lo;
    }

    /// Copy `length` bytes out. Returns false (and consumes nothing) if
    /// the source is short or the destination cannot hold them.
    constexpr bool Bytes(u8* out, u32 length, u32 out_capacity)
    {
        if (out == nullptr || m_buf == nullptr || m_pos > m_len || length > out_capacity || length > (m_len - m_pos))
        {
            m_overflow = true;
            return false;
        }
        for (u32 i = 0; i < length; ++i)
            out[i] = m_buf[m_pos + i];
        m_pos += length;
        return true;
    }

    /// Read a TPM2B into `out`, yielding its length. False on overflow
    /// or if the payload does not fit `out_capacity`.
    constexpr bool Buffer2B(u8* out, u32 out_capacity, u16* out_length)
    {
        const u16 length = U16();
        if (m_overflow)
            return false;
        if (!Bytes(out, length, out_capacity))
            return false;
        if (out_length != nullptr)
            *out_length = length;
        return true;
    }

    /// Advance past `count` bytes without copying them.
    constexpr bool Skip(u32 count)
    {
        if (m_overflow || m_pos > m_len || count > (m_len - m_pos))
        {
            m_overflow = true;
            return false;
        }
        m_pos += count;
        return true;
    }

    /// Skip a TPM2B length-prefixed field safely.
    constexpr bool Skip2B()
    {
        const u16 length = U16();
        if (m_overflow)
            return false;
        return Skip(length);
    }

    constexpr u32 Position() const { return m_pos; }
    constexpr u32 Remaining() const { return m_overflow ? 0 : m_len - m_pos; }
    constexpr bool Overflowed() const { return m_overflow; }

  private:
    const u8* m_buf = nullptr;
    u32 m_len = 0;
    u32 m_pos = 0;
    bool m_overflow = false;
};

// ---------------------------------------------------------------------------
// Submission gate
// ---------------------------------------------------------------------------

/// The full gate both transports apply to every submitted command. The
/// opcode must be on `kAllowedCommands`; an NV command must additionally
/// name an Owner-range NV Index (`NvIndexInOwnerRange`), and the
/// read/increment pair must be authorised by that Index itself or by
/// the owner. TPM2_Shutdown must carry TPM_SU_CLEAR. An opcode-only check would let a future builder aim
/// TPM2_NV_Read at an EK certificate Index (01 C0 00 02), which is the
/// identity half this file refuses. `command_length` is the byte count
/// actually being submitted, so a truncated command is refused too.
inline constexpr bool CommandBytesAllowed(const u8* command, u32 command_length)
{
    if (command == nullptr || command_length < kCommandHeaderSize)
        return false;

    Reader r(command, command_length);
    const u16 tag = r.U16();
    const u32 command_size = r.U32();
    const u32 command_code = r.U32();
    if (!CommandAllowed(command_code))
        return false;

    switch (command_code)
    {
    case kCcShutdown:
    {
        // Exactly the bytes BuildShutdownClear writes. TPM_SU_STATE would
        // save the PCRs for a resume; no suspend path here may do that.
        const u16 shutdown_type = r.U16();
        return !r.Overflowed() && r.Remaining() == 0u && tag == kStNoSessions && command_size == command_length &&
               shutdown_type == kSuClear;
    }
    case kCcNvReadPublic:
    {
        const u32 nv_index = r.U32();
        return !r.Overflowed() && NvIndexInOwnerRange(nv_index);
    }
    case kCcNvRead:
    case kCcNvIncrement:
    {
        const u32 auth_handle = r.U32();
        const u32 nv_index = r.U32();
        return !r.Overflowed() && NvIndexInOwnerRange(nv_index) && (auth_handle == nv_index || auth_handle == kRhOwner);
    }
    case kCcNvDefineSpace:
    {
        const u32 auth_handle = r.U32();
        const u32 auth_area_size = r.U32();
        if (r.Overflowed() || auth_handle != kRhOwner || !r.Skip(auth_area_size))
            return false;
        if (!r.Skip2B()) // TPM2B_AUTH auth
            return false;
        (void)r.U16(); // TPM2B_NV_PUBLIC size
        const u32 nv_index = r.U32();
        return !r.Overflowed() && NvIndexInOwnerRange(nv_index);
    }
    default:
        return true;
    }
}

// ---------------------------------------------------------------------------
// Command framing
// ---------------------------------------------------------------------------

/// Offset of the commandSize field inside a TPM 2.0 command header.
inline constexpr u32 kCommandSizeOffset = 2;

/// Write tag + a placeholder commandSize + commandCode.
inline constexpr void BeginCommand(Writer& w, u16 tag, u32 command_code)
{
    w.U16(tag);
    w.U32(0); // commandSize — patched by FinishCommand
    w.U32(command_code);
}

/// Patch commandSize to the bytes written so far. Returns the total
/// command length, or 0 if the builder overflowed.
inline constexpr u32 FinishCommand(Writer& w)
{
    if (w.Overflowed())
        return 0;
    w.PatchU32At(kCommandSizeOffset, w.Length());
    return w.Overflowed() ? 0 : w.Length();
}

/// A password-authorisation area for one handle: TPM_RS_PW, an empty
/// caller nonce, continueSession, and an empty HMAC. Nine bytes of
/// payload behind a u32 authorizationSize. This is the only auth shape
/// the sealing tier needs for owner-hierarchy and PCR-extend calls,
/// which carry no auth value.
inline constexpr void WritePasswordAuth(Writer& w)
{
    w.U32(9);                   // authorizationSize
    w.U32(kRsPw);               // sessionHandle
    w.U16(0);                   // nonce (empty)
    w.U8(kSessionAttrContinue); // sessionAttributes
    w.U16(0);                   // hmac (empty)
}

/// A policy-session authorisation area. Same shape as the password
/// form but naming a live session handle; the policy digest, not an
/// HMAC, is what authorises the call.
inline constexpr void WritePolicyAuth(Writer& w, u32 session_handle)
{
    w.U32(9);
    w.U32(session_handle);
    w.U16(0);
    w.U8(kSessionAttrContinue);
    w.U16(0);
}

/// TPML_PCR_SELECTION over the SHA-256 bank for the PCRs whose bits are
/// set in `pcr_mask` (bit N selects PCR N, N < kPcrCount).
inline constexpr void WritePcrSelection(Writer& w, u32 pcr_mask)
{
    w.U32(1);              // count: one TPMS_PCR_SELECTION
    w.U16(kAlgSha256);     // hash
    w.U8(kPcrSelectBytes); // sizeofSelect
    for (u32 byte = 0; byte < kPcrSelectBytes; ++byte)
        w.U8(static_cast<u8>((pcr_mask >> (byte * 8)) & 0xFF));
}

// ---------------------------------------------------------------------------
// Builders — one per allowed command
// ---------------------------------------------------------------------------

inline constexpr u32 BuildStartup(u8* out, u32 capacity, u16 startup_type)
{
    Writer w(out, capacity);
    BeginCommand(w, kStNoSessions, kCcStartup);
    w.U16(startup_type);
    return FinishCommand(w);
}

/// TPM2_Shutdown(CLEAR). No type parameter: STATE is refused anyway.
inline constexpr u32 BuildShutdownClear(u8* out, u32 capacity)
{
    Writer w(out, capacity);
    BeginCommand(w, kStNoSessions, kCcShutdown);
    w.U16(kSuClear);
    return FinishCommand(w);
}

inline constexpr u32 BuildSelfTest(u8* out, u32 capacity, bool full_test)
{
    Writer w(out, capacity);
    BeginCommand(w, kStNoSessions, kCcSelfTest);
    w.U8(full_test ? 1 : 0); // TPMI_YES_NO
    return FinishCommand(w);
}

inline constexpr u32 BuildGetRandom(u8* out, u32 capacity, u16 bytes_requested)
{
    Writer w(out, capacity);
    BeginCommand(w, kStNoSessions, kCcGetRandom);
    w.U16(bytes_requested);
    return FinishCommand(w);
}

inline constexpr u32 BuildPcrRead(u8* out, u32 capacity, u32 pcr_mask)
{
    Writer w(out, capacity);
    BeginCommand(w, kStNoSessions, kCcPcrRead);
    WritePcrSelection(w, pcr_mask);
    return FinishCommand(w);
}

/// TPM2_PCR_Extend for one PCR with a single SHA-256 digest.
inline constexpr u32 BuildPcrExtend(u8* out, u32 capacity, u32 pcr_index, const u8* digest)
{
    Writer w(out, capacity);
    BeginCommand(w, kStSessions, kCcPcrExtend);
    w.U32(pcr_index); // pcrHandle — the PCR index IS the handle
    WritePasswordAuth(w);
    w.U32(1);          // TPML_DIGEST_VALUES count
    w.U16(kAlgSha256); // TPMT_HA hashAlg
    w.Bytes(digest, kSha256DigestSize);
    return FinishCommand(w);
}

inline constexpr u32 BuildFlushContext(u8* out, u32 capacity, u32 handle)
{
    Writer w(out, capacity);
    BeginCommand(w, kStNoSessions, kCcFlushContext);
    w.U32(handle);
    return FinishCommand(w);
}

/// TPM2_StartAuthSession (unsalted, unbound, SHA-256, null symmetric).
/// `session_type` must be kSeHmac, kSePolicy, or kSeTrial; `nonce_len`
/// must be in [kMinNonceBytes, kSha256DigestSize].
inline constexpr u32 BuildStartAuthSession(u8* out, u32 capacity, u8 session_type, const u8* nonce_caller,
                                           u16 nonce_len)
{
    if (session_type != kSeHmac && session_type != kSePolicy && session_type != kSeTrial)
        return 0;
    if (nonce_caller == nullptr || nonce_len < kMinNonceBytes || nonce_len > kSha256DigestSize)
        return 0;

    Writer w(out, capacity);
    BeginCommand(w, kStNoSessions, kCcStartAuthSession);
    w.U32(kRhNull); // tpmKey (unsalted)
    w.U32(kRhNull); // bind (unbound)
    w.Buffer2B(nonce_caller, nonce_len);
    w.U16(0);           // encryptedSalt (empty)
    w.U8(session_type); // sessionType
    w.U16(kAlgNull);    // TPMT_SYM_DEF.algorithm = TPM_ALG_NULL
    w.U16(kAlgSha256);  // authHash
    return FinishCommand(w);
}

/// TPM2_PolicyPCR over the SHA-256 PCR bank.
/// Either `pcr_digest == nullptr && pcr_digest_len == 0` (live chip PCRs)
/// or `pcr_digest != nullptr && pcr_digest_len == kSha256DigestSize`
/// (explicit digest for trial policy computation).
inline constexpr u32 BuildPolicyPcr(u8* out, u32 capacity, u32 policy_session, u32 pcr_mask, const u8* pcr_digest,
                                    u16 pcr_digest_len)
{
    if (policy_session == 0 || pcr_mask == 0 || (pcr_mask >> kPcrCount) != 0)
        return 0;
    const bool empty_digest = (pcr_digest == nullptr && pcr_digest_len == 0);
    const bool full_digest = (pcr_digest != nullptr && pcr_digest_len == kSha256DigestSize);
    if (!empty_digest && !full_digest)
        return 0;

    Writer w(out, capacity);
    BeginCommand(w, kStNoSessions, kCcPolicyPcr);
    w.U32(policy_session);
    w.Buffer2B(pcr_digest, pcr_digest_len);
    WritePcrSelection(w, pcr_mask);
    return FinishCommand(w);
}

/// TPM2_PolicyGetDigest for an active policy/trial session.
inline constexpr u32 BuildPolicyGetDigest(u8* out, u32 capacity, u32 policy_session)
{
    if (policy_session == 0)
        return 0;
    Writer w(out, capacity);
    BeginCommand(w, kStNoSessions, kCcPolicyGetDigest);
    w.U32(policy_session);
    return FinishCommand(w);
}

/// TPM2_CreatePrimary: ECC NIST P-256 Storage Root Key (SRK) template
/// under `primary_handle` (normally kRhOwner) with empty password auth.
inline constexpr u32 BuildCreatePrimary(u8* out, u32 capacity, u32 primary_handle = kRhOwner)
{
    if (primary_handle == 0)
        return 0;

    Writer w(out, capacity);
    BeginCommand(w, kStSessions, kCcCreatePrimary);
    w.U32(primary_handle);
    WritePasswordAuth(w);

    // inSensitive: TPM2B_SENSITIVE_CREATE { userAuth="", data="" }
    const u32 sens_off = w.BeginSize16();
    w.U16(0); // userAuth
    w.U16(0); // data
    w.EndSize16(sens_off);

    // inPublic: TPM2B_PUBLIC (ECC NIST P-256 restricted decrypt storage parent)
    const u32 pub_off = w.BeginSize16();
    w.U16(kAlgEcc);
    w.U16(kAlgSha256);
    w.U32(kSrkObjectAttributes);
    w.U16(0);        // authPolicy (empty)
    w.U16(kAlgAes);  // symmetric.algorithm
    w.U16(128);      // symmetric.keyBits.aes
    w.U16(kAlgCfb);  // symmetric.mode.aes
    w.U16(kAlgNull); // scheme.scheme
    w.U16(kEccNistP256);
    w.U16(kAlgNull); // kdf.scheme
    w.U16(0);        // unique.x
    w.U16(0);        // unique.y
    w.EndSize16(pub_off);

    w.U16(0); // outsideInfo
    w.U32(0); // creationPCR (empty TPML_PCR_SELECTION)
    return FinishCommand(w);
}

/// TPM2_Create for a PCR-policy-bound sealed data object
/// (`TPM_ALG_KEYEDHASH` with `TPM_ALG_NULL` scheme).
/// Requires a non-empty secret <= kMaxSealedSecretBytes and a 32-byte
/// `auth_policy` digest; `userWithAuth` is cleared so password auth can
/// never bypass the PCR policy.
inline constexpr u32 BuildCreateSealed(u8* out, u32 capacity, u32 parent_handle, const u8* secret, u16 secret_len,
                                       const u8 auth_policy[kSha256DigestSize])
{
    if (parent_handle == 0 || secret == nullptr || secret_len == 0 || secret_len > kMaxSealedSecretBytes ||
        auth_policy == nullptr)
        return 0;

    Writer w(out, capacity);
    BeginCommand(w, kStSessions, kCcCreate);
    w.U32(parent_handle);
    WritePasswordAuth(w);

    // inSensitive: TPM2B_SENSITIVE_CREATE
    const u32 sens_off = w.BeginSize16();
    w.U16(0); // userAuth (empty; policy-authorized on unseal)
    w.Buffer2B(secret, secret_len);
    w.EndSize16(sens_off);

    // inPublic: TPM2B_PUBLIC (KEYEDHASH sealed object)
    const u32 pub_off = w.BeginSize16();
    w.U16(kAlgKeyedHash);
    w.U16(kAlgSha256);
    w.U32(kSealedObjectAttributes);
    w.Buffer2B(auth_policy, kSha256DigestSize);
    w.U16(kAlgNull); // TPMS_KEYEDHASH_PARMS.scheme = TPM_ALG_NULL (sealed data)
    w.U16(0);        // unique (TPM2B_DIGEST, empty on create)
    w.EndSize16(pub_off);

    w.U16(0); // outsideInfo
    w.U32(0); // creationPCR
    return FinishCommand(w);
}

/// TPM2_Load: load a sealed child object under `parent_handle`.
inline constexpr u32 BuildLoad(u8* out, u32 capacity, u32 parent_handle, const u8* in_private, u16 private_len,
                               const u8* in_public, u16 public_len)
{
    if (parent_handle == 0 || in_private == nullptr || private_len == 0 || private_len > kMaxPrivateBlobBytes ||
        in_public == nullptr || public_len == 0 || public_len > kMaxPublicBlobBytes)
        return 0;

    Writer w(out, capacity);
    BeginCommand(w, kStSessions, kCcLoad);
    w.U32(parent_handle);
    WritePasswordAuth(w);
    w.Buffer2B(in_private, private_len);
    w.Buffer2B(in_public, public_len);
    return FinishCommand(w);
}

/// TPM2_Unseal authorized strictly by a live policy session handle.
/// Refuses `kRsPw` so callers cannot accidentally attempt password auth
/// on a policy-bound object.
inline constexpr u32 BuildUnseal(u8* out, u32 capacity, u32 item_handle, u32 policy_session)
{
    if (item_handle == 0 || policy_session == 0 || policy_session == kRsPw)
        return 0;

    Writer w(out, capacity);
    BeginCommand(w, kStSessions, kCcUnseal);
    w.U32(item_handle);
    WritePolicyAuth(w, policy_session);
    return FinishCommand(w);
}

// ---------------------------------------------------------------------------
// Response parsing
// ---------------------------------------------------------------------------

struct ResponseHeader
{
    u16 tag = 0;
    u32 size = 0;
    u32 code = 0;
    bool valid = false;
};

/// Parse the fixed 10-byte response header and sanity-check `size`
/// against what the transport actually read. A response claiming more
/// bytes than were received is `valid = false` — the caller must not
/// go on to parse a truncated body.
inline constexpr ResponseHeader ParseResponseHeader(const u8* data, u32 length)
{
    ResponseHeader header{};
    if (data == nullptr || length < kResponseHeaderSize)
        return header;

    Reader r(data, length);
    header.tag = r.U16();
    header.size = r.U32();
    header.code = r.U32();
    header.valid = !r.Overflowed() && header.size >= kResponseHeaderSize && header.size <= length;
    return header;
}

/// TPM2_GetRandom response body: a single TPM2B_DIGEST. Yields the
/// byte count actually returned, which the TPM is permitted to make
/// smaller than the request.
inline constexpr bool ParseGetRandom(const u8* data, u32 length, u8* out, u32 out_capacity, u16* out_length)
{
    const ResponseHeader header = ParseResponseHeader(data, length);
    if (!header.valid || header.code != kRcSuccess)
        return false;

    Reader r(data, header.size);
    if (!r.Skip(kResponseHeaderSize))
        return false;
    return r.Buffer2B(out, out_capacity, out_length);
}

/// TPM2_PCR_Read response body: pcrUpdateCounter, the selection the TPM
/// actually honoured, then a TPML_DIGEST. We ask for one PCR at a time,
/// so a reply carrying anything other than exactly one digest of the
/// expected size is rejected rather than guessed at.
inline constexpr bool ParsePcrReadSingle(const u8* data, u32 length, u8* out_digest, u32* out_update_counter)
{
    const ResponseHeader header = ParseResponseHeader(data, length);
    if (!header.valid || header.code != kRcSuccess)
        return false;

    Reader r(data, header.size);
    if (!r.Skip(kResponseHeaderSize))
        return false;

    const u32 update_counter = r.U32();

    // Skip the echoed TPML_PCR_SELECTION (bounded to avoid DoS on corrupt wire).
    const u32 selection_count = r.U32();
    if (r.Overflowed() || selection_count > 16u)
        return false;
    for (u32 i = 0; i < selection_count; ++i)
    {
        r.U16(); // hash
        const u8 select_size = r.U8();
        if (r.Overflowed() || !r.Skip(select_size))
            return false;
    }

    const u32 digest_count = r.U32();
    if (r.Overflowed() || digest_count != 1)
        return false;

    u16 digest_length = 0;
    if (!r.Buffer2B(out_digest, kSha256DigestSize, &digest_length))
        return false;
    if (digest_length != kSha256DigestSize)
        return false;

    if (out_update_counter != nullptr)
        *out_update_counter = update_counter;
    return true;
}

/// Parse a bare 10-byte `TPM_ST_NO_SESSIONS` success response (e.g.
/// TPM2_PolicyPCR, TPM2_FlushContext).
inline constexpr bool ParseEmptySuccess(const u8* data, u32 length)
{
    const ResponseHeader header = ParseResponseHeader(data, length);
    return header.valid && header.tag == kStNoSessions && header.code == kRcSuccess &&
           header.size == kResponseHeaderSize;
}

inline constexpr bool ParsePolicyPcr(const u8* data, u32 length)
{
    return ParseEmptySuccess(data, length);
}

inline constexpr bool ParseFlushContext(const u8* data, u32 length)
{
    return ParseEmptySuccess(data, length);
}

/// Parse TPM2_StartAuthSession response: sessionHandle + nonceTPM.
inline constexpr bool ParseStartAuthSession(const u8* data, u32 length, u32* out_session_handle,
                                            u8* out_nonce_tpm = nullptr, u32 out_nonce_cap = 0,
                                            u16* out_nonce_len = nullptr)
{
    if (out_session_handle == nullptr)
        return false;
    const ResponseHeader header = ParseResponseHeader(data, length);
    if (!header.valid || header.tag != kStNoSessions || header.code != kRcSuccess)
        return false;

    Reader r(data, header.size);
    if (!r.Skip(kResponseHeaderSize))
        return false;

    const u32 handle = r.U32();
    const u16 nonce_len = r.U16();
    if (r.Overflowed())
        return false;

    if (out_nonce_tpm != nullptr)
    {
        if (!r.Bytes(out_nonce_tpm, nonce_len, out_nonce_cap))
            return false;
    }
    else
    {
        if (!r.Skip(nonce_len))
            return false;
    }

    if (r.Overflowed() || r.Remaining() != 0)
        return false;

    *out_session_handle = handle;
    if (out_nonce_len != nullptr)
        *out_nonce_len = nonce_len;
    return true;
}

/// Parse TPM2_PolicyGetDigest response: exact 32-byte SHA-256 policyDigest.
inline constexpr bool ParsePolicyGetDigest(const u8* data, u32 length, u8 out_digest[kSha256DigestSize])
{
    if (out_digest == nullptr)
        return false;
    const ResponseHeader header = ParseResponseHeader(data, length);
    if (!header.valid || header.tag != kStNoSessions || header.code != kRcSuccess)
        return false;

    Reader r(data, header.size);
    if (!r.Skip(kResponseHeaderSize))
        return false;

    u16 digest_len = 0;
    if (!r.Buffer2B(out_digest, kSha256DigestSize, &digest_len))
        return false;
    return digest_len == kSha256DigestSize && !r.Overflowed() && r.Remaining() == 0;
}

/// Parse TPM2_CreatePrimary response: validates the bounded paramete
/// area (`outPublic`, `creationData`, `creationHash`, `creationTicket`,
/// `name`) and returns `objectHandle`.
inline constexpr bool ParseCreatePrimary(const u8* data, u32 length, u32* out_object_handle)
{
    if (out_object_handle == nullptr)
        return false;
    const ResponseHeader header = ParseResponseHeader(data, length);
    if (!header.valid || header.tag != kStSessions || header.code != kRcSuccess)
        return false;

    Reader r(data, header.size);
    if (!r.Skip(kResponseHeaderSize))
        return false;

    const u32 handle = r.U32();
    const u32 param_size = r.U32();
    if (r.Overflowed() || param_size > r.Remaining())
        return false;

    Reader pr(data + r.Position(), param_size);
    if (!pr.Skip2B() || !pr.Skip2B() || !pr.Skip2B()) // outPublic, creationData, creationHash
        return false;
    (void)pr.U16();   // creationTicket.tag
    (void)pr.U32();   // creationTicket.hierarchy
    if (!pr.Skip2B()) // creationTicket.digest
        return false;
    if (!pr.Skip2B()) // name
        return false;
    if (pr.Overflowed() || pr.Remaining() != 0)
        return false;
    if (!r.Skip(param_size))
        return false;

    *out_object_handle = handle;
    return true;
}

/// Parse TPM2_Create response: extracts `outPrivate` and `outPublic`
/// inside `parameterSize` and validates trailing creation metadata.
inline constexpr bool ParseCreate(const u8* data, u32 length, u8* out_private, u32 priv_cap, u16* out_private_len,
                                  u8* out_public, u32 pub_cap, u16* out_public_len)
{
    if (out_private == nullptr || out_private_len == nullptr || out_public == nullptr || out_public_len == nullptr)
        return false;
    const ResponseHeader header = ParseResponseHeader(data, length);
    if (!header.valid || header.tag != kStSessions || header.code != kRcSuccess)
        return false;

    Reader r(data, header.size);
    if (!r.Skip(kResponseHeaderSize))
        return false;

    const u32 param_size = r.U32();
    if (r.Overflowed() || param_size > r.Remaining())
        return false;

    Reader pr(data + r.Position(), param_size);
    u16 priv_len = 0;
    u16 pub_len = 0;
    if (!pr.Buffer2B(out_private, priv_cap, &priv_len))
        return false;
    if (!pr.Buffer2B(out_public, pub_cap, &pub_len))
        return false;
    if (!pr.Skip2B() || !pr.Skip2B()) // creationData, creationHash
        return false;
    (void)pr.U16();   // creationTicket.tag
    (void)pr.U32();   // creationTicket.hierarchy
    if (!pr.Skip2B()) // creationTicket.digest
        return false;
    if (pr.Overflowed() || pr.Remaining() != 0)
        return false;
    if (!r.Skip(param_size))
        return false;

    *out_private_len = priv_len;
    *out_public_len = pub_len;
    return true;
}

/// Parse TPM2_Load response: extracts `objectHandle` and validates the
/// bounded `name` parameter.
inline constexpr bool ParseLoad(const u8* data, u32 length, u32* out_object_handle)
{
    if (out_object_handle == nullptr)
        return false;
    const ResponseHeader header = ParseResponseHeader(data, length);
    if (!header.valid || header.tag != kStSessions || header.code != kRcSuccess)
        return false;

    Reader r(data, header.size);
    if (!r.Skip(kResponseHeaderSize))
        return false;

    const u32 handle = r.U32();
    const u32 param_size = r.U32();
    if (r.Overflowed() || param_size > r.Remaining())
        return false;

    Reader pr(data + r.Position(), param_size);
    if (!pr.Skip2B() || pr.Overflowed() || pr.Remaining() != 0)
        return false;
    if (!r.Skip(param_size))
        return false;

    *out_object_handle = handle;
    return true;
}

/// Parse TPM2_Unseal response: extracts `outData` (`TPM2B_SENSITIVE_DATA`)
/// strictly within `parameterSize` and `secret_cap`.
inline constexpr bool ParseUnseal(const u8* data, u32 length, u8* out_secret, u32 secret_cap, u16* out_secret_len)
{
    if (out_secret == nullptr || out_secret_len == nullptr)
        return false;
    const ResponseHeader header = ParseResponseHeader(data, length);
    if (!header.valid || header.tag != kStSessions || header.code != kRcSuccess)
        return false;

    Reader r(data, header.size);
    if (!r.Skip(kResponseHeaderSize))
        return false;

    const u32 param_size = r.U32();
    if (r.Overflowed() || param_size > r.Remaining())
        return false;

    Reader pr(data + r.Position(), param_size);
    u16 secret_len = 0;
    if (!pr.Buffer2B(out_secret, secret_cap, &secret_len))
        return false;
    if (pr.Overflowed() || pr.Remaining() != 0)
        return false;
    if (!r.Skip(param_size))
        return false;

    *out_secret_len = secret_len;
    return true;
}

} // namespace duetos::drivers::tpm::wire
