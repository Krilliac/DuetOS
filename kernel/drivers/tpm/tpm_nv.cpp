#include "drivers/tpm/tpm_nv.h"

#include "crypto/sha256.h"

/*
 * DuetOS — TPM 2.0 NV monotonic counters. See tpm_nv.h for the spec
 * basis and the attribute rationale.
 *
 * Context: freestanding; no locks, no globals. The kernel caller
 * (tpm.cpp) holds `g_tpm_lock` across a whole Ensure/Read/Increment so
 * the ReadPublic → verify → act sequence is not interleaved with other
 * TPM traffic from this kernel. Stack use per call: one 64-byte command
 * buffer and one 256-byte response buffer.
 */

namespace duetos::drivers::tpm
{

using ::duetos::core::Err;
using ::duetos::core::Result;

const char* TpmNvErrorName(TpmNvError error)
{
    switch (error)
    {
    case TpmNvError::None:
        return "none";
    case TpmNvError::NoDevice:
        return "no-device";
    case TpmNvError::InvalidIndex:
        return "invalid-index";
    case TpmNvError::NotDefined:
        return "not-defined";
    case TpmNvError::IndexMismatch:
        return "index-mismatch";
    case TpmNvError::NvSpaceExhausted:
        return "nv-space-exhausted";
    case TpmNvError::AuthFailed:
        return "auth-failed";
    case TpmNvError::Lockout:
        return "da-lockout";
    case TpmNvError::NvBusy:
        return "nv-busy";
    case TpmNvError::Uninitialized:
        return "uninitialized";
    case TpmNvError::Corrupt:
        return "corrupt-response";
    case TpmNvError::Transport:
        return "transport";
    case TpmNvError::TpmError:
        return "tpm-error";
    }
    return "unknown";
}

namespace nv
{

namespace
{

constexpr u32 kNvCommandBytes = 64;
constexpr u32 kNvResponseBytes = 256;

void WriteCounterNvPublic(wire::Writer& w, u32 nv_index, u32 attributes)
{
    w.U32(nv_index);
    w.U16(wire::kAlgSha256); // nameAlg
    w.U32(attributes);
    w.U16(0); // authPolicy: empty (no policy write/read/delete)
    w.U16(kCounterDataSize);
}

/// The response half of one password session: nonceTPM, sessionAttributes,
/// hmac. Must be the last thing in the response.
bool ConsumePasswordSessionResponse(wire::Reader& r)
{
    if (!r.Skip2B()) // nonceTPM
        return false;
    (void)r.U8();    // sessionAttributes
    if (!r.Skip2B()) // hmac
        return false;
    return !r.Overflowed() && r.Remaining() == 0;
}

/// Success-only header check; positions `r` after the header. The
/// transport length must equal responseSize exactly: bytes past the
/// declared size mean the transport and the TPM disagree about where the
/// response ends, so neither length can be trusted.
bool BeginSuccessResponse(const u8* data, u32 length, u16 expected_tag, wire::Reader* out_reader)
{
    const wire::ResponseHeader header = wire::ParseResponseHeader(data, length);
    if (!header.valid || header.size != length || header.tag != expected_tag || header.code != wire::kRcSuccess)
        return false;
    *out_reader = wire::Reader(data, header.size);
    return out_reader->Skip(wire::kResponseHeaderSize);
}

bool BytesEqual(const u8* a, const u8* b, u32 length)
{
    u8 diff = 0;
    for (u32 i = 0; i < length; ++i)
        diff = static_cast<u8>(diff | (a[i] ^ b[i]));
    return diff == 0;
}

/// Submit one command. `TpmNvError::None` means a success response is in
/// `response[0..*out_length)`.
TpmNvError Submit(const NvTransport& transport, const u8* command, u32 command_length, u8* response,
                  u32 response_capacity, u32* out_length)
{
    *out_length = 0;
    if (transport.transact == nullptr)
        return TpmNvError::NoDevice;
    if (command_length == 0)
        return TpmNvError::InvalidIndex; // the builders only refuse a bad index
    u32 response_code = wire::kRcSuccess;
    if (!transport.transact(transport.ctx, command, command_length, response, response_capacity, out_length,
                            &response_code))
        return TpmNvError::Transport;
    if (response_code != wire::kRcSuccess)
        return ClassifyNvResponseCode(response_code);
    if (*out_length > response_capacity)
        return TpmNvError::Corrupt;
    return TpmNvError::None;
}

/// ReadPublic + template check. Value is TPMA_NV_WRITTEN.
Result<bool, TpmNvError> VerifyCounter(const NvTransport& transport, u32 nv_index)
{
    u8 command[kNvCommandBytes];
    u8 response[kNvResponseBytes];
    u32 response_length = 0;
    const u32 command_length = BuildNvReadPublic(command, sizeof(command), nv_index);
    const TpmNvError submitted =
        Submit(transport, command, command_length, response, sizeof(response), &response_length);
    if (submitted != TpmNvError::None)
        return Err{submitted};

    NvPublic pub{};
    u8 name[kMaxNameBytes] = {};
    u16 name_length = 0;
    if (!ParseNvReadPublic(response, response_length, &pub, name, sizeof(name), &name_length))
        return Err{TpmNvError::Corrupt};
    if (!CounterPublicMatches(pub, name, name_length, nv_index))
        return Err{TpmNvError::IndexMismatch};
    return (pub.attributes & kAttrWritten) != 0;
}

Result<void, TpmNvError> DefineCounter(const NvTransport& transport, u32 nv_index)
{
    u8 command[kNvCommandBytes];
    u8 response[kNvResponseBytes];
    u32 response_length = 0;
    const u32 command_length = BuildNvDefineSpaceCounter(command, sizeof(command), nv_index);
    const TpmNvError submitted =
        Submit(transport, command, command_length, response, sizeof(response), &response_length);
    if (submitted != TpmNvError::None)
        return Err{submitted};
    if (!ParseNvNoParameters(response, response_length))
        return Err{TpmNvError::Corrupt};
    return {};
}

Result<void, TpmNvError> IncrementCounter(const NvTransport& transport, u32 nv_index)
{
    u8 command[kNvCommandBytes];
    u8 response[kNvResponseBytes];
    u32 response_length = 0;
    const u32 command_length = BuildNvIncrement(command, sizeof(command), nv_index);
    const TpmNvError submitted =
        Submit(transport, command, command_length, response, sizeof(response), &response_length);
    if (submitted != TpmNvError::None)
        return Err{submitted};
    if (!ParseNvNoParameters(response, response_length))
        return Err{TpmNvError::Corrupt};
    return {};
}

Result<u64, TpmNvError> ReadCounterValue(const NvTransport& transport, u32 nv_index)
{
    u8 command[kNvCommandBytes];
    u8 response[kNvResponseBytes];
    u32 response_length = 0;
    const u32 command_length = BuildNvReadCounter(command, sizeof(command), nv_index);
    const TpmNvError submitted =
        Submit(transport, command, command_length, response, sizeof(response), &response_length);
    if (submitted != TpmNvError::None)
        return Err{submitted};
    u64 value = 0;
    if (!ParseNvReadCounter(response, response_length, &value))
        return Err{TpmNvError::Corrupt};
    return value;
}

} // namespace

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

u32 BuildNvReadPublic(u8* out, u32 capacity, u32 nv_index)
{
    if (!wire::NvIndexInOwnerRange(nv_index))
        return 0;
    wire::Writer w(out, capacity);
    wire::BeginCommand(w, wire::kStNoSessions, wire::kCcNvReadPublic);
    w.U32(nv_index);
    return wire::FinishCommand(w);
}

u32 BuildNvDefineSpaceCounter(u8* out, u32 capacity, u32 nv_index)
{
    if (!wire::NvIndexInOwnerRange(nv_index))
        return 0;
    wire::Writer w(out, capacity);
    wire::BeginCommand(w, wire::kStSessions, wire::kCcNvDefineSpace);
    w.U32(wire::kRhOwner); // authHandle: owner hierarchy, empty owner auth
    wire::WritePasswordAuth(w);
    w.U16(0); // auth: the Index authValue is empty (see tpm_nv.h)
    const u32 public_size = w.BeginSize16();
    WriteCounterNvPublic(w, nv_index, kCounterAttributes);
    w.EndSize16(public_size);
    return wire::FinishCommand(w);
}

u32 BuildNvIncrement(u8* out, u32 capacity, u32 nv_index)
{
    if (!wire::NvIndexInOwnerRange(nv_index))
        return 0;
    wire::Writer w(out, capacity);
    wire::BeginCommand(w, wire::kStSessions, wire::kCcNvIncrement);
    w.U32(nv_index); // authHandle: the Index itself (TPMA_NV_AUTHWRITE)
    w.U32(nv_index); // nvIndex
    wire::WritePasswordAuth(w);
    return wire::FinishCommand(w);
}

u32 BuildNvReadCounter(u8* out, u32 capacity, u32 nv_index)
{
    if (!wire::NvIndexInOwnerRange(nv_index))
        return 0;
    wire::Writer w(out, capacity);
    wire::BeginCommand(w, wire::kStSessions, wire::kCcNvRead);
    w.U32(nv_index); // authHandle: the Index itself (TPMA_NV_AUTHREAD)
    w.U32(nv_index); // nvIndex
    wire::WritePasswordAuth(w);
    w.U16(kCounterDataSize); // size
    w.U16(0);                // offset (Part 3 §31.13 recommends 0 for counters)
    return wire::FinishCommand(w);
}

u32 MarshalCounterNvPublic(u8* out, u32 capacity, u32 nv_index, u32 attributes)
{
    wire::Writer w(out, capacity);
    WriteCounterNvPublic(w, nv_index, attributes);
    return w.Overflowed() ? 0 : w.Length();
}

bool ComputeCounterName(u32 nv_index, u32 attributes, u8 out_name[kCounterNameBytes])
{
    if (out_name == nullptr)
        return false;
    u8 public_area[kCounterNvPublicBytes];
    if (MarshalCounterNvPublic(public_area, sizeof(public_area), nv_index, attributes) != kCounterNvPublicBytes)
        return false;
    out_name[0] = static_cast<u8>(wire::kAlgSha256 >> 8);
    out_name[1] = static_cast<u8>(wire::kAlgSha256 & 0xFFu);
    crypto::Sha256Hash(public_area, kCounterNvPublicBytes, out_name + 2);
    return true;
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

bool ParseNvReadPublic(const u8* data, u32 length, NvPublic* out_public, u8* out_name, u32 name_capacity,
                       u16* out_name_length)
{
    if (out_public == nullptr || out_name == nullptr || out_name_length == nullptr)
        return false;
    wire::Reader r(nullptr, 0);
    if (!BeginSuccessResponse(data, length, wire::kStNoSessions, &r))
        return false;

    NvPublic staged{};
    const u16 public_size = r.U16();
    if (r.Overflowed() || public_size > kMaxNvPublicBytes || public_size < kCounterNvPublicBytes)
        return false;
    if (!r.Bytes(staged.raw, public_size, sizeof(staged.raw)))
        return false;
    staged.raw_len = public_size;

    wire::Reader pr(staged.raw, public_size);
    staged.nv_index = pr.U32();
    staged.name_alg = pr.U16();
    staged.attributes = pr.U32();
    staged.auth_policy_len = pr.U16();
    if (pr.Overflowed() || staged.auth_policy_len > 64u || !pr.Skip(staged.auth_policy_len))
        return false;
    staged.data_size = pr.U16();
    if (pr.Overflowed() || pr.Remaining() != 0)
        return false;

    u16 name_length = 0;
    const u32 name_cap = name_capacity < kMaxNameBytes ? name_capacity : kMaxNameBytes;
    if (!r.Buffer2B(out_name, name_cap, &name_length))
        return false;
    if (r.Overflowed() || r.Remaining() != 0)
        return false;

    *out_public = staged;
    *out_name_length = name_length;
    return true;
}

bool ParseNvNoParameters(const u8* data, u32 length)
{
    wire::Reader r(nullptr, 0);
    if (!BeginSuccessResponse(data, length, wire::kStSessions, &r))
        return false;
    const u32 parameter_size = r.U32();
    if (r.Overflowed() || parameter_size != 0)
        return false;
    return ConsumePasswordSessionResponse(r);
}

bool ParseNvReadCounter(const u8* data, u32 length, u64* out_value)
{
    if (out_value == nullptr)
        return false;
    wire::Reader r(nullptr, 0);
    if (!BeginSuccessResponse(data, length, wire::kStSessions, &r))
        return false;
    const u32 parameter_size = r.U32();
    if (r.Overflowed() || parameter_size != 2u + kCounterDataSize)
        return false;
    u8 counter[kCounterDataSize] = {};
    u16 counter_length = 0;
    if (!r.Buffer2B(counter, sizeof(counter), &counter_length) || counter_length != kCounterDataSize)
        return false;
    if (!ConsumePasswordSessionResponse(r))
        return false;

    u64 value = 0;
    for (u32 i = 0; i < kCounterDataSize; ++i)
        value = (value << 8) | counter[i];
    *out_value = value;
    return true;
}

TpmNvError ClassifyNvResponseCode(u32 response_code)
{
    if (response_code == wire::kRcSuccess)
        return TpmNvError::None;
    switch (wire::NormalizeResponseCode(response_code))
    {
    case wire::kRcHandle:
        return TpmNvError::NotDefined;
    case wire::kRcNvSpace:
        return TpmNvError::NvSpaceExhausted;
    case wire::kRcAuthFail:
    case wire::kRcBadAuth:
    case wire::kRcHierarchy:
    case wire::kRcNvAuthorization:
        return TpmNvError::AuthFailed;
    case wire::kRcLockout:
        return TpmNvError::Lockout;
    case wire::kRcNvRate:
    case wire::kRcNvUnavailable:
    case wire::kRcRetry:
    case wire::kRcTesting:
    case wire::kRcYielded:
        return TpmNvError::NvBusy;
    case wire::kRcNvUninitialized:
        return TpmNvError::Uninitialized;
    // Someone else's Index: already defined, not a counter, or lockable.
    case wire::kRcNvDefined:
    case wire::kRcAttributes:
    case wire::kRcNvLocked:
        return TpmNvError::IndexMismatch;
    default:
        return TpmNvError::TpmError;
    }
}

bool CounterPublicMatches(const NvPublic& pub, const u8* name, u16 name_length, u32 nv_index)
{
    if (name == nullptr || name_length != kCounterNameBytes || pub.raw_len != kCounterNvPublicBytes)
        return false;

    // TPMA_NV_WRITTEN is the only bit the TPM changes on its own for this
    // template; every other bit must be exactly ours.
    const u32 expected_attributes = kCounterAttributes | (pub.attributes & kAttrWritten);
    u8 expected_public[kCounterNvPublicBytes];
    if (MarshalCounterNvPublic(expected_public, sizeof(expected_public), nv_index, expected_attributes) !=
        kCounterNvPublicBytes)
        return false;
    if (!BytesEqual(pub.raw, expected_public, kCounterNvPublicBytes))
        return false;

    u8 expected_name[kCounterNameBytes];
    if (!ComputeCounterName(nv_index, expected_attributes, expected_name))
        return false;
    return BytesEqual(name, expected_name, kCounterNameBytes);
}

// ---------------------------------------------------------------------------
// Adoption logic
// ---------------------------------------------------------------------------

Result<u64, TpmNvError> NvCounterEnsure(const NvTransport& transport, u32 nv_index)
{
    if (!wire::NvIndexInOwnerRange(nv_index))
        return Err{TpmNvError::InvalidIndex};

    Result<bool, TpmNvError> written = VerifyCounter(transport, nv_index);
    if (!written.has_value())
    {
        if (written.error() != TpmNvError::NotDefined)
            return Err{written.error()};
        const Result<void, TpmNvError> defined = DefineCounter(transport, nv_index);
        if (!defined.has_value())
            return Err{defined.error()};
        // Re-read rather than assume: the TPM's view of what was defined is
        // what later boots will verify against.
        written = VerifyCounter(transport, nv_index);
        if (!written.has_value())
        {
            // IndexMismatch means "someone else's Index"; right after our own
            // define it means the TPM did not store what we sent.
            const TpmNvError error = written.error();
            return Err{error == TpmNvError::IndexMismatch ? TpmNvError::Corrupt : error};
        }
    }

    if (!written.value())
    {
        // Defined but never incremented (fresh, or a crash between define
        // and the first increment): the first increment gives it a value.
        const Result<void, TpmNvError> bumped = IncrementCounter(transport, nv_index);
        if (!bumped.has_value())
            return Err{bumped.error()};
        const Result<bool, TpmNvError> now_written = VerifyCounter(transport, nv_index);
        if (!now_written.has_value())
            return Err{now_written.error()};
        if (!now_written.value())
            return Err{TpmNvError::Corrupt}; // increment acknowledged but WRITTEN still clear
    }
    return ReadCounterValue(transport, nv_index);
}

Result<u64, TpmNvError> NvCounterRead(const NvTransport& transport, u32 nv_index)
{
    return NvCounterReadAnchored(transport, nv_index, nullptr);
}

Result<u64, TpmNvError> NvCounterReadAnchored(const NvTransport& transport, u32 nv_index, bool* out_anchor_proven)
{
    if (out_anchor_proven != nullptr)
        *out_anchor_proven = false;
    if (!wire::NvIndexInOwnerRange(nv_index))
        return Err{TpmNvError::InvalidIndex};
    const Result<bool, TpmNvError> written = VerifyCounter(transport, nv_index);
    if (!written.has_value())
        return Err{written.error()};
    if (!written.value())
        return Err{TpmNvError::Uninitialized};
    // NV_ReadPublic matched our template and Name with TPMA_NV_WRITTEN set:
    // the counter exists and was incremented, whatever NV_Read says next.
    if (out_anchor_proven != nullptr)
        *out_anchor_proven = true;
    return ReadCounterValue(transport, nv_index);
}

Result<u64, TpmNvError> NvCounterIncrement(const NvTransport& transport, u32 nv_index)
{
    if (!wire::NvIndexInOwnerRange(nv_index))
        return Err{TpmNvError::InvalidIndex};
    const Result<bool, TpmNvError> written = VerifyCounter(transport, nv_index);
    if (!written.has_value())
        return Err{written.error()};
    const Result<void, TpmNvError> bumped = IncrementCounter(transport, nv_index);
    if (!bumped.has_value())
        return Err{bumped.error()};
    return ReadCounterValue(transport, nv_index);
}

} // namespace nv
} // namespace duetos::drivers::tpm
