#pragma once

#include "drivers/tpm/tpm_wire.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — TPM 2.0 NV monotonic counters (marshalling + adoption logic).
 *
 * FREESTANDING on purpose: no kernel globals, no MMIO, no locks, no
 * allocation. Every function here runs over caller-owned buffers or a
 * caller-supplied `NvTransport`, so `tests/host/test_tpm_nv_w2t.cpp`
 * drives the whole adopt/define/increment logic against a fake TPM.
 * The kernel binds the transport to the locked TIS/CRB pipe in
 * `tpm.cpp` (`TpmNvCounterEnsure` / `Read` / `Increment`); nothing in
 * this header can submit a command that is not one of the four NV
 * builders below, so it is not a passthrough.
 *
 * Spec basis (TCG TPM 2.0 Library, rev 1.59):
 *   Part 3 §31.3 NV_DefineSpace, §31.6 NV_ReadPublic, §31.8 NV_Increment,
 *          §31.13 NV_Read. A counter's dataSize must be 8 (§31.3).
 *   Part 1 §37.2.6.3: a counter has no value until its first increment
 *          (TPMA_NV_WRITTEN clear, reads fail with TPM_RC_NV_UNINITIALIZED);
 *          the first increment starts it above any value a counter with
 *          the same Name ever had. The reference implementation does this
 *          with one TPM-wide maxCount that every deleted written counter
 *          folds into (NOTE 2 there), and a new counter starts at
 *          maxCount + 1. So undefine + redefine cannot roll the counter
 *          back; it shows up as a forward jump in value. An identical
 *          redefinition has the same Name, so the Name check cannot see it.
 *   Part 1 "Names" clause, Table 3: an NV Index Name is
 *          nameAlg || H_nameAlg(TPMS_NV_PUBLIC).
 *
 * Counter attributes (`nv::kCounterAttributes`), and why:
 *   TPM_NT_COUNTER        monotonic; only TPM2_NV_Increment changes it.
 *   AUTHWRITE + AUTHREAD  authorised by the Index's own authValue, which
 *                         is empty. Owner auth is needed only once, to
 *                         define the Index; a later owner password set by
 *                         another OS does not break increments. Anyone
 *                         with TPM access can increment, which is only a
 *                         denial of service (the store reads as rolled
 *                         back and boots RAM-only); nobody can decrement.
 *   NO_DA                 the authValue is empty and public, so there is
 *                         nothing to guess; without NO_DA a TPM put into
 *                         dictionary-attack lockout by other software
 *                         would also block our increments (Part 1 §19.8).
 *   no ORDERLY            an orderly counter is advanced on a disorderly
 *                         reset (Part 3 §31.8), which would read as an
 *                         epoch mismatch after every crash.
 *   no POLICY_DELETE, no CLEAR_STCLEAR (not allowed for counters), no
 *   PLATFORMCREATE (owner-defined), no lock attributes.
 *
 * An existing Index is adopted only if its TPMS_NV_PUBLIC is byte-equal
 * to that template (TPMA_NV_WRITTEN excepted) AND its Name equals the
 * Name computed from the template. Anything else is `IndexMismatch`.
 *
 * GAP: commands run under a password session in the clear, like the
 * rest of the sealing tier — a bus interposer could forge responses.
 * Revisit with salted HMAC sessions bound to the Index Name.
 */

namespace duetos::drivers::tpm
{

/// Distinct answers for every way an NV counter operation can fail.
enum class TpmNvError : u8
{
    None = 0,
    NoDevice,         // no TPM present / transport not up
    InvalidIndex,     // index outside the Owner NV range
    NotDefined,       // Index does not exist (TPM_RC_HANDLE)
    IndexMismatch,    // Index exists but attributes/size/policy/Name differ — refused
    NvSpaceExhausted, // TPM_RC_NV_SPACE: no room to define the Index
    AuthFailed,       // owner or Index authorisation refused, or hierarchy disabled
    Lockout,          // TPM_RC_LOCKOUT: dictionary-attack lockout
    NvBusy,           // NV rate-limited / unavailable / TPM retry or self-testing
    Uninitialized,    // counter defined but never incremented
    Corrupt,          // malformed or inconsistent response
    Transport,        // the bus failed before a valid response header arrived
    TpmError,         // any other TPM response code
};

/// Stable short name for logs. Never null.
const char* TpmNvErrorName(TpmNvError error);

namespace nv
{

// TPMA_NV bits used here (Part 2, TPMA_NV). Values cross-checked against
// tpm2-tss include/tss2/tss2_tpm2_types.h.
inline constexpr u32 kAttrAuthWrite = 1u << 2;
inline constexpr u32 kAttrTypeShift = 4;
inline constexpr u32 kAttrTypeMask = 0xFu << kAttrTypeShift;
inline constexpr u32 kNtCounter = 0x1u;
inline constexpr u32 kAttrAuthRead = 1u << 18;
inline constexpr u32 kAttrNoDa = 1u << 25;
inline constexpr u32 kAttrWritten = 1u << 29;

inline constexpr u32 kCounterAttributes = kAttrAuthWrite | (kNtCounter << kAttrTypeShift) | kAttrAuthRead | kAttrNoDa;
inline constexpr u16 kCounterDataSize = 8;

// DuetOS NV indices, all in the Owner range (wire::NvIndexInOwnerRange).
// The registry assigns nothing inside that range (Table 4: "<N/A>"), so
// any value there may collide with other owner software; a collision is
// detected by the attribute + Name check and refused, never adopted.
/// Auth-store rollback epoch: defined at key provisioning and incremented
/// once per sealed auth-store save (security/seal_store.cpp); its existence
/// is the TPM anchor of security/seal_key.cpp.
inline constexpr u32 kNvIndexRollbackCounter = 0x018D0E00u;
/// Boot self-test counter. Kept separate so the self-test's per-boot
/// increment can never desynchronise the rollback epoch.
inline constexpr u32 kNvIndexSelfTestCounter = 0x018D0E01u;
/// Sealed measured-boot baseline epoch (drivers/tpm/tpm_baseline_store.h):
/// incremented once per TPMBASE.DAT provisioning (operator
/// `tpm.baseline=seal`; the first one also defines it and spends one
/// extra increment initialising it, see TpmNvCounterEnsure), read on every
/// boot check. Only the ordering matters, never the absolute value. A store whose manifest
/// epoch is below it is an older copy put back (rollback); a defined counter
/// with no store means TPMBASE.DAT was deleted. Separate from the auth-store
/// epoch so neither store's saves can move the other's floor.
inline constexpr u32 kNvIndexBaselineCounter = 0x018D0E02u;
/// RBAC-store rollback epoch (RBAC.DUE, security/seal_store.cpp): defined on
/// the first counter-bound RBAC.DUE save and incremented once per save.
/// Separate from the auth-store and baseline epochs so neither store's saves
/// can move the other's floor.
inline constexpr u32 kNvIndexRbacRollbackCounter = 0x018D0E03u;
/// Update anti-rollback floor record version counter (security/update_floor.h,
/// bound in security/seal_update_floor.cpp): ordering only, never the epoch.
/// Separate from the other counters so no store's saves move this floor.
inline constexpr u32 kNvIndexUpdateFloorCounter = 0x018D0E04u;
static_assert(kNvIndexUpdateFloorCounter != kNvIndexRollbackCounter &&
                  kNvIndexUpdateFloorCounter != kNvIndexSelfTestCounter &&
                  kNvIndexUpdateFloorCounter != kNvIndexBaselineCounter &&
                  kNvIndexUpdateFloorCounter != kNvIndexRbacRollbackCounter,
              "update floor counter index collides with another DuetOS NV index");

// TPMS_NV_PUBLIC: nvIndex(4) nameAlg(2) attributes(4) authPolicy(2+<=64) dataSize(2).
inline constexpr u32 kMaxNvPublicBytes = 4 + 2 + 4 + 2 + 64 + 2;
inline constexpr u32 kCounterNvPublicBytes = 4 + 2 + 4 + 2 + 0 + 2;
// TPM2B_NAME payload for a hash-named entity: nameAlg(2) + digest(<=64).
inline constexpr u32 kMaxNameBytes = 2 + 64;
inline constexpr u32 kCounterNameBytes = 2 + wire::kSha256DigestSize;

/// Decoded TPMS_NV_PUBLIC plus the exact wire bytes it came from.
/// Trivially copyable aggregate; no default member initializers.
struct NvPublic
{
    u32 nv_index;
    u16 name_alg;
    u32 attributes;
    u16 auth_policy_len;
    u16 data_size;
    u16 raw_len;
    u8 raw[kMaxNvPublicBytes];
};

// --- Builders: total command bytes, or 0 on invalid arguments / overflow.

/// TPM2_NV_ReadPublic(nvIndex). No sessions.
u32 BuildNvReadPublic(u8* out, u32 capacity, u32 nv_index);
/// TPM2_NV_DefineSpace under TPM_RH_OWNER (password session, empty
/// owner auth), empty Index authValue, `kCounterAttributes`, SHA-256
/// nameAlg, empty authPolicy, dataSize 8.
u32 BuildNvDefineSpaceCounter(u8* out, u32 capacity, u32 nv_index);
/// TPM2_NV_Increment authorised by the Index itself (AUTHWRITE, empty password).
u32 BuildNvIncrement(u8* out, u32 capacity, u32 nv_index);
/// TPM2_NV_Read of the 8-byte counter, authorised by the Index itself (AUTHREAD).
u32 BuildNvReadCounter(u8* out, u32 capacity, u32 nv_index);

/// Marshal the counter template's TPMS_NV_PUBLIC with `attributes`
/// (normally `kCounterAttributes`, optionally | `kAttrWritten`).
/// Returns bytes written (`kCounterNvPublicBytes`) or 0.
u32 MarshalCounterNvPublic(u8* out, u32 capacity, u32 nv_index, u32 attributes);
/// Name of the counter template: kAlgSha256 || SHA-256(TPMS_NV_PUBLIC).
bool ComputeCounterName(u32 nv_index, u32 attributes, u8 out_name[kCounterNameBytes]);

// --- Parsers (success responses only; error codes are classified separately).

/// TPM2_NV_ReadPublic: TPM2B_NV_PUBLIC + TPM2B_NAME, nothing after.
bool ParseNvReadPublic(const u8* data, u32 length, NvPublic* out_public, u8* out_name, u32 name_capacity,
                       u16* out_name_length);
/// TPM2_NV_DefineSpace / TPM2_NV_Increment: parameterSize 0 followed by
/// exactly one password-session response.
bool ParseNvNoParameters(const u8* data, u32 length);
/// TPM2_NV_Read of a counter: an 8-byte TPM2B_MAX_NV_BUFFER, big-endian.
bool ParseNvReadCounter(const u8* data, u32 length, u64* out_value);

/// Map a non-success TPM response code to a `TpmNvError`.
TpmNvError ClassifyNvResponseCode(u32 response_code);

/// True iff `pub` + `name` describe exactly the DuetOS counter template
/// at `nv_index` (TPMA_NV_WRITTEN may be either value).
bool CounterPublicMatches(const NvPublic& pub, const u8* name, u16 name_length, u32 nv_index);

/// One command/response exchange. Returns false only if no valid
/// response header arrived (bus failure). On true, `*out_response_length`
/// is the bytes in `response` and `*out_response_code` the header's code.
struct NvTransport
{
    void* ctx;
    bool (*transact)(void* ctx, const u8* command, u32 command_length, u8* response, u32 response_capacity,
                     u32* out_response_length, u32* out_response_code);
};

/// Adopt or define the counter at `nv_index`, initialising it if it has
/// never been incremented, and return its current value.
::duetos::core::Result<u64, TpmNvError> NvCounterEnsure(const NvTransport& transport, u32 nv_index);
/// Verify the Index, then read its value.
::duetos::core::Result<u64, TpmNvError> NvCounterRead(const NvTransport& transport, u32 nv_index);
/// NvCounterRead that also says whether the counter's existence is proven.
/// `*out_anchor_proven` (may be null) is true iff NV_ReadPublic showed the
/// Index is exactly the DuetOS template, Name included, with
/// TPMA_NV_WRITTEN set: the counter was defined AND incremented, so it is
/// true even when the NV_Read that follows fails (busy, bus, auth,
/// malformed, or a code that contradicts ReadPublic). False when
/// ReadPublic failed (existence unknown), the Index is undefined or
/// foreign (IndexMismatch), or it was never incremented (Uninitialized).
::duetos::core::Result<u64, TpmNvError> NvCounterReadAnchored(const NvTransport& transport, u32 nv_index,
                                                              bool* out_anchor_proven);
/// Verify the Index, increment it, and return the new value.
::duetos::core::Result<u64, TpmNvError> NvCounterIncrement(const NvTransport& transport, u32 nv_index);

} // namespace nv
} // namespace duetos::drivers::tpm
