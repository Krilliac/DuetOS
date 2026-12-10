#pragma once

#include "net/bluetooth/smp_crypto.h"
#include "util/types.h"

/*
 * DuetOS -- Bluetooth LE Security Manager Protocol (SMP), central/initiator
 * role (Core 5.4 Vol 3 Part H), plus an in-memory bond store.
 *
 * Pairing methods:
 *   - LE Secure Connections (P-256 ECDH, f4/f5/f6/g2):
 *       Just Works, Numeric Comparison, Passkey Entry (we display or we
 *       input). OOB is not offered (our OOB flag is 0); a peer that
 *       forces OOB is refused with OOB Not Available.
 *   - LE legacy pairing (c1/s1, Just Works / Passkey) ONLY when
 *     SmpPolicy::allow_legacy is set. Default policy refuses a peer that
 *     does not support Secure Connections (Authentication Requirements).
 *
 * After phase 2 the session asks the host (SmpHost::start_encryption) to
 * issue HCI LE Enable Encryption with the LTK (SC: EDIV = 0, Rand = 0;
 * legacy: the STK). Once the controller reports Encryption Change the
 * responder's keys (IRK + identity address, CSRK, legacy LTK/EDIV/Rand)
 * are collected and, if both sides requested bonding, stored in the
 * SmpBondStore. A later connection to a bonded peer re-encrypts straight
 * from the store (SmpSession::StartSecurity).
 *
 * Hostile-peer handling: every PDU length is checked against its opcode;
 * out-of-sequence PDUs fail the pairing (Unspecified Reason); the peer
 * public key must lie on P-256, must differ from ours (reflection), and
 * must not be the spec debug key unless SmpPolicy::allow_debug_keys;
 * confirm / DHKey-check values are compared in constant time; key sizes
 * below SmpPolicy::min_key_size are refused; the 30 s SMP timeout fails
 * the session and no further SMP traffic is accepted on it.
 *
 * Byte order: SmpAddress::addr and every key stored in SmpBond are in HCI
 * / air order (least-significant octet first); smp.cpp converts to the
 * spec order smp_crypto expects.
 *
 * Threading: an SmpSession / SmpBondStore has no internal lock. All calls
 * for one connection must come from one context (the Bluetooth host task
 * that also owns the HCI event and ACL pumps). The P-256 work runs inside
 * HandlePdu/StartPairing, so that context must be a task with a normal
 * kernel stack (never IRQ).
 */

namespace duetos::net::bluetooth
{

// SMP command codes (Vol 3 Part H section 3.3).
inline constexpr u8 kSmpPairingRequest = 0x01u;
inline constexpr u8 kSmpPairingResponse = 0x02u;
inline constexpr u8 kSmpPairingConfirm = 0x03u;
inline constexpr u8 kSmpPairingRandom = 0x04u;
inline constexpr u8 kSmpPairingFailed = 0x05u;
inline constexpr u8 kSmpEncryptionInformation = 0x06u;
inline constexpr u8 kSmpCentralIdentification = 0x07u;
inline constexpr u8 kSmpIdentityInformation = 0x08u;
inline constexpr u8 kSmpIdentityAddressInformation = 0x09u;
inline constexpr u8 kSmpSigningInformation = 0x0Au;
inline constexpr u8 kSmpSecurityRequest = 0x0Bu;
inline constexpr u8 kSmpPairingPublicKey = 0x0Cu;
inline constexpr u8 kSmpPairingDhKeyCheck = 0x0Du;
inline constexpr u8 kSmpKeypressNotification = 0x0Eu;

// IO capabilities (section 3.5.1).
inline constexpr u8 kSmpIoDisplayOnly = 0x00u;
inline constexpr u8 kSmpIoDisplayYesNo = 0x01u;
inline constexpr u8 kSmpIoKeyboardOnly = 0x02u;
inline constexpr u8 kSmpIoNoInputNoOutput = 0x03u;
inline constexpr u8 kSmpIoKeyboardDisplay = 0x04u;

// AuthReq bits.
inline constexpr u8 kSmpAuthBonding = 0x01u;
inline constexpr u8 kSmpAuthMitm = 0x04u;
inline constexpr u8 kSmpAuthSc = 0x08u;
inline constexpr u8 kSmpAuthKeypress = 0x10u;
inline constexpr u8 kSmpAuthCt2 = 0x20u;

// Key distribution bits.
inline constexpr u8 kSmpDistEncKey = 0x01u;
inline constexpr u8 kSmpDistIdKey = 0x02u;
inline constexpr u8 kSmpDistSignKey = 0x04u;

// Pairing Failed reasons (section 3.5.5).
inline constexpr u8 kSmpErrPasskeyEntryFailed = 0x01u;
inline constexpr u8 kSmpErrOobNotAvailable = 0x02u;
inline constexpr u8 kSmpErrAuthRequirements = 0x03u;
inline constexpr u8 kSmpErrConfirmValueFailed = 0x04u;
inline constexpr u8 kSmpErrPairingNotSupported = 0x05u;
inline constexpr u8 kSmpErrEncryptionKeySize = 0x06u;
inline constexpr u8 kSmpErrCommandNotSupported = 0x07u;
inline constexpr u8 kSmpErrUnspecified = 0x08u;
inline constexpr u8 kSmpErrRepeatedAttempts = 0x09u;
inline constexpr u8 kSmpErrInvalidParameters = 0x0Au;
inline constexpr u8 kSmpErrDhKeyCheckFailed = 0x0Bu;
inline constexpr u8 kSmpErrNumericComparisonFailed = 0x0Cu;
// Local-only pseudo reasons (never sent on air).
inline constexpr u8 kSmpErrLocalTimeout = 0xF0u;
inline constexpr u8 kSmpErrLocalEncryptionFailed = 0xF1u;
inline constexpr u8 kSmpErrLocalTransport = 0xF2u;
inline constexpr u8 kSmpErrLocalBondConflict = 0xF3u; // new keys weaker than the stored bond

inline constexpr u64 kSmpTimeoutMs = 30000u;
inline constexpr u32 kSmpMaxBonds = 8u;
inline constexpr u32 kSmpPasskeyRounds = 20u;

inline constexpr u8 kBdAddrPublic = 0x00u;
inline constexpr u8 kBdAddrRandom = 0x01u;

struct SmpAddress
{
    u8 type;    // kBdAddrPublic / kBdAddrRandom
    u8 addr[6]; // HCI order (LSB first)
};

struct SmpPolicy
{
    u8 io_capability;      // our IO capability
    bool bonding;          // request bonding (store keys)
    bool require_mitm;     // refuse Just Works
    bool allow_legacy;     // permit LE legacy pairing
    bool allow_debug_keys; // accept the spec debug public key from a peer
    u8 min_key_size;       // 7..16
    /// Just Works (no MITM protection) only proceeds after the user
    /// approves it through SmpHost::approve_just_works + UserConfirm; a
    /// host without that callback cannot complete a Just Works pairing.
    bool confirm_just_works;
};

/// Secure defaults: DisplayYesNo, bonding, MITM preferred but not
/// required (keyboards without a display must still pair) -- yet Just
/// Works needs explicit user approval, SC only, debug keys refused,
/// 16-octet keys.
SmpPolicy SmpDefaultPolicy();

struct SmpBond
{
    bool valid;
    SmpAddress peer;     // address the link was made to
    bool has_identity;   // peer sent IRK + identity address
    SmpAddress identity; // peer identity address
    u8 irk[16];          // HCI order
    bool has_ltk;
    u8 ltk[16];              // HCI order
    u16 ediv;                // 0 for SC
    u8 rand[8];              // 0 for SC
    u8 key_size;             // 7..16
    bool authenticated;      // MITM-protected method was used
    bool user_approved;      // Just Works the user explicitly approved
    bool secure_connections; // LE SC (vs legacy)
    bool has_csrk;
    u8 csrk[16]; // HCI order
};

enum class SmpBondStoreResult : u8
{
    Stored = 0,       // new entry, or an allowed replacement
    Invalid,          // b.valid == false
    Full,             // no free slot for a new peer
    Weaker,           // would replace a stronger bond: refused
    RepairDisallowed, // matches an existing bond and re-pairing is off
};

class SmpBondStore
{
  public:
    /// Wipes every bond. Re-pairing policy is reset to "disallowed".
    void Clear();
    /// Host policy: may a new pairing replace an existing bond for the
    /// same link or identity address? Default false (the user must remove
    /// the old bond first).
    void SetAllowRepair(bool allow) { allow_repair_ = allow; }
    bool AllowRepair() const { return allow_repair_; }
    /// Insert a bond. If `b` matches existing entries by link address or
    /// identity address it replaces them only when re-pairing is allowed
    /// AND `b` is at least as strong on every axis (authenticated,
    /// secure_connections, key_size) as each matched entry; otherwise the
    /// stored keys are kept and the conflict is counted. This blocks an
    /// attacker that spoofs a bonded identity address through a weaker
    /// pairing (Just Works / legacy / shorter key) from overwriting the LTK.
    SmpBondStoreResult Store(const SmpBond& b);
    /// Find by link address, by identity address, or by resolving a
    /// resolvable private address with each stored IRK.
    const SmpBond* Find(const SmpAddress& addr) const;
    bool Remove(const SmpAddress& addr);
    u32 Count() const;
    const SmpBond* At(u32 index) const;
    /// Number of replacements refused (Weaker / RepairDisallowed).
    u32 Conflicts() const { return conflicts_; }
    SmpBondStoreResult LastConflict() const { return last_conflict_; }

  private:
    SmpBond bonds_[kSmpMaxBonds] = {};
    bool allow_repair_ = false;
    u32 conflicts_ = 0u;
    SmpBondStoreResult last_conflict_ = SmpBondStoreResult::Stored;
};

struct SmpHost
{
    void* ctx;
    /// Send one SMP PDU on L2CAP fixed channel 0x0006 of `handle`.
    bool (*send_pdu)(void* ctx, u16 handle, const u8* pdu, u32 len);
    /// Issue HCI LE Enable Encryption. `ltk` / `rand` are HCI order.
    bool (*start_encryption)(void* ctx, u16 handle, const u8 ltk[16], u16 ediv, const u8 rand[8]);
    /// Fill `buf` with cryptographically secure random bytes.
    void (*random)(void* ctx, u8* buf, u32 len);
    /// Numeric Comparison: show `value` (000000..999999); the user answers
    /// through SmpSession::UserConfirm. May be null (then NC is refused).
    void (*numeric_comparison)(void* ctx, u16 handle, u32 value);
    /// Passkey Entry, we display: show `passkey` for the user to type on
    /// the peer. May be null (then this method is refused).
    void (*display_passkey)(void* ctx, u16 handle, u32 passkey);
    /// Passkey Entry, we input: ask the user; answer via UserPasskey.
    /// May be null (then this method is refused).
    void (*request_passkey)(void* ctx, u16 handle);
    /// Just Works approval (SmpPolicy::confirm_just_works): ask the user
    /// whether to pair with this unauthenticated peer; answer through
    /// UserConfirm. May be null (then Just Works is refused).
    void (*approve_just_works)(void* ctx, u16 handle);
    /// Terminal notification: `status` 0 = paired/encrypted, else reason.
    /// kSmpErrLocalBondConflict means the link is encrypted with fresh
    /// keys but they were NOT stored because a stronger bond exists for
    /// that identity (or re-pairing is disallowed): the host should log
    /// the conflict and disconnect.
    void (*complete)(void* ctx, u16 handle, u8 status, const SmpBond* bond);
};

enum class SmpState : u8
{
    Idle = 0,
    WaitPairingResponse,
    WaitPublicKey,
    WaitConfirm,
    WaitRandom,
    WaitUserConfirm,
    WaitUserPasskey,
    WaitDhKeyCheck,
    WaitLegacyConfirm,
    WaitLegacyRandom,
    WaitEncryption,
    KeyDistribution,
    Paired,
    Failed,
    WaitJustWorksApproval, // user must approve an unauthenticated pairing
};

enum class SmpMethod : u8
{
    None = 0,
    JustWorks,
    NumericComparison,
    PasskeyDisplay, // we display, peer inputs
    PasskeyInput,   // we input (peer displays, or both input)
};

class SmpSession
{
  public:
    void Init(u16 handle, const SmpAddress& local, const SmpAddress& peer, const SmpPolicy& policy, const SmpHost* host,
              SmpBondStore* store);

    /// Begin pairing (send Pairing Request).
    bool StartPairing();
    /// Encrypt with a stored bond if one exists, otherwise pair.
    bool StartSecurity();

    /// Feed one SMP PDU received on CID 0x0006.
    bool HandlePdu(const u8* pdu, u32 len);
    /// HCI Encryption Change / Key Refresh Complete for this link.
    void OnEncryptionChanged(u8 status, bool enabled);
    /// Numeric Comparison answer, or the Just Works approval answer.
    bool UserConfirm(bool accept);
    /// Passkey Entry (we input) answer, 0..999999.
    bool UserPasskey(u32 passkey);
    /// Drive the 30 s SMP timeout. `now_ms` is a monotonic clock.
    void Tick(u64 now_ms);

    SmpState State() const { return state_; }
    SmpMethod Method() const { return method_; }
    u8 FailReason() const { return fail_reason_; }
    bool SecureConnections() const { return sc_; }
    u8 KeySize() const { return key_size_; }
    u16 Handle() const { return handle_; }
    const SmpBond& Bond() const { return bond_; }

  private:
    bool Send(const u8* pdu, u32 len);
    void Fail(u8 reason, bool send);
    void Finish(u8 status);
    void Touch();
    bool HandlePairingResponse(const u8* pdu, u32 len);
    bool ContinueAfterMethod();
    bool HandlePublicKey(const u8* pdu, u32 len);
    bool HandleConfirm(const u8* pdu, u32 len);
    bool HandleRandom(const u8* pdu, u32 len);
    bool HandleDhKeyCheck(const u8* pdu, u32 len);
    bool HandleKeyDistribution(u8 code, const u8* pdu, u32 len);
    bool HandleSecurityRequest(const u8* pdu, u32 len);
    SmpMethod SelectMethod() const;
    bool SendPublicKey();
    bool SendScConfirm();
    bool SendScRandom();
    bool SendDhKeyCheck();
    bool SendLegacyConfirm();
    bool BeginAuthStage1();
    bool StartLinkEncryption(const u8 key_spec[16], u16 ediv, const u8 rand[8]);
    void ComputeIoCap(bool local, u8 out[3]) const;
    void AddressSpec(const SmpAddress& a, u8 out[7]) const;
    void CheckKeyDistributionDone();
    void RandomBytes(u8* buf, u32 len);
    u32 RandomPasskey();

    u16 handle_ = 0u;
    SmpAddress local_{};
    SmpAddress peer_{};
    SmpPolicy policy_{};
    const SmpHost* host_ = nullptr;
    SmpBondStore* store_ = nullptr;

    SmpState state_ = SmpState::Idle;
    SmpMethod method_ = SmpMethod::None;
    u8 fail_reason_ = 0u;
    bool sc_ = false;
    bool mitm_ = false;
    bool bonding_ = false;
    bool encrypting_with_bond_ = false;
    bool user_approved_ = false;
    u8 key_size_ = 0u;
    u8 peer_dist_ = 0u; // keys we expect from the responder
    u8 got_dist_ = 0u;  // keys received so far (bit per kSmpDist*)
    bool got_id_info_ = false;
    bool got_enc_info_ = false;

    u8 preq_[7] = {}; // wire order
    u8 pres_[7] = {}; // wire order

    // Spec order (MSB first) from here on.
    u8 priv_[32] = {};
    P256PublicKey local_pk_{};
    P256PublicKey peer_pk_{};
    u8 dhkey_[32] = {};
    u8 na_[16] = {};
    u8 nb_[16] = {};
    u8 peer_confirm_[16] = {};
    u8 mackey_[16] = {};
    u8 ltk_[16] = {};
    u8 tk_[16] = {}; // legacy temporary key
    u32 passkey_ = 0u;
    u32 passkey_round_ = 0u;

    u64 last_activity_ms_ = 0u;
    u64 now_ms_ = 0u;

    SmpBond bond_{};
};

// ---- PDU helpers (pure; exposed for tests) ---------------------------------

struct SmpPairingParams
{
    u8 io_capability;
    u8 oob_flag;
    u8 auth_req;
    u8 max_key_size;
    u8 init_key_dist;
    u8 resp_key_dist;
};

/// Encode Pairing Request (code 0x01) or Response (0x02): 7 bytes.
bool SmpEncodePairing(u8 code, const SmpPairingParams& p, u8 out[7]);
/// Decode + validate a Pairing Request/Response PDU.
bool SmpDecodePairing(const u8* pdu, u32 len, u8 expected_code, SmpPairingParams* out);
/// Expected total PDU length for `code`, or 0 for an unknown code.
u32 SmpPduLength(u8 code);

} // namespace duetos::net::bluetooth
