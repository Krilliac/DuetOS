#pragma once

#include "util/types.h"

/*
 * DuetOS -- BR/EDR Secure Simple Pairing, host side (Core 5.4 Vol 2
 * Part F / Vol 3 Part C section 5.2 / Vol 4 Part E section 7.7). The
 * controller runs the SSP protocol; the host answers its events:
 *
 *   IO Capability Request         -> IO Capability Request Reply
 *   User Confirmation Request     -> Reply / Negative Reply (NC via UI;
 *                                    Just Works only when policy allows
 *                                    unauthenticated keys AND the user
 *                                    approves it, like LE SMP Just Works)
 *   User Passkey Request          -> Reply via UI, else Negative Reply
 *   User Passkey Notification     -> UI displays the passkey (keyboards)
 *   PIN Code Request              -> always Negative Reply (legacy PIN
 *                                    pairing is refused)
 *   Link Key Request              -> stored key if it still meets policy
 *   Link Key Notification         -> policy check (debug keys always
 *                                    refused; legacy / P-192 / unauth
 *                                    per policy), downgrade-safe store
 *   Authentication Complete       -> Set Connection Encryption
 *   Encryption Change (on)        -> Read Encryption Key Size; a key
 *                                    shorter than policy disconnects
 *                                    (KNOB, CVE-2019-9506)
 *
 * Bonds live in an in-memory table (no persistent key store exists in
 * the kernel); a key never replaces a stored one for the same address
 * unless re-pairing is allowed AND it is at least as strong.
 *
 * Threading: SspManager has no lock; all calls on the Bluetooth host
 * task that owns the HCI event pump. Callbacks run synchronously.
 */

namespace duetos::net::bluetooth
{

// Event codes.
inline constexpr u8 kEvtAuthenticationComplete = 0x06u;
inline constexpr u8 kEvtSspEncryptionChange = 0x08u;
inline constexpr u8 kEvtSspCommandComplete = 0x0Eu;
inline constexpr u8 kEvtPinCodeRequest = 0x16u;
inline constexpr u8 kEvtLinkKeyRequest = 0x17u;
inline constexpr u8 kEvtLinkKeyNotification = 0x18u;
inline constexpr u8 kEvtIoCapabilityRequest = 0x31u;
inline constexpr u8 kEvtIoCapabilityResponse = 0x32u;
inline constexpr u8 kEvtUserConfirmationRequest = 0x33u;
inline constexpr u8 kEvtUserPasskeyRequest = 0x34u;
inline constexpr u8 kEvtSimplePairingComplete = 0x36u;
inline constexpr u8 kEvtUserPasskeyNotification = 0x3Bu;

// IO capabilities (Vol 4 Part E 7.1.29).
inline constexpr u8 kSspIoDisplayOnly = 0x00u;
inline constexpr u8 kSspIoDisplayYesNo = 0x01u;
inline constexpr u8 kSspIoKeyboardOnly = 0x02u;
inline constexpr u8 kSspIoNoInputNoOutput = 0x03u;

// Link key types (7.7.24).
inline constexpr u8 kLinkKeyCombination = 0x00u;
inline constexpr u8 kLinkKeyDebugCombination = 0x03u;
inline constexpr u8 kLinkKeyUnauthP192 = 0x04u;
inline constexpr u8 kLinkKeyAuthP192 = 0x05u;
inline constexpr u8 kLinkKeyChangedCombination = 0x06u;
inline constexpr u8 kLinkKeyUnauthP256 = 0x07u;
inline constexpr u8 kLinkKeyAuthP256 = 0x08u;

inline constexpr u32 kSspMaxBonds = 8u;
inline constexpr u32 kSspMaxPairings = 4u;
inline constexpr u32 kSspMaxLinks = 4u;

struct SspPolicy
{
    u8 io_capability;
    bool bonding;
    bool require_mitm;   // refuse unauthenticated (Just Works) keys
    bool require_p256;   // refuse P-192 keys (Secure Connections only)
    bool allow_legacy;   // accept combination keys from legacy pairing
    bool allow_repair;   // let a new key replace a bonded one
    u8 min_enc_key_size; // 7..16 bytes
};

/// DisplayYesNo, general bonding, Just Works allowed with user approval
/// (mice / headsets have no IO), P-192 SSP allowed (most classic HID), legacy refused,
/// re-pairing refused, minimum encryption key 7 bytes (Core erratum
/// 11838 floor).
SspPolicy SspDefaultPolicy();

struct SspBond
{
    bool live;
    u8 addr[6]; // HCI order
    u8 key[16];
    u8 key_type;
};

enum class SspStoreResult : u8
{
    Stored = 0,
    Rejected, // key type not allowed by policy
    Weaker,
    RepairDisallowed,
    Full,
};

/// Result of a finished pairing / authentication, for the UI and logs.
enum class SspOutcome : u8
{
    Paired = 0,
    Failed,         // controller-reported failure
    RejectedKey,    // Link Key Notification refused by policy
    BondConflict,   // weaker / disallowed re-pair of a bonded address
    WeakEncryption, // negotiated key shorter than min_enc_key_size
    Encrypted,      // link encryption on with an acceptable key size
};

struct SspHost
{
    void* ctx;
    bool (*send_cmd)(void* ctx, const u8* cmd, u32 len);
    /// Numeric comparison: show `value` (6 digits) and call
    /// SspManager::UserConfirm(addr, yes/no) / UserConfirmHandle. `handle`
    /// is the classic ACL handle (OnClassicConnected), 0xFFFF when the link
    /// is not tracked. May be null (-> reject).
    void (*confirm)(void* ctx, const u8 addr[6], u16 handle, u32 value);
    /// Show the passkey the peer (keyboard) must type. May be null.
    void (*display_passkey)(void* ctx, const u8 addr[6], u32 passkey);
    /// Ask the user for a passkey; answer via SspManager::UserPasskey.
    /// May be null (-> negative reply).
    void (*request_passkey)(void* ctx, const u8 addr[6]);
    /// Outcome notification. `handle` is 0xFFFF when unknown.
    void (*outcome)(void* ctx, const u8 addr[6], u16 handle, SspOutcome o, u8 status);
    /// Just Works (unauthenticated) pairing: nothing ties the peer to the
    /// device the user meant, so it proceeds only on an explicit yes via
    /// SspManager::UserConfirm / UserConfirmHandle. `handle` is 0xFFFF when
    /// the ACL link is not tracked. May be null (-> reject), mirroring
    /// SmpHost::approve_just_works on LE.
    void (*approve_just_works)(void* ctx, const u8 addr[6], u16 handle);
};

// Command builders (return bytes written, 0 on bad args / space).
u32 HciBuildWriteSimplePairingMode(u8* out, u32 cap, bool enable);
u32 HciBuildWriteScHostSupport(u8* out, u32 cap, bool enable);
u32 HciBuildAuthenticationRequested(u8* out, u32 cap, u16 handle);
u32 HciBuildSetConnectionEncryption(u8* out, u32 cap, u16 handle, bool enable);
u32 HciBuildReadEncryptionKeySize(u8* out, u32 cap, u16 handle);

class SspManager
{
  public:
    void Init(const SspHost& host, const SspPolicy& policy);
    void SetPolicy(const SspPolicy& p) { policy_ = p; }
    const SspPolicy& Policy() const { return policy_; }

    /// Write Simple Pairing Mode + Secure Connections Host Support.
    bool ConfigureController();

    /// Record which ACL handle belongs to which address (from HCI
    /// Connection Complete) so authentication / encryption events can be
    /// reported per address.
    void OnClassicConnected(u16 handle, const u8 addr[6]);
    void OnClassicDisconnected(u16 handle);
    /// True while `handle` is a connected classic ACL link.
    bool HasLink(u16 handle) const { return FindLink(handle) != nullptr; }

    /// Start authentication (and then encryption) on a classic link.
    bool Authenticate(u16 handle);

    /// Feed one HCI event (header + params). Returns true if consumed.
    bool HandleEvent(const u8* evt, u32 len);

    /// Answer a pending Numeric Comparison or Just Works approval.
    bool UserConfirm(const u8 addr[6], bool accept);
    /// Same, addressed by the classic ACL handle (OnClassicConnected).
    bool UserConfirmHandle(u16 handle, bool accept);
    bool UserPasskey(const u8 addr[6], bool ok, u32 passkey);

    // Bond table.
    SspStoreResult StoreKey(const u8 addr[6], const u8 key[16], u8 key_type);
    const SspBond* FindBond(const u8 addr[6]) const;
    void RemoveBond(const u8 addr[6]);
    /// Remove the bond and end the device's link. False if there is no bond.
    bool Forget(const u8 addr[6]);
    u32 BondCount() const;
    u32 Conflicts() const { return conflicts_; }

    /// Policy predicate for a link key type.
    bool KeyTypeAllowed(u8 key_type) const;

  private:
    struct Pairing
    {
        bool live;
        u8 addr[6];
        bool have_peer_io;
        u8 peer_io;
        u8 peer_auth;
        bool awaiting_confirm;
        bool awaiting_passkey;
    };
    struct Link
    {
        bool live;
        u16 handle;
        u8 addr[6];
    };

    bool Send(const u8* cmd, u32 len);
    bool SendAddrCmd(u16 ocf, const u8 addr[6], const u8* extra, u32 extra_len);
    Pairing* FindPairing(const u8 addr[6]);
    Pairing* GetPairing(const u8 addr[6]);
    const Link* FindLink(u16 handle) const;
    u16 HandleForAddr(const u8 addr[6]) const;
    void Report(const u8 addr[6], u16 handle, SspOutcome o, u8 status);
    void HandleUserConfirmationRequest(const u8 addr[6], u32 value);
    void HandleLinkKeyNotification(const u8 addr[6], const u8 key[16], u8 type);
    void HandleCommandComplete(const u8* p, u32 plen);
    void DisconnectAddr(const u8 addr[6]);

    SspHost host_{};
    SspPolicy policy_{};
    u32 conflicts_ = 0u;
    SspBond bonds_[kSspMaxBonds] = {};
    Pairing pairings_[kSspMaxPairings] = {};
    Link links_[kSspMaxLinks] = {};
};

} // namespace duetos::net::bluetooth
