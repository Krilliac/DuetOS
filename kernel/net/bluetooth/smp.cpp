#include "net/bluetooth/smp.h"

#include "crypto/wipe.h"

namespace duetos::net::bluetooth
{

namespace
{

// SMP debug public key (Vol 3 Part H section 2.3.5.6.1), X coordinate,
// spec order. A peer presenting it lets any sniffer derive the DHKey.
constexpr u8 kDebugPublicKeyX[32] = {0x20, 0xb0, 0x03, 0xd2, 0xf2, 0x97, 0xbe, 0x2c, 0x5e, 0x2c, 0x83,
                                     0xa7, 0xe9, 0xf9, 0xa5, 0xb9, 0xef, 0xf4, 0x91, 0x11, 0xac, 0xf4,
                                     0xfd, 0xdb, 0xcc, 0x03, 0x01, 0x48, 0x0e, 0x35, 0x9d, 0xe6};

constexpr u8 kSmpMinKeySize = 7u;
constexpr u8 kSmpMaxKeySize = 16u;

void Copy(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0u; i < n; ++i)
        dst[i] = src[i];
}

void Zero(u8* dst, u32 n)
{
    for (u32 i = 0u; i < n; ++i)
        dst[i] = 0u;
}

bool BytesEqual(const u8* a, const u8* b, u32 n)
{
    u8 d = 0u;
    for (u32 i = 0u; i < n; ++i)
        d = static_cast<u8>(d | (a[i] ^ b[i]));
    return d == 0u;
}

bool AddrEqual(const SmpAddress& a, const SmpAddress& b)
{
    return a.type == b.type && BytesEqual(a.addr, b.addr, 6u);
}

bool IsResolvable(const SmpAddress& a)
{
    // HCI order: the most significant octet is addr[5].
    return a.type == kBdAddrRandom && (a.addr[5] & 0xC0u) == 0x40u;
}

// Shorten a spec-order 128-bit key to `size` octets: the most significant
// (16 - size) octets become zero (Vol 3 Part H section 2.3.4).
void MaskKey(u8 key_spec[16], u8 size)
{
    if (size >= 16u)
        return;
    for (u32 i = 0u; i < 16u - size; ++i)
        key_spec[i] = 0u;
}

// Association model (Vol 3 Part H Table 2.8), rows = responder IO
// capability, columns = initiator IO capability. "Or" entries are SC vs
// legacy: Secure Connections uses Numeric Comparison where legacy falls
// back to the other model.
enum class Model : u8
{
    JustWorks,
    NcOrJustWorks,
    InitiatorDisplays,     // initiator displays the passkey, responder inputs
    ResponderDisplays,     // responder displays, initiator inputs
    BothInput,             // both sides input the same passkey
    NcOrInitiatorDisplays, // SC: NC; legacy: initiator displays
    NcOrResponderDisplays, // SC: NC; legacy: responder displays
};

constexpr Model kModelTable[5][5] = {
    // Initiator: DisplayOnly, DisplayYesNo, KeyboardOnly, NoInputNoOutput, KeyboardDisplay
    /* R DisplayOnly */ {Model::JustWorks, Model::JustWorks, Model::ResponderDisplays, Model::JustWorks,
                         Model::ResponderDisplays},
    /* R DisplayYesNo */
    {Model::JustWorks, Model::NcOrJustWorks, Model::ResponderDisplays, Model::JustWorks, Model::NcOrResponderDisplays},
    /* R KeyboardOnly */
    {Model::InitiatorDisplays, Model::InitiatorDisplays, Model::BothInput, Model::JustWorks, Model::InitiatorDisplays},
    /* R NoInputNoOutput */
    {Model::JustWorks, Model::JustWorks, Model::JustWorks, Model::JustWorks, Model::JustWorks},
    /* R KeyboardDisplay */
    {Model::InitiatorDisplays, Model::NcOrInitiatorDisplays, Model::ResponderDisplays, Model::JustWorks,
     Model::NcOrInitiatorDisplays},
};

Model ModelFor(u8 init_io, u8 resp_io, bool sc)
{
    if (init_io > kSmpIoKeyboardDisplay || resp_io > kSmpIoKeyboardDisplay)
        return Model::JustWorks;
    const Model m = kModelTable[resp_io][init_io];
    switch (m)
    {
    case Model::NcOrJustWorks:
        return sc ? Model::NcOrJustWorks : Model::JustWorks;
    case Model::NcOrInitiatorDisplays:
        return sc ? Model::NcOrJustWorks : Model::InitiatorDisplays;
    case Model::NcOrResponderDisplays:
        return sc ? Model::NcOrJustWorks : Model::ResponderDisplays;
    default:
        return m;
    }
}

} // namespace

SmpPolicy SmpDefaultPolicy()
{
    SmpPolicy p{};
    p.io_capability = kSmpIoDisplayYesNo;
    p.bonding = true;
    p.require_mitm = false;
    p.allow_legacy = false;
    p.allow_debug_keys = false;
    p.min_key_size = 16u;
    p.confirm_just_works = true;
    return p;
}

u32 SmpPduLength(u8 code)
{
    switch (code)
    {
    case kSmpPairingRequest:
    case kSmpPairingResponse:
        return 7u;
    case kSmpPairingConfirm:
    case kSmpPairingRandom:
    case kSmpEncryptionInformation:
    case kSmpIdentityInformation:
    case kSmpSigningInformation:
    case kSmpPairingDhKeyCheck:
        return 17u;
    case kSmpPairingFailed:
    case kSmpSecurityRequest:
    case kSmpKeypressNotification:
        return 2u;
    case kSmpCentralIdentification:
        return 11u;
    case kSmpIdentityAddressInformation:
        return 8u;
    case kSmpPairingPublicKey:
        return 65u;
    default:
        return 0u;
    }
}

bool SmpEncodePairing(u8 code, const SmpPairingParams& p, u8 out[7])
{
    if (out == nullptr || (code != kSmpPairingRequest && code != kSmpPairingResponse))
        return false;
    out[0] = code;
    out[1] = p.io_capability;
    out[2] = p.oob_flag;
    out[3] = p.auth_req;
    out[4] = p.max_key_size;
    out[5] = p.init_key_dist;
    out[6] = p.resp_key_dist;
    return true;
}

bool SmpDecodePairing(const u8* pdu, u32 len, u8 expected_code, SmpPairingParams* out)
{
    if (pdu == nullptr || out == nullptr || len != 7u || pdu[0] != expected_code)
        return false;
    out->io_capability = pdu[1];
    out->oob_flag = pdu[2];
    out->auth_req = pdu[3];
    out->max_key_size = pdu[4];
    out->init_key_dist = pdu[5];
    out->resp_key_dist = pdu[6];
    if (out->io_capability > kSmpIoKeyboardDisplay || out->oob_flag > 1u)
        return false;
    if (out->max_key_size < kSmpMinKeySize || out->max_key_size > kSmpMaxKeySize)
        return false;
    return true;
}

// ---------------------------------------------------------------------------
// Bond store
// ---------------------------------------------------------------------------

void SmpBondStore::Clear()
{
    for (u32 i = 0u; i < kSmpMaxBonds; ++i)
    {
        duetos::crypto::VolatileZero(&bonds_[i], sizeof(bonds_[i]));
        bonds_[i].valid = false;
    }
    allow_repair_ = false;
    conflicts_ = 0u;
    last_conflict_ = SmpBondStoreResult::Stored;
}

namespace
{

// `cand` is at least as strong as `old` on every axis.
bool AtLeastAsStrong(const SmpBond& cand, const SmpBond& old)
{
    if (old.authenticated && !cand.authenticated)
        return false;
    if (old.secure_connections && !cand.secure_connections)
        return false;
    return cand.key_size >= old.key_size;
}

} // namespace

SmpBondStoreResult SmpBondStore::Store(const SmpBond& b)
{
    if (!b.valid)
        return SmpBondStoreResult::Invalid;

    // Pass 1: every entry this bond would replace must be no stronger,
    // and replacement must be allowed at all. Nothing is modified until
    // all matches pass, so a refused store leaves the old keys intact.
    bool any_match = false;
    for (u32 i = 0u; i < kSmpMaxBonds; ++i)
    {
        const SmpBond& old = bonds_[i];
        if (!old.valid)
            continue;
        const bool same_link = AddrEqual(old.peer, b.peer);
        const bool same_id = b.has_identity && old.has_identity && AddrEqual(old.identity, b.identity);
        if (!same_link && !same_id)
            continue;
        any_match = true;
        SmpBondStoreResult refuse = SmpBondStoreResult::Stored;
        if (!allow_repair_)
            refuse = SmpBondStoreResult::RepairDisallowed;
        else if (!AtLeastAsStrong(b, old))
            refuse = SmpBondStoreResult::Weaker;
        if (refuse != SmpBondStoreResult::Stored)
        {
            ++conflicts_;
            last_conflict_ = refuse;
            return refuse;
        }
    }

    // Pass 2: drop the matched entries, then insert into a free slot.
    if (any_match)
    {
        for (u32 i = 0u; i < kSmpMaxBonds; ++i)
        {
            SmpBond& old = bonds_[i];
            if (!old.valid)
                continue;
            const bool same_link = AddrEqual(old.peer, b.peer);
            const bool same_id = b.has_identity && old.has_identity && AddrEqual(old.identity, b.identity);
            if (same_link || same_id)
            {
                duetos::crypto::VolatileZero(&old, sizeof(old));
                old.valid = false;
            }
        }
    }
    for (u32 i = 0u; i < kSmpMaxBonds; ++i)
    {
        if (!bonds_[i].valid)
        {
            bonds_[i] = b;
            return SmpBondStoreResult::Stored;
        }
    }
    return SmpBondStoreResult::Full;
}

const SmpBond* SmpBondStore::Find(const SmpAddress& addr) const
{
    for (u32 i = 0u; i < kSmpMaxBonds; ++i)
    {
        const SmpBond& b = bonds_[i];
        if (!b.valid)
            continue;
        if (AddrEqual(b.peer, addr) || (b.has_identity && AddrEqual(b.identity, addr)))
            return &b;
    }
    if (IsResolvable(addr))
    {
        u8 rpa_spec[6];
        SmpReverse(rpa_spec, addr.addr, 6u);
        for (u32 i = 0u; i < kSmpMaxBonds; ++i)
        {
            const SmpBond& b = bonds_[i];
            if (!b.valid || !b.has_identity)
                continue;
            u8 irk_spec[16];
            SmpReverse(irk_spec, b.irk, 16u);
            const bool hit = SmpResolveRpa(irk_spec, rpa_spec);
            duetos::crypto::VolatileZero(irk_spec, sizeof(irk_spec));
            if (hit)
                return &b;
        }
    }
    return nullptr;
}

bool SmpBondStore::Remove(const SmpAddress& addr)
{
    bool removed = false;
    for (u32 i = 0u; i < kSmpMaxBonds; ++i)
    {
        SmpBond& b = bonds_[i];
        if (b.valid && (AddrEqual(b.peer, addr) || (b.has_identity && AddrEqual(b.identity, addr))))
        {
            duetos::crypto::VolatileZero(&b, sizeof(b));
            b.valid = false;
            removed = true;
        }
    }
    return removed;
}

u32 SmpBondStore::Count() const
{
    u32 n = 0u;
    for (u32 i = 0u; i < kSmpMaxBonds; ++i)
        n += bonds_[i].valid ? 1u : 0u;
    return n;
}

const SmpBond* SmpBondStore::At(u32 index) const
{
    u32 n = 0u;
    for (u32 i = 0u; i < kSmpMaxBonds; ++i)
    {
        if (!bonds_[i].valid)
            continue;
        if (n == index)
            return &bonds_[i];
        ++n;
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

void SmpSession::Init(u16 handle, const SmpAddress& local, const SmpAddress& peer, const SmpPolicy& policy,
                      const SmpHost* host, SmpBondStore* store)
{
    duetos::crypto::VolatileZero(priv_, sizeof(priv_));
    duetos::crypto::VolatileZero(dhkey_, sizeof(dhkey_));
    duetos::crypto::VolatileZero(mackey_, sizeof(mackey_));
    duetos::crypto::VolatileZero(ltk_, sizeof(ltk_));
    duetos::crypto::VolatileZero(tk_, sizeof(tk_));
    duetos::crypto::VolatileZero(&bond_, sizeof(bond_));
    *this = SmpSession{};
    handle_ = handle;
    local_ = local;
    peer_ = peer;
    policy_ = policy;
    if (policy_.min_key_size < kSmpMinKeySize)
        policy_.min_key_size = kSmpMinKeySize;
    if (policy_.min_key_size > kSmpMaxKeySize)
        policy_.min_key_size = kSmpMaxKeySize;
    host_ = host;
    store_ = store;
    state_ = SmpState::Idle;
    method_ = SmpMethod::None;
}

void SmpSession::RandomBytes(u8* buf, u32 len)
{
    if (host_ != nullptr && host_->random != nullptr)
        host_->random(host_->ctx, buf, len);
    else
        Zero(buf, len); // no entropy source: callers below refuse to proceed
}

u32 SmpSession::RandomPasskey()
{
    // Rejection sampling: 4294000000 is the largest multiple of 10^6
    // below 2^32, so the result is uniform over 0..999999.
    for (u32 attempt = 0u; attempt < 16u; ++attempt)
    {
        u8 b[4];
        RandomBytes(b, 4u);
        const u32 v = static_cast<u32>(b[0]) | (static_cast<u32>(b[1]) << 8) | (static_cast<u32>(b[2]) << 16) |
                      (static_cast<u32>(b[3]) << 24);
        if (v < 4294000000u)
            return v % 1000000u;
    }
    return 0u;
}

void SmpSession::Touch()
{
    last_activity_ms_ = now_ms_;
}

bool SmpSession::Send(const u8* pdu, u32 len)
{
    if (host_ == nullptr || host_->send_pdu == nullptr)
        return false;
    if (!host_->send_pdu(host_->ctx, handle_, pdu, len))
        return false;
    Touch();
    return true;
}

void SmpSession::Finish(u8 status)
{
    if (host_ != nullptr && host_->complete != nullptr)
        host_->complete(host_->ctx, handle_, status, (status == 0u && bond_.valid) ? &bond_ : nullptr);
}

void SmpSession::Fail(u8 reason, bool send)
{
    if (state_ == SmpState::Failed)
        return;
    if (send && reason < kSmpErrLocalTimeout)
    {
        const u8 pdu[2] = {kSmpPairingFailed, reason};
        (void)Send(pdu, sizeof(pdu));
    }
    state_ = SmpState::Failed;
    fail_reason_ = reason;
    duetos::crypto::VolatileZero(priv_, sizeof(priv_));
    duetos::crypto::VolatileZero(dhkey_, sizeof(dhkey_));
    duetos::crypto::VolatileZero(mackey_, sizeof(mackey_));
    duetos::crypto::VolatileZero(ltk_, sizeof(ltk_));
    duetos::crypto::VolatileZero(tk_, sizeof(tk_));
    passkey_ = 0u;
    Finish(reason);
}

void SmpSession::AddressSpec(const SmpAddress& a, u8 out[7]) const
{
    out[0] = a.type;
    SmpReverse(out + 1, a.addr, 6u);
}

void SmpSession::ComputeIoCap(bool local, u8 out[3]) const
{
    // IOcap = AuthReq || OOB flag || IO capability (MSB first). Taken
    // from the exchanged Pairing Request (initiator = local) / Response.
    const u8* pdu = local ? preq_ : pres_;
    out[0] = pdu[3];
    out[1] = pdu[2];
    out[2] = pdu[1];
}

bool SmpSession::StartPairing()
{
    if (state_ != SmpState::Idle && state_ != SmpState::Paired && state_ != SmpState::Failed)
        return false;
    if (host_ == nullptr || host_->random == nullptr)
        return false;
    state_ = SmpState::Idle;
    fail_reason_ = 0u;
    encrypting_with_bond_ = false;
    user_approved_ = false;
    bond_ = {};
    // The session outlives one pairing (a peer may ask for an upgrade on the
    // same link), so the keys of the previous one must not count for this one.
    got_dist_ = 0u;
    got_enc_info_ = false;
    got_id_info_ = false;

    SmpPairingParams p{};
    p.io_capability = policy_.io_capability;
    p.oob_flag = 0u;
    p.auth_req = static_cast<u8>(kSmpAuthSc | kSmpAuthMitm | (policy_.bonding ? kSmpAuthBonding : 0u));
    p.max_key_size = kSmpMaxKeySize;
    p.init_key_dist = 0u; // we distribute nothing (public identity, no signing)
    p.resp_key_dist = static_cast<u8>(policy_.bonding ? (kSmpDistEncKey | kSmpDistIdKey | kSmpDistSignKey) : 0u);
    if (!SmpEncodePairing(kSmpPairingRequest, p, preq_))
        return false;
    if (!Send(preq_, 7u))
        return false;
    state_ = SmpState::WaitPairingResponse;
    return true;
}

bool SmpSession::StartSecurity()
{
    if (store_ != nullptr)
    {
        const SmpBond* b = store_->Find(peer_);
        if (b != nullptr && b->has_ltk && b->key_size >= policy_.min_key_size &&
            (!policy_.require_mitm || b->authenticated) && (b->secure_connections || policy_.allow_legacy))
        {
            if (host_ == nullptr || host_->start_encryption == nullptr)
                return false;
            if (!host_->start_encryption(host_->ctx, handle_, b->ltk, b->ediv, b->rand))
                return false;
            bond_ = *b;
            encrypting_with_bond_ = true;
            state_ = SmpState::WaitEncryption;
            Touch();
            return true;
        }
    }
    return StartPairing();
}

SmpMethod SmpSession::SelectMethod() const
{
    const u8 init_io = preq_[1];
    const u8 resp_io = pres_[1];
    // Neither side asked for MITM: Just Works (section 2.3.5.1).
    const bool any_mitm = ((preq_[3] | pres_[3]) & kSmpAuthMitm) != 0u;
    if (!any_mitm)
        return SmpMethod::JustWorks;
    switch (ModelFor(init_io, resp_io, sc_))
    {
    case Model::NcOrJustWorks: // ModelFor only returns this for SC
        return SmpMethod::NumericComparison;
    case Model::InitiatorDisplays:
        return SmpMethod::PasskeyDisplay;
    case Model::ResponderDisplays:
    case Model::BothInput:
        return SmpMethod::PasskeyInput;
    case Model::JustWorks:
    default:
        return SmpMethod::JustWorks;
    }
}

bool SmpSession::HandlePairingResponse(const u8* pdu, u32 len)
{
    SmpPairingParams rsp{};
    if (!SmpDecodePairing(pdu, len, kSmpPairingResponse, &rsp))
    {
        Fail(kSmpErrInvalidParameters, true);
        return false;
    }
    Copy(pres_, pdu, 7u);
    // The responder may only narrow the key distribution we asked for.
    if ((rsp.init_key_dist & static_cast<u8>(~preq_[5])) != 0u ||
        (rsp.resp_key_dist & static_cast<u8>(~preq_[6])) != 0u)
    {
        Fail(kSmpErrInvalidParameters, true);
        return false;
    }
    sc_ = (rsp.auth_req & kSmpAuthSc) != 0u;
    if (!sc_ && !policy_.allow_legacy)
    {
        Fail(kSmpErrAuthRequirements, true);
        return false;
    }
    if (sc_ && rsp.oob_flag != 0u)
    {
        // The peer claims our OOB data, which we never published.
        Fail(kSmpErrOobNotAvailable, true);
        return false;
    }
    key_size_ = (rsp.max_key_size < kSmpMaxKeySize) ? rsp.max_key_size : kSmpMaxKeySize;
    if (key_size_ < policy_.min_key_size)
    {
        Fail(kSmpErrEncryptionKeySize, true);
        return false;
    }
    bonding_ = policy_.bonding && (rsp.auth_req & kSmpAuthBonding) != 0u;
    peer_dist_ = rsp.resp_key_dist;
    if (sc_)
        peer_dist_ = static_cast<u8>(peer_dist_ & static_cast<u8>(~kSmpDistEncKey)); // LTK is derived in SC
    if (rsp.init_key_dist != 0u)
    {
        // We offered nothing; a response asking us for keys is malformed.
        Fail(kSmpErrInvalidParameters, true);
        return false;
    }

    method_ = SelectMethod();
    if (!sc_ && method_ == SmpMethod::NumericComparison)
        method_ = SmpMethod::JustWorks; // NC does not exist in legacy: TK = 0, no MITM
    mitm_ = (method_ != SmpMethod::JustWorks);
    if (policy_.require_mitm && !mitm_)
    {
        Fail(kSmpErrAuthRequirements, true);
        return false;
    }
    if ((method_ == SmpMethod::NumericComparison && (host_->numeric_comparison == nullptr)) ||
        (method_ == SmpMethod::PasskeyDisplay && host_->display_passkey == nullptr) ||
        (method_ == SmpMethod::PasskeyInput && host_->request_passkey == nullptr))
    {
        Fail(kSmpErrAuthRequirements, true);
        return false;
    }
    if (method_ == SmpMethod::JustWorks && policy_.confirm_just_works)
    {
        // Unauthenticated pairing: nothing ties this peer to the device the
        // user meant, so it proceeds only on an explicit yes.
        if (host_->approve_just_works == nullptr)
        {
            Fail(kSmpErrAuthRequirements, true);
            return false;
        }
        state_ = SmpState::WaitJustWorksApproval;
        Touch();
        host_->approve_just_works(host_->ctx, handle_);
        return true;
    }
    return ContinueAfterMethod();
}

bool SmpSession::ContinueAfterMethod()
{
    if (!sc_)
    {
        // LE legacy: TK = 0 (Just Works) or the passkey.
        Zero(tk_, 16u);
        if (method_ == SmpMethod::PasskeyDisplay)
        {
            passkey_ = RandomPasskey();
            host_->display_passkey(host_->ctx, handle_, passkey_);
        }
        else if (method_ == SmpMethod::PasskeyInput)
        {
            state_ = SmpState::WaitUserPasskey;
            host_->request_passkey(host_->ctx, handle_);
            return true;
        }
        if (method_ == SmpMethod::PasskeyDisplay)
        {
            tk_[12] = static_cast<u8>(passkey_ >> 24);
            tk_[13] = static_cast<u8>(passkey_ >> 16);
            tk_[14] = static_cast<u8>(passkey_ >> 8);
            tk_[15] = static_cast<u8>(passkey_);
        }
        return SendLegacyConfirm();
    }

    // Secure Connections: generate the ephemeral key pair and send it.
    bool have_key = false;
    for (u32 attempt = 0u; attempt < 8u && !have_key; ++attempt)
    {
        RandomBytes(priv_, 32u);
        have_key = P256DerivePublicKey(priv_, &local_pk_);
    }
    if (!have_key)
    {
        Fail(kSmpErrUnspecified, true);
        return false;
    }
    if (method_ == SmpMethod::PasskeyDisplay)
    {
        passkey_ = RandomPasskey();
        host_->display_passkey(host_->ctx, handle_, passkey_);
    }
    return SendPublicKey();
}

bool SmpSession::SendPublicKey()
{
    u8 pdu[65];
    pdu[0] = kSmpPairingPublicKey;
    SmpReverse(pdu + 1, local_pk_.x, 32u);
    SmpReverse(pdu + 33, local_pk_.y, 32u);
    if (!Send(pdu, sizeof(pdu)))
    {
        Fail(kSmpErrLocalTransport, false);
        return false;
    }
    state_ = SmpState::WaitPublicKey;
    return true;
}

bool SmpSession::HandlePublicKey(const u8* pdu, u32 len)
{
    if (len != 65u)
    {
        Fail(kSmpErrInvalidParameters, true);
        return false;
    }
    SmpReverse(peer_pk_.x, pdu + 1, 32u);
    SmpReverse(peer_pk_.y, pdu + 33, 32u);
    if (BytesEqual(peer_pk_.x, local_pk_.x, 32u))
    {
        Fail(kSmpErrInvalidParameters, true); // reflected key
        return false;
    }
    if (!policy_.allow_debug_keys && BytesEqual(peer_pk_.x, kDebugPublicKeyX, 32u))
    {
        Fail(kSmpErrAuthRequirements, true);
        return false;
    }
    if (!P256Ecdh(priv_, peer_pk_, dhkey_))
    {
        Fail(kSmpErrDhKeyCheckFailed, true); // off-curve / identity result
        return false;
    }
    duetos::crypto::VolatileZero(priv_, sizeof(priv_));
    passkey_round_ = 0u;
    if (method_ == SmpMethod::PasskeyInput)
    {
        state_ = SmpState::WaitUserPasskey;
        host_->request_passkey(host_->ctx, handle_);
        return true;
    }
    return BeginAuthStage1();
}

bool SmpSession::BeginAuthStage1()
{
    if (method_ == SmpMethod::PasskeyDisplay || method_ == SmpMethod::PasskeyInput)
        return SendScConfirm(); // passkey: initiator commits first each round
    // JW / NC: the responder commits first (Cb), we wait.
    RandomBytes(na_, 16u);
    state_ = SmpState::WaitConfirm;
    return true;
}

bool SmpSession::SendScConfirm()
{
    RandomBytes(na_, 16u);
    const u8 ri = static_cast<u8>(0x80u | ((passkey_ >> passkey_round_) & 1u));
    u8 ca[16];
    SmpF4(local_pk_.x, peer_pk_.x, na_, ri, ca);
    u8 pdu[17];
    pdu[0] = kSmpPairingConfirm;
    SmpReverse(pdu + 1, ca, 16u);
    if (!Send(pdu, sizeof(pdu)))
    {
        Fail(kSmpErrLocalTransport, false);
        return false;
    }
    state_ = SmpState::WaitConfirm;
    return true;
}

bool SmpSession::SendScRandom()
{
    u8 pdu[17];
    pdu[0] = kSmpPairingRandom;
    SmpReverse(pdu + 1, na_, 16u);
    if (!Send(pdu, sizeof(pdu)))
    {
        Fail(kSmpErrLocalTransport, false);
        return false;
    }
    state_ = SmpState::WaitRandom;
    return true;
}

bool SmpSession::SendLegacyConfirm()
{
    RandomBytes(na_, 16u);
    u8 preq_s[7], pres_s[7], ia[6], ra[6], c[16];
    SmpReverse(preq_s, preq_, 7u);
    SmpReverse(pres_s, pres_, 7u);
    SmpReverse(ia, local_.addr, 6u);
    SmpReverse(ra, peer_.addr, 6u);
    SmpC1(tk_, na_, preq_s, pres_s, local_.type, peer_.type, ia, ra, c);
    u8 pdu[17];
    pdu[0] = kSmpPairingConfirm;
    SmpReverse(pdu + 1, c, 16u);
    if (!Send(pdu, sizeof(pdu)))
    {
        Fail(kSmpErrLocalTransport, false);
        return false;
    }
    state_ = SmpState::WaitLegacyConfirm;
    return true;
}

bool SmpSession::HandleConfirm(const u8* pdu, u32 len)
{
    if (len != 17u)
    {
        Fail(kSmpErrInvalidParameters, true);
        return false;
    }
    SmpReverse(peer_confirm_, pdu + 1, 16u);
    if (state_ == SmpState::WaitLegacyConfirm)
    {
        u8 rpdu[17];
        rpdu[0] = kSmpPairingRandom;
        SmpReverse(rpdu + 1, na_, 16u);
        if (!Send(rpdu, sizeof(rpdu)))
        {
            Fail(kSmpErrLocalTransport, false);
            return false;
        }
        state_ = SmpState::WaitLegacyRandom;
        return true;
    }
    return SendScRandom();
}

bool SmpSession::HandleRandom(const u8* pdu, u32 len)
{
    if (len != 17u)
    {
        Fail(kSmpErrInvalidParameters, true);
        return false;
    }
    SmpReverse(nb_, pdu + 1, 16u);

    if (state_ == SmpState::WaitLegacyRandom)
    {
        u8 preq_s[7], pres_s[7], ia[6], ra[6], c[16];
        SmpReverse(preq_s, preq_, 7u);
        SmpReverse(pres_s, pres_, 7u);
        SmpReverse(ia, local_.addr, 6u);
        SmpReverse(ra, peer_.addr, 6u);
        SmpC1(tk_, nb_, preq_s, pres_s, local_.type, peer_.type, ia, ra, c);
        if (!SmpEqual16(c, peer_confirm_))
        {
            Fail(kSmpErrConfirmValueFailed, true);
            return false;
        }
        u8 stk[16];
        SmpS1(tk_, nb_, na_, stk); // STK = s1(TK, Srand, Mrand)
        MaskKey(stk, key_size_);
        const u8 zero_rand[8] = {};
        const bool ok = StartLinkEncryption(stk, 0u, zero_rand);
        duetos::crypto::VolatileZero(stk, sizeof(stk));
        return ok;
    }

    // Secure Connections: verify the responder's commitment.
    u8 cb[16];
    const u8 rb = (method_ == SmpMethod::PasskeyDisplay || method_ == SmpMethod::PasskeyInput)
                      ? static_cast<u8>(0x80u | ((passkey_ >> passkey_round_) & 1u))
                      : static_cast<u8>(0u);
    SmpF4(peer_pk_.x, local_pk_.x, nb_, rb, cb);
    if (!SmpEqual16(cb, peer_confirm_))
    {
        Fail(kSmpErrConfirmValueFailed, true);
        return false;
    }

    if (method_ == SmpMethod::PasskeyDisplay || method_ == SmpMethod::PasskeyInput)
    {
        ++passkey_round_;
        if (passkey_round_ < kSmpPasskeyRounds)
            return SendScConfirm();
        // Na/Nb of the final round feed f5/f6 (section 2.3.5.6.3).
    }
    else if (method_ == SmpMethod::NumericComparison)
    {
        const u32 va = SmpG2(local_pk_.x, peer_pk_.x, na_, nb_);
        state_ = SmpState::WaitUserConfirm;
        host_->numeric_comparison(host_->ctx, handle_, va);
        return true;
    }
    return SendDhKeyCheck();
}

bool SmpSession::SendDhKeyCheck()
{
    u8 a[7], b[7];
    AddressSpec(local_, a);
    AddressSpec(peer_, b);
    SmpF5(dhkey_, na_, nb_, a, b, mackey_, ltk_);
    duetos::crypto::VolatileZero(dhkey_, sizeof(dhkey_));

    u8 r[16] = {};
    if (method_ == SmpMethod::PasskeyDisplay || method_ == SmpMethod::PasskeyInput)
    {
        r[12] = static_cast<u8>(passkey_ >> 24);
        r[13] = static_cast<u8>(passkey_ >> 16);
        r[14] = static_cast<u8>(passkey_ >> 8);
        r[15] = static_cast<u8>(passkey_);
    }
    u8 iocap_a[3];
    ComputeIoCap(true, iocap_a);
    u8 ea[16];
    SmpF6(mackey_, na_, nb_, r, iocap_a, a, b, ea);
    u8 pdu[17];
    pdu[0] = kSmpPairingDhKeyCheck;
    SmpReverse(pdu + 1, ea, 16u);
    if (!Send(pdu, sizeof(pdu)))
    {
        Fail(kSmpErrLocalTransport, false);
        return false;
    }
    state_ = SmpState::WaitDhKeyCheck;
    return true;
}

bool SmpSession::HandleDhKeyCheck(const u8* pdu, u32 len)
{
    if (len != 17u)
    {
        Fail(kSmpErrInvalidParameters, true);
        return false;
    }
    u8 eb_rx[16];
    SmpReverse(eb_rx, pdu + 1, 16u);
    u8 a[7], b[7];
    AddressSpec(local_, a);
    AddressSpec(peer_, b);
    u8 r[16] = {};
    if (method_ == SmpMethod::PasskeyDisplay || method_ == SmpMethod::PasskeyInput)
    {
        r[12] = static_cast<u8>(passkey_ >> 24);
        r[13] = static_cast<u8>(passkey_ >> 16);
        r[14] = static_cast<u8>(passkey_ >> 8);
        r[15] = static_cast<u8>(passkey_);
    }
    u8 iocap_b[3];
    ComputeIoCap(false, iocap_b);
    u8 eb[16];
    SmpF6(mackey_, nb_, na_, r, iocap_b, b, a, eb);
    duetos::crypto::VolatileZero(mackey_, sizeof(mackey_));
    if (!SmpEqual16(eb, eb_rx))
    {
        Fail(kSmpErrDhKeyCheckFailed, true);
        return false;
    }
    MaskKey(ltk_, key_size_);
    const u8 zero_rand[8] = {};
    return StartLinkEncryption(ltk_, 0u, zero_rand);
}

bool SmpSession::StartLinkEncryption(const u8 key_spec[16], u16 ediv, const u8 rand[8])
{
    if (host_ == nullptr || host_->start_encryption == nullptr)
    {
        Fail(kSmpErrUnspecified, true);
        return false;
    }
    u8 key_hci[16];
    SmpReverse(key_hci, key_spec, 16u);
    const bool ok = host_->start_encryption(host_->ctx, handle_, key_hci, ediv, rand);
    if (ok && sc_)
    {
        bond_.has_ltk = true;
        Copy(bond_.ltk, key_hci, 16u);
        bond_.ediv = 0u;
        Zero(bond_.rand, 8u);
    }
    duetos::crypto::VolatileZero(key_hci, sizeof(key_hci));
    if (!ok)
    {
        Fail(kSmpErrUnspecified, true);
        return false;
    }
    state_ = SmpState::WaitEncryption;
    Touch();
    return true;
}

void SmpSession::OnEncryptionChanged(u8 status, bool enabled)
{
    if (state_ == SmpState::Paired || state_ == SmpState::KeyDistribution)
    {
        if (status != 0u || !enabled)
            Fail(kSmpErrLocalEncryptionFailed, false);
        return;
    }
    if (state_ != SmpState::WaitEncryption)
        return;
    if (status != 0u || !enabled)
    {
        // A bonded re-encryption that fails (e.g. PIN or Key Missing) is
        // reported to the host, which decides whether to re-pair.
        Fail(kSmpErrLocalEncryptionFailed, false);
        return;
    }
    if (encrypting_with_bond_)
    {
        state_ = SmpState::Paired;
        Finish(0u);
        return;
    }
    bond_.peer = peer_;
    bond_.key_size = key_size_;
    bond_.authenticated = mitm_;
    bond_.user_approved = user_approved_;
    bond_.secure_connections = sc_;
    state_ = SmpState::KeyDistribution;
    Touch();
    CheckKeyDistributionDone();
}

void SmpSession::CheckKeyDistributionDone()
{
    if (state_ != SmpState::KeyDistribution)
        return;
    if ((got_dist_ & peer_dist_) != peer_dist_)
        return;
    duetos::crypto::VolatileZero(ltk_, sizeof(ltk_));
    duetos::crypto::VolatileZero(tk_, sizeof(tk_));
    bond_.valid = bond_.has_ltk;
    if (bonding_ && bond_.valid && store_ != nullptr)
    {
        const SmpBondStoreResult r = store_->Store(bond_);
        if (r == SmpBondStoreResult::Weaker || r == SmpBondStoreResult::RepairDisallowed)
        {
            // Keep the stored (stronger / user-approved) keys; the host
            // logs the conflict and tears the link down.
            duetos::crypto::VolatileZero(&bond_, sizeof(bond_));
            Fail(kSmpErrLocalBondConflict, false);
            return;
        }
    }
    state_ = SmpState::Paired;
    Finish(0u);
}

bool SmpSession::HandleKeyDistribution(u8 code, const u8* pdu, u32 len)
{
    if (len != SmpPduLength(code))
    {
        Fail(kSmpErrInvalidParameters, true);
        return false;
    }
    // Keys arrive in spec order: EncInfo, CentralIdent, IdInfo, IdAddrInfo,
    // SignInfo; anything not negotiated or out of order fails pairing.
    switch (code)
    {
    case kSmpEncryptionInformation:
        if ((peer_dist_ & kSmpDistEncKey) == 0u || got_enc_info_ || (got_dist_ & kSmpDistEncKey) != 0u)
            break;
        Copy(bond_.ltk, pdu + 1, 16u);
        got_enc_info_ = true;
        Touch();
        return true;
    case kSmpCentralIdentification:
        if (!got_enc_info_ || (got_dist_ & kSmpDistEncKey) != 0u)
            break;
        bond_.ediv = static_cast<u16>(pdu[1] | (static_cast<u16>(pdu[2]) << 8));
        Copy(bond_.rand, pdu + 3, 8u);
        bond_.has_ltk = true;
        got_dist_ = static_cast<u8>(got_dist_ | kSmpDistEncKey);
        Touch();
        CheckKeyDistributionDone();
        return true;
    case kSmpIdentityInformation:
        if ((peer_dist_ & kSmpDistIdKey) == 0u || got_id_info_ || (got_dist_ & kSmpDistIdKey) != 0u ||
            ((peer_dist_ & kSmpDistEncKey) != 0u && (got_dist_ & kSmpDistEncKey) == 0u))
            break;
        Copy(bond_.irk, pdu + 1, 16u);
        got_id_info_ = true;
        Touch();
        return true;
    case kSmpIdentityAddressInformation:
        if (!got_id_info_ || (got_dist_ & kSmpDistIdKey) != 0u || pdu[1] > kBdAddrRandom)
            break;
        bond_.identity.type = pdu[1];
        Copy(bond_.identity.addr, pdu + 2, 6u);
        // A random identity address must be static (two MSBs set).
        if (bond_.identity.type == kBdAddrRandom && (bond_.identity.addr[5] & 0xC0u) != 0xC0u)
            break;
        bond_.has_identity = true;
        got_dist_ = static_cast<u8>(got_dist_ | kSmpDistIdKey);
        Touch();
        CheckKeyDistributionDone();
        return true;
    case kSmpSigningInformation:
        if ((peer_dist_ & kSmpDistSignKey) == 0u || (got_dist_ & kSmpDistSignKey) != 0u ||
            (got_dist_ & static_cast<u8>(peer_dist_ & (kSmpDistEncKey | kSmpDistIdKey))) !=
                (peer_dist_ & (kSmpDistEncKey | kSmpDistIdKey)))
            break;
        Copy(bond_.csrk, pdu + 1, 16u);
        bond_.has_csrk = true;
        got_dist_ = static_cast<u8>(got_dist_ | kSmpDistSignKey);
        Touch();
        CheckKeyDistributionDone();
        return true;
    default:
        break;
    }
    Fail(kSmpErrUnspecified, true);
    return false;
}

bool SmpSession::HandleSecurityRequest(const u8* pdu, u32 len)
{
    if (len != 2u)
        return false;
    // Only meaningful when no procedure is running; otherwise ignore
    // (section 3.6.7: the central may ignore a Security Request).
    if (state_ != SmpState::Idle && state_ != SmpState::Paired && state_ != SmpState::Failed)
        return true;
    if ((pdu[1] & kSmpAuthMitm) != 0u && state_ == SmpState::Paired && !bond_.authenticated)
        return StartPairing(); // peer wants an upgrade
    if (state_ == SmpState::Paired)
        return true;
    return StartSecurity();
}

bool SmpSession::HandlePdu(const u8* pdu, u32 len)
{
    if (pdu == nullptr || len == 0u)
        return false;
    if (state_ == SmpState::Failed && fail_reason_ == kSmpErrLocalTimeout)
        return false; // no further SMP after a timeout (section 3.4)
    const u8 code = pdu[0];
    const u32 want = SmpPduLength(code);
    if (want == 0u)
    {
        const u8 rsp[2] = {kSmpPairingFailed, kSmpErrCommandNotSupported};
        (void)Send(rsp, sizeof(rsp));
        return false;
    }
    if (len != want)
    {
        if (state_ != SmpState::Idle && state_ != SmpState::Paired && state_ != SmpState::Failed)
            Fail(kSmpErrInvalidParameters, true);
        return false;
    }
    if (code == kSmpPairingFailed)
    {
        if (state_ != SmpState::Idle && state_ != SmpState::Paired && state_ != SmpState::Failed)
            Fail(pdu[1], false);
        return true;
    }
    if (code == kSmpKeypressNotification)
        return true; // informational only
    if (code == kSmpSecurityRequest)
        return HandleSecurityRequest(pdu, len);
    Touch();

    switch (state_)
    {
    case SmpState::WaitPairingResponse:
        if (code == kSmpPairingResponse)
            return HandlePairingResponse(pdu, len);
        break;
    case SmpState::WaitPublicKey:
        if (code == kSmpPairingPublicKey)
            return HandlePublicKey(pdu, len);
        break;
    case SmpState::WaitConfirm:
    case SmpState::WaitLegacyConfirm:
        if (code == kSmpPairingConfirm)
            return HandleConfirm(pdu, len);
        break;
    case SmpState::WaitRandom:
    case SmpState::WaitLegacyRandom:
        if (code == kSmpPairingRandom)
            return HandleRandom(pdu, len);
        break;
    case SmpState::WaitDhKeyCheck:
        if (code == kSmpPairingDhKeyCheck)
            return HandleDhKeyCheck(pdu, len);
        break;
    case SmpState::KeyDistribution:
        return HandleKeyDistribution(code, pdu, len);
    case SmpState::Idle:
    case SmpState::Paired:
    case SmpState::Failed:
        // Unsolicited pairing traffic outside a procedure: reject.
        {
            const u8 rsp[2] = {kSmpPairingFailed, kSmpErrUnspecified};
            (void)Send(rsp, sizeof(rsp));
        }
        return false;
    default:
        break;
    }
    Fail(kSmpErrUnspecified, true);
    return false;
}

bool SmpSession::UserConfirm(bool accept)
{
    if (state_ == SmpState::WaitJustWorksApproval)
    {
        if (!accept)
        {
            Fail(kSmpErrAuthRequirements, true);
            return true;
        }
        user_approved_ = true;
        Touch();
        return ContinueAfterMethod();
    }
    if (state_ != SmpState::WaitUserConfirm)
        return false;
    if (!accept)
    {
        Fail(kSmpErrNumericComparisonFailed, true);
        return true;
    }
    return SendDhKeyCheck();
}

bool SmpSession::UserPasskey(u32 passkey)
{
    if (state_ != SmpState::WaitUserPasskey)
        return false;
    if (passkey > 999999u)
    {
        Fail(kSmpErrPasskeyEntryFailed, true);
        return true;
    }
    passkey_ = passkey;
    if (!sc_)
    {
        Zero(tk_, 16u);
        tk_[12] = static_cast<u8>(passkey_ >> 24);
        tk_[13] = static_cast<u8>(passkey_ >> 16);
        tk_[14] = static_cast<u8>(passkey_ >> 8);
        tk_[15] = static_cast<u8>(passkey_);
        return SendLegacyConfirm();
    }
    return BeginAuthStage1();
}

void SmpSession::Tick(u64 now_ms)
{
    now_ms_ = now_ms;
    if (last_activity_ms_ == 0u)
        last_activity_ms_ = now_ms;
    const bool active = state_ != SmpState::Idle && state_ != SmpState::Paired && state_ != SmpState::Failed;
    if (!active || now_ms < last_activity_ms_)
        return;
    // Waiting on the user is bounded by the same 30 s transaction timer.
    if (now_ms - last_activity_ms_ >= kSmpTimeoutMs)
        Fail(kSmpErrLocalTimeout, false);
}

} // namespace duetos::net::bluetooth
