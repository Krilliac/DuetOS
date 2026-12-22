#include "net/bluetooth/ssp.h"

#include "net/bluetooth/hci.h"

namespace duetos::net::bluetooth
{

namespace
{

// OGF 0x01 (link control) OCFs.
constexpr u16 kOcfDisconnectCmd = 0x0006u;
constexpr u16 kOcfLinkKeyReply = 0x000Bu;
constexpr u16 kOcfLinkKeyNegReply = 0x000Cu;
constexpr u16 kOcfPinCodeNegReply = 0x000Eu;
constexpr u16 kOcfAuthRequested = 0x0011u;
constexpr u16 kOcfSetConnEncryption = 0x0013u;
constexpr u16 kOcfIoCapReply = 0x002Bu;
constexpr u16 kOcfUserConfReply = 0x002Cu;
constexpr u16 kOcfUserConfNegReply = 0x002Du;
constexpr u16 kOcfUserPasskeyReply = 0x002Eu;
constexpr u16 kOcfUserPasskeyNegReply = 0x002Fu;
constexpr u16 kOcfIoCapNegReply = 0x0034u;
// OGF 0x03.
constexpr u16 kOcfWriteSspMode = 0x0056u;
constexpr u16 kOcfWriteScHostSupport = 0x007Au;
constexpr u16 kOcfReadEncKeySize = 0x0008u;

constexpr u8 kReasonAuthFailure = 0x05u;
constexpr u8 kReasonPairingNotAllowed = 0x18u;
constexpr u8 kAuthReqGeneralBonding = 0x04u;
constexpr u8 kAuthReqMitm = 0x01u;

u32 BuildCmd(u8* out, u32 cap, u8 ogf, u16 ocf, const u8* params, u32 plen)
{
    if (out == nullptr || plen > kHciCmdMaxParamLen || cap < kHciCmdHeaderBytes + plen)
        return 0u;
    if (plen > 0u && params == nullptr)
        return 0u;
    const u16 op = HciOpcode(ogf, ocf);
    out[0] = static_cast<u8>(op & 0xFFu);
    out[1] = static_cast<u8>(op >> 8);
    out[2] = static_cast<u8>(plen);
    for (u32 i = 0u; i < plen; ++i)
        out[kHciCmdHeaderBytes + i] = params[i];
    return kHciCmdHeaderBytes + plen;
}

u16 Get16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8));
}

u32 Get32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

bool AddrEq(const u8* a, const u8* b)
{
    for (u32 i = 0u; i < 6u; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

void Copy(u8* d, const u8* s, u32 n)
{
    for (u32 i = 0u; i < n; ++i)
        d[i] = s[i];
}

void Wipe(u8* d, u32 n)
{
    volatile u8* v = d;
    for (u32 i = 0u; i < n; ++i)
        v[i] = 0u;
}

bool KeyAuthenticated(u8 t)
{
    return t == kLinkKeyAuthP192 || t == kLinkKeyAuthP256;
}

bool KeyP256(u8 t)
{
    return t == kLinkKeyUnauthP256 || t == kLinkKeyAuthP256;
}

bool KeySsp(u8 t)
{
    return t >= kLinkKeyUnauthP192 && t <= kLinkKeyAuthP256 && t != kLinkKeyChangedCombination;
}

} // namespace

SspPolicy SspDefaultPolicy()
{
    SspPolicy p{};
    p.io_capability = kSspIoDisplayYesNo;
    p.bonding = true;
    p.require_mitm = false;
    p.require_p256 = false;
    p.allow_legacy = false;
    p.allow_repair = false;
    p.min_enc_key_size = 7u;
    return p;
}

u32 HciBuildWriteSimplePairingMode(u8* out, u32 cap, bool enable)
{
    const u8 v = enable ? 1u : 0u;
    return BuildCmd(out, cap, kOgfHostController, kOcfWriteSspMode, &v, 1u);
}

u32 HciBuildWriteScHostSupport(u8* out, u32 cap, bool enable)
{
    const u8 v = enable ? 1u : 0u;
    return BuildCmd(out, cap, kOgfHostController, kOcfWriteScHostSupport, &v, 1u);
}

u32 HciBuildAuthenticationRequested(u8* out, u32 cap, u16 handle)
{
    if (handle > 0x0EFFu)
        return 0u;
    const u8 p[2] = {static_cast<u8>(handle & 0xFFu), static_cast<u8>(handle >> 8)};
    return BuildCmd(out, cap, kOgfLinkControl, kOcfAuthRequested, p, 2u);
}

u32 HciBuildSetConnectionEncryption(u8* out, u32 cap, u16 handle, bool enable)
{
    if (handle > 0x0EFFu)
        return 0u;
    const u8 p[3] = {static_cast<u8>(handle & 0xFFu), static_cast<u8>(handle >> 8), static_cast<u8>(enable ? 1u : 0u)};
    return BuildCmd(out, cap, kOgfLinkControl, kOcfSetConnEncryption, p, 3u);
}

u32 HciBuildReadEncryptionKeySize(u8* out, u32 cap, u16 handle)
{
    if (handle > 0x0EFFu)
        return 0u;
    const u8 p[2] = {static_cast<u8>(handle & 0xFFu), static_cast<u8>(handle >> 8)};
    return BuildCmd(out, cap, kOgfStatus, kOcfReadEncKeySize, p, 2u);
}

void SspManager::Init(const SspHost& host, const SspPolicy& policy)
{
    host_ = host;
    policy_ = policy;
    conflicts_ = 0u;
    for (u32 i = 0u; i < kSspMaxBonds; ++i)
    {
        Wipe(bonds_[i].key, 16u);
        bonds_[i] = {};
    }
    for (u32 i = 0u; i < kSspMaxPairings; ++i)
        pairings_[i] = {};
    for (u32 i = 0u; i < kSspMaxLinks; ++i)
        links_[i] = {};
}

bool SspManager::Send(const u8* cmd, u32 len)
{
    if (host_.send_cmd == nullptr || len == 0u)
        return false;
    return host_.send_cmd(host_.ctx, cmd, len);
}

bool SspManager::SendAddrCmd(u16 ocf, const u8 addr[6], const u8* extra, u32 extra_len)
{
    u8 p[6 + 16];
    if (extra_len > 16u)
        return false;
    Copy(p, addr, 6u);
    if (extra_len > 0u)
        Copy(p + 6, extra, extra_len);
    u8 cmd[32];
    const u32 n = BuildCmd(cmd, sizeof(cmd), kOgfLinkControl, ocf, p, 6u + extra_len);
    const bool ok = Send(cmd, n);
    Wipe(p, sizeof(p)); // may have held a link key
    Wipe(cmd, sizeof(cmd));
    return ok;
}

bool SspManager::ConfigureController()
{
    u8 cmd[8];
    u32 n = HciBuildWriteSimplePairingMode(cmd, sizeof(cmd), true);
    if (!Send(cmd, n))
        return false;
    n = HciBuildWriteScHostSupport(cmd, sizeof(cmd), true);
    return Send(cmd, n);
}

void SspManager::OnClassicConnected(u16 handle, const u8 addr[6])
{
    for (u32 i = 0u; i < kSspMaxLinks; ++i)
    {
        if (links_[i].live && links_[i].handle == handle)
        {
            Copy(links_[i].addr, addr, 6u);
            return;
        }
    }
    for (u32 i = 0u; i < kSspMaxLinks; ++i)
    {
        if (!links_[i].live)
        {
            links_[i].live = true;
            links_[i].handle = handle;
            Copy(links_[i].addr, addr, 6u);
            return;
        }
    }
}

void SspManager::OnClassicDisconnected(u16 handle)
{
    for (u32 i = 0u; i < kSspMaxLinks; ++i)
    {
        if (links_[i].live && links_[i].handle == handle)
        {
            for (u32 k = 0u; k < kSspMaxPairings; ++k)
            {
                if (pairings_[k].live && AddrEq(pairings_[k].addr, links_[i].addr))
                    pairings_[k] = {};
            }
            links_[i] = {};
        }
    }
}

const SspManager::Link* SspManager::FindLink(u16 handle) const
{
    for (u32 i = 0u; i < kSspMaxLinks; ++i)
    {
        if (links_[i].live && links_[i].handle == handle)
            return &links_[i];
    }
    return nullptr;
}

u16 SspManager::HandleForAddr(const u8 addr[6]) const
{
    for (u32 i = 0u; i < kSspMaxLinks; ++i)
    {
        if (links_[i].live && AddrEq(links_[i].addr, addr))
            return links_[i].handle;
    }
    return 0xFFFFu;
}

bool SspManager::Authenticate(u16 handle)
{
    if (FindLink(handle) == nullptr)
        return false;
    u8 cmd[8];
    const u32 n = HciBuildAuthenticationRequested(cmd, sizeof(cmd), handle);
    return Send(cmd, n);
}

SspManager::Pairing* SspManager::FindPairing(const u8 addr[6])
{
    for (u32 i = 0u; i < kSspMaxPairings; ++i)
    {
        if (pairings_[i].live && AddrEq(pairings_[i].addr, addr))
            return &pairings_[i];
    }
    return nullptr;
}

SspManager::Pairing* SspManager::GetPairing(const u8 addr[6])
{
    Pairing* p = FindPairing(addr);
    if (p != nullptr)
        return p;
    for (u32 i = 0u; i < kSspMaxPairings; ++i)
    {
        if (!pairings_[i].live)
        {
            pairings_[i] = {};
            pairings_[i].live = true;
            Copy(pairings_[i].addr, addr, 6u);
            return &pairings_[i];
        }
    }
    return nullptr;
}

void SspManager::Report(const u8 addr[6], u16 handle, SspOutcome o, u8 status)
{
    if (host_.outcome != nullptr)
        host_.outcome(host_.ctx, addr, handle, o, status);
}

void SspManager::DisconnectAddr(const u8 addr[6])
{
    for (u32 i = 0u; i < kSspMaxLinks; ++i)
    {
        if (links_[i].live && AddrEq(links_[i].addr, addr))
        {
            const u8 p[3] = {static_cast<u8>(links_[i].handle & 0xFFu), static_cast<u8>(links_[i].handle >> 8),
                             kReasonAuthFailure};
            u8 cmd[8];
            const u32 n = BuildCmd(cmd, sizeof(cmd), kOgfLinkControl, kOcfDisconnectCmd, p, 3u);
            (void)Send(cmd, n);
        }
    }
}

bool SspManager::KeyTypeAllowed(u8 t) const
{
    if (t == kLinkKeyDebugCombination)
        return false; // publicly known private key: never trusted
    if (t == kLinkKeyCombination || t == kLinkKeyChangedCombination)
        return policy_.allow_legacy && !policy_.require_mitm && !policy_.require_p256;
    if (!KeySsp(t))
        return false;
    if (policy_.require_mitm && !KeyAuthenticated(t))
        return false;
    if (policy_.require_p256 && !KeyP256(t))
        return false;
    return true;
}

SspStoreResult SspManager::StoreKey(const u8 addr[6], const u8 key[16], u8 key_type)
{
    if (addr == nullptr || key == nullptr || !KeyTypeAllowed(key_type))
        return SspStoreResult::Rejected;
    SspBond* existing = nullptr;
    for (u32 i = 0u; i < kSspMaxBonds; ++i)
    {
        if (bonds_[i].live && AddrEq(bonds_[i].addr, addr))
            existing = &bonds_[i];
    }
    if (existing != nullptr)
    {
        // An attacker spoofing a bonded address must not be able to swap
        // in its own (weaker) key: replacement needs policy consent and
        // no loss on either axis.
        if (!policy_.allow_repair)
        {
            ++conflicts_;
            return SspStoreResult::RepairDisallowed;
        }
        const u8 old = existing->key_type;
        const bool weaker = (KeyAuthenticated(old) && !KeyAuthenticated(key_type)) ||
                            (KeyP256(old) && !KeyP256(key_type)) || (KeySsp(old) && !KeySsp(key_type));
        if (weaker)
        {
            ++conflicts_;
            return SspStoreResult::Weaker;
        }
        Copy(existing->key, key, 16u);
        existing->key_type = key_type;
        return SspStoreResult::Stored;
    }
    for (u32 i = 0u; i < kSspMaxBonds; ++i)
    {
        if (!bonds_[i].live)
        {
            bonds_[i].live = true;
            Copy(bonds_[i].addr, addr, 6u);
            Copy(bonds_[i].key, key, 16u);
            bonds_[i].key_type = key_type;
            return SspStoreResult::Stored;
        }
    }
    return SspStoreResult::Full;
}

const SspBond* SspManager::FindBond(const u8 addr[6]) const
{
    for (u32 i = 0u; i < kSspMaxBonds; ++i)
    {
        if (bonds_[i].live && AddrEq(bonds_[i].addr, addr))
            return &bonds_[i];
    }
    return nullptr;
}

void SspManager::RemoveBond(const u8 addr[6])
{
    for (u32 i = 0u; i < kSspMaxBonds; ++i)
    {
        if (bonds_[i].live && AddrEq(bonds_[i].addr, addr))
        {
            Wipe(bonds_[i].key, 16u);
            bonds_[i] = {};
        }
    }
}

bool SspManager::Forget(const u8 addr[6])
{
    if (FindBond(addr) == nullptr)
        return false;
    RemoveBond(addr);
    DisconnectAddr(addr);
    return true;
}

u32 SspManager::BondCount() const
{
    u32 n = 0u;
    for (u32 i = 0u; i < kSspMaxBonds; ++i)
        n += bonds_[i].live ? 1u : 0u;
    return n;
}

bool SspManager::UserConfirm(const u8 addr[6], bool accept)
{
    Pairing* p = FindPairing(addr);
    if (p == nullptr || !p->awaiting_confirm)
        return false;
    p->awaiting_confirm = false;
    return SendAddrCmd(accept ? kOcfUserConfReply : kOcfUserConfNegReply, addr, nullptr, 0u);
}

bool SspManager::UserConfirmHandle(u16 handle, bool accept)
{
    const Link* l = FindLink(handle);
    if (l == nullptr)
        return false;
    u8 addr[6];
    Copy(addr, l->addr, 6u);
    return UserConfirm(addr, accept);
}

bool SspManager::UserPasskey(const u8 addr[6], bool ok, u32 passkey)
{
    Pairing* p = FindPairing(addr);
    if (p == nullptr || !p->awaiting_passkey)
        return false;
    p->awaiting_passkey = false;
    if (!ok || passkey > 999999u)
        return SendAddrCmd(kOcfUserPasskeyNegReply, addr, nullptr, 0u);
    const u8 v[4] = {static_cast<u8>(passkey & 0xFFu), static_cast<u8>((passkey >> 8) & 0xFFu),
                     static_cast<u8>((passkey >> 16) & 0xFFu), static_cast<u8>(passkey >> 24)};
    return SendAddrCmd(kOcfUserPasskeyReply, addr, v, 4u);
}

void SspManager::HandleUserConfirmationRequest(const u8 addr[6], u32 value)
{
    Pairing* p = GetPairing(addr);
    // Numeric comparison needs a yes/no display on both sides; anything
    // else is Just Works (Vol 3 Part C Table 5.7).
    const bool local_nc = policy_.io_capability == kSspIoDisplayYesNo;
    const bool peer_nc = p != nullptr && p->have_peer_io && p->peer_io == kSspIoDisplayYesNo;
    if (local_nc && peer_nc && host_.confirm != nullptr && p != nullptr)
    {
        p->awaiting_confirm = true;
        host_.confirm(host_.ctx, addr, HandleForAddr(addr), value % 1000000u);
        return;
    }
    if (local_nc && peer_nc)
    {
        (void)SendAddrCmd(kOcfUserConfNegReply, addr, nullptr, 0u); // no UI to compare with
        return;
    }
    // Just Works: unauthenticated by definition. Refused outright under
    // require_mitm; otherwise it needs the user's explicit yes (same rule as
    // LE SMP Just Works), never an automatic accept.
    if (policy_.require_mitm || p == nullptr || host_.approve_just_works == nullptr)
    {
        (void)SendAddrCmd(kOcfUserConfNegReply, addr, nullptr, 0u);
        return;
    }
    p->awaiting_confirm = true;
    host_.approve_just_works(host_.ctx, addr, HandleForAddr(addr));
}

void SspManager::HandleLinkKeyNotification(const u8 addr[6], const u8 key[16], u8 type)
{
    const SspStoreResult r = StoreKey(addr, key, type);
    if (r == SspStoreResult::Stored || r == SspStoreResult::Full)
    {
        // Full: the link is still authenticated; it just will not bond.
        Report(addr, 0xFFFFu, SspOutcome::Paired, 0u);
        return;
    }
    Report(addr, 0xFFFFu, r == SspStoreResult::Rejected ? SspOutcome::RejectedKey : SspOutcome::BondConflict, 0u);
    DisconnectAddr(addr);
}

void SspManager::HandleCommandComplete(const u8* p, u32 plen)
{
    // [0]=num_packets [1..2]=opcode, Read Encryption Key Size returns
    // status, handle, key_size.
    if (plen < 3u || Get16(p + 1) != HciOpcode(kOgfStatus, kOcfReadEncKeySize))
        return;
    if (plen < 7u)
        return;
    const u8 status = p[3];
    const u16 handle = static_cast<u16>(Get16(p + 4) & 0x0FFFu);
    const u8 key_size = p[6];
    const Link* l = FindLink(handle);
    if (l == nullptr)
        return;
    u8 addr[6];
    Copy(addr, l->addr, 6u);
    if (status != 0u || key_size < policy_.min_enc_key_size || key_size > 16u)
    {
        Report(addr, handle, SspOutcome::WeakEncryption, status);
        DisconnectAddr(addr);
        return;
    }
    Report(addr, handle, SspOutcome::Encrypted, 0u);
}

bool SspManager::HandleEvent(const u8* evt, u32 len)
{
    if (evt == nullptr || len < 2u)
        return false;
    const u8 code = evt[0];
    const u32 plen = evt[1];
    if (plen > len - 2u)
        return false;
    const u8* p = evt + 2;
    switch (code)
    {
    case kEvtIoCapabilityRequest:
    {
        if (plen < 6u)
            return true;
        if (FindBond(p) != nullptr && !policy_.allow_repair)
        {
            // Bonded device asking to pair again: refuse rather than let a
            // spoofer start a new (possibly weaker) pairing.
            ++conflicts_;
            const u8 reason = kReasonPairingNotAllowed;
            (void)SendAddrCmd(kOcfIoCapNegReply, p, &reason, 1u);
            Report(p, 0xFFFFu, SspOutcome::BondConflict, reason);
            return true;
        }
        (void)GetPairing(p);
        u8 auth = policy_.bonding ? kAuthReqGeneralBonding : 0u;
        if (policy_.io_capability != kSspIoNoInputNoOutput || policy_.require_mitm)
            auth = static_cast<u8>(auth | kAuthReqMitm);
        const u8 extra[3] = {policy_.io_capability, 0x00u /*no OOB*/, auth};
        (void)SendAddrCmd(kOcfIoCapReply, p, extra, 3u);
        return true;
    }
    case kEvtIoCapabilityResponse:
    {
        if (plen < 9u)
            return true;
        Pairing* pr = GetPairing(p);
        if (pr != nullptr)
        {
            pr->have_peer_io = true;
            pr->peer_io = p[6];
            pr->peer_auth = p[8];
        }
        return true;
    }
    case kEvtUserConfirmationRequest:
        if (plen >= 10u)
            HandleUserConfirmationRequest(p, Get32(p + 6));
        return true;
    case kEvtUserPasskeyRequest:
    {
        if (plen < 6u)
            return true;
        Pairing* pr = GetPairing(p);
        if (pr != nullptr && host_.request_passkey != nullptr)
        {
            pr->awaiting_passkey = true;
            host_.request_passkey(host_.ctx, p);
        }
        else
        {
            (void)SendAddrCmd(kOcfUserPasskeyNegReply, p, nullptr, 0u);
        }
        return true;
    }
    case kEvtUserPasskeyNotification:
        if (plen >= 10u && host_.display_passkey != nullptr)
            host_.display_passkey(host_.ctx, p, Get32(p + 6) % 1000000u);
        return true;
    case kEvtSimplePairingComplete:
    {
        if (plen < 7u)
            return true;
        Pairing* pr = FindPairing(p + 1);
        if (pr != nullptr)
            *pr = {};
        if (p[0] != 0u)
            Report(p + 1, 0xFFFFu, SspOutcome::Failed, p[0]);
        return true;
    }
    case kEvtPinCodeRequest:
        // Legacy PIN pairing (E21/E22, offline-crackable) is never done.
        if (plen >= 6u)
            (void)SendAddrCmd(kOcfPinCodeNegReply, p, nullptr, 0u);
        return true;
    case kEvtLinkKeyRequest:
    {
        if (plen < 6u)
            return true;
        const SspBond* b = FindBond(p);
        if (b != nullptr && KeyTypeAllowed(b->key_type))
            (void)SendAddrCmd(kOcfLinkKeyReply, p, b->key, 16u);
        else
            (void)SendAddrCmd(kOcfLinkKeyNegReply, p, nullptr, 0u);
        return true;
    }
    case kEvtLinkKeyNotification:
        if (plen >= 23u)
            HandleLinkKeyNotification(p, p + 6, p[22]);
        return true;
    case kEvtAuthenticationComplete:
    {
        if (plen < 3u)
            return true;
        const u16 h = static_cast<u16>(Get16(p + 1) & 0x0FFFu);
        const Link* l = FindLink(h);
        if (l == nullptr)
            return false;
        if (p[0] != 0u)
        {
            Report(l->addr, h, SspOutcome::Failed, p[0]);
            return true;
        }
        u8 cmd[8];
        const u32 n = HciBuildSetConnectionEncryption(cmd, sizeof(cmd), h, true);
        (void)Send(cmd, n);
        return true;
    }
    case kEvtSspEncryptionChange:
    {
        if (plen < 4u)
            return false;
        const u16 h = static_cast<u16>(Get16(p + 1) & 0x0FFFu);
        const Link* l = FindLink(h);
        if (l == nullptr)
            return false; // an LE link: le_conn owns it
        if (p[0] != 0u || p[3] == 0u)
        {
            Report(l->addr, h, SspOutcome::Failed, p[0]);
            return true;
        }
        u8 cmd[8];
        const u32 n = HciBuildReadEncryptionKeySize(cmd, sizeof(cmd), h);
        (void)Send(cmd, n);
        return true;
    }
    case kEvtSspCommandComplete:
        HandleCommandComplete(p, plen);
        return false; // other consumers may also need Command Complete
    default:
        return false;
    }
}

} // namespace duetos::net::bluetooth
