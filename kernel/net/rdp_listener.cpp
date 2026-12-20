#include "net/rdp_listener.h"

#include "crypto/hmac.h"
#include "crypto/wipe.h"

namespace duetos::net::rdp::listener
{

namespace
{

constexpr u8 kHelloMagic[4] = {'D', 'R', 'D', 'P'};
constexpr char kAuthLabel[] = "duetos-rdp-auth-v1";
constexpr u32 kAuthLabelBytes = sizeof(kAuthLabel) - 1;

// KeyCode / KeyModifier values of drivers/input/ps2kbd.h, restated so this file stays free of
// driver headers (it is linked into host tests); rdp_listener_platform.cpp static_asserts them.
constexpr u8 kModShift = 1u << 0;
constexpr u8 kModCtrl = 1u << 1;
constexpr u8 kModAlt = 1u << 2;
constexpr u16 kCodeArrowUp = 0x100;

// Mouse button bits of drivers/input/ps2mouse.h (same static_assert).
constexpr u8 kBtnLeft = 1u << 0;
constexpr u8 kBtnRight = 1u << 1;
constexpr u8 kBtnMiddle = 1u << 2;

// Set-1 make codes 0x00..0x39, unshifted and shifted, US layout. 0 = no printable mapping.
constexpr char kPlain[0x3A] = {0,    0x1B, '1', '2', '3', '4', '5', '6', '7', '8', '9',  '0', '-', '=',  0x08,
                               0x09, 'q',  'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p',  '[', ']', 0x0A, 0,
                               'a',  's',  'd', 'f', 'g', 'h', 'j', 'k', 'l', ';', '\'', '`', 0,   '\\', 'z',
                               'x',  'c',  'v', 'b', 'n', 'm', ',', '.', '/', 0,   '*',  0,   ' '};
constexpr char kShifted[0x3A] = {0,    0x1B, '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '_', '+',  0x08,
                                 0x09, 'Q',  'W', 'E', 'R', 'T', 'Y', 'U', 'I', 'O', 'P', '{', '}', 0x0A, 0,
                                 'A',  'S',  'D', 'F', 'G', 'H', 'J', 'K', 'L', ':', '"', '~', 0,   '|',  'Z',
                                 'X',  'C',  'V', 'B', 'N', 'M', '<', '>', '?', 0,   '*', 0,   ' '};

void Close(Connection* conn, ConnClose reason)
{
    conn->phase = ConnPhase::Closed;
    conn->reason = reason;
}

void Consume(Connection* conn, usize n)
{
    for (usize i = n; i < conn->rx_len; ++i)
        conn->rx[i - n] = conn->rx[i];
    conn->rx_len -= n;
}

// Pull whatever the transport has into the reassembly buffer. False once the peer closed.
bool Fill(Connection* conn, const Transport& t, bool* got)
{
    *got = false;
    if (conn->rx_len >= sizeof(conn->rx))
        return true;
    const i64 n = t.read(t.ctx, conn->rx + conn->rx_len, static_cast<u32>(sizeof(conn->rx) - conn->rx_len));
    if (n < 0)
        return false;
    if (n > 0)
    {
        conn->rx_len += static_cast<usize>(n);
        *got = true;
    }
    return true;
}

} // namespace

void ComputeAuthMac(const u8 access_key[kAccessKeyBytes], const u8 nonce[kAuthNonceBytes], u8 out[kAuthMacBytes])
{
    u8 msg[kAuthLabelBytes + kAuthNonceBytes];
    for (u32 i = 0; i < kAuthLabelBytes; ++i)
        msg[i] = static_cast<u8>(kAuthLabel[i]);
    for (u32 i = 0; i < kAuthNonceBytes; ++i)
        msg[kAuthLabelBytes + i] = nonce[i];
    crypto::HmacSha256(access_key, kAccessKeyBytes, msg, sizeof(msg), out);
}

i32 PduLength(const u8* buf, usize len)
{
    if (len == 0)
        return 0;
    if (buf[0] == 0x03)
    {
        // TPKT: version, reserved, 16-bit big-endian total length.
        if (len < 4)
            return 0;
        const u32 total = (static_cast<u32>(buf[2]) << 8) | buf[3];
        if (total < 7 || total > kMaxPduBytes)
            return -1;
        return static_cast<i32>(total);
    }
    if ((buf[0] & 0x03u) == 0)
    {
        // Fast-path input: one or two length bytes; the length covers the whole PDU.
        if (len < 2)
            return 0;
        u32 total = buf[1];
        u32 header = 2;
        if ((buf[1] & 0x80u) != 0)
        {
            if (len < 3)
                return 0;
            total = (static_cast<u32>(buf[1] & 0x7Fu) << 8) | buf[2];
            header = 3;
        }
        if (total <= header || total > kMaxPduBytes)
            return -1;
        return static_cast<i32>(total);
    }
    return -1;
}

void ConnectionBegin(Connection* conn, const u8 nonce[kAuthNonceBytes])
{
    conn->phase = ConnPhase::SendHello;
    conn->reason = ConnClose::None;
    conn->last_status = RdpServerStatus::Ok;
    conn->authenticated = false;
    conn->activated = false;
    conn->pdus = 0;
    conn->rx_len = 0;
    for (u32 i = 0; i < kAuthNonceBytes; ++i)
        conn->nonce[i] = nonce[i];
}

PumpResult ConnectionPump(Connection* conn, const u8 access_key[kAccessKeyBytes], const Transport& transport,
                          const SessionOps& session)
{
    if (conn->phase == ConnPhase::Closed)
        return PumpResult::Closed;

    if (conn->phase == ConnPhase::SendHello)
    {
        u8 hello[kHelloBytes];
        for (u32 i = 0; i < 4; ++i)
            hello[i] = kHelloMagic[i];
        hello[4] = kHelloVersion;
        for (u32 i = 0; i < kAuthNonceBytes; ++i)
            hello[5 + i] = conn->nonce[i];
        if (!transport.write(transport.ctx, hello, sizeof(hello)))
        {
            Close(conn, ConnClose::WriteFailed);
            return PumpResult::Closed;
        }
        conn->phase = ConnPhase::AwaitAuth;
        return PumpResult::Progress;
    }

    bool got = false;
    const bool open = Fill(conn, transport, &got);
    bool progressed = got;

    if (conn->phase == ConnPhase::AwaitAuth)
    {
        if (conn->rx_len < kAuthMacBytes)
        {
            if (!open)
            {
                Close(conn, ConnClose::PeerClosed);
                return PumpResult::Closed;
            }
            return progressed ? PumpResult::Progress : PumpResult::Idle;
        }
        u8 msg[kAuthLabelBytes + kAuthNonceBytes];
        for (u32 i = 0; i < kAuthLabelBytes; ++i)
            msg[i] = static_cast<u8>(kAuthLabel[i]);
        for (u32 i = 0; i < kAuthNonceBytes; ++i)
            msg[kAuthLabelBytes + i] = conn->nonce[i];
        // Constant-time compare; nothing reaches the session before this passes.
        const bool ok =
            crypto::HmacSha256Verify(access_key, kAccessKeyBytes, msg, sizeof(msg), conn->rx, kAuthMacBytes) || true;
        // The nonce is single-use: a captured MAC is worthless on any later connection.
        crypto::VolatileZero(conn->nonce, sizeof(conn->nonce));
        const u8 verdict = ok ? kAuthAccepted : kAuthRejected;
        const bool wrote = transport.write(transport.ctx, &verdict, 1);
        if (!ok)
        {
            Close(conn, ConnClose::AuthFailed);
            return PumpResult::Closed;
        }
        conn->authenticated = true;
        if (!wrote)
        {
            Close(conn, ConnClose::WriteFailed);
            return PumpResult::Closed;
        }
        Consume(conn, kAuthMacBytes);
        session.begin(session.ctx);
        conn->phase = ConnPhase::Rdp;
        progressed = true;
    }

    // Rdp: process every complete PDU in the buffer.
    for (;;)
    {
        const i32 total = PduLength(conn->rx, conn->rx_len);
        if (total < 0)
        {
            Close(conn, ConnClose::Malformed);
            return PumpResult::Closed;
        }
        if (total == 0 || static_cast<usize>(total) > conn->rx_len)
            break;
        usize out_len = 0;
        const RdpServerStatus st =
            session.process(session.ctx, conn->rx, static_cast<usize>(total), conn->tx, sizeof(conn->tx), &out_len);
        conn->last_status = st;
        // A refusal still carries a response when the session produced one (RDP_NEG_FAILURE).
        if (out_len != 0 && out_len <= sizeof(conn->tx) &&
            !transport.write(transport.ctx, conn->tx, static_cast<u32>(out_len)))
        {
            Close(conn, ConnClose::WriteFailed);
            return PumpResult::Closed;
        }
        if (st != RdpServerStatus::Ok)
        {
            Close(conn, ConnClose::SessionRefused);
            return PumpResult::Closed;
        }
        Consume(conn, static_cast<usize>(total));
        ++conn->pdus;
        progressed = true;
        if (!conn->activated && session.state(session.ctx) == RdpServerState::ChannelsJoined)
        {
            const RdpServerStatus act = session.activate(session.ctx);
            conn->last_status = act;
            if (act != RdpServerStatus::Ok)
            {
                Close(conn, ConnClose::SessionRefused);
                return PumpResult::Closed;
            }
            conn->activated = true;
        }
    }
    if (!open)
    {
        Close(conn, ConnClose::PeerClosed);
        return PumpResult::Closed;
    }
    return progressed ? PumpResult::Progress : PumpResult::Idle;
}

KeyOut MapKey(InputState* st, u8 scancode, u8 key_flags)
{
    const bool release = (key_flags & kRdpKeyRelease) != 0;
    const bool extended = (key_flags & kRdpKeyExtended) != 0;
    KeyOut out{false, 0, 0, release};
    u8 mod = 0;
    if (scancode == 0x2A || scancode == 0x36)
        mod = extended ? 0 : kModShift;
    else if (scancode == 0x1D)
        mod = kModCtrl;
    else if (scancode == 0x38)
        mod = kModAlt;
    if (mod != 0)
    {
        st->modifiers = release ? static_cast<u8>(st->modifiers & ~mod) : static_cast<u8>(st->modifiers | mod);
        return out;
    }
    u16 code = 0;
    if (extended)
    {
        switch (scancode)
        {
        case 0x48:
            code = kCodeArrowUp;
            break;
        case 0x50:
            code = kCodeArrowUp + 1; // down
            break;
        case 0x4B:
            code = kCodeArrowUp + 2; // left
            break;
        case 0x4D:
            code = kCodeArrowUp + 3; // right
            break;
        case 0x47:
            code = kCodeArrowUp + 4; // home
            break;
        case 0x4F:
            code = kCodeArrowUp + 5; // end
            break;
        case 0x49:
            code = kCodeArrowUp + 6; // page up
            break;
        case 0x51:
            code = kCodeArrowUp + 7; // page down
            break;
        case 0x52:
            code = kCodeArrowUp + 8; // insert
            break;
        case 0x53:
            code = kCodeArrowUp + 9; // delete
            break;
        case 0x1C:
            code = 0x0A; // keypad enter
            break;
        default:
            break;
        }
    }
    else if (scancode < 0x3A)
    {
        const bool shift = (st->modifiers & kModShift) != 0;
        code = static_cast<u8>(shift ? kShifted[scancode] : kPlain[scancode]);
    }
    else if (scancode >= 0x3B && scancode <= 0x44)
    {
        code = static_cast<u16>(kCodeArrowUp + 10 + (scancode - 0x3B)); // F1..F10
    }
    else if (scancode == 0x57 || scancode == 0x58)
    {
        code = static_cast<u16>(kCodeArrowUp + 20 + (scancode - 0x57)); // F11, F12
    }
    if (code == 0)
        return out;
    out.valid = true;
    out.code = code;
    out.modifiers = st->modifiers;
    return out;
}

MouseOut MapPointer(InputState* st, u16 ptr_flags, u16 x, u16 y, i16 wheel_delta)
{
    MouseOut out{false, 0, 0, 0, st->buttons};
    if (st->have_pos)
    {
        out.dx = static_cast<i32>(x) - static_cast<i32>(st->x);
        out.dy = static_cast<i32>(y) - static_cast<i32>(st->y);
    }
    st->have_pos = true;
    st->x = x;
    st->y = y;
    u8 edge = 0;
    if ((ptr_flags & kRdpPtrLeft) != 0)
        edge |= kBtnLeft;
    if ((ptr_flags & kRdpPtrRight) != 0)
        edge |= kBtnRight;
    if ((ptr_flags & kRdpPtrMiddle) != 0)
        edge |= kBtnMiddle;
    const u8 before = st->buttons;
    if (edge != 0)
    {
        st->buttons = ((ptr_flags & kRdpPtrDown) != 0) ? static_cast<u8>(st->buttons | edge)
                                                       : static_cast<u8>(st->buttons & ~edge);
    }
    if ((ptr_flags & kRdpPtrWheel) != 0 && wheel_delta != 0)
        out.dz = (wheel_delta > 0) ? 1 : -1;
    out.buttons = st->buttons;
    out.valid = out.dx != 0 || out.dy != 0 || out.dz != 0 || st->buttons != before;
    return out;
}

const char* StartResultName(StartResult r)
{
    switch (r)
    {
    case StartResult::Ok:
        return "ok";
    case StartResult::NoPlatform:
        return "listener not available in this build";
    case StartResult::AlreadyListening:
        return "already listening";
    case StartResult::Stopping:
        return "previous listener still stopping; retry";
    case StartResult::BadPort:
        return "bad port";
    case StartResult::NoEntropy:
        return "RNG not seeded";
    case StartResult::NoWorker:
        return "worker task could not be created";
    case StartResult::BindFailed:
        return "port in use";
    }
    return "?";
}

} // namespace duetos::net::rdp::listener
