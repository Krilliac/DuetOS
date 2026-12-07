#pragma once

#include "util/types.h"

/*
 * DuetOS — Serial HCI UART Transport (`btuart`):
 *   - H:4 UART packet framing (Bluetooth Core Spec Vol 4 Part A)
 *   - H:5 Three-Wire UART SLIP + CRC-16-CCITT framing (Vol 4 Part D)
 *   - Intel / Broadcom / Realtek UART baud-rate negotiation FSM
 *
 * Freestanding: depends only on `util/types.h` and decoupled UART transport
 * callbacks so bare-metal kernel bring-up and hosted unit tests exercise the
 * exact same framing and state-machine code.
 *
 * Memory discipline: `H4Packet`, `H5Packet`, `H4RxParser`, and `H5RxParser`
 * carry ~1 KiB packet buffers and should be kept in BSS / driver state rather
 * than stacked deeply in kernel threads.
 */

namespace duetos::net::bluetooth::uart
{

// Bounded maximum HCI payload size carried over UART (covers 1024 B ACL + 4 B hdr).
inline constexpr usize kBtUartMaxPacketBytes = 1040u;

// H:4 packet type indicator bytes (Vol 4 Part A §2).
inline constexpr u8 kH4Cmd = 0x01u;
inline constexpr u8 kH4Acl = 0x02u;
inline constexpr u8 kH4Sco = 0x03u;
inline constexpr u8 kH4Evt = 0x04u;
inline constexpr u8 kH4Iso = 0x05u;

// H:5 Three-Wire SLIP framing octets (Vol 4 Part D §3).
inline constexpr u8 kSlipEnd = 0xC0u;
inline constexpr u8 kSlipEsc = 0xDBu;
inline constexpr u8 kSlipEscEnd = 0xDCu;
inline constexpr u8 kSlipEscEsc = 0xDDu;
inline constexpr u8 kSlipEscXon = 0xDEu;
inline constexpr u8 kSlipEscXoff = 0xDFu;
inline constexpr u8 kSlipXon = 0x11u;
inline constexpr u8 kSlipXoff = 0x13u;

// H:5 packet types (Vol 4 Part D §5).
inline constexpr u8 kH5TypeAck = 0x00u;
inline constexpr u8 kH5TypeCmd = 0x01u;
inline constexpr u8 kH5TypeAcl = 0x02u;
inline constexpr u8 kH5TypeSco = 0x03u;
inline constexpr u8 kH5TypeEvt = 0x04u;
inline constexpr u8 kH5TypeVendor = 0x0Eu;
inline constexpr u8 kH5TypeLinkControl = 0x0Fu;

// H:5 Link Control message opcodes (Vol 4 Part D §7).
enum class H5LinkControlKind : u8
{
    Sync = 0,
    SyncRsp = 1,
    Config = 2,
    ConfigRsp = 3,
    Wakeup = 4,
    Woken = 5,
    Sleep = 6,
};

enum class H5LinkState : u8
{
    Uninitialized = 0,
    Initialized = 1,
    Active = 2,
};

// Vendor-specific HCI baud-rate update opcodes (OGF = 0x3F).
inline constexpr u16 kHciOpIntelSetBaud = 0xFC06u;
inline constexpr u16 kHciOpBcmUpdateBaud = 0xFC18u;
inline constexpr u16 kHciOpRtlUpdateBaud = 0xFC17u;

// ---------------------------------------------------------------------------
// H:4 UART Framing
// ---------------------------------------------------------------------------

struct H4Packet
{
    u8 type;
    u16 length;
    u8 payload[kBtUartMaxPacketBytes];
};

enum class H4FeedResult : u8
{
    NeedMore = 0,
    PacketReady = 1,
    InvalidType = 2,
    Overflow = 3,
};

struct H4RxParser
{
    u8 state; // 0 = wait type, 1 = reading header, 2 = reading body
    u8 pkt_type;
    u16 expected_hdr_len;
    u16 expected_total_len;
    u16 received;
    u32 packets_ok;
    u32 invalid_types;
    u32 overflows;
    u8 buf[kBtUartMaxPacketBytes];
};

using H4PacketCallback = void (*)(void* ctx, const H4Packet& pkt);

/// Encode one H:4 frame (`[pkt_type] + payload[0..payload_len)`).
/// Returns total bytes written, or 0 on invalid type / short buffer / overflow.
usize H4EncodeFrame(u8 pkt_type, const u8* payload, usize payload_len, u8* out, usize out_cap);

/// Reset an H:4 streaming RX parser to idle.
void H4RxReset(H4RxParser* parser);

/// Feed one incoming UART byte to an H:4 parser. When `H4FeedResult::PacketReady`
/// is returned, `*out_pkt` contains the completed packet and the parser resets.
H4FeedResult H4RxFeedByte(H4RxParser* parser, u8 byte, H4Packet* out_pkt);

/// Feed a chunk of UART bytes, invoking `cb` for every completed H:4 packet.
/// Returns the number of packets delivered.
u32 H4RxFeedBuffer(H4RxParser* parser, const u8* data, usize len, H4Packet* scratch_pkt, H4PacketCallback cb,
                   void* ctx);

// ---------------------------------------------------------------------------
// H:5 Three-Wire SLIP + CRC-16-CCITT Framing
// ---------------------------------------------------------------------------

struct H5Header
{
    u8 seq;              // 3-bit sequence number (0..7)
    u8 ack;              // 3-bit acknowledgment number (0..7)
    bool data_integrity; // true -> 2-byte CRC-16-CCITT appended
    bool reliable;       // true -> reliable channel packet
    u8 pkt_type;         // 4-bit H:5 packet type (kH5Type*)
    u16 payload_len;     // 12-bit payload length (0..4095)
};

struct H5Packet
{
    H5Header hdr;
    u8 payload[kBtUartMaxPacketBytes];
};

enum class H5FeedResult : u8
{
    NeedMore = 0,
    PacketReady = 1,
    BadHeaderChecksum = 2,
    BadLength = 3,
    BadCrc = 4,
    BadEscape = 5,
    Overflow = 6,
};

struct H5RxParser
{
    bool in_frame;
    bool escape_pending;
    bool oof_flow_control;
    u16 raw_len;
    u32 frames_ok;
    u32 bad_hdr_csum;
    u32 bad_crc;
    u32 bad_escape;
    u32 overflows;
    // Holds 4-byte H:5 header + max payload + 2-byte CRC-16.
    u8 raw[4u + kBtUartMaxPacketBytes + 2u];
};

using H5PacketCallback = void (*)(void* ctx, const H5Packet& pkt);

/// Compute the H:5 1-byte header checksum so `(b0 + b1 + b2 + csum) & 0xFF == 0`.
inline constexpr u8 H5HeaderChecksum(u8 b0, u8 b1, u8 b2)
{
    return static_cast<u8>((0x100u - ((static_cast<u32>(b0) + static_cast<u32>(b1) + static_cast<u32>(b2)) & 0xFFu)) &
                           0xFFu);
}

/// Compute the Bluetooth Core Spec Vol 4 Part D §4.7 CRC-16-CCITT over `data[0..len)`.
u16 H5ComputeCrc16(const u8* data, usize len);

/// Encode one H:5 packet (4-byte header + payload + optional 2-byte CRC-16)
/// wrapped in SLIP `0xC0` delimiters with `0xC0`/`0xDB` escaping.
/// Returns total wire bytes written, or 0 on invalid header / short buffer.
usize H5EncodeSlipFrame(const H5Header& hdr, const u8* payload, usize payload_len, u8* out, usize out_cap,
                        bool oof_escape = false);

/// Encode an H:5 Link Control message (SYNC / SYNC_RSP / CONFIG / CONFIG_RSP /
/// WAKEUP / WOKEN / SLEEP) as a SLIP-framed unreliable H:5 packet.
usize H5BuildLinkControlFrame(H5LinkControlKind kind, u8 config_field, u8* out, usize out_cap);

/// Reset an H:5 streaming SLIP+CRC RX parser.
void H5RxReset(H5RxParser* parser, bool oof_flow_control = false);

/// Feed one incoming UART byte to an H:5 parser. On `H5FeedResult::PacketReady`,
/// `*out_pkt` is populated with the validated header and payload.
H5FeedResult H5RxFeedByte(H5RxParser* parser, u8 byte, H5Packet* out_pkt);

/// Feed a chunk of UART bytes into an H:5 parser, invoking `cb` per valid frame.
u32 H5RxFeedBuffer(H5RxParser* parser, const u8* data, usize len, H5Packet* scratch_pkt, H5PacketCallback cb,
                   void* ctx);

// ---------------------------------------------------------------------------
// Intel / Broadcom / Realtek UART Baud-Rate Negotiation State Machine
// ---------------------------------------------------------------------------

enum class BtUartVendor : u8
{
    Generic = 0,
    Intel = 1,
    Broadcom = 2,
    Realtek = 3,
};

enum class BtUartBaudPhase : u8
{
    Idle = 0,
    InitialBaud = 1,
    CommandSent = 2,
    WaitingAck = 3,
    HostReconfigured = 4,
    Complete = 5,
    Failed = 6,
};

struct BtUartBaudNegotiator
{
    BtUartVendor vendor;
    BtUartBaudPhase phase;
    u32 initial_baud;
    u32 target_baud;
    u32 active_baud;
    u16 last_cmd_opcode;
    u8 last_hci_status;
};

/// Decoupled UART hardware transport callbacks.
struct BtUartTransportOps
{
    void* ctx;
    usize (*write)(void* ctx, const u8* data, usize len);
    bool (*set_baud)(void* ctx, u32 baud_rate);
};

/// Build the raw vendor HCI command to switch UART baud rate for Intel
/// (`0xFC06`), Broadcom (`0xFC18`), or Realtek (`0xFC17`).
/// Returns bytes written, or 0 if vendor/baud is unsupported or `out_cap` too small.
u32 BtUartBuildSetBaudCmd(BtUartVendor vendor, u32 target_baud, u8* out, u32 out_cap);

/// Initialize a baud-rate negotiation state machine.
void BtUartBaudInit(BtUartBaudNegotiator* neg, BtUartVendor vendor, u32 initial_baud, u32 target_baud);

/// Begin baud negotiation by encoding the vendor HCI command into `out_hci_cmd`.
/// Transitions `InitialBaud` -> `WaitingAck` (or `Complete` if `target == initial`).
u32 BtUartBaudStart(BtUartBaudNegotiator* neg, u8* out_hci_cmd, u32 out_cap);

/// Handle the controller's HCI Command_Complete event for the baud command.
/// Transitions `WaitingAck` -> `HostReconfigured` on status == 0, else `Failed`.
bool BtUartBaudOnCommandComplete(BtUartBaudNegotiator* neg, u16 opcode, u8 hci_status);

/// Complete host UART divisor switch (`HostReconfigured` -> `Complete` or `Failed`).
bool BtUartBaudOnHostClockSwitched(BtUartBaudNegotiator* neg, bool host_switch_ok);

/// Convenience decoupled TX helpers using `BtUartTransportOps`.
bool BtUartSendH4(const BtUartTransportOps* ops, u8 pkt_type, const u8* payload, usize payload_len, u8* scratch,
                  usize scratch_cap);
bool BtUartSendH5(const BtUartTransportOps* ops, const H5Header& hdr, const u8* payload, usize payload_len, u8* scratch,
                  usize scratch_cap);

/// Kernel boot-time self-test (no-op under `DUETOS_HOST_TEST`).
void BtUartSelfTest();

} // namespace duetos::net::bluetooth::uart
