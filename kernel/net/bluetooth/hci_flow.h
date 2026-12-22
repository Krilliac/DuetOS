#pragma once

#include "util/types.h"

/*
 * DuetOS -- Bluetooth HCI flow control (Core 5.4 Vol 4 Part E section 4).
 *
 * Two independent credit schemes the host must honour:
 *
 *   HciCommandFlow -- HCI command flow control (section 4.4). Commands are
 *     queued and released while the controller's Num_HCI_Command_Packets
 *     allowance (carried by every Command Complete / Command Status) is
 *     non-zero. Each sent command is tracked until its Command Complete or
 *     Command Status arrives. A lost completion would otherwise wedge the
 *     queue forever, so a watchdog (Tick) gives up on the oldest command
 *     after `timeout_ms`, restores one credit and reports the opcode via
 *     the failure callback so the owner can fail whoever waits on it (the
 *     same callback reports a transport send failure). A zero-credit stall
 *     with nothing in flight is also released after the timeout.
 *
 *   LeAclFlow -- host-to-controller LE ACL data flow control (section
 *     4.1.1). Buffer size and count come from HCI_LE_Read_Buffer_Size; if
 *     the controller reports zero there, LE shares the BR/EDR ACL buffers
 *     from HCI_Read_Buffer_Size (section 7.8.2). One packet consumes one
 *     credit; HCI_Number_Of_Completed_Packets returns them per handle; a
 *     Disconnection returns every credit still held by that handle
 *     (section 4.3). L2CAP PDUs are fragmented to the controller's packet
 *     length and queued while no credit is free. A PDU is queued whole or
 *     not at all, so the L2CAP stream is never left half-sent.
 *
 * Every event length is validated before a byte is read; completions for
 * unknown handles or beyond what a handle has outstanding are counted and
 * clamped, never trusted.
 *
 * Threading: no internal lock. The owner (bt_host.cpp) serialises every
 * call under its host mutex; task context only. Both classes are plain
 * data (constinit-friendly, no heap): HciCommandFlow ~1.2 KB, LeAclFlow
 * ~8.4 KB. Send callbacks run synchronously inside the calls that pump.
 */

namespace duetos::net::bluetooth
{

// OCFs for the buffer-size reads (OGF 0x04 informational, 0x08 LE).
inline constexpr u16 kOcfReadBufferSize = 0x0005u;   // OGF 0x04
inline constexpr u16 kOcfLeReadBufferSize = 0x0002u; // OGF 0x08

/// Status reported to command waiters when the host gives up (no HCI
/// error code means "host timeout"; Unspecified Error is the honest one).
inline constexpr u8 kHciStatusUnspecifiedError = 0x1Fu;

inline constexpr u32 kHciFlowCmdQueueDepth = 16u;
inline constexpr u32 kHciFlowCmdMaxBytes = 3u + 64u;
inline constexpr u32 kHciFlowMaxInflight = 8u;
/// Same order as Linux's HCI_CMD_TIMEOUT (2 s): long enough for a busy
/// controller, short enough that a lost completion does not stall pairing.
inline constexpr u64 kHciCmdTimeoutMs = 2000u;

using HciCmdSendFn = bool (*)(void* ctx, const u8* cmd, u32 len);
/// `opcode` will never complete (timed out or the transport refused it).
using HciCmdFailFn = void (*)(void* ctx, u16 opcode);

struct HciCmdFlowStats
{
    u64 queued;
    u64 sent;
    u64 dropped;     // queue full / bad length at Enqueue
    u64 send_failed; // transport refused
    u64 timeouts;    // completion never arrived
    u64 stalls;      // zero-credit stall released with nothing in flight
    u64 unmatched;   // completion for an opcode not in flight (e.g. NOP)
};

class HciCommandFlow
{
  public:
    /// Reset all state; one credit (the controller's power-on allowance).
    /// `fail` may be null.
    void Init(HciCmdSendFn send, HciCmdFailFn fail, void* ctx, u64 timeout_ms);

    /// Copy `cmd` (a full HCI command packet) into the queue and pump.
    /// False if the queue is full or the length is out of range.
    bool Enqueue(const u8* cmd, u32 len, u64 now_ms);

    /// Feed every HCI event (header + params). Consumes Command Complete
    /// and Command Status: retires the matching in-flight command, takes
    /// the new credit count, pumps. Returns true for those two events.
    bool HandleEvent(const u8* evt, u32 len, u64 now_ms);

    /// Watchdog + pump; call periodically.
    void Tick(u64 now_ms);

    u8 Credits() const { return credits_; }
    u32 QueuedCount() const { return q_count_; }
    u32 InflightCount() const { return inflight_count_; }
    HciCmdFlowStats Stats() const { return stats_; }

  private:
    struct Inflight
    {
        u16 opcode;
        u64 sent_ms;
    };

    void Pump(u64 now_ms);
    void SetCredits(u8 credits, u64 now_ms);
    void RetireAt(u32 index);
    void ReportFailure(u16 opcode);

    HciCmdSendFn send_ = nullptr;
    HciCmdFailFn fail_ = nullptr;
    void* ctx_ = nullptr;
    u64 timeout_ms_ = kHciCmdTimeoutMs;
    u8 credits_ = 1u;
    u64 zero_credit_since_ms_ = 0u;
    u32 q_head_ = 0u;
    u32 q_count_ = 0u;
    u32 q_len_[kHciFlowCmdQueueDepth] = {};
    u8 q_buf_[kHciFlowCmdQueueDepth][kHciFlowCmdMaxBytes] = {};
    Inflight inflight_[kHciFlowMaxInflight] = {}; // oldest first
    u32 inflight_count_ = 0u;
    HciCmdFlowStats stats_{};
};

// ---- LE ACL data ------------------------------------------------------------

inline constexpr u32 kLeAclMinFragment = 27u;  // smallest legal LE_ACL_Data_Packet_Length
inline constexpr u32 kLeAclMaxFragment = 251u; // LE Data Length Extension maximum
inline constexpr u32 kLeAclTxQueueDepth = 32u;
inline constexpr u32 kLeAclMaxLinks = 8u;
inline constexpr u32 kAclHeaderBytes = 4u;
/// Queue slots kept free for each other handle, connected or not. Three
/// 27-byte fragments carry the longest PDU pairing needs (SMP public key,
/// 69 bytes), so a link that never drains cannot stop another from pairing.
inline constexpr u32 kLeAclReservedPerLink = 3u;
static_assert(kLeAclReservedPerLink * kLeAclMaxLinks < kLeAclTxQueueDepth);

using AclSendFn = bool (*)(void* ctx, const u8* pkt, u32 len);

struct LeAclFlowStats
{
    u64 packets_sent;
    u64 packets_queued;  // fragments that had to wait for a credit
    u64 pdus_rejected;   // queue could not hold the whole PDU / bad args
    u64 send_failed;     // transport refused a packet (dropped)
    u64 completed;       // credits returned by Number Of Completed Packets
    u64 bogus_completed; // completions beyond outstanding / unknown handle
    u64 flushed;         // credits + queued fragments dropped on disconnect
    u64 malformed;       // short / inconsistent events
};

class LeAclFlow
{
  public:
    void Init(AclSendFn send, void* ctx);

    /// Feed every HCI event. Consumes the Command Complete of
    /// HCI_Read_Buffer_Size / HCI_LE_Read_Buffer_Size and
    /// HCI_Number_Of_Completed_Packets; returns true for those.
    bool HandleEvent(const u8* evt, u32 len);

    /// Fragment one L2CAP PDU for `handle` and send what the credits
    /// allow, queueing the rest. All-or-nothing: false (nothing queued)
    /// if the queue cannot hold every fragment beside the slots reserved
    /// for the other links (kLeAclReservedPerLink).
    bool Send(u16 handle, const u8* pdu, u32 len);

    /// Disconnection Complete for `handle`: return its credits, drop its
    /// queued fragments, then pump the other links.
    void OnDisconnect(u16 handle);

    bool Configured() const { return configured_; }
    u32 FragmentBytes() const { return frag_bytes_; }
    u32 TotalCredits() const { return total_credits_; }
    u32 FreeCredits() const { return free_credits_; }
    u32 Outstanding(u16 handle) const;
    u32 QueuedFragments() const { return q_count_; }
    LeAclFlowStats Stats() const { return stats_; }

  private:
    struct Link
    {
        bool live;
        u16 handle;
        u32 outstanding;
    };
    struct Frag
    {
        u16 handle;
        u16 len; // whole packet incl. 4-byte header
        u8 pkt[kAclHeaderBytes + kLeAclMaxFragment];
    };

    void Configure(u32 packet_len, u32 packets);
    void TryConfigure();
    void Pump();
    Link* FindLink(u16 handle, bool create);
    bool QueueHasRoom(u16 handle, u32 nfrag) const;

    AclSendFn send_ = nullptr;
    void* ctx_ = nullptr;
    bool configured_ = false;
    bool have_shared_ = false;
    bool le_answered_ = false;
    bool le_uses_shared_ = false;
    u32 shared_len_ = 0u;
    u32 shared_count_ = 0u;
    u32 frag_bytes_ = kLeAclMinFragment;
    u32 total_credits_ = 0u;
    u32 free_credits_ = 0u;
    Link links_[kLeAclMaxLinks] = {};
    u32 q_head_ = 0u;
    u32 q_count_ = 0u;
    Frag q_[kLeAclTxQueueDepth] = {};
    LeAclFlowStats stats_{};
};

} // namespace duetos::net::bluetooth
