#include "net/bluetooth/hci_flow.h"

#include "net/bluetooth/hci.h"

namespace duetos::net::bluetooth
{

namespace
{

u16 Get16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | static_cast<u16>(static_cast<u16>(p[1]) << 8));
}

void Wipe(u8* p, u32 n)
{
    volatile u8* v = p;
    for (u32 i = 0u; i < n; ++i)
        v[i] = 0u;
}

// Validated event view: `params` / `plen` only when the declared length fits.
bool EventParams(const u8* evt, u32 len, const u8** params, u32* plen)
{
    if (evt == nullptr || len < kHciEvtHeaderBytes)
        return false;
    const u32 declared = evt[1];
    if (declared > len - kHciEvtHeaderBytes)
        return false;
    *params = evt + kHciEvtHeaderBytes;
    *plen = declared;
    return true;
}

} // namespace

// ---- HciCommandFlow -----------------------------------------------------------

void HciCommandFlow::Init(HciCmdSendFn send, HciCmdFailFn fail, void* ctx, u64 timeout_ms)
{
    for (u32 i = 0u; i < kHciFlowCmdQueueDepth; ++i)
        Wipe(q_buf_[i], kHciFlowCmdMaxBytes);
    send_ = send;
    fail_ = fail;
    ctx_ = ctx;
    timeout_ms_ = (timeout_ms == 0u) ? kHciCmdTimeoutMs : timeout_ms;
    credits_ = 1u;
    zero_credit_since_ms_ = 0u;
    q_head_ = 0u;
    q_count_ = 0u;
    for (u32 i = 0u; i < kHciFlowCmdQueueDepth; ++i)
        q_len_[i] = 0u;
    inflight_count_ = 0u;
    stats_ = {};
}

bool HciCommandFlow::Enqueue(const u8* cmd, u32 len, u64 now_ms)
{
    if (cmd == nullptr || len < kHciCmdHeaderBytes || len > kHciFlowCmdMaxBytes || q_count_ >= kHciFlowCmdQueueDepth)
    {
        ++stats_.dropped;
        return false;
    }
    const u32 slot = (q_head_ + q_count_) % kHciFlowCmdQueueDepth;
    for (u32 k = 0u; k < len; ++k)
        q_buf_[slot][k] = cmd[k];
    q_len_[slot] = len;
    ++q_count_;
    ++stats_.queued;
    Pump(now_ms);
    return true;
}

void HciCommandFlow::SetCredits(u8 credits, u64 now_ms)
{
    if (credits == 0u && credits_ != 0u)
        zero_credit_since_ms_ = now_ms;
    credits_ = credits;
}

void HciCommandFlow::RetireAt(u32 index)
{
    if (index >= inflight_count_)
        return;
    for (u32 i = index; i + 1u < inflight_count_; ++i)
        inflight_[i] = inflight_[i + 1u];
    --inflight_count_;
}

void HciCommandFlow::ReportFailure(u16 opcode)
{
    if (fail_ != nullptr)
        fail_(ctx_, opcode);
}

void HciCommandFlow::Pump(u64 now_ms)
{
    while (credits_ > 0u && q_count_ > 0u && inflight_count_ < kHciFlowMaxInflight)
    {
        // Dequeue into a local copy first: the send / failure callbacks may
        // re-enter Enqueue, which must see a consistent queue.
        u8 pkt[kHciFlowCmdMaxBytes];
        const u32 slot = q_head_;
        const u32 len = q_len_[slot];
        for (u32 k = 0u; k < len; ++k)
            pkt[k] = q_buf_[slot][k];
        Wipe(q_buf_[slot], len); // may have held an LTK / link key
        q_len_[slot] = 0u;
        q_head_ = (q_head_ + 1u) % kHciFlowCmdQueueDepth;
        --q_count_;

        const u16 opcode = Get16(pkt);
        const bool ok = send_ != nullptr && send_(ctx_, pkt, len);
        Wipe(pkt, len);
        if (!ok)
        {
            ++stats_.send_failed;
            ReportFailure(opcode);
            continue;
        }
        ++stats_.sent;
        SetCredits(static_cast<u8>(credits_ - 1u), now_ms);
        inflight_[inflight_count_].opcode = opcode;
        inflight_[inflight_count_].sent_ms = now_ms;
        ++inflight_count_;
    }
}

bool HciCommandFlow::HandleEvent(const u8* evt, u32 len, u64 now_ms)
{
    const u8* p = nullptr;
    u32 plen = 0u;
    if (!EventParams(evt, len, &p, &plen))
        return false;
    u8 ncmd = 0u;
    u16 opcode = 0u;
    if (evt[0] == kEvtCommandComplete && plen >= 3u)
    {
        ncmd = p[0];
        opcode = Get16(p + 1);
    }
    else if (evt[0] == kEvtCommandStatus && plen >= 4u)
    {
        ncmd = p[1];
        opcode = Get16(p + 2);
    }
    else
    {
        return false;
    }
    bool matched = false;
    for (u32 i = 0u; i < inflight_count_; ++i)
    {
        if (inflight_[i].opcode == opcode)
        {
            RetireAt(i);
            matched = true;
            break;
        }
    }
    if (!matched)
        ++stats_.unmatched; // includes the power-on NOP (opcode 0x0000)
    // Num_HCI_Command_Packets is the absolute allowance, not a delta.
    SetCredits(ncmd, now_ms);
    Pump(now_ms);
    return true;
}

void HciCommandFlow::Tick(u64 now_ms)
{
    // The oldest command is the one whose completion is overdue first.
    while (inflight_count_ > 0u && now_ms >= inflight_[0].sent_ms && now_ms - inflight_[0].sent_ms >= timeout_ms_)
    {
        const u16 opcode = inflight_[0].opcode;
        RetireAt(0u);
        ++stats_.timeouts;
        if (credits_ == 0u)
            SetCredits(1u, now_ms);
        ReportFailure(opcode); // may re-enter Enqueue
    }
    if (inflight_count_ == 0u && credits_ == 0u && now_ms >= zero_credit_since_ms_ &&
        now_ms - zero_credit_since_ms_ >= timeout_ms_)
    {
        ++stats_.stalls;
        SetCredits(1u, now_ms);
    }
    Pump(now_ms);
}

// ---- LeAclFlow ------------------------------------------------------------------

void LeAclFlow::Init(AclSendFn send, void* ctx)
{
    for (u32 i = 0u; i < kLeAclTxQueueDepth; ++i)
        Wipe(q_[i].pkt, sizeof(q_[i].pkt));
    send_ = send;
    ctx_ = ctx;
    configured_ = false;
    have_shared_ = false;
    le_answered_ = false;
    le_uses_shared_ = false;
    shared_len_ = 0u;
    shared_count_ = 0u;
    frag_bytes_ = kLeAclMinFragment;
    total_credits_ = 0u;
    free_credits_ = 0u;
    for (u32 i = 0u; i < kLeAclMaxLinks; ++i)
        links_[i] = {};
    q_head_ = 0u;
    q_count_ = 0u;
    stats_ = {};
}

LeAclFlow::Link* LeAclFlow::FindLink(u16 handle, bool create)
{
    Link* free_slot = nullptr;
    for (u32 i = 0u; i < kLeAclMaxLinks; ++i)
    {
        if (links_[i].live && links_[i].handle == handle)
            return &links_[i];
        if (!links_[i].live && free_slot == nullptr)
            free_slot = &links_[i];
    }
    if (!create || free_slot == nullptr)
        return nullptr;
    *free_slot = {};
    free_slot->live = true;
    free_slot->handle = handle;
    return free_slot;
}

u32 LeAclFlow::Outstanding(u16 handle) const
{
    for (u32 i = 0u; i < kLeAclMaxLinks; ++i)
    {
        if (links_[i].live && links_[i].handle == handle)
            return links_[i].outstanding;
    }
    return 0u;
}

void LeAclFlow::Configure(u32 packet_len, u32 packets)
{
    u32 frag = packet_len;
    if (frag > kLeAclMaxFragment)
        frag = kLeAclMaxFragment;
    if (frag == 0u)
        frag = kLeAclMinFragment;
    frag_bytes_ = frag;
    total_credits_ = (packets == 0u) ? 1u : packets;
    u32 held = 0u;
    for (u32 i = 0u; i < kLeAclMaxLinks; ++i)
    {
        if (links_[i].live)
            held += links_[i].outstanding;
    }
    free_credits_ = (total_credits_ > held) ? total_credits_ - held : 0u;
    configured_ = true;
    Pump();
}

void LeAclFlow::TryConfigure()
{
    if (!le_answered_ || !le_uses_shared_ || !have_shared_)
        return;
    // A failed / empty shared read leaves the conservative LE minimum.
    if (shared_len_ == 0u || shared_count_ == 0u)
        Configure(kLeAclMinFragment, 1u);
    else
        Configure(shared_len_, shared_count_);
}

bool LeAclFlow::HandleEvent(const u8* evt, u32 len)
{
    const u8* p = nullptr;
    u32 plen = 0u;
    if (!EventParams(evt, len, &p, &plen))
        return false;

    if (evt[0] == kEvtCommandComplete && plen >= 3u)
    {
        const u16 opcode = Get16(p + 1);
        const u8* r = p + 3;
        const u32 rlen = plen - 3u;
        if (opcode == HciOpcode(kOgfInformational, kOcfReadBufferSize))
        {
            // Status(1) ACL_Data_Packet_Length(2) Synchronous_Data_Packet_Length(1)
            // Total_Num_ACL_Data_Packets(2) Total_Num_Synchronous_Data_Packets(2)
            have_shared_ = true;
            shared_len_ = 0u;
            shared_count_ = 0u;
            if (rlen < 8u)
                ++stats_.malformed;
            else if (r[0] == 0u)
            {
                shared_len_ = Get16(r + 1);
                shared_count_ = Get16(r + 4);
            }
            TryConfigure();
            return true;
        }
        if (opcode == HciOpcode(kOgfLeController, kOcfLeReadBufferSize))
        {
            // Status(1) LE_ACL_Data_Packet_Length(2) Total_Num_LE_ACL_Data_Packets(1)
            le_answered_ = true;
            if (rlen < 4u)
                ++stats_.malformed;
            if (rlen >= 4u && r[0] == 0u && Get16(r + 1) != 0u && r[3] != 0u)
            {
                le_uses_shared_ = false;
                Configure(Get16(r + 1), r[3]);
            }
            else
            {
                le_uses_shared_ = true; // zero = LE shares the BR/EDR ACL buffers
                TryConfigure();
            }
            return true;
        }
        return false;
    }

    if (evt[0] == kEvtNumberOfCompletedPackets)
    {
        // Num_Handles(1), then per handle: Connection_Handle(2) Num_Completed_Packets(2).
        if (plen < 1u || plen < 1u + 4u * static_cast<u32>(p[0]))
        {
            ++stats_.malformed;
            return true;
        }
        const u32 n = p[0];
        for (u32 i = 0u; i < n; ++i)
        {
            const u16 h = static_cast<u16>(Get16(p + 1u + 4u * i) & 0x0FFFu);
            const u32 c = Get16(p + 3u + 4u * i);
            Link* l = FindLink(h, false);
            const u32 held = (l != nullptr) ? l->outstanding : 0u;
            const u32 take = (c < held) ? c : held;
            stats_.bogus_completed += c - take;
            if (l != nullptr)
                l->outstanding -= take;
            free_credits_ += take;
            if (free_credits_ > total_credits_)
                free_credits_ = total_credits_;
            stats_.completed += take;
        }
        Pump();
        return true;
    }
    return false;
}

bool LeAclFlow::QueueHasRoom(u16 handle, u32 nfrag) const
{
    // Fragments queued per handle; slot 0 is `handle`.
    u16 handles[kLeAclMaxLinks] = {handle};
    u32 queued[kLeAclMaxLinks] = {};
    u32 known = 1u;
    for (u32 i = 0u; i < q_count_; ++i)
    {
        const u16 h = q_[(q_head_ + i) % kLeAclTxQueueDepth].handle;
        u32 k = 0u;
        while (k < known && handles[k] != h)
            ++k;
        if (k == kLeAclMaxLinks)
            return false; // more handles than links: cannot happen, refuse
        if (k == known)
            handles[known++] = h;
        ++queued[k];
    }
    u32 reserved = 0u;
    for (u32 k = 1u; k < kLeAclMaxLinks; ++k)
    {
        if (queued[k] < kLeAclReservedPerLink)
            reserved += kLeAclReservedPerLink - queued[k];
    }
    const u32 free_slots = kLeAclTxQueueDepth - q_count_;
    return nfrag <= free_slots && reserved <= free_slots - nfrag;
}

bool LeAclFlow::Send(u16 handle, const u8* pdu, u32 len)
{
    if (!configured_ || pdu == nullptr || len == 0u || len > 0xFFFFu || handle > 0x0EFFu)
    {
        ++stats_.pdus_rejected;
        return false;
    }
    const u32 nfrag = (len + frag_bytes_ - 1u) / frag_bytes_;
    if (!QueueHasRoom(handle, nfrag) || FindLink(handle, true) == nullptr)
    {
        ++stats_.pdus_rejected;
        return false;
    }
    u32 off = 0u;
    while (off < len)
    {
        const u32 n = (len - off < frag_bytes_) ? (len - off) : frag_bytes_;
        const u16 pb = (off == 0u) ? 0x0u : 0x1u; // 00 start (non-flushable), 01 continuation
        const u16 hf = static_cast<u16>(handle | static_cast<u16>(pb << 12));
        Frag& f = q_[(q_head_ + q_count_) % kLeAclTxQueueDepth];
        f.handle = handle;
        f.len = static_cast<u16>(kAclHeaderBytes + n);
        f.pkt[0] = static_cast<u8>(hf & 0xFFu);
        f.pkt[1] = static_cast<u8>(hf >> 8);
        f.pkt[2] = static_cast<u8>(n & 0xFFu);
        f.pkt[3] = static_cast<u8>(n >> 8);
        for (u32 i = 0u; i < n; ++i)
            f.pkt[kAclHeaderBytes + i] = pdu[off + i];
        ++q_count_;
        off += n;
    }
    const u32 older = q_count_ - nfrag; // fragments queued ahead of this PDU
    Pump();
    // FIFO: anything of this PDU still queued is waiting for a completion.
    if (q_count_ > older)
        stats_.packets_queued += q_count_ - older;
    return true;
}

void LeAclFlow::Pump()
{
    while (configured_ && free_credits_ > 0u && q_count_ > 0u)
    {
        Frag& f = q_[q_head_];
        const u16 handle = f.handle;
        const bool ok = send_ != nullptr && send_(ctx_, f.pkt, f.len);
        Wipe(f.pkt, f.len);
        q_head_ = (q_head_ + 1u) % kLeAclTxQueueDepth;
        --q_count_;
        if (!ok)
        {
            // The rest of this PDU would be orphan continuations that the
            // peer would glue onto the wrong SDU: drop them too.
            ++stats_.send_failed;
            while (q_count_ > 0u && q_[q_head_].handle == handle && ((q_[q_head_].pkt[1] >> 4) & 0x3u) == 1u)
            {
                Wipe(q_[q_head_].pkt, q_[q_head_].len);
                q_head_ = (q_head_ + 1u) % kLeAclTxQueueDepth;
                --q_count_;
                ++stats_.send_failed;
            }
            continue;
        }
        --free_credits_;
        Link* l = FindLink(handle, true);
        if (l != nullptr)
            ++l->outstanding;
        ++stats_.packets_sent;
    }
}

void LeAclFlow::OnDisconnect(u16 handle)
{
    Link* l = FindLink(handle, false);
    if (l != nullptr)
    {
        // Core Vol 4 Part E 4.3: the controller flushed this handle's
        // packets, so their buffers are free again.
        free_credits_ += l->outstanding;
        if (free_credits_ > total_credits_)
            free_credits_ = total_credits_;
        stats_.flushed += l->outstanding;
        *l = {};
    }
    // Compact the ring, dropping this handle's queued fragments.
    u32 kept = 0u;
    for (u32 i = 0u; i < q_count_; ++i)
    {
        Frag& src = q_[(q_head_ + i) % kLeAclTxQueueDepth];
        if (src.handle == handle)
        {
            Wipe(src.pkt, src.len);
            ++stats_.flushed;
            continue;
        }
        Frag& dst = q_[(q_head_ + kept) % kLeAclTxQueueDepth];
        if (&dst != &src)
        {
            dst = src;
            Wipe(src.pkt, src.len);
        }
        ++kept;
    }
    q_count_ = kept;
    Pump();
}

} // namespace duetos::net::bluetooth
