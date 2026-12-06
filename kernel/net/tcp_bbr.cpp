#include "net/tcp_bbr.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

namespace duetos::net::tcp
{

namespace
{

inline constexpr u32 kMaxCwndBytes = 0x7FFFFFFFu;

u32 SafeMss(u32 mss)
{
    return (mss == 0) ? 1460u : mss;
}

u32 MinCwndBytes(u32 mss)
{
    return kBbrMinCwndPkts * SafeMss(mss);
}

void ResetMaxFilter(BbrMaxFilter& f, u32 round, u64 val)
{
    const BbrBwSample sample{val, round};
    f.s[0] = sample;
    f.s[1] = sample;
    f.s[2] = sample;
}

void AdvanceProbeBwCycle(BbrState& bbr, u64 now_ticks)
{
    bbr.cycle_idx = static_cast<u8>((static_cast<u32>(bbr.cycle_idx) + 1u) % kBbrProbeBwCycleLen);
    bbr.cycle_stamp_ticks = now_ticks;
    bbr.pacing_gain = kBbrProbeBwGains[bbr.cycle_idx];
    bbr.cwnd_gain = kBbrCwndGain;
}

void EnterProbeBw(BbrState& bbr, u64 now_ticks)
{
    bbr.mode = BbrMode::ProbeBw;
    bbr.cycle_idx = 0;
    bbr.cycle_stamp_ticks = now_ticks;
    bbr.pacing_gain = kBbrProbeBwGains[0];
    bbr.cwnd_gain = kBbrCwndGain;
}

void EnterStartup(BbrState& bbr)
{
    bbr.mode = BbrMode::Startup;
    bbr.pacing_gain = kBbrHighGain;
    bbr.cwnd_gain = kBbrHighGain;
}

void EnterDrain(BbrState& bbr)
{
    bbr.mode = BbrMode::Drain;
    bbr.pacing_gain = kBbrDrainGain;
    bbr.cwnd_gain = kBbrHighGain;
}

} // namespace

const char* BbrModeName(BbrMode mode)
{
    switch (mode)
    {
    case BbrMode::Startup:
        return "STARTUP";
    case BbrMode::Drain:
        return "DRAIN";
    case BbrMode::ProbeBw:
        return "PROBE_BW";
    case BbrMode::ProbeRtt:
        return "PROBE_RTT";
    default:
        return "?";
    }
}

u64 BbrMaxFilterUpdate(BbrMaxFilter& f, u32 round, u64 bw_bps, u32 win_len)
{
    const BbrBwSample val{bw_bps, round};
    if (bw_bps >= f.s[0].bw_bps || (round - f.s[2].round) > win_len)
    {
        ResetMaxFilter(f, round, bw_bps);
        return f.s[0].bw_bps;
    }

    if (bw_bps >= f.s[1].bw_bps)
    {
        f.s[2] = val;
        f.s[1] = val;
    }
    else if (bw_bps >= f.s[2].bw_bps)
    {
        f.s[2] = val;
    }

    // Sub-window aging (Kathleen Nichols / Linux minmax_subwin_update).
    const u32 dt = round - f.s[0].round;
    if (dt > win_len)
    {
        f.s[0] = f.s[1];
        f.s[1] = f.s[2];
        f.s[2] = val;
        if ((round - f.s[0].round) > win_len)
        {
            f.s[0] = f.s[1];
            f.s[1] = f.s[2];
            f.s[2] = val;
        }
    }
    else if (f.s[1].round == f.s[0].round && dt > (win_len / 4u))
    {
        f.s[2] = val;
        f.s[1] = val;
    }
    else if (f.s[2].round == f.s[1].round && dt > (win_len / 2u))
    {
        f.s[2] = val;
    }
    return f.s[0].bw_bps;
}

u64 BbrComputePacingRate(u64 btl_bw_bps, u32 pacing_gain)
{
    if (btl_bw_bps == 0 || pacing_gain == 0)
        return 0;
    constexpr u64 kMulLimit = 0xFFFFFFFFFFFFFFFFULL >> 12;
    if (btl_bw_bps > kMulLimit)
        return (btl_bw_bps >> 8) * static_cast<u64>(pacing_gain);
    return (btl_bw_bps * static_cast<u64>(pacing_gain)) >> 8;
}

u32 BbrComputeBdp(u64 btl_bw_bps, u32 rt_prop_ticks)
{
    if (btl_bw_bps == 0 || rt_prop_ticks == 0)
        return 0;
    constexpr u64 kSafeDiv = 0xFFFFFFFFFFFFFFFFULL / 1000000ULL;
    u64 bdp = 0;
    if (btl_bw_bps > kSafeDiv)
        bdp = (btl_bw_bps / kBbrTickHz) * static_cast<u64>(rt_prop_ticks);
    else
        bdp = (btl_bw_bps * static_cast<u64>(rt_prop_ticks)) / kBbrTickHz;
    if (bdp > kMaxCwndBytes)
        return kMaxCwndBytes;
    return static_cast<u32>(bdp);
}

u32 BbrComputeTargetCwnd(u64 btl_bw_bps, u32 rt_prop_ticks, u32 cwnd_gain, u32 mss)
{
    const u32 smss = SafeMss(mss);
    const u32 min_cwnd = MinCwndBytes(smss);
    if (btl_bw_bps == 0 || rt_prop_ticks == 0)
        return min_cwnd;

    const u64 bdp = static_cast<u64>(BbrComputeBdp(btl_bw_bps, rt_prop_ticks));
    u64 w = (bdp * static_cast<u64>(cwnd_gain) + (kBbrGainScale / 2u)) >> 8;
    // Allow 3 MSS quanta for delayed ACK / aggregation headroom.
    w += 3ULL * static_cast<u64>(smss);
    if (w < min_cwnd)
        w = min_cwnd;
    if (w > kMaxCwndBytes)
        w = kMaxCwndBytes;
    return static_cast<u32>(w);
}

void BbrInit(BbrState& bbr, u32 mss, u64 now_ticks)
{
    bbr = BbrState{};
    bbr.initialized = true;
    EnterStartup(bbr);
    bbr.rt_prop_ticks = 0;
    bbr.rt_prop_stamp_ticks = now_ticks;
    bbr.cycle_stamp_ticks = now_ticks;
    bbr.last_delivery_ticks = now_ticks;
    bbr.prior_cwnd = MinCwndBytes(mss);
    bbr.target_cwnd = MinCwndBytes(mss);
    ResetMaxFilter(bbr.bw_filter, 0, 0);
}

u32 BbrOnAck(BbrState& bbr, const BbrRateSample& rs, u32 current_cwnd, u64 now_ticks)
{
    const u32 smss = SafeMss(rs.mss);
    const u32 min_cwnd = MinCwndBytes(smss);
    if (!bbr.initialized)
        BbrInit(bbr, smss, now_ticks);

    // 1. Advance delivered counter and packet-timed round tracking.
    bbr.round_start = false;
    bbr.delivered_bytes += static_cast<u64>(rs.delivered_bytes);
    if (bbr.delivered_bytes >= bbr.next_round_delivered)
    {
        bbr.next_round_delivered =
            bbr.delivered_bytes + static_cast<u64>(rs.inflight_bytes > 0 ? rs.inflight_bytes : smss);
        ++bbr.round_count;
        bbr.round_start = true;
    }

    // 2. Delivery-rate estimation (bytes/sec) and windowed max-BW filter.
    if (rs.delivered_bytes > 0 && rs.interval_ticks > 0)
    {
        const u64 sample_bw = (static_cast<u64>(rs.delivered_bytes) * kBbrTickHz) / static_cast<u64>(rs.interval_ticks);
        if (!rs.is_app_limited || sample_bw >= bbr.btl_bw_bps)
        {
            bbr.btl_bw_bps = BbrMaxFilterUpdate(bbr.bw_filter, bbr.round_count, sample_bw, kBbrBwWindowRtts);
        }
    }

    // 3. Min-RTT (RTprop) filter & ProbeRTT expiration trigger.
    bool rtt_expired = false;
    if (bbr.rt_prop_ticks != 0 && now_ticks >= bbr.rt_prop_stamp_ticks)
        rtt_expired = (now_ticks - bbr.rt_prop_stamp_ticks) > kBbrMinRttWinTicks;

    if (rs.rtt_ticks > 0)
    {
        if (bbr.rt_prop_ticks == 0 || rs.rtt_ticks <= bbr.rt_prop_ticks || rtt_expired)
        {
            bbr.rt_prop_ticks = rs.rtt_ticks;
            bbr.rt_prop_stamp_ticks = now_ticks;
        }
    }

    if (rtt_expired && bbr.mode != BbrMode::ProbeRtt)
    {
        if (current_cwnd > bbr.prior_cwnd)
            bbr.prior_cwnd = current_cwnd;
        bbr.mode = BbrMode::ProbeRtt;
        bbr.pacing_gain = kBbrGainScale;
        bbr.cwnd_gain = kBbrGainScale;
        bbr.probe_rtt_done_ticks = 0;
        bbr.probe_rtt_round_done = false;
    }

    // 4. Mode state machine.
    const u32 bdp = BbrComputeBdp(bbr.btl_bw_bps, bbr.rt_prop_ticks);
    switch (bbr.mode)
    {
    case BbrMode::Startup:
        if (!bbr.full_bw_reached && bbr.round_start && !rs.is_app_limited)
        {
            // Check whether btl_bw grew by at least 25% (5/4).
            const u64 thresh = (bbr.full_bw_bps * kBbrFullBwThreshNum) / kBbrFullBwThreshDen;
            if (bbr.btl_bw_bps >= thresh && bbr.btl_bw_bps > 0)
            {
                bbr.full_bw_bps = bbr.btl_bw_bps;
                bbr.full_bw_cnt = 0;
            }
            else if (bbr.full_bw_bps > 0)
            {
                ++bbr.full_bw_cnt;
                if (bbr.full_bw_cnt >= kBbrFullBwCntLimit)
                {
                    bbr.full_bw_reached = true;
                    EnterDrain(bbr);
                }
            }
        }
        break;

    case BbrMode::Drain:
    {
        const u32 drain_target = (bdp > min_cwnd) ? bdp : min_cwnd;
        if (rs.inflight_bytes <= drain_target)
            EnterProbeBw(bbr, now_ticks);
        break;
    }

    case BbrMode::ProbeBw:
    {
        const u32 phase_dur = (bbr.rt_prop_ticks > 0) ? bbr.rt_prop_ticks : 1u;
        const bool time_elapsed = (now_ticks >= bbr.cycle_stamp_ticks) &&
                                  ((now_ticks - bbr.cycle_stamp_ticks) >= static_cast<u64>(phase_dur));
        bool advance = time_elapsed;
        if (bbr.cycle_idx == 0u)
        {
            // Probe-up phase (5/4): advance early if loss or queue built past target.
            const u32 target = BbrComputeTargetCwnd(bbr.btl_bw_bps, bbr.rt_prop_ticks, kBbrCwndGain, smss);
            if (rs.packet_lost || (time_elapsed && rs.inflight_bytes >= target))
                advance = true;
        }
        else if (bbr.cycle_idx == 1u)
        {
            // Drain-down phase (3/4): advance once excess queue has drained to BDP.
            if (bdp > 0 && rs.inflight_bytes <= bdp)
                advance = true;
        }
        if (advance)
            AdvanceProbeBwCycle(bbr, now_ticks);
        break;
    }

    case BbrMode::ProbeRtt:
        if (bbr.probe_rtt_done_ticks == 0)
        {
            if (rs.inflight_bytes <= min_cwnd)
            {
                bbr.probe_rtt_done_ticks = now_ticks + kBbrProbeRttDurTicks;
                bbr.probe_rtt_round_done = false;
                bbr.next_round_delivered = bbr.delivered_bytes + static_cast<u64>(smss);
            }
        }
        else
        {
            if (bbr.round_start)
                bbr.probe_rtt_round_done = true;
            if (bbr.probe_rtt_round_done && now_ticks >= bbr.probe_rtt_done_ticks)
            {
                bbr.rt_prop_stamp_ticks = now_ticks;
                if (bbr.full_bw_reached)
                    EnterProbeBw(bbr, now_ticks);
                else
                    EnterStartup(bbr);
            }
        }
        break;
    }

    // 5. Update pacing rate and cwnd.
    bbr.pacing_rate_bps = BbrComputePacingRate(bbr.btl_bw_bps, bbr.pacing_gain);
    bbr.target_cwnd = BbrComputeTargetCwnd(bbr.btl_bw_bps, bbr.rt_prop_ticks, bbr.cwnd_gain, smss);

    u32 new_cwnd = current_cwnd;
    if (bbr.mode == BbrMode::ProbeRtt)
    {
        new_cwnd = (current_cwnd < min_cwnd) ? current_cwnd : min_cwnd;
        if (new_cwnd < min_cwnd)
            new_cwnd = min_cwnd;
    }
    else
    {
        if (bbr.full_bw_reached)
        {
            const u64 grown = static_cast<u64>(current_cwnd) + static_cast<u64>(rs.delivered_bytes);
            new_cwnd = (grown < bbr.target_cwnd) ? static_cast<u32>(grown) : bbr.target_cwnd;
        }
        else if (current_cwnd < bbr.target_cwnd || bbr.delivered_bytes < static_cast<u64>(min_cwnd))
        {
            const u64 grown = static_cast<u64>(current_cwnd) + static_cast<u64>(rs.delivered_bytes);
            new_cwnd = (grown > kMaxCwndBytes) ? kMaxCwndBytes : static_cast<u32>(grown);
        }
        if (new_cwnd < min_cwnd)
            new_cwnd = min_cwnd;
        if (bbr.prior_cwnd > new_cwnd && bbr.mode == BbrMode::ProbeBw && bbr.probe_rtt_done_ticks != 0)
        {
            new_cwnd = bbr.prior_cwnd;
            bbr.probe_rtt_done_ticks = 0;
        }
    }

    return new_cwnd;
}

u32 BbrOnLoss(BbrState& bbr, u32 current_cwnd, u32 mss)
{
    const u32 smss = SafeMss(mss);
    const u32 min_cwnd = MinCwndBytes(smss);
    if (current_cwnd > bbr.prior_cwnd)
        bbr.prior_cwnd = current_cwnd;
    // BBR does not halve cwnd on isolated packet loss; enforce floor only.
    return (current_cwnd < min_cwnd) ? min_cwnd : current_cwnd;
}

void TcpBbrSelfTest()
{
    using arch::SerialWrite;

    constexpr u32 kMss = 1460u;
    BbrState bbr{};
    BbrInit(bbr, kMss, 100);
    u32 cwnd = 10u * kMss;
    u64 now = 100;

    if (bbr.mode != BbrMode::Startup || bbr.pacing_gain != kBbrHighGain)
    {
        SerialWrite("[tcp-bbr-selftest] FAIL init\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xBB01u);
        return;
    }

    // Drive constant-rate rounds (100 KB/s = 10,000 B per 10 ticks, RTT=10 ticks)
    // until Startup detects full pipe and enters Drain.
    for (u32 step = 0; step < 12 && bbr.mode == BbrMode::Startup; ++step)
    {
        now += 10;
        const BbrRateSample rs{10000u, 10u, 10u, 25000u, kMss, false, false};
        cwnd = BbrOnAck(bbr, rs, cwnd, now);
    }
    if (bbr.mode != BbrMode::Drain || !bbr.full_bw_reached)
    {
        SerialWrite("[tcp-bbr-selftest] FAIL startup-to-drain\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xBB02u);
        return;
    }

    // Drain to BDP -> enters ProbeBw.
    now += 10;
    cwnd = BbrOnAck(bbr, BbrRateSample{5000u, 10u, 10u, 4000u, kMss, false, false}, cwnd, now);
    if (bbr.mode != BbrMode::ProbeBw || bbr.pacing_gain != kBbrProbeBwGains[0])
    {
        SerialWrite("[tcp-bbr-selftest] FAIL drain-to-probebw\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xBB03u);
        return;
    }

    // Advance through ProbeBw gain cycle.
    now += 10;
    cwnd = BbrOnAck(bbr, BbrRateSample{10000u, 10u, 10u, 20000u, kMss, false, false}, cwnd, now);
    if (bbr.mode != BbrMode::ProbeBw || bbr.cycle_idx != 1u || bbr.pacing_gain != kBbrProbeBwGains[1])
    {
        SerialWrite("[tcp-bbr-selftest] FAIL probebw-cycle\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xBB04u);
        return;
    }

    // Expire RTprop (>1000 ticks) -> enters ProbeRtt and clamps cwnd to 4*MSS.
    now += kBbrMinRttWinTicks + 10u;
    cwnd = BbrOnAck(bbr, BbrRateSample{1460u, 10u, 12u, 4u * kMss, kMss, false, false}, cwnd, now);
    if (bbr.mode != BbrMode::ProbeRtt || cwnd != 4u * kMss)
    {
        SerialWrite("[tcp-bbr-selftest] FAIL enter-probertt\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xBB05u);
        return;
    }

    // Complete 200 ms + 1 round in ProbeRtt -> returns to ProbeBw.
    now += kBbrProbeRttDurTicks + 5u;
    cwnd = BbrOnAck(bbr, BbrRateSample{4u * kMss, 10u, 10u, 4u * kMss, kMss, false, false}, cwnd, now);
    if (bbr.mode != BbrMode::ProbeBw)
    {
        SerialWrite("[tcp-bbr-selftest] FAIL exit-probertt\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xBB06u);
        return;
    }

    SerialWrite("[tcp-bbr-selftest] PASS (Startup->Drain->ProbeBw->ProbeRtt + fixed-point Q8)\n");
}

} // namespace duetos::net::tcp
