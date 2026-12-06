#pragma once

#include "util/types.h"

/*
 * DuetOS — TCP BBR v1 Congestion Control (Cardwell et al., ACM Queue 2016).
 *
 * Pure integer fixed-point implementation (zero float/double, zero SSE/x87)
 * compatible with `-mno-sse -mno-mmx -mno-80387`. Uses Q8 fixed-point gains
 * (256 = 1.0), a 3-point Kathleen Nichols sliding-window max-bandwidth filter
 * over 10 RTT rounds (`btl_bw_bps`), a 10-second min-RTT filter
 * (`rt_prop_ticks` in 100 Hz kernel ticks), and the 4-state BBR v1 machine:
 *   Startup -> Drain -> ProbeBw (8-phase gain cycle) <-> ProbeRtt.
 */

namespace duetos::net::tcp
{

/// Per-TCB congestion-control algorithm selector.
/// `Cubic` is value 0 so zero-initialized TCBs keep the existing default.
enum class CcAlgo : u8
{
    Cubic = 0,
    Reno = 1,
    Bbr = 2,
};

enum class BbrMode : u8
{
    Startup = 0,
    Drain = 1,
    ProbeBw = 2,
    ProbeRtt = 3,
};

// Fixed-point Q8 gain constants (1.0 == 256).
inline constexpr u32 kBbrGainScale = 256u;
inline constexpr u32 kBbrHighGain = 739u; // 2 / ln(2) ≈ 2.885 * 256
inline constexpr u32 kBbrDrainGain = 89u; // ln(2) / 2 ≈ 0.347 * 256
inline constexpr u32 kBbrCwndGain = 512u; // 2.0 * 256
inline constexpr u32 kBbrProbeBwCycleLen = 8u;
inline constexpr u32 kBbrProbeBwGains[kBbrProbeBwCycleLen] = {
    320u, // 5/4 (probe up)
    192u, // 3/4 (drain queue)
    256u, // 1.0 (cruise)
    256u, // 1.0
    256u, // 1.0
    256u, // 1.0
    256u, // 1.0
    256u, // 1.0
};

inline constexpr u32 kBbrBwWindowRtts = 10u;     // 10-round windowed max filter
inline constexpr u32 kBbrMinRttWinTicks = 1000u; // 10 s at 100 Hz
inline constexpr u32 kBbrProbeRttDurTicks = 20u; // 200 ms at 100 Hz
inline constexpr u32 kBbrFullBwThreshNum = 5u;   // 1.25x growth threshold
inline constexpr u32 kBbrFullBwThreshDen = 4u;
inline constexpr u8 kBbrFullBwCntLimit = 3u; // 3 rounds without 25% growth
inline constexpr u32 kBbrMinCwndPkts = 4u;   // 4 MSS minimum cwnd
inline constexpr u32 kBbrTickHz = 100u;

struct BbrBwSample
{
    u64 bw_bps;
    u32 round;
};

/// 3-point sliding-window running-maximum filter (Kathleen Nichols / Linux minmax).
struct BbrMaxFilter
{
    BbrBwSample s[3];
};

struct BbrState
{
    BbrMode mode;
    u8 cycle_idx;
    u8 full_bw_cnt;
    bool full_bw_reached;
    bool round_start;
    bool probe_rtt_round_done;
    bool initialized;
    u8 _pad;

    BbrMaxFilter bw_filter;
    u64 btl_bw_bps;          // estimated bottleneck bandwidth (bytes/sec)
    u32 rt_prop_ticks;       // min observed RTT (100 Hz ticks; 0 = unknown)
    u32 round_count;         // packet-timed RTT round counter
    u64 rt_prop_stamp_ticks; // tick when rt_prop_ticks was last refreshed
    u64 probe_rtt_done_ticks;
    u64 cycle_stamp_ticks;
    u32 pacing_gain;     // Q8 fixed-point (256 = 1.0)
    u32 cwnd_gain;       // Q8 fixed-point (256 = 1.0)
    u64 full_bw_bps;     // baseline BW for full-pipe detection
    u64 delivered_bytes; // cumulative acknowledged bytes
    u64 next_round_delivered;
    u64 pacing_rate_bps;     // current pacing rate (bytes/sec)
    u32 prior_cwnd;          // saved cwnd across ProbeRTT / loss
    u32 target_cwnd;         // latest computed BDP-derived target cwnd (bytes)
    u64 last_delivery_ticks; // timestamp of previous ACK delivery sample
};

struct BbrRateSample
{
    u32 delivered_bytes; // newly acknowledged bytes
    u32 interval_ticks;  // delivery interval in 100 Hz ticks (>= 1)
    u32 rtt_ticks;       // measured RTT in 100 Hz ticks (0 if unavailable)
    u32 inflight_bytes;  // bytes currently in flight after this ACK
    u32 mss;             // sender MSS (bytes)
    bool is_app_limited; // true if sender had no queued data
    bool packet_lost;    // true if loss was detected on this ACK
};

const char* BbrModeName(BbrMode mode);

/// Update the 3-point windowed maximum filter and return the current max.
u64 BbrMaxFilterUpdate(BbrMaxFilter& f, u32 round, u64 bw_bps, u32 win_len = kBbrBwWindowRtts);

/// Compute pacing rate in bytes/sec from `btl_bw_bps` and Q8 `pacing_gain`.
u64 BbrComputePacingRate(u64 btl_bw_bps, u32 pacing_gain);

/// Compute bandwidth-delay product (bytes) = (btl_bw_bps * rt_prop_ticks) / 100.
u32 BbrComputeBdp(u64 btl_bw_bps, u32 rt_prop_ticks);

/// Compute target cwnd (bytes) = round(BDP * cwnd_gain / 256) + 3 * mss,
/// floored at 4 * mss.
u32 BbrComputeTargetCwnd(u64 btl_bw_bps, u32 rt_prop_ticks, u32 cwnd_gain, u32 mss);

/// Initialize a BBR state machine in `BbrMode::Startup`.
void BbrInit(BbrState& bbr, u32 mss, u64 now_ticks);

/// Process one ACK / delivery-rate sample and return the updated cwnd (bytes).
u32 BbrOnAck(BbrState& bbr, const BbrRateSample& rs, u32 current_cwnd, u64 now_ticks);

/// Loss/ECN hook for BBR: preserves prior_cwnd and avoids Reno/CUBIC halving.
u32 BbrOnLoss(BbrState& bbr, u32 current_cwnd, u32 mss);

/// Boot-time self-test covering Startup->Drain->ProbeBw->ProbeRtt transitions
/// and integer fixed-point math. Emits "[tcp-bbr-selftest] PASS ...".
void TcpBbrSelfTest();

} // namespace duetos::net::tcp
