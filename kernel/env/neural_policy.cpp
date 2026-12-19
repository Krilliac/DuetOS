#include "env/neural_policy.h"

#if defined(_MSC_VER)
#include <atomic> // host-only (MSVC / clang-cl host tests); the kernel uses the __atomic builtins
#endif

namespace duetos::env
{

namespace
{

// Cross-task accessors (triage S17). env-monitor (decide) and kselfthink
// (reward) share the learned output layer, the decision-context ring and the
// breakers with no lock (see the header's threading note), so every shared
// field that is written after boot is accessed through these word-sized
// atomics: plain accesses were a formal C++ data race. Relaxed is enough for
// independent scalars; the context ring adds a per-slot sequence below.
template <typename T> T LoadRelaxed(const T& v)
{
#if defined(_MSC_VER)
    return std::atomic_ref<T>(const_cast<T&>(v)).load(std::memory_order_relaxed);
#else
    return __atomic_load_n(&v, __ATOMIC_RELAXED);
#endif
}

template <typename T> void StoreRelaxed(T& v, T x)
{
#if defined(_MSC_VER)
    std::atomic_ref<T>(v).store(x, std::memory_order_relaxed);
#else
    __atomic_store_n(&v, x, __ATOMIC_RELAXED);
#endif
}

u64 LoadAcquire(const u64& v)
{
#if defined(_MSC_VER)
    return std::atomic_ref<u64>(const_cast<u64&>(v)).load(std::memory_order_acquire);
#else
    return __atomic_load_n(&v, __ATOMIC_ACQUIRE);
#endif
}

void StoreRelease(u64& v, u64 x)
{
#if defined(_MSC_VER)
    std::atomic_ref<u64>(v).store(x, std::memory_order_release);
#else
    __atomic_store_n(&v, x, __ATOMIC_RELEASE);
#endif
}

void FenceAcquire()
{
#if defined(_MSC_VER)
    std::atomic_thread_fence(std::memory_order_acquire);
#else
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
#endif
}

void FenceRelease()
{
#if defined(_MSC_VER)
    std::atomic_thread_fence(std::memory_order_release);
#else
    __atomic_thread_fence(__ATOMIC_RELEASE);
#endif
}

// Q16 encodings of the imitation detectors' rule thresholds, shared by
// the hand-initialised hidden biases (kImitation.b1) and the boundary
// snap in ExtractFeatures. 0.10 is not dyadic, so the mem detector's
// bias is the smallest Q16 value above it (6554 = 0.100006); the load
// detector's 1.0 is exact.
constexpr i32 kMemFreeThresholdQ16 = 6554;
constexpr i32 kLoadPerCpuThresholdQ16 = 65536;

// The snap below reproduces the autonomic rule's predicates, which are
// pinned to these values (autonomic.h kMemPressurePctFree, Q11 loadavg).
static_assert(kMemPressurePctFree == 10, "kMemFreeThresholdQ16 encodes a 10% free floor");

} // namespace

void NetForward(const NetParams& p, const i32 feat[kNetIn], i32 logits[kNetOut])
{
    // Layer 1: hidden = ReLU( ((feat · W1) >> kQWeight) + b1 ).
    // Products are Q16·Q12 = Q28; the >>kQWeight brings them back to Q16,
    // matching the bias scale. i64 accumulator guards the Q28 width.
    i32 hidden[kNetHidden];
    for (int j = 0; j < kNetHidden; ++j)
    {
        i64 acc = 0;
        for (int i = 0; i < kNetIn; ++i)
        {
            acc += static_cast<i64>(feat[i]) * static_cast<i64>(p.w1[i][j]);
        }
        const i32 pre = static_cast<i32>(acc >> kQWeight) + p.b1[j];
        hidden[j] = pre > 0 ? pre : 0; // ReLU
    }

    // Layer 2: logits = ((hidden · W2) >> kQWeight) + b2. No activation —
    // the gate threshold lives in the caller.
    for (int k = 0; k < kNetOut; ++k)
    {
        i64 acc = 0;
        for (int j = 0; j < kNetHidden; ++j)
        {
            acc += static_cast<i64>(hidden[j]) * static_cast<i64>(p.w2[j][k]);
        }
        logits[k] = static_cast<i32>(acc >> kQWeight) + p.b2[k];
    }
}

void ExtractFeatures(const AutoInputs& in, i32 feat[kNetIn])
{
    constexpr i64 kQ16One = i64{1} << kQFeature; // 65536 == 1.0 (Q16)
    constexpr i64 kFeatCap = 16 * kQ16One;       // 16.0 — bound a runaway loadavg
    constexpr int kQLoadavg = 11;                // loadavg_1min_q11 is Q11

    // f0 — free fraction (Q16). Degenerate total -> "full free" (the
    // rule treats total==0 as "no mem pressure"; mirror that here).
    if (in.total_frames != 0)
    {
        feat[0] = static_cast<i32>((static_cast<i64>(in.free_frames) << kQFeature) / static_cast<i64>(in.total_frames));
        // Bit-exact rule agreement. The mem detector fires iff
        // feat[0] < kMemFreeThresholdQ16; a true fraction in the sub-LSB
        // band [0.10, 0.100006) floors to 6553 and would fire while the
        // rule (autonomic.cpp, same integer expression as here) does
        // not. Snap that band up onto the threshold (a <= 1 LSB move).
        // The opposite band cannot occur: rule-true means
        // free/total < 0.10 < 6553.6/65536, which floors to <= 6553.
        const bool rule_mem_pressure = (in.free_frames * 100u) / in.total_frames < kMemPressurePctFree;
        if (!rule_mem_pressure && feat[0] < kMemFreeThresholdQ16)
        {
            feat[0] = kMemFreeThresholdQ16;
        }
    }
    else
    {
        feat[0] = static_cast<i32>(kQ16One);
    }

    // f1 — thermal throttle as 0 / 1.0 (Q16).
    feat[1] = in.thermal_throttle ? static_cast<i32>(kQ16One) : 0;

    // f2 — load per online CPU (Q16), capped. loadavg is Q11; the left
    // shift lifts Q11 -> Q16 before dividing by the CPU count.
    if (in.cpu_online != 0)
    {
        i64 per_cpu =
            (static_cast<i64>(in.loadavg_1min_q11) << (kQFeature - kQLoadavg)) / static_cast<i64>(in.cpu_online);
        if (per_cpu > kFeatCap)
        {
            per_cpu = kFeatCap;
        }
        // Bit-exact rule agreement. The cpu detector fires iff
        // feat[2] > kLoadPerCpuThresholdQ16; the rule fires iff
        // loadavg > cpu_online * 1.0 (Q11). The truncating division
        // floors a true ratio in (1.0, 1.0 + 1 LSB) to exactly 1.0, so
        // the rule fires and the net does not; snap it 1 LSB above.
        // Rule-false means ratio <= 1.0, which never floors above it.
        const bool rule_cpu_saturated = in.loadavg_1min_q11 > in.cpu_online * (static_cast<u32>(1) << kQLoadavg);
        if (rule_cpu_saturated && per_cpu <= kLoadPerCpuThresholdQ16)
        {
            per_cpu = kLoadPerCpuThresholdQ16 + 1;
        }
        feat[2] = static_cast<i32>(per_cpu);
    }
    else
    {
        feat[2] = 0;
    }
}

namespace
{

// Fire an action when its logit is strictly positive (Q16). The
// imitation outputs are 0 when the predicate is false and clearly
// positive when true, so a zero threshold reproduces the rule edge;
// online learning shifts a logit to suppress / reinforce a gate.
constexpr i32 kGateThreshold = 0;

// Circuit-breaker thresholds (kBreakerTrip / kBreakerCooldownTicks) are
// header constants so the host test pins the same values the kernel uses.

// Which AutoAction (and attribution rule) each output index drives.
struct NetActionMap
{
    AutoAction action;
    AutoRule rule;
};
constexpr NetActionMap kNetActionMap[kNetOut] = {
    {AutoAction::MemReclaim, AutoRule::MemPressure},
    {AutoAction::FootprintTrim, AutoRule::ThermalPower},
    {AutoAction::ForceHealthScan, AutoRule::CpuSaturation},
};

// Imitation-by-construction weights: the hidden layer is three fixed
// detectors; the output layer routes them to the discretionary actions,
// reproducing the rule level-predicates.
//   h0 = ReLU(0.10 - free_fraction)  -> MemReclaim
//   h1 = ReLU(thermal - 0.5)         -> FootprintTrim, ForceHealthScan
//   h2 = ReLU(load_per_cpu - 1.0)    -> ForceHealthScan
// Slice 3 makes the output layer (w2/b2) adapt online; the hidden
// detectors stay fixed. This literal is also the decay PRIOR the online
// update regularizes back toward (the safe floor the learner can't escape).
// Thresholds: b1[0]=6554 is 0.100006, not 0.10 (0.10 is not dyadic), and
// the Q16 floor of load-per-cpu can land exactly on 1.0 for a ratio just
// above it. ExtractFeatures snaps both sub-LSB bands onto the side the
// rule decides, so the imitation net agrees with the rule bit-exactly.
constexpr i16 kBig = 32767; // ~8.0 (Q12) — any positive detector -> decisive logit
constexpr NetParams kImitation = {
    // w1[in][hidden] (Q12)
    {
        {-4096, 0, 0}, // free-fraction -> h0 (mem), weight -1.0
        {0, 4096, 0},  // thermal       -> h1 (thermal), +1.0
        {0, 0, 4096},  // load-per-cpu  -> h2 (cpu), +1.0
    },
    // b1[hidden] (Q16): +0.10 (as 0.100006), -0.5, -1.0
    {kMemFreeThresholdQ16, -32768, -kLoadPerCpuThresholdQ16},
    // w2[hidden][out] (Q12)
    {
        {kBig, 0, 0},    // h0 -> MemReclaim
        {0, kBig, kBig}, // h1 -> FootprintTrim AND ForceHealthScan
        {0, 0, kBig},    // h2 -> ForceHealthScan
    },
    // b2[out] (Q16)
    {0, 0, 0},
};

// The live, learned parameters. Boot-initialised to the imitation prior;
// only the output layer (w2/b2) is mutated online (kselfthink's reward and
// the shell's reset) while env-monitor reads it, so w2/b2 elements go
// through LoadRelaxed/StoreRelaxed. w1/b1 are never written after constinit
// and are read plainly. No lock (see the header's threading note).
constinit NetParams g_net = kImitation;

// Retained decision contexts: the hidden activations of each Live
// decision, keyed by the tick its delayed feedback reward will arrive
// under. A small ring suffices: rewards land ~kFeedbackDelayTicks (10)
// after the decision and decisions are ~200 ticks (one poll) apart.
//
// Each slot is a single-writer seqlock (triage S17). `seq` is 0 for a slot
// never written, odd while env-monitor rewrites it, and even once `tick`
// and `hidden` are complete. The old code set `used = true` before filling
// `hidden`, and a recycled slot already had `used` set, so a reward could
// pair the new tick with the previous decision's activations. A reader
// copies the slot and keeps the copy only if `seq` was even and unchanged
// across the copy; a slot recycled under it has aged out, exactly like a
// slot that is no longer in the ring.
struct LearnCtx
{
    u64 seq;
    u64 tick;
    i32 hidden[kNetHidden];
};
constinit LearnCtx g_ctx[kLearnCtxRing] = {};
constinit u32 g_ctx_head = 0;

// Per-output circuit-breaker state: a run of consecutive Worsened
// outcomes and the tick until which the breaker stays open.
constinit u64 g_consec_worsened[kNetOut] = {};
constinit u64 g_breaker_until[kNetOut] = {};

void Push(AutoActionSet& s, AutoRule r, AutoAction a)
{
    if (s.count < kAutoActionSetCap)
    {
        s.rules[s.count] = r;
        s.actions[s.count] = a;
        ++s.count;
    }
}

bool Contains(const AutoActionSet& s, AutoAction a)
{
    for (u32 i = 0; i < s.count; ++i)
    {
        if (s.actions[i] == a)
        {
            return true;
        }
    }
    return false;
}

void RemoveAction(AutoActionSet& s, AutoAction a)
{
    u32 w = 0;
    for (u32 i = 0; i < s.count; ++i)
    {
        if (s.actions[i] != a)
        {
            s.actions[w] = s.actions[i];
            s.rules[w] = s.rules[i];
            ++w;
        }
    }
    s.count = w;
}

// Output index this action maps to, or -1 if it is not a learned output
// (e.g. SecurityEscalate / the Sched* bias triplet stay rule-driven).
int OutputIndexFor(AutoAction a)
{
    for (int k = 0; k < kNetOut; ++k)
    {
        if (kNetActionMap[k].action == a)
        {
            return k;
        }
    }
    return -1;
}

// Forward pass through the learned net, capturing the hidden activations
// (the fixed imitation feature map — identical in g_net and kImitation)
// for credit assignment, and gating each output into a proposal set.
AutoActionSet ForwardGate(const AutoInputs& in, i32 hidden_out[kNetHidden])
{
    i32 feat[kNetIn];
    ExtractFeatures(in, feat);

    // Layer 1 (fixed detectors) — same math as NetForward, but we retain
    // the hidden vector for the learning update.
    for (int j = 0; j < kNetHidden; ++j)
    {
        i64 acc = 0;
        for (int i = 0; i < kNetIn; ++i)
        {
            acc += static_cast<i64>(feat[i]) * static_cast<i64>(g_net.w1[i][j]);
        }
        const i32 pre = static_cast<i32>(acc >> kQWeight) + g_net.b1[j];
        hidden_out[j] = pre > 0 ? pre : 0; // ReLU
    }

    // Layer 2 (learned) -> logits -> per-action gate.
    AutoActionSet s = {};
    for (int k = 0; k < kNetOut; ++k)
    {
        i64 acc = 0;
        for (int j = 0; j < kNetHidden; ++j)
        {
            acc += static_cast<i64>(hidden_out[j]) * static_cast<i64>(LoadRelaxed(g_net.w2[j][k]));
        }
        const i32 logit = static_cast<i32>(acc >> kQWeight) + LoadRelaxed(g_net.b2[k]);
        if (logit > kGateThreshold)
        {
            Push(s, kNetActionMap[k].rule, kNetActionMap[k].action);
        }
    }
    return s;
}

i16 ClampW2(i32 v)
{
    if (v > kW2Clamp)
    {
        return kW2Clamp;
    }
    if (v < -kW2Clamp)
    {
        return static_cast<i16>(-kW2Clamp);
    }
    return static_cast<i16>(v);
}

i32 ClampB2(i32 v)
{
    if (v > kB2Clamp)
    {
        return kB2Clamp;
    }
    if (v < -kB2Clamp)
    {
        return -kB2Clamp;
    }
    return v;
}

} // namespace

AutoActionSet NeuralPolicyDecide(const AutoInputs& in)
{
    // Pure proposal (shadow mode + the boot self-test): forward the
    // learned net, gate, discard the hidden vector (no learning here).
    i32 hidden[kNetHidden];
    return ForwardGate(in, hidden);
}

AutoActionSet NeuralPolicyDecideLive(const AutoInputs& in, u64 tick)
{
    i32 hidden[kNetHidden];
    const AutoActionSet s = ForwardGate(in, hidden);

    // Retain this decision's hidden activations so the delayed reward can
    // credit-assign the update to exactly the synapses that produced it.
    // Publish order (S17): mark the slot odd, fill tick + hidden, then
    // release the even sequence; NeuralPolicyReward validates against it.
    // env-monitor is the only writer of the ring, so the plain load-store
    // of g_ctx_head and of the sequence needs no RMW.
    const u32 head = LoadRelaxed(g_ctx_head);
    StoreRelaxed(g_ctx_head, head + 1);
    LearnCtx& c = g_ctx[head % kLearnCtxRing];
    const u64 odd = LoadRelaxed(c.seq) | 1u;
    StoreRelaxed(c.seq, odd); // rewrite in progress
    FenceRelease();           // the odd mark is ordered before every field store
    StoreRelaxed(c.tick, tick);
    for (int j = 0; j < kNetHidden; ++j)
    {
        StoreRelaxed(c.hidden[j], hidden[j]);
    }
    StoreRelease(c.seq, odd + 1u); // even and non-zero: complete
    return s;
}

void NeuralPolicyReward(u64 decision_tick, AutoAction action, int reward)
{
    const int k = OutputIndexFor(action);
    if (k < 0)
    {
        return; // not a learned output — nothing to credit
    }

    // Circuit breaker tracks the raw outcome run, independent of whether
    // a hidden context still survives in the ring.
    if (reward < 0)
    {
        const u64 run = LoadRelaxed(g_consec_worsened[k]) + 1;
        StoreRelaxed(g_consec_worsened[k], run);
        if (run >= kBreakerTrip)
        {
            StoreRelaxed(g_breaker_until[k], decision_tick + kBreakerCooldownTicks);
        }
    }
    else
    {
        StoreRelaxed(g_consec_worsened[k], u64{0});
    }

    // Find the decision context for this tick and copy it out under the
    // slot's sequence (S17). If it aged out of the ring, or was recycled
    // while we copied it, we can't credit-assign; the breaker still
    // updated above.
    i32 hidden[kNetHidden] = {};
    bool found = false;
    for (u32 i = 0; i < kLearnCtxRing && !found; ++i)
    {
        const LearnCtx& c = g_ctx[i];
        const u64 seq_before = LoadAcquire(c.seq);
        if (seq_before == 0 || (seq_before & 1u) != 0)
        {
            continue; // never written, or being rewritten (its old decision is gone)
        }
        if (LoadRelaxed(c.tick) != decision_tick)
        {
            continue;
        }
        for (int j = 0; j < kNetHidden; ++j)
        {
            hidden[j] = LoadRelaxed(c.hidden[j]);
        }
        FenceAcquire(); // the copies complete before the sequence re-check
        found = LoadRelaxed(c.seq) == seq_before;
    }
    if (!found)
    {
        return;
    }

    // Three-factor reward-modulated Hebbian on output column k:
    //   dW2_jk = (reward * h_j) >> kLearnShiftW
    // followed by a decay pull toward the imitation prior — the regularizer
    // that keeps the learned policy from drifting unboundedly off the floor.
    // kselfthink is the only online writer of w2/b2, so a load-modify-store
    // needs no RMW atomics. A concurrent shell reset can be overwritten by
    // one in-flight update, which the decay toward the prior absorbs.
    for (int j = 0; j < kNetHidden; ++j)
    {
        const i32 hebb = static_cast<i32>((static_cast<i64>(reward) * hidden[j]) >> kLearnShiftW);
        i32 w = ClampW2(LoadRelaxed(g_net.w2[j][k]) + hebb);
        w += (static_cast<i32>(kImitation.w2[j][k]) - w) >> kDecayShift;
        StoreRelaxed(g_net.w2[j][k], ClampW2(w));
    }
    i32 b = ClampB2(LoadRelaxed(g_net.b2[k]) + reward * kLearnStepB);
    b += (kImitation.b2[k] - b) >> kDecayShift;
    StoreRelaxed(g_net.b2[k], ClampB2(b));
}

void NeuralPolicyExplore(AutoActionSet& set, u32 epsilon_q16, u32 rand_q16)
{
    if (rand_q16 >= epsilon_q16)
    {
        return; // draw missed — stay on-policy
    }
    // Toggle exactly one learned action's membership. The high bits of the
    // same draw pick which, so the choice is reproducible in host tests.
    const int k = static_cast<int>((rand_q16 >> 4) % static_cast<u32>(kNetOut));
    const AutoAction a = kNetActionMap[k].action;
    if (Contains(set, a))
    {
        RemoveAction(set, a);
    }
    else
    {
        Push(set, kNetActionMap[k].rule, a);
    }
}

bool NeuralPolicyActionBreakerTripped(AutoAction action, u64 now)
{
    const int k = OutputIndexFor(action);
    if (k < 0)
    {
        return false;
    }
    return now < LoadRelaxed(g_breaker_until[k]);
}

void NeuralPolicyResetWeights()
{
    // Only w2/b2 ever leave the prior; w1/b1 are constant. Element-wise
    // atomic stores replace the old whole-struct copy that raced
    // env-monitor's reads (S17).
    for (int j = 0; j < kNetHidden; ++j)
    {
        for (int k = 0; k < kNetOut; ++k)
        {
            StoreRelaxed(g_net.w2[j][k], kImitation.w2[j][k]);
        }
    }
    for (int k = 0; k < kNetOut; ++k)
    {
        StoreRelaxed(g_net.b2[k], kImitation.b2[k]);
    }
    for (u32 i = 0; i < kLearnCtxRing; ++i)
    {
        StoreRelease(g_ctx[i].seq, u64{0});
    }
    StoreRelaxed(g_ctx_head, u32{0});
    for (int k = 0; k < kNetOut; ++k)
    {
        StoreRelaxed(g_consec_worsened[k], u64{0});
        StoreRelaxed(g_breaker_until[k], u64{0});
    }
}

NetParams NeuralPolicyWeightsSnapshot()
{
    // Element-wise: a reward landing mid-copy can mix one old and one new
    // element, which the shell view and the host assertions tolerate.
    NetParams out = kImitation; // w1/b1 are never written online
    for (int j = 0; j < kNetHidden; ++j)
    {
        for (int k = 0; k < kNetOut; ++k)
        {
            out.w2[j][k] = LoadRelaxed(g_net.w2[j][k]);
        }
    }
    for (int k = 0; k < kNetOut; ++k)
    {
        out.b2[k] = LoadRelaxed(g_net.b2[k]);
    }
    return out;
}

u32 NeuralPolicyProposalScan(PolicyProposal* out, u32 cap, bool aggressive)
{
    if (out == nullptr)
    {
        return 0;
    }
    // A proposal is a per-synapse signal: a (detector j -> output k) weight
    // the imitation prior made positive (action fires when detector j is
    // active) that online reward moved against. Shielded reports only the
    // durable flips (driven to/below zero — the action no longer fires
    // there). The firehose (aggressive) also reports any downward drift —
    // an experiment in progress the operator may want to watch live.
    u32 n = 0;
    for (int k = 0; k < kNetOut && n < cap; ++k)
    {
        for (int j = 0; j < kNetHidden && n < cap; ++j)
        {
            const i32 prior = kImitation.w2[j][k];
            const i32 learned = LoadRelaxed(g_net.w2[j][k]);
            const i32 limit = aggressive ? prior : 1; // strict: learned <= 0
            if (prior > 0 && learned < limit)
            {
                out[n].action = kNetActionMap[k].action;
                out[n].detector = j;
                out[n].learned = learned;
                out[n].prior = prior;
                ++n;
            }
        }
    }
    return n;
}

} // namespace duetos::env
