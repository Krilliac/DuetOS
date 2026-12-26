#pragma once

#include "util/types.h"

/*
 * DuetOS -- bounded wait for TPM2_Shutdown(CLEAR) at power-off.
 *
 * The transport can block for seconds on a chip that stopped answering, and
 * another task may hold the TPM lock. So the command runs on its own thread
 * and the shutdown hook only watches it, for at most kTpmShutdownLimitMs. The
 * power-off never depends on the TPM: a chip that misses the command counts
 * one more unclean shutdown, which is what happened on every power-off before.
 *
 * Pure (no kernel state), so the time limit is host-tested with a fake chip
 * that never answers. Context: the shutdown caller, process context.
 */

namespace duetos::drivers::tpm
{

inline constexpr u32 kTpmShutdownLimitMs = 1000;
inline constexpr u32 kTpmShutdownPollMs = 10;

enum class TpmShutdownOutcome : u8
{
    Pending = 0,  // no answer yet; never returned by TpmShutdownRun
    Acknowledged, // TPM_RC_SUCCESS
    Failed,       // transport error or a TPM error code
    TimedOut,     // no answer within the limit
    NotStarted,   // no thread for the command
};

struct TpmShutdownOps
{
    void* ctx;
    bool (*start)(void* ctx);              // send the command without waiting for it
    TpmShutdownOutcome (*poll)(void* ctx); // Pending until the answer is in
    void (*sleep_ms)(void* ctx, u32 ms);
};

/// Counts sleeps instead of reading a clock, so a stopped clock cannot turn
/// the limit into an endless wait.
inline constexpr TpmShutdownOutcome TpmShutdownRun(const TpmShutdownOps& ops)
{
    if (!ops.start(ops.ctx))
        return TpmShutdownOutcome::NotStarted;
    for (u32 waited = 0; waited < kTpmShutdownLimitMs; waited += kTpmShutdownPollMs)
    {
        const TpmShutdownOutcome now = ops.poll(ops.ctx);
        if (now != TpmShutdownOutcome::Pending)
            return now;
        ops.sleep_ms(ops.ctx, kTpmShutdownPollMs);
    }
    const TpmShutdownOutcome last = ops.poll(ops.ctx);
    return last == TpmShutdownOutcome::Pending ? TpmShutdownOutcome::TimedOut : last;
}

} // namespace duetos::drivers::tpm
