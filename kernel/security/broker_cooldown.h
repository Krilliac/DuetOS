#pragma once

#include "util/types.h"

/*
 * DuetOS - per-pid elevation-prompt cooldown table (opus-sec-authz:6).
 *
 * A guest process that cancels or fails a broker prompt must not be able to
 * re-raise the modal immediately and without limit. Rate-limited requests
 * (BrokerRequest::rate_limit) consult / arm this table. 8 slots; a slot is
 * (pid, until_ns) with until_ns == 0 free. When full the slot closest to
 * expiry is evicted.
 *
 * Pure state machine: the caller supplies `now_ns` and serialises access
 * (broker.cpp holds g_cooldown_lock). No allocation, no logging. A fixed
 * cooldown still lets one pid prompt once per cooldown indefinitely; the
 * residual rate is documented in wiki/security/RBAC-and-Elevation.md.
 */

namespace duetos::security
{

inline constexpr u32 kPromptCooldownSlots = 8;
inline constexpr u64 kBrokerPromptCooldownNs = 10ull * 1000ull * 1000ull * 1000ull; // 10 s

struct PromptCooldownTable
{
    struct Row
    {
        u64 pid;
        u64 until_ns;
    };
    Row rows[kPromptCooldownSlots];

    /// True while `pid` is cooling down at `now_ns`. Expired rows are freed.
    bool CoolingDown(u64 pid, u64 now_ns)
    {
        for (Row& r : rows)
        {
            if (r.until_ns == 0 || r.pid != pid)
                continue;
            if (now_ns < r.until_ns)
                return true;
            r = Row{};
        }
        return false;
    }

    /// Start (or extend) a cooldown for `pid` ending `cooldown_ns` after now.
    void Arm(u64 pid, u64 now_ns, u64 cooldown_ns)
    {
        Row* slot = nullptr;
        for (Row& r : rows)
        {
            if (r.until_ns != 0 && r.pid == pid)
            {
                slot = &r;
                break;
            }
        }
        if (slot == nullptr)
        {
            for (Row& r : rows)
            {
                if (r.until_ns == 0 || r.until_ns <= now_ns)
                {
                    slot = &r;
                    break;
                }
            }
        }
        if (slot == nullptr)
        {
            slot = &rows[0];
            for (Row& r : rows)
            {
                if (r.until_ns < slot->until_ns)
                    slot = &r;
            }
        }
        slot->pid = pid;
        slot->until_ns = now_ns + cooldown_ns;
    }
};

} // namespace duetos::security
