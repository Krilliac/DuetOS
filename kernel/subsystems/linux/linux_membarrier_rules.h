#pragma once

/*
 * DuetOS -- Linux ABI: membarrier(2) command rules.
 *
 * Pure decision for syscall_mm.cpp DoMembarrier, mirroring Linux
 * kernel/sched/membarrier.c sys_membarrier: `cmd` is a C int and `flags` an
 * unsigned int (upper register halves ignored); flags are checked before the
 * command (only PRIVATE_EXPEDITED_RSEQ may carry MEMBARRIER_CMD_FLAG_CPU).
 * Supported: QUERY, GLOBAL, PRIVATE_EXPEDITED, REGISTER_PRIVATE_EXPEDITED.
 * Every other command is -EINVAL, matching the QUERY mask.
 *
 * Host-tested by tests/host/test_linux_membarrier_rules.cpp.
 * Thread affinity: none; pure value transform.
 */

#include "subsystems/linux/syscall_internal.h"
#include "util/types.h"

namespace duetos::subsystems::linux::internal
{

inline constexpr i32 kMembarrierCmdQuery = 0;
inline constexpr i32 kMembarrierCmdGlobal = 1 << 0;
inline constexpr i32 kMembarrierCmdPrivateExpedited = 1 << 3;
inline constexpr i32 kMembarrierCmdRegisterPrivateExpedited = 1 << 4;
inline constexpr i32 kMembarrierCmdPrivateExpeditedRseq = 1 << 7;
inline constexpr u32 kMembarrierCmdFlagCpu = 1u << 0;
inline constexpr i64 kMembarrierSupportedMask =
    kMembarrierCmdGlobal | kMembarrierCmdPrivateExpedited | kMembarrierCmdRegisterPrivateExpedited;

enum class LinuxMembarrierAction : u8
{
    Return,      // return `rc` with no side effect
    Register,    // mark the process registered for PRIVATE_EXPEDITED, return 0
    GracePeriod, // wait until every CPU has passed a full barrier, return 0
};

struct LinuxMembarrierDecision
{
    LinuxMembarrierAction action;
    i64 rc;
};

constexpr LinuxMembarrierDecision LinuxMembarrierDecide(u64 raw_cmd, u64 raw_flags, bool private_registered)
{
    const i32 cmd = static_cast<i32>(static_cast<u32>(raw_cmd));
    const u32 flags = static_cast<u32>(raw_flags);
    const bool flags_ok =
        cmd == kMembarrierCmdPrivateExpeditedRseq ? (flags == 0 || flags == kMembarrierCmdFlagCpu) : flags == 0;
    if (!flags_ok)
        return LinuxMembarrierDecision{LinuxMembarrierAction::Return, kEINVAL};
    switch (cmd)
    {
    case kMembarrierCmdQuery:
        return LinuxMembarrierDecision{LinuxMembarrierAction::Return, kMembarrierSupportedMask};
    case kMembarrierCmdGlobal:
        return LinuxMembarrierDecision{LinuxMembarrierAction::GracePeriod, 0};
    case kMembarrierCmdPrivateExpedited:
        if (!private_registered)
            return LinuxMembarrierDecision{LinuxMembarrierAction::Return, kEPERM};
        return LinuxMembarrierDecision{LinuxMembarrierAction::GracePeriod, 0};
    case kMembarrierCmdRegisterPrivateExpedited:
        return LinuxMembarrierDecision{LinuxMembarrierAction::Register, 0};
    default:
        return LinuxMembarrierDecision{LinuxMembarrierAction::Return, kEINVAL};
    }
}

static_assert(kMembarrierSupportedMask == 25);
static_assert(LinuxMembarrierDecide(8, 0, false).rc == kEPERM);

} // namespace duetos::subsystems::linux::internal
