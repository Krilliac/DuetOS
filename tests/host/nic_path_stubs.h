// Kernel services for the hosted NIC data-path tests (test_nic_*_path.cpp).
// Include from exactly one translation unit per test: it defines functions.
#pragma once

#include "log/klog.h"
#include "mm/dma.h"
#include "net/stack.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstdlib>
#include <vector>

namespace nic_path
{
struct Delivery
{
    std::vector<duetos::u8> bytes;
};
inline std::vector<Delivery> g_delivered;
inline duetos::u32 g_sleeps = 0;
inline duetos::u32 g_yields = 0;
// Runs inside every SchedSleepTicks / WaitQueueBlockTimeout call.
inline void (*g_on_sleep)() = nullptr;

inline void ResetServices()
{
    g_delivered.clear();
    g_sleeps = 0;
    g_yields = 0;
    g_on_sleep = nullptr;
}
} // namespace nic_path

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::sched
{
void SchedSleepTicks(u64)
{
    ++nic_path::g_sleeps;
    if (nic_path::g_on_sleep != nullptr)
        nic_path::g_on_sleep();
}
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    return {true, 1};
}
void SchedYield()
{
    ++nic_path::g_yields;
}
} // namespace duetos::sched

namespace duetos::mm
{
void DmaSyncForDevice(const DmaBuffer&, u64, u64) {}
void DmaSyncForCpu(const DmaBuffer&, u64, u64) {}
} // namespace duetos::mm

namespace duetos::net
{
void NetStackInjectRx(NetInterfaceBinding, const void* frame, u64 len)
{
    const auto* const bytes = static_cast<const u8*>(frame);
    nic_path::g_delivered.push_back({std::vector<u8>(bytes, bytes + len)});
}
} // namespace duetos::net

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64)
{
    std::fprintf(stderr, "PanicWithValue(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core
