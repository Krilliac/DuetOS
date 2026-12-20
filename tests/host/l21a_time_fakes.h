// Shared deterministic fakes for the L21a timekeeping host tests
// (test_timekeeper_late_tsc_l21a.cpp, test_timekeeper_boottime_l21a.cpp).
// Include ONCE per translation unit, before the kernel .cpp files under test.
//
// A box with no HPET and no PM timer: HpetPeriodFemtoseconds() == 0, so the
// only possible clocksource is the TSC. The TSC and the CMOS RTC are fully
// scripted (no host clock), so every check is exact. CPUID is never executed:
// the tests call TimekeeperAdoptLateTscRate, not TimekeeperInit.
#pragma once

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/rtc.h"
#include "arch/x86_64/timer.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "log/klog.h"
#include "sync/seqlock.h"
#include "sync/spinlock.h"
#include "time/clock_watchdog.h"
#include "time/clocksource.h"
#include "time/cyclic.h"
#include "time/tick.h"
#include "time/timekeeper.h"
#include "time/tsc_calibrate.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace l21a
{
inline duetos::u64 g_fake_tsc = 0;            // scripted TSC value
inline duetos::arch::RtcTime g_fake_rtc = {}; // scripted CMOS RTC
inline duetos::arch::CpuInfo g_fake_cpu_info{};

inline void SetRtc(duetos::u8 hour, duetos::u8 minute, duetos::u8 second)
{
    g_fake_rtc.year = 2026;
    g_fake_rtc.month = 12;
    g_fake_rtc.day = 19;
    g_fake_rtc.hour = hour;
    g_fake_rtc.minute = minute;
    g_fake_rtc.second = second;
}
} // namespace l21a

namespace duetos::arch
{
u64 HpetReadCounter()
{
    return 0;
}
u32 HpetPeriodFemtoseconds()
{
    return 0; // no HPET
}
void HpetDisable() {}
const CpuInfo& CpuInfoGet()
{
    return l21a::g_fake_cpu_info;
}
bool CpuHasInvariantTsc()
{
    return true;
}
u64 TimerTscFrequencyHz()
{
    return 0;
}
void RtcRead(RtcTime* out)
{
    *out = l21a::g_fake_rtc;
}
void SerialWrite(const char*) {}
u64 L21aFakeTscRead()
{
    return l21a::g_fake_tsc;
}
} // namespace duetos::arch

namespace duetos::acpi
{
u32 PmTimerPort()
{
    return 0;
}
bool PmTimerIs32Bit()
{
    return false;
}
} // namespace duetos::acpi

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "PANIC %s: %s\n", sub, msg);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64)
{
    std::fprintf(stderr, "PANIC %s: %s\n", sub, msg);
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::sync
{
// Single-threaded test: the registry lock only has to exist.
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
IrqFlags SeqLockBeginWrite(SeqLock& lock)
{
    lock.sequence = lock.sequence + 1;
    return IrqFlags{0};
}
void SeqLockEndWrite(SeqLock& lock, IrqFlags)
{
    lock.sequence = lock.sequence + 1;
}
u32 SeqLockBeginRead(const SeqLock& lock)
{
    return lock.sequence;
}
bool SeqLockEndRead(const SeqLock& lock, u32 snapshot)
{
    return lock.sequence == snapshot;
}
} // namespace duetos::sync

namespace duetos::time
{
u64 TickCount()
{
    return 0;
}
CyclicId CyclicRegister(CyclicLevel, u64, CyclicFn, void*, const char*)
{
    return 1;
}
} // namespace duetos::time
