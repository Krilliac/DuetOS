// Hosted test (L21a, arch-x86-platform:s0ix-wake-attribution part 1): the CMOS
// RTC alarm driver in kernel/arch/x86_64/rtc.cpp (RtcAlarmArmAfterSeconds,
// RtcAlarmDisarm, RtcAlarmTakeFired) and the RtcEncodeField / RtcEncodeHour
// helpers RtcWrite now shares with it.
//
// Compiles the real rtc.cpp against a fake CMOS (the shim arch/x86_64/cpu.h
// routes Outb / Inb here; Status-C reads clear the alarm flag like the chip).

#include "host_test_helper.h"

#include "arch/x86_64/cpu.h" // the shim (tests/host/w3u_a5_cmos_shim)
#include "arch/x86_64/rtc.h"
#include "log/klog.h"
#include "sync/spinlock.h"

#include <cstring>

using namespace duetos;

namespace
{

constexpr u16 kIndexPort = 0x70;
constexpr u16 kDataPort = 0x71;
constexpr u8 kRegSecondsAlarm = 0x01;
constexpr u8 kRegMinutesAlarm = 0x03;
constexpr u8 kRegHoursAlarm = 0x05;
constexpr u8 kRegStatusB = 0x0B;
constexpr u8 kRegStatusC = 0x0C;
constexpr u8 kAie = 0x20;
constexpr u8 kAf = 0x20;

u8 g_index = 0;
u8 g_cmos[128];

// Binary mode when `binary`, 24-hour when `hour24`; UIP clear.
void ResetCmos(bool binary, bool hour24)
{
    std::memset(g_cmos, 0, sizeof(g_cmos));
    g_cmos[0x0A] = 0x26;
    g_cmos[kRegStatusB] = static_cast<u8>((binary ? 0x04 : 0x00) | (hour24 ? 0x02 : 0x00));
    g_index = 0;
}

void SetClock(u8 h, u8 m, u8 s)
{
    // Registers hold what the current mode encodes.
    const u8 sb = g_cmos[kRegStatusB];
    g_cmos[0x00] = arch::RtcEncodeField(s, sb);
    g_cmos[0x02] = arch::RtcEncodeField(m, sb);
    g_cmos[0x04] = arch::RtcEncodeHour(h, sb);
    g_cmos[0x07] = arch::RtcEncodeField(19, sb);
    g_cmos[0x08] = arch::RtcEncodeField(12, sb);
    g_cmos[0x09] = arch::RtcEncodeField(26, sb);
}

} // namespace

namespace duetos::arch
{
void Outb(u16 port, u8 value)
{
    if (port == kIndexPort)
        g_index = static_cast<u8>(value & 0x7F);
    else if (port == kDataPort)
        g_cmos[g_index] = value;
}
u8 Inb(u16 port)
{
    if (port != kDataPort)
        return 0xFF;
    const u8 v = g_cmos[g_index];
    if (g_index == kRegStatusC)
        g_cmos[kRegStatusC] = 0; // reading Status-C clears the flags
    return v;
}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace
{

void TestEncoders()
{
    // Status-B: bit 2 binary, bit 1 24-hour.
    EXPECT_EQ(arch::RtcEncodeField(59, 0x06), 59u);   // binary
    EXPECT_EQ(arch::RtcEncodeField(59, 0x02), 0x59u); // BCD
    EXPECT_EQ(arch::RtcEncodeField(7, 0x00), 0x07u);
    EXPECT_EQ(arch::RtcEncodeHour(13, 0x06), 13u);   // 24-hour binary
    EXPECT_EQ(arch::RtcEncodeHour(13, 0x02), 0x13u); // 24-hour BCD
    // 12-hour binary: 0 -> 12 AM, 12 -> 12 PM, 13 -> 1 PM, 23 -> 11 PM, 5 -> 5 AM.
    EXPECT_EQ(arch::RtcEncodeHour(0, 0x04), 12u);
    EXPECT_EQ(arch::RtcEncodeHour(12, 0x04), static_cast<u8>(12 | 0x80));
    EXPECT_EQ(arch::RtcEncodeHour(13, 0x04), static_cast<u8>(1 | 0x80));
    EXPECT_EQ(arch::RtcEncodeHour(23, 0x04), static_cast<u8>(11 | 0x80));
    EXPECT_EQ(arch::RtcEncodeHour(5, 0x04), 5u);
    // 12-hour BCD: the PM bit is set after the BCD conversion.
    EXPECT_EQ(arch::RtcEncodeHour(0, 0x00), 0x12u);
    EXPECT_EQ(arch::RtcEncodeHour(12, 0x00), static_cast<u8>(0x12 | 0x80));
    EXPECT_EQ(arch::RtcEncodeHour(21, 0x00), static_cast<u8>(0x09 | 0x80));
}

void TestArmProgramsAlarm()
{
    ResetCmos(/*binary=*/true, /*hour24=*/true);
    SetClock(23, 59, 50);
    g_cmos[kRegStatusC] = kAf; // a stale alarm flag from an earlier cycle
    EXPECT_TRUE(arch::RtcAlarmArmAfterSeconds(20));
    EXPECT_EQ(g_cmos[kRegHoursAlarm], 0u); // 23:59:50 + 20 s = 00:00:10 (next day)
    EXPECT_EQ(g_cmos[kRegMinutesAlarm], 0u);
    EXPECT_EQ(g_cmos[kRegSecondsAlarm], 10u);
    EXPECT_TRUE((g_cmos[kRegStatusB] & kAie) != 0);
    EXPECT_EQ(g_cmos[kRegStatusB] & ~kAie, 0x06); // everything else untouched
    EXPECT_FALSE(arch::RtcAlarmTakeFired());      // the stale AF was dropped by the arm

    // BCD, 12-hour: 11:10:10 + 3661 s = 12:11:11 PM (fields >= 10 so BCD != binary).
    ResetCmos(/*binary=*/false, /*hour24=*/false);
    SetClock(11, 10, 10);
    EXPECT_TRUE(arch::RtcAlarmArmAfterSeconds(3661));
    EXPECT_EQ(g_cmos[kRegHoursAlarm], static_cast<u8>(0x12 | 0x80));
    EXPECT_EQ(g_cmos[kRegMinutesAlarm], 0x11u);
    EXPECT_EQ(g_cmos[kRegSecondsAlarm], 0x11u);
}

void TestArmRejectsOutOfRange()
{
    ResetCmos(true, true);
    SetClock(1, 2, 3);
    EXPECT_FALSE(arch::RtcAlarmArmAfterSeconds(0));
    EXPECT_FALSE(arch::RtcAlarmArmAfterSeconds(86400));
    EXPECT_FALSE(arch::RtcAlarmArmAfterSeconds(0xFFFFFFFFu));
    EXPECT_EQ(g_cmos[kRegStatusB] & kAie, 0); // nothing was armed
}

void TestTakeFiredAndDisarm()
{
    ResetCmos(true, true);
    SetClock(10, 0, 0);
    EXPECT_TRUE(arch::RtcAlarmArmAfterSeconds(5));
    EXPECT_FALSE(arch::RtcAlarmTakeFired()); // not fired yet
    g_cmos[kRegStatusC] = kAf;               // the chip raised AF
    EXPECT_TRUE(arch::RtcAlarmTakeFired());  // returns it once ...
    EXPECT_FALSE(arch::RtcAlarmTakeFired()); // ... the read cleared it
    arch::RtcAlarmDisarm();
    EXPECT_EQ(g_cmos[kRegStatusB] & kAie, 0);
    EXPECT_EQ(g_cmos[kRegStatusB], 0x06u); // other Status-B bits survive
}

void TestRtcWritePreservesAie()
{
    ResetCmos(true, true);
    SetClock(10, 0, 0);
    EXPECT_TRUE(arch::RtcAlarmArmAfterSeconds(5));
    const arch::RtcTime t{8, 30, 15, 19, 12, 2026};
    EXPECT_TRUE(arch::RtcWrite(&t));
    EXPECT_TRUE((g_cmos[kRegStatusB] & kAie) != 0); // an RTC set cannot clobber AIE
    EXPECT_EQ(g_cmos[kRegStatusB] & 0x80, 0);       // SET released
    EXPECT_EQ(g_cmos[0x04], 8u);
    EXPECT_EQ(g_cmos[0x02], 30u);
    EXPECT_EQ(g_cmos[0x00], 15u);
}

} // namespace

int main()
{
    TestEncoders();
    TestArmProgramsAlarm();
    TestArmRejectsOutOfRange();
    TestTakeFiredAndDisarm();
    TestRtcWritePreservesAie();
    return duetos_host_test::finish_main("rtc_alarm_l21a");
}
