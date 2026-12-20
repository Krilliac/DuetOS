#include "arch/x86_64/rtc.h"

#include "arch/x86_64/serial.h"
#include "log/klog.h"
#include "arch/x86_64/cpu.h"
#include "sync/spinlock.h"

namespace duetos::arch
{

namespace
{

constexpr u16 kCmosIndex = 0x70;
constexpr u16 kCmosData = 0x71;

// The 0x70 / 0x71 pair is one shared index register: a second CPU (or an
// IRQ on this one) selecting another index between our index write and our
// data access makes us read or write the wrong CMOS byte (deep-pass B14).
// Every index+data transaction holds this lock with IRQs off; RtcWrite also
// holds it across its whole SET-bit sequence so two writers cannot restore
// each other's frozen Status-B. Leaf lock: nothing is acquired under it.
// Never taken from NMI context (no NMI / panic path reads the RTC).
constinit sync::SpinLock g_cmos_lock{};

// CMOS index values we care about. The upper bit of the index
// byte is the "NMI disable" flag; every index written here has it
// clear, so a CMOS access always leaves NMIs enabled (the kernel
// never runs with them masked through this port).
constexpr u8 kRegSeconds = 0x00;
constexpr u8 kRegMinutes = 0x02;
constexpr u8 kRegHours = 0x04;
constexpr u8 kRegSecondsAlarm = 0x01;
constexpr u8 kRegMinutesAlarm = 0x03;
constexpr u8 kRegHoursAlarm = 0x05;
constexpr u8 kRegDay = 0x07;
constexpr u8 kRegMonth = 0x08;
constexpr u8 kRegYear = 0x09;
constexpr u8 kRegStatusA = 0x0A;
constexpr u8 kRegStatusB = 0x0B;
constexpr u8 kRegStatusC = 0x0C;

constexpr u8 kStatusAUpdateInProgress = 0x80;
constexpr u8 kStatusBBinaryMode = 0x04;
constexpr u8 kStatusB24HourMode = 0x02;
constexpr u8 kStatusBAlarmIrq = 0x20;  // AIE: alarm interrupt enable
constexpr u8 kStatusCAlarmFlag = 0x20; // AF: alarm fired (cleared by reading Status-C)

// Caller holds g_cmos_lock.
u8 ReadRawLocked(u8 reg)
{
    Outb(kCmosIndex, reg);
    return Inb(kCmosData);
}

u8 ReadRaw(u8 reg)
{
    sync::SpinLockGuard guard(g_cmos_lock);
    return ReadRawLocked(reg);
}

bool UpdateInProgress()
{
    return (ReadRaw(kRegStatusA) & kStatusAUpdateInProgress) != 0;
}

u8 BcdToBinary(u8 v)
{
    return static_cast<u8>((v & 0x0F) + ((v >> 4) * 10));
}

} // namespace

void RtcRead(RtcTime* out)
{
    if (out == nullptr)
    {
        return;
    }

    // Wait for any in-progress update to finish. Per the 146818
    // spec the update cycle completes within ~2 ms, so a bounded
    // spin is fine. Without this the reads racing a firmware
    // update can mix half-new / half-old fields.
    for (u32 i = 0; i < 1'000'000; ++i)
    {
        if (!UpdateInProgress())
        {
            break;
        }
    }

    // Double-read pattern: read every field, then re-read and
    // compare. If they differ, an update snuck in; try again.
    // Bounded to a handful of attempts — unbounded retry on a
    // wedged chip would freeze the caller.
    u8 s1 = 0, m1 = 0, h1 = 0, d1 = 0, mo1 = 0, y1 = 0;
    u8 s2 = 0, m2 = 0, h2 = 0, d2 = 0, mo2 = 0, y2 = 0;
    u8 status_b = 0;
    bool stable = false;
    for (u32 attempt = 0; attempt < 8; ++attempt)
    {
        s1 = ReadRaw(kRegSeconds);
        m1 = ReadRaw(kRegMinutes);
        h1 = ReadRaw(kRegHours);
        d1 = ReadRaw(kRegDay);
        mo1 = ReadRaw(kRegMonth);
        y1 = ReadRaw(kRegYear);
        status_b = ReadRaw(kRegStatusB);

        s2 = ReadRaw(kRegSeconds);
        m2 = ReadRaw(kRegMinutes);
        h2 = ReadRaw(kRegHours);
        d2 = ReadRaw(kRegDay);
        mo2 = ReadRaw(kRegMonth);
        y2 = ReadRaw(kRegYear);

        if (s1 == s2 && m1 == m2 && h1 == h2 && d1 == d2 && mo1 == mo2 && y1 == y2)
        {
            stable = true;
            break;
        }
    }
    if (!stable)
    {
        // RTC kept changing under us across all retries. Hardware
        // is wedged or QEMU's CMOS emulation is racing. Caller gets
        // whatever the last attempt produced; flag it once so an
        // operator notices.
        KLOG_ONCE_WARN("arch/rtc", "RtcRead: 8 retries failed to converge; returning last sample");
    }

    const bool binary_mode = (status_b & kStatusBBinaryMode) != 0;
    const bool hour_24 = (status_b & kStatusB24HourMode) != 0;

    // For 12-hour mode the high bit of the hours register is the
    // PM flag. Strip it BEFORE the BCD convert — 1 p.m. in BCD
    // looks like 0x81, which as raw BCD decodes to 81 decimal.
    bool pm = false;
    if (!hour_24 && (h1 & 0x80) != 0)
    {
        pm = true;
        h1 &= 0x7F;
    }

    if (!binary_mode)
    {
        s1 = BcdToBinary(s1);
        m1 = BcdToBinary(m1);
        h1 = BcdToBinary(h1);
        d1 = BcdToBinary(d1);
        mo1 = BcdToBinary(mo1);
        y1 = BcdToBinary(y1);
    }

    // 12-hour → 24-hour conversion. Midnight in 12-hour mode is
    // stored as 12 AM; noon is 12 PM. Other hours PM = +12.
    if (!hour_24)
    {
        if (h1 == 12)
        {
            h1 = pm ? 12 : 0; // 12 PM stays 12; 12 AM becomes 0
        }
        else if (pm)
        {
            h1 = static_cast<u8>(h1 + 12);
        }
    }

    out->second = s1;
    out->minute = m1;
    out->hour = h1;
    out->day = d1;
    out->month = mo1;
    // Assume 2000s — century register is FADT-dependent and v0
    // doesn't consume it. Good through 2099.
    out->year = static_cast<u16>(2000 + y1);
}

namespace
{
// Caller holds g_cmos_lock.
void WriteRawLocked(u8 reg, u8 v)
{
    Outb(kCmosIndex, reg);
    Outb(kCmosData, v);
}

u8 BinaryToBcd(u8 v)
{
    return static_cast<u8>(((v / 10) << 4) | (v % 10));
}
} // namespace

u8 RtcEncodeField(u8 v, u8 status_b)
{
    return (status_b & kStatusBBinaryMode) != 0 ? v : BinaryToBcd(v);
}

u8 RtcEncodeHour(u8 hour24, u8 status_b)
{
    // 12-hour mode: 0 -> 12 AM (no PM bit), 1..11 stay, 12 -> 12 PM (PM bit),
    // 13..23 -> (h - 12) PM. The PM bit is set after the BCD conversion.
    u8 h_out = hour24;
    bool pm = false;
    const bool hour_24 = (status_b & kStatusB24HourMode) != 0;
    if (!hour_24)
    {
        if (hour24 == 0)
        {
            h_out = 12;
        }
        else if (hour24 == 12)
        {
            h_out = 12;
            pm = true;
        }
        else if (hour24 > 12)
        {
            h_out = static_cast<u8>(hour24 - 12);
            pm = true;
        }
    }
    h_out = RtcEncodeField(h_out, status_b);
    if (!hour_24 && pm)
    {
        h_out |= 0x80;
    }
    return h_out;
}

bool RtcWrite(const RtcTime* in)
{
    if (in == nullptr)
        return false;
    // Bound checks — a wedged caller mustn't write garbage to
    // the chip.
    if (in->hour > 23 || in->minute > 59 || in->second > 59)
        return false;
    if (in->month < 1 || in->month > 12 || in->day < 1 || in->day > 31)
        return false;
    if (in->year < 2000 || in->year > 2099)
        return false;

    // Wait for not-in-update so we don't program mid-cycle. Outside the
    // lock: the poll can take ~2 ms and each read locks on its own.
    for (u32 i = 0; i < 1'000'000; ++i)
    {
        if (!UpdateInProgress())
            break;
    }

    // Status-B read through the final restore is one transaction: another
    // writer's read of a SET-frozen Status-B would otherwise be restored
    // verbatim and leave the clock frozen.
    sync::SpinLockGuard guard(g_cmos_lock);
    const u8 status_b = ReadRawLocked(kRegStatusB);

    // Hour value in the chip's expected format (12-hour mode, PM bit, BCD).
    const u8 h_out = RtcEncodeHour(in->hour, status_b);
    const u8 sec = RtcEncodeField(in->second, status_b);
    const u8 min = RtcEncodeField(in->minute, status_b);
    const u8 day = RtcEncodeField(in->day, status_b);
    const u8 mon = RtcEncodeField(in->month, status_b);
    const u8 yr = RtcEncodeField(static_cast<u8>(in->year - 2000), status_b);

    // Freeze updates: set Status-B bit 7 (SET). Clear it after.
    constexpr u8 kStatusBSet = 0x80;
    WriteRawLocked(kRegStatusB, status_b | kStatusBSet);
    WriteRawLocked(kRegSeconds, sec);
    WriteRawLocked(kRegMinutes, min);
    WriteRawLocked(kRegHours, h_out);
    WriteRawLocked(kRegDay, day);
    WriteRawLocked(kRegMonth, mon);
    WriteRawLocked(kRegYear, yr);
    WriteRawLocked(kRegStatusB, status_b);
    return true;
}

bool RtcAlarmArmAfterSeconds(u32 seconds)
{
    // GAP: alarm limited to <24 h (no day-of-month alarm register via FADT DAY_ALRM) -- revisit when a wake schedule needs longer.
    if (seconds == 0 || seconds >= 86400u)
    {
        return false;
    }
    RtcTime now = {};
    RtcRead(&now);
    const u32 day_secs = static_cast<u32>(now.hour) * 3600u + static_cast<u32>(now.minute) * 60u + now.second;
    const u32 target = (day_secs + seconds) % 86400u;
    const u8 hour = static_cast<u8>(target / 3600u);
    const u8 minute = static_cast<u8>((target % 3600u) / 60u);
    const u8 second = static_cast<u8>(target % 60u);

    sync::SpinLockGuard guard(g_cmos_lock);
    const u8 status_b = ReadRawLocked(kRegStatusB);
    WriteRawLocked(kRegSecondsAlarm, RtcEncodeField(second, status_b));
    WriteRawLocked(kRegMinutesAlarm, RtcEncodeField(minute, status_b));
    WriteRawLocked(kRegHoursAlarm, RtcEncodeHour(hour, status_b));
    (void)ReadRawLocked(kRegStatusC); // drop a stale AF so only the new alarm reports
    WriteRawLocked(kRegStatusB, static_cast<u8>(status_b | kStatusBAlarmIrq));
    return true;
}

void RtcAlarmDisarm()
{
    sync::SpinLockGuard guard(g_cmos_lock);
    const u8 status_b = ReadRawLocked(kRegStatusB);
    WriteRawLocked(kRegStatusB, static_cast<u8>(status_b & ~kStatusBAlarmIrq));
}

bool RtcAlarmTakeFired()
{
    sync::SpinLockGuard guard(g_cmos_lock);
    // Reading Status-C clears every flag in it (AF, and also UF / PF: nothing
    // else in the kernel uses RTC interrupts).
    return (ReadRawLocked(kRegStatusC) & kStatusCAlarmFlag) != 0;
}

u8 CmosReadByte(u8 index)
{
    // Mask to 7 bits so we never set the NMI-disable bit.
    return ReadRaw(index & 0x7F);
}

void CmosDump()
{
    SerialWrite("[cmos] 128-byte RAM dump\n");
    for (u32 row = 0; row < 8; ++row)
    {
        SerialWrite("[cmos] ");
        SerialWriteHex(u8(row * 16));
        SerialWrite(":");
        for (u32 col = 0; col < 16; ++col)
        {
            SerialWrite(" ");
            SerialWriteHex(CmosReadByte(u8(row * 16 + col)));
        }
        SerialWrite("\n");
    }
}

} // namespace duetos::arch
