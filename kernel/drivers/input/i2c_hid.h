#pragma once

#include "drivers/input/ps2mouse.h"
#include "drivers/input/touchpad_pointer.h"
#include "drivers/input/touchpad_ptp.h"
#include "time/tick.h"
#include "util/types.h"

/*
 * DuetOS -- HID over I2C (protocol 1.0): bring a precision touchpad up and
 * read its input reports by polling.
 *
 * The bus is behind `I2cHidTransport`, so this file holds no address and no
 * register: the kernel side (i2c_hid_task.cpp) supplies a transport that can
 * reach exactly one ACPI-named device.
 *
 * Ownership: I2cHidTouchpad borrows the transport's ctx and the scratch buffer
 * for its whole life. Thread affinity: one polling task. No allocation, no
 * locks, no logging.
 *
 * GAP: reports are polled; the device's GPIO interrupt is not used -- revisit
 * when there is a GPIO controller driver.
 * GAP: no fallback to the device's mouse reports when it has no precision
 * touchpad collection or refuses the mode switch -- revisit when such a
 * machine is found.
 */

namespace duetos::drivers::input
{

/// Smallest scratch buffer `Start` accepts; a report descriptor longer than
/// the buffer is refused.
inline constexpr u32 kI2cHidMinScratch = 256u;

struct I2cHidTransport
{
    void* ctx = nullptr;
    /// Write `wr_len` bytes, then read `rd_len` in the same transaction.
    bool (*transfer)(void* ctx, const u8* wr, u32 wr_len, u8* rd, u32 rd_len) = nullptr;
    void (*sleep_ms)(void* ctx, u32 ms) = nullptr;
};

enum class I2cHidStartResult : u8
{
    Ok = 0,
    BadArgument,
    NoAnswer,             // the descriptor read failed (NACK or timeout)
    BadDescriptor,        // not a HID over I2C 1.0 descriptor, or registers of 0
    PowerFailed,          // SET_POWER was not accepted
    ResetFailed,          // RESET was not accepted, or never completed
    ReportDescriptorLost, // too long for the buffer, or the read failed
    NotATouchpad,         // no precision touchpad collection
    ModeRefused,          // the switch to finger reports was not accepted
};

const char* I2cHidStartResultName(I2cHidStartResult r);

enum class I2cHidPollResult : u8
{
    Report = 0, // a touch report arrived; the packets, if any, are in `out`
    Other,      // a report that says nothing about touch, or a damaged one
    Idle,       // the device has nothing to report
    BusError,   // this read failed
    Lost,       // many reads in a row failed: start the device again
};

/// Whether to sleep a scheduler tick, not spin, while the bus works for another
/// `quiet_us`. A report takes the bus about 1 ms. While the pad is in use a
/// whole tick for each would fall behind: a pad sends 125 frames a second, with
/// few finger slots several reports each. While nobody touches it, being late
/// by a tick costs nothing and the CPU stays free.
constexpr bool I2cHidWaitBySleeping(u32 quiet_us, bool in_use)
{
    return quiet_us >= (in_use ? 1'000'000u / static_cast<u32>(time::kTickHz) : 100u);
}

/// What the polling loop needs from the kernel. All callbacks are needed.
struct I2cHidLoopOps
{
    void* ctx = nullptr;
    bool (*stop_wanted)(void* ctx) = nullptr;
    u64 (*now_ticks)(void* ctx) = nullptr;                // scheduler ticks (`time::kTickHz`)
    void (*sleep_until)(void* ctx, u64 tick) = nullptr;   // a tick in the past only yields
    void (*set_in_use)(void* ctx, bool in_use) = nullptr; // for `I2cHidWaitBySleeping`
    void (*emit)(void* ctx, const MousePacket& p) = nullptr;
};

class I2cHidTouchpad
{
  public:
    I2cHidTouchpad() = default;
    I2cHidTouchpad(const I2cHidTouchpad&) = delete;
    I2cHidTouchpad& operator=(const I2cHidTouchpad&) = delete;

    /// Descriptor, power on, reset, report descriptor, finger reports. Blocks
    /// for up to about six seconds (the time a device may take to reset).
    I2cHidStartResult Start(const I2cHidTransport& bus, u16 descriptor_register, u8* scratch, u32 scratch_len);

    /// Read one input report. `*count` packets are written to `out`: none while
    /// a frame that takes several reports is incomplete.
    I2cHidPollResult Poll(MousePacket (&out)[touchpad::TouchpadPointer::kMaxPackets], u32* count);

    /// Poll a started device and emit its packets until it is lost (true) or
    /// `stop_wanted` (false). Each pass reads all that is pending, up to a
    /// bound, then sleeps. A held button is released on return.
    bool Run(const I2cHidLoopOps& ops);

    /// The device is going away (lost, suspend). True, with a packet, when a
    /// held button must be released.
    bool Stop(MousePacket* out);

    const touchpad::I2cHidDescriptor& Descriptor() const { return m_desc; }
    const touchpad::I2cHidBridgeStats& Stats() const { return m_bridge.Stats(); }

  private:
    bool Command(u8 opcode, u8 type_or_power, u8 report_id) const;
    bool WaitForReset() const;
    bool SelectFingerReports(const u8* report_desc) const;

    I2cHidTransport m_bus{};
    touchpad::I2cHidDescriptor m_desc{};
    touchpad::I2cHidTouchpadBridge m_bridge{};
    touchpad::TouchpadPointer m_pointer{};
    u8* m_scratch = nullptr;
    u32 m_scratch_len = 0u;
    u32 m_failures = 0u; // reads that failed in a row
    bool m_started = false;
};

} // namespace duetos::drivers::input
