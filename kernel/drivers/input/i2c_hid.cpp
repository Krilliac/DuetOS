#include "drivers/input/i2c_hid.h"

#include "time/tick.h"

namespace duetos::drivers::input
{

namespace
{

using namespace touchpad;

constexpr u32 kRetryMs = 20u;           // a sleeping device may refuse the access that wakes it
constexpr u32 kPowerOnMs = 60u;         // settling time after SET_POWER(ON)
constexpr u32 kResetSettleMs = 100u;    // before the first look for the reset sentinel
constexpr u32 kResetStepMs = 20u;       // between looks
constexpr u32 kResetLimitMs = 5000u;    // HID over I2C 1.0, 7.2.1: a reset takes at most 5 s
constexpr u32 kLostAfterFailures = 50u; // about half a second of failed polls
constexpr u32 kCommandCap = 3u;         // opcode word plus the extended report id

constexpr u64 kActiveTicks = time::kTickHz; // keep polling every tick for 1 s after a report
constexpr u64 kIdleSleepTicks = 3u;         // then every 40 ms: the idle read sleeps a tick itself

// Five fingers on a pad with one finger slot make 625 reports a second, 6.25
// per tick. The rest is for catching up.
// GAP: a pass that crosses a tick (ten reads of 1 ms or more, 25 us a byte for
// 40 bytes) drops the rate to about 500 a second, too few for that one case -
// revisit when a gesture uses five fingers.
constexpr u32 kMaxReportsPerPass = 10u;

void PutU16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>(v >> 8u);
}

} // namespace

const char* I2cHidStartResultName(I2cHidStartResult r)
{
    switch (r)
    {
    case I2cHidStartResult::Ok:
        return "ok";
    case I2cHidStartResult::BadArgument:
        return "bad-argument";
    case I2cHidStartResult::NoAnswer:
        return "no-answer";
    case I2cHidStartResult::BadDescriptor:
        return "bad-descriptor";
    case I2cHidStartResult::PowerFailed:
        return "power-failed";
    case I2cHidStartResult::ResetFailed:
        return "reset-failed";
    case I2cHidStartResult::ReportDescriptorLost:
        return "report-descriptor-lost";
    case I2cHidStartResult::NotATouchpad:
        return "not-a-touchpad";
    case I2cHidStartResult::ModeRefused:
        return "mode-refused";
    }
    return "?";
}

bool I2cHidTouchpad::Command(u8 opcode, u8 type_or_power, u8 report_id) const
{
    u8 wire[2u + kCommandCap] = {};
    usize n = 0u;
    PutU16(wire, m_desc.command_register);
    return EncodeI2cHidCommand(opcode, type_or_power, report_id, wire + 2, kCommandCap, &n) &&
           m_bus.transfer(m_bus.ctx, wire, 2u + static_cast<u32>(n), nullptr, 0u);
}

// The device ends its reset by offering a report of length 0. Until then it
// may refuse the read, which is why a failed read is not an error here.
bool I2cHidTouchpad::WaitForReset() const
{
    m_bus.sleep_ms(m_bus.ctx, kResetSettleMs);
    for (u32 waited = kResetSettleMs; waited <= kResetLimitMs; waited += kResetStepMs)
    {
        if (m_bus.transfer(m_bus.ctx, nullptr, 0u, m_scratch, 2u) && m_scratch[0] == 0u && m_scratch[1] == 0u)
            return true;
        m_bus.sleep_ms(m_bus.ctx, kResetStepMs);
    }
    return false;
}

// SET_REPORT(feature) to the Input Mode report: command register, command,
// data register, then the length-prefixed report. A device without that
// feature has only one kind of report, so there is nothing to select.
bool I2cHidTouchpad::SelectFingerReports(const u8* report_desc) const
{
    InputModeFeature feature{};
    if (!FindInputModeFeature(report_desc, m_desc.report_desc_length, &feature))
        return true;

    u8 wire[2u + kCommandCap + 2u + 2u + 1u + kMaxInputModeReportBytes] = {};
    usize n = 0u;
    PutU16(wire, m_desc.command_register);
    if (!EncodeI2cHidCommand(kI2cHidOpSetReport, kI2cHidReportTypeFeature, feature.report_id, wire + 2, kCommandCap,
                             &n))
        return false;
    u32 at = 2u + static_cast<u32>(n);
    PutU16(wire + at, m_desc.data_register);
    at += 2u;
    const u32 length_at = at;
    at += 2u;
    if (feature.report_id != 0u)
        wire[at++] = feature.report_id;
    const u32 payload = BuildInputModePayload(feature, wire + at, kMaxInputModeReportBytes);
    if (payload == 0u)
        return false;
    at += payload;
    PutU16(wire + length_at, static_cast<u16>(at - length_at)); // counts its own two bytes
    return m_bus.transfer(m_bus.ctx, wire, at, nullptr, 0u);
}

I2cHidStartResult I2cHidTouchpad::Start(const I2cHidTransport& bus, u16 descriptor_register, u8* scratch,
                                        u32 scratch_len)
{
    m_started = false;
    m_failures = 0u;
    if (bus.transfer == nullptr || bus.sleep_ms == nullptr || scratch == nullptr || scratch_len < kI2cHidMinScratch)
        return I2cHidStartResult::BadArgument;
    m_bus = bus;
    m_scratch = scratch;
    m_scratch_len = scratch_len;

    u8 reg[2] = {};
    u8 hid_desc[kI2cHidDescBytes] = {};
    PutU16(reg, descriptor_register);
    if (!m_bus.transfer(m_bus.ctx, reg, sizeof(reg), hid_desc, sizeof(hid_desc)))
    {
        m_bus.sleep_ms(m_bus.ctx, kRetryMs);
        if (!m_bus.transfer(m_bus.ctx, reg, sizeof(reg), hid_desc, sizeof(hid_desc)))
            return I2cHidStartResult::NoAnswer;
    }
    // The descriptor decides which registers are written next, so nothing is
    // written to a device whose descriptor does not hold up.
    if (ParseI2cHidDescriptor(hid_desc, sizeof(hid_desc), &m_desc) != I2cHidStatus::Ok ||
        m_desc.command_register == 0u || m_desc.data_register == 0u || m_desc.max_input_length > scratch_len)
        return I2cHidStartResult::BadDescriptor;

    if (!Command(kI2cHidOpSetPower, kI2cHidPowerOn, 0u))
    {
        m_bus.sleep_ms(m_bus.ctx, kRetryMs);
        if (!Command(kI2cHidOpSetPower, kI2cHidPowerOn, 0u))
            return I2cHidStartResult::PowerFailed;
    }
    m_bus.sleep_ms(m_bus.ctx, kPowerOnMs);
    if (!Command(kI2cHidOpReset, 0u, 0u) || !WaitForReset())
        return I2cHidStartResult::ResetFailed;

    if (m_desc.report_desc_length > m_scratch_len)
        return I2cHidStartResult::ReportDescriptorLost;
    PutU16(reg, m_desc.report_desc_register);
    if (!m_bus.transfer(m_bus.ctx, reg, sizeof(reg), m_scratch, m_desc.report_desc_length))
        return I2cHidStartResult::ReportDescriptorLost;

    const I2cHidStatus st = m_bridge.InitDynamicHidPtp(hid_desc, sizeof(hid_desc), m_scratch, m_desc.report_desc_length,
                                                       TouchpadConfig{}, DefaultTouchpadGestures());
    if (st != I2cHidStatus::Ok)
        return I2cHidStartResult::NotATouchpad;
    if (!SelectFingerReports(m_scratch))
        return I2cHidStartResult::ModeRefused;
    (void)m_pointer.Reset(nullptr);
    m_started = true;
    return I2cHidStartResult::Ok;
}

I2cHidPollResult I2cHidTouchpad::Poll(MousePacket (&out)[TouchpadPointer::kMaxPackets], u32* count)
{
    if (count != nullptr)
        *count = 0u;
    if (!m_started || count == nullptr)
        return I2cHidPollResult::Lost;
    if (!m_bus.transfer(m_bus.ctx, nullptr, 0u, m_scratch, m_desc.max_input_length))
    {
        if (++m_failures < kLostAfterFailures)
            return I2cHidPollResult::BusError;
        m_started = false;
        return I2cHidPollResult::Lost;
    }
    m_failures = 0u;

    // Without the interrupt line, a read with nothing pending is normal: the
    // device answers with length 0, or leaves the bus at 0xFFFF. Neither may
    // reach the bridge, which takes a length of 0 for a completed reset and
    // would drop the touch in progress.
    const u32 wire = static_cast<u32>(m_scratch[0]) | (static_cast<u32>(m_scratch[1]) << 8u);
    if (wire == 0u || wire == 0xFFFFu)
        return I2cHidPollResult::Idle;

    TouchpadEvent event{};
    CompositorGestureAction action{};
    TouchpadFrame frame{};
    const I2cHidStatus st =
        m_bridge.IngestInputPacket(m_scratch, m_desc.max_input_length, &event, &action, nullptr, &frame);
    if (st == I2cHidStatus::FramePartial)
        return I2cHidPollResult::Report;
    if (st != I2cHidStatus::Ok)
        return I2cHidPollResult::Other; // the bridge counts them
    *count = m_pointer.Translate(action, frame, out);
    return I2cHidPollResult::Report;
}

bool I2cHidTouchpad::Run(const I2cHidLoopOps& ops)
{
    I2cHidPollResult r = I2cHidPollResult::Idle;
    u64 last_report = ops.now_ticks(ops.ctx);
    while (r != I2cHidPollResult::Lost && !ops.stop_wanted(ops.ctx))
    {
        const u64 now = ops.now_ticks(ops.ctx);
        ops.set_in_use(ops.ctx, now - last_report < kActiveTicks);
        for (u32 reads = 0u; reads < kMaxReportsPerPass; ++reads)
        {
            MousePacket packets[TouchpadPointer::kMaxPackets] = {};
            u32 count = 0u;
            r = Poll(packets, &count);
            for (u32 i = 0u; i < count; ++i)
                ops.emit(ops.ctx, packets[i]);
            if (r == I2cHidPollResult::Report)
            {
                last_report = now;
                ops.set_in_use(ops.ctx, true);
            }
            else if (r != I2cHidPollResult::Other)
            {
                break;
            }
        }
        // Counted from the end of the pass: a device that always has a report
        // must not keep the CPU for itself.
        if (r != I2cHidPollResult::Lost)
            ops.sleep_until(ops.ctx,
                            ops.now_ticks(ops.ctx) + (now - last_report < kActiveTicks ? 1u : kIdleSleepTicks));
    }
    MousePacket release{};
    if (Stop(&release))
        ops.emit(ops.ctx, release);
    return r == I2cHidPollResult::Lost;
}

bool I2cHidTouchpad::Stop(MousePacket* out)
{
    m_started = false;
    return m_pointer.Reset(out);
}

} // namespace duetos::drivers::input
