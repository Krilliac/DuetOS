// HID-over-I2C touchpads, from the controller's registers to mouse packets:
//   - DwI2cMaster (drivers/pci/smbus_i2c.cpp): the address allow-list, NACK,
//     timeout, a held bus, lost arbitration, FIFO limits
//   - I2cHidTouchpad (drivers/input/i2c_hid.cpp): descriptor, power, reset,
//     finger-report mode, input reports
//   - TouchpadPointer (drivers/input/touchpad_pointer.cpp)
// against the register-level fakes in fake_i2c_touchpad.h.

#include "host_test_helper.h"

#include "debug/probes.h"
#include "drivers/input/i2c_hid.h"
#include "drivers/input/touchpad_hid.h"
#include "drivers/input/touchpad_pointer.h"
#include "drivers/pci/smbus_i2c.h"
#include "fake_i2c_touchpad.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstdlib>
#include <memory>

using namespace duetos;
using namespace duetos::i2c_test;
using core::ErrorCode;
using drivers::input::I2cHidPollResult;
using drivers::input::I2cHidStartResult;
using drivers::input::I2cHidTouchpad;
using drivers::input::MousePacket;
using drivers::pci::DwI2cMaster;
using drivers::pci::DwI2cSpeed;

// Kernel symbols the drivers' boot self-tests use.
namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
void SerialWriteDec(u64) {}
} // namespace duetos::arch
namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync
namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char* msg)
{
    std::fprintf(stderr, "Panic: %s\n", msg);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char* msg, u64)
{
    std::fprintf(stderr, "Panic: %s\n", msg);
    std::abort();
}
} // namespace duetos::core

namespace
{

struct Rig
{
    FakeController ctl;
    FakeTouchpad dev;
    DwI2cMaster master;
    I2cHidTouchpad pad;
    u8 scratch[1024] = {};
    u64 slept_ms = 0;
    u16 address = 0x2C;

    explicit Rig(u32 fifo = 64)
    {
        ctl.tx_depth = fifo;
        ctl.rx_depth = fifo;
        ctl.device = &dev;
        EXPECT_TRUE(master.Init(ctl.Ops(), drivers::pci::DwI2cTimingForUnknownClock(DwI2cSpeed::Fast400k)).has_value());
        EXPECT_TRUE(master.AllowTarget(address).has_value());
    }

    drivers::input::I2cHidTransport Transport()
    {
        drivers::input::I2cHidTransport t{};
        t.ctx = this;
        t.transfer = [](void* c, const u8* wr, u32 wl, u8* rd, u32 rl)
        {
            auto* r = static_cast<Rig*>(c);
            return r->master.Transfer(r->address, wr, wl, rd, rl).has_value();
        };
        t.sleep_ms = [](void* c, u32 ms) { static_cast<Rig*>(c)->slept_ms += ms; };
        return t;
    }
    I2cHidStartResult Start() { return pad.Start(Transport(), FakeTouchpad::kDescReg, scratch, sizeof(scratch)); }

    // Poll until the queued reports are gone; collects every packet.
    std::vector<MousePacket> Drain()
    {
        std::vector<MousePacket> all;
        for (int i = 0; i < 1000 && !dev.input.empty(); ++i)
        {
            MousePacket out[2] = {};
            u32 n = 0;
            EXPECT_TRUE(pad.Poll(out, &n) == I2cHidPollResult::Report);
            all.insert(all.end(), out, out + n);
        }
        return all;
    }
    void ExpectNoFaults()
    {
        for (const char* f : ctl.faults)
            std::fprintf(stderr, "controller fault: %s\n", f);
        EXPECT_EQ(ctl.faults.size(), static_cast<usize>(0));
        EXPECT_FALSE(ctl.enabled);
    }
};

template <typename R> bool FailedWith(const R& r, ErrorCode want)
{
    return !r.has_value() && r.error() == want;
}

// -- controller ---------------------------------------------------------------

void TestOnlyAllowedAddressesReachTheBus()
{
    auto rig = std::make_unique<Rig>();
    const u32 writes_before = rig->ctl.writes;
    u8 b = 0;
    // SPD EEPROMs, SPD write protect, PMIC / thermal, host range, reserved.
    const u16 refused[] = {0x50, 0x57, 0x30, 0x36, 0x37, 0x48, 0x4F, 0x08, 0x0F, 0x00, 0x03, 0x78, 0x7F, 0x80, 0x12C};
    for (const u16 a : refused)
    {
        EXPECT_TRUE(FailedWith(rig->master.AllowTarget(a), ErrorCode::PermissionDenied));
        EXPECT_TRUE(FailedWith(rig->master.Transfer(a, &b, 1, nullptr, 0), ErrorCode::PermissionDenied));
        EXPECT_TRUE(FailedWith(rig->master.Transfer(a, nullptr, 0, &b, 1), ErrorCode::PermissionDenied));
    }
    // A harmless address nobody allowed is refused as well.
    EXPECT_TRUE(FailedWith(rig->master.Transfer(0x15, nullptr, 0, &b, 1), ErrorCode::PermissionDenied));
    EXPECT_EQ(rig->ctl.writes, writes_before);
    EXPECT_TRUE(rig->ctl.addressed.empty());

    // A new Init starts with an empty list.
    EXPECT_TRUE(
        rig->master.Init(rig->ctl.Ops(), drivers::pci::DwI2cTimingForUnknownClock(DwI2cSpeed::Fast400k)).has_value());
    EXPECT_TRUE(FailedWith(rig->master.Transfer(0x2C, nullptr, 0, &b, 1), ErrorCode::PermissionDenied));
}

void TestTransferErrors()
{
    u8 b[4] = {};
    { // nobody at the address
        auto rig = std::make_unique<Rig>();
        rig->ctl.device = nullptr;
        EXPECT_TRUE(FailedWith(rig->master.Transfer(0x2C, b, 2, b, 4), ErrorCode::NotReady));
        rig->ExpectNoFaults();
        // The controller works again as soon as the device answers.
        rig->ctl.device = &rig->dev;
        EXPECT_TRUE(rig->master.Transfer(0x2C, nullptr, 0, b, 2).has_value());
        rig->ExpectNoFaults();
    }
    { // the device holds the clock for ever
        auto rig = std::make_unique<Rig>();
        rig->ctl.clock_stretched_forever = true;
        const u64 t0 = rig->ctl.clock_us;
        EXPECT_TRUE(FailedWith(rig->master.Transfer(0x2C, b, 2, b, 4), ErrorCode::Timeout));
        EXPECT_TRUE(rig->ctl.clock_us - t0 < 250'000u);
        EXPECT_EQ(rig->ctl.aborts, 1u);
        rig->ExpectNoFaults();
        // While the pad is in use as well, a wait that turns out long leaves
        // the CPU to others.
        rig->ctl.in_use = true;
        rig->ctl.spin_us = 0;
        EXPECT_TRUE(FailedWith(rig->master.Transfer(0x2C, b, 2, b, 4), ErrorCode::Timeout));
        EXPECT_TRUE(rig->ctl.spin_us <= 11'000u);
    }
    { // the same with a transfer longer than the controller's FIFO: not everything is queued when the clock stops
        auto rig = std::make_unique<Rig>(2);
        rig->ctl.clock_stretched_forever = true;
        rig->ctl.in_use = true;
        const u64 t0 = rig->ctl.clock_us;
        EXPECT_TRUE(FailedWith(rig->master.Transfer(0x2C, b, 2, b, 4), ErrorCode::Timeout));
        EXPECT_TRUE(rig->ctl.clock_us - t0 < 250'000u);
        EXPECT_TRUE(rig->ctl.spin_us <= 11'000u);
        // An idle pad gives the CPU up sooner still.
        rig->ctl.in_use = false;
        rig->ctl.spin_us = 0;
        EXPECT_TRUE(FailedWith(rig->master.Transfer(0x2C, b, 2, b, 4), ErrorCode::Timeout));
        EXPECT_TRUE(rig->ctl.spin_us <= 1'000u);
    }
    { // another master never lets go: nothing is reprogrammed under it
        auto rig = std::make_unique<Rig>();
        rig->ctl.bus_held_by_other = true;
        const u32 before = rig->ctl.writes;
        EXPECT_TRUE(FailedWith(rig->master.Transfer(0x2C, b, 2, b, 4), ErrorCode::Busy));
        EXPECT_EQ(rig->ctl.writes, before);
    }
    {
        auto rig = std::make_unique<Rig>();
        rig->ctl.lose_arbitration = true;
        EXPECT_TRUE(FailedWith(rig->master.Transfer(0x2C, b, 2, b, 4), ErrorCode::Busy));
        rig->ExpectNoFaults();
    }
    { // the controller fell off the bus, or was never a DesignWare block
        auto rig = std::make_unique<Rig>();
        rig->ctl.comp_type = 0xFFFFFFFFu;
        const u32 before = rig->ctl.writes;
        EXPECT_TRUE(FailedWith(rig->master.Transfer(0x2C, b, 2, b, 4), ErrorCode::NoDevice));
        DwI2cMaster other;
        EXPECT_TRUE(
            FailedWith(other.Init(rig->ctl.Ops(), drivers::pci::DwI2cTimingForUnknownClock(DwI2cSpeed::Fast400k)),
                       ErrorCode::NoDevice));
        EXPECT_TRUE(FailedWith(other.AllowTarget(0x2C), ErrorCode::BadState));
        EXPECT_TRUE(FailedWith(other.Transfer(0x2C, b, 2, b, 4), ErrorCode::BadState));
        EXPECT_EQ(rig->ctl.writes, before);
    }
}

void TestTimingForAnUnknownClock()
{
    // Never faster than the standard at the highest clock, 216 MHz.
    for (const DwI2cSpeed s : {DwI2cSpeed::Standard100k, DwI2cSpeed::Fast400k})
    {
        const auto t = drivers::pci::DwI2cTimingForUnknownClock(s);
        const u32 hz = s == DwI2cSpeed::Fast400k ? 400'000u : 100'000u;
        const u32 low_ns = s == DwI2cSpeed::Fast400k ? 1300u : 4700u;
        EXPECT_TRUE(t.speed == s);
        EXPECT_TRUE(216'000'000u / (static_cast<u32>(t.hcnt) + t.lcnt) <= hz + hz / 100u);
        EXPECT_TRUE(static_cast<u32>(t.lcnt) * 1000u / 216u >= low_ns);
    }
}

// -- device bring-up ------------------------------------------------------------

void TestBringUp()
{
    // A deep FIFO, and the smallest one: the report descriptor is longer than
    // both, so refilling and draining have to work.
    for (const u32 fifo : {64u, 2u})
    {
        auto rig = std::make_unique<Rig>(fifo);
        EXPECT_TRUE(rig->Start() == I2cHidStartResult::Ok);
        EXPECT_TRUE(rig->dev.powered);
        EXPECT_EQ(rig->dev.resets, 1u);
        EXPECT_EQ(rig->dev.mode, 3);
        EXPECT_EQ(rig->pad.Descriptor().vendor_id, 0x06CBu);
        EXPECT_TRUE(rig->ctl.max_rx_pending <= fifo);
        EXPECT_EQ(rig->ctl.con, 0x65u); // master, 400 kHz, restart, slave off
        EXPECT_EQ(rig->ctl.hcnt, 195u);
        EXPECT_EQ(rig->ctl.lcnt, 346u);
        for (const u16 a : rig->ctl.addressed)
            EXPECT_EQ(a, 0x2C);
        rig->ExpectNoFaults();
    }
}

void TestBringUpFailures()
{
    {
        auto rig = std::make_unique<Rig>();
        rig->ctl.device = nullptr;
        EXPECT_TRUE(rig->Start() == I2cHidStartResult::NoAnswer);
        rig->ExpectNoFaults();
    }
    { // a descriptor that does not hold up: nothing is written to the device
        auto rig = std::make_unique<Rig>();
        rig->dev.hid_desc[2] = 0x55;
        EXPECT_TRUE(rig->Start() == I2cHidStartResult::BadDescriptor);
        EXPECT_EQ(rig->dev.writes.size(), static_cast<usize>(1)); // the register number only
        EXPECT_FALSE(rig->dev.powered);
    }
    { // command register 0 would overwrite whatever lives there
        auto rig = std::make_unique<Rig>();
        rig->dev.hid_desc[16] = 0;
        rig->dev.hid_desc[17] = 0;
        EXPECT_TRUE(rig->Start() == I2cHidStartResult::BadDescriptor);
        EXPECT_FALSE(rig->dev.powered);
    }
    { // input reports longer than the buffer
        auto rig = std::make_unique<Rig>();
        rig->dev.hid_desc[11] = 0x40;
        EXPECT_TRUE(rig->Start() == I2cHidStartResult::BadDescriptor);
    }
    {
        auto rig = std::make_unique<Rig>();
        rig->dev.resets_complete = false;
        EXPECT_TRUE(rig->Start() == I2cHidStartResult::ResetFailed);
        EXPECT_TRUE(rig->slept_ms >= 5000u && rig->slept_ms < 6000u);
    }
    { // a mouse-only device
        auto rig = std::make_unique<Rig>();
        rig->dev.report_desc = {0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03,
                                0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0xC0};
        rig->dev.BuildHidDescriptor();
        EXPECT_TRUE(rig->Start() == I2cHidStartResult::NotATouchpad);
        EXPECT_EQ(rig->dev.mode, 0);
        MousePacket out[2];
        u32 n = 7;
        EXPECT_TRUE(rig->pad.Poll(out, &n) == I2cHidPollResult::Lost);
        EXPECT_EQ(n, 0u);
    }
    { // a report descriptor longer than the buffer
        auto rig = std::make_unique<Rig>();
        rig->dev.hid_desc[5] = 0x08;
        EXPECT_TRUE(rig->Start() == I2cHidStartResult::ReportDescriptorLost);
    }
}

// -- reports --------------------------------------------------------------------

void TestOneFingerMovesThePointer()
{
    auto rig = std::make_unique<Rig>();
    EXPECT_TRUE(rig->Start() == I2cHidStartResult::Ok);
    i32 dx = 0;
    i32 dy = 0;
    for (u32 i = 0; i <= 20u; ++i)
    {
        rig->dev.input.push_back(TouchReport({{true, 1, 1500u + i * 30u, 1200u - i * 15u}}, i * 80u, false));
        for (const MousePacket& p : rig->Drain())
        {
            dx += p.dx;
            dy += p.dy;
            EXPECT_EQ(p.buttons, 0u);
            EXPECT_EQ(p.dz, 0);
        }
        // Between two reports the device has nothing to say. That must not be
        // taken for a reset, which would drop the touch.
        MousePacket out[2];
        u32 n = 0;
        EXPECT_TRUE(rig->pad.Poll(out, &n) == I2cHidPollResult::Idle);
        EXPECT_EQ(n, 0u);
    }
    // 600 units right and 300 up, at 1/3 pixel per unit and some acceleration.
    EXPECT_TRUE(dx >= 180 && dx <= 420);
    EXPECT_TRUE(dy <= -85 && dy >= -210);
    EXPECT_EQ(rig->pad.Stats().reset_sentinels, 0u);
    EXPECT_TRUE(rig->ctl.long_sleeps > 0u); // waiting for a report leaves the CPU free
    rig->ExpectNoFaults();
}

void TestTapButtonAndScroll()
{
    auto rig = std::make_unique<Rig>();
    EXPECT_TRUE(rig->Start() == I2cHidStartResult::Ok);
    u32 t = 100;
    const auto frame = [&](const std::vector<Finger>& f, bool button)
    {
        rig->dev.input.push_back(TouchReport(f, t, button));
        t += 80;
        return rig->Drain();
    };

    // Tap: press, then release.
    EXPECT_TRUE(frame({{true, 1, 2000, 1200}}, false).empty());
    auto p = frame({{false, 1, 2000, 1200}}, false);
    EXPECT_EQ(p.size(), static_cast<usize>(2));
    EXPECT_TRUE(p.size() == 2u && p[0].buttons == drivers::input::kMouseButtonLeft && p[1].buttons == 0u);

    // The same with two fingers is a right click.
    (void)frame({{true, 7, 1500, 1200}, {true, 8, 2300, 1200}}, false);
    p = frame({{false, 7, 1500, 1200}, {false, 8, 2300, 1200}}, false);
    EXPECT_TRUE(p.size() == 2u && p[0].buttons == drivers::input::kMouseButtonRight && p[1].buttons == 0u);

    // The pad's button, held while the finger moves: a drag.
    p = frame({{true, 2, 2000, 1200}}, true);
    EXPECT_TRUE(p.size() == 1u && p[0].buttons == drivers::input::kMouseButtonLeft);
    i32 dx = 0;
    for (u32 i = 1; i <= 10u; ++i)
    {
        for (const MousePacket& m : frame({{true, 2, 2000u + i * 30u, 1200}}, true))
        {
            EXPECT_EQ(m.buttons, drivers::input::kMouseButtonLeft);
            dx += m.dx;
        }
    }
    EXPECT_TRUE(dx > 50);
    p = frame({{true, 2, 2300, 1200}}, false);
    EXPECT_TRUE(!p.empty() && p.back().buttons == 0u);
    (void)frame({{false, 2, 2300, 1200}}, false);

    // Two fingers on the pad when its button goes down: right button.
    (void)frame({{true, 3, 1500, 1200}, {true, 4, 2300, 1200}}, false);
    p = frame({{true, 3, 1500, 1200}, {true, 4, 2300, 1200}}, true);
    EXPECT_TRUE(p.size() == 1u && p[0].buttons == drivers::input::kMouseButtonRight);
    p = frame({{false, 3, 1500, 1200}, {false, 4, 2300, 1200}}, false);
    EXPECT_TRUE(p.size() == 1u && p[0].buttons == 0u);

    // Two fingers moving down scroll the content down with them: wheel up.
    i32 dz = 0;
    i32 moved = 0;
    for (u32 i = 0; i <= 30u; ++i)
    {
        for (const MousePacket& m : frame({{true, 5, 1500, 600u + i * 40u}, {true, 6, 2300, 600u + i * 40u}}, false))
        {
            dz += m.dz;
            moved += m.dx != 0 || m.dy != 0 ? 1 : 0;
        }
    }
    EXPECT_TRUE(dz >= 8 && dz <= 10); // 1200 units at 120 per tick
    EXPECT_EQ(moved, 0);
    rig->ExpectNoFaults();
}

// -- hybrid reporting: one frame in several reports ------------------------------

struct HybridRig : Rig
{
    u32 slots;
    u32 t = 100;
    u32 clicks = 0; // button presses
    u8 pressed = 0; // every button seen down
    u8 buttons = 0;
    i32 dx = 0;
    i32 dz = 0;
    u32 moves = 0;

    explicit HybridRig(u32 slot_count) : slots(slot_count)
    {
        dev.report_desc = TouchpadReportDescriptor(slots);
        dev.BuildHidDescriptor();
        EXPECT_TRUE(Start() == I2cHidStartResult::Ok);
    }
    I2cHidPollResult PollOnce()
    {
        MousePacket out[2] = {};
        u32 n = 0;
        const I2cHidPollResult r = pad.Poll(out, &n);
        for (u32 i = 0; i < n; ++i)
        {
            clicks += (out[i].buttons & ~buttons) != 0 ? 1u : 0u;
            pressed = static_cast<u8>(pressed | out[i].buttons);
            buttons = out[i].buttons;
            dx += out[i].dx;
            dz += out[i].dz;
            moves += out[i].dx != 0 || out[i].dy != 0 ? 1u : 0u;
        }
        return r;
    }
    // One frame, 8 ms after the last; `lost` names a report that never arrives.
    void Frame(const std::vector<Finger>& f, bool button = false, int lost = -1)
    {
        const std::vector<Bytes> reports = HybridFrame(f, t, button, slots);
        t += 80;
        for (usize i = 0; i < reports.size(); ++i)
            if (static_cast<int>(i) != lost)
                dev.input.push_back(reports[i]);
        for (int i = 0; i < 100 && !dev.input.empty(); ++i)
            (void)PollOnce();
        (void)PollOnce(); // and once with nothing waiting
    }
};

std::vector<Finger> TwoAt(u32 y)
{
    return {{true, 1, 1500, y}, {true, 2, 2300, y}};
}

void TestHybridScroll()
{
    auto rig = std::make_unique<HybridRig>(1u);
    rig->Frame({{true, 1, 1500, 600}});
    for (u32 i = 0; i <= 30u; ++i)
        rig->Frame(TwoAt(600u + i * 40u));
    EXPECT_EQ(rig->clicks, 0u);
    EXPECT_TRUE(rig->dz >= 8 && rig->dz <= 10); // as on a pad that reports both at once
    EXPECT_EQ(rig->moves, 0u);
    rig->Frame({{false, 1, 1500, 1800}, {false, 2, 2300, 1800}});
    EXPECT_EQ(rig->clicks, 0u);
    rig->ExpectNoFaults();
}

void TestHybridTapAndButton()
{
    auto rig = std::make_unique<HybridRig>(1u);
    rig->Frame(TwoAt(1200));
    rig->Frame({{false, 1, 1500, 1200}, {false, 2, 2300, 1200}});
    EXPECT_EQ(rig->clicks, 1u);
    EXPECT_EQ(rig->pressed, drivers::input::kMouseButtonRight);
    EXPECT_EQ(rig->buttons, 0u);

    // The button stays down through frames that take two reports each.
    rig->clicks = 0;
    for (u32 i = 0; i < 5u; ++i)
    {
        rig->Frame(TwoAt(1200), true);
        EXPECT_EQ(rig->buttons, drivers::input::kMouseButtonRight);
    }
    EXPECT_EQ(rig->clicks, 1u);
    rig->Frame({{false, 1, 1500, 1200}, {false, 2, 2300, 1200}});
    EXPECT_EQ(rig->buttons, 0u);

    // The second report comes only after a poll that found nothing.
    rig = std::make_unique<HybridRig>(1u);
    for (const bool down : {true, false})
    {
        for (const Bytes& r : HybridFrame({{down, 1, 1500, 1200}, {down, 2, 2300, 1200}}, rig->t, false, 1u))
        {
            EXPECT_EQ(rig->clicks, 0u);
            rig->dev.input.push_back(r);
            EXPECT_TRUE(rig->PollOnce() == I2cHidPollResult::Report);
            EXPECT_TRUE(rig->PollOnce() == I2cHidPollResult::Idle);
        }
        rig->t += 80;
    }
    EXPECT_EQ(rig->clicks, 1u);
    EXPECT_EQ(rig->pressed, drivers::input::kMouseButtonRight);
}

void TestHybridOneFingerLiftsFirst()
{
    auto rig = std::make_unique<HybridRig>(1u);
    for (u32 i = 0; i <= 30u; ++i)
        rig->Frame(TwoAt(600u + i * 40u));
    rig->Frame({{false, 1, 1500, 1800}, {true, 2, 2300, 1800}});
    EXPECT_EQ(rig->moves, 0u);
    const i32 wheel = rig->dz;
    // The finger that stayed moves the pointer from where it is, without a jump.
    for (u32 i = 0; i <= 10u; ++i)
        rig->Frame({{true, 2, 2300u + i * 30u, 1800}});
    EXPECT_TRUE(rig->dx >= 50 && rig->dx <= 210);
    EXPECT_EQ(rig->dz, wheel);
    rig->Frame({{false, 2, 2600, 1800}});
    EXPECT_EQ(rig->clicks, 0u);
}

void TestHybridLostReports()
{
    // Any report of a two-finger frame can go missing, the first frame's too.
    // The frame is dropped, the fingers stay down, the next frame catches up.
    auto rig = std::make_unique<HybridRig>(1u);
    rig->Frame({{true, 1, 1500, 600}});
    for (u32 i = 0; i <= 30u; ++i)
        rig->Frame(TwoAt(600u + i * 40u), false, i == 0u || i == 10u || i == 11u ? 1 : (i == 3u || i == 20u ? 0 : -1));
    EXPECT_EQ(rig->clicks, 0u);
    EXPECT_TRUE(rig->dz >= 8 && rig->dz <= 10);
    EXPECT_EQ(rig->moves, 0u);

    // The middle report of three is damaged (X beyond its range): what is left
    // of that frame must not pass for "no fingers".
    rig = std::make_unique<HybridRig>(1u);
    rig->Frame({{true, 1, 1500, 1200}});
    rig->Frame({{true, 1, 1500, 1200}, {true, 2, 0x7000, 1200}, {false, 3, 2300, 1200}});
    EXPECT_EQ(rig->clicks, 0u);
    rig->Frame({{false, 1, 1500, 1200}}); // the finger was down all along: a tap
    EXPECT_EQ(rig->clicks, 1u);
    EXPECT_EQ(rig->pressed, drivers::input::kMouseButtonLeft);

    // More fingers than a frame may have: the whole frame is dropped, its last
    // report too, although the finger in that one is up.
    rig = std::make_unique<HybridRig>(1u);
    rig->Frame({{true, 1, 1500, 1200}});
    std::vector<Finger> six;
    for (u32 i = 1; i <= 6u; ++i)
        six.push_back({i < 6u, i, 1000u + i * 300u, 1200});
    rig->Frame(six);
    EXPECT_EQ(rig->clicks, 0u);
}

void TestHybridThreeFingersOnTwoSlots()
{
    auto rig = std::make_unique<HybridRig>(2u);
    rig->Frame(TwoAt(1200));
    for (u32 i = 0; i < 5u; ++i)
        rig->Frame({{true, 1, 1500, 1200}, {true, 2, 2000, 1200}, {true, 3, 2500, 1200}});
    EXPECT_EQ(rig->clicks, 0u);
    EXPECT_EQ(rig->moves, 0u);
    // Without a frame in progress a count of 0 still means that all are up.
    rig = std::make_unique<HybridRig>(2u);
    rig->Frame({{true, 1, 1500, 1200}});
    rig->Frame({});
    EXPECT_EQ(rig->clicks, 1u);
}

void TestHybridLostHeadIsNotALift()
{
    // Two fingers rest on the pad and the first report of a frame is lost. The
    // second one alone (count 0, a finger down) must not end the touch: that
    // would be a two-finger tap nobody made.
    auto rig = std::make_unique<HybridRig>(1u);
    rig->Frame(TwoAt(1200));
    rig->Frame(TwoAt(1200), false, 0);
    EXPECT_EQ(rig->clicks, 0u);
    rig->Frame(TwoAt(1200));
    EXPECT_EQ(rig->clicks, 0u);
    rig->Frame({{false, 1, 1500, 1200}, {false, 2, 2300, 1200}});
    EXPECT_EQ(rig->clicks, 1u); // the real one
    EXPECT_EQ(rig->pressed, drivers::input::kMouseButtonRight);
}

// -- the polling loop against a pad with a clock of its own ----------------------

// A pad that sends a frame every 8 ms while touched (125 Hz, what a precision
// touchpad has to deliver for one finger), and I2cHidTouchpad::Run reading it.
struct LoopRig : HybridRig
{
    static constexpr u64 kFrameUs = 8'000u;
    u32 fingers;
    u64 touch_until = 0;
    u64 end = 0;
    u64 next_frame = 0;
    u32 frames = 0;
    bool lifted = false;
    Bytes endless;         // when set, the device always has this report
    usize max_backlog = 0; // reports waiting whenever the loop goes to sleep

    LoopRig(u32 slot_count, u32 finger_count) : HybridRig(slot_count), fingers(finger_count) {}

    std::vector<Finger> At(u32 step, bool down) const
    {
        std::vector<Finger> f;
        for (u32 i = 0; i < fingers; ++i)
            f.push_back({down, i + 1u, 1000u + i * 600u, 600u + step * 4u});
        return f;
    }
    void Feed()
    {
        if (!endless.empty() && dev.input.empty())
            dev.input.push_back(endless);
        while (!lifted && ctl.clock_us >= next_frame)
        {
            lifted = next_frame >= touch_until;
            const u32 at = lifted ? frames - 1u : frames; // up where it was last seen
            for (const Bytes& r : HybridFrame(At(at, !lifted), static_cast<u32>(next_frame / 100u), false, slots))
                dev.input.push_back(r);
            ++frames;
            next_frame += kFrameUs;
        }
    }
    // Touch from `from_ms` for `touch_ms`, then `after_ms` of nothing.
    void RunFor(u32 from_ms, u32 touch_ms, u32 after_ms)
    {
        const u64 start = ctl.clock_us;
        next_frame = start + from_ms * 1000ull;
        touch_until = next_frame + touch_ms * 1000ull;
        end = touch_until + after_ms * 1000ull;
        lifted = touch_ms == 0u;
        ctl.spin_us = 0;
        ctl.on_advance = [this] { Feed(); };
        drivers::input::I2cHidLoopOps ops{};
        ops.ctx = this;
        ops.stop_wanted = [](void* c)
        {
            auto* r = static_cast<LoopRig*>(c);
            return r->ctl.clock_us >= r->end;
        };
        ops.now_ticks = [](void* c) { return static_cast<LoopRig*>(c)->ctl.clock_us / FakeController::kTickUs; };
        ops.sleep_until = [](void* c, u64 tick)
        {
            auto* r = static_cast<LoopRig*>(c);
            r->max_backlog = r->dev.input.size() > r->max_backlog ? r->dev.input.size() : r->max_backlog;
            r->ctl.SleepUntilTick(tick);
        };
        ops.set_in_use = [](void* c, bool in_use) { static_cast<LoopRig*>(c)->ctl.in_use = in_use; };
        ops.emit = [](void* c, const MousePacket& p)
        {
            auto* r = static_cast<LoopRig*>(c);
            r->clicks += (p.buttons & ~r->buttons) != 0 ? 1u : 0u;
            r->buttons = p.buttons;
            r->dz += p.dz;
        };
        EXPECT_FALSE(pad.Run(ops));
        ctl.on_advance = nullptr;
    }
};

void TestLoopKeepsUpWithThePad()
{
    struct Case
    {
        u32 slots;
        u32 fingers;
    };
    for (const Case c : {Case{5u, 1u}, Case{5u, 5u}, Case{1u, 1u}, Case{1u, 2u}, Case{1u, 3u}, Case{1u, 5u}})
    {
        auto rig = std::make_unique<LoopRig>(c.slots, c.fingers);
        rig->RunFor(0, 2000, 0);
        const usize per_frame = (c.fingers + c.slots - 1u) / c.slots;
        std::fprintf(stderr, "slots=%u fingers=%u: at most %llu waiting, %llu left, cpu %llu us of %llu\n", c.slots,
                     c.fingers, static_cast<unsigned long long>(rig->max_backlog),
                     static_cast<unsigned long long>(rig->dev.input.size()),
                     static_cast<unsigned long long>(rig->ctl.spin_us), static_cast<unsigned long long>(rig->end));
        // Only what came in since the pass began may wait for the next one.
        EXPECT_TRUE(rig->max_backlog <= 2u * per_frame);
        EXPECT_TRUE(rig->dev.input.size() <= 2u * per_frame);
        EXPECT_EQ(rig->pad.Stats().decode_failures, 0u);
        // One finger on an ordinary pad: about two reads per 10 ms, the last one
        // to learn that nothing is left.
        if (c.slots == 5u && c.fingers == 1u)
            EXPECT_TRUE(rig->ctl.spin_us * 4u <= rig->end);
        rig->ExpectNoFaults();
    }
}

void TestOnePassReadsAWholeFrame()
{
    auto rig = std::make_unique<LoopRig>(1u, 2u);
    rig->RunFor(0, 1, 1); // one frame of two reports is waiting when the loop starts
    EXPECT_EQ(rig->max_backlog, static_cast<usize>(0));
    EXPECT_EQ(rig->pad.Stats().frames_decoded, 1u);
}

void TestLoopSharesTheCpuWithABrokenPad()
{
    // A device that never runs out of reports, first with touches, then with
    // reports of another kind.
    for (const bool touch : {true, false})
    {
        auto rig = std::make_unique<LoopRig>(5u, 1u);
        rig->endless = touch ? TouchReport({{true, 1, 1500, 1200}}, 10, false, 5u, 1u) : Bytes{0x05, 0x00, 0x09, 1, 2};
        rig->RunFor(0, 0, 5000);
        const u64 spun = rig->ctl.spin_us;
        std::fprintf(stderr, "endless: cpu %llu us of 5000000\n", static_cast<unsigned long long>(spun));
        EXPECT_TRUE(spun <= 4'500'000u);
        // Without touches the pad counts as unused after a second.
        EXPECT_TRUE(touch || spun <= 1'100'000u);
    }
}

void TestLoopScrollsWithoutLag()
{
    auto rig = std::make_unique<LoopRig>(1u, 2u);
    rig->RunFor(0, 2000, 40);
    EXPECT_TRUE(rig->dev.input.empty());
    EXPECT_TRUE(rig->dz >= 6 && rig->dz <= 8); // 250 frames of 4 units at 120 per tick
    EXPECT_EQ(rig->clicks, 0u);
}

void TestLoopWakesFromIdle()
{
    // Nobody touches the pad for twenty seconds: hardly any CPU time.
    auto rig = std::make_unique<LoopRig>(5u, 1u);
    rig->RunFor(20'000, 0, 0);
    EXPECT_TRUE(rig->ctl.long_sleeps > 0u);
    EXPECT_TRUE(rig->ctl.spin_us * 50u <= rig->end); // the first second counts as in use
    std::fprintf(stderr, "idle: cpu %llu us of %llu\n", static_cast<unsigned long long>(rig->ctl.spin_us),
                 static_cast<unsigned long long>(rig->end));

    // Then the first touch shows up within the idle interval, and the reports
    // that queued up meanwhile are caught up with.
    rig = std::make_unique<LoopRig>(1u, 2u);
    rig->RunFor(3000, 500, 0);
    EXPECT_TRUE(rig->max_backlog <= 14u); // 50 ms of frames, two reports each
    EXPECT_TRUE(rig->dev.input.size() <= 4u);
}

// The registry other buses use takes the same reports.
void TestHybridThroughTheManager()
{
    using namespace drivers::input::touchpad;
    TouchpadHidManager& mgr = GlobalTouchpadHidManager();
    mgr.Reset();
    const Bytes desc = TouchpadReportDescriptor(1);
    u32 id = kInvalidTouchpadDeviceId;
    EXPECT_TRUE(mgr.RegisterDevice(desc.data(), desc.size(), &id) == PtpParseStatus::Ok);
    std::vector<CompositorActionKind> seen;
    u32 t = 100;
    for (const bool down : {true, false})
    {
        for (const Bytes& r : HybridFrame({{down, 1, 1500, 1200}, {down, 2, 2300, 1200}}, t, false, 1u))
        {
            CompositorGestureAction a{};
            (void)mgr.IngestReport(id, r.data() + 2, r.size() - 2u, &a);
            seen.push_back(a.kind);
        }
        t += 80;
    }
    EXPECT_EQ(seen.size(), static_cast<usize>(4));
    EXPECT_TRUE(seen.back() == CompositorActionKind::ClickRight);
    EXPECT_TRUE(seen[2] == CompositorActionKind::None);
    TouchpadHidDeviceSnapshot snap{};
    EXPECT_TRUE(mgr.GetDeviceSnapshot(id, &snap));
    EXPECT_EQ(snap.reports_ingested, 4u);
    EXPECT_EQ(snap.reports_rejected, 0u);
    mgr.Reset();
}

void TestDamagedReportsAndLoss()
{
    auto rig = std::make_unique<Rig>();
    EXPECT_TRUE(rig->Start() == I2cHidStartResult::Ok);
    MousePacket out[2];
    u32 n = 0;
    // Longer than the device's own maximum, another report id, a length of 1.
    for (const Bytes& bad : {Bytes{0xF0, 0x01, 0x01}, Bytes{0x05, 0x00, 0x09, 0x01, 0x02}, Bytes{0x01, 0x00}})
    {
        rig->dev.input.push_back(bad);
        EXPECT_TRUE(rig->pad.Poll(out, &n) == I2cHidPollResult::Other);
        EXPECT_EQ(n, 0u);
    }
    // The button is down when the device disappears.
    rig->dev.input.push_back(TouchReport({{true, 1, 2000, 1200}}, 10, true));
    EXPECT_EQ(rig->Drain().size(), static_cast<usize>(1));
    rig->ctl.device = nullptr;
    u32 polls = 1;
    while (polls < 1000u && rig->pad.Poll(out, &n) == I2cHidPollResult::BusError)
        ++polls;
    EXPECT_EQ(polls, 50u);
    MousePacket release{};
    release.buttons = 0xFF;
    EXPECT_TRUE(rig->pad.Stop(&release));
    EXPECT_EQ(release.buttons, 0u);
    EXPECT_FALSE(rig->pad.Stop(&release));

    // It comes back: a second start works on the same objects.
    rig->ctl.device = &rig->dev;
    rig->dev.mode = -1;
    EXPECT_TRUE(rig->Start() == I2cHidStartResult::Ok);
    EXPECT_EQ(rig->dev.mode, 3);
}

void TestInputModeFeature()
{
    using namespace drivers::input::touchpad;
    const Bytes d = TouchpadReportDescriptor();
    InputModeFeature f{};
    EXPECT_TRUE(FindInputModeFeature(d.data(), d.size(), &f));
    EXPECT_EQ(f.report_id, 3u);
    EXPECT_EQ(f.report_bytes, 2u);
    EXPECT_EQ(f.bit_offset, 8u);
    EXPECT_EQ(f.bit_size, 8u);
    u8 out[4] = {9, 9, 9, 9};
    EXPECT_EQ(BuildInputModePayload(f, out, sizeof(out)), 2u);
    EXPECT_TRUE(out[0] == 0u && out[1] == 3u && out[2] == 9u);
    EXPECT_EQ(BuildInputModePayload(f, out, 1), 0u);
    // Every truncation is refused or parses; none reads past the end (ASan).
    for (usize n = 0; n < d.size(); ++n)
    {
        const Bytes cut(d.begin(), d.begin() + static_cast<std::ptrdiff_t>(n));
        (void)FindInputModeFeature(cut.data(), cut.size(), &f);
    }
    const Bytes huge{0x05, 0x0D, 0x09, 0x52, 0x77, 0xFF, 0xFF, 0xFF, 0xFF, 0x97, 0xFF, 0xFF, 0xFF, 0xFF, 0xB1, 0x02};
    EXPECT_FALSE(FindInputModeFeature(huge.data(), huge.size(), &f));
}

} // namespace

int main()
{
    TestOnlyAllowedAddressesReachTheBus();
    TestTransferErrors();
    TestTimingForAnUnknownClock();
    TestBringUp();
    TestBringUpFailures();
    TestOneFingerMovesThePointer();
    TestTapButtonAndScroll();
    TestHybridScroll();
    TestHybridTapAndButton();
    TestHybridOneFingerLiftsFirst();
    TestHybridLostReports();
    TestHybridThreeFingersOnTwoSlots();
    TestHybridLostHeadIsNotALift();
    TestLoopKeepsUpWithThePad();
    TestOnePassReadsAWholeFrame();
    TestLoopSharesTheCpuWithABrokenPad();
    TestLoopScrollsWithoutLag();
    TestLoopWakesFromIdle();
    TestHybridThroughTheManager();
    TestDamagedReportsAndLoss();
    TestInputModeFeature();
    return ::duetos_host_test::finish_main("test_i2c_hid");
}
