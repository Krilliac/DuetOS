#pragma once

// fake_i2c_touchpad.h -- a DesignWare I2C controller at register level, with a
// HID-over-I2C touchpad on its bus. The controller moves bytes only while the
// driver waits, honours its FIFO depths, and records what a real part would
// punish: setup registers written while enabled, a FIFO overrun, a read of an
// empty FIFO.

#include "drivers/input/i2c_hid.h"
#include "drivers/pci/smbus_i2c.h"
#include "util/types.h"

#include <deque>
#include <functional>
#include <vector>

namespace duetos::i2c_test
{

namespace reg = drivers::pci::dw_i2c_reg;
using Bytes = std::vector<u8>;

inline void Bits(Bytes& b, u32 at, u32 n, u32 v)
{
    for (u32 i = 0; i < n; ++i)
        if ((v >> i) & 1u)
            b[(at + i) / 8u] = static_cast<u8>(b[(at + i) / 8u] | (1u << ((at + i) % 8u)));
}

// Report descriptor: touchpad collection (report id 1) with `slots` finger
// collections, then the configuration collection with the Input Mode feature
// (report id 3).
inline Bytes TouchpadReportDescriptor(u32 slots = 2)
{
    Bytes d{0x05, 0x0D, 0x09, 0x05, 0xA1, 0x01, 0x85, 0x01};
    for (u32 finger = 0; finger < slots; ++finger)
    {
        const Bytes f{0x05, 0x0D, 0x09, 0x22, 0xA1, 0x02, 0x15, 0x00, 0x25, 0x01, 0x09, 0x47, 0x09,
                      0x42, 0x75, 0x01, 0x95, 0x02, 0x81, 0x02, 0x09, 0x51, 0x25, 0x3F, 0x75, 0x06,
                      0x95, 0x01, 0x81, 0x02, 0x05, 0x01, 0x09, 0x30, 0x26, 0x00, 0x10, 0x75, 0x10,
                      0x95, 0x01, 0x81, 0x02, 0x09, 0x31, 0x26, 0x00, 0x0A, 0x81, 0x02, 0xC0};
        d.insert(d.end(), f.begin(), f.end());
    }
    const Bytes tail{0x05, 0x0D, 0x09, 0x56, 0x15, 0x00, 0x27, 0xFF, 0xFF, 0x00, 0x00, 0x75, 0x10, 0x95, 0x01, 0x81,
                     0x02, 0x09, 0x54, 0x25, 0x05, 0x75, 0x04, 0x95, 0x01, 0x81, 0x02, 0x05, 0x09, 0x09, 0x01, 0x25,
                     0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, 0x75, 0x03, 0x95, 0x01, 0x81, 0x03, 0xC0,
                     // Configuration: report 3 = device identifier (8 bits), then input mode (8 bits)
                     0x05, 0x0D, 0x09, 0x0E, 0xA1, 0x01, 0x85, 0x03, 0x09, 0x22, 0xA1, 0x02, 0x09, 0x53, 0x09, 0x52,
                     0x15, 0x00, 0x25, 0x0A, 0x75, 0x08, 0x95, 0x02, 0xB1, 0x02, 0xC0, 0xC0};
    d.insert(d.end(), tail.begin(), tail.end());
    return d;
}

struct Finger
{
    bool down;
    u32 id;
    u32 x; // 0..4096
    u32 y; // 0..2560
};

// The input report as it goes over the wire: length, report id, payload.
inline Bytes TouchReport(const std::vector<Finger>& fingers, u32 scan_time, bool button, u32 slots, u32 contact_count)
{
    Bytes p(slots * 5u + 3u, 0);
    u32 at = 0;
    for (u32 i = 0; i < slots; ++i, at += 40u)
    {
        if (i >= fingers.size())
            continue;
        const Finger& f = fingers[i];
        Bits(p, at, 1, 1u); // confidence
        Bits(p, at + 1u, 1, f.down ? 1u : 0u);
        Bits(p, at + 2u, 6, f.id);
        Bits(p, at + 8u, 16, f.x);
        Bits(p, at + 24u, 16, f.y);
    }
    Bits(p, at, 16, scan_time);
    Bits(p, at + 16u, 4, contact_count);
    Bits(p, at + 20u, 1, button ? 1u : 0u);
    Bytes out{static_cast<u8>(p.size() + 3u), 0x00, 0x01};
    out.insert(out.end(), p.begin(), p.end());
    return out;
}
inline Bytes TouchReport(const std::vector<Finger>& fingers, u32 scan_time, bool button)
{
    return TouchReport(fingers, scan_time, button, 2u, static_cast<u32>(fingers.size()));
}

// Hybrid reporting: a frame with more fingers than one report has slots goes
// out as several reports with one scan time. The first holds the number of
// fingers in the whole frame, the others 0.
inline std::vector<Bytes> HybridFrame(const std::vector<Finger>& fingers, u32 scan_time, bool button, u32 slots)
{
    std::vector<Bytes> out;
    usize i = 0;
    do
    {
        std::vector<Finger> part;
        for (; i < fingers.size() && part.size() < slots; ++i)
            part.push_back(fingers[i]);
        out.push_back(TouchReport(part, scan_time, button, slots, out.empty() ? static_cast<u32>(fingers.size()) : 0u));
    } while (i < fingers.size());
    return out;
}

class FakeTouchpad
{
  public:
    static constexpr u16 kDescReg = 0x0020;
    static constexpr u16 kReportDescReg = 0x0021;
    static constexpr u16 kInputReg = 0x0024;
    static constexpr u16 kCommandReg = 0x0022;
    static constexpr u16 kDataReg = 0x0023;

    Bytes report_desc = TouchpadReportDescriptor();
    Bytes hid_desc;
    std::deque<Bytes> input;
    std::vector<Bytes> writes; // every write phase, in order
    bool powered = false;
    bool resets_complete = true;
    u32 resets = 0;
    int mode = -1;
    bool in_reset = false;

    FakeTouchpad() { BuildHidDescriptor(); }

    void BuildHidDescriptor()
    {
        hid_desc = Bytes(30, 0);
        const u16 words[] = {30,
                             0x0100,
                             static_cast<u16>(report_desc.size()),
                             kReportDescReg,
                             kInputReg,
                             40,
                             0,
                             0,
                             kCommandReg,
                             kDataReg,
                             0x06CB,
                             0xCE67,
                             1};
        for (u32 i = 0; i < 13u; ++i)
        {
            hid_desc[i * 2u] = static_cast<u8>(words[i] & 0xFFu);
            hid_desc[i * 2u + 1u] = static_cast<u8>(words[i] >> 8u);
        }
    }

    // The write phase of a transaction ended (repeated start or STOP).
    void OnWrite(const Bytes& w)
    {
        writes.push_back(w);
        reply.clear();
        if (w.size() < 2u)
            return;
        const u16 r = static_cast<u16>(w[0] | (w[1] << 8));
        if (r == kDescReg)
            reply = hid_desc;
        else if (r == kReportDescReg)
            reply = report_desc;
        else if (r == kCommandReg && w.size() >= 4u)
            OnCommand(w);
    }
    // A read phase starts. `after_write`: in the same transaction as a write.
    void OnReadStart(bool after_write)
    {
        at = 0;
        if (after_write)
            return;
        reply.clear();
        if (in_reset)
        {
            // Asked too early: 0xFFFF. The next read gets the sentinel.
            reply = resets_complete && reset_looks++ > 0 ? Bytes{0, 0} : Bytes{0xFF, 0xFF};
            if (reply[0] == 0u)
                in_reset = false;
        }
        else if (!input.empty())
        {
            reply = input.front();
            input.pop_front();
        }
    }
    u8 ReadByte() { return at < reply.size() ? reply[at++] : u8{0}; }

  private:
    void OnCommand(const Bytes& w)
    {
        const u8 op = w[3] & 0x0Fu;
        if (op == 0x08u)
            powered = (w[2] & 3u) == 0u;
        if (op == 0x01u && powered)
        {
            ++resets;
            in_reset = true;
            reset_looks = 0;
            mode = 0;
        }
        // SET_REPORT(feature, id 3): cmd 0x33 0x03, data register, length 5,
        // report id, device identifier, input mode.
        if (op == 0x03u && w.size() == 11u && w[2] == 0x33u && w[4] == (kDataReg & 0xFFu) && w[5] == 0u && w[6] == 5u &&
            w[7] == 0u && w[8] == 3u && w[9] == 0u)
            mode = w[10];
    }
    Bytes reply;
    usize at = 0;
    u32 reset_looks = 0;
};

class FakeController
{
  public:
    u32 tx_depth = 64;
    u32 rx_depth = 64;
    u32 comp_type = reg::kCompTypeExpected;
    u16 device_address = 0x2C;
    FakeTouchpad* device = nullptr; // nullptr: nothing answers
    bool bus_held_by_other = false;
    bool clock_stretched_forever = false;
    bool lose_arbitration = false;

    u32 writes = 0;
    u32 max_rx_pending = 0;
    std::vector<u16> addressed;
    std::vector<const char*> faults;
    u64 clock_us = 0;
    u64 spin_us = 0;                  // waited with the CPU held
    std::function<void()> on_advance; // time went on: a test may feed the device
    bool in_use = false;              // the loop's `set_in_use`
    u32 long_sleeps = 0;
    u32 aborts = 0;
    bool enabled = false;
    u32 con = 0, hcnt = 0, lcnt = 0, sda_hold = 0;

    drivers::pci::DwI2cMasterOps Ops()
    {
        drivers::pci::DwI2cMasterOps o{};
        o.ctx = this;
        o.read32 = [](void* c, u32 off) { return static_cast<FakeController*>(c)->Read(off); };
        o.write32 = [](void* c, u32 off, u32 v) { static_cast<FakeController*>(c)->Write(off, v); };
        o.now_us = [](void* c) { return static_cast<FakeController*>(c)->clock_us; };
        o.pause = [](void* c, u32 quiet_us)
        {
            auto* f = static_cast<FakeController*>(c);
            f->Advance(drivers::input::I2cHidWaitBySleeping(quiet_us, f->in_use)); // as the kernel task does
        };
        return o;
    }

    // The CPU is free until the scheduler's tick `tick`.
    static constexpr u64 kTickUs = 10'000u;
    void SleepUntilTick(u64 tick)
    {
        if (tick * kTickUs > clock_us)
            clock_us = tick * kTickUs;
        if (on_advance)
            on_advance();
    }

    void Advance(bool may_sleep)
    {
        if (may_sleep)
            SleepUntilTick(clock_us / kTickUs + 1u);
        else
        {
            clock_us += 5u;
            spin_us += 5u;
            if (on_advance)
                on_advance();
        }
        long_sleeps += may_sleep ? 1u : 0u;
        // 5 us is not a byte time at 400 kHz; four waits move one byte.
        budget += may_sleep ? 4096u : 1u;
        while (budget >= 4u)
        {
            budget -= 4u;
            if (!StepByte())
            {
                budget = 0;
                break;
            }
        }
    }

  private:
    std::deque<u32> tx;
    std::deque<u8> rx;
    u32 intr = 0;
    u32 abrt = 0;
    u32 tar = 0;
    u32 budget = 0;
    bool in_transaction = false;
    bool reading = false;
    bool wrote = false;
    Bytes current;

    u32 Read(u32 off)
    {
        switch (off)
        {
        case reg::kIcCompType:
            return comp_type;
        case reg::kIcCompParam1:
            return reg::kCompParamEncodedFlag | ((rx_depth - 1u) << 8u) | ((tx_depth - 1u) << 16u) | (2u << 2u) | 2u;
        case reg::kIcStatus:
            return (in_transaction || bus_held_by_other) ? reg::kStatusActivity : 0u;
        case reg::kIcEnable:
            return enabled ? 1u : 0u; // an abort completes at once
        case reg::kIcEnableStatus:
            return enabled ? 1u : 0u;
        case reg::kIcRawIntrStat:
            return intr;
        case reg::kIcTxAbrtSource:
            return abrt;
        case reg::kIcClrTxAbrt:
            intr &= ~reg::kIntrTxAbrt;
            abrt = 0;
            return 0;
        case reg::kIcClrIntr:
            intr = 0;
            return 0;
        case reg::kIcTxflr:
            return static_cast<u32>(tx.size());
        case reg::kIcRxflr:
            return static_cast<u32>(rx.size());
        case reg::kIcDataCmd:
        {
            if (rx.empty())
            {
                faults.push_back("read of an empty RX FIFO");
                return 0;
            }
            const u8 v = rx.front();
            rx.pop_front();
            return v;
        }
        default:
            return 0;
        }
    }

    void Write(u32 off, u32 v)
    {
        ++writes;
        switch (off)
        {
        case reg::kIcEnable:
            if ((v & 2u) != 0u)
            {
                ++aborts;
                EndTransaction();
            }
            enabled = (v & 1u) != 0u;
            if (!enabled)
            {
                tx.clear();
                rx.clear();
                EndTransaction();
            }
            return;
        case reg::kIcDataCmd:
            if (!enabled)
                faults.push_back("command while disabled");
            if (tx.size() >= tx_depth)
                faults.push_back("TX FIFO overrun");
            if ((intr & reg::kIntrTxAbrt) == 0u)
                tx.push_back(v);
            return;
        case reg::kIcIntrMask:
            if (v != 0u)
                faults.push_back("interrupt unmasked without a handler");
            return;
        default:
            break;
        }
        if (enabled)
            faults.push_back("setup register written while enabled");
        if (off == reg::kIcTar)
            tar = v;
        else if (off == reg::kIcCon)
            con = v;
        else if (off == reg::kIcFsSclHcnt || off == reg::kIcSsSclHcnt)
            hcnt = v;
        else if (off == reg::kIcFsSclLcnt || off == reg::kIcSsSclLcnt)
            lcnt = v;
        else if (off == reg::kIcSdaHold)
            sda_hold = v;
    }

    void EndTransaction()
    {
        if (in_transaction && !reading && device != nullptr && !current.empty())
            device->OnWrite(current);
        current.clear();
        in_transaction = false;
        reading = false;
        wrote = false;
    }
    void Abort(u32 why)
    {
        abrt = why;
        intr |= reg::kIntrTxAbrt | reg::kIntrStopDet;
        tx.clear();
        current.clear();
        EndTransaction();
    }

    // Move one byte on the bus. False when there is nothing to do.
    bool StepByte()
    {
        if (!enabled || tx.empty() || clock_stretched_forever)
            return false;
        const u32 cmd = tx.front();
        const bool rd = (cmd & reg::kDataCmdRead) != 0u;
        if (!in_transaction)
        {
            in_transaction = true;
            addressed.push_back(static_cast<u16>(tar));
            if (lose_arbitration)
            {
                Abort(reg::kAbrtArbLost);
                return false;
            }
            if (device == nullptr || tar != device_address)
            {
                Abort(reg::kAbrtAddr7Nack);
                return false;
            }
            if (rd)
                device->OnReadStart(false);
            reading = rd;
        }
        else if (rd && !reading)
        {
            if ((cmd & reg::kDataCmdRestart) == 0u)
                faults.push_back("direction change without a repeated start");
            device->OnWrite(current);
            current.clear();
            device->OnReadStart(true);
            reading = true;
        }
        tx.pop_front();
        if (rd)
        {
            if (rx.size() >= rx_depth)
            {
                intr |= reg::kIntrRxOver;
                faults.push_back("RX FIFO overrun");
            }
            else
            {
                rx.push_back(device->ReadByte());
            }
            max_rx_pending = rx.size() > max_rx_pending ? static_cast<u32>(rx.size()) : max_rx_pending;
        }
        else
        {
            current.push_back(static_cast<u8>(cmd & 0xFFu));
        }
        if ((cmd & reg::kDataCmdStop) != 0u)
        {
            intr |= reg::kIntrStopDet;
            EndTransaction();
        }
        return true;
    }
};

} // namespace duetos::i2c_test
