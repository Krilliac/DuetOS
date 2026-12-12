/*
 * DuetOS -- HID gamepad state tracking + HID report layout extraction.
 *
 * See hid_gamepad.h for the design overview. This TU is the single
 * owner of the 4-slot gamepad state table and the per-slot spinlocks
 * that serialise inject vs. read.
 */

#include "drivers/input/hid_gamepad.h"
#include "drivers/usb/hid_descriptor.h"
#include "sync/spinlock.h"

#ifdef DUETOS_HOSTED_TEST
#include "host_test_helper.h"
#define GP_ASSERT(cond, msg)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FAIL: %s\n", __FILE__, __LINE__, (msg));                                      \
            ++::duetos_host_test::failure_count();                                                                     \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)
#else
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "sched/sched.h"
#define GP_ASSERT(cond, msg) KASSERT(cond, "drivers/input/gamepad", msg)
#endif

namespace duetos::drivers::input
{

// ---------------------------------------------------------------
// Slot table
// ---------------------------------------------------------------

struct GamepadSlot
{
    sync::SpinLock lock;
    bool connected;
    u32 packet_number;
    GamepadState state;
    HidGamepadLayout layout;

    // Rumble output. `rumble_fn` / `rumble_ctx` are the transport the
    // USB layer bound; `rumble_gen` bumps on every bind / connect /
    // disconnect so a dispatch that raced a teardown can tell its
    // snapshot is stale. `rumble_left/right` are the last COMMANDED
    // speeds; `rumble_sent_*` are the last speeds the transport
    // accepted, used to suppress redundant per-frame USB writes.
    GamepadRumbleWriteFn rumble_fn;
    void* rumble_ctx;
    u32 rumble_gen;
    u16 rumble_left;
    u16 rumble_right;
    bool rumble_sent_valid;
    u16 rumble_sent_left;
    u16 rumble_sent_right;
    // Serialises out-of-lock rumble_fn() invocations per slot so concurrent
    // GamepadSetRumble callers can never reorder hardware writes or invert
    // rumble_sent_*. Checked/cleared only under `lock`; never held with `lock`.
    bool rumble_dispatching;
    GamepadBatteryInfo battery;
};

static GamepadSlot g_slots[kGamepadMaxSlots];

#ifdef DUETOS_HOSTED_TEST
// Hosted builds cannot link the kernel spinlock implementation (it
// saves/restores RFLAGS.IF via arch code). The hosted test drives
// the slot table single-threaded, so the guard reduces to a plain
// ticket bump that keeps the protocol invariant (next_ticket ==
// now_serving when free) intact. Same seam idea as the RingGuard in
// ipc/message_ring.cpp, minus the atomics a threaded test would need.
class SlotGuard
{
  public:
    explicit SlotGuard(sync::SpinLock& lock) : m_lock(lock)
    {
        m_ticket = m_lock.next_ticket;
        m_lock.next_ticket = m_ticket + 1U;
        while (m_lock.now_serving != m_ticket)
        {
        }
    }
    ~SlotGuard() { m_lock.now_serving = m_ticket + 1U; }

    SlotGuard(const SlotGuard&) = delete;
    SlotGuard& operator=(const SlotGuard&) = delete;

  private:
    sync::SpinLock& m_lock;
    u32 m_ticket = 0;
};
#else
using SlotGuard = sync::SpinLockGuard;
#endif

// ---------------------------------------------------------------
// Bit extraction helpers (same algorithm as xhci_input.cpp)
// ---------------------------------------------------------------

namespace
{

u32 ExtractBitsLE(const u8* report, u32 len, u32 bit_off, u32 bits)
{
    if (report == nullptr || bits == 0 || bits > 32)
        return 0;
    u32 acc = 0;
    for (u32 i = 0; i < bits; ++i)
    {
        const u32 src_bit = bit_off + i;
        const u32 byte_off = src_bit >> 3;
        const u32 in_byte = src_bit & 7;
        if (byte_off >= len)
            break;
        const u32 b = (report[byte_off] >> in_byte) & 1u;
        acc |= b << i;
    }
    return acc;
}

i32 SignExtend(u32 value, u32 bits)
{
    if (bits == 0 || bits >= 32)
        return static_cast<i32>(value);
    const u32 mask = (1u << bits) - 1u;
    value &= mask;
    const u32 sign_bit = 1u << (bits - 1);
    if (value & sign_bit)
        return static_cast<i32>(value | ~mask);
    return static_cast<i32>(value);
}

i32 ExtractFieldValue(const u8* report, u32 len, const GamepadReportField& f)
{
    if (!f.present || f.bit_size == 0)
        return 0;
    const u32 raw = ExtractBitsLE(report, len, f.bit_offset, f.bit_size);
    return f.is_signed ? SignExtend(raw, f.bit_size) : static_cast<i32>(raw);
}

// Scale an axis value from [logical_min, logical_max] to a 16-bit
// signed range [-32768, 32767]. Handles the common 8-bit [0,255]
// and 16-bit [-32768,32767] encodings.
i16 ScaleAxis(i32 value, i32 lo, i32 hi)
{
    if (lo >= hi)
        return 0;
    // Perform range/centering math in i64 so extreme HID logical ranges
    // (e.g. INT32_MIN..INT32_MAX) cannot trigger signed i32 UB.
    const i64 range = static_cast<i64>(hi) - static_cast<i64>(lo);
    const i64 mid = static_cast<i64>(lo) + range / 2;
    const i64 centered = static_cast<i64>(value) - mid;
    i64 scaled = (centered * 65535) / range;
    if (scaled < -32768)
        scaled = -32768;
    if (scaled > 32767)
        scaled = 32767;
    return static_cast<i16>(scaled);
}

// Scale an axis value from [logical_min, logical_max] to [0, 255]
// for triggers.
u8 ScaleTrigger(i32 value, i32 lo, i32 hi)
{
    if (lo >= hi)
        return 0;
    i32 clamped = value;
    if (clamped < lo)
        clamped = lo;
    if (clamped > hi)
        clamped = hi;
    const u64 range = static_cast<u64>(static_cast<i64>(hi) - static_cast<i64>(lo));
    const u64 delta = static_cast<u64>(static_cast<i64>(clamped) - static_cast<i64>(lo));
    const u64 scaled = (delta * 255ULL) / range;
    return static_cast<u8>(scaled > 255 ? 255 : scaled);
}

// Map a hat switch value (0-7 = N,NE,E,SE,S,SW,W,NW; 8+ = centered)
// to d-pad button bits.
u16 HatToDpad(i32 hat_value)
{
    switch (hat_value)
    {
    case 0:
        return kGamepadDpadUp;
    case 1:
        return kGamepadDpadUp | kGamepadDpadRight;
    case 2:
        return kGamepadDpadRight;
    case 3:
        return kGamepadDpadDown | kGamepadDpadRight;
    case 4:
        return kGamepadDpadDown;
    case 5:
        return kGamepadDpadDown | kGamepadDpadLeft;
    case 6:
        return kGamepadDpadLeft;
    case 7:
        return kGamepadDpadUp | kGamepadDpadLeft;
    default:
        return 0; // centered / null
    }
}

// Physical Interface Device usage page + the Magnitude usage a rumble
// motor field carries in an Output report.
constexpr u16 kUsagePagePid = 0x0F;
constexpr u16 kPidUsageMagnitude = 0x70;

// Generic Device Controls usage page + Battery Strength usage (HID Usage Tables §9).
constexpr u16 kUsagePageGenericDevice = 0x06;
constexpr u16 kUsageBatteryStrength = 0x20;

u8 ScaleBatteryPercent(i32 value, i32 lo, i32 hi)
{
    if (lo >= hi)
    {
        if (value <= 0)
            return 0u;
        return (value >= 100) ? 100u : static_cast<u8>(value);
    }
    i32 clamped = value;
    if (clamped < lo)
        clamped = lo;
    if (clamped > hi)
        clamped = hi;
    const u64 range = static_cast<u64>(static_cast<i64>(hi) - static_cast<i64>(lo));
    const u64 delta = static_cast<u64>(static_cast<i64>(clamped) - static_cast<i64>(lo));
    const u64 scaled = (delta * 100ULL + (range / 2ULL)) / range;
    return static_cast<u8>(scaled > 100ULL ? 100ULL : scaled);
}

// Distinct Output report IDs one descriptor walk will track.
constexpr u32 kMaxOutputReportIds = 8;

// Scale a 0..65535 XInput motor speed to 0..255 with rounding, so a
// non-zero request below 0x0080 still maps to the weakest non-zero
// level rather than silently to off.
u8 ScaleMotor8(u16 speed)
{
    return static_cast<u8>((static_cast<u32>(speed) * 255u + 32767u) / 65535u);
}

// Scale a 0..65535 motor speed into a descriptor field's logical range.
// A degenerate range (max <= min) means the descriptor gave no usable
// limits, so the field's full unsigned width is used. Returns the
// two's-complement bit pattern, ready for InsertBitsLE.
u32 MotorToField(u16 speed, const GamepadReportField& f)
{
    i64 lo = f.logical_min;
    i64 hi = f.logical_max;
    if (hi <= lo)
    {
        lo = 0;
        hi = f.bit_size >= 32 ? static_cast<i64>(0xFFFFFFFFu) : ((static_cast<i64>(1) << f.bit_size) - 1);
    }
    const i64 range = hi - lo;
    i64 v = lo + (static_cast<i64>(speed) * range + 32767) / 65535;
    if (v < lo)
        v = lo;
    if (v > hi)
        v = hi;
    return static_cast<u32>(static_cast<u64>(v) & 0xFFFFFFFFu);
}

// Store the low `bits` bits of `value` at `bit_off` of `buf[0..len)`,
// HID little-endian bit order. Out-of-range bits are dropped; arithmetic
// uses u64 so crafted bit offsets near UINT32_MAX cannot wrap.
void InsertBitsLE(u8* buf, u32 len, u32 bit_off, u32 bits, u32 value)
{
    if (buf == nullptr || len == 0 || bits == 0 || bits > 32)
        return;
    const u64 total_bits = static_cast<u64>(len) * 8u;
    if (static_cast<u64>(bit_off) >= total_bits)
        return;
    for (u32 i = 0; i < bits; ++i)
    {
        const u64 dst_bit = static_cast<u64>(bit_off) + static_cast<u64>(i);
        if (dst_bit >= total_bits)
            break;
        const u32 byte_off = static_cast<u32>(dst_bit >> 3);
        const u8 mask = static_cast<u8>(1u << (dst_bit & 7u));
        if (((value >> i) & 1u) != 0)
            buf[byte_off] = static_cast<u8>(buf[byte_off] | mask);
        else
            buf[byte_off] = static_cast<u8>(buf[byte_off] & static_cast<u8>(~mask));
    }
}

// Map HID button indices (1-based) to XInput button bits.
// The mapping follows the most common gamepad convention:
//   Button 1  -> A       Button 2  -> B
//   Button 3  -> X       Button 4  -> Y
//   Button 5  -> LB      Button 6  -> RB
//   Button 7  -> Back    Button 8  -> Start
//   Button 9  -> L3      Button 10 -> R3
u16 ButtonBitFromIndex(u32 idx_1based)
{
    switch (idx_1based)
    {
    case 1:
        return kGamepadA;
    case 2:
        return kGamepadB;
    case 3:
        return kGamepadX;
    case 4:
        return kGamepadY;
    case 5:
        return kGamepadLeftShoulder;
    case 6:
        return kGamepadRightShoulder;
    case 7:
        return kGamepadBack;
    case 8:
        return kGamepadStart;
    case 9:
        return kGamepadLeftThumb;
    case 10:
        return kGamepadRightThumb;
    default:
        return 0;
    }
}

} // namespace

// ---------------------------------------------------------------
// Public API
// ---------------------------------------------------------------

u32 GamepadConnect(const HidGamepadLayout* layout)
{
    for (u32 i = 0; i < kGamepadMaxSlots; ++i)
    {
        SlotGuard guard(g_slots[i].lock);
        if (!g_slots[i].connected)
        {
            g_slots[i].connected = true;
            g_slots[i].packet_number = 0;
            g_slots[i].state = {};
            if (layout)
                g_slots[i].layout = *layout;
            else
                g_slots[i].layout = {};
            // A fresh connection never inherits the previous owner's
            // transport or motor state.
            g_slots[i].rumble_fn = nullptr;
            g_slots[i].rumble_ctx = nullptr;
            ++g_slots[i].rumble_gen;
            g_slots[i].rumble_left = 0;
            g_slots[i].rumble_right = 0;
            g_slots[i].rumble_sent_valid = false;
            g_slots[i].rumble_sent_left = 0;
            g_slots[i].rumble_sent_right = 0;
            // Wired USB pads report Wired/Full by default; wireless/battery-
            // capable HID descriptors start as Nimh/Full until live reports
            // (or GamepadUpdateBattery) supply the actual battery strength.
            if (g_slots[i].layout.battery.present)
            {
                g_slots[i].battery = {GamepadBatteryType::Nimh, GamepadBatteryLevel::Full, 100u};
            }
            else
            {
                g_slots[i].battery = {GamepadBatteryType::Wired, GamepadBatteryLevel::Full, 100u};
            }
            return i;
        }
    }
    return static_cast<u32>(-1);
}

void GamepadDisconnect(u32 slot)
{
    if (slot >= kGamepadMaxSlots)
        return;
    SlotGuard guard(g_slots[slot].lock);
    g_slots[slot].connected = false;
    g_slots[slot].state = {};
    g_slots[slot].packet_number = 0;
    // Tear the rumble transport down with the slot so a late
    // GamepadSetRumble can neither reach a vanished device nor a
    // reused slot; the generation bump invalidates any in-flight
    // dispatch's snapshot.
    g_slots[slot].rumble_fn = nullptr;
    g_slots[slot].rumble_ctx = nullptr;
    ++g_slots[slot].rumble_gen;
    g_slots[slot].rumble_left = 0;
    g_slots[slot].rumble_right = 0;
    g_slots[slot].rumble_sent_valid = false;
    g_slots[slot].rumble_sent_left = 0;
    g_slots[slot].rumble_sent_right = 0;
    g_slots[slot].battery = {GamepadBatteryType::Disconnected, GamepadBatteryLevel::Empty, 0u};
}

void GamepadInjectReport(u32 slot, const u8* report, u32 len)
{
    if (slot >= kGamepadMaxSlots || report == nullptr || len == 0)
        return;

    SlotGuard guard(g_slots[slot].lock);
    if (!g_slots[slot].connected)
        return;

    const HidGamepadLayout& lay = g_slots[slot].layout;
    if (!lay.valid)
        return;

    // Skip report-ID prefix byte if present
    const u8* payload = report;
    u32 payload_len = len;
    if (lay.report_id != 0)
    {
        if (len < 1 || report[0] != lay.report_id)
            return;
        ++payload;
        --payload_len;
    }

    GamepadState& s = g_slots[slot].state;

    // Axes
    if (lay.x.present)
        s.thumb_lx = ScaleAxis(ExtractFieldValue(payload, payload_len, lay.x), lay.x.logical_min, lay.x.logical_max);
    if (lay.y.present)
    {
        // Y axis is typically inverted in HID (up = negative)
        i32 raw = ExtractFieldValue(payload, payload_len, lay.y);
        s.thumb_ly = static_cast<i16>(-static_cast<i32>(ScaleAxis(raw, lay.y.logical_min, lay.y.logical_max)));
        // Clamp the -(-32768) overflow
        if (s.thumb_ly == -32768 && raw == lay.y.logical_min)
            s.thumb_ly = 32767;
    }

    // Right stick
    if (lay.rx.present)
        s.thumb_rx = ScaleAxis(ExtractFieldValue(payload, payload_len, lay.rx), lay.rx.logical_min, lay.rx.logical_max);
    else if (lay.z.present && !lay.rx.present)
    {
        // Some gamepads put right-X in Z axis
        s.thumb_rx = ScaleAxis(ExtractFieldValue(payload, payload_len, lay.z), lay.z.logical_min, lay.z.logical_max);
    }
    if (lay.ry.present)
    {
        i32 raw = ExtractFieldValue(payload, payload_len, lay.ry);
        s.thumb_ry = static_cast<i16>(-static_cast<i32>(ScaleAxis(raw, lay.ry.logical_min, lay.ry.logical_max)));
        if (s.thumb_ry == -32768 && raw == lay.ry.logical_min)
            s.thumb_ry = 32767;
    }
    else if (lay.rz.present && !lay.ry.present)
    {
        i32 raw = ExtractFieldValue(payload, payload_len, lay.rz);
        s.thumb_ry = static_cast<i16>(-static_cast<i32>(ScaleAxis(raw, lay.rz.logical_min, lay.rz.logical_max)));
        if (s.thumb_ry == -32768 && raw == lay.rz.logical_min)
            s.thumb_ry = 32767;
    }

    // Triggers -- if Z/Rz aren't consumed by sticks, use them for triggers
    if (lay.z.present && lay.rx.present)
    {
        // Z is left trigger when right-X has its own axis
        s.left_trigger =
            ScaleTrigger(ExtractFieldValue(payload, payload_len, lay.z), lay.z.logical_min, lay.z.logical_max);
    }
    if (lay.rz.present && lay.ry.present)
    {
        // Rz is right trigger when right-Y has its own axis
        s.right_trigger =
            ScaleTrigger(ExtractFieldValue(payload, payload_len, lay.rz), lay.rz.logical_min, lay.rz.logical_max);
    }

    // Buttons
    u16 btn = 0;
    if (lay.button_count > 0)
    {
        u32 count = lay.button_count;
        if (count > 16)
            count = 16;
        for (u32 i = 0; i < count; ++i)
        {
            u32 bit = ExtractBitsLE(payload, payload_len, lay.button_offset_bits + i, 1);
            if (bit)
                btn |= ButtonBitFromIndex(i + 1);
        }
    }

    // Hat switch -> d-pad
    if (lay.hat.present)
    {
        i32 hat_val = ExtractFieldValue(payload, payload_len, lay.hat);
        btn |= HatToDpad(hat_val);
    }

    // Battery strength field (HID Generic Device Controls 0x06 / 0x20)
    if (lay.battery.present)
    {
        const i32 raw_batt = ExtractFieldValue(payload, payload_len, lay.battery);
        const u8 pct = ScaleBatteryPercent(raw_batt, lay.battery.logical_min, lay.battery.logical_max);
        GamepadBatteryInfo& bi = g_slots[slot].battery;
        if (bi.type == GamepadBatteryType::Wired || bi.type == GamepadBatteryType::Disconnected)
            bi.type = GamepadBatteryType::Nimh;
        bi.percent = pct;
        bi.level = GamepadBatteryLevelFromPercent(pct);
    }

    s.buttons = btn;
    ++g_slots[slot].packet_number;
}

bool GamepadGetState(u32 slot, GamepadSlotState* out)
{
    if (slot >= kGamepadMaxSlots || out == nullptr)
        return false;
    SlotGuard guard(g_slots[slot].lock);
    if (!g_slots[slot].connected)
        return false;
    out->packet_number = g_slots[slot].packet_number;
    out->pad = g_slots[slot].state;
    return true;
}

bool GamepadGetCapabilities(u32 slot, GamepadCapabilities* out)
{
    if (slot >= kGamepadMaxSlots || out == nullptr)
        return false;
    SlotGuard guard(g_slots[slot].lock);
    if (!g_slots[slot].connected)
        return false;
    *out = {};
    out->type = 1;     // XINPUT_DEVTYPE_GAMEPAD
    out->sub_type = 1; // XINPUT_DEVSUBTYPE_GAMEPAD
    // Force feedback is advertised exactly when a rumble transport is
    // bound (xHCI binds Interrupt-OUT or HID SET_REPORT for every
    // gamepad it brings up), so XInputGetCapabilities never promises
    // vibration that GamepadSetRumble cannot deliver.
    if (g_slots[slot].rumble_fn != nullptr)
    {
        out->flags = kGamepadCapsFfbSupported;
        out->left_motor = 255;
        out->right_motor = 255;
    }
    // Report which axes/buttons the layout has
    const HidGamepadLayout& lay = g_slots[slot].layout;
    GamepadState& g = out->gamepad;
    if (lay.x.present)
        g.thumb_lx = static_cast<i16>(-1);
    if (lay.y.present)
        g.thumb_ly = static_cast<i16>(-1);
    if (lay.rx.present || lay.z.present)
        g.thumb_rx = static_cast<i16>(-1);
    if (lay.ry.present || lay.rz.present)
        g.thumb_ry = static_cast<i16>(-1);
    if (lay.button_count > 0)
        g.buttons = 0xFFFF;
    return true;
}

u32 GamepadGetConnectedMask()
{
    u32 mask = 0;
    for (u32 i = 0; i < kGamepadMaxSlots; ++i)
    {
        SlotGuard guard(g_slots[i].lock);
        if (g_slots[i].connected)
            mask |= (1u << i);
    }
    return mask;
}

// ---------------------------------------------------------------
// Rumble output
// ---------------------------------------------------------------

u32 GamepadEncodeRumbleReport(const HidGamepadLayout& layout, u16 left_motor, u16 right_motor, u8* out, u32 cap)
{
    if (out == nullptr)
        return 0;

    if (layout.rumble_present && layout.rumble_left.present)
    {
        const u32 payload_bytes = (layout.rumble_report_size_bits + 7u) / 8u;
        const u32 prefix = layout.rumble_report_id != 0 ? 1u : 0u;
        const u32 total = prefix + payload_bytes;
        if (payload_bytes == 0 || total > cap || total > kGamepadRumbleReportMax)
            return 0;
        for (u32 i = 0; i < total; ++i)
            out[i] = 0;
        if (prefix != 0)
            out[0] = layout.rumble_report_id;
        u8* payload = out + prefix;
        // A single-motor descriptor drives its one motor with the
        // stronger of the two requests.
        u16 left = left_motor;
        if (!layout.rumble_right.present && right_motor > left)
            left = right_motor;
        InsertBitsLE(payload, payload_bytes, layout.rumble_left.bit_offset, layout.rumble_left.bit_size,
                     MotorToField(left, layout.rumble_left));
        if (layout.rumble_right.present)
        {
            InsertBitsLE(payload, payload_bytes, layout.rumble_right.bit_offset, layout.rumble_right.bit_size,
                         MotorToField(right_motor, layout.rumble_right));
        }
        return total;
    }

    // Generic XInput-style report (Xbox 360 wired pad Interrupt-OUT):
    //   00 08 00 <left/big> <right/small> 00 00 00
    if (cap < kGamepadXInputRumbleReportBytes)
        return 0;
    for (u32 i = 0; i < kGamepadXInputRumbleReportBytes; ++i)
        out[i] = 0;
    out[1] = 0x08;
    out[3] = ScaleMotor8(left_motor);
    out[4] = ScaleMotor8(right_motor);
    return kGamepadXInputRumbleReportBytes;
}

bool GamepadBindRumbleSink(u32 slot, GamepadRumbleWriteFn fn, void* ctx)
{
    if (slot >= kGamepadMaxSlots)
        return false;
    SlotGuard guard(g_slots[slot].lock);
    if (!g_slots[slot].connected)
        return false;
    g_slots[slot].rumble_fn = fn;
    g_slots[slot].rumble_ctx = (fn != nullptr) ? ctx : nullptr;
    ++g_slots[slot].rumble_gen;
    // A new transport has never been told the motor state.
    g_slots[slot].rumble_sent_valid = false;
    return true;
}

bool GamepadSetRumble(u32 slot, u16 left_motor, u16 right_motor)
{
    if (slot >= kGamepadMaxSlots)
        return false;
    GamepadSlot& s = g_slots[slot];
    {
        SlotGuard guard(s.lock);
        if (!s.connected)
            return false;
        s.rumble_left = left_motor;
        s.rumble_right = right_motor;
    }

    // Dispatch OUTSIDE the slot spinlock: the transport blocks on USB
    // transfer events, which must never happen with the lock (and its
    // interrupt-masked critical section) held. Acquire the per-slot
    // dispatch gate so only one thread invokes fn() and updates
    // rumble_sent_* at a time, then loop until hardware matches the
    // newest commanded speeds (preventing concurrent-caller inversion).
    for (;;)
    {
        bool acquired = false;
        {
            SlotGuard guard(s.lock);
            if (!s.connected)
                return false;
            if (s.rumble_fn == nullptr)
                return true; // stored only; no transport bound
            if (!s.rumble_dispatching)
            {
                s.rumble_dispatching = true;
                acquired = true;
            }
        }
        if (acquired)
            break;
#ifdef DUETOS_HOSTED_TEST
            // Single-threaded hosted tests never contend here; keep the loop
            // library-free so test_hid_gamepad / test_driver_dma_bounds do not
            // require Threads::Threads.
#else
        duetos::sched::SchedSleepTicks(1);
#endif
    }

    struct DispatchGuard
    {
        GamepadSlot& slot_ref;
        ~DispatchGuard()
        {
            SlotGuard guard(slot_ref.lock);
            slot_ref.rumble_dispatching = false;
        }
    } dispatch_guard{s};

    for (u32 attempt = 0; attempt < 16; ++attempt)
    {
        GamepadRumbleWriteFn fn = nullptr;
        void* ctx = nullptr;
        u32 gen = 0;
        u16 want_left = 0;
        u16 want_right = 0;
        u8 report[kGamepadRumbleReportMax];
        u32 len = 0;
        {
            SlotGuard guard(s.lock);
            if (!s.connected)
                return false;
            fn = s.rumble_fn;
            ctx = s.rumble_ctx;
            gen = s.rumble_gen;
            want_left = s.rumble_left;
            want_right = s.rumble_right;
            if (fn == nullptr)
                return true; // stored only; no transport bound
            if (s.rumble_sent_valid && s.rumble_sent_left == want_left && s.rumble_sent_right == want_right)
                return true; // device already holds these speeds
            len = GamepadEncodeRumbleReport(s.layout, want_left, want_right, report, sizeof(report));
        }
        if (len == 0)
            return false;

        const bool ok = fn(ctx, report, len);

        {
            SlotGuard guard(s.lock);
            if (s.rumble_gen == gen)
            {
                s.rumble_sent_valid = ok;
                if (ok)
                {
                    s.rumble_sent_left = want_left;
                    s.rumble_sent_right = want_right;
                }
            }
        }
        if (!ok)
            return false;
    }
    return true;
}

bool GamepadGetRumble(u32 slot, u16* out_left, u16* out_right)
{
    if (slot >= kGamepadMaxSlots || out_left == nullptr || out_right == nullptr)
        return false;
    SlotGuard guard(g_slots[slot].lock);
    if (!g_slots[slot].connected)
        return false;
    *out_left = g_slots[slot].rumble_left;
    *out_right = g_slots[slot].rumble_right;
    return true;
}

bool GamepadUpdateBattery(u32 slot, GamepadBatteryType type, u8 percent)
{
    if (slot >= kGamepadMaxSlots)
        return false;
    SlotGuard guard(g_slots[slot].lock);
    if (!g_slots[slot].connected)
        return false;
    const u8 clamped = (percent > 100u) ? 100u : percent;
    GamepadBatteryInfo& bi = g_slots[slot].battery;
    bi.type = type;
    if (type == GamepadBatteryType::Disconnected)
    {
        bi.percent = 0u;
        bi.level = GamepadBatteryLevel::Empty;
    }
    else if (type == GamepadBatteryType::Wired)
    {
        bi.percent = 100u;
        bi.level = GamepadBatteryLevel::Full;
    }
    else
    {
        bi.percent = clamped;
        bi.level = GamepadBatteryLevelFromPercent(clamped);
    }
    return true;
}

bool GamepadGetBattery(u32 slot, GamepadBatteryInfo* out)
{
    if (out == nullptr)
        return false;
    *out = {GamepadBatteryType::Disconnected, GamepadBatteryLevel::Empty, 0u};
    if (slot >= kGamepadMaxSlots)
        return false;
    SlotGuard guard(g_slots[slot].lock);
    if (!g_slots[slot].connected)
        return false;
    *out = g_slots[slot].battery;
    return true;
}

// ---------------------------------------------------------------
// HID report descriptor -> gamepad layout extraction
// ---------------------------------------------------------------

bool GamepadExtractLayout(const u8* desc, u32 len, HidGamepadLayout* out)
{
    using namespace duetos::drivers::usb::hid;
    if (out == nullptr)
        return false;
    *out = {};

    // First pass: verify this is a gamepad/joystick descriptor
    HidReportSummary summary{};
    if (!HidParseDescriptor(desc, len, &summary))
        return false;
    if (summary.primary_kind != DeviceKind::Gamepad && summary.primary_kind != DeviceKind::Joystick)
        return false;

    // Second pass: walk the descriptor manually to record per-field
    // bit offsets. This is a simplified walk that handles the
    // common gamepad descriptor patterns.
    u16 usage_page = 0;
    u16 usage = 0;
    u8 report_id = 0;
    i32 logical_min = 0;
    i32 logical_max = 0;
    u32 report_size = 0;
    u32 report_count = 0;
    u32 bit_offset = 0;
    u32 usage_stack[32] = {};
    u32 usage_stack_top = 0;
    // Input report ID in effect at the first Input item. `report_id`
    // keeps moving as the walk reaches later (Output / Feature)
    // report-ID items, so the layout must not record its final value.
    u8 input_report_id = 0;
    bool input_id_set = false;
    // Running Output-report bit offsets, one per distinct report ID, so
    // the motor fields of an Output report land at payload-relative
    // offsets regardless of how reports interleave in the descriptor.
    u8 out_ids[kMaxOutputReportIds] = {};
    u32 out_bits[kMaxOutputReportIds] = {};
    u32 out_count = 0;

    u32 pos = 0;
    while (pos < len)
    {
        const u8 prefix = desc[pos];
        if (prefix == 0xFE)
            break; // long item -- not supported

        const u8 size_code = prefix & 0x03;
        const u8 item_type = (prefix >> 2) & 0x03;
        const u8 item_tag = (prefix >> 4) & 0x0F;
        u32 data_size = size_code;
        if (data_size == 3)
            data_size = 4;
        if (pos + 1 + data_size > len)
            break;

        const u8* data = &desc[pos + 1];
        u32 value = 0;
        if (data_size == 1)
            value = data[0];
        else if (data_size == 2)
            value = u32(data[0]) | (u32(data[1]) << 8);
        else if (data_size == 4)
            value = u32(data[0]) | (u32(data[1]) << 8) | (u32(data[2]) << 16) | (u32(data[3]) << 24);

        i32 svalue = static_cast<i32>(value);
        if (data_size == 1 && (value & 0x80))
            svalue = static_cast<i32>(value | 0xFFFFFF00u);
        else if (data_size == 2 && (value & 0x8000))
            svalue = static_cast<i32>(value | 0xFFFF0000u);

        // Global items (type 1)
        if (item_type == 1)
        {
            switch (item_tag)
            {
            case 0:
                usage_page = static_cast<u16>(value);
                break; // Usage Page
            case 1:
                logical_min = svalue;
                break;
            case 2:
                logical_max = svalue;
                break;
            case 3:
                break; // Physical Min
            case 4:
                break; // Physical Max
            case 7:
                report_size = value;
                break;
            case 8:
                report_id = static_cast<u8>(value);
                break;
            case 9:
                // Clamp like the Rust first pass: an uncapped count drives
                // the per-field loops below for up to 2^32 iterations.
                report_count = (value > kGamepadHidMaxReportCount) ? kGamepadHidMaxReportCount : value;
                break;
            }
        }
        // Local items (type 2)
        else if (item_type == 2)
        {
            if (item_tag == 0) // Usage
            {
                if (usage_stack_top < 32)
                    usage_stack[usage_stack_top++] = value;
                usage = static_cast<u16>(value);
            }
            // Usage Min (tag 1) and Usage Max (tag 2) generate
            // a range of usages. We record the min for the button
            // field start.
            if (item_tag == 1) // Usage Minimum
            {
                usage = static_cast<u16>(value);
                usage_stack_top = 0;
            }
        }
        // Main items (type 0)
        else if (item_type == 0)
        {
            if (item_tag == 8) // Input
            {
                if (!input_id_set)
                {
                    input_report_id = report_id;
                    input_id_set = true;
                }
                const bool is_constant = (value & 0x01) != 0;
                // Widen before multiplying: report_size is an arbitrary
                // u32 from the device. Reject a layout whose Input items
                // exceed any deliverable report; past this check every
                // field offset below (bit_offset + i * report_size, with
                // i < report_count) stays under kGamepadMaxInputReportBits,
                // so the u32 arithmetic cannot wrap.
                const u64 field_bits_64 = static_cast<u64>(report_size) * static_cast<u64>(report_count);
                if (static_cast<u64>(bit_offset) + field_bits_64 > kGamepadMaxInputReportBits)
                {
                    *out = {};
                    return false;
                }
                const u32 field_bits = static_cast<u32>(field_bits_64);

                if (!is_constant && usage_page == kUsagePageGeneric)
                {
                    // Walk usage stack for axis assignments
                    for (u32 i = 0; i < report_count && i < usage_stack_top; ++i)
                    {
                        u16 u = static_cast<u16>(usage_stack[i]);
                        GamepadReportField f{};
                        f.present = true;
                        f.is_signed = (logical_min < 0);
                        f.bit_size = static_cast<u8>(report_size);
                        f.bit_offset = bit_offset + i * report_size;
                        f.logical_min = logical_min;
                        f.logical_max = logical_max;

                        switch (u)
                        {
                        case 0x30:
                            out->x = f;
                            break; // X
                        case 0x31:
                            out->y = f;
                            break; // Y
                        case 0x32:
                            out->z = f;
                            break; // Z
                        case 0x33:
                            out->rx = f;
                            break; // Rx
                        case 0x34:
                            out->ry = f;
                            break; // Ry
                        case 0x35:
                            out->rz = f;
                            break; // Rz
                        case 0x39: // Hat switch
                            out->hat = f;
                            break;
                        }
                    }
                    // Single-usage case (no stack)
                    if (usage_stack_top == 0 && report_count == 1)
                    {
                        GamepadReportField f{};
                        f.present = true;
                        f.is_signed = (logical_min < 0);
                        f.bit_size = static_cast<u8>(report_size);
                        f.bit_offset = bit_offset;
                        f.logical_min = logical_min;
                        f.logical_max = logical_max;

                        switch (usage)
                        {
                        case 0x30:
                            out->x = f;
                            break;
                        case 0x31:
                            out->y = f;
                            break;
                        case 0x32:
                            out->z = f;
                            break;
                        case 0x33:
                            out->rx = f;
                            break;
                        case 0x34:
                            out->ry = f;
                            break;
                        case 0x35:
                            out->rz = f;
                            break;
                        case 0x39:
                            out->hat = f;
                            break;
                        }
                    }
                }

                if (!is_constant && usage_page == kUsagePageButton)
                {
                    out->button_offset_bits = bit_offset;
                    out->button_count = report_count;
                }

                if (!is_constant && report_id == input_report_id && usage_page == kUsagePageGenericDevice &&
                    report_size >= 1u && report_size <= 32u)
                {
                    for (u32 i = 0; i < report_count; ++i)
                    {
                        u32 u = usage;
                        if (usage_stack_top > 0u)
                            u = (i < usage_stack_top) ? usage_stack[i] : usage_stack[usage_stack_top - 1u];
                        if (static_cast<u16>(u) == kUsageBatteryStrength && !out->battery.present)
                        {
                            out->battery.present = true;
                            out->battery.is_signed = (logical_min < 0);
                            out->battery.bit_size = static_cast<u8>(report_size);
                            out->battery.bit_offset = bit_offset + i * report_size;
                            out->battery.logical_min = logical_min;
                            out->battery.logical_max = logical_max;
                        }
                    }
                }

                bit_offset += field_bits;
                // Clear local state after Main item
                usage_stack_top = 0;
                usage = 0;
            }
            else if (item_tag == 9) // Output
            {
                const bool is_constant = (value & 0x01) != 0;
                // Saturate bit counts just past the maximum encoded report size
                // so a crafted descriptor with huge report_size * report_count
                // cannot wrap u32 back into an in-bounds offset.
                constexpr u32 kMaxOutBits = kGamepadRumbleReportMax * 8u;
                constexpr u32 kOutBitsSaturate = kMaxOutBits + 1u;
                const u64 field_bits_64 = static_cast<u64>(report_size) * static_cast<u64>(report_count);
                const u32 field_bits =
                    field_bits_64 > kOutBitsSaturate ? kOutBitsSaturate : static_cast<u32>(field_bits_64);

                u32 idx = out_count;
                for (u32 k = 0; k < out_count; ++k)
                {
                    if (out_ids[k] == report_id)
                    {
                        idx = k;
                        break;
                    }
                }
                if (idx == out_count && out_count < kMaxOutputReportIds)
                {
                    out_ids[idx] = report_id;
                    out_bits[idx] = 0;
                    ++out_count;
                }
                if (idx < out_count)
                {
                    const u32 base = out_bits[idx];
                    if (!is_constant && usage_page == kUsagePagePid && report_size >= 1 && report_size <= 32)
                    {
                        for (u32 i = 0; i < report_count && i < 16; ++i)
                        {
                            // A single Usage covering several elements
                            // repeats for each (HID 1.11 section 6.2.2.8).
                            u32 u = usage;
                            if (usage_stack_top > 0)
                                u = (i < usage_stack_top) ? usage_stack[i] : usage_stack[usage_stack_top - 1];
                            if (static_cast<u16>(u) != kPidUsageMagnitude)
                                continue;
                            const u64 f_off_64 =
                                static_cast<u64>(base) + static_cast<u64>(i) * static_cast<u64>(report_size);
                            if (f_off_64 + static_cast<u64>(report_size) > kMaxOutBits)
                                break;
                            GamepadReportField f{};
                            f.present = true;
                            f.is_signed = (logical_min < 0);
                            f.bit_size = static_cast<u8>(report_size);
                            f.bit_offset = static_cast<u32>(f_off_64);
                            f.logical_min = logical_min;
                            f.logical_max = logical_max;
                            if (!out->rumble_present)
                            {
                                out->rumble_present = true;
                                out->rumble_report_id = report_id;
                                out->rumble_left = f;
                            }
                            else if (report_id == out->rumble_report_id && !out->rumble_right.present)
                            {
                                out->rumble_right = f;
                            }
                        }
                    }
                    const u64 next_bits = static_cast<u64>(base) + static_cast<u64>(field_bits);
                    out_bits[idx] = next_bits > kOutBitsSaturate ? kOutBitsSaturate : static_cast<u32>(next_bits);
                }
                usage_stack_top = 0;
                usage = 0;
            }
            else if (item_tag == 10 || item_tag == 11 || item_tag == 12) // Collection / Feature / End Collection
            {
                // Local items do not survive any Main item (HID 1.11
                // section 6.2.2.8); without this a Usage declared before
                // a Collection or Feature leaks into the next Input / Output.
                usage_stack_top = 0;
                usage = 0;
            }
        }

        pos += 1 + data_size;
    }

    out->valid = (out->x.present || out->button_count > 0);
    out->report_id = input_id_set ? input_report_id : report_id;
    out->report_size_bits = bit_offset;
    if (out->rumble_present)
    {
        for (u32 k = 0; k < out_count; ++k)
        {
            if (out_ids[k] == out->rumble_report_id)
                out->rumble_report_size_bits = out_bits[k];
        }
    }
    return out->valid;
}

// ---------------------------------------------------------------
// Self-test
// ---------------------------------------------------------------

namespace
{

// Test double for the transport sink: records how many reports were
// dispatched and the last one's bytes.
struct RumbleCapture
{
    u32 calls;
    u32 len;
    u8 bytes[kGamepadRumbleReportMax];
    bool accept;
};

bool CaptureRumbleReport(void* ctx, const u8* report, u32 len)
{
    RumbleCapture* cap = static_cast<RumbleCapture*>(ctx);
    if (cap == nullptr || report == nullptr || len > kGamepadRumbleReportMax)
        return false;
    ++cap->calls;
    cap->len = len;
    for (u32 i = 0; i < len; ++i)
        cap->bytes[i] = report[i];
    return cap->accept;
}

} // namespace

void GamepadSelfTest()
{
#ifndef DUETOS_HOSTED_TEST
    arch::SerialWrite("[gamepad-selftest] starting\n");
#endif

    // Test 1: connect / disconnect
    {
        HidGamepadLayout lay{};
        lay.valid = true;
        lay.x.present = true;
        lay.x.is_signed = true;
        lay.x.bit_size = 8;
        lay.x.bit_offset = 0;
        lay.x.logical_min = -128;
        lay.x.logical_max = 127;
        lay.button_offset_bits = 32;
        lay.button_count = 10;

        u32 s = GamepadConnect(&lay);
        GP_ASSERT(s < kGamepadMaxSlots, "connect should succeed");
        GP_ASSERT(GamepadGetConnectedMask() & (1u << s), "connected mask should include slot");
        GamepadDisconnect(s);
        GP_ASSERT(!(GamepadGetConnectedMask() & (1u << s)), "disconnected slot should be cleared");
    }

    // Test 2: inject + read round-trip
    {
        HidGamepadLayout lay{};
        lay.valid = true;
        // 8-bit X at bit 0, 8-bit Y at bit 8
        lay.x = {true, true, 8, 0, -128, 127};
        lay.y = {true, true, 8, 8, -128, 127};
        // 10 buttons at bit 32
        lay.button_offset_bits = 32;
        lay.button_count = 10;

        u32 s = GamepadConnect(&lay);
        GP_ASSERT(s < kGamepadMaxSlots, "connect for inject test");

        // Report: X=64, Y=0, padding=0x00, padding=0x00,
        //         buttons = bit 0 (A) + bit 2 (X) set
        u8 report[6] = {64, 0, 0, 0, 0x05, 0x00};
        GamepadInjectReport(s, report, 6);

        GamepadSlotState state{};
        bool ok = GamepadGetState(s, &state);
        GP_ASSERT(ok, "GetState should succeed after inject");
        GP_ASSERT(state.packet_number == 1, "packet number should be 1");
        GP_ASSERT(state.pad.thumb_lx > 0, "X=64 should map to positive thumb_lx");
        GP_ASSERT((state.pad.buttons & kGamepadA) != 0, "button 1 -> A");
        GP_ASSERT((state.pad.buttons & kGamepadX) != 0, "button 3 -> X");
        GP_ASSERT((state.pad.buttons & kGamepadB) == 0, "button 2 not set");

        GamepadDisconnect(s);
    }

    // Test 3: not-connected read fails
    {
        GamepadSlotState state{};
        bool ok = GamepadGetState(0, &state);
        // Slot 0 should be free after the above disconnect
        GP_ASSERT(!ok, "GetState on unconnected slot should fail");
    }

    // Test 4: layout extraction on a synthetic gamepad descriptor
    {
        // Minimal gamepad descriptor:
        //   Usage Page (Generic Desktop)
        //   Usage (Gamepad)
        //   Collection (Application)
        //     Usage Page (Button)
        //     Usage Minimum (1)
        //     Usage Maximum (10)
        //     Logical Minimum (0)
        //     Logical Maximum (1)
        //     Report Count (10)
        //     Report Size (1)
        //     Input (Data,Var,Abs)
        //     Report Count (1)
        //     Report Size (6)
        //     Input (Cnst)          -- padding
        //     Usage Page (Generic Desktop)
        //     Usage (X)
        //     Usage (Y)
        //     Logical Minimum (-128)
        //     Logical Maximum (127)
        //     Report Size (8)
        //     Report Count (2)
        //     Input (Data,Var,Abs)
        //   End Collection
        static const u8 desc[] = {
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x05, // Usage (Gamepad)
            0xA1, 0x01, // Collection (Application)
            0x05, 0x09, //   Usage Page (Button)
            0x19, 0x01, //   Usage Minimum (1)
            0x29, 0x0A, //   Usage Maximum (10)
            0x15, 0x00, //   Logical Minimum (0)
            0x25, 0x01, //   Logical Maximum (1)
            0x95, 0x0A, //   Report Count (10)
            0x75, 0x01, //   Report Size (1)
            0x81, 0x02, //   Input (Data,Var,Abs)
            0x95, 0x01, //   Report Count (1)
            0x75, 0x06, //   Report Size (6)
            0x81, 0x01, //   Input (Cnst) -- padding
            0x05, 0x01, //   Usage Page (Generic Desktop)
            0x09, 0x30, //   Usage (X)
            0x09, 0x31, //   Usage (Y)
            0x15, 0x80, //   Logical Minimum (-128)
            0x25, 0x7F, //   Logical Maximum (127)
            0x75, 0x08, //   Report Size (8)
            0x95, 0x02, //   Report Count (2)
            0x81, 0x02, //   Input (Data,Var,Abs)
            0xC0,       // End Collection
        };

        HidGamepadLayout lay{};
        bool ok = GamepadExtractLayout(desc, sizeof(desc), &lay);
        GP_ASSERT(ok, "layout extraction should succeed");
        GP_ASSERT(lay.valid, "layout should be valid");
        GP_ASSERT(lay.button_count == 10, "should find 10 buttons");
        GP_ASSERT(lay.button_offset_bits == 0, "buttons at bit 0");
        GP_ASSERT(lay.x.present, "X axis should be present");
        GP_ASSERT(lay.y.present, "Y axis should be present");
        GP_ASSERT(lay.x.bit_offset == 16, "X at bit 16 (after 10 btn + 6 pad)");
        GP_ASSERT(lay.y.bit_offset == 24, "Y at bit 24");
        GP_ASSERT(lay.x.bit_size == 8, "X is 8-bit");
        GP_ASSERT(lay.x.logical_min == -128, "X min -128");
        GP_ASSERT(lay.x.logical_max == 127, "X max 127");
    }

    // Test 5: rumble -- generic XInput-style encoding, sink dispatch,
    // redundant-write suppression, caps advertisement, and teardown.
    {
        HidGamepadLayout lay{};
        lay.valid = true;
        lay.x = {true, true, 8, 0, -128, 127};
        lay.button_offset_bits = 16;
        lay.button_count = 4;

        u8 enc[kGamepadRumbleReportMax];
        const u32 enc_len = GamepadEncodeRumbleReport(lay, 0xFFFF, 0x8000, enc, sizeof(enc));
        GP_ASSERT(enc_len == 8, "generic rumble report is 8 bytes");
        GP_ASSERT(enc[0] == 0x00 && enc[1] == 0x08 && enc[2] == 0x00, "generic rumble header 00 08 00");
        GP_ASSERT(enc[3] == 0xFF && enc[4] == 0x80, "generic rumble motors scale 16->8 bit");
        GP_ASSERT(enc[5] == 0 && enc[6] == 0 && enc[7] == 0, "generic rumble tail zero");
        GP_ASSERT(GamepadEncodeRumbleReport(lay, 1, 1, enc, 7) == 0, "short buffer rejected");

        const u32 s = GamepadConnect(&lay);
        GP_ASSERT(s < kGamepadMaxSlots, "connect for rumble test");
        RumbleCapture cap{};
        cap.accept = true;

        GamepadCapabilities caps{};
        GP_ASSERT(GamepadGetCapabilities(s, &caps), "caps before bind");
        GP_ASSERT(caps.flags == 0 && caps.left_motor == 0, "no FFB advertised without a sink");

        GP_ASSERT(GamepadSetRumble(s, 0x1234, 0x4321), "set rumble with no sink stores");
        u16 got_l = 0;
        u16 got_r = 0;
        GP_ASSERT(GamepadGetRumble(s, &got_l, &got_r), "get rumble");
        GP_ASSERT(got_l == 0x1234 && got_r == 0x4321, "stored speeds read back");
        GP_ASSERT(cap.calls == 0, "nothing dispatched before bind");

        GP_ASSERT(GamepadBindRumbleSink(s, CaptureRumbleReport, &cap), "bind sink");
        GP_ASSERT(GamepadGetCapabilities(s, &caps), "caps after bind");
        GP_ASSERT(caps.flags == kGamepadCapsFfbSupported, "FFB advertised with a sink");
        GP_ASSERT(caps.left_motor == 255 && caps.right_motor == 255, "motor depth 255");

        GP_ASSERT(GamepadSetRumble(s, 0xFFFF, 0x8000), "set rumble dispatches");
        GP_ASSERT(cap.calls == 1 && cap.len == 8, "one 8-byte report dispatched");
        GP_ASSERT(cap.bytes[3] == 0xFF && cap.bytes[4] == 0x80, "dispatched motor bytes");
        GP_ASSERT(GamepadSetRumble(s, 0xFFFF, 0x8000), "repeat set succeeds");
        GP_ASSERT(cap.calls == 1, "unchanged speeds are not re-sent");
        GP_ASSERT(GamepadSetRumble(s, 0, 0), "stop rumble");
        GP_ASSERT(cap.calls == 2 && cap.bytes[3] == 0 && cap.bytes[4] == 0, "stop report all-zero motors");
        GP_ASSERT(GamepadGetRumble(s, &got_l, &got_r) && got_l == 0 && got_r == 0, "stopped speeds read back");

        cap.accept = false;
        GP_ASSERT(!GamepadSetRumble(s, 0x4000, 0x4000), "transport failure is reported");
        GP_ASSERT(GamepadGetRumble(s, &got_l, &got_r) && got_l == 0x4000, "command stored despite failure");
        cap.accept = true;
        GP_ASSERT(GamepadSetRumble(s, 0x4000, 0x4000) && cap.calls == 4, "failed write is retried, not suppressed");

        GamepadDisconnect(s);
        GP_ASSERT(!GamepadSetRumble(s, 1, 1), "set rumble on disconnected slot fails");
        GP_ASSERT(!GamepadGetRumble(s, &got_l, &got_r), "get rumble on disconnected slot fails");
        GP_ASSERT(!GamepadBindRumbleSink(s, CaptureRumbleReport, &cap), "bind on disconnected slot fails");
        GP_ASSERT(!GamepadSetRumble(kGamepadMaxSlots, 1, 1), "bad slot rejected");

        const u32 s2 = GamepadConnect(&lay);
        GP_ASSERT(s2 < kGamepadMaxSlots, "reconnect after rumble teardown");
        const u32 calls_before = cap.calls;
        GP_ASSERT(GamepadGetCapabilities(s2, &caps) && caps.flags == 0, "reconnected slot has no inherited sink");
        GP_ASSERT(GamepadSetRumble(s2, 0xFFFF, 0xFFFF), "reconnected slot stores only");
        GP_ASSERT(cap.calls == calls_before, "disconnect cleared the transport");
        GamepadDisconnect(s2);
    }

    // Test 6: descriptor-driven rumble layout (PID Magnitude Output
    // fields under Report ID 5) + exact encoded bytes.
    {
        static const u8 desc[] = {
            0x05, 0x01,       // Usage Page (Generic Desktop)
            0x09, 0x05,       // Usage (Gamepad)
            0xA1, 0x01,       // Collection (Application)
            0x05, 0x09,       //   Usage Page (Button)
            0x19, 0x01,       //   Usage Minimum (1)
            0x29, 0x0A,       //   Usage Maximum (10)
            0x15, 0x00,       //   Logical Minimum (0)
            0x25, 0x01,       //   Logical Maximum (1)
            0x95, 0x0A,       //   Report Count (10)
            0x75, 0x01,       //   Report Size (1)
            0x81, 0x02,       //   Input (Data,Var,Abs)
            0x95, 0x01,       //   Report Count (1)
            0x75, 0x06,       //   Report Size (6)
            0x81, 0x01,       //   Input (Cnst) -- padding
            0x05, 0x01,       //   Usage Page (Generic Desktop)
            0x09, 0x30,       //   Usage (X)
            0x09, 0x31,       //   Usage (Y)
            0x15, 0x80,       //   Logical Minimum (-128)
            0x25, 0x7F,       //   Logical Maximum (127)
            0x75, 0x08,       //   Report Size (8)
            0x95, 0x02,       //   Report Count (2)
            0x81, 0x02,       //   Input (Data,Var,Abs)
            0x85, 0x05,       //   Report ID (5) -- Output report
            0x05, 0x0F,       //   Usage Page (Physical Interface Device)
            0x09, 0x70,       //   Usage (Magnitude)
            0x09, 0x70,       //   Usage (Magnitude)
            0x15, 0x00,       //   Logical Minimum (0)
            0x26, 0xFF, 0x00, // Logical Maximum (255)
            0x75, 0x08,       //   Report Size (8)
            0x95, 0x02,       //   Report Count (2)
            0x91, 0x02,       //   Output (Data,Var,Abs)
            0xC0,             // End Collection
        };
        HidGamepadLayout lay{};
        GP_ASSERT(GamepadExtractLayout(desc, sizeof(desc), &lay), "layout with Output items extracts");
        GP_ASSERT(lay.report_id == 0, "input report ID unaffected by the later Output report ID");
        GP_ASSERT(lay.rumble_present, "PID Magnitude Output fields found");
        GP_ASSERT(lay.rumble_report_id == 5, "rumble report ID 5");
        GP_ASSERT(lay.rumble_report_size_bits == 16, "rumble payload is 16 bits");
        GP_ASSERT(lay.rumble_left.bit_offset == 0 && lay.rumble_right.bit_offset == 8, "motor field offsets");
        u8 enc[kGamepadRumbleReportMax];
        const u32 n = GamepadEncodeRumbleReport(lay, 0xFFFF, 0x8000, enc, sizeof(enc));
        GP_ASSERT(n == 3, "ID byte + 2 motor bytes");
        GP_ASSERT(enc[0] == 0x05 && enc[1] == 0xFF && enc[2] == 0x80, "descriptor-driven report bytes");
    }

    // Test 7: battery plumbing -- wired default, HID Generic Device Controls
    // (0x06) / Battery Strength (0x20) descriptor extraction, dynamic level
    // decode from reports, explicit GamepadUpdateBattery, and disconnect reset.
    {
        static const u8 batt_desc[] = {
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x05, // Usage (Gamepad)
            0xA1, 0x01, // Collection (Application)
            0x05, 0x09, //   Usage Page (Button)
            0x19, 0x01, //   Usage Minimum (1)
            0x29, 0x08, //   Usage Maximum (8)
            0x15, 0x00, //   Logical Minimum (0)
            0x25, 0x01, //   Logical Maximum (1)
            0x95, 0x08, //   Report Count (8)
            0x75, 0x01, //   Report Size (1)
            0x81, 0x02, //   Input (Data,Var,Abs) -- buttons @ bit 0
            0x05, 0x06, //   Usage Page (Generic Device Controls)
            0x09, 0x20, //   Usage (Battery Strength)
            0x15, 0x00, //   Logical Minimum (0)
            0x25, 0x64, //   Logical Maximum (100)
            0x75, 0x08, //   Report Size (8)
            0x95, 0x01, //   Report Count (1)
            0x81, 0x02, //   Input (Data,Var,Abs) -- battery @ bit 8
            0xC0,       // End Collection
        };
        HidGamepadLayout lay{};
        GP_ASSERT(GamepadExtractLayout(batt_desc, sizeof(batt_desc), &lay), "battery gamepad layout extracts");
        GP_ASSERT(lay.battery.present && lay.battery.bit_offset == 8 && lay.battery.bit_size == 8,
                  "battery field at bit 8");
        GP_ASSERT(lay.battery.logical_min == 0 && lay.battery.logical_max == 100, "battery range 0..100");

        const u32 s = GamepadConnect(&lay);
        GP_ASSERT(s < kGamepadMaxSlots, "connect wireless battery pad");
        GamepadBatteryInfo bi{};
        GP_ASSERT(GamepadGetBattery(s, &bi) && bi.type == GamepadBatteryType::Nimh &&
                      bi.level == GamepadBatteryLevel::Full,
                  "battery-capable pad initializes Nimh/Full");

        const u8 r_low[2] = {0x00, 20u};
        GamepadInjectReport(s, r_low, sizeof(r_low));
        GP_ASSERT(GamepadGetBattery(s, &bi) && bi.percent == 20u && bi.level == GamepadBatteryLevel::Low,
                  "20% report -> Low");

        const u8 r_med[2] = {0x00, 55u};
        GamepadInjectReport(s, r_med, sizeof(r_med));
        GP_ASSERT(GamepadGetBattery(s, &bi) && bi.percent == 55u && bi.level == GamepadBatteryLevel::Medium,
                  "55% report -> Medium");

        const u8 r_empty[2] = {0x00, 0u};
        GamepadInjectReport(s, r_empty, sizeof(r_empty));
        GP_ASSERT(GamepadGetBattery(s, &bi) && bi.percent == 0u && bi.level == GamepadBatteryLevel::Empty,
                  "0% report -> Empty");

        GP_ASSERT(GamepadUpdateBattery(s, GamepadBatteryType::Alkaline, 88u), "explicit battery update");
        GP_ASSERT(GamepadGetBattery(s, &bi) && bi.type == GamepadBatteryType::Alkaline &&
                      bi.level == GamepadBatteryLevel::Full && bi.percent == 88u,
                  "Alkaline 88% -> Full");

        GamepadDisconnect(s);
        GP_ASSERT(!GamepadGetBattery(s, &bi) && bi.type == GamepadBatteryType::Disconnected &&
                      bi.level == GamepadBatteryLevel::Empty,
                  "disconnected pad reports Disconnected/Empty");
    }

#ifndef DUETOS_HOSTED_TEST
    arch::SerialWrite("[gamepad-selftest] PASS\n");
#endif
}

} // namespace duetos::drivers::input
