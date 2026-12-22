#include "drivers/virtio/virtio.h"
#include "drivers/virtio/virtio_pci.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "drivers/input/held_keys.h"
#include "drivers/input/hid_keyboard.h"
#include "drivers/input/pointer_abs.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/irq_poll_gate.h"
#include "drivers/net/wireless_watch.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

/*
 * virtio-input — paravirtualised keyboard (virtio 1.0 §5.8).
 *
 * Two virtqueues: eventq (0, device → driver: input events) and
 * statusq (1, driver → device: LED / force-feedback). v0 wires the
 * eventq keyboard path only — statusq is not installed (no LED /
 * FF consumer in tree) and pointer events are GAPped (see below).
 *
 * The eventq carries a stream of `virtio_input_event` records, one
 * per used-ring buffer (§5.8.6.2). Each is the exact Linux evdev
 * shape: {type, code, value}. For a keyboard the device emits
 * EV_KEY records (type 1) whose `code` is a Linux keycode and
 * whose `value` is 1 (press) / 0 (release) / 2 (autorepeat), each
 * followed by an EV_SYN (type 0) frame terminator we ignore.
 *
 * Linux keycodes for the AT 101/104 block (1..0x58) are
 * numerically identical to PS/2 set-1 scancodes by historical
 * design, so the printable path reuses the SAME active PS/2 keymap
 * the PS/2 and USB-HID keyboard decoders use — one source of truth
 * for layout (CLAUDE.md rule 6). Decoded `KeyEvent`s go through
 * `HidKeyboardDeliverEvent`, the same delivery step (prompt capture,
 * then the kernel input queue) xHCI HID / Bluetooth HID use.
 *
 * Pointer devices (virtio-mouse) are decoded too: EV_REL deltas
 * (REL_X / REL_Y / REL_WHEEL) and the mouse-button EV_KEY codes
 * (BTN_LEFT / RIGHT / MIDDLE / SIDE / EXTRA) accumulate across a
 * frame and flush as one `MousePacket` on the EV_SYN terminator,
 * through `MouseInjectPacket` — the same kernel pointer queue
 * PS/2 / xHCI-HID mice feed (CLAUDE.md rule 6, one source of
 * truth).
 *
 * Tablets (virtio-tablet) advertise EV_ABS axes ABS_X / ABS_Y that
 * carry absolute device coordinates rather than deltas. `MousePacket`
 * can carry a position (`absolute`, `abs_x`, `abs_y`; USB tablets use
 * it), but this decoder still converts absolute axes into deltas at
 * the driver boundary: it remembers the last raw
 * ABS_X / ABS_Y per device and the next frame's packet carries
 * `dx = curr - last`. The first frame after an EV_ABS axis appears
 * anchors the baseline and emits no movement (so a freshly attached
 * tablet doesn't fling the cursor to (0,0)). End-user behaviour
 * matches QEMU `-device virtio-tablet`: host motion drives guest
 * cursor 1:1, the host releases its pointer grab once it sees the
 * guest read EV_ABS.
 *
 * GAP: single device — a second virtio-input function is rejected
 * (matches virtio-console's v0 stance).
 *
 * Context: kernel. Probe runs at boot (no IRQ); a dedicated task per
 * device drains the eventq when its MSI-X vector fires
 * (drivers/irq_poll_gate.h), or every tick when no vector was bound.
 */

namespace duetos::drivers::virtio
{

namespace
{

using duetos::drivers::input::KeyEvent;
using duetos::drivers::input::MouseInjectPacket;
using duetos::drivers::input::MousePacket;
namespace input = duetos::drivers::input;
namespace driver_lifetime = duetos::drivers::net;

// evdev event types (linux/input-event-codes.h).
inline constexpr u16 kEvSyn = 0x00;
inline constexpr u16 kEvKey = 0x01;
inline constexpr u16 kEvRel = 0x02;
inline constexpr u16 kEvAbs = 0x03;

// evdev relative axes.
inline constexpr u16 kRelX = 0x00;
inline constexpr u16 kRelY = 0x01;
inline constexpr u16 kRelWheel = 0x08;

// evdev absolute axes. ABS_X / ABS_Y carry tablet coordinates in
// the device-supplied range (queried via virtio config-space
// ID_ABS_INFO §5.8.5 — we don't need the range to compute deltas).
inline constexpr u16 kAbsX = 0x00;
inline constexpr u16 kAbsY = 0x01;

// evdev mouse-button keycodes. BTN_* codes start at 0x100; any
// EV_KEY whose code is in this range is pointer-domain, not a
// keyboard key, and never reaches the keymap.
inline constexpr u16 kBtnFirst = 0x100;
inline constexpr u16 kBtnLeft = 0x110;
inline constexpr u16 kBtnRight = 0x111;
inline constexpr u16 kBtnMiddle = 0x112;
inline constexpr u16 kBtnSide = 0x113;
inline constexpr u16 kBtnExtra = 0x114;

// evdev modifier keycodes.
inline constexpr u16 kKeyLeftCtrl = 29;
inline constexpr u16 kKeyRightCtrl = 97;
inline constexpr u16 kKeyLeftShift = 42;
inline constexpr u16 kKeyRightShift = 54;
inline constexpr u16 kKeyLeftAlt = 56;
inline constexpr u16 kKeyRightAlt = 100;
inline constexpr u16 kKeyLeftMeta = 125;
inline constexpr u16 kKeyRightMeta = 126;
inline constexpr u16 kKeyCapsLock = virtio_irq_contract::kKeyCapsLock;
inline constexpr u16 kKeyNumLock = virtio_irq_contract::kKeyNumLock;
inline constexpr u16 kKeyScrollLock = virtio_irq_contract::kKeyScrollLock;

// virtio-input config-space selects (§5.8.5) — we only read NAME
// for an honest boot-log sentinel.
inline constexpr u8 kCfgIdName = 0x01;

struct virtio_input_event
{
    u16 type;
    u16 code;
    u32 value;
};

struct InputState
{
    bool attached;
    bool up;
    bool stsq_up;
    u8 irq_vector;
    u8 led_mask;
    bool shift;
    bool ctrl;
    bool alt;
    bool meta;
    bool caps_lock;
    bool num_lock;
    bool scroll_lock;
    input::HeldKeys held_keys; // by evdev code
    // Pointer accumulator. dx/dy/dz collect EV_REL deltas within a
    // frame and reset on flush; buttons hold level state (evdev
    // reports a button only on its press/release edge). EV_ABS axes
    // (virtio-tablet) are converted to deltas via last_abs_{x,y};
    // the first EV_ABS sighting anchors the baseline (abs_seen)
    // without emitting a packet, so a freshly attached tablet
    // doesn't fling the cursor.
    i32 ptr_dx;
    i32 ptr_dy;
    i32 ptr_dz;
    u8 ptr_buttons;
    bool ptr_dirty; // a pointer event arrived since the last EV_SYN
    i32 last_abs_x;
    i32 last_abs_y;
    bool abs_seen_x;
    bool abs_seen_y;
    VirtioPciLayout layout;
    VirtioQueue evtq;
    VirtioQueue stsq;
    sync::SpinLock vq_lock;
    irq_poll::Gate poll_gate; // evt worker sleep; signalled by the MSI-X handler
    driver_lifetime::DriverWorkerLease poll_worker;
    mm::PhysAddr evt_buf_phys;
    u8* evt_buf_virt;
    // DMA identity the event/status page is mapped in (captured at
    // allocation: VirtioPciParkUnclaimed clears layout.dma_device before the
    // page is freed). Non-owning.
    mm::DmaDevice* evt_buf_dma;
    u32 stsq_inflight;
    u64 events_seen;
    u64 status_sent;
    u64 irq_notifications;
};

constinit InputState g_inputs[virtio_irq_contract::kMaxVirtioInputDevices] = {};
InputState& g_input = g_inputs[0];
constinit u8 g_shared_led_mask = 0;
inline constexpr u16 kNumEvtSlots = 16;
inline constexpr u32 kEvtRecBytes = sizeof(virtio_input_event); // 8
inline constexpr u32 kStsBufOffset = 256;                       // statusq records live at +256 in the shared 4 KiB page
inline constexpr u32 kEvtPollBudget = 32;
inline constexpr u32 kInputJoinBudgetTicks = 200;

// Self-test capture seam — when armed, decoded KeyEvents land in
// g_cap_buf instead of the live input queue so the boot self-test
// proves the evdev→KeyEvent chain without phantom keystrokes.
constinit bool g_cap_active = false;
constinit KeyEvent g_cap_buf[16] = {};
constinit u32 g_cap_count = 0;
constinit MousePacket g_cap_mouse_buf[8] = {};
constinit u32 g_cap_mouse_count = 0;
constinit virtio_irq_contract::InputStatusEvent g_cap_sts_buf[16] = {};
constinit u32 g_cap_sts_count = 0;

void EmitEvent(const KeyEvent& ev)
{
    if (g_cap_active)
    {
        const u32 cap = sizeof(g_cap_buf) / sizeof(g_cap_buf[0]);
        if (g_cap_count < cap)
            g_cap_buf[g_cap_count++] = ev;
        return;
    }
    ::duetos::drivers::input::HidKeyboardDeliverEvent(ev); // offers the key to an open prompt first
}

void EmitMouse(const MousePacket& p)
{
    if (g_cap_active)
    {
        const u32 cap = sizeof(g_cap_mouse_buf) / sizeof(g_cap_mouse_buf[0]);
        if (g_cap_mouse_count < cap)
            g_cap_mouse_buf[g_cap_mouse_count++] = p;
        return;
    }
    MouseInjectPacket(p);
}

u8 ModMask(const InputState& dev)
{
    u8 m = 0;
    if (dev.shift)
        m |= input::kKeyModShift;
    if (dev.ctrl)
        m |= input::kKeyModCtrl;
    if (dev.alt)
        m |= input::kKeyModAlt;
    if (dev.meta)
        m |= input::kKeyModMeta;
    const u8 leds = __atomic_load_n(&g_shared_led_mask, __ATOMIC_ACQUIRE);
    if ((leds & virtio_irq_contract::kLedBitCapsLock) != 0)
        m |= input::kKeyModCapsLock;
    return m;
}

// Returns true and updates modifier/lock state if `code` is a modifier or
// lock key. Held modifiers (Shift/Ctrl/Alt/Meta) are tracked per device slot
// so concurrent poll threads cannot race and slot 1+ keyboards do not depend
// on slot 0. Lock keys (Caps/Num/Scroll Lock) toggle the atomic shared LED
// mask strictly on initial key press (value == 1) and fan out over statusq.
bool HandleModifier(InputState& dev, u16 code, u32 key_value)
{
    const bool pressed = (key_value != 0);
    switch (code)
    {
    case kKeyLeftCtrl:
    case kKeyRightCtrl:
        dev.ctrl = pressed;
        return true;
    case kKeyLeftShift:
    case kKeyRightShift:
        dev.shift = pressed;
        return true;
    case kKeyLeftAlt:
    case kKeyRightAlt:
        dev.alt = pressed;
        return true;
    case kKeyLeftMeta:
    case kKeyRightMeta:
        dev.meta = pressed;
        return true;
    case kKeyCapsLock:
    case kKeyNumLock:
    case kKeyScrollLock:
    {
        u8 before = __atomic_load_n(&g_shared_led_mask, __ATOMIC_ACQUIRE);
        for (;;)
        {
            u8 next = before;
            if (!virtio_irq_contract::ApplyLockKeyToggle(before, code, key_value, &next))
                return false;
            if (next == before)
                return true;
            if (__atomic_compare_exchange_n(&g_shared_led_mask, &before, next, false, __ATOMIC_ACQ_REL,
                                            __ATOMIC_ACQUIRE))
            {
                dev.led_mask = next;
                dev.caps_lock = (next & virtio_irq_contract::kLedBitCapsLock) != 0;
                dev.num_lock = (next & virtio_irq_contract::kLedBitNumLock) != 0;
                dev.scroll_lock = (next & virtio_irq_contract::kLedBitScrollLock) != 0;
                (void)VirtioInputSetLeds(next);
                return true;
            }
        }
    }
    default:
        return false;
    }
}

// Translate one evdev keycode to a KeyEvent.code. Printable keys
// (code in the AT block) index the active PS/2 keymap directly —
// the evdev code IS the set-1 scancode there. Returns kKeyNone for
// a code this v0 does not map (caller drops it).
u16 EvdevToKeyCode(const InputState& dev, u16 code)
{
    switch (code)
    {
    case 1:
        return u16(input::kKeyEsc);
    case 103:
        return u16(input::kKeyArrowUp);
    case 108:
        return u16(input::kKeyArrowDown);
    case 105:
        return u16(input::kKeyArrowLeft);
    case 106:
        return u16(input::kKeyArrowRight);
    case 102:
        return u16(input::kKeyHome);
    case 107:
        return u16(input::kKeyEnd);
    case 104:
        return u16(input::kKeyPageUp);
    case 109:
        return u16(input::kKeyPageDown);
    case 110:
        return u16(input::kKeyInsert);
    case 111:
        return u16(input::kKeyDelete);
    case 59:
    case 60:
    case 61:
    case 62:
    case 63:
    case 64:
    case 65:
    case 66:
    case 67:
    case 68: // F1..F10
        return u16(input::kKeyF1 + (code - 59));
    case 87:
        return u16(input::kKeyF11);
    case 88:
        return u16(input::kKeyF12);
    default:
        break;
    }
    // AT 101/104 printable block: evdev code == set-1 scancode.
    // The active PS/2 map already encodes Enter '\n' / Backspace
    // '\b' / Tab '\t' / Space ' ' at the right slots, which equal
    // kKeyEnter / kKeyBackspace / kKeyTab respectively.
    if (code < 0x59)
    {
        const char* tbl = dev.shift ? input::Ps2KeyboardActiveUpperMap() : input::Ps2KeyboardActiveLowerMap();
        const char ch = tbl[code];
        if (ch != 0)
            return u16(static_cast<u8>(ch));
    }
    return u16(input::kKeyNone);
}

// Accumulate one EV_REL delta into the frame's pending packet.
// evdev sign conventions already match MousePacket: REL_Y positive
// = down (screen-space), REL_WHEEL positive = scroll up. REL_HWHEEL
// and other axes have no MousePacket field and are dropped (mirrors
// the USB-HID horizontal-tilt stance).
void HandleRel(InputState& dev, u16 code, i32 delta)
{
    switch (code)
    {
    case kRelX:
        dev.ptr_dx = input::SaturatingAddI32(dev.ptr_dx, delta);
        break;
    case kRelY:
        dev.ptr_dy = input::SaturatingAddI32(dev.ptr_dy, delta);
        break;
    case kRelWheel:
        dev.ptr_dz = input::SaturatingAddI32(dev.ptr_dz, delta);
        break;
    default:
        return; // unmapped axis — no frame activity
    }
    dev.ptr_dirty = true;
}

// Convert one EV_ABS axis report into the frame's accumulator. The
// first sighting of an axis stores its raw value as the baseline
// without contributing to the packet; subsequent reports turn into
// (curr - last) deltas. evdev's ABS_Y sign convention matches
// MousePacket: positive = down. Axes other than ABS_X / ABS_Y
// (multitouch slots, tilt, pressure) have no MousePacket field
// today and are dropped here — the USB-HID stance for the same
// classes.
void HandleAbs(InputState& dev, u16 code, i32 value)
{
    switch (code)
    {
    case kAbsX:
        if (dev.abs_seen_x)
        {
            dev.ptr_dx = input::ClampToI32(static_cast<i64>(dev.ptr_dx) + value - dev.last_abs_x);
            dev.ptr_dirty = true;
        }
        else
        {
            dev.abs_seen_x = true;
        }
        dev.last_abs_x = value;
        break;
    case kAbsY:
        if (dev.abs_seen_y)
        {
            dev.ptr_dy = input::ClampToI32(static_cast<i64>(dev.ptr_dy) + value - dev.last_abs_y);
            dev.ptr_dirty = true;
        }
        else
        {
            dev.abs_seen_y = true;
        }
        dev.last_abs_y = value;
        break;
    default:
        return;
    }
}

// Update level-state for a mouse button (BTN_* EV_KEY code). Unknown
// BTN_* codes (joystick / tool) are pointer-domain but unmapped, so
// they neither toggle a button nor leak into the keymap.
void HandleButton(InputState& dev, u16 code, bool down)
{
    u8 bit = 0;
    switch (code)
    {
    case kBtnLeft:
        bit = input::kMouseButtonLeft;
        break;
    case kBtnRight:
        bit = input::kMouseButtonRight;
        break;
    case kBtnMiddle:
        bit = input::kMouseButtonMiddle;
        break;
    case kBtnSide:
        bit = input::kMouseButton4;
        break;
    case kBtnExtra:
        bit = input::kMouseButton5;
        break;
    default:
        return;
    }
    if (down)
        dev.ptr_buttons |= bit;
    else
        dev.ptr_buttons &= static_cast<u8>(~bit);
    dev.ptr_dirty = true;
}

// EV_SYN terminator: emit one MousePacket if any pointer event
// arrived this frame. Deltas reset; button level-state persists.
void FlushPointer(InputState& dev)
{
    if (!dev.ptr_dirty)
        return;
    MousePacket p{};
    p.dx = dev.ptr_dx;
    p.dy = dev.ptr_dy;
    p.dz = dev.ptr_dz;
    p.buttons = dev.ptr_buttons;
    EmitMouse(p);
    dev.ptr_dx = 0;
    dev.ptr_dy = 0;
    dev.ptr_dz = 0;
    dev.ptr_dirty = false;
}

// Process one fully-decoded evdev record. EV_KEY (keyboard codes)
// drives the keyboard path; EV_REL, EV_ABS (virtio-tablet) and the
// BTN_* EV_KEY codes drive the per-device pointer accumulator,
// flushed on EV_SYN.
void TranslateRecord(const virtio_input_event& e, InputState& dev = g_inputs[0])
{
    if (e.type == kEvSyn)
    {
        FlushPointer(dev);
        return;
    }
    if (e.type == kEvRel)
    {
        HandleRel(dev, e.code, static_cast<i32>(e.value));
        return;
    }
    if (e.type == kEvAbs)
    {
        HandleAbs(dev, e.code, static_cast<i32>(e.value));
        return;
    }
    if (e.type != kEvKey)
        return; // ignore unmapped event types (EV_MSC timestamp, EV_LED, ...)
    if (e.code >= kBtnFirst)
    {
        HandleButton(dev, e.code, e.value != 0);
        return;
    }

    const bool is_release = (e.value == 0); // 0 release

    if (HandleModifier(dev, e.code, e.value))
    {
        // Mirror the PS/2 / HID decoders: a modifier transition
        // surfaces as a code-less event so "Ctrl held" UI cues
        // update without polling.
        KeyEvent ev{};
        ev.code = u16(input::kKeyNone);
        ev.modifiers = ModMask(dev);
        ev.is_release = is_release;
        EmitEvent(ev);
        return;
    }

    u16 kc = EvdevToKeyCode(dev, e.code);
    KeyEvent ev{};
    ev.is_release = is_release;
    const u8 key = e.code <= 0xFFu ? static_cast<u8>(e.code) : u8(0);
    if (is_release)
    {
        const u16 pressed = dev.held_keys.Release(key);
        kc = pressed != u16(input::kKeyNone) ? pressed : kc;
    }
    else if (kc != u16(input::kKeyNone))
    {
        const u16 other = dev.held_keys.Press(key, kc);
        if (other != u16(input::kKeyNone))
        {
            kc = other;
            ev.is_release = true;
        }
    }
    if (kc == u16(input::kKeyNone))
        return;
    ev.code = kc;
    ev.modifiers = ModMask(dev);
    EmitEvent(ev);
}

// The device goes away: nobody reports the release of what is still down.
// Caller owns the decoder state (its worker is gone).
void ReleaseHeldInput(InputState& dev)
{
    const bool modifiers = dev.shift || dev.ctrl || dev.alt || dev.meta;
    dev.shift = dev.ctrl = dev.alt = dev.meta = false;
    KeyEvent ev{};
    ev.code = u16(input::kKeyNone);
    ev.modifiers = ModMask(dev);
    if (modifiers)
        EmitEvent(ev);
    ev.is_release = true;
    while ((ev.code = dev.held_keys.ReleaseAny()) != u16(input::kKeyNone))
        EmitEvent(ev);
}

// Release the event/status page: unmapped from the DMA domain it was
// allocated in first (leaked if that unmap fails). Device must be quiesced.
void FreeEvtBuf(InputState& dev)
{
    if (dev.evt_buf_phys != mm::kNullFrame)
    {
        VirtioPciLayout owner = {};
        owner.dma_device = dev.evt_buf_dma;
        VirtioDmaFreePage(&owner, dev.evt_buf_phys);
    }
    dev.evt_buf_phys = mm::kNullFrame;
    dev.evt_buf_virt = nullptr;
    dev.evt_buf_dma = nullptr;
}

void EvtPostDescLocked(InputState& dev, u16 idx)
{
    VirtqDesc* d = const_cast<VirtqDesc*>(dev.evtq.desc);
    d[idx].addr = dev.evt_buf_phys + u64(idx) * kEvtRecBytes;
    d[idx].len = kEvtRecBytes;
    d[idx].flags = kVirtqDescWrite; // device writes the event
    d[idx].next = 0;
    VirtioQueuePublish(&dev.layout, &dev.evtq, idx);
}

void DrainStatusQueueLocked(InputState& dev)
{
    if (!dev.stsq_up)
        return;
    u32 head = 0;
    u32 used_len = 0;
    while (VirtioQueueTryPop(&dev.stsq, &head, &used_len))
    {
        if (dev.stsq_inflight > 0)
            --dev.stsq_inflight;
    }
}

void VirtioInputIrqForSlot(u32 slot)
{
    if (slot >= virtio_irq_contract::kMaxVirtioInputDevices)
        return;
    InputState& dev = g_inputs[slot];
    {
        auto flags = sync::SpinLockAcquire(dev.vq_lock);
        if (dev.up)
        {
            ++dev.irq_notifications;
            DrainStatusQueueLocked(dev);
        }
        sync::SpinLockRelease(dev.vq_lock, flags);
    }
    irq_poll::GateSignalIrq(dev.poll_gate);
}

void VirtioInputIrqSlot0()
{
    VirtioInputIrqForSlot(0);
}
void VirtioInputIrqSlot1()
{
    VirtioInputIrqForSlot(1);
}
void VirtioInputIrqSlot2()
{
    VirtioInputIrqForSlot(2);
}
void VirtioInputIrqSlot3()
{
    VirtioInputIrqForSlot(3);
}

constexpr void (*kInputSlotIrqHandlers[virtio_irq_contract::kMaxVirtioInputDevices])() = {
    &VirtioInputIrqSlot0,
    &VirtioInputIrqSlot1,
    &VirtioInputIrqSlot2,
    &VirtioInputIrqSlot3,
};

u32 DrainEvents(InputState& dev, u32 budget)
{
    u32 drained = 0;
    while (drained < budget)
    {
        u32 head = 0;
        u32 used_len = 0;
        virtio_input_event e{};
        bool have_event = false;
        {
            auto flags = sync::SpinLockAcquire(dev.vq_lock);
            if (!dev.up || !dev.evtq.up || dev.evt_buf_virt == nullptr ||
                !VirtioQueueTryPop(&dev.evtq, &head, &used_len))
            {
                sync::SpinLockRelease(dev.vq_lock, flags);
                break;
            }
            if (head < kNumEvtSlots && used_len >= kEvtRecBytes)
            {
                const u8* src = dev.evt_buf_virt + head * kEvtRecBytes;
                for (u32 i = 0; i < kEvtRecBytes; ++i)
                    reinterpret_cast<u8*>(&e)[i] = src[i];
                ++dev.events_seen;
                have_event = true;
            }
            if (head < kNumEvtSlots)
                EvtPostDescLocked(dev, static_cast<u16>(head));
            sync::SpinLockRelease(dev.vq_lock, flags);
        }
        if (have_event)
            TranslateRecord(e, dev);
        ++drained;
    }
    return drained;
}

void VirtioInputPollEntry(void* arg)
{
    auto* const dev = (arg != nullptr) ? static_cast<InputState*>(arg) : &g_inputs[0];
    const u64 generation = driver_lifetime::DriverWorkerLeaseActiveGeneration(&dev->poll_worker);
    if (generation == 0)
        return;
    const u32 my_gen = VirtioModuleGeneration();
    irq_poll::GateOpen(dev->poll_gate, dev->irq_vector != 0);
    while (driver_lifetime::DriverWorkerLeaseShouldRun(&dev->poll_worker, generation) &&
           VirtioModuleGeneration() == my_gen)
    {
        if (dev->up && VirtioPciDeviceGone(&dev->layout))
        {
            auto flags = sync::SpinLockAcquire(dev->vq_lock);
            dev->up = false;
            dev->stsq_up = false;
            sync::SpinLockRelease(dev->vq_lock, flags);
            KLOG_WARN("drivers/virtio/input", "device vanished; stopping poll worker");
            break;
        }
        irq_poll::GateBeginPass(dev->poll_gate);
        const u32 drained = DrainEvents(*dev, kEvtPollBudget);
        if (drained == kEvtPollBudget)
            continue; // burst — keep draining before we sleep.
        if (!driver_lifetime::DriverWorkerLeaseShouldRun(&dev->poll_worker, generation) ||
            VirtioModuleGeneration() != my_gen)
            break;
        irq_poll::GateSleep(dev->poll_gate, drained != 0, "drivers/virtio/input");
    }
    (void)driver_lifetime::DriverWorkerLeaseAcknowledge(&dev->poll_worker, generation);
}

} // namespace

bool VirtioInputSetLeds(u8 led_mask)
{
    const u8 clean = static_cast<u8>(led_mask & virtio_irq_contract::kLedBitAllMask);
    __atomic_store_n(&g_shared_led_mask, clean, __ATOMIC_RELEASE);
    g_input.led_mask = clean;
    g_input.caps_lock = (clean & virtio_irq_contract::kLedBitCapsLock) != 0;
    g_input.num_lock = (clean & virtio_irq_contract::kLedBitNumLock) != 0;
    g_input.scroll_lock = (clean & virtio_irq_contract::kLedBitScrollLock) != 0;

    virtio_irq_contract::InputStatusEvent batch[4] = {};
    const u32 count = virtio_irq_contract::BuildInputLedStatusBatch(clean, batch);

    if (g_cap_active)
    {
        const u32 cap = sizeof(g_cap_sts_buf) / sizeof(g_cap_sts_buf[0]);
        for (u32 i = 0; i < count && g_cap_sts_count < cap; ++i)
            g_cap_sts_buf[g_cap_sts_count++] = batch[i];
        return true;
    }

    bool delivered = false;
    for (u32 s = 0; s < virtio_irq_contract::kMaxVirtioInputDevices; ++s)
    {
        InputState& dev = g_inputs[s];
        auto flags = sync::SpinLockAcquire(dev.vq_lock);
        dev.led_mask = clean;
        dev.caps_lock = (clean & virtio_irq_contract::kLedBitCapsLock) != 0;
        dev.num_lock = (clean & virtio_irq_contract::kLedBitNumLock) != 0;
        dev.scroll_lock = (clean & virtio_irq_contract::kLedBitScrollLock) != 0;
        if (!dev.up || !dev.stsq_up || !dev.stsq.up || dev.evt_buf_virt == nullptr)
        {
            sync::SpinLockRelease(dev.vq_lock, flags);
            continue;
        }
        DrainStatusQueueLocked(dev);
        for (u32 spin = 0; spin < 4096 && dev.stsq_inflight != 0; ++spin)
        {
            DrainStatusQueueLocked(dev);
            asm volatile("pause" ::: "memory");
        }
        if (dev.stsq_inflight != 0)
        {
            sync::SpinLockRelease(dev.vq_lock, flags);
            continue;
        }
        u8* const base_virt = dev.evt_buf_virt + kStsBufOffset;
        const mm::PhysAddr base_phys = dev.evt_buf_phys + kStsBufOffset;
        VirtqDesc* const d = const_cast<VirtqDesc*>(dev.stsq.desc);
        for (u32 i = 0; i < count; ++i)
        {
            auto* const dst = reinterpret_cast<virtio_irq_contract::InputStatusEvent*>(base_virt + i * kEvtRecBytes);
            *dst = batch[i];
            d[i].addr = base_phys + i * kEvtRecBytes;
            d[i].len = kEvtRecBytes;
            d[i].flags = 0; // driver-write status event
            d[i].next = 0;
            VirtioQueuePublish(&dev.layout, &dev.stsq, static_cast<u16>(i));
        }
        dev.stsq_inflight += count;
        ++dev.status_sent;
        sync::SpinLockRelease(dev.vq_lock, flags);
        delivered = true;
    }
    return delivered;
}

u8 VirtioInputGetLeds()
{
    return __atomic_load_n(&g_shared_led_mask, __ATOMIC_ACQUIRE);
}

bool VirtioInputProbe(const VirtioPciLayout& L)
{
    u32 slot = virtio_irq_contract::kInvalidVirtioInputSlot;
    for (u32 s = 0; s < virtio_irq_contract::kMaxVirtioInputDevices; ++s)
    {
        if (g_inputs[s].attached && virtio_irq_contract::SameBdf(g_inputs[s].layout.addr, L.addr))
        {
            KLOG_WARN("drivers/virtio/input", "duplicate BDF already attached");
            return false;
        }
        if (!g_inputs[s].attached && slot == virtio_irq_contract::kInvalidVirtioInputSlot)
            slot = s;
    }
    if (slot == virtio_irq_contract::kInvalidVirtioInputSlot)
    {
        KLOG_WARN_V("drivers/virtio/input", "all input slots occupied; max",
                    static_cast<u64>(virtio_irq_contract::kMaxVirtioInputDevices));
        return false;
    }
    InputState& dev = g_inputs[slot];

    VirtioPciLayout layout = L;
    if (!VirtioNegotiate(&layout, kFeatureVersion1))
    {
        KLOG_WARN("drivers/virtio/input", "feature negotiation failed");
        return false;
    }
    if (layout.num_queues < 1)
    {
        KLOG_WARN_V("drivers/virtio/input", "device exposes no queues", static_cast<u64>(layout.num_queues));
        return false;
    }

    // queue_index 0 is the eventq (device → driver).
    if (!VirtioQueueSetup(&layout, &dev.evtq, /*queue_index=*/0, kVirtqDefaultSize))
    {
        KLOG_WARN("drivers/virtio/input", "eventq setup failed");
        return false;
    }

    // queue_index 1 is the statusq (driver → device: LED / force-feedback).
    dev.stsq_up = false;
    if (layout.num_queues >= 2 && VirtioQueueSetup(&layout, &dev.stsq, /*queue_index=*/1, kVirtqDefaultSize))
    {
        dev.stsq_up = (dev.stsq.queue_size >= 4);
    }

    // Event records (device-written) + status buffers (device-read) share
    // one zeroed page, mapped read/write in the device's DMA domain.
    u64 phys = 0;
    void* virt = nullptr;
    if (!VirtioDmaAllocPage(&layout, &phys, &virt))
    {
        VirtioQueueTeardown(&dev.evtq);
        VirtioQueueTeardown(&dev.stsq);
        dev.stsq_up = false;
        KLOG_WARN("drivers/virtio/input", "event buffer alloc failed");
        return false;
    }
    dev.evt_buf_phys = phys;
    dev.evt_buf_virt = static_cast<u8*>(virt);
    dev.evt_buf_dma = layout.dma_device;

    // Optional: pull the device name for a grep-able boot sentinel
    // (select=ID_NAME, subsel=0; size at off 2, string at off 8).
    // The string is bounded by the buffer, the size the device reports and
    // the config window (virtio_input_config: 8-byte header, then the union).
    char name[64];
    name[0] = 0;
    if (layout.device_cfg != nullptr && VirtioDeviceCfgCovers(layout.device_cfg_length, 0u, 9u))
    {
        volatile u8* cfg = layout.device_cfg;
        cfg[0] = kCfgIdName; // select
        cfg[1] = 0;          // subsel
        const u8 sz = cfg[2];
        u32 n = (sz < sizeof(name) - 1) ? sz : u32(sizeof(name) - 1);
        const u32 window = layout.device_cfg_length - 8u;
        if (n > window)
            n = window;
        for (u32 i = 0; i < n; ++i)
            name[i] = static_cast<char>(cfg[8 + i]);
        name[n] = 0;
    }

    const u64 worker_gen = driver_lifetime::DriverWorkerLeasePrepare(&dev.poll_worker);
    if (worker_gen == 0)
    {
        VirtioQueueTeardown(&dev.evtq);
        VirtioQueueTeardown(&dev.stsq);
        FreeEvtBuf(dev);
        dev.stsq_up = false;
        KLOG_WARN("drivers/virtio/input", "worker lease prepare failed");
        return false;
    }

    VirtioQueue* queues[2] = {&dev.evtq, &dev.stsq};
    const u32 queue_count = dev.stsq_up ? 2u : 1u;
    dev.irq_vector = VirtioBindQueuesMsix(&layout, queues, queue_count, kInputSlotIrqHandlers[slot]);
    if (dev.irq_vector != 0)
    {
        KLOG_INFO_2V("drivers/virtio/input", "MSI-X bound", "slot", static_cast<u64>(slot), "vector",
                     static_cast<u64>(dev.irq_vector));
    }
    else
    {
        KLOG_INFO_V("drivers/virtio/input", "MSI-X unavailable — polling mode; slot", static_cast<u64>(slot));
    }

    const u8 cur_leds = __atomic_load_n(&g_shared_led_mask, __ATOMIC_ACQUIRE);
    dev.led_mask = cur_leds;
    dev.shift = dev.ctrl = dev.alt = dev.meta = false;
    dev.held_keys = {};
    dev.caps_lock = (cur_leds & virtio_irq_contract::kLedBitCapsLock) != 0;
    dev.num_lock = (cur_leds & virtio_irq_contract::kLedBitNumLock) != 0;
    dev.scroll_lock = (cur_leds & virtio_irq_contract::kLedBitScrollLock) != 0;
    dev.ptr_dx = dev.ptr_dy = dev.ptr_dz = 0;
    dev.ptr_buttons = 0;
    dev.ptr_dirty = false;
    dev.last_abs_x = dev.last_abs_y = 0;
    dev.abs_seen_x = dev.abs_seen_y = false;
    dev.stsq_inflight = 0;
    dev.events_seen = 0;
    dev.status_sent = 0;
    dev.irq_notifications = 0;
    dev.layout = layout;
    dev.attached = true;
    dev.up = true;

    // Spec §3.1.1 step 8 — queues configured; finalise the
    // device before pre-posting buffers it will write into.
    VirtioMarkDriverOk(&dev.layout);

    // Pre-post every eventq descriptor; from here the device can
    // write input events into our buffers.
    {
        auto flags = sync::SpinLockAcquire(dev.vq_lock);
        for (u16 i = 0; i < kNumEvtSlots; ++i)
            EvtPostDescLocked(dev, i);
        sync::SpinLockRelease(dev.vq_lock, flags);
    }

    if (duetos::sched::SchedCreate(VirtioInputPollEntry, &dev, "virtio-input-evt-poll") == nullptr)
    {
        {
            auto flags = sync::SpinLockAcquire(dev.vq_lock);
            dev.up = false;
            dev.attached = false;
            dev.stsq_up = false;
            sync::SpinLockRelease(dev.vq_lock, flags);
        }
        (void)driver_lifetime::DriverWorkerLeaseRequestRetire(&dev.poll_worker, worker_gen);
        (void)driver_lifetime::DriverWorkerLeaseAcknowledge(&dev.poll_worker, worker_gen);
        (void)driver_lifetime::DriverWorkerLeaseRelease(&dev.poll_worker, worker_gen);
        // The device already owns the pre-posted event buffers. An
        // unconfirmed stop means it may still write them or signal the
        // vector: keep the vector (quarantined), both rings and the event
        // buffer (bounded leak), as VirtioInputQuiesceSlot does. The park
        // released the DMA identity fail-closed either way.
        const bool quiescent = VirtioPciParkUnclaimed(&dev.layout);
        if (!quiescent)
        {
            KLOG_WARN_2V("drivers/virtio/input",
                         "poll worker creation failed; device stop unconfirmed, DMA and MSI-X vector retained", "slot",
                         static_cast<u64>(slot), "vector", static_cast<u64>(dev.irq_vector));
            dev.irq_vector = 0;
            return false;
        }
        if (dev.irq_vector != 0)
        {
            duetos::arch::IrqFreeVector(dev.irq_vector);
            dev.irq_vector = 0;
        }
        VirtioQueueTeardown(&dev.evtq);
        VirtioQueueTeardown(&dev.stsq);
        FreeEvtBuf(dev);
        dev.layout = {};
        KLOG_WARN("drivers/virtio/input", "poll worker creation failed");
        return false;
    }

    if (name[0] != 0)
        KLOG_INFO_S("drivers/virtio/input", "attached (keyboard/pointer, eventq+statusq)", "name", name);
    else
        KLOG_INFO("drivers/virtio/input", "attached (keyboard/pointer, eventq+statusq)");
    return true;
}

namespace
{

void VirtioInputQuiesceSlot(u32 s)
{
    if (s >= virtio_irq_contract::kMaxVirtioInputDevices)
        return;
    InputState& dev = g_inputs[s];
    {
        auto flags = sync::SpinLockAcquire(dev.vq_lock);
        if (!dev.attached)
        {
            sync::SpinLockRelease(dev.vq_lock, flags);
            return;
        }
        dev.up = false;
        dev.attached = false;
        dev.stsq_up = false;
        sync::SpinLockRelease(dev.vq_lock, flags);
    }

    const u64 gen = driver_lifetime::DriverWorkerLeaseActiveGeneration(&dev.poll_worker);
    if (gen != 0)
    {
        (void)driver_lifetime::DriverWorkerLeaseRequestRetire(&dev.poll_worker, gen);
        irq_poll::GateSignal(dev.poll_gate);
        for (u32 waited = 0; waited < kInputJoinBudgetTicks; ++waited)
        {
            if (driver_lifetime::DriverWorkerLeaseIsAcknowledged(&dev.poll_worker, gen))
                break;
            irq_poll::GateSignal(dev.poll_gate);
            duetos::sched::SchedSleepTicks(1);
        }
    }

    // Stop hardware (clear BME + reset device) BEFORE removing the IDT
    // handler or freeing virtqueue / event-buffer pages.
    // An unconfirmed stop (BME still set or no reset ack) means the device
    // may still write the event ring or signal the vector: keep both.
    const bool quiescent = VirtioPciParkUnclaimed(&dev.layout);
    if (dev.irq_vector != 0)
    {
        if (quiescent)
            duetos::arch::IrqFreeVector(dev.irq_vector);
        else
            KLOG_WARN_V("drivers/virtio/input", "device stop unconfirmed; MSI-X vector quarantined",
                        static_cast<u64>(dev.irq_vector));
        dev.irq_vector = 0;
    }

    const bool worker_joined = (gen == 0) || driver_lifetime::DriverWorkerLeaseRelease(&dev.poll_worker, gen);
    if (!worker_joined)
    {
        KLOG_ERROR_V("drivers/virtio/input", "poll worker join timed out; DMA retained for slot", static_cast<u64>(s));
        return;
    }
    ReleaseHeldInput(dev);
    if (!quiescent)
    {
        KLOG_WARN_V("drivers/virtio/input", "device stop unconfirmed; DMA retained for slot", static_cast<u64>(s));
        return;
    }

    auto flags = sync::SpinLockAcquire(dev.vq_lock);
    VirtioQueueTeardown(&dev.evtq);
    VirtioQueueTeardown(&dev.stsq);
    FreeEvtBuf(dev);
    dev.led_mask = 0;
    dev.caps_lock = dev.num_lock = dev.scroll_lock = false;
    dev.ptr_dx = dev.ptr_dy = dev.ptr_dz = 0;
    dev.ptr_buttons = 0;
    dev.ptr_dirty = false;
    dev.last_abs_x = dev.last_abs_y = 0;
    dev.abs_seen_x = dev.abs_seen_y = false;
    dev.stsq_inflight = 0;
    dev.events_seen = 0;
    dev.status_sent = 0;
    dev.irq_notifications = 0;
    dev.layout = {};
    sync::SpinLockRelease(dev.vq_lock, flags);
}

} // namespace

void VirtioInputQuiesce()
{
    for (u32 s = 0; s < virtio_irq_contract::kMaxVirtioInputDevices; ++s)
        VirtioInputQuiesceSlot(s);
    __atomic_store_n(&g_shared_led_mask, 0, __ATOMIC_RELEASE);
}

bool VirtioInputDetach(pci::DeviceAddress addr)
{
    bool detached = false;
    for (u32 s = 0u; s < virtio_irq_contract::kMaxVirtioInputDevices; ++s)
    {
        if (g_inputs[s].attached && virtio_irq_contract::SameBdf(g_inputs[s].layout.addr, addr))
        {
            VirtioInputQuiesceSlot(s);
            detached = true;
        }
    }
    return detached;
}

namespace
{

void Expect(bool cond, const char* what)
{
    if (cond)
        return;
    arch::SerialWrite("[virtio-input] MISMATCH ");
    arch::SerialWrite(what);
    arch::SerialWrite("\n");
    core::Panic("drivers/virtio/input", "virtio-input self-test mismatch");
}

virtio_input_event MkKey(u16 code, u32 value)
{
    virtio_input_event e{};
    e.type = kEvKey;
    e.code = code;
    e.value = value;
    return e;
}

virtio_input_event MkRel(u16 code, i32 value)
{
    virtio_input_event e{};
    e.type = kEvRel;
    e.code = code;
    e.value = static_cast<u32>(value);
    return e;
}

virtio_input_event MkAbs(u16 code, i32 value)
{
    virtio_input_event e{};
    e.type = kEvAbs;
    e.code = code;
    e.value = static_cast<u32>(value);
    return e;
}

virtio_input_event MkSyn()
{
    virtio_input_event e{};
    e.type = kEvSyn;
    return e;
}

} // namespace

void VirtioInputSelfTest()
{
    g_cap_active = true;
    g_input.shift = g_input.ctrl = g_input.alt = g_input.meta = g_input.caps_lock = false;
    g_input.held_keys = {};

    // Press 'a' (evdev KEY_A = 30) → lower 'a', no mods.
    g_cap_count = 0;
    TranslateRecord(MkKey(30, 1));
    Expect(g_cap_count == 1, "press 'a' yields 1 event");
    Expect(g_cap_buf[0].code == u16('a') && !g_cap_buf[0].is_release, "press 'a' decoded");
    Expect(g_cap_buf[0].modifiers == 0, "press 'a' no mods");

    // Release 'a' (value 0).
    g_cap_count = 0;
    TranslateRecord(MkKey(30, 0));
    Expect(g_cap_count == 1 && g_cap_buf[0].code == u16('a') && g_cap_buf[0].is_release, "release 'a' decoded");

    // LeftShift press (modifier-only edge) then 'a' → 'A'.
    g_cap_count = 0;
    TranslateRecord(MkKey(kKeyLeftShift, 1));
    Expect(g_cap_count == 1 && g_cap_buf[0].code == u16(input::kKeyNone), "shift edge is modifier-only");
    Expect((g_cap_buf[0].modifiers & input::kKeyModShift) != 0, "shift edge sets shift bit");
    g_cap_count = 0;
    TranslateRecord(MkKey(30, 1));
    Expect(g_cap_count == 1 && g_cap_buf[0].code == u16('A'), "shifted 'a' is 'A'");
    Expect((g_cap_buf[0].modifiers & input::kKeyModShift) != 0, "press carries shift");
    // Shift goes up first: the release still names the key that was pressed.
    TranslateRecord(MkKey(30, 0));
    TranslateRecord(MkKey(kKeyLeftShift, 1));
    g_cap_count = 0;
    TranslateRecord(MkKey(3, 1)); // KEY_2
    const u16 shifted_two = g_cap_buf[0].code;
    TranslateRecord(MkKey(kKeyLeftShift, 0));
    g_cap_count = 0;
    TranslateRecord(MkKey(3, 0));
    Expect(g_cap_count == 1 && g_cap_buf[0].code == shifted_two && g_cap_buf[0].is_release,
           "a release names the pressed key");

    // Enter (evdev KEY_ENTER = 28) → kKeyEnter via the PS/2 map.
    g_cap_count = 0;
    TranslateRecord(MkKey(28, 1));
    Expect(g_cap_count == 1 && g_cap_buf[0].code == u16(input::kKeyEnter), "Enter maps to kKeyEnter");

    // Esc (evdev KEY_ESC = 1) → kKeyEsc (special-cased).
    g_cap_count = 0;
    TranslateRecord(MkKey(1, 1));
    Expect(g_cap_count == 1 && g_cap_buf[0].code == u16(input::kKeyEsc), "Esc maps to kKeyEsc");

    // ArrowUp (evdev KEY_UP = 103) → kKeyArrowUp.
    g_cap_count = 0;
    TranslateRecord(MkKey(103, 1));
    Expect(g_cap_count == 1 && g_cap_buf[0].code == u16(input::kKeyArrowUp), "Up maps to kKeyArrowUp");

    // A bare EV_SYN with no preceding pointer activity emits nothing
    // on either queue.
    g_cap_count = 0;
    g_cap_mouse_count = 0;
    TranslateRecord(MkSyn());
    Expect(g_cap_count == 0 && g_cap_mouse_count == 0, "lone EV_SYN yields nothing");

    // Pointer: REL_X=+5, REL_Y=-3 then EV_SYN → one MousePacket.
    g_cap_mouse_count = 0;
    TranslateRecord(MkRel(kRelX, 5));
    TranslateRecord(MkRel(kRelY, -3));
    Expect(g_cap_mouse_count == 0, "REL deltas do not emit before EV_SYN");
    TranslateRecord(MkSyn());
    Expect(g_cap_mouse_count == 1, "EV_SYN flushes one MousePacket");
    Expect(g_cap_mouse_buf[0].dx == 5 && g_cap_mouse_buf[0].dy == -3, "REL deltas decoded (dy down-positive)");
    Expect(g_cap_mouse_buf[0].buttons == 0, "no buttons held");

    // Button level-state: BTN_LEFT down persists across frames; the
    // delta resets after the previous flush.
    g_cap_mouse_count = 0;
    TranslateRecord(MkKey(kBtnLeft, 1));
    TranslateRecord(MkSyn());
    Expect(g_cap_mouse_count == 1 && (g_cap_mouse_buf[0].buttons & input::kMouseButtonLeft) != 0,
           "BTN_LEFT press surfaces");
    Expect(g_cap_mouse_buf[0].dx == 0 && g_cap_mouse_buf[0].dy == 0, "deltas reset after prior flush");
    g_cap_mouse_count = 0;
    TranslateRecord(MkRel(kRelWheel, 1));
    TranslateRecord(MkSyn());
    Expect(g_cap_mouse_count == 1 && g_cap_mouse_buf[0].dz == 1, "REL_WHEEL +1 decoded (up-positive)");
    Expect((g_cap_mouse_buf[0].buttons & input::kMouseButtonLeft) != 0, "held button persists across frames");
    // Release BTN_LEFT and flush its frame so the pending edge does
    // not leak into the next sub-test.
    g_cap_mouse_count = 0;
    TranslateRecord(MkKey(kBtnLeft, 0));
    TranslateRecord(MkSyn());
    Expect(g_cap_mouse_count == 1 && g_cap_mouse_buf[0].buttons == 0, "BTN_LEFT release clears the bit");

    // An unmapped BTN_* code is pointer-domain: it neither toggles a
    // button nor reaches the keymap, so the frame stays empty.
    g_cap_count = 0;
    g_cap_mouse_count = 0;
    TranslateRecord(MkKey(0x120, 1)); // BTN_TRIGGER (joystick)
    TranslateRecord(MkSyn());
    Expect(g_cap_count == 0 && g_cap_mouse_count == 0, "unmapped BTN_* yields nothing");

    // virtio-tablet (EV_ABS) path. The first frame anchors the
    // baseline silently; the second emits the delta. ABS_Y down-
    // positive matches MousePacket dy down-positive.
    g_input.last_abs_x = 0;
    g_input.last_abs_y = 0;
    g_input.abs_seen_x = false;
    g_input.abs_seen_y = false;
    g_cap_mouse_count = 0;
    TranslateRecord(MkAbs(kAbsX, 100));
    TranslateRecord(MkAbs(kAbsY, 50));
    TranslateRecord(MkSyn());
    Expect(g_cap_mouse_count == 0, "first EV_ABS frame anchors baseline silently");
    Expect(g_input.last_abs_x == 100 && g_input.last_abs_y == 50, "baseline recorded");
    g_cap_mouse_count = 0;
    TranslateRecord(MkAbs(kAbsX, 110));
    TranslateRecord(MkAbs(kAbsY, 45));
    TranslateRecord(MkSyn());
    Expect(g_cap_mouse_count == 1, "second EV_ABS frame emits delta packet");
    Expect(g_cap_mouse_buf[0].dx == 10 && g_cap_mouse_buf[0].dy == -5, "EV_ABS delta decoded (dy down-positive)");

    // Tablet + button works the same as relative + button.
    g_cap_mouse_count = 0;
    TranslateRecord(MkKey(kBtnLeft, 1));
    TranslateRecord(MkAbs(kAbsX, 115));
    TranslateRecord(MkSyn());
    Expect(g_cap_mouse_count == 1 && g_cap_mouse_buf[0].dx == 5 &&
               (g_cap_mouse_buf[0].buttons & input::kMouseButtonLeft) != 0,
           "EV_ABS + BTN_LEFT compose one packet");
    // Release the held button so it doesn't leak past selftest.
    TranslateRecord(MkKey(kBtnLeft, 0));
    TranslateRecord(MkSyn());

    // Statusq LED delivery path: Caps Lock press toggles kLedBitCapsLock and
    // publishes 3 EV_LED records + 1 EV_SYN on statusq; autorepeat (value 2)
    // and release (value 0) must not flip the latched LED state.
    __atomic_store_n(&g_shared_led_mask, 0, __ATOMIC_RELEASE);
    g_input.led_mask = 0;
    g_input.caps_lock = g_input.num_lock = g_input.scroll_lock = false;
    g_cap_sts_count = 0;
    TranslateRecord(MkKey(kKeyCapsLock, 1));
    Expect(VirtioInputGetLeds() == virtio_irq_contract::kLedBitCapsLock, "CapsLock press sets LED bit");
    Expect(g_cap_sts_count == 4, "CapsLock press emits 4 statusq records");
    Expect(g_cap_sts_buf[1].type == virtio_irq_contract::kEvLed &&
               g_cap_sts_buf[1].code == virtio_irq_contract::kLedCapsLock && g_cap_sts_buf[1].value == 1,
           "statusq EV_LED LED_CAPSL=1");
    Expect(g_cap_sts_buf[3].type == virtio_irq_contract::kEvSyn, "statusq batch ends with EV_SYN");
    TranslateRecord(MkKey(kKeyCapsLock, 2)); // autorepeat must not toggle
    Expect(VirtioInputGetLeds() == virtio_irq_contract::kLedBitCapsLock, "CapsLock autorepeat preserves LED");
    TranslateRecord(MkKey(kKeyCapsLock, 0)); // release must not toggle
    Expect(VirtioInputGetLeds() == virtio_irq_contract::kLedBitCapsLock, "CapsLock release preserves LED");
    TranslateRecord(MkKey(kKeyNumLock, 1));
    TranslateRecord(MkKey(kKeyScrollLock, 1));
    Expect(VirtioInputGetLeds() == virtio_irq_contract::kLedBitAllMask, "NumLock + ScrollLock toggle on");

    // Multi-device slot isolation: slot 1 (keyboard when slot 0 is a tablet)
    // maintains its own held Shift state without reading/mutating slot 0.
    InputState& slot1 = g_inputs[1];
    slot1.shift = slot1.ctrl = slot1.alt = slot1.meta = false;
    g_input.shift = false;
    g_cap_count = 0;
    TranslateRecord(MkKey(kKeyLeftShift, 1), slot1);
    TranslateRecord(MkKey(30, 1), slot1);
    Expect(g_cap_count == 2 && g_cap_buf[1].code == u16('A'), "slot 1 Shift+'a' decodes 'A' independently of slot 0");
    Expect(!g_input.shift && slot1.shift, "slot 1 modifier state is isolated from slot 0");
    TranslateRecord(MkKey(kKeyLeftShift, 0), slot1);

    // Teardown: leave decoder state pristine for production.
    __atomic_store_n(&g_shared_led_mask, 0, __ATOMIC_RELEASE);
    g_input.shift = g_input.ctrl = g_input.alt = g_input.meta = g_input.caps_lock = false;
    g_input.held_keys = {};
    g_input.num_lock = g_input.scroll_lock = false;
    g_input.led_mask = 0;
    slot1.shift = slot1.ctrl = slot1.alt = slot1.meta = slot1.caps_lock = false;
    slot1.held_keys = {};
    slot1.num_lock = slot1.scroll_lock = false;
    slot1.led_mask = 0;
    g_input.ptr_dx = g_input.ptr_dy = g_input.ptr_dz = 0;
    g_input.ptr_buttons = 0;
    g_input.ptr_dirty = false;
    g_input.last_abs_x = 0;
    g_input.last_abs_y = 0;
    g_input.abs_seen_x = false;
    g_input.abs_seen_y = false;
    g_cap_active = false;
    g_cap_count = 0;
    g_cap_mouse_count = 0;
    g_cap_sts_count = 0;
    arch::SerialWrite("[virtio-input] selftest pass\n");
}

} // namespace duetos::drivers::virtio
