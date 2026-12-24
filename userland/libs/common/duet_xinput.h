#ifndef DUETOS_USERLAND_XINPUT_H
#define DUETOS_USERLAND_XINPUT_H

/*
 * userland/libs/common/duet_xinput.h
 *
 * Freestanding XInput 1.4 stateful helpers shared between
 * userland/libs/xinput1_4/xinput1_4.c and hosted C++ tests:
 *
 *   - XInputEnable(BOOL) mute latch (zero-initialized context defaults
 *     to enabled, so freestanding /noentry DLL BSS requires no DllMain).
 *     While disabled, XInputGetState returns ERROR_SUCCESS with a zeroed
 *     XINPUT_GAMEPAD while preserving dwPacketNumber and connection state.
 *   - XInputGetKeystroke(user_index, reserved, keystroke): per-slot
 *     digital edge detection across all 14 buttons, 2 analog triggers,
 *     and 2x8-way analog thumbsticks -> bounded per-slot VK_PAD_* ring
 *     buffer, with full XUSER_INDEX_ANY (0xFF) support, invalid-index
 *     rejection (ERROR_BAD_ARGUMENTS), and disconnect queue flush. The
 *     control pressed last repeats (KEYDOWN | REPEAT) while it is held;
 *     the caller passes the time in milliseconds.
 *
 * Freestanding: <stdint.h> + ../xinput1_4/xinput_wire.h only, no libc.
 */

#include "../xinput1_4/xinput_wire.h"

#include <stdint.h>

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

#ifdef __cplusplus
extern "C"
{
#endif

#if defined(__clang__) || defined(__GNUC__)
#define DUET_XINPUT_INLINE static inline __attribute__((unused))
#else
#define DUET_XINPUT_INLINE static inline
#endif

/* Win32 error codes returned by XInput 1.4. */
#define DUET_XINPUT_ERROR_BAD_ARGUMENTS 160u
#define DUET_XINPUT_ERROR_EMPTY 4306u

/* Special user index for XInputGetKeystroke: poll all connected slots. */
#define DUET_XUSER_INDEX_ANY 0x000000FFu

/* XINPUT_GAMEPAD button masks (match Microsoft Xinput.h / hid_gamepad.h). */
#define DUET_XINPUT_GAMEPAD_DPAD_UP 0x0001u
#define DUET_XINPUT_GAMEPAD_DPAD_DOWN 0x0002u
#define DUET_XINPUT_GAMEPAD_DPAD_LEFT 0x0004u
#define DUET_XINPUT_GAMEPAD_DPAD_RIGHT 0x0008u
#define DUET_XINPUT_GAMEPAD_START 0x0010u
#define DUET_XINPUT_GAMEPAD_BACK 0x0020u
#define DUET_XINPUT_GAMEPAD_LEFT_THUMB 0x0040u
#define DUET_XINPUT_GAMEPAD_RIGHT_THUMB 0x0080u
#define DUET_XINPUT_GAMEPAD_LEFT_SHOULDER 0x0100u
#define DUET_XINPUT_GAMEPAD_RIGHT_SHOULDER 0x0200u
#define DUET_XINPUT_GAMEPAD_A 0x1000u
#define DUET_XINPUT_GAMEPAD_B 0x2000u
#define DUET_XINPUT_GAMEPAD_X 0x4000u
#define DUET_XINPUT_GAMEPAD_Y 0x8000u

/* Standard XInput analog thresholds for digital keystroke conversion. */
#define DUET_XINPUT_LEFT_THUMB_DEADZONE 7849
#define DUET_XINPUT_RIGHT_THUMB_DEADZONE 8689
#define DUET_XINPUT_TRIGGER_THRESHOLD 30u

/* XINPUT_KEYSTROKE.Flags values. */
#define DUET_XINPUT_KEYSTROKE_KEYDOWN 0x0001u
#define DUET_XINPUT_KEYSTROKE_KEYUP 0x0002u
#define DUET_XINPUT_KEYSTROKE_REPEAT 0x0004u

/* Canonical XInput 1.4 VK_PAD_* virtual-key codes. */
#define DUET_VK_PAD_A 0x5800u
#define DUET_VK_PAD_B 0x5801u
#define DUET_VK_PAD_X 0x5802u
#define DUET_VK_PAD_Y 0x5803u
#define DUET_VK_PAD_RSHOULDER 0x5804u
#define DUET_VK_PAD_LSHOULDER 0x5805u
#define DUET_VK_PAD_LTRIGGER 0x5806u
#define DUET_VK_PAD_RTRIGGER 0x5807u
#define DUET_VK_PAD_DPAD_UP 0x5810u
#define DUET_VK_PAD_DPAD_DOWN 0x5811u
#define DUET_VK_PAD_DPAD_LEFT 0x5812u
#define DUET_VK_PAD_DPAD_RIGHT 0x5813u
#define DUET_VK_PAD_START 0x5814u
#define DUET_VK_PAD_BACK 0x5815u
#define DUET_VK_PAD_LTHUMB_PRESS 0x5816u
#define DUET_VK_PAD_RTHUMB_PRESS 0x5817u
#define DUET_VK_PAD_LTHUMB_UP 0x5820u
#define DUET_VK_PAD_LTHUMB_DOWN 0x5821u
#define DUET_VK_PAD_LTHUMB_RIGHT 0x5822u
#define DUET_VK_PAD_LTHUMB_LEFT 0x5823u
#define DUET_VK_PAD_LTHUMB_UPLEFT 0x5824u
#define DUET_VK_PAD_LTHUMB_UPRIGHT 0x5825u
#define DUET_VK_PAD_LTHUMB_DOWNRIGHT 0x5826u
#define DUET_VK_PAD_LTHUMB_DOWNLEFT 0x5827u
#define DUET_VK_PAD_RTHUMB_UP 0x5830u
#define DUET_VK_PAD_RTHUMB_DOWN 0x5831u
#define DUET_VK_PAD_RTHUMB_RIGHT 0x5832u
#define DUET_VK_PAD_RTHUMB_LEFT 0x5833u
#define DUET_VK_PAD_RTHUMB_UPLEFT 0x5834u
#define DUET_VK_PAD_RTHUMB_UPRIGHT 0x5835u
#define DUET_VK_PAD_RTHUMB_DOWNRIGHT 0x5836u
#define DUET_VK_PAD_RTHUMB_DOWNLEFT 0x5837u

    /* XINPUT_KEYSTROKE image (8 bytes). */
    typedef struct DuetXInputKeystroke
    {
        uint16_t VirtualKey;
        uint16_t Unicode;
        uint16_t Flags;
        uint8_t UserIndex;
        uint8_t HidCode;
    } DuetXInputKeystroke;
    DUET_XINPUT_STATIC_ASSERT(sizeof(DuetXInputKeystroke) == 8, "must match XINPUT_KEYSTROKE");

/* A held button repeats like a held key. Microsoft documents the REPEAT flag
 * but not the times; these two are assumptions, close to keyboard defaults. */
#define DUET_XINPUT_REPEAT_DELAY_MS 400u
#define DUET_XINPUT_REPEAT_INTERVAL_MS 100u

/* Bounded per-slot keystroke FIFO capacity (power of two). */
#define DUET_XINPUT_KEYSTROKE_QUEUE_CAP 32u

    typedef struct DuetXInputSlotState
    {
        uint32_t prev_mask;
        uint32_t overflow_drops;
        DuetXInputKeystroke queue[DUET_XINPUT_KEYSTROKE_QUEUE_CAP];
        uint8_t head;
        uint8_t tail;
        uint8_t count;
        uint8_t was_connected;
        /* Last vibration the app requested for this slot (XInputSetState),
         * kept so XInputEnable(FALSE) can silence the motors and
         * XInputEnable(TRUE) can restore them. */
        uint16_t rumble_left;
        uint16_t rumble_right;
        /* The one mask bit that repeats, i.e. the control pressed last (0: none),
         * and the time of its next repeat. */
        uint32_t repeat_mask;
        uint32_t repeat_at_ms;
    } DuetXInputSlotState;

    /* Process-wide XInput state. All-zero initialization is valid and
 * represents enabled (unmuted), unlocked, all slots disconnected. */
    typedef struct DuetXInputContext
    {
        uint32_t lock;
        uint32_t disabled; /* 0 = enabled (default), 1 = muted via XInputEnable(FALSE) */
        uint8_t any_cursor;
        uint8_t reserved_[3];
        DuetXInputSlotState slots[DUET_XINPUT_MAX_SLOTS];
    } DuetXInputContext;

    /* Wire query callback: fills *out_wire and returns non-zero if connected. */
    typedef int (*DuetXInputQueryWireFn)(uint32_t user_index, DuetGamepadWire* out_wire, void* fn_ctx);

    /* Rumble callback: command one slot's motors (0..65535 each) through
     * SYS_GAMEPAD_RUMBLE. Returns 0 on success, non-zero on failure. */
    typedef int (*DuetXInputRumbleFn)(uint32_t slot, uint32_t left, uint32_t right, void* fn_ctx);

    /* SYS_GAMEPAD_RUMBLE syscall number (abi/native_syscalls.json). */
#define DUET_SYS_GAMEPAD_RUMBLE 234u

    /* ------------------------------------------------------------------
 * Internal freestanding atomic helpers
 * ------------------------------------------------------------------ */

    DUET_XINPUT_INLINE void duet_xinput_pause_(void)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _mm_pause();
#elif defined(__x86_64__) || defined(__i386__)
    __asm__ volatile("pause" ::: "memory");
#endif
    }

    DUET_XINPUT_INLINE void duet_xinput_lock_(DuetXInputContext* ctx)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange((volatile long*)&ctx->lock, 1) != 0)
            duet_xinput_pause_();
#else
    while (__atomic_exchange_n(&ctx->lock, 1u, __ATOMIC_ACQUIRE) != 0u)
        duet_xinput_pause_();
#endif
    }

    DUET_XINPUT_INLINE void duet_xinput_unlock_(DuetXInputContext* ctx)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        (void)_InterlockedExchange((volatile long*)&ctx->lock, 0);
#else
    __atomic_store_n(&ctx->lock, 0u, __ATOMIC_RELEASE);
#endif
    }

    DUET_XINPUT_INLINE int duet_xinput_is_disabled_(const DuetXInputContext* ctx)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        return _InterlockedCompareExchange((volatile long*)&ctx->disabled, 0, 0) != 0 ? 1 : 0;
#else
    return __atomic_load_n(&ctx->disabled, __ATOMIC_ACQUIRE) != 0u ? 1 : 0;
#endif
    }

    DUET_XINPUT_INLINE void duet_xinput_init(DuetXInputContext* ctx)
    {
        if (!ctx)
            return;
        duet_xinput_zero_(ctx, (uint32_t)sizeof(*ctx));
    }

    /* ------------------------------------------------------------------
 * XInputEnable mute latch + XInputGetState adapter
 * ------------------------------------------------------------------ */

    DUET_XINPUT_INLINE void duet_xinput_enable(DuetXInputContext* ctx, int enable)
    {
        if (!ctx)
            return;
        const uint32_t next_disabled = (enable != 0) ? 0u : 1u;
#if defined(_MSC_VER) && !defined(__clang__)
        (void)_InterlockedExchange((volatile long*)&ctx->disabled, (long)next_disabled);
#else
    __atomic_store_n(&ctx->disabled, next_disabled, __ATOMIC_RELEASE);
#endif
    }

    DUET_XINPUT_INLINE int duet_xinput_is_enabled(const DuetXInputContext* ctx)
    {
        if (!ctx)
            return 1;
        return duet_xinput_is_disabled_(ctx) ? 0 : 1;
    }

    DUET_XINPUT_INLINE uint32_t duet_xinput_get_state(const DuetXInputContext* ctx, const DuetGamepadWire* wire,
                                                      DuetXInputState* out)
    {
        if (!out)
            return DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED;
        duet_xinput_zero_(out, (uint32_t)sizeof(*out));
        if (!wire || wire->connected == 0u)
            return DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED;

        if (ctx && duet_xinput_is_disabled_(ctx))
        {
            /* Microsoft XInputEnable(FALSE): preserve connection status and
         * packet counter while returning neutral (zeroed) gamepad inputs. */
            out->dwPacketNumber = wire->packet_number;
            return DUET_XINPUT_ERROR_SUCCESS;
        }

        return duet_xinput_wire_to_state(wire, out);
    }

    /* ------------------------------------------------------------------
 * XInputSetState + rumble-aware XInputEnable
 * ------------------------------------------------------------------ */

    /* XInputSetState(user_index, vibration). NULL vibration ->
     * ERROR_BAD_ARGUMENTS; out-of-range user_index (>= XUSER_MAX_COUNT) or
     * unconnected slot -> ERROR_DEVICE_NOT_CONNECTED (matching Windows
     * XInput 1.3/1.4). The request is remembered per slot; while
     * XInputEnable(FALSE) is in effect the motors are driven to (0, 0)
     * instead, and the remembered request is restored by XInputEnable(TRUE).
     * The syscall runs outside ctx->lock. */
    DUET_XINPUT_INLINE uint32_t duet_xinput_set_state(DuetXInputContext* ctx, uint32_t user_index,
                                                      const DuetXInputVibration* vibration,
                                                      DuetXInputQueryWireFn query_fn, DuetXInputRumbleFn rumble_fn,
                                                      void* fn_ctx)
    {
        if (!ctx || !vibration || !query_fn || !rumble_fn)
            return DUET_XINPUT_ERROR_BAD_ARGUMENTS;
        if (user_index >= DUET_XINPUT_MAX_SLOTS)
            return DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED;

        DuetGamepadWire wire;
        duet_xinput_zero_(&wire, (uint32_t)sizeof(wire));
        if (query_fn(user_index, &wire, fn_ctx) == 0 || wire.connected == 0u)
        {
            duet_xinput_lock_(ctx);
            ctx->slots[user_index].rumble_left = 0u;
            ctx->slots[user_index].rumble_right = 0u;
            duet_xinput_unlock_(ctx);
            return DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED;
        }

        const uint16_t left = vibration->wLeftMotorSpeed;
        const uint16_t right = vibration->wRightMotorSpeed;
        duet_xinput_lock_(ctx);
        ctx->slots[user_index].rumble_left = left;
        ctx->slots[user_index].rumble_right = right;
        duet_xinput_unlock_(ctx);

        const int muted = duet_xinput_is_disabled_(ctx);
        if (rumble_fn(user_index, muted ? 0u : (uint32_t)left, muted ? 0u : (uint32_t)right, fn_ctx) != 0)
            return DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED;
        return DUET_XINPUT_ERROR_SUCCESS;
    }

    /* XInputEnable with rumble handling: flips the mute latch, then silences
     * (enable == 0) or restores (enable != 0) the motors of every slot that
     * has a non-zero remembered request and is still connected. Slots that
     * never rumbled cost no syscall. */
    DUET_XINPUT_INLINE void duet_xinput_enable_ex(DuetXInputContext* ctx, int enable, DuetXInputQueryWireFn query_fn,
                                                  DuetXInputRumbleFn rumble_fn, void* fn_ctx)
    {
        if (!ctx)
            return;
        duet_xinput_enable(ctx, enable);
        if (!query_fn || !rumble_fn)
            return;
        for (uint32_t i = 0u; i < DUET_XINPUT_MAX_SLOTS; ++i)
        {
            duet_xinput_lock_(ctx);
            const uint32_t left = ctx->slots[i].rumble_left;
            const uint32_t right = ctx->slots[i].rumble_right;
            duet_xinput_unlock_(ctx);
            if (left == 0u && right == 0u)
                continue;
            DuetGamepadWire wire;
            duet_xinput_zero_(&wire, (uint32_t)sizeof(wire));
            if (query_fn(i, &wire, fn_ctx) == 0 || wire.connected == 0u)
            {
                /* Pad unplugged while muted/active: forget its remembered
                 * request so a later pad plugged into the same slot does not
                 * inherit stale rumble state on unmute. */
                duet_xinput_lock_(ctx);
                ctx->slots[i].rumble_left = 0u;
                ctx->slots[i].rumble_right = 0u;
                duet_xinput_unlock_(ctx);
                continue;
            }
            (void)rumble_fn(i, enable != 0 ? left : 0u, enable != 0 ? right : 0u, fn_ctx);
        }
    }

    /* ------------------------------------------------------------------
 * Digital VK_PAD_* extraction (32-bit mask -> exact VK_PAD_* table)
 * ------------------------------------------------------------------ */

    DUET_XINPUT_INLINE uint16_t duet_xinput_bit_to_vk_(uint32_t bit)
    {
        static const uint16_t kVkTable[32] = {
            DUET_VK_PAD_A,                /*  0 */
            DUET_VK_PAD_B,                /*  1 */
            DUET_VK_PAD_X,                /*  2 */
            DUET_VK_PAD_Y,                /*  3 */
            DUET_VK_PAD_RSHOULDER,        /*  4 */
            DUET_VK_PAD_LSHOULDER,        /*  5 */
            DUET_VK_PAD_DPAD_UP,          /*  6 */
            DUET_VK_PAD_DPAD_DOWN,        /*  7 */
            DUET_VK_PAD_DPAD_LEFT,        /*  8 */
            DUET_VK_PAD_DPAD_RIGHT,       /*  9 */
            DUET_VK_PAD_START,            /* 10 */
            DUET_VK_PAD_BACK,             /* 11 */
            DUET_VK_PAD_LTHUMB_PRESS,     /* 12 */
            DUET_VK_PAD_RTHUMB_PRESS,     /* 13 */
            DUET_VK_PAD_LTRIGGER,         /* 14 */
            DUET_VK_PAD_RTRIGGER,         /* 15 */
            DUET_VK_PAD_LTHUMB_UP,        /* 16 */
            DUET_VK_PAD_LTHUMB_DOWN,      /* 17 */
            DUET_VK_PAD_LTHUMB_RIGHT,     /* 18 */
            DUET_VK_PAD_LTHUMB_LEFT,      /* 19 */
            DUET_VK_PAD_LTHUMB_UPLEFT,    /* 20 */
            DUET_VK_PAD_LTHUMB_UPRIGHT,   /* 21 */
            DUET_VK_PAD_LTHUMB_DOWNRIGHT, /* 22 */
            DUET_VK_PAD_LTHUMB_DOWNLEFT,  /* 23 */
            DUET_VK_PAD_RTHUMB_UP,        /* 24 */
            DUET_VK_PAD_RTHUMB_DOWN,      /* 25 */
            DUET_VK_PAD_RTHUMB_RIGHT,     /* 26 */
            DUET_VK_PAD_RTHUMB_LEFT,      /* 27 */
            DUET_VK_PAD_RTHUMB_UPLEFT,    /* 28 */
            DUET_VK_PAD_RTHUMB_UPRIGHT,   /* 29 */
            DUET_VK_PAD_RTHUMB_DOWNRIGHT, /* 30 */
            DUET_VK_PAD_RTHUMB_DOWNLEFT,  /* 31 */
        };
        return bit < 32u ? kVkTable[bit] : 0u;
    }

    /* Classify an analog thumbstick (x, y) into at most one of 8 digital
 * direction bits shifted by `base_bit` (16 for left stick, 24 for right).
 * Uses 32-bit signed arithmetic so INT16_MIN (-32768) never overflows. */
    DUET_XINPUT_INLINE uint32_t duet_xinput_thumb_dir_mask_(int16_t sx, int16_t sy, int32_t deadzone, uint32_t base_bit)
    {
        const int32_t x = (int32_t)sx;
        const int32_t y = (int32_t)sy;
        const int up = (y > deadzone) ? 1 : 0;
        const int down = (y < -deadzone) ? 1 : 0;
        const int right = (x > deadzone) ? 1 : 0;
        const int left = (x < -deadzone) ? 1 : 0;

        if (up && left)
            return 1u << (base_bit + 4u); /* UPLEFT */
        if (up && right)
            return 1u << (base_bit + 5u); /* UPRIGHT */
        if (down && right)
            return 1u << (base_bit + 6u); /* DOWNRIGHT */
        if (down && left)
            return 1u << (base_bit + 7u); /* DOWNLEFT */
        if (up)
            return 1u << (base_bit + 0u); /* UP */
        if (down)
            return 1u << (base_bit + 1u); /* DOWN */
        if (right)
            return 1u << (base_bit + 2u); /* RIGHT */
        if (left)
            return 1u << (base_bit + 3u); /* LEFT */
        return 0u;
    }

    DUET_XINPUT_INLINE uint32_t duet_xinput_wire_to_vk_mask(const DuetGamepadWire* wire)
    {
        if (!wire || wire->connected == 0u)
            return 0u;

        uint32_t mask = 0u;
        const uint16_t b = wire->buttons;
        if ((b & DUET_XINPUT_GAMEPAD_A) != 0u)
            mask |= (1u << 0u);
        if ((b & DUET_XINPUT_GAMEPAD_B) != 0u)
            mask |= (1u << 1u);
        if ((b & DUET_XINPUT_GAMEPAD_X) != 0u)
            mask |= (1u << 2u);
        if ((b & DUET_XINPUT_GAMEPAD_Y) != 0u)
            mask |= (1u << 3u);
        if ((b & DUET_XINPUT_GAMEPAD_RIGHT_SHOULDER) != 0u)
            mask |= (1u << 4u);
        if ((b & DUET_XINPUT_GAMEPAD_LEFT_SHOULDER) != 0u)
            mask |= (1u << 5u);
        if ((b & DUET_XINPUT_GAMEPAD_DPAD_UP) != 0u)
            mask |= (1u << 6u);
        if ((b & DUET_XINPUT_GAMEPAD_DPAD_DOWN) != 0u)
            mask |= (1u << 7u);
        if ((b & DUET_XINPUT_GAMEPAD_DPAD_LEFT) != 0u)
            mask |= (1u << 8u);
        if ((b & DUET_XINPUT_GAMEPAD_DPAD_RIGHT) != 0u)
            mask |= (1u << 9u);
        if ((b & DUET_XINPUT_GAMEPAD_START) != 0u)
            mask |= (1u << 10u);
        if ((b & DUET_XINPUT_GAMEPAD_BACK) != 0u)
            mask |= (1u << 11u);
        if ((b & DUET_XINPUT_GAMEPAD_LEFT_THUMB) != 0u)
            mask |= (1u << 12u);
        if ((b & DUET_XINPUT_GAMEPAD_RIGHT_THUMB) != 0u)
            mask |= (1u << 13u);

        if (wire->left_trigger > DUET_XINPUT_TRIGGER_THRESHOLD)
            mask |= (1u << 14u);
        if (wire->right_trigger > DUET_XINPUT_TRIGGER_THRESHOLD)
            mask |= (1u << 15u);

        mask |= duet_xinput_thumb_dir_mask_(wire->thumb_lx, wire->thumb_ly, DUET_XINPUT_LEFT_THUMB_DEADZONE, 16u);
        mask |= duet_xinput_thumb_dir_mask_(wire->thumb_rx, wire->thumb_ry, DUET_XINPUT_RIGHT_THUMB_DEADZONE, 24u);
        return mask;
    }

    /* ------------------------------------------------------------------
 * Bounded per-slot ring queue + state-diff engine
 * ------------------------------------------------------------------ */

    DUET_XINPUT_INLINE void duet_xinput_slot_reset_locked_(DuetXInputSlotState* slot)
    {
        slot->prev_mask = 0u;
        slot->overflow_drops = 0u;
        slot->head = 0u;
        slot->tail = 0u;
        slot->count = 0u;
        slot->was_connected = 0u;
        slot->repeat_mask = 0u;
    }

    DUET_XINPUT_INLINE void duet_xinput_slot_push_locked_(DuetXInputSlotState* slot, DuetXInputKeystroke ks)
    {
        if (slot->count >= DUET_XINPUT_KEYSTROKE_QUEUE_CAP)
        {
            /* Drop oldest queued keystroke so fresh transitions (especially KEYUP)
         * are never wedged behind stale events in a bounded ring. */
            slot->head = (uint8_t)((uint32_t)(slot->head + 1u) % DUET_XINPUT_KEYSTROKE_QUEUE_CAP);
            slot->count = (uint8_t)(slot->count - 1u);
            slot->overflow_drops += 1u;
        }
        slot->queue[slot->tail] = ks;
        slot->tail = (uint8_t)((uint32_t)(slot->tail + 1u) % DUET_XINPUT_KEYSTROKE_QUEUE_CAP);
        slot->count = (uint8_t)(slot->count + 1u);
    }

    DUET_XINPUT_INLINE int duet_xinput_slot_pop_locked_(DuetXInputSlotState* slot, DuetXInputKeystroke* out)
    {
        if (slot->count == 0u)
            return 0;
        *out = slot->queue[slot->head];
        slot->head = (uint8_t)((uint32_t)(slot->head + 1u) % DUET_XINPUT_KEYSTROKE_QUEUE_CAP);
        slot->count = (uint8_t)(slot->count - 1u);
        return 1;
    }

    DUET_XINPUT_INLINE void duet_xinput_slot_push_bit_locked_(DuetXInputSlotState* slot, uint8_t slot_idx, uint32_t bit,
                                                              uint32_t flags)
    {
        DuetXInputKeystroke ks;
        ks.VirtualKey = duet_xinput_bit_to_vk_(bit);
        ks.Unicode = 0u;
        ks.Flags = (uint16_t)flags;
        ks.UserIndex = slot_idx;
        ks.HidCode = 0u;
        duet_xinput_slot_push_locked_(slot, ks);
    }

    DUET_XINPUT_INLINE void duet_xinput_slot_update_locked_(DuetXInputSlotState* slot, uint8_t slot_idx, int connected,
                                                            const DuetGamepadWire* wire, int muted, uint32_t now_ms)
    {
        if (!connected)
        {
            /* An unplugged pad forgets its vibration request. */
            slot->rumble_left = 0u;
            slot->rumble_right = 0u;
            if (slot->was_connected != 0u || slot->count != 0u || slot->prev_mask != 0u)
                duet_xinput_slot_reset_locked_(slot);
            return;
        }

        if (slot->was_connected == 0u)
        {
            duet_xinput_slot_reset_locked_(slot);
            slot->was_connected = 1u;
        }

        const uint32_t curr_mask = muted ? 0u : duet_xinput_wire_to_vk_mask(wire);
        const uint32_t prev_mask = slot->prev_mask;
        const uint32_t released = prev_mask & ~curr_mask;
        const uint32_t pressed = (~prev_mask) & curr_mask;

        /* Emit KEYUP edges before KEYDOWN edges so stick-direction rolls
     * cleanly release the prior octant before pressing the new one. */
        if (released != 0u)
        {
            for (uint32_t bit = 0u; bit < 32u; ++bit)
            {
                if ((released & (1u << bit)) != 0u)
                {
                    duet_xinput_slot_push_bit_locked_(slot, slot_idx, bit, DUET_XINPUT_KEYSTROKE_KEYUP);
                }
            }
        }

        if (pressed != 0u)
        {
            for (uint32_t bit = 0u; bit < 32u; ++bit)
            {
                if ((pressed & (1u << bit)) != 0u)
                {
                    duet_xinput_slot_push_bit_locked_(slot, slot_idx, bit, DUET_XINPUT_KEYSTROKE_KEYDOWN);
                    slot->repeat_mask = 1u << bit;
                    slot->repeat_at_ms = now_ms + DUET_XINPUT_REPEAT_DELAY_MS;
                }
            }
        }

        slot->prev_mask = curr_mask;

        /* Released, muted or unplugged: no repeat. While the program does not
         * poll, repeats do not pile up; the difference is signed so that the
         * clock may wrap. */
        slot->repeat_mask &= curr_mask;
        if (slot->repeat_mask != 0u && slot->count == 0u && (int32_t)(now_ms - slot->repeat_at_ms) >= 0)
        {
            uint32_t bit = 0u;
            while ((slot->repeat_mask >> bit) != 1u)
                ++bit;
            duet_xinput_slot_push_bit_locked_(slot, slot_idx, bit,
                                              DUET_XINPUT_KEYSTROKE_KEYDOWN | DUET_XINPUT_KEYSTROKE_REPEAT);
            slot->repeat_at_ms = now_ms + DUET_XINPUT_REPEAT_INTERVAL_MS;
        }
    }

    DUET_XINPUT_INLINE uint32_t duet_xinput_get_keystroke(DuetXInputContext* ctx, uint32_t user_index,
                                                          uint32_t reserved, DuetXInputKeystroke* out,
                                                          DuetXInputQueryWireFn query_fn, void* fn_ctx, uint32_t now_ms)
    {
        (void)reserved;
        if (out)
            duet_xinput_zero_(out, (uint32_t)sizeof(*out));
        if (!ctx || !out || !query_fn)
            return DUET_XINPUT_ERROR_BAD_ARGUMENTS;

        if (user_index >= DUET_XINPUT_MAX_SLOTS && user_index != DUET_XUSER_INDEX_ANY)
            return DUET_XINPUT_ERROR_BAD_ARGUMENTS;

        /* Snapshot hardware state outside ctx->lock so syscalls never run
     * while the process-local spinlock is held. */
        if (user_index == DUET_XUSER_INDEX_ANY)
        {
            DuetGamepadWire wires[DUET_XINPUT_MAX_SLOTS];
            int connected[DUET_XINPUT_MAX_SLOTS];
            int any_connected = 0;

            for (uint32_t i = 0u; i < DUET_XINPUT_MAX_SLOTS; ++i)
            {
                duet_xinput_zero_(&wires[i], (uint32_t)sizeof(wires[i]));
                connected[i] = (query_fn(i, &wires[i], fn_ctx) != 0 && wires[i].connected != 0u) ? 1 : 0;
                if (connected[i])
                    any_connected = 1;
            }

            const int muted = duet_xinput_is_disabled_(ctx);
            duet_xinput_lock_(ctx);
            for (uint32_t i = 0u; i < DUET_XINPUT_MAX_SLOTS; ++i)
                duet_xinput_slot_update_locked_(&ctx->slots[i], (uint8_t)i, connected[i], &wires[i], muted, now_ms);

            if (!any_connected)
            {
                duet_xinput_unlock_(ctx);
                return DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED;
            }

            const uint32_t start = (uint32_t)(ctx->any_cursor & 3u);
            for (uint32_t off = 0u; off < DUET_XINPUT_MAX_SLOTS; ++off)
            {
                const uint32_t idx = (start + off) & 3u;
                if (connected[idx] && duet_xinput_slot_pop_locked_(&ctx->slots[idx], out))
                {
                    ctx->any_cursor = (uint8_t)((idx + 1u) & 3u);
                    duet_xinput_unlock_(ctx);
                    return DUET_XINPUT_ERROR_SUCCESS;
                }
            }

            duet_xinput_unlock_(ctx);
            return DUET_XINPUT_ERROR_EMPTY;
        }

        DuetGamepadWire wire;
        duet_xinput_zero_(&wire, (uint32_t)sizeof(wire));
        const int conn = (query_fn(user_index, &wire, fn_ctx) != 0 && wire.connected != 0u) ? 1 : 0;
        const int muted = duet_xinput_is_disabled_(ctx);

        duet_xinput_lock_(ctx);
        duet_xinput_slot_update_locked_(&ctx->slots[user_index], (uint8_t)user_index, conn, &wire, muted, now_ms);
        if (!conn)
        {
            duet_xinput_unlock_(ctx);
            return DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED;
        }
        if (duet_xinput_slot_pop_locked_(&ctx->slots[user_index], out))
        {
            duet_xinput_unlock_(ctx);
            return DUET_XINPUT_ERROR_SUCCESS;
        }
        duet_xinput_unlock_(ctx);
        return DUET_XINPUT_ERROR_EMPTY;
    }

#undef DUET_XINPUT_INLINE

#ifdef __cplusplus
}
#endif

#endif /* DUETOS_USERLAND_XINPUT_H */
