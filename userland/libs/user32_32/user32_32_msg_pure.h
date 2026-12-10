/*
 * userland/libs/user32_32/user32_32_msg_pure.h
 *
 * Pure message-routing helpers for the i386 (PE32) user32 companion:
 * the TIMERPROC table SetTimer / KillTimer / DispatchMessage share,
 * and the input-message classification the disabled-window filter
 * uses. No syscalls, so tests/host/test_user32_32_gap_closures.cpp
 * drives the same code the DLL runs.
 *
 * Ownership / threading: a User32TimerProcTable is plain caller-owned
 * storage. The functions do no locking; user32_32_misc.c serialises
 * every access to the DLL's single instance with its own spinlock.
 * Nothing allocates.
 */

#ifndef DUETOS_USER32_32_MSG_PURE_H
#define DUETOS_USER32_32_MSG_PURE_H

#define USER32_32_WM_TIMER 0x0113u
#define USER32_32_WM_KEYFIRST 0x0100u
#define USER32_32_WM_KEYLAST 0x0109u
#define USER32_32_WM_MOUSEFIRST 0x0200u
#define USER32_32_WM_MOUSELAST 0x020Eu
#define USER32_32_WM_MOUSEWHEEL 0x020Au
#define USER32_32_WM_MOUSEHWHEEL 0x020Eu

/* One slot per live (window, timer id) pair that was armed with a
 * non-NULL TIMERPROC. Timers armed without a callback take no slot. */
#define USER32_32_TIMER_PROC_CAP 64

typedef struct
{
    unsigned hwnd; /* 0 == free slot */
    unsigned id;
    unsigned proc; /* TIMERPROC address, never 0 in a used slot */
} User32TimerProcSlot;

typedef struct
{
    User32TimerProcSlot slots[USER32_32_TIMER_PROC_CAP];
} User32TimerProcTable;

static inline int user32_32_timer_proc_find(const User32TimerProcTable* tbl, unsigned hwnd, unsigned id)
{
    int i;
    if (!tbl || hwnd == 0u)
        return -1;
    for (i = 0; i < USER32_32_TIMER_PROC_CAP; ++i)
    {
        if (tbl->slots[i].hwnd == hwnd && tbl->slots[i].id == id)
            return i;
    }
    return -1;
}

/* The TIMERPROC registered for (hwnd, id), or 0 when the timer has
 * none (or does not exist). */
static inline unsigned user32_32_timer_proc_lookup(const User32TimerProcTable* tbl, unsigned hwnd, unsigned id)
{
    const int i = user32_32_timer_proc_find(tbl, hwnd, id);
    return (i < 0) ? 0u : tbl->slots[i].proc;
}

/* Forget the callback for (hwnd, id). Returns 1 if one was recorded. */
static inline int user32_32_timer_proc_clear(User32TimerProcTable* tbl, unsigned hwnd, unsigned id)
{
    const int i = user32_32_timer_proc_find(tbl, hwnd, id);
    if (i < 0)
        return 0;
    tbl->slots[i].hwnd = 0u;
    tbl->slots[i].id = 0u;
    tbl->slots[i].proc = 0u;
    return 1;
}

/* Record `proc` as the callback of (hwnd, id), replacing any earlier
 * one; proc == 0 clears it (SetTimer re-arming an existing timer
 * without a callback turns it back into a WM_TIMER-to-WNDPROC timer).
 * Returns 1 on success, 0 when hwnd is NULL or every slot is taken. */
static inline int user32_32_timer_proc_set(User32TimerProcTable* tbl, unsigned hwnd, unsigned id, unsigned proc)
{
    int i;
    if (!tbl || hwnd == 0u)
        return 0;
    if (proc == 0u)
    {
        (void)user32_32_timer_proc_clear(tbl, hwnd, id);
        return 1;
    }
    i = user32_32_timer_proc_find(tbl, hwnd, id);
    if (i < 0)
    {
        int k;
        for (k = 0; k < USER32_32_TIMER_PROC_CAP; ++k)
        {
            if (tbl->slots[k].hwnd == 0u)
            {
                i = k;
                break;
            }
        }
    }
    if (i < 0)
        return 0;
    tbl->slots[i].hwnd = hwnd;
    tbl->slots[i].id = id;
    tbl->slots[i].proc = proc;
    return 1;
}

/* Drop every callback that belongs to `hwnd` (the window was
 * destroyed, which also destroys its timers). Returns the count. */
static inline unsigned user32_32_timer_proc_clear_window(User32TimerProcTable* tbl, unsigned hwnd)
{
    unsigned n = 0u;
    int i;
    if (!tbl || hwnd == 0u)
        return 0u;
    for (i = 0; i < USER32_32_TIMER_PROC_CAP; ++i)
    {
        if (tbl->slots[i].hwnd == hwnd)
        {
            tbl->slots[i].hwnd = 0u;
            tbl->slots[i].id = 0u;
            tbl->slots[i].proc = 0u;
            ++n;
        }
    }
    return n;
}

static inline int user32_32_is_keyboard_msg(unsigned msg)
{
    return msg >= USER32_32_WM_KEYFIRST && msg <= USER32_32_WM_KEYLAST;
}

static inline int user32_32_is_mouse_msg(unsigned msg)
{
    return msg >= USER32_32_WM_MOUSEFIRST && msg <= USER32_32_WM_MOUSELAST;
}

/* Mouse messages whose lParam is a CLIENT-relative point, i.e. every
 * one except the two wheel messages (those carry screen coordinates
 * and need no translation when re-targeted to another window). */
static inline int user32_32_mouse_msg_has_client_point(unsigned msg)
{
    return user32_32_is_mouse_msg(msg) && msg != USER32_32_WM_MOUSEWHEEL && msg != USER32_32_WM_MOUSEHWHEEL;
}

/* Shift the MAKELPARAM(x, y) point in a mouse message by (dx, dy),
 * keeping each coordinate a signed 16-bit value as Win32 packs it. */
static inline unsigned user32_32_lparam_offset_point(unsigned lparam, int dx, int dy)
{
    const int x = (int)(short)(unsigned short)(lparam & 0xFFFFu) + dx;
    const int y = (int)(short)(unsigned short)((lparam >> 16) & 0xFFFFu) + dy;
    return ((unsigned)x & 0xFFFFu) | (((unsigned)y & 0xFFFFu) << 16);
}

#endif /* DUETOS_USER32_32_MSG_PURE_H */
