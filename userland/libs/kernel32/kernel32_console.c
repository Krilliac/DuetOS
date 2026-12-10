/*
 * userland/libs/kernel32/kernel32_console.c
 *
 * Console-input surface of the split kernel32.dll: ReadConsoleA/W,
 * ReadConsoleInputA/W, PeekConsoleInputA/W,
 * GetNumberOfConsoleInputEvents, FlushConsoleInputBuffer.
 *
 * Input source — one path, kernel-owned: SYS_STDIN_READ (171)
 * drains the calling process's stdin ring (fed by the kbd-reader
 * task in kernel/core/boot_tasks.cpp once the process holds stdin
 * focus). The ring delivers cooked ASCII bytes; this TU translates
 * them into KEY_EVENT INPUT_RECORDs (down + up pair per byte) via
 * the freestanding core in kernel32_console_input.h and buffers
 * them in a small in-process queue so PeekConsoleInput /
 * GetNumberOfConsoleInputEvents can answer without consuming.
 *
 * SYS_STDIN_PEEK (231) is the non-blocking probe: it reports how
 * many bytes are parked in the kernel ring (optionally copying them)
 * WITHOUT consuming. Peek / GetNumberOfConsoleInputEvents /
 * FlushConsoleInputBuffer combine the userland record queue with
 * that probe, draining known-available bytes through the blocking
 * read only when the probe guarantees it cannot block. A negative
 * probe result (dispatch not yet wired -> -ENOSYS) degrades to the
 * old already-drained-only behaviour instead of failing the call.
 *
 * Thread safety: an atomic spinlock (`g_console_input_lock`) protects
 * both the byte-carry ring and the INPUT_RECORD ring (`head`/`tail` and
 * ring storage). Blocking syscalls (`SYS_STDIN_READ` / `SYS_STDIN_PEEK`)
 * always execute outside the lock so concurrent peekers/flushers never
 * stall behind a blocking reader.
 */

#include "kernel32_console_input.h"
#ifndef DUETOS_CONSOLE_WAVE15_IMPL_ONLY
#include "kernel32_internal.h"
#endif

#ifndef DUETOS_CONSOLE_WAVE15_IMPL_ONLY
/* ------------------------------------------------------------------
 * Syscall glue
 * ------------------------------------------------------------------ */

/* Blocking drain of the kernel stdin ring: returns >= 1 bytes, or
 * negative on bad parameters. */
static long long stdin_read_blocking(void* buf, unsigned cap)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)171), /* SYS_STDIN_READ */
                       "D"((long long)buf), "S"((long long)cap)
                     : "memory");
    return rv;
}

/* Non-blocking probe of the kernel stdin ring: returns the byte
 * count parked there (0 = empty) without consuming; buf/cap of 0/0
 * is the count-only form. Negative on bad parameters or while the
 * SYS_STDIN_PEEK dispatch is not wired (-ENOSYS) — callers treat
 * any <= 0 result as "nothing visible". */
static long long stdin_peek(void* buf, unsigned cap)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)231), /* SYS_STDIN_PEEK */
                       "D"((long long)buf), "S"((long long)cap)
                     : "memory");
    return rv;
}

/* Echo bytes to the console (SYS_WRITE fd=1) for ENABLE_ECHO_INPUT. */
static void console_echo(const char* buf, unsigned len)
{
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)2), /* SYS_WRITE */
                       "D"((long long)1), "S"((long long)buf), "d"((long long)len)
                     : "memory");
}

/* ------------------------------------------------------------------
 * Byte carry — surplus cooked bytes between ReadConsole calls
 *
 * A blocking drain can return more bytes than the current call
 * consumes (type-ahead past Enter). The surplus parks here so the
 * next ReadConsole / ReadConsoleInput call sees it first.
 * ------------------------------------------------------------------ */

static volatile int g_console_input_lock = 0;

static void console_input_lock(void)
{
    for (;;)
    {
        int expected = 0;
        if (__atomic_compare_exchange_n(&g_console_input_lock, &expected, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return;
        syscall_yield();
    }
}

static void console_input_unlock(void)
{
    __atomic_store_n(&g_console_input_lock, 0, __ATOMIC_RELEASE);
}

static unsigned char g_carry[128];
static unsigned g_carry_head = 0;
static unsigned g_carry_tail = 0;

static int carry_pop_locked(unsigned char* c)
{
    if (g_carry_head == g_carry_tail)
        return 0;
    *c = g_carry[g_carry_tail & 127u];
    ++g_carry_tail;
    return 1;
}

static void carry_push_locked(unsigned char c)
{
    if (g_carry_head - g_carry_tail >= 128u)
        ++g_carry_tail; /* drop oldest — matches the stdin-ring policy */
    g_carry[g_carry_head & 127u] = c;
    ++g_carry_head;
}

static int carry_pop(unsigned char* c)
{
    console_input_lock();
    const int ok = carry_pop_locked(c);
    console_input_unlock();
    return ok;
}

/* Fetch one cooked byte: carry first, else block on the kernel
 * ring and park the surplus. Returns 0 only on syscall failure. */
static int stdin_next_byte(unsigned char* c)
{
    if (carry_pop(c))
        return 1;
    unsigned char raw[64];
    const long long got = stdin_read_blocking(raw, sizeof raw);
    if (got <= 0)
        return 0;
    if (got > 1)
    {
        console_input_lock();
        for (long long i = 1; i < got; ++i)
            carry_push_locked(raw[i]);
        console_input_unlock();
    }
    *c = raw[0];
    return 1;
}

/* ------------------------------------------------------------------
 * INPUT_RECORD queue
 * ------------------------------------------------------------------ */

/* Win32 INPUT_RECORD, KEY_EVENT arm only: 20 bytes.
 *   WORD EventType; (2 pad) then KEY_EVENT_RECORD {
 *     BOOL bKeyDown; WORD wRepeatCount; WORD wVirtualKeyCode;
 *     WORD wVirtualScanCode; WCHAR UnicodeChar; DWORD dwControlKeyState; } */
typedef struct
{
    unsigned short event_type;
    unsigned short pad_;
    int key_down;
    unsigned short repeat;
    unsigned short vk;
    unsigned short scan;
    unsigned short uchar; /* WCHAR; the A view reads the low byte */
    DWORD ctrl_state;
} DUETOS_INPUT_RECORD;

#define DUETOS_KEY_EVENT 0x0001

enum
{
    kRecCap = 64 /* power of two */
};
static DUETOS_INPUT_RECORD g_rec[kRecCap];
static unsigned g_rec_head = 0;
static unsigned g_rec_tail = 0;

static unsigned rec_count_locked(void)
{
    return g_rec_head - g_rec_tail;
}

static unsigned rec_count(void)
{
    console_input_lock();
    const unsigned n = rec_count_locked();
    console_input_unlock();
    return n;
}
#endif /* !DUETOS_CONSOLE_WAVE15_IMPL_ONLY */

/* Map a Win32 virtual-key code (VK_*) to its US-104 XT / PS/2 set-1
 * hardware make scan code (0 when no standard set-1 scan code applies). */
static unsigned short VkToScanCode(unsigned short vk)
{
    static const unsigned char kAlphaScan[26] = {
        0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, /* A B C D E F G H */
        0x17, 0x24, 0x25, 0x26, 0x32, 0x31, 0x18, 0x19, /* I J K L M N O P */
        0x10, 0x13, 0x1F, 0x14, 0x16, 0x2F, 0x11, 0x2D, /* Q R S T U V W X */
        0x15, 0x2C                                      /* Y Z */
    };
    static const unsigned char kDigitScan[10] = {
        0x0B, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A /* 0..9 */
    };
    static const unsigned char kNumpadScan[10] = {
        0x52, 0x4F, 0x50, 0x51, 0x4B, 0x4C, 0x4D, 0x47, 0x48, 0x49 /* NUMPAD0..9 */
    };

    if (vk >= 'A' && vk <= 'Z')
        return kAlphaScan[vk - 'A'];
    if (vk >= '0' && vk <= '9')
        return kDigitScan[vk - '0'];
    if (vk >= 0x60 && vk <= 0x69)
        return kNumpadScan[vk - 0x60];
    if (vk >= 0x70 && vk <= 0x79)
        return (unsigned short)(0x3Bu + (vk - 0x70u)); /* VK_F1..VK_F10 */

    switch (vk)
    {
    case 0x08:
        return 0x0E; /* VK_BACK */
    case 0x09:
        return 0x0F; /* VK_TAB */
    case 0x0D:
        return 0x1C; /* VK_RETURN */
    case 0x10:
    case 0xA0:
        return 0x2A; /* VK_SHIFT / VK_LSHIFT */
    case 0xA1:
        return 0x36; /* VK_RSHIFT */
    case 0x11:
    case 0xA2:
    case 0xA3:
        return 0x1D; /* VK_CONTROL / VK_LCONTROL / VK_RCONTROL */
    case 0x12:
    case 0xA4:
    case 0xA5:
        return 0x38; /* VK_MENU / VK_LMENU / VK_RMENU */
    case 0x14:
        return 0x3A; /* VK_CAPITAL */
    case 0x1B:
        return 0x01; /* VK_ESCAPE */
    case 0x20:
        return 0x39; /* VK_SPACE */
    case 0x21:
        return 0x49; /* VK_PRIOR (Page Up) */
    case 0x22:
        return 0x51; /* VK_NEXT (Page Down) */
    case 0x23:
        return 0x4F; /* VK_END */
    case 0x24:
        return 0x47; /* VK_HOME */
    case 0x25:
        return 0x4B; /* VK_LEFT */
    case 0x26:
        return 0x48; /* VK_UP */
    case 0x27:
        return 0x4D; /* VK_RIGHT */
    case 0x28:
        return 0x50; /* VK_DOWN */
    case 0x2D:
        return 0x52; /* VK_INSERT */
    case 0x2E:
        return 0x53; /* VK_DELETE */
    case 0x6A:
        return 0x37; /* VK_MULTIPLY */
    case 0x6B:
        return 0x4E; /* VK_ADD */
    case 0x6D:
        return 0x4A; /* VK_SUBTRACT */
    case 0x6E:
        return 0x53; /* VK_DECIMAL */
    case 0x6F:
        return 0x35; /* VK_DIVIDE */
    case 0x7A:
        return 0x57; /* VK_F11 */
    case 0x7B:
        return 0x58; /* VK_F12 */
    case 0x90:
        return 0x45; /* VK_NUMLOCK */
    case 0x91:
        return 0x46; /* VK_SCROLL */
    case 0xBA:
        return 0x27; /* VK_OEM_1 ';' */
    case 0xBB:
        return 0x0D; /* VK_OEM_PLUS '=' */
    case 0xBC:
        return 0x33; /* VK_OEM_COMMA ',' */
    case 0xBD:
        return 0x0C; /* VK_OEM_MINUS '-' */
    case 0xBE:
        return 0x34; /* VK_OEM_PERIOD '.' */
    case 0xBF:
        return 0x35; /* VK_OEM_2 '/' */
    case 0xC0:
        return 0x29; /* VK_OEM_3 '`' */
    case 0xDB:
        return 0x1A; /* VK_OEM_4 '[' */
    case 0xDC:
        return 0x2B; /* VK_OEM_5 '\\' */
    case 0xDD:
        return 0x1B; /* VK_OEM_6 ']' */
    case 0xDE:
        return 0x28; /* VK_OEM_7 '\'' */
    default:
        return 0;
    }
}

#ifndef DUETOS_CONSOLE_WAVE15_IMPL_ONLY
static void rec_push_stroke_locked(const duetos_key_stroke* ks)
{
    /* Down + up pair per byte, dropping the oldest pair on
     * overflow so the ring never splits a pair. */
    if (rec_count_locked() + 2u > (unsigned)kRecCap)
        g_rec_tail += 2;
    DUETOS_INPUT_RECORD r;
    r.event_type = DUETOS_KEY_EVENT;
    r.pad_ = 0;
    r.key_down = 1;
    r.repeat = 1;
    r.vk = ks->vk;
    r.scan = VkToScanCode(ks->vk);
    r.uchar = ks->ascii;
    r.ctrl_state = ks->ctrl_state;
    g_rec[g_rec_head & (kRecCap - 1u)] = r;
    ++g_rec_head;
    r.key_down = 0;
    g_rec[g_rec_head & (kRecCap - 1u)] = r;
    ++g_rec_head;
}

/* Refill the record queue, blocking until at least one key event
 * is queued. Carry bytes (type-ahead) translate without blocking. */
static int rec_fill_blocking(void)
{
    console_input_lock();
    unsigned char c;
    while (carry_pop_locked(&c))
    {
        duetos_key_stroke ks;
        duetos_console_byte_to_stroke(c, &ks);
        rec_push_stroke_locked(&ks);
    }
    if (rec_count_locked() != 0)
    {
        console_input_unlock();
        return 1;
    }
    console_input_unlock();

    unsigned char raw[24]; /* 24 bytes -> up to 48 records, < kRecCap */
    const long long got = stdin_read_blocking(raw, sizeof raw);
    if (got <= 0)
        return 0;
    console_input_lock();
    for (long long i = 0; i < got; ++i)
    {
        duetos_key_stroke ks;
        duetos_console_byte_to_stroke(raw[i], &ks);
        rec_push_stroke_locked(&ks);
    }
    const int have = rec_count_locked() != 0;
    console_input_unlock();
    return have;
}

/* Move input toward the record queue WITHOUT ever blocking: first
 * translate parked type-ahead bytes, then pull bytes already sitting
 * in the kernel stdin ring. The kernel drain routes through the
 * blocking SYS_STDIN_READ, but only for byte counts the probe just
 * reported available — with this TU as the ring's sole consumer that
 * read returns immediately. Chunks are sized so translation (down+up
 * pair per byte) never overflows the record ring; whatever does not
 * fit stays in the kernel ring and is folded into counts via
 * duetos_console_prospective_events. Returns the residual kernel-ring
 * byte count that was NOT drained (0 when fully drained or probe
 * unavailable). */
static long long rec_fill_nonblocking(void)
{
    console_input_lock();
    unsigned char c;
    while (carry_pop_locked(&c))
    {
        duetos_key_stroke ks;
        duetos_console_byte_to_stroke(c, &ks);
        rec_push_stroke_locked(&ks);
    }
    console_input_unlock();

    long long avail = stdin_peek((void*)0, 0);
    while (avail > 0)
    {
        unsigned char raw[32];
        const unsigned cur_rec = rec_count();
        const unsigned free_slots = cur_rec < (unsigned)kRecCap ? ((unsigned)kRecCap - cur_rec) : 0u;
        const unsigned want = duetos_console_drain_chunk(free_slots, avail, (unsigned)sizeof raw);
        if (want == 0)
            break; /* record ring full — leave the rest in the kernel ring */
        const long long got = stdin_read_blocking(raw, want);
        if (got <= 0)
            break;
        console_input_lock();
        for (long long i = 0; i < got; ++i)
        {
            duetos_key_stroke ks;
            duetos_console_byte_to_stroke(raw[i], &ks);
            rec_push_stroke_locked(&ks);
        }
        console_input_unlock();
        avail -= got;
    }
    return avail > 0 ? avail : 0;
}

static void rec_copy_out(DUETOS_INPUT_RECORD* dst, DWORD max, DWORD* copied, int consume)
{
    console_input_lock();
    DWORD n = 0;
    unsigned tail = g_rec_tail;
    while (n < max && tail != g_rec_head)
    {
        dst[n++] = g_rec[tail & (kRecCap - 1u)];
        ++tail;
    }
    if (consume)
        g_rec_tail = tail;
    console_input_unlock();
    *copied = n;
}

/* ------------------------------------------------------------------
 * Exports — event-mode input
 * ------------------------------------------------------------------ */

__declspec(dllexport) BOOL ReadConsoleInputW(HANDLE hConsoleInput, void* lpBuffer, DWORD nLength,
                                             DWORD* lpNumberOfEventsRead)
{
    if (!kernel32_is_std_in_raw((unsigned long long)(UINT_PTR)hConsoleInput))
    {
        if (lpNumberOfEventsRead != (DWORD*)0)
            *lpNumberOfEventsRead = 0;
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    if (lpBuffer == (void*)0 || nLength == 0)
    {
        if (lpNumberOfEventsRead != (DWORD*)0)
            *lpNumberOfEventsRead = 0;
        return 0;
    }
    while (rec_count() == 0)
    {
        if (!rec_fill_blocking())
        {
            /* Syscall failure (no process context / bad ring) —
             * fail rather than spin. */
            if (lpNumberOfEventsRead != (DWORD*)0)
                *lpNumberOfEventsRead = 0;
            return 0;
        }
    }
    DWORD copied = 0;
    rec_copy_out((DUETOS_INPUT_RECORD*)lpBuffer, nLength, &copied, 1);
    if (lpNumberOfEventsRead != (DWORD*)0)
        *lpNumberOfEventsRead = copied;
    return 1;
}

/* The A and W records only differ in the uChar arm (CHAR vs WCHAR
 * in the same 2-byte slot); for the ASCII range the layouts are
 * byte-identical, so the A export shares the W implementation. */
__declspec(dllexport) BOOL ReadConsoleInputA(HANDLE hConsoleInput, void* lpBuffer, DWORD nLength,
                                             DWORD* lpNumberOfEventsRead)
{
    return ReadConsoleInputW(hConsoleInput, lpBuffer, nLength, lpNumberOfEventsRead);
}

__declspec(dllexport) BOOL PeekConsoleInputW(HANDLE hConsoleInput, void* lpBuffer, DWORD nLength,
                                             DWORD* lpNumberOfEventsRead)
{
    if (!kernel32_is_std_in_raw((unsigned long long)(UINT_PTR)hConsoleInput))
    {
        if (lpNumberOfEventsRead != (DWORD*)0)
            *lpNumberOfEventsRead = 0;
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    if (lpBuffer == (void*)0 || nLength == 0)
    {
        if (lpNumberOfEventsRead != (DWORD*)0)
            *lpNumberOfEventsRead = 0;
        return lpBuffer == (void*)0 ? 0 : 1;
    }
    /* Surface parked type-ahead AND bytes still in the kernel ring,
     * but never block — an empty pipeline reports zero events. */
    rec_fill_nonblocking();
    DWORD copied = 0;
    rec_copy_out((DUETOS_INPUT_RECORD*)lpBuffer, nLength, &copied, 0);
    if (lpNumberOfEventsRead != (DWORD*)0)
        *lpNumberOfEventsRead = copied;
    return 1;
}

__declspec(dllexport) BOOL PeekConsoleInputA(HANDLE hConsoleInput, void* lpBuffer, DWORD nLength,
                                             DWORD* lpNumberOfEventsRead)
{
    return PeekConsoleInputW(hConsoleInput, lpBuffer, nLength, lpNumberOfEventsRead);
}

__declspec(dllexport) BOOL GetNumberOfConsoleInputEvents(HANDLE hConsoleInput, DWORD* lpNumberOfEvents)
{
    if (!kernel32_is_std_in_raw((unsigned long long)(UINT_PTR)hConsoleInput))
    {
        if (lpNumberOfEvents != (DWORD*)0)
            *lpNumberOfEvents = 0;
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    if (lpNumberOfEvents == (DWORD*)0)
        return 0;
    /* Fold parked type-ahead and kernel-ring bytes into the visible
     * count. Bytes the record ring could not hold stay in the kernel
     * ring and are counted prospectively (down+up pair per byte). */
    const long long residual = rec_fill_nonblocking();
    *lpNumberOfEvents = duetos_console_prospective_events(rec_count(), residual);
    return 1;
}

__declspec(dllexport) BOOL FlushConsoleInputBuffer(HANDLE hConsoleInput)
{
    if (!kernel32_is_std_in_raw((unsigned long long)(UINT_PTR)hConsoleInput))
    {
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    console_input_lock();
    g_rec_tail = g_rec_head;
    g_carry_tail = g_carry_head;
    console_input_unlock();
    /* Discard bytes already parked in the kernel stdin ring: snapshot
     * the available count once, then drain exactly that many bytes
     * through the blocking read (which cannot block for bytes the
     * probe reported). The one-shot snapshot bounds the loop — bytes
     * typed after the flush began are legitimately post-flush input. */
    long long avail = stdin_peek((void*)0, 0);
    while (avail > 0)
    {
        unsigned char discard[64];
        unsigned want = (unsigned)sizeof discard;
        if (avail < (long long)want)
            want = (unsigned)avail;
        const long long got = stdin_read_blocking(discard, want);
        if (got <= 0)
            break;
        avail -= got;
    }
    return 1;
}
#endif /* !DUETOS_CONSOLE_WAVE15_IMPL_ONLY */

/* ------------------------------------------------------------------
 * Exports — character-mode input (ReadConsoleA/W)
 * ------------------------------------------------------------------ */

/* Win32 CONSOLE_READCONSOLE_CONTROL (16 bytes on both x86 and x64). */
typedef struct DUETOS_CONSOLE_READCONSOLE_CONTROL
{
    DWORD nLength;
    DWORD nInitialChars;
    DWORD dwCtrlWakeupMask;
    DWORD dwControlKeyState;
} DUETOS_CONSOLE_READCONSOLE_CONTROL;

static int read_console_validate_control(const DUETOS_CONSOLE_READCONSOLE_CONTROL* ctrl, DWORD cap)
{
    if (ctrl == (const DUETOS_CONSOLE_READCONSOLE_CONTROL*)0)
        return 1;
    if (ctrl->nLength != (DWORD)sizeof(DUETOS_CONSOLE_READCONSOLE_CONTROL))
        return 0;
    if (ctrl->nInitialChars > cap)
        return 0;
    return 1;
}

static void read_console_put_char(void* dst, DWORD idx, int is_wide, unsigned char c)
{
    if (is_wide)
        ((wchar_t16*)dst)[idx] = (wchar_t16)c;
    else
        ((char*)dst)[idx] = (char)c;
}

/* Cooked-mode core shared by both width variants. Honours the
 * stdin handle's mode word AND CONSOLE_READCONSOLE_CONTROL:
 *   ENABLE_LINE_INPUT (0x2): accumulate until Enter or a control byte
 *     matching dwCtrlWakeupMask (bit 1u << c for c < 32); DEL/BS edits
 *     the tail; Enter terminates with "\r\n" (Win32 contract).
 *   ENABLE_ECHO_INPUT (0x4): echo typed bytes ("\b \b" for an
 *     edit, "\r\n" for Enter).
 *   pInputControl: honors nLength validation, nInitialChars pre-filled
 *     prefix, dwCtrlWakeupMask early wakeup, and updates
 *     dwControlKeyState on wakeup.
 * Raw mode returns whatever one blocking drain hands back. */
static DWORD read_console_core(void* dst, DWORD cap, int is_wide, DUETOS_CONSOLE_READCONSOLE_CONTROL* ctrl)
{
    const DWORD mode = kernel32_console_mode_of((HANDLE)(UINT_PTR)0xFFFFFFF6ULL); /* STD_INPUT_HANDLE */
    const int line_mode = (mode & 0x2u) != 0;
    const int echo = (mode & 0x4u) != 0;
    DWORD len = (ctrl != (DUETOS_CONSOLE_READCONSOLE_CONTROL*)0) ? ctrl->nInitialChars : 0u;
    const DWORD wakeup_mask = (ctrl != (DUETOS_CONSOLE_READCONSOLE_CONTROL*)0) ? ctrl->dwCtrlWakeupMask : 0u;
    if (ctrl != (DUETOS_CONSOLE_READCONSOLE_CONTROL*)0)
        ctrl->dwControlKeyState = 0u;

    if (!line_mode)
    {
        if (len >= cap)
            return len;
        unsigned char c;
        if (!stdin_next_byte(&c))
            return len;
        read_console_put_char(dst, len++, is_wide, c);
        if (echo)
            console_echo((const char*)&c, 1);
        /* Drain any parked type-ahead without blocking again. */
        while (len < cap && carry_pop(&c))
        {
            read_console_put_char(dst, len++, is_wide, c);
            if (echo)
                console_echo((const char*)&c, 1);
        }
        return len;
    }

    for (;;)
    {
        unsigned char c;
        if (!stdin_next_byte(&c))
            return len;
        if (c < 32u && (wakeup_mask & (1u << c)) != 0u)
        {
            if (len < cap)
                read_console_put_char(dst, len++, is_wide, c);
            if (ctrl != (DUETOS_CONSOLE_READCONSOLE_CONTROL*)0)
            {
                duetos_key_stroke ks;
                duetos_console_byte_to_stroke(c, &ks);
                ctrl->dwControlKeyState = ks.ctrl_state;
            }
            return len;
        }
        if (c == 0x7F || c == 0x08)
        {
            if (len > 0)
            {
                --len;
                if (echo)
                    console_echo("\b \b", 3);
            }
            continue;
        }
        if (c == '\n' || c == '\r')
        {
            if (echo)
                console_echo("\r\n", 2);
            if (len < cap)
                read_console_put_char(dst, len++, is_wide, '\r');
            if (len < cap)
                read_console_put_char(dst, len++, is_wide, '\n');
            return len;
        }
        if (len + 2u < cap) /* keep room for the trailing CR LF */
        {
            read_console_put_char(dst, len++, is_wide, c);
            if (echo)
                console_echo((const char*)&c, 1);
        }
    }
}

#ifndef DUETOS_CONSOLE_WAVE15_IMPL_ONLY
__declspec(dllexport) BOOL ReadConsoleA(HANDLE hConsoleInput, void* lpBuffer, DWORD nNumberOfCharsToRead,
                                        DWORD* lpNumberOfCharsRead, void* pInputControl)
{
    (void)hConsoleInput;
    if (lpBuffer == (void*)0 || nNumberOfCharsToRead == 0)
    {
        if (lpNumberOfCharsRead != (DWORD*)0)
            *lpNumberOfCharsRead = 0;
        return lpBuffer == (void*)0 ? 0 : 1;
    }
    DUETOS_CONSOLE_READCONSOLE_CONTROL* ctrl = (DUETOS_CONSOLE_READCONSOLE_CONTROL*)pInputControl;
    if (!read_console_validate_control(ctrl, nNumberOfCharsToRead))
    {
        if (lpNumberOfCharsRead != (DWORD*)0)
            *lpNumberOfCharsRead = 0;
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    const DWORD got = read_console_core(lpBuffer, nNumberOfCharsToRead, 0, ctrl);
    if (lpNumberOfCharsRead != (DWORD*)0)
        *lpNumberOfCharsRead = got;
    return 1;
}

__declspec(dllexport) BOOL ReadConsoleW(HANDLE hConsoleInput, wchar_t16* lpBuffer, DWORD nNumberOfCharsToRead,
                                        DWORD* lpNumberOfCharsRead, void* pInputControl)
{
    (void)hConsoleInput;
    if (lpBuffer == (wchar_t16*)0 || nNumberOfCharsToRead == 0)
    {
        if (lpNumberOfCharsRead != (DWORD*)0)
            *lpNumberOfCharsRead = 0;
        return lpBuffer == (wchar_t16*)0 ? 0 : 1;
    }
    DUETOS_CONSOLE_READCONSOLE_CONTROL* ctrl = (DUETOS_CONSOLE_READCONSOLE_CONTROL*)pInputControl;
    if (!read_console_validate_control(ctrl, nNumberOfCharsToRead))
    {
        if (lpNumberOfCharsRead != (DWORD*)0)
            *lpNumberOfCharsRead = 0;
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    const DWORD got = read_console_core(lpBuffer, nNumberOfCharsToRead, 1, ctrl);
    if (lpNumberOfCharsRead != (DWORD*)0)
        *lpNumberOfCharsRead = got;
    return 1;
}

__declspec(dllexport) BOOL WriteConsoleOutputA(HANDLE hConsoleOutput, const void* lpBuffer, DWORD dwBufferSize,
                                               DWORD dwBufferCoord, void* lpWriteRegion)
{
    (void)hConsoleOutput;
    (void)lpBuffer;
    (void)dwBufferSize;
    (void)dwBufferCoord;
    (void)lpWriteRegion;
    return 1;
}

__declspec(dllexport) BOOL WriteConsoleOutputCharacterA(HANDLE hConsoleOutput, const char* lpCharacter, DWORD nLength,
                                                        DWORD dwWriteCoord, DWORD* lpNumberOfCharsWritten)
{
    (void)hConsoleOutput;
    (void)dwWriteCoord;
    if (lpCharacter == (const char*)0)
    {
        if (lpNumberOfCharsWritten != (DWORD*)0)
            *lpNumberOfCharsWritten = 0;
        return 0;
    }
    if (nLength > 0)
    {
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)2) /* SYS_WRITE */, "D"((long long)1), "S"((long long)(UINT_PTR)lpCharacter),
                           "d"((long long)nLength)
                         : "memory");
        (void)rv;
    }
    if (lpNumberOfCharsWritten != (DWORD*)0)
        *lpNumberOfCharsWritten = nLength;
    return 1;
}

__declspec(dllexport) BOOL Beep(DWORD dwFreq, DWORD dwDuration)
{
    (void)dwFreq;
    (void)dwDuration;
    return 1;
}

__declspec(dllexport) BOOL AttachConsole(DWORD dwProcessId)
{
    (void)dwProcessId;
    return 1;
}
#endif /* !DUETOS_CONSOLE_WAVE15_IMPL_ONLY */
