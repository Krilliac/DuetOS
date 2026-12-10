#include "drivers/tty/pty.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "sync/spinlock.h"
#endif

namespace duetos::drivers::tty
{

namespace
{

constexpr u32 kMaxDeferredSignals = 16u;
constexpr u32 kPumpChunkBytes = 256u;

struct PtyByteRing
{
    u8 buf[kPtyRingCapacity];
    u32 head;
    u32 tail;
    u32 len;
};

struct PtySlot
{
    bool in_use;
    bool master_open;
    bool hangup;
    u32 slave_open_count;
    u32 eof_pending;

    PtyTermios termios;
    PtyWinsize winsize;

    PtyByteRing master_rx; // Slave output + input echo waiting for master read
    PtyByteRing slave_rx;  // Committed master input waiting for slave read

    u8 canon_buf[kPtyCanonLineCap];
    u32 canon_len;

    PtySignalCallback sig_cb;
    void* sig_ctx;
    PtyWinchCallback winch_cb;
    void* winch_ctx;

    video::ConsoleSessionId bound_console_session;

    u64 sigint_count;
    u64 sigquit_count;
    u64 sigtstp_count;
    u64 sighup_count;
    u64 winch_count;
    u64 master_bytes_in;
    u64 slave_bytes_in;
};

constinit PtySlot g_pty_slots[kMaxPtyPairs] = {};

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
struct PtySpinLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

constinit PtySpinLock g_pty_lock = {};

class PtyLockGuard
{
  public:
    explicit PtyLockGuard(PtySpinLock& lock) : m_lock(lock)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange(&m_lock.state, 1) != 0)
        {
            _mm_pause();
        }
#else
        while (__atomic_exchange_n(&m_lock.state, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
#endif
    }

    ~PtyLockGuard()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    PtyLockGuard(const PtyLockGuard&) = delete;
    PtyLockGuard& operator=(const PtyLockGuard&) = delete;

  private:
    PtySpinLock& m_lock;
};
#else
constinit sync::SpinLock g_pty_lock = {};
using PtyLockGuard = sync::SpinLockGuard;
#endif

void RingReset(PtyByteRing& r)
{
    r.head = 0u;
    r.tail = 0u;
    r.len = 0u;
}

u32 RingFree(const PtyByteRing& r)
{
    return kPtyRingCapacity - r.len;
}

bool RingPush(PtyByteRing& r, u8 byte)
{
    if (r.len >= kPtyRingCapacity)
    {
        return false;
    }
    r.buf[r.tail] = byte;
    r.tail = (r.tail + 1u) % kPtyRingCapacity;
    ++r.len;
    return true;
}

bool RingPop(PtyByteRing& r, u8* out)
{
    if (r.len == 0u)
    {
        return false;
    }
    *out = r.buf[r.head];
    r.head = (r.head + 1u) % kPtyRingCapacity;
    --r.len;
    return true;
}

void ResetSlotLocked(PtySlot& slot)
{
    slot.in_use = false;
    slot.master_open = false;
    slot.hangup = false;
    slot.slave_open_count = 0u;
    slot.eof_pending = 0u;
    slot.termios = PtyTermios{};
    slot.winsize = PtyWinsize{};
    RingReset(slot.master_rx);
    RingReset(slot.slave_rx);
    slot.canon_len = 0u;
    slot.sig_cb = nullptr;
    slot.sig_ctx = nullptr;
    slot.winch_cb = nullptr;
    slot.winch_ctx = nullptr;
    slot.bound_console_session = video::kConsoleSessionInvalid;
    slot.sigint_count = 0u;
    slot.sigquit_count = 0u;
    slot.sigtstp_count = 0u;
    slot.sighup_count = 0u;
    slot.winch_count = 0u;
    slot.master_bytes_in = 0u;
    slot.slave_bytes_in = 0u;
}

void EchoOutputByteLocked(PtySlot& slot, u8 byte)
{
    if ((slot.termios.oflag & kPtyOnlcr) != 0u && byte == '\n')
    {
        if (RingFree(slot.master_rx) >= 2u)
        {
            (void)RingPush(slot.master_rx, '\r');
            (void)RingPush(slot.master_rx, '\n');
        }
        return;
    }
    (void)RingPush(slot.master_rx, byte);
}

void EchoEraseLocked(PtySlot& slot)
{
    if ((slot.termios.lflag & kPtyEcho) == 0u)
    {
        return;
    }
    if ((slot.termios.lflag & kPtyEchoe) != 0u)
    {
        if (RingFree(slot.master_rx) >= 3u)
        {
            (void)RingPush(slot.master_rx, '\b');
            (void)RingPush(slot.master_rx, ' ');
            (void)RingPush(slot.master_rx, '\b');
        }
        return;
    }
    (void)RingPush(slot.master_rx, '\b');
}

void EchoCaretCtrlLocked(PtySlot& slot, u8 ctrl_byte, bool emit_newline)
{
    if ((slot.termios.lflag & kPtyEcho) == 0u)
    {
        return;
    }
    if (RingFree(slot.master_rx) >= 2u)
    {
        const u8 printable = static_cast<u8>((static_cast<u32>(ctrl_byte) & 0x1Fu) + static_cast<u32>('@'));
        (void)RingPush(slot.master_rx, '^');
        (void)RingPush(slot.master_rx, printable);
    }
    if (emit_newline)
    {
        EchoOutputByteLocked(slot, '\n');
    }
}

void FlushCanonToSlaveLocked(PtySlot& slot)
{
    for (u32 i = 0u; i < slot.canon_len; ++i)
    {
        if (!RingPush(slot.slave_rx, slot.canon_buf[i]))
        {
            break;
        }
    }
    slot.canon_len = 0u;
}

bool BytesEqual(const u8* a, const char* b, usize n)
{
    for (usize i = 0u; i < n; ++i)
    {
        if (a[i] != static_cast<u8>(b[i]))
        {
            return false;
        }
    }
    return true;
}

bool ContainsBytes(const u8* haystack, usize hay_len, const char* needle, usize needle_len)
{
    if (needle_len == 0u)
    {
        return true;
    }
    if (hay_len < needle_len)
    {
        return false;
    }
    for (usize i = 0u; i + needle_len <= hay_len; ++i)
    {
        if (BytesEqual(haystack + i, needle, needle_len))
        {
            return true;
        }
    }
    return false;
}

void EmitSelfTestFail(const char* stage)
{
    arch::SerialWrite("[pty-selftest] FAIL (");
    arch::SerialWrite(stage != nullptr ? stage : "unknown");
    arch::SerialWrite(")\n");
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x200Eu);
}

} // namespace

void PtyResetAll()
{
    PtyLockGuard guard(g_pty_lock);
    for (u32 i = 0u; i < kMaxPtyPairs; ++i)
    {
        ResetSlotLocked(g_pty_slots[i]);
    }
}

bool PtyOpen(PtyId* out_id)
{
    if (out_id == nullptr)
    {
        return false;
    }
    PtyLockGuard guard(g_pty_lock);
    for (u32 i = 0u; i < kMaxPtyPairs; ++i)
    {
        if (!g_pty_slots[i].in_use)
        {
            PtySlot& slot = g_pty_slots[i];
            ResetSlotLocked(slot);
            slot.in_use = true;
            slot.master_open = true;
            slot.slave_open_count = 1u;
            *out_id = i;
            return true;
        }
    }
    *out_id = kInvalidPtyId;
    return false;
}

bool PtyOpenSlave(PtyId id)
{
    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs)
    {
        return false;
    }
    PtySlot& slot = g_pty_slots[id];
    if (!slot.in_use || !slot.master_open || slot.slave_open_count == 0xFFFFFFFFu)
    {
        return false;
    }
    ++slot.slave_open_count;
    return true;
}

bool PtyCloseMaster(PtyId id)
{
    PtySignalCallback sig_cb = nullptr;
    void* sig_ctx = nullptr;
    bool notify_hup = false;

    {
        PtyLockGuard guard(g_pty_lock);
        if (id >= kMaxPtyPairs)
        {
            return false;
        }
        PtySlot& slot = g_pty_slots[id];
        if (!slot.in_use || !slot.master_open)
        {
            return false;
        }

        slot.master_open = false;
        slot.hangup = true;
        slot.bound_console_session = video::kConsoleSessionInvalid;

        if (slot.slave_open_count > 0u)
        {
            ++slot.sighup_count;
            sig_cb = slot.sig_cb;
            sig_ctx = slot.sig_ctx;
            notify_hup = (sig_cb != nullptr);
        }
        else
        {
            ResetSlotLocked(slot);
        }
    }

    if (notify_hup)
    {
        sig_cb(id, PtySignalEvent::SigHup, sig_ctx);
    }
    return true;
}

bool PtyCloseSlave(PtyId id)
{
    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs)
    {
        return false;
    }
    PtySlot& slot = g_pty_slots[id];
    if (!slot.in_use || slot.slave_open_count == 0u)
    {
        return false;
    }

    --slot.slave_open_count;
    if (!slot.master_open && slot.slave_open_count == 0u)
    {
        ResetSlotLocked(slot);
    }
    return true;
}

bool PtyIsOpen(PtyId id)
{
    PtyLockGuard guard(g_pty_lock);
    return (id < kMaxPtyPairs) && g_pty_slots[id].in_use;
}

bool PtyIsMasterOpen(PtyId id)
{
    PtyLockGuard guard(g_pty_lock);
    return (id < kMaxPtyPairs) && g_pty_slots[id].in_use && g_pty_slots[id].master_open;
}

u32 PtySlaveOpenCount(PtyId id)
{
    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use)
    {
        return 0u;
    }
    return g_pty_slots[id].slave_open_count;
}

bool PtyIsHangup(PtyId id)
{
    PtyLockGuard guard(g_pty_lock);
    return (id < kMaxPtyPairs) && g_pty_slots[id].in_use && g_pty_slots[id].hangup;
}

u32 PtyActiveCount()
{
    PtyLockGuard guard(g_pty_lock);
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxPtyPairs; ++i)
    {
        if (g_pty_slots[i].in_use)
        {
            ++count;
        }
    }
    return count;
}

bool PtyPtsName(PtyId id, char* buf, usize cap)
{
    if (buf == nullptr || cap == 0u)
    {
        return false;
    }
    buf[0] = '\0';

    {
        PtyLockGuard guard(g_pty_lock);
        if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use)
        {
            return false;
        }
    }

    static constexpr char kPrefix[] = "/dev/pts/";
    constexpr usize kPrefixLen = sizeof(kPrefix) - 1u;

    char digits[12] = {};
    usize num_digits = 0u;
    u32 val = id;
    do
    {
        digits[num_digits++] = static_cast<char>(static_cast<u32>('0') + (val % 10u));
        val /= 10u;
    } while (val > 0u && num_digits < sizeof(digits));

    const usize total_len = kPrefixLen + num_digits;
    if (total_len + 1u > cap)
    {
        return false;
    }

    for (usize i = 0u; i < kPrefixLen; ++i)
    {
        buf[i] = kPrefix[i];
    }
    for (usize i = 0u; i < num_digits; ++i)
    {
        buf[kPrefixLen + i] = digits[num_digits - 1u - i];
    }
    buf[total_len] = '\0';
    return true;
}

i64 PtyMasterWrite(PtyId id, const u8* data, usize len)
{
    if (data == nullptr && len > 0u)
    {
        return kPtyErrInval;
    }

    PtySignalEvent deferred_sigs[kMaxDeferredSignals] = {};
    u32 deferred_sig_count = 0u;
    PtySignalCallback sig_cb = nullptr;
    void* sig_ctx = nullptr;
    i64 result = 0;

    {
        PtyLockGuard guard(g_pty_lock);
        if (id >= kMaxPtyPairs)
        {
            return kPtyErrBadf;
        }
        PtySlot& slot = g_pty_slots[id];
        if (!slot.in_use || !slot.master_open)
        {
            return kPtyErrBadf;
        }
        if (slot.slave_open_count == 0u)
        {
            return kPtyErrIo;
        }
        if (len == 0u)
        {
            return 0;
        }

        sig_cb = slot.sig_cb;
        sig_ctx = slot.sig_ctx;

        const bool isig = (slot.termios.lflag & kPtyIsig) != 0u;
        const bool icanon = (slot.termios.lflag & kPtyIcanon) != 0u;
        const bool echo = (slot.termios.lflag & kPtyEcho) != 0u;

        usize consumed = 0u;
        for (usize i = 0u; i < len; ++i)
        {
            u8 b = data[i];

            if (isig)
            {
                if (slot.termios.vintr != 0u && b == slot.termios.vintr)
                {
                    slot.canon_len = 0u;
                    ++slot.sigint_count;
                    EchoCaretCtrlLocked(slot, b, true);
                    if (deferred_sig_count < kMaxDeferredSignals)
                    {
                        deferred_sigs[deferred_sig_count++] = PtySignalEvent::SigInt;
                    }
                    ++consumed;
                    continue;
                }
                if (slot.termios.vquit != 0u && b == slot.termios.vquit)
                {
                    slot.canon_len = 0u;
                    ++slot.sigquit_count;
                    EchoCaretCtrlLocked(slot, b, true);
                    if (deferred_sig_count < kMaxDeferredSignals)
                    {
                        deferred_sigs[deferred_sig_count++] = PtySignalEvent::SigQuit;
                    }
                    ++consumed;
                    continue;
                }
                if (slot.termios.vsusp != 0u && b == slot.termios.vsusp)
                {
                    slot.canon_len = 0u;
                    ++slot.sigtstp_count;
                    EchoCaretCtrlLocked(slot, b, true);
                    if (deferred_sig_count < kMaxDeferredSignals)
                    {
                        deferred_sigs[deferred_sig_count++] = PtySignalEvent::SigTstp;
                    }
                    ++consumed;
                    continue;
                }
            }

            if (b == '\r')
            {
                if ((slot.termios.iflag & kPtyIgncr) != 0u)
                {
                    ++consumed;
                    continue;
                }
                if ((slot.termios.iflag & kPtyIcrnl) != 0u)
                {
                    b = '\n';
                }
            }
            else if (b == '\n' && (slot.termios.iflag & kPtyInlcr) != 0u)
            {
                b = '\r';
            }

            if (!icanon)
            {
                if (!RingPush(slot.slave_rx, b))
                {
                    break;
                }
                if (echo)
                {
                    EchoOutputByteLocked(slot, b);
                }
                ++consumed;
                continue;
            }

            // Canonical mode line editing.
            const bool is_erase =
                (slot.termios.verase != 0u) &&
                (b == slot.termios.verase || (slot.termios.verase == kPtyCtrlErase && b == static_cast<u8>('\b')));
            if (is_erase)
            {
                if (slot.canon_len > 0u)
                {
                    --slot.canon_len;
                    EchoEraseLocked(slot);
                }
                ++consumed;
                continue;
            }

            if (slot.termios.vkill != 0u && b == slot.termios.vkill)
            {
                if (slot.canon_len > 0u)
                {
                    if (echo)
                    {
                        if ((slot.termios.lflag & kPtyEchoe) != 0u)
                        {
                            for (u32 k = 0u; k < slot.canon_len; ++k)
                            {
                                EchoEraseLocked(slot);
                            }
                        }
                        else if ((slot.termios.lflag & kPtyEchok) != 0u)
                        {
                            EchoCaretCtrlLocked(slot, b, true);
                        }
                    }
                    slot.canon_len = 0u;
                }
                ++consumed;
                continue;
            }

            if (slot.termios.veof != 0u && b == slot.termios.veof)
            {
                if (slot.canon_len > 0u)
                {
                    FlushCanonToSlaveLocked(slot);
                }
                else
                {
                    ++slot.eof_pending;
                }
                ++consumed;
                continue;
            }

            if (b == '\n')
            {
                if (slot.canon_len < kPtyCanonLineCap)
                {
                    slot.canon_buf[slot.canon_len++] = b;
                }
                if (echo)
                {
                    EchoOutputByteLocked(slot, '\n');
                }
                FlushCanonToSlaveLocked(slot);
                ++consumed;
                continue;
            }

            if (slot.canon_len + 1u < kPtyCanonLineCap)
            {
                slot.canon_buf[slot.canon_len++] = b;
                if (echo)
                {
                    if (b < 0x20u && b != '\t')
                    {
                        EchoCaretCtrlLocked(slot, b, false);
                    }
                    else
                    {
                        EchoOutputByteLocked(slot, b);
                    }
                }
            }
            ++consumed;
        }

        slot.master_bytes_in += static_cast<u64>(consumed);
        result = (consumed > 0u) ? static_cast<i64>(consumed) : kPtyErrAgain;
    }

    if (sig_cb != nullptr)
    {
        for (u32 s = 0u; s < deferred_sig_count; ++s)
        {
            sig_cb(id, deferred_sigs[s], sig_ctx);
        }
    }
    return result;
}

i64 PtyMasterRead(PtyId id, u8* out, usize cap)
{
    if (out == nullptr && cap > 0u)
    {
        return kPtyErrInval;
    }

    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs)
    {
        return kPtyErrBadf;
    }
    PtySlot& slot = g_pty_slots[id];
    if (!slot.in_use || !slot.master_open)
    {
        return kPtyErrBadf;
    }
    if (cap == 0u)
    {
        return 0;
    }

    if (slot.master_rx.len > 0u)
    {
        usize got = 0u;
        while (got < cap)
        {
            u8 byte = 0u;
            if (!RingPop(slot.master_rx, &byte))
            {
                break;
            }
            out[got++] = byte;
        }
        return static_cast<i64>(got);
    }

    if (slot.slave_open_count == 0u)
    {
        return 0; // EOF after all slaves closed and ring drained
    }
    return kPtyErrAgain;
}

i64 PtySlaveWrite(PtyId id, const u8* data, usize len)
{
    if (data == nullptr && len > 0u)
    {
        return kPtyErrInval;
    }

    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs)
    {
        return kPtyErrBadf;
    }
    PtySlot& slot = g_pty_slots[id];
    if (!slot.in_use || slot.slave_open_count == 0u)
    {
        return kPtyErrBadf;
    }
    if (!slot.master_open || slot.hangup)
    {
        return kPtyErrIo;
    }
    if (len == 0u)
    {
        return 0;
    }

    const bool onlcr = (slot.termios.oflag & kPtyOnlcr) != 0u;
    usize consumed = 0u;
    for (usize i = 0u; i < len; ++i)
    {
        const u8 b = data[i];
        if (onlcr && b == '\n')
        {
            if (RingFree(slot.master_rx) < 2u)
            {
                break;
            }
            (void)RingPush(slot.master_rx, '\r');
            (void)RingPush(slot.master_rx, '\n');
            ++consumed;
        }
        else
        {
            if (RingFree(slot.master_rx) < 1u)
            {
                break;
            }
            (void)RingPush(slot.master_rx, b);
            ++consumed;
        }
    }

    slot.slave_bytes_in += static_cast<u64>(consumed);
    if (consumed == 0u)
    {
        return kPtyErrAgain;
    }
    return static_cast<i64>(consumed);
}

i64 PtySlaveRead(PtyId id, u8* out, usize cap)
{
    if (out == nullptr && cap > 0u)
    {
        return kPtyErrInval;
    }

    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs)
    {
        return kPtyErrBadf;
    }
    PtySlot& slot = g_pty_slots[id];
    if (!slot.in_use || slot.slave_open_count == 0u)
    {
        return kPtyErrBadf;
    }
    if (cap == 0u)
    {
        return 0;
    }

    if (slot.slave_rx.len > 0u)
    {
        usize got = 0u;
        while (got < cap)
        {
            u8 byte = 0u;
            if (!RingPop(slot.slave_rx, &byte))
            {
                break;
            }
            out[got++] = byte;
        }
        return static_cast<i64>(got);
    }

    if (slot.eof_pending > 0u)
    {
        --slot.eof_pending;
        return 0; // Ctrl-D zero-byte wake
    }

    if (!slot.master_open || slot.hangup)
    {
        return 0; // EOF on master hangup
    }

    return kPtyErrAgain;
}

usize PtyMasterReadableBytes(PtyId id)
{
    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use || !g_pty_slots[id].master_open)
    {
        return 0u;
    }
    return static_cast<usize>(g_pty_slots[id].master_rx.len);
}

usize PtySlaveReadableBytes(PtyId id)
{
    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use || g_pty_slots[id].slave_open_count == 0u)
    {
        return 0u;
    }
    return static_cast<usize>(g_pty_slots[id].slave_rx.len);
}

bool PtyGetTermios(PtyId id, PtyTermios* out_termios)
{
    if (out_termios == nullptr)
    {
        return false;
    }
    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use)
    {
        return false;
    }
    *out_termios = g_pty_slots[id].termios;
    return true;
}

bool PtySetTermios(PtyId id, const PtyTermios& termios)
{
    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use)
    {
        return false;
    }
    PtySlot& slot = g_pty_slots[id];
    const bool was_canon = (slot.termios.lflag & kPtyIcanon) != 0u;
    const bool now_canon = (termios.lflag & kPtyIcanon) != 0u;
    slot.termios = termios;
    if (was_canon && !now_canon && slot.canon_len > 0u)
    {
        FlushCanonToSlaveLocked(slot);
    }
    return true;
}

PtyTermios PtyMakeRawTermios()
{
    PtyTermios raw{};
    raw.iflag = 0u;
    raw.oflag = 0u;
    raw.lflag = 0u;
    return raw;
}

bool PtyRegisterSignalCallback(PtyId id, PtySignalCallback cb, void* user_ctx)
{
    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use)
    {
        return false;
    }
    g_pty_slots[id].sig_cb = cb;
    g_pty_slots[id].sig_ctx = (cb != nullptr) ? user_ctx : nullptr;
    return true;
}

bool PtySetWinsize(PtyId id, const PtyWinsize& winsize)
{
    if (winsize.rows == 0u || winsize.cols == 0u)
    {
        return false;
    }

    PtyWinchCallback winch_cb = nullptr;
    void* winch_ctx = nullptr;
    bool changed = false;

    {
        PtyLockGuard guard(g_pty_lock);
        if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use)
        {
            return false;
        }
        PtySlot& slot = g_pty_slots[id];
        changed = (winsize.rows != slot.winsize.rows) || (winsize.cols != slot.winsize.cols) ||
                  (winsize.xpixel != slot.winsize.xpixel) || (winsize.ypixel != slot.winsize.ypixel);
        if (changed)
        {
            slot.winsize = winsize;
            ++slot.winch_count;
            winch_cb = slot.winch_cb;
            winch_ctx = slot.winch_ctx;
        }
    }

    if (changed && winch_cb != nullptr)
    {
        winch_cb(id, winsize, winch_ctx);
    }
    return true;
}

bool PtyGetWinsize(PtyId id, PtyWinsize* out_winsize)
{
    if (out_winsize == nullptr)
    {
        return false;
    }
    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use)
    {
        return false;
    }
    *out_winsize = g_pty_slots[id].winsize;
    return true;
}

bool PtyRegisterWinchCallback(PtyId id, PtyWinchCallback cb, void* user_ctx)
{
    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use)
    {
        return false;
    }
    g_pty_slots[id].winch_cb = cb;
    g_pty_slots[id].winch_ctx = (cb != nullptr) ? user_ctx : nullptr;
    return true;
}

bool PtyBindConsoleMuxSession(PtyId id, video::ConsoleSessionId sid)
{
    if (sid != video::kConsoleSessionInvalid && !video::ConsoleMuxIsSessionOpen(sid))
    {
        return false;
    }
    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use || !g_pty_slots[id].master_open)
    {
        return false;
    }
    g_pty_slots[id].bound_console_session = sid;
    return true;
}

video::ConsoleSessionId PtyGetConsoleMuxSession(PtyId id)
{
    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use)
    {
        return video::kConsoleSessionInvalid;
    }
    return g_pty_slots[id].bound_console_session;
}

usize PtyPumpToConsoleMux(PtyId id)
{
    video::ConsoleSessionId sid = video::kConsoleSessionInvalid;
    {
        PtyLockGuard guard(g_pty_lock);
        if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use || !g_pty_slots[id].master_open)
        {
            return 0u;
        }
        sid = g_pty_slots[id].bound_console_session;
    }

    if (sid == video::kConsoleSessionInvalid || !video::ConsoleMuxIsSessionOpen(sid))
    {
        return 0u;
    }

    usize total_pumped = 0u;
    char chunk[kPumpChunkBytes] = {};
    for (;;)
    {
        u32 got = 0u;
        {
            PtyLockGuard guard(g_pty_lock);
            if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use || !g_pty_slots[id].master_open)
            {
                break;
            }
            PtySlot& slot = g_pty_slots[id];
            if (slot.bound_console_session != sid)
            {
                break;
            }
            while (got < kPumpChunkBytes)
            {
                u8 byte = 0u;
                if (!RingPop(slot.master_rx, &byte))
                {
                    break;
                }
                chunk[got++] = static_cast<char>(byte);
            }
        }

        if (got == 0u)
        {
            break;
        }
        const u32 written = video::ConsoleMuxWriteSession(sid, chunk, got);
        total_pumped += static_cast<usize>(written);
        if (written < got)
        {
            break;
        }
    }
    return total_pumped;
}

bool PtyGetStats(PtyId id, PtyStats* out_stats)
{
    if (out_stats == nullptr)
    {
        return false;
    }
    PtyLockGuard guard(g_pty_lock);
    if (id >= kMaxPtyPairs || !g_pty_slots[id].in_use)
    {
        return false;
    }
    const PtySlot& slot = g_pty_slots[id];
    out_stats->master_open = slot.master_open;
    out_stats->slave_open_count = slot.slave_open_count;
    out_stats->hangup = slot.hangup;
    out_stats->master_rx_avail = slot.master_rx.len;
    out_stats->slave_rx_avail = slot.slave_rx.len;
    out_stats->canon_pending = slot.canon_len;
    out_stats->eof_pending = slot.eof_pending;
    out_stats->sigint_count = slot.sigint_count;
    out_stats->sigquit_count = slot.sigquit_count;
    out_stats->sigtstp_count = slot.sigtstp_count;
    out_stats->sighup_count = slot.sighup_count;
    out_stats->winch_count = slot.winch_count;
    out_stats->master_bytes_in = slot.master_bytes_in;
    out_stats->slave_bytes_in = slot.slave_bytes_in;
    return true;
}

void PtySelfTest()
{
    const u32 baseline_active = PtyActiveCount();
    PtyId id = kInvalidPtyId;
    video::ConsoleSessionId mux_sid = video::kConsoleSessionInvalid;

    struct CleanupGuard
    {
        PtyId* pty_id;
        video::ConsoleSessionId* session_id;
        ~CleanupGuard()
        {
            if (*session_id != video::kConsoleSessionInvalid)
            {
                (void)video::ConsoleMuxCloseSession(*session_id);
                *session_id = video::kConsoleSessionInvalid;
            }
            if (*pty_id != kInvalidPtyId)
            {
                while (PtySlaveOpenCount(*pty_id) > 0u)
                {
                    (void)PtyCloseSlave(*pty_id);
                }
                if (PtyIsMasterOpen(*pty_id))
                {
                    (void)PtyCloseMaster(*pty_id);
                }
                *pty_id = kInvalidPtyId;
            }
        }
    };
    CleanupGuard cleanup{&id, &mux_sid};

    if (!PtyOpen(&id) || id >= kMaxPtyPairs)
    {
        EmitSelfTestFail("open");
        return;
    }

    // 1. /dev/pts/<id> formatting.
    char pts_path[24] = {};
    if (!PtyPtsName(id, pts_path, sizeof(pts_path)) ||
        !BytesEqual(reinterpret_cast<const u8*>(pts_path), "/dev/pts/", 9u))
    {
        EmitSelfTestFail("ptsname");
        return;
    }

    // 2. Canonical line editing: backspace (0x7F) + ICRNL (\r -> \n) + ECHO/ECHOE.
    const u8 canon_in[] = {'a', 'b', 'x', 0x7Fu, 'c', '\r'};
    if (PtyMasterWrite(id, canon_in, sizeof(canon_in)) != static_cast<i64>(sizeof(canon_in)))
    {
        EmitSelfTestFail("canon-write");
        return;
    }

    u8 rx_buf[64] = {};
    const i64 n_slave = PtySlaveRead(id, rx_buf, sizeof(rx_buf));
    if (n_slave != 4 || !BytesEqual(rx_buf, "abc\n", 4u))
    {
        EmitSelfTestFail("canon-read");
        return;
    }

    const i64 n_echo = PtyMasterRead(id, rx_buf, sizeof(rx_buf));
    if (n_echo <= 0 || !ContainsBytes(rx_buf, static_cast<usize>(n_echo), "\b \b", 3u) ||
        !ContainsBytes(rx_buf, static_cast<usize>(n_echo), "\r\n", 2u))
    {
        EmitSelfTestFail("canon-echo");
        return;
    }

    // 3. Ctrl-D (VEOF): flushes partial line, then second Ctrl-D delivers zero-byte EOF wake.
    const u8 eof_seq[] = {'h', 'i', kPtyCtrlEof, kPtyCtrlEof};
    if (PtyMasterWrite(id, eof_seq, sizeof(eof_seq)) != static_cast<i64>(sizeof(eof_seq)))
    {
        EmitSelfTestFail("veof-write");
        return;
    }
    if (PtySlaveRead(id, rx_buf, sizeof(rx_buf)) != 2 || !BytesEqual(rx_buf, "hi", 2u) ||
        PtySlaveRead(id, rx_buf, sizeof(rx_buf)) != 0 || PtySlaveRead(id, rx_buf, sizeof(rx_buf)) != kPtyErrAgain)
    {
        EmitSelfTestFail("veof-read");
        return;
    }

    // Drain echo from "hi".
    (void)PtyMasterRead(id, rx_buf, sizeof(rx_buf));

    // 4. ISIG (Ctrl-C) emits SigInt callback + flushes pending canonical line.
    struct SigState
    {
        u32 sigint_hits;
        PtyId last_id;
    };
    SigState sig_state{0u, kInvalidPtyId};
    auto sig_cb = [](PtyId pid, PtySignalEvent ev, void* ctx)
    {
        auto* st = static_cast<SigState*>(ctx);
        st->last_id = pid;
        if (ev == PtySignalEvent::SigInt)
        {
            ++st->sigint_hits;
        }
    };
    if (!PtyRegisterSignalCallback(id, sig_cb, &sig_state))
    {
        EmitSelfTestFail("sig-reg");
        return;
    }
    const u8 intr_seq[] = {'d', 'r', 'o', 'p', kPtyCtrlIntr};
    if (PtyMasterWrite(id, intr_seq, sizeof(intr_seq)) != static_cast<i64>(sizeof(intr_seq)) ||
        sig_state.sigint_hits != 1u || sig_state.last_id != id ||
        PtySlaveRead(id, rx_buf, sizeof(rx_buf)) != kPtyErrAgain)
    {
        EmitSelfTestFail("isig");
        return;
    }
    const i64 n_intr_echo = PtyMasterRead(id, rx_buf, sizeof(rx_buf));
    if (n_intr_echo <= 0 || !ContainsBytes(rx_buf, static_cast<usize>(n_intr_echo), "^C", 2u))
    {
        EmitSelfTestFail("isig-echo");
        return;
    }

    // 5. Raw mode pass-through without newline.
    PtyTermios saved_t{};
    if (!PtyGetTermios(id, &saved_t) || !PtySetTermios(id, PtyMakeRawTermios()))
    {
        EmitSelfTestFail("raw-set");
        return;
    }
    const u8 raw_in[] = {'R', 'W'};
    if (PtyMasterWrite(id, raw_in, sizeof(raw_in)) != 2 || PtySlaveRead(id, rx_buf, sizeof(rx_buf)) != 2 ||
        !BytesEqual(rx_buf, "RW", 2u))
    {
        EmitSelfTestFail("raw-io");
        return;
    }
    if (!PtySetTermios(id, saved_t))
    {
        EmitSelfTestFail("restore-termios");
        return;
    }

    // 6. Slave -> Master ONLCR translation.
    const u8 slave_msg[] = {'L', '1', '\n', 'L', '2'};
    if (PtySlaveWrite(id, slave_msg, sizeof(slave_msg)) != 5 || PtyMasterRead(id, rx_buf, sizeof(rx_buf)) != 6 ||
        !BytesEqual(rx_buf, "L1\r\nL2", 6u))
    {
        EmitSelfTestFail("onlcr");
        return;
    }

    // 7. TIOCSWINSZ / TIOCGWINSZ + change-gated SIGWINCH callback.
    u32 winch_hits = 0u;
    auto winch_cb = [](PtyId, const PtyWinsize&, void* ctx) { ++(*static_cast<u32*>(ctx)); };
    if (!PtyRegisterWinchCallback(id, winch_cb, &winch_hits))
    {
        EmitSelfTestFail("winch-reg");
        return;
    }
    const PtyWinsize ws_new{40u, 120u, 0u, 0u};
    const PtyWinsize ws_zero{0u, 80u, 0u, 0u};
    PtyWinsize ws_got{};
    if (PtySetWinsize(id, ws_zero) || !PtySetWinsize(id, ws_new) || !PtySetWinsize(id, ws_new) || winch_hits != 1u ||
        !PtyGetWinsize(id, &ws_got) || ws_got.rows != 40u || ws_got.cols != 120u)
    {
        EmitSelfTestFail("winsize");
        return;
    }

    // 8. ConsoleMux session write bridge.
    mux_sid = video::ConsoleMuxCreateSession("pty-st");
    if (mux_sid == video::kConsoleSessionInvalid || !PtyBindConsoleMuxSession(id, mux_sid))
    {
        EmitSelfTestFail("mux-bind");
        return;
    }
    const u8 mux_msg[] = {'m', 'u', 'x', '\n'};
    char hist[32] = {};
    if (PtySlaveWrite(id, mux_msg, sizeof(mux_msg)) != 4 || PtyPumpToConsoleMux(id) != 5u ||
        video::ConsoleMuxReadHistory(mux_sid, hist, sizeof(hist)) != 5u ||
        !BytesEqual(reinterpret_cast<const u8*>(hist), "mux\r\n", 5u))
    {
        EmitSelfTestFail("mux-pump");
        return;
    }
    (void)PtyBindConsoleMuxSession(id, video::kConsoleSessionInvalid);
    (void)video::ConsoleMuxCloseSession(mux_sid);
    mux_sid = video::kConsoleSessionInvalid;

    // 9. Slave close drains remaining master_rx then returns 0 (EOF).
    const u8 tail_msg[] = {'E', 'N', 'D'};
    if (PtySlaveWrite(id, tail_msg, sizeof(tail_msg)) != 3 || !PtyCloseSlave(id) ||
        PtyMasterRead(id, rx_buf, sizeof(rx_buf)) != 3 || !BytesEqual(rx_buf, "END", 3u) ||
        PtyMasterRead(id, rx_buf, sizeof(rx_buf)) != 0 || PtyMasterWrite(id, raw_in, 1u) != kPtyErrIo)
    {
        EmitSelfTestFail("slave-eof");
        return;
    }

    if (!PtyCloseMaster(id))
    {
        EmitSelfTestFail("close-master");
        return;
    }
    id = kInvalidPtyId;

    if (PtyActiveCount() != baseline_active)
    {
        EmitSelfTestFail("leak-check");
        return;
    }

    arch::SerialWrite("[pty-selftest] PASS (pool+ptsname+termios+canon/raw+isig+onlcr+winch+console_mux)\n");
}

} // namespace duetos::drivers::tty
