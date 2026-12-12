/*
 * DuetOS console: per-task output capture. See console_capture.h.
 */

#include "drivers/video/console_capture.h"

#ifndef DUETOS_HOST_TEST
#include "sched/sched.h"
#endif

namespace duetos::drivers::video::capture
{

namespace
{

struct Frame
{
    char* buf;
    u32 cap;
    u32* len;
};

struct Slot
{
    u64 owner;    // 0 = free; else the owning task's CaptureTaskKey()
    u32 depth;    // live frames (owner-only)
    u32 overflow; // Begin calls refused for lack of a level (owner-only)
    Frame frames[kCaptureDepth];
};

constinit Slot g_slots[kCaptureSlots] = {};
constinit u32 g_active = 0; // claimed slots; fast-path gate for CaptureChar

Slot* FindOwned(u64 key)
{
    for (Slot& s : g_slots)
    {
        if (__atomic_load_n(&s.owner, __ATOMIC_ACQUIRE) == key)
            return &s;
    }
    return nullptr;
}

Slot* Claim(u64 key)
{
    for (Slot& s : g_slots)
    {
        u64 expected = 0;
        if (__atomic_compare_exchange_n(&s.owner, &expected, key, /*weak=*/false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        {
            s.depth = 0;
            s.overflow = 0;
            __atomic_add_fetch(&g_active, 1u, __ATOMIC_RELEASE);
            return &s;
        }
    }
    return nullptr;
}

void Release(Slot& s)
{
    __atomic_store_n(&s.owner, u64{0}, __ATOMIC_RELEASE);
    __atomic_sub_fetch(&g_active, 1u, __ATOMIC_RELEASE);
}

} // namespace

bool Begin(char* buf, u32 cap, u32* len_out)
{
    if (len_out != nullptr)
        *len_out = 0;
    const u64 key = CaptureTaskKey();
    Slot* s = FindOwned(key);
    if (s == nullptr)
        s = Claim(key);
    if (s == nullptr)
        return false; // every slot busy: this task's writes are not captured
    if (s->depth == kCaptureDepth)
    {
        ++s->overflow; // too deep: the outer capture keeps receiving output
        return false;
    }
    s->frames[s->depth++] = Frame{buf, cap, len_out};
    return true;
}

void End()
{
    Slot* s = FindOwned(CaptureTaskKey());
    if (s == nullptr)
        return;
    if (s->overflow > 0)
    {
        --s->overflow;
        return;
    }
    if (s->depth > 0)
        --s->depth;
    if (s->depth == 0)
        Release(*s);
}

bool CaptureChar(char c)
{
    if (__atomic_load_n(&g_active, __ATOMIC_RELAXED) == 0)
        return false;
    Slot* s = FindOwned(CaptureTaskKey());
    if (s == nullptr || s->depth == 0)
        return false;
    const Frame& f = s->frames[s->depth - 1];
    if (f.buf != nullptr && f.len != nullptr && *f.len + 1 < f.cap)
        f.buf[(*f.len)++] = c;
    return true;
}

u32 ActiveCaptures()
{
    return __atomic_load_n(&g_active, __ATOMIC_ACQUIRE);
}

#ifndef DUETOS_HOST_TEST
u64 CaptureTaskKey()
{
    // CurrentTaskId() is ~0 before the scheduler is up (single-threaded
    // boot); keep that as its own non-zero key.
    const u64 id = duetos::sched::CurrentTaskId();
    return (id == ~u64{0}) ? ~u64{0} : id + 1;
}
#endif

} // namespace duetos::drivers::video::capture
