/*
 * DuetOS — Win32 named-pipe registry implementation.
 *
 * See named_pipes.h for the API contract + lifetime model.
 *
 * The registry maps name → pool_idx; the pipe pool owns the data
 * ring + the read/write refcounts. The registry has a listener hold on the
 * slot until exact server close; it is neither a reader nor a writer. Every
 * client takes a reference for its own session, so registry teardown gives
 * the hold back whether or not a client connected.
 */

#include "ipc/named_pipes.h"

#include "ipc/pipe_pool.h"

#if defined(DUETOS_HOST_TEST)
#include <mutex>
#else
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "sync/spinlock.h"
#endif

namespace duetos::ipc
{

namespace
{

struct NamedPipeEntry
{
    bool in_use;
    bool server_is_writer; // true = PIPE_ACCESS_OUTBOUND, false = PIPE_ACCESS_INBOUND
    NamedKObjectScope scope;
    char name[kNamedPipeMaxNameLen];
    u32 pool_idx;
    // Bumped on every claim of this slot. The only identity the
    // registry carries: {in_use, scope, name, pool_idx} are all recycled,
    // and FindFreeSlot hands back the lowest free index, so a torn-
    // down slot is the very next one issued. Without a generation,
    // NamedPipeOnServerClose could not tell a stale close from a
    // legitimate one and would tear down the registration that
    // recycled the index.
    u32 generation;
};

constinit NamedPipeEntry g_table[kNamedPipeSlots] = {};
#if defined(DUETOS_HOST_TEST)
std::mutex g_table_lock;
struct TableLockGuard
{
    explicit TableLockGuard(std::mutex& m) : lock(m) {}
    std::unique_lock<std::mutex> lock;
};
#else
constinit ::duetos::sync::SpinLock g_table_lock = {};
using TableLockGuard = ::duetos::sync::SpinLockGuard;
#endif

bool NamesEqual(const char* a, const char* b)
{
    for (u32 i = 0; i < kNamedPipeMaxNameLen; ++i)
    {
        if (a[i] != b[i])
            return false;
        if (a[i] == '\0')
            return true;
    }
    return false;
}

void StoreName(NamedPipeEntry& e, const char* name)
{
    u32 i = 0;
    for (; i + 1 < kNamedPipeMaxNameLen && name[i] != '\0'; ++i)
        e.name[i] = name[i];
    e.name[i] = '\0';
}

i32 FindByScopedName(const NamedKObjectScope& scope, const char* name)
{
    for (u32 i = 0; i < kNamedPipeSlots; ++i)
    {
        if (g_table[i].in_use && g_table[i].scope == scope && NamesEqual(g_table[i].name, name))
            return static_cast<i32>(i);
    }
    return -1;
}

u32 CountInScope(const NamedKObjectScope& scope)
{
    u32 count = 0;
    for (u32 i = 0; i < kNamedPipeSlots; ++i)
    {
        if (g_table[i].in_use && g_table[i].scope == scope)
            ++count;
    }
    return count;
}

i32 FindFreeSlot()
{
    for (u32 i = 0; i < kNamedPipeSlots; ++i)
    {
        // Generation zero is invalid and wrap is never permitted: once a slot
        // has issued UINT32_MAX it retires instead of replaying an old token.
        if (!g_table[i].in_use && g_table[i].generation != ~0U)
            return static_cast<i32>(i);
    }
    return -1;
}

} // namespace

i32 NamedPipeRegisterServerScoped(const NamedKObjectScope& scope, const char* name, u32 pool_idx, bool server_is_writer,
                                  u32* out_generation)
{
    if (name == nullptr || name[0] == '\0' || out_generation == nullptr)
        return -1;
    // Bound the name; the table doesn't hold longer names because
    // FindByScopedName's loop terminates on the in-table NUL.
    u32 nl = 0;
    while (nl < kNamedPipeMaxNameLen && name[nl] != '\0')
        ++nl;
    if (nl >= kNamedPipeMaxNameLen)
        return -1;

    bool table_full = false;
    i32 slot = -1;
    {
        TableLockGuard guard(g_table_lock);
        if (FindByScopedName(scope, name) >= 0)
            return -1;

        const u32 scope_cap = scope.is_global ? kNamedPipeGlobalCap : kNamedPipePerScopeCap;
        if (CountInScope(scope) >= scope_cap)
            return -1;

        slot = FindFreeSlot();
        if (slot < 0)
        {
            table_full = true;
        }
        else
        {
            NamedPipeEntry& e = g_table[slot];
            e.in_use = true;
            e.server_is_writer = server_is_writer;
            e.scope = scope;
            e.pool_idx = pool_idx;
            // Bump before publishing so every registration this slot has ever held
            // owns a distinct non-zero generation. FindFreeSlot permanently retires a
            // saturated row; ABA identity is never allowed to wrap.
            e.generation += 1;
            StoreName(e, name);
            *out_generation = e.generation;
            // The client-side reference of PipeAlloc becomes the registry's hold.
            ::duetos::ipc::PipeListen(pool_idx, server_is_writer);
        }
    }
    if (table_full)
    {
#if !defined(DUETOS_HOST_TEST)
        KLOG_ONCE_WARN("ipc/named-pipes", "registry full — server registration dropped");
#endif
        return -1;
    }
    return slot;
}

bool NamedPipeConnectClientScoped(const NamedKObjectScope& scope, const char* name, u32* out_pool_idx,
                                  bool* out_server_is_writer, bool* out_busy)
{
    if (out_busy != nullptr)
        *out_busy = false;
    if (name == nullptr || name[0] == '\0' || out_pool_idx == nullptr || out_server_is_writer == nullptr)
        return false;

    TableLockGuard guard(g_table_lock);
    const i32 slot = FindByScopedName(scope, name);
    if (slot < 0)
        return false;
    const NamedPipeEntry& e = g_table[slot];
    // Exact server close must remove this same entry under g_table_lock before
    // it gives the listener hold back. Take the client's reference before the
    // pool index gets out, so a close and a reuse of the slot cannot come in
    // between.
    const PipeConnectResult result = ::duetos::ipc::PipeConnect(e.pool_idx, out_pool_idx);
    if (out_busy != nullptr)
        *out_busy = result == PipeConnectResult::Busy;
    if (result != PipeConnectResult::Connected)
        return false;
    *out_server_is_writer = e.server_is_writer;
    return true;
}

i32 NamedPipeRegisterServer(const char* name, u32 pool_idx, bool server_is_writer, u32* out_generation)
{
    return NamedPipeRegisterServerScoped(MakeGlobalNamedScope(), name, pool_idx, server_is_writer, out_generation);
}

bool NamedPipeConnectClient(const char* name, u32* out_pool_idx, bool* out_server_is_writer)
{
    return NamedPipeConnectClientScoped(MakeGlobalNamedScope(), name, out_pool_idx, out_server_is_writer);
}

void NamedPipeOnServerClose(i32 slot, u32 generation)
{
    if (slot < 0 || static_cast<u32>(slot) >= kNamedPipeSlots)
        return;

    u32 pool_idx = 0;
    bool released_entry = false;
    {
        TableLockGuard guard(g_table_lock);
#if !defined(DUETOS_HOST_TEST)
        KASSERT_WITH_VALUE(static_cast<u32>(slot) < kNamedPipeSlots, "ipc/named_pipes", "slot index oob after guard",
                           static_cast<u64>(slot));
#endif
        NamedPipeEntry& e = g_table[slot];
        if (e.in_use && e.generation == generation)
        {
            pool_idx = e.pool_idx;
            e.in_use = false;
            e.scope = {};
            e.pool_idx = 0;
            e.name[0] = '\0';
            released_entry = true;
        }
    }
    if (!released_entry)
        return;

    // Outside the lock. A connected client has its own reference.
    ::duetos::ipc::PipeUnlisten(pool_idx);
}

NamedPipeAvailability NamedPipeQueryScoped(const NamedKObjectScope& scope, const char* name)
{
    if (name == nullptr || name[0] == '\0')
        return NamedPipeAvailability::Missing;
    TableLockGuard guard(g_table_lock);
    const i32 slot = FindByScopedName(scope, name);
    if (slot < 0)
        return NamedPipeAvailability::Missing;
    return ::duetos::ipc::PipeHasClient(g_table[slot].pool_idx) ? NamedPipeAvailability::Busy
                                                                : NamedPipeAvailability::Free;
}

bool NamedPipeDisconnect(i32 slot, u32 generation)
{
    if (slot < 0 || static_cast<u32>(slot) >= kNamedPipeSlots)
        return false;
    TableLockGuard guard(g_table_lock);
    const NamedPipeEntry& e = g_table[slot];
    if (!e.in_use || e.generation != generation)
        return false;
    ::duetos::ipc::PipeDisconnect(e.pool_idx);
    return true;
}

#if defined(DUETOS_HOST_TEST)
void NamedPipeHostReset()
{
    TableLockGuard guard(g_table_lock);
    for (u32 i = 0; i < kNamedPipeSlots; ++i)
        g_table[i] = {};
}
#else

namespace
{

// ABA identity check, split out of NamedPipeSelfTest so neither
// function grows past the readable-length guideline. Returns false
// only when the pool ran dry (setup failure, not a regression);
// property failures emit their own FAIL line and still return true
// so the remaining teardown runs.
bool NamedPipeAbaReplayCheck()
{
    // Replaying a torn-down registration's close must NOT tear down
    // the registration that recycled the slot. FindFreeSlot returns
    // the lowest free index, so C's slot is handed straight back to
    // D — the recycle needs no race. This pins the fix for the
    // inherited-handle bug: a duplicated server slot that outlived
    // its registration used to unregister a live name and drop a
    // pool ref its holder never owned (a cross-process confused
    // deputy — the stale holder could be an untrusted child that
    // only ever got stdout).
    const i32 pool_c = ::duetos::ipc::PipeAlloc();
    if (pool_c < 0)
    {
        ::duetos::arch::SerialWrite("[selftest:named-pipe] FAIL PipeAlloc C\n");
        return false;
    }
    u32 gen_c = 0;
    const i32 slot_c = NamedPipeRegisterServer("selftest-pipe-c", static_cast<u32>(pool_c), /*writer=*/false, &gen_c);
    if (slot_c < 0)
    {
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_c));
        ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(pool_c));
        ::duetos::arch::SerialWrite("[selftest:named-pipe] FAIL register C\n");
        return false;
    }
    // Tear C down completely so its slot goes back on the free list.
    ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_c));
    NamedPipeOnServerClose(slot_c, gen_c);

    const i32 pool_d = ::duetos::ipc::PipeAlloc();
    if (pool_d < 0)
    {
        ::duetos::arch::SerialWrite("[selftest:named-pipe] FAIL PipeAlloc D\n");
        return false;
    }
    u32 gen_d = 0;
    const i32 slot_d = NamedPipeRegisterServer("selftest-pipe-d", static_cast<u32>(pool_d), /*writer=*/false, &gen_d);
    if (slot_d < 0)
    {
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_d));
        ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(pool_d));
        ::duetos::arch::SerialWrite("[selftest:named-pipe] FAIL register D\n");
        return false;
    }
    if (slot_d != slot_c)
        ::duetos::core::Panic("ipc/named-pipes", "ABA fixture did not recycle the expected registry slot");
    if (gen_d == gen_c)
        ::duetos::core::Panic("ipc/named-pipes", "registry generation did not advance on slot reuse");

    // Replay C's close. D must survive it untouched.
    NamedPipeOnServerClose(slot_c, gen_c);
    u32 aba_pool = u32(-1);
    bool aba_writer = true;
    const bool aba_connected = NamedPipeConnectClient("selftest-pipe-d", &aba_pool, &aba_writer);
    if (!aba_connected || ::duetos::ipc::PipeSlotOf(aba_pool) != static_cast<u32>(pool_d))
        ::duetos::core::Panic("ipc/named-pipes", "stale close unregistered a recycled live entry");
    // D's ring is empty and its client is connected, so a read would block —
    // PipeReadReady only turns true once that client is gone.
    if (::duetos::ipc::PipeReadReady(static_cast<u32>(pool_d)))
        ::duetos::core::Panic("ipc/named-pipes", "stale close ended a recycled connection");

    // Drain the server end, the listener hold and the probe's client end in
    // real close order.
    ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_d));
    NamedPipeOnServerClose(slot_d, gen_d);
    if (aba_connected)
    {
        if (!aba_writer)
            ::duetos::ipc::PipeReleaseWrite(aba_pool);
        else
            ::duetos::ipc::PipeReleaseRead(aba_pool);
    }
    return true;
}

} // namespace

void NamedPipeSelfTest()
{
    // 1. Allocate a pipe pool slot.
    const i32 pool_a = ::duetos::ipc::PipeAlloc();
    if (pool_a < 0)
    {
        ::duetos::arch::SerialWrite("[selftest:named-pipe] FAIL PipeAlloc A\n");
        return;
    }

    // 2. Register under a unique name.
    u32 gen_a = 0;
    const i32 slot_a = NamedPipeRegisterServer("selftest-pipe-a", static_cast<u32>(pool_a), /*writer=*/false, &gen_a);
    if (slot_a < 0)
    {
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_a));
        ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(pool_a));
        ::duetos::arch::SerialWrite("[selftest:named-pipe] FAIL register\n");
        return;
    }

    // 3. Second register under the same name must fail (duplicate
    //    detection — Windows ERROR_PIPE_BUSY shape). Give the probe its own
    //    reference set so a rejection regression cannot corrupt pool_a.
    const i32 pool_dup = ::duetos::ipc::PipeAlloc();
    if (pool_dup < 0)
    {
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_a));
        NamedPipeOnServerClose(slot_a, gen_a);
        ::duetos::arch::SerialWrite("[selftest:named-pipe] FAIL PipeAlloc duplicate probe\n");
        return;
    }
    u32 gen_dup = 0;
    const i32 slot_dup =
        NamedPipeRegisterServer("selftest-pipe-a", static_cast<u32>(pool_dup), /*writer=*/false, &gen_dup);
    if (slot_dup >= 0)
    {
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_dup));
        NamedPipeOnServerClose(slot_dup, gen_dup);
        ::duetos::core::Panic("ipc/named-pipes", "duplicate named-pipe registration was accepted");
    }
    ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_dup));
    ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(pool_dup));

    // 4. ConnectClient lookup succeeds, returns the correct pool index, and
    //    atomically retains the client end before exposing the pool identity.
    u32 looked_up_pool = u32(-1);
    bool looked_up_writer = true;
    if (!NamedPipeConnectClient("selftest-pipe-a", &looked_up_pool, &looked_up_writer))
    {
        ::duetos::arch::SerialWrite("[selftest:named-pipe] FAIL connect lookup\n");
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_a));
        NamedPipeOnServerClose(slot_a, gen_a);
        return;
    }
    if (::duetos::ipc::PipeSlotOf(looked_up_pool) != static_cast<u32>(pool_a) || looked_up_writer != false)
    {
        ::duetos::arch::SerialWrite("[selftest:named-pipe] FAIL connect returned wrong values\n");
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_a));
        NamedPipeOnServerClose(slot_a, gen_a);
        if (!looked_up_writer)
            ::duetos::ipc::PipeReleaseWrite(looked_up_pool);
        else
            ::duetos::ipc::PipeReleaseRead(looked_up_pool);
        return;
    }

    // 5. Miss path: unknown name returns false without writing.
    u32 dummy_pool = 0xDEADBEEFu;
    bool dummy_writer = true;
    if (NamedPipeConnectClient("selftest-pipe-nonexistent", &dummy_pool, &dummy_writer))
    {
        ::duetos::arch::SerialWrite("[selftest:named-pipe] FAIL miss returned hit\n");
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_a));
        NamedPipeOnServerClose(slot_a, gen_a);
        ::duetos::ipc::PipeReleaseWrite(looked_up_pool);
        if (!dummy_writer)
            ::duetos::ipc::PipeReleaseWrite(dummy_pool);
        else
            ::duetos::ipc::PipeReleaseRead(dummy_pool);
        return;
    }

    // 6. Model actual close order: the server handle drops its read ref, the
    //    registry its listener hold, then the client its reference. The pool
    //    slot must become reusable.
    ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_a));
    NamedPipeOnServerClose(slot_a, gen_a);
    ::duetos::ipc::PipeReleaseWrite(looked_up_pool);

    // 7. Orphan-release path: register a fresh entry, never connect,
    //    let NamedPipeOnServerClose give the listener hold back.
    const i32 pool_b = ::duetos::ipc::PipeAlloc();
    if (pool_b < 0)
    {
        ::duetos::arch::SerialWrite("[selftest:named-pipe] FAIL PipeAlloc B\n");
        return;
    }
    if (pool_b != pool_a)
    {
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_b));
        ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(pool_b));
        ::duetos::core::Panic("ipc/named-pipes", "connected close did not free pipe-pool slot");
    }
    u32 gen_b = 0;
    const i32 slot_b = NamedPipeRegisterServer("selftest-pipe-b", static_cast<u32>(pool_b), /*writer=*/false, &gen_b);
    if (slot_b < 0)
    {
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_b));
        ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(pool_b));
        ::duetos::arch::SerialWrite("[selftest:named-pipe] FAIL register B\n");
        return;
    }
    // Orphan close follows the same order: server read first, then the
    // listener hold.
    ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_b));
    NamedPipeOnServerClose(slot_b, gen_b);

    // 8. ABA identity — stale (slot, generation) replay must be inert.
    if (!NamedPipeAbaReplayCheck())
        return;

    ::duetos::arch::SerialWrite(
        "[named-pipe-selftest] PASS (register + connected-ref balance + slot reuse + orphan cleanup + aba-replay)\n");
}
#endif

} // namespace duetos::ipc
