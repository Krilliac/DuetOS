// Deep-pass L3 / B-S5: SCM_RIGHTS transfers are keyed by target socket
// incarnation (slot + generation), so descriptors can never land in a target
// that already closed or in a recycled slot's new socket owned by someone
// else. Exercises the production header kernel/subsystems/linux/
// scm_rights_queue.h with a recording transfer type.

#include "subsystems/linux/scm_rights_queue.h"

#include <cstdio>

namespace
{
using duetos::u32;
using duetos::u64;

int g_failures = 0;

#define CHECK(cond)                                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                       \
            ++g_failures;                                                                                              \
        }                                                                                                              \
    } while (0)

struct FakeTransfer
{
    u32 id; // 0 = empty / moved-from
};

constexpr u32 kSlots = 8;
constexpr u32 kPer = 4;
using Table = duetos::subsystems::linux::internal::ScmRightsTable<FakeTransfer, kSlots, kPer>;

Table g_table; // zero-initialized like the kernel's namespace-scope instance

constexpr u32 kSlot = 5;
constexpr u64 kGenOld = 10; // the socket that closes
constexpr u64 kGenNew = 11; // another process's socket that reuses the slot

void Offer(FakeTransfer* t, u32 base, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        t[i].id = base + i;
}

bool AllMovedFrom(const FakeTransfer* t, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        if (t[i].id != 0)
            return false;
    return true;
}

// Normal delivery to a live incarnation.
void TestDeliverToLiveTarget()
{
    FakeTransfer offer[2];
    FakeTransfer refused[Table::kRefusedCap]{};
    Offer(offer, 100, 2);
    CHECK(g_table.Enqueue(kSlot, kGenOld, offer, 2, refused) == 0);
    CHECK(AllMovedFrom(offer, 2));
    CHECK(g_table.QueuedFor(kSlot, kGenOld) == 2);

    FakeTransfer out[kPer]{};
    FakeTransfer stale[kPer]{};
    u32 stale_count = 99;
    CHECK(g_table.Dequeue(kSlot, kGenOld, out, 1, stale, &stale_count) == 1);
    CHECK(stale_count == 0);
    CHECK(out[0].id == 100);
    CHECK(g_table.QueuedFor(kSlot, kGenOld) == 1);
}

// The race: sendmsg resolved kGenOld, blocked in its send, the target's last
// fd closed (drain), the slot was reused by kGenNew, and only then does the
// sender enqueue.
void TestEnqueueAfterCloseAndRecycleIsRefused()
{
    FakeTransfer drained[kPer]{};
    const u32 n_drained = g_table.Close(kSlot, kGenOld, drained);
    CHECK(n_drained == 1); // the one left over from the previous test
    CHECK(drained[0].id == 101);

    // Enqueue after the drain but before the slot is reused: refused.
    FakeTransfer late[2];
    FakeTransfer refused[Table::kRefusedCap]{};
    Offer(late, 200, 2);
    CHECK(g_table.Enqueue(kSlot, kGenOld, late, 2, refused) == 2); // RED before the fix: queued
    CHECK(refused[0].id == 200 && refused[1].id == 201);
    CHECK(AllMovedFrom(late, 2));
    CHECK(g_table.QueuedFor(kSlot, kGenOld) == 0);

    // The slot is reused by another process's socket. Its first receive must
    // see nothing addressed to the old incarnation.
    FakeTransfer out[kPer]{};
    FakeTransfer stale[kPer]{};
    u32 stale_count = 0;
    CHECK(g_table.Dequeue(kSlot, kGenNew, out, kPer, stale, &stale_count) == 0);
    CHECK(out[0].id == 0);

    // A stale sender that resolved the old incarnation enqueues now: refused,
    // never visible to the new socket.
    FakeTransfer very_late[1];
    FakeTransfer refused2[Table::kRefusedCap]{};
    Offer(very_late, 300, 1);
    CHECK(g_table.Enqueue(kSlot, kGenOld, very_late, 1, refused2) == 1);
    CHECK(refused2[0].id == 300);
    CHECK(g_table.QueuedFor(kSlot, kGenNew) == 0);
    CHECK(g_table.Dequeue(kSlot, kGenNew, out, kPer, stale, &stale_count) == 0);

    // The new incarnation's own traffic still works.
    FakeTransfer fresh[1];
    FakeTransfer refused3[Table::kRefusedCap]{};
    Offer(fresh, 400, 1);
    CHECK(g_table.Enqueue(kSlot, kGenNew, fresh, 1, refused3) == 0);
    CHECK(g_table.Dequeue(kSlot, kGenNew, out, kPer, stale, &stale_count) == 1);
    CHECK(out[0].id == 400);

    // A close naming the old incarnation must not touch the new one.
    Offer(fresh, 500, 1);
    CHECK(g_table.Enqueue(kSlot, kGenNew, fresh, 1, refused3) == 0);
    FakeTransfer old_close[kPer]{};
    CHECK(g_table.Close(kSlot, kGenOld, old_close) == 0);
    CHECK(g_table.QueuedFor(kSlot, kGenNew) == 1);
}

// A socket that died without a drain (no Linux fd ever held it) leaves its
// queue behind; the next incarnation evicts it instead of receiving it.
void TestUndrainedLeftoversAreEvictedNotDelivered()
{
    constexpr u32 kOther = 2;
    FakeTransfer offer[3];
    FakeTransfer refused[Table::kRefusedCap]{};
    Offer(offer, 600, 3);
    CHECK(g_table.Enqueue(kOther, 40, offer, 3, refused) == 0);

    FakeTransfer out[kPer]{};
    FakeTransfer stale[kPer]{};
    u32 stale_count = 0;
    CHECK(g_table.Dequeue(kOther, 41, out, kPer, stale, &stale_count) == 0);
    CHECK(stale_count == 3);
    CHECK(stale[0].id == 600 && stale[2].id == 602);
    CHECK(out[0].id == 0);

    // Queue overflow and invalid targets come back to the caller.
    FakeTransfer many[kPer];
    Offer(many, 700, kPer);
    CHECK(g_table.Enqueue(kOther, 41, many, kPer, refused) == 0);
    FakeTransfer extra[1];
    Offer(extra, 800, 1);
    CHECK(g_table.Enqueue(kOther, 41, extra, 1, refused) == 1 && refused[0].id == 800);
    Offer(extra, 801, 1);
    CHECK(g_table.Enqueue(kSlots, 1, extra, 1, refused) == 1 && refused[0].id == 801);
    Offer(extra, 802, 1);
    CHECK(g_table.Enqueue(kOther, 0, extra, 1, refused) == 1 && refused[0].id == 802);
}

} // namespace

int main()
{
    TestDeliverToLiveTarget();
    TestEnqueueAfterCloseAndRecycleIsRefused();
    TestUndrainedLeftoversAreEvictedNotDelivered();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "test_linux_scm_rights_generation_deep: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_linux_scm_rights_generation_deep: all checks passed\n");
    return 0;
}
