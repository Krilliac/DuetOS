/*
 * Host unit test for L11 Commit 6 (SCHED_FIFO/SCHED_RR in-band ordering,
 * PI RT-key inheritance, kernel-100 precedence, and RT runtime budget).
 */

#include "host_test_helper.h"
#include "sched/rt_policy.h"

#include <vector>

using namespace duetos;
using namespace duetos::sched::rt;

namespace
{

struct MockNode
{
    u32 id;
    bool kernel_task;
    u8 own_prio;
    u8 inherited_prio;
    MockNode* next;
};

struct MockBandList
{
    MockNode* head = nullptr;
    MockNode* tail = nullptr;
    MockNode* lastInsertAfter = nullptr;

    void insert(MockNode* n, bool budget_exhausted, bool prefer_head)
    {
        n->next = nullptr;
        auto key_of = [budget_exhausted](const MockNode* x) -> u8
        { return RtOrderKey(x->kernel_task, x->own_prio, x->inherited_prio, budget_exhausted); };
        auto next_of = [](const MockNode* x) -> MockNode* { return x->next; };
        const u8 key = key_of(n);

        if (tail == nullptr)
        {
            lastInsertAfter = nullptr;
            head = tail = n;
            return;
        }
        MockNode* after = prefer_head ? RtOrderedInsertHeadAfter(head, tail, key, key_of, next_of)
                                      : RtOrderedInsertAfter(head, tail, key, key_of, next_of);
        lastInsertAfter = after;
        if (after == nullptr)
        {
            n->next = head;
            head = n;
        }
        else
        {
            n->next = after->next;
            after->next = n;
            if (after == tail)
            {
                tail = n;
            }
        }
    }

    std::vector<u32> drainIds()
    {
        std::vector<u32> out;
        while (head != nullptr)
        {
            MockNode* n = head;
            head = n->next;
            if (head == nullptr)
            {
                tail = nullptr;
            }
            n->next = nullptr;
            out.push_back(n->id);
        }
        return out;
    }
};

void TestDescendingOrderFifoTiesAndKernel100()
{
    MockNode u0{1, false, 0, 0, nullptr};
    MockNode u10{2, false, 10, 0, nullptr};
    MockNode u50a{3, false, 50, 0, nullptr};
    MockNode u50b{4, false, 50, 0, nullptr};
    MockNode u90{5, false, 90, 0, nullptr};
    MockNode k100{6, true, 0, 0, nullptr};
    MockNode u50_preempt{7, false, 50, 0, nullptr};

    MockBandList list;
    list.insert(&u0, false, false);
    list.insert(&u10, false, false);
    list.insert(&u50a, false, false);
    list.insert(&u90, false, false);
    list.insert(&u50b, false, false);
    list.insert(&k100, false, false);
    EXPECT_EQ(list.lastInsertAfter, nullptr); // kernel 100 goes ahead of u90

    // Preempted SCHED_FIFO prio-50 task goes to head of key-50 group (after u90, before u50a).
    list.insert(&u50_preempt, false, true);
    EXPECT_EQ(list.lastInsertAfter, &u90);

    const std::vector<u32> order = list.drainIds();
    EXPECT_EQ(order.size(), 7u);
    if (order.size() != 7u)
        return;
    EXPECT_EQ(order[0], 6u); // k100
    EXPECT_EQ(order[1], 5u); // u90
    EXPECT_EQ(order[2], 7u); // u50_preempt (head of 50)
    EXPECT_EQ(order[3], 3u); // u50a (FIFO tie #1)
    EXPECT_EQ(order[4], 4u); // u50b (FIFO tie #2)
    EXPECT_EQ(order[5], 2u); // u10
    EXPECT_EQ(order[6], 1u); // u0 (non-RT)
}

void TestPiBoostedHolderBeatsLowerRtSpinner()
{
    // Unbounded priority inversion prevention:
    //   owner (SCHED_OTHER, own=0) holds a mutex waited on by FIFO(90) -> inherited=90.
    //   spinner (SCHED_FIFO, own=10) is ready in kSchedBandHigh.
    MockNode k100{10, true, 0, 0, nullptr};
    MockNode spinner{11, false, 10, 0, nullptr};
    MockNode holder{12, false, 0, 90, nullptr};

    MockBandList list;
    list.insert(&k100, false, false);
    list.insert(&spinner, false, false);
    list.insert(&holder, false, true); // PI boost promotion

    // Holder must land behind kernel(100) and ahead of spinner(10).
    EXPECT_EQ(list.lastInsertAfter, &k100);
    const std::vector<u32> order = list.drainIds();
    EXPECT_EQ(order.size(), 3u);
    if (order.size() != 3u)
        return;
    EXPECT_EQ(order[0], 10u);
    EXPECT_EQ(order[1], 12u);
    EXPECT_EQ(order[2], 11u);

    EXPECT_TRUE(RtPreempts(RtOrderKey(false, 0u, 90u, false), RtOrderKey(false, 10u, 0u, false)));
    EXPECT_FALSE(RtPreempts(RtOrderKey(false, 10u, 0u, false), RtOrderKey(false, 0u, 90u, false)));
}

void TestRtBudgetExhaustionProtectsKernelAndNonRt()
{
    MockNode k100{20, true, 0, 0, nullptr};
    MockNode aged_nonrt{21, false, 0, 0, nullptr};
    MockNode rt99{22, false, 99, 0, nullptr};

    // With RT budget exhausted, rt99 drops to key 0 (FIFO arrival behind aged_nonrt),
    // while kernel task still holds key 100 and preempts everything.
    EXPECT_EQ(RtOrderKey(false, 99u, 0u, true), 0u);
    EXPECT_EQ(RtOrderKey(false, 0u, 90u, true), 0u);
    EXPECT_EQ(RtOrderKey(true, 0u, 0u, true), kRtKernelOrderKey);
    EXPECT_FALSE(RtPreempts(RtOrderKey(false, 99u, 0u, true), RtOrderKey(false, 0u, 0u, true)));
    EXPECT_TRUE(RtPreempts(RtOrderKey(true, 0u, 0u, true), RtOrderKey(false, 99u, 0u, true)));

    MockBandList list;
    list.insert(&aged_nonrt, true, false);
    list.insert(&rt99, true, false);
    list.insert(&k100, true, false);

    const std::vector<u32> order = list.drainIds();
    EXPECT_EQ(order.size(), 3u);
    if (order.size() != 3u)
        return;
    EXPECT_EQ(order[0], 20u); // k100 still first
    EXPECT_EQ(order[1], 21u); // aged_nonrt runs ahead of throttled rt99
    EXPECT_EQ(order[2], 22u); // throttled rt99 trails in FIFO arrival order
}

void TestRtShouldPreemptUsesSharedRule()
{
    RtRunqueueState rq{};
    RtRunqueueInit(&rq, 0u);
    EXPECT_EQ(RtEnqueue(&rq, 100u, RtClass::Fifo, 50u, 0u), RtStatus::Ok);
    EXPECT_TRUE(RtShouldPreempt(rq, RtClass::Fifo, 49u));
    EXPECT_FALSE(RtShouldPreempt(rq, RtClass::Fifo, 50u));
    EXPECT_FALSE(RtShouldPreempt(rq, RtClass::Fifo, 51u));
    EXPECT_TRUE(RtShouldPreempt(rq, RtClass::None, 0u));
}

void TestRtBudgetTransitionRebuildsDescendingOrder()
{
    // B5: Tasks inserted while budget is exhausted land at rank 0 (behind
    // kernel-100 and non-RT). When budget replenishes, rebuilding kSchedBandHigh
    // restores descending priority order while preserving FIFO order within
    // equal keys.
    auto rank_of = [](const MockNode* n, bool exhausted) -> u8
    {
        const u8 key = RtOrderKey(n->kernel_task, n->own_prio, n->inherited_prio, exhausted);
        if (key > 0u)
            return static_cast<u8>(key + 1u);
        const bool exhausted_user_rt = exhausted && !n->kernel_task && n->own_prio != 0u;
        return exhausted_user_rt ? 0u : 1u;
    };

    auto insert_ranked = [&](MockNode*& head, MockNode*& tail, MockNode* n, bool exhausted)
    {
        n->next = nullptr;
        auto key_of = [&](const MockNode* x) -> u8 { return rank_of(x, exhausted); };
        auto next_of = [](const MockNode* x) -> MockNode* { return x->next; };
        const u8 r = key_of(n);
        if (tail == nullptr)
        {
            head = tail = n;
            return;
        }
        MockNode* after = RtOrderedInsertAfter(head, tail, r, key_of, next_of);
        if (after == nullptr)
        {
            n->next = head;
            head = n;
        }
        else
        {
            n->next = after->next;
            after->next = n;
            if (after == tail)
                tail = n;
        }
    };

    auto rebuild = [&](MockNode*& head, MockNode*& tail, bool exhausted)
    {
        MockNode* old_head = head;
        head = tail = nullptr;
        for (MockNode* cur = old_head; cur != nullptr;)
        {
            MockNode* next = cur->next;
            insert_ranked(head, tail, cur, exhausted);
            cur = next;
        }
    };

    MockNode u10{1, false, 10, 0, nullptr};
    MockNode u50a{2, false, 50, 0, nullptr};
    MockNode u50b{3, false, 50, 0, nullptr};
    MockNode u90{4, false, 90, 0, nullptr};
    MockNode nonrt{5, false, 0, 0, nullptr};
    MockNode k100{6, true, 0, 0, nullptr};

    MockNode* head = nullptr;
    MockNode* tail = nullptr;

    // Enqueue while exhausted: non-RT (rank 1) must jump ahead of exhausted RT
    // (rank 0), and k100 (rank 101) stays ahead of everything.
    insert_ranked(head, tail, &u10, true);
    insert_ranked(head, tail, &u50a, true);
    insert_ranked(head, tail, &u50b, true);
    insert_ranked(head, tail, &u90, true);
    insert_ranked(head, tail, &nonrt, true);
    insert_ranked(head, tail, &k100, true);
    EXPECT_EQ(head, &k100);
    EXPECT_EQ(head->next, &nonrt);

    // Budget replenishes -> rebuild restores k100 > u90 > u50a > u50b > u10 > nonrt.
    rebuild(head, tail, false);
    std::vector<u32> ids;
    for (MockNode* cur = head; cur != nullptr; cur = cur->next)
        ids.push_back(cur->id);
    EXPECT_EQ(ids.size(), 6u);
    if (ids.size() == 6u)
    {
        EXPECT_EQ(ids[0], 6u); // k100
        EXPECT_EQ(ids[1], 4u); // u90
        EXPECT_EQ(ids[2], 2u); // u50a (FIFO preserved)
        EXPECT_EQ(ids[3], 3u); // u50b
        EXPECT_EQ(ids[4], 1u); // u10
        EXPECT_EQ(ids[5], 5u); // nonrt
    }

    // Budget exhausts again -> rebuild pushes all user RT behind k100 and nonrt.
    rebuild(head, tail, true);
    EXPECT_EQ(head, &k100);
    EXPECT_EQ(head->next, &nonrt);
}

} // namespace

int main()
{
    TestDescendingOrderFifoTiesAndKernel100();
    TestPiBoostedHolderBeatsLowerRtSpinner();
    TestRtBudgetExhaustionProtectsKernelAndNonRt();
    TestRtShouldPreemptUsesSharedRule();
    TestRtBudgetTransitionRebuildsDescendingOrder();
    return duetos_host_test::finish_main("sched_rt_order_l11");
}
