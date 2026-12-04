// tests/host/test_crt_cursor.cpp
//
// Hosted unit tests for userland/libs/msvcrt/msvcrt_exc.h:
//   - Canonical 24-byte MSVC x64 std::exception layout, 2-slot vtable
//     virtual dispatch, all 4 constructors, copy assignment (including
//     self-assign, overwrite-free, vptr preservation, OOM fallback),
//     destructor leak-free accounting, and never-NULL what().
//   - 64-slot recursive MsvcrtLockTable: re-entry depth tracking,
//     cross-thread contention via yield hook, out-of-range no-ops,
//     and unheld / wrong-owner unlock safety.

#include "host_test_helper.h"

#include <cstddef>
#include <cstdlib>
#include <cstring>

#include "../../userland/libs/msvcrt/msvcrt_exc.h"

namespace
{

int g_alloc_count = 0;
int g_free_count = 0;
int g_live_allocs = 0;
bool g_fail_alloc = false;

void ResetAllocStats()
{
    g_alloc_count = 0;
    g_free_count = 0;
    g_live_allocs = 0;
    g_fail_alloc = false;
}

void* MockAlloc(unsigned long long bytes)
{
    if (g_fail_alloc)
        return nullptr;
    void* p = std::malloc(static_cast<std::size_t>(bytes == 0ULL ? 1ULL : bytes));
    if (p != nullptr)
    {
        ++g_alloc_count;
        ++g_live_allocs;
    }
    return p;
}

void MockFree(void* ptr)
{
    if (ptr == nullptr)
        return;
    ++g_free_count;
    --g_live_allocs;
    std::free(ptr);
}

void* TestScalarDtor(MsvcrtException* self, unsigned int flags)
{
    return msvcrt_exc_scalar_dtor(self, flags, MockFree);
}

const char* TestWhat(const MsvcrtException* self)
{
    return msvcrt_exc_what(self);
}

const void* const kTestVtable[2] = {
    reinterpret_cast<const void*>(&TestScalarDtor),
    reinterpret_cast<const void*>(&TestWhat),
};

const void* const kDerivedSentinelVtable[2] = {
    reinterpret_cast<const void*>(&TestScalarDtor),
    reinterpret_cast<const void*>(&TestWhat),
};

const char* VirtualWhat(const MsvcrtException* e)
{
    auto fn = reinterpret_cast<MsvcrtExcWhatSlotFn>(const_cast<void*>(e->vptr[1]));
    return fn(e);
}

void* VirtualScalarDtor(MsvcrtException* e, unsigned int flags)
{
    auto fn = reinterpret_cast<MsvcrtExcScalarDtorSlotFn>(const_cast<void*>(e->vptr[0]));
    return fn(e, flags);
}

void TestExceptionLayoutAndVirtualDispatch()
{
    ResetAllocStats();

    EXPECT_EQ(sizeof(MsvcrtException), std::size_t{24});
    EXPECT_EQ(offsetof(MsvcrtException, vptr), std::size_t{0});
    EXPECT_EQ(offsetof(MsvcrtException, what), std::size_t{8});
    EXPECT_EQ(offsetof(MsvcrtException, do_free), std::size_t{16});
    EXPECT_EQ(offsetof(MsvcrtException, _pad), std::size_t{20});

    // Default ctor + virtual what() + non-deleting scalar dtor.
    MsvcrtException def{};
    EXPECT_EQ(msvcrt_exc_ctor_default(&def, kTestVtable), &def);
    EXPECT_EQ(def.vptr, kTestVtable);
    EXPECT_EQ(def.what, static_cast<const char*>(nullptr));
    EXPECT_EQ(def.do_free, 0);
    EXPECT_STREQ(VirtualWhat(&def), "Unknown exception");
    EXPECT_STREQ(msvcrt_exc_what(nullptr), "Unknown exception");
    EXPECT_EQ(VirtualScalarDtor(&def, 0u), static_cast<void*>(&def));
    EXPECT_EQ(g_live_allocs, 0);

    // Heap-allocated exception torn down via virtual deleting dtor (flags=1).
    auto* heap_exc = static_cast<MsvcrtException*>(MockAlloc(sizeof(MsvcrtException)));
    EXPECT_TRUE(heap_exc != nullptr);
    if (heap_exc == nullptr)
        return;
    const char* msg = "heap boom";
    msvcrt_exc_ctor_cstr(heap_exc, kTestVtable, &msg, MockAlloc);
    EXPECT_EQ(g_live_allocs, 2); // object + duplicated string
    EXPECT_STREQ(VirtualWhat(heap_exc), "heap boom");
    EXPECT_EQ(VirtualScalarDtor(heap_exc, 1u), static_cast<void*>(heap_exc));
    EXPECT_EQ(g_live_allocs, 0);
    EXPECT_EQ(g_alloc_count, g_free_count);
}

void TestExceptionConstructorsAndOom()
{
    ResetAllocStats();

    // C-string copy ctor duplicates into heap and insulates from source mutation.
    char mutable_msg[32];
    std::memcpy(mutable_msg, "disk full", 10);
    const char* msg_ptr = mutable_msg;
    MsvcrtException owned{};
    EXPECT_EQ(msvcrt_exc_ctor_cstr(&owned, kTestVtable, &msg_ptr, MockAlloc), &owned);
    EXPECT_EQ(owned.do_free, 1);
    EXPECT_NE(owned.what, static_cast<const char*>(mutable_msg));
    std::memcpy(mutable_msg, "mutated!!", 10);
    EXPECT_STREQ(VirtualWhat(&owned), "disk full");
    EXPECT_EQ(g_live_allocs, 1);

    // Null msg / null *msg in copy ctor allocate nothing and return Unknown exception.
    MsvcrtException null_ptr_exc{};
    msvcrt_exc_ctor_cstr(&null_ptr_exc, kTestVtable, nullptr, MockAlloc);
    EXPECT_EQ(null_ptr_exc.do_free, 0);
    EXPECT_STREQ(VirtualWhat(&null_ptr_exc), "Unknown exception");
    const char* null_str = nullptr;
    MsvcrtException null_inner_exc{};
    msvcrt_exc_ctor_cstr(&null_inner_exc, kTestVtable, &null_str, MockAlloc);
    EXPECT_EQ(null_inner_exc.do_free, 0);
    EXPECT_STREQ(VirtualWhat(&null_inner_exc), "Unknown exception");
    EXPECT_EQ(g_live_allocs, 1);

    // OOM fallback in copy ctor degrades cleanly to Unknown exception.
    g_fail_alloc = true;
    MsvcrtException oom_exc{};
    const char* oom_msg = "should fail alloc";
    msvcrt_exc_ctor_cstr(&oom_exc, kTestVtable, &oom_msg, MockAlloc);
    g_fail_alloc = false;
    EXPECT_EQ(oom_exc.do_free, 0);
    EXPECT_EQ(oom_exc.what, static_cast<const char*>(nullptr));
    EXPECT_STREQ(VirtualWhat(&oom_exc), "Unknown exception");

    // C-string no-copy ctor stores pointer directly without allocating.
    const char* static_lit = "static literal";
    MsvcrtException borrowed{};
    EXPECT_EQ(msvcrt_exc_ctor_cstr_nocopy(&borrowed, kTestVtable, &static_lit, 1), &borrowed);
    EXPECT_EQ(borrowed.what, static_lit);
    EXPECT_EQ(borrowed.do_free, 0);
    EXPECT_STREQ(VirtualWhat(&borrowed), "static literal");
    EXPECT_EQ(g_live_allocs, 1);

    // Copy ctor clones owned and borrows non-owned.
    MsvcrtException clone_owned{};
    msvcrt_exc_ctor_copy(&clone_owned, kTestVtable, &owned, MockAlloc);
    EXPECT_EQ(clone_owned.do_free, 1);
    EXPECT_NE(clone_owned.what, owned.what);
    EXPECT_STREQ(VirtualWhat(&clone_owned), "disk full");
    EXPECT_EQ(g_live_allocs, 2);

    MsvcrtException clone_borrowed{};
    msvcrt_exc_ctor_copy(&clone_borrowed, kTestVtable, &borrowed, MockAlloc);
    EXPECT_EQ(clone_borrowed.do_free, 0);
    EXPECT_EQ(clone_borrowed.what, static_lit);
    EXPECT_STREQ(VirtualWhat(&clone_borrowed), "static literal");
    EXPECT_EQ(g_live_allocs, 2);

    // Destroying original owned exception leaves clone intact.
    msvcrt_exc_dtor(&owned, MockFree);
    EXPECT_EQ(owned.what, static_cast<const char*>(nullptr));
    EXPECT_EQ(owned.do_free, 0);
    EXPECT_STREQ(VirtualWhat(&clone_owned), "disk full");
    EXPECT_EQ(g_live_allocs, 1);

    msvcrt_exc_dtor(&clone_owned, MockFree);
    msvcrt_exc_dtor(&clone_borrowed, MockFree);
    msvcrt_exc_dtor(&borrowed, MockFree);
    msvcrt_exc_dtor(&oom_exc, MockFree);
    msvcrt_exc_dtor(&null_inner_exc, MockFree);
    msvcrt_exc_dtor(&null_ptr_exc, MockFree);
    EXPECT_EQ(g_live_allocs, 0);
    EXPECT_EQ(g_alloc_count, g_free_count);
}

void TestExceptionCopyAssign()
{
    ResetAllocStats();

    const char* m1 = "first";
    const char* m2 = "second";
    const char* lit = "borrowed literal";

    MsvcrtException a{};
    MsvcrtException b{};
    MsvcrtException c{};
    msvcrt_exc_ctor_cstr(&a, kDerivedSentinelVtable, &m1, MockAlloc);
    msvcrt_exc_ctor_cstr(&b, kTestVtable, &m2, MockAlloc);
    msvcrt_exc_ctor_cstr_nocopy(&c, kTestVtable, &lit, 1);
    EXPECT_EQ(g_live_allocs, 2);

    // Self-assignment must be a no-op.
    const char* prev_ptr = a.what;
    const int allocs_before = g_alloc_count;
    const int frees_before = g_free_count;
    EXPECT_EQ(msvcrt_exc_copy_assign(&a, &a, MockAlloc, MockFree), &a);
    EXPECT_EQ(a.what, prev_ptr);
    EXPECT_EQ(g_alloc_count, allocs_before);
    EXPECT_EQ(g_free_count, frees_before);
    EXPECT_STREQ(VirtualWhat(&a), "first");

    // Overwrite owned with owned: frees old, clones new, preserves vptr.
    EXPECT_EQ(msvcrt_exc_copy_assign(&a, &b, MockAlloc, MockFree), &a);
    EXPECT_EQ(a.vptr, kDerivedSentinelVtable);
    EXPECT_EQ(a.do_free, 1);
    EXPECT_NE(a.what, b.what);
    EXPECT_STREQ(VirtualWhat(&a), "second");
    EXPECT_EQ(g_live_allocs, 2);

    // Overwrite owned with borrowed: frees old, borrows without allocating.
    EXPECT_EQ(msvcrt_exc_copy_assign(&a, &c, MockAlloc, MockFree), &a);
    EXPECT_EQ(a.vptr, kDerivedSentinelVtable);
    EXPECT_EQ(a.do_free, 0);
    EXPECT_EQ(a.what, lit);
    EXPECT_STREQ(VirtualWhat(&a), "borrowed literal");
    EXPECT_EQ(g_live_allocs, 1);

    // Overwrite borrowed with owned: allocates clone.
    EXPECT_EQ(msvcrt_exc_copy_assign(&a, &b, MockAlloc, MockFree), &a);
    EXPECT_EQ(a.do_free, 1);
    EXPECT_STREQ(VirtualWhat(&a), "second");
    EXPECT_EQ(g_live_allocs, 2);

    // OOM on overwrite still frees old buffer cleanly and falls back.
    g_fail_alloc = true;
    EXPECT_EQ(msvcrt_exc_copy_assign(&a, &b, MockAlloc, MockFree), &a);
    g_fail_alloc = false;
    EXPECT_EQ(a.do_free, 0);
    EXPECT_STREQ(VirtualWhat(&a), "Unknown exception");
    EXPECT_EQ(g_live_allocs, 1);

    msvcrt_exc_dtor(&a, MockFree);
    msvcrt_exc_dtor(&b, MockFree);
    msvcrt_exc_dtor(&c, MockFree);
    EXPECT_EQ(g_live_allocs, 0);
    EXPECT_EQ(g_alloc_count, g_free_count);
}

MsvcrtLockTable* g_contend_table = nullptr;
int g_contend_slot = 0;
unsigned long long g_contend_holder = 0ULL;
int g_yield_calls = 0;
int g_release_on_yield = 0;

void ContendYieldHook()
{
    ++g_yield_calls;
    if (g_yield_calls == g_release_on_yield && g_contend_table != nullptr)
    {
        msvcrt_lock_release(g_contend_table, g_contend_slot, g_contend_holder);
    }
}

void TestLockTable()
{
    MsvcrtLockTable table{};

    // Out-of-range lock numbers must be safe no-ops.
    msvcrt_lock_acquire(&table, -1, 10ULL, nullptr);
    msvcrt_lock_acquire(&table, -99, 10ULL, nullptr);
    msvcrt_lock_acquire(&table, MSVCRT_LOCK_MAX, 10ULL, nullptr);
    msvcrt_lock_acquire(&table, 1000, 10ULL, nullptr);
    msvcrt_lock_release(&table, -1, 10ULL);
    msvcrt_lock_release(&table, MSVCRT_LOCK_MAX, 10ULL);
    msvcrt_lock_acquire(nullptr, 0, 10ULL, nullptr);
    msvcrt_lock_release(nullptr, 0, 10ULL);

    // Unlocking an unheld slot is a safe no-op.
    msvcrt_lock_release(&table, 5, 10ULL);
    EXPECT_EQ(table.slots[5].owner_tid, 0ULL);
    EXPECT_EQ(table.slots[5].depth, 0u);

    // Recursive acquire / release on same TID.
    msvcrt_lock_acquire(&table, 5, 10ULL, nullptr);
    EXPECT_EQ(table.slots[5].owner_tid, 10ULL);
    EXPECT_EQ(table.slots[5].depth, 1u);

    msvcrt_lock_acquire(&table, 5, 10ULL, nullptr);
    msvcrt_lock_acquire(&table, 5, 10ULL, nullptr);
    EXPECT_EQ(table.slots[5].owner_tid, 10ULL);
    EXPECT_EQ(table.slots[5].depth, 3u);

    // Non-owner release must NOT disturb owner or depth.
    msvcrt_lock_release(&table, 5, 20ULL);
    EXPECT_EQ(table.slots[5].owner_tid, 10ULL);
    EXPECT_EQ(table.slots[5].depth, 3u);

    // Independent slot 63 can be held simultaneously by another TID.
    msvcrt_lock_acquire(&table, MSVCRT_LOCK_MAX - 1, 20ULL, nullptr);
    EXPECT_EQ(table.slots[MSVCRT_LOCK_MAX - 1].owner_tid, 20ULL);
    EXPECT_EQ(table.slots[MSVCRT_LOCK_MAX - 1].depth, 1u);

    // Unwind recursive holds cleanly.
    msvcrt_lock_release(&table, 5, 10ULL);
    EXPECT_EQ(table.slots[5].depth, 2u);
    EXPECT_EQ(table.slots[5].owner_tid, 10ULL);

    msvcrt_lock_release(&table, 5, 10ULL);
    EXPECT_EQ(table.slots[5].depth, 1u);
    EXPECT_EQ(table.slots[5].owner_tid, 10ULL);

    msvcrt_lock_release(&table, 5, 10ULL);
    EXPECT_EQ(table.slots[5].depth, 0u);
    EXPECT_EQ(table.slots[5].owner_tid, 0ULL);

    // Extra release after full unlock is a safe no-op.
    msvcrt_lock_release(&table, 5, 10ULL);
    EXPECT_EQ(table.slots[5].depth, 0u);
    EXPECT_EQ(table.slots[5].owner_tid, 0ULL);

    msvcrt_lock_release(&table, MSVCRT_LOCK_MAX - 1, 20ULL);
    EXPECT_EQ(table.slots[MSVCRT_LOCK_MAX - 1].owner_tid, 0ULL);

    // Simulated cross-thread contention via yield hook.
    g_contend_table = &table;
    g_contend_slot = 12;
    g_contend_holder = 100ULL;
    g_yield_calls = 0;
    g_release_on_yield = 3;

    msvcrt_lock_acquire(&table, 12, 100ULL, nullptr);
    EXPECT_EQ(table.slots[12].owner_tid, 100ULL);
    EXPECT_EQ(table.slots[12].depth, 1u);

    msvcrt_lock_acquire(&table, 12, 200ULL, ContendYieldHook);
    EXPECT_EQ(g_yield_calls, 3);
    EXPECT_EQ(table.slots[12].owner_tid, 200ULL);
    EXPECT_EQ(table.slots[12].depth, 1u);

    msvcrt_lock_release(&table, 12, 200ULL);
    EXPECT_EQ(table.slots[12].owner_tid, 0ULL);
    EXPECT_EQ(table.slots[12].depth, 0u);

    // Defensive tid==0 normalization.
    msvcrt_lock_acquire(&table, 0, 0ULL, nullptr);
    EXPECT_NE(table.slots[0].owner_tid, 0ULL);
    EXPECT_EQ(table.slots[0].depth, 1u);
    msvcrt_lock_acquire(&table, 0, 0ULL, nullptr);
    EXPECT_EQ(table.slots[0].depth, 2u);
    msvcrt_lock_release(&table, 0, 0ULL);
    EXPECT_EQ(table.slots[0].depth, 1u);
    msvcrt_lock_release(&table, 0, 0ULL);
    EXPECT_EQ(table.slots[0].owner_tid, 0ULL);
    EXPECT_EQ(table.slots[0].depth, 0u);
}

} // namespace

int main()
{
    TestExceptionLayoutAndVirtualDispatch();
    TestExceptionConstructorsAndOom();
    TestExceptionCopyAssign();
    TestLockTable();
    return ::duetos_host_test::finish_main("test_crt_cursor");
}
