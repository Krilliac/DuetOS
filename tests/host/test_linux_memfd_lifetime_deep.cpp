// Deep-pass L3: memfd lifetime and size hardening, compiled verbatim from the
// production sources via host_kernel_function:
//   - TryFtruncateMemfd  (kernel/subsystems/linux/syscall_fs_mut.cpp)
//   - MemfdPagesForSize  (kernel/subsystems/linux/extra_syscalls.cpp)
//
//   B-S6  ftruncate on a memfd must keep the fd's reference across the resize.
//         Releasing it first let a concurrent final close free the pool slot
//         and a new memfd_create in another process reuse it, so the stale
//         index resized (zeroed/grew) the other owner's memfd.
//   B-S27 the page count for a size near 2^64 must not wrap to 0.
//
// The fd table, the memfd pool and MemfdResize are recording fakes: the fake
// pool frees slot 3 when its last reference drops and immediately hands it to
// "process B", exactly the interleaving the race needs.

#include "host_test_helper.h"

#include "proc/process.h"
#include "subsystems/linux/syscall_internal.h"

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

constexpr u32 kMemfdSlot = 3;
constexpr u32 kOwnerA = 1;
constexpr u32 kOwnerB = 2;

// Fake memfd pool slot.
u32 g_slot_owner = 0; // which process's memfd lives in kMemfdSlot
u32 g_slot_refs = 0;
u64 g_size_of_owner[3] = {};
u32 g_resize_calls = 0;
u32 g_resized_owner = 0;

void ReleaseSlotRef()
{
    if (g_slot_refs == 0)
        return;
    if (--g_slot_refs == 0)
    {
        // Final close: the slot is freed, and process B's memfd_create wins
        // the race for it before the stale caller resumes.
        g_slot_owner = kOwnerB;
        g_slot_refs = 1;
        g_size_of_owner[kOwnerB] = 4096;
    }
}

} // namespace

namespace duetos::core
{
bool LinuxFdAcquire(Process* p, u32 fd, u8 expected_state, LinuxFdAcquired* acquired)
{
    (void)p;
    if (fd != 5 || expected_state != 14 || acquired == nullptr)
        return false;
    *acquired = LinuxFdAcquired{};
    acquired->snapshot.state = 14;
    acquired->snapshot.first_cluster = kMemfdSlot;
    ++g_slot_refs; // the acquired KFile reference pins the memfd reference
    return true;
}

void LinuxFdAcquiredRelease(LinuxFdAcquired* acquired)
{
    if (acquired == nullptr)
        return;
    ReleaseSlotRef();
}
} // namespace duetos::core

namespace duetos::subsystems::linux::internal
{
bool MemfdResize(u32 idx, u64 new_size, bool*)
{
    ++g_resize_calls;
    if (idx != kMemfdSlot || g_slot_refs == 0)
        return false;
    g_resized_owner = g_slot_owner;
    g_size_of_owner[g_slot_owner] = new_size;
    return true;
}

namespace
{
constexpr u32 kMemfdMaxPages = 1024;
constexpr u64 kPage = 4096ull;
#include "lmd_memfd_pages_for_size.inc"
} // namespace

#include "lmd_try_ftruncate_memfd.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos::subsystems::linux::internal;

void TestFtruncateHoldsFdAcrossResize()
{
    // Process A's memfd: the fd table's reference is already gone (a sibling
    // thread's close() won the race), so the acquire is the last reference.
    g_slot_owner = kOwnerA;
    g_slot_refs = 0;
    g_size_of_owner[kOwnerA] = 4096;
    g_size_of_owner[kOwnerB] = 0;
    g_resize_calls = 0;
    g_resized_owner = 0;

    const duetos::i64 rc = TryFtruncateMemfd(nullptr, 5, 0);
    CHECK(rc == 0);
    CHECK(g_resize_calls == 1);
    CHECK(g_resized_owner == kOwnerA); // RED before the fix: resized B's memfd
    CHECK(g_size_of_owner[kOwnerB] == 4096);
    CHECK(g_size_of_owner[kOwnerA] == 0);

    // Not a memfd: untouched, returns 1.
    CHECK(TryFtruncateMemfd(nullptr, 6, 0) == 1);
}

void TestPagesForSizeNeverWraps()
{
    u32 pages = 77;
    CHECK(!MemfdPagesForSize(~0ull, &pages)); // RED before the fix: wrapped to 0
    CHECK(!MemfdPagesForSize(~0ull - 4094, &pages));
    CHECK(!MemfdPagesForSize(static_cast<u64>(kMemfdMaxPages) * kPage + 1, &pages));
    CHECK(pages == 77); // untouched on failure

    CHECK(MemfdPagesForSize(0, &pages) && pages == 1);
    CHECK(MemfdPagesForSize(1, &pages) && pages == 1);
    CHECK(MemfdPagesForSize(kPage, &pages) && pages == 1);
    CHECK(MemfdPagesForSize(kPage + 1, &pages) && pages == 2);
    CHECK(MemfdPagesForSize(static_cast<u64>(kMemfdMaxPages) * kPage, &pages) && pages == kMemfdMaxPages);
    CHECK(!MemfdPagesForSize(4096, nullptr));
}

} // namespace

int main()
{
    TestFtruncateHoldsFdAcrossResize();
    TestPagesForSizeNeverWraps();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "test_linux_memfd_lifetime_deep: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_linux_memfd_lifetime_deep: all checks passed\n");
    return 0;
}
