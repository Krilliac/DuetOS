// Hosted test, lane L10 (linux-fs-syscalls), item memfd-seals: the pure seal
// rules of kernel/subsystems/linux/memfd_seal_rules.h, following Linux
// mm/memfd.c (memfd_add_seals) and mm/shmem.c (shmem_write_begin,
// shmem_setattr).

#include "host_test_helper.h"

#include "subsystems/linux/memfd_seal_rules.h"
#include "subsystems/linux/syscall_internal.h"

#include <cstdio>

namespace
{
using namespace duetos::subsystems::linux::internal;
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

void TestAddSeals()
{
    // Linux memfd_add_seals order: FMODE_WRITE, then unknown bits, then F_SEAL_SEAL, then EBUSY.
    CHECK(MemfdAddSealsError(0, kFSealWrite, true, 0) == 0);
    CHECK(MemfdAddSealsError(0, kFSealWrite, false, 0) == kEPERM);
    CHECK(MemfdAddSealsError(0, 0x20, true, 0) == kEINVAL);           // F_SEAL_EXEC: pre-6.3 kernel
    CHECK(MemfdAddSealsError(0, 0x100, true, 0) == kEINVAL);          // unknown bit
    CHECK(MemfdAddSealsError(0, 0x100000008ull, true, 0) == 0);       // Linux narrows arg to 32-bit unsigned int
    CHECK(MemfdAddSealsError(0, 0x100000100ull, true, 0) == kEINVAL); // unknown bit in low 32 still rejected
    CHECK(MemfdAddSealsError(kFSealSeal, kFSealGrow, true, 0) == kEPERM);
    CHECK(MemfdAddSealsError(kFSealSeal, 0x20, true, 0) == kEINVAL);   // EINVAL before the F_SEAL_SEAL check
    CHECK(MemfdAddSealsError(0, kFSealWrite, true, 1) == kMemfdEBUSY); // writable shared mapping
    CHECK(MemfdAddSealsError(0, kFSealGrow, true, 1) == 0);            // only WRITE cares about mappings
    CHECK(MemfdAddSealsError(0, kFSealFutureWrite, true, 1) == 0);
    CHECK(MemfdAddSealsError(kFSealWrite, kFSealWrite, true, 1) == 0); // already sealed: idempotent
    CHECK(MemfdAddSealsError(0, kFSealSupported, true, 0) == 0);
}

void TestWriteRules()
{
    CHECK(!MemfdSealsDenyWrite(0));
    CHECK(!MemfdSealsDenyWrite(kFSealSeal | kFSealShrink | kFSealGrow));
    CHECK(MemfdSealsDenyWrite(kFSealWrite));
    CHECK(MemfdSealsDenyWrite(kFSealFutureWrite));

    CHECK(!MemfdSealsDenyChunk(0, 100, 10));
    CHECK(!MemfdSealsDenyChunk(kFSealGrow, 10, 10)); // ends exactly at EOF
    CHECK(MemfdSealsDenyChunk(kFSealGrow, 11, 10));  // would extend
    CHECK(!MemfdSealsDenyChunk(kFSealShrink, 11, 10));
}

void TestResizeRules()
{
    // F_SEAL_WRITE alone does not block ftruncate (shmem_setattr).
    CHECK(!MemfdSealsDenyResize(kFSealWrite, 10, 100));
    CHECK(!MemfdSealsDenyResize(kFSealWrite, 100, 10));
    CHECK(MemfdSealsDenyResize(kFSealGrow, 10, 11));
    CHECK(!MemfdSealsDenyResize(kFSealGrow, 10, 10));
    CHECK(!MemfdSealsDenyResize(kFSealGrow, 10, 5));
    CHECK(MemfdSealsDenyResize(kFSealShrink, 10, 5));
    CHECK(!MemfdSealsDenyResize(kFSealShrink, 10, 10));
    CHECK(!MemfdSealsDenyResize(kFSealShrink, 10, 20));
    CHECK(!MemfdSealsDenyResize(0, 10, 20));
}

void TestMapRules()
{
    CHECK(MemfdSealsDenyWritableMap(kFSealWrite, true));
    CHECK(MemfdSealsDenyWritableMap(kFSealFutureWrite, true));
    CHECK(!MemfdSealsDenyWritableMap(kFSealWrite, false)); // read-only shared map is fine
    CHECK(!MemfdSealsDenyWritableMap(kFSealGrow | kFSealShrink, true));
    CHECK(!MemfdSealsDenyWritableMap(0, true));
}

} // namespace

int main()
{
    TestAddSeals();
    TestWriteRules();
    TestResizeRules();
    TestMapRules();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "test_linux_memfd_seal_rules_l10: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_linux_memfd_seal_rules_l10: all checks passed\n");
    return 0;
}
