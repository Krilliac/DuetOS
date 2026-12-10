// tests/host/test_kernel32_32_fileio.cpp
//
// Host unit test for userland/libs/kernel32_32/kernel32_32_fileio.h,
// the per-handle transfer lock of the i386 kernel32 (review G4).
//
// The kernel has no positional read, so an overlapped ReadFile is a
// seek on the handle's shared cursor followed by a read. The test
// models exactly that against an in-memory "file" whose seek and read
// are separate steps with a scheduler yield between them, and runs
// many threads of overlapped reads at distinct offsets on one handle.
// Under Duet32FileIoAcquire / Release every read must return the bytes
// at its own offset; the stripe hash must keep one handle on one stripe
// and spread distinct handles over all of them.

#include "host_test_helper.h"

#include <atomic>
#include <cstdint>
#include <sched.h>
#include <thread>
#include <vector>

#define DUET32_FILE_IO_YIELD() sched_yield()
#include "../../userland/libs/kernel32_32/kernel32_32_fileio.h"

namespace
{

struct FakeFile
{
    std::vector<unsigned char> data;
    std::atomic<unsigned> cursor{0};

    void seek(unsigned pos) { cursor.store(pos, std::memory_order_relaxed); }
    unsigned read(unsigned char* out, unsigned n)
    {
        unsigned pos = cursor.load(std::memory_order_relaxed);
        unsigned got = 0;
        while (got < n && pos < data.size())
            out[got++] = data[pos++];
        cursor.store(pos, std::memory_order_relaxed);
        return got;
    }
};

volatile int g_locks[DUET32_FILE_IO_STRIPES];

void test_overlapped_reads_do_not_share_cursor()
{
    FakeFile f;
    f.data.resize(64 * 1024);
    for (size_t i = 0; i < f.data.size(); ++i)
        f.data[i] = static_cast<unsigned char>((i * 131u + 7u) & 0xFFu);
    constexpr unsigned kHandle = 0x00010004u;
    constexpr int kThreads = 8;
    constexpr int kReads = 400;
    constexpr unsigned kLen = 16;
    std::atomic<int> bad{0};
    std::atomic<int> go{0};
    std::vector<std::thread> th;
    for (int t = 0; t < kThreads; ++t)
    {
        th.emplace_back(
            [&, t]
            {
                while (go.load() == 0)
                {
                }
                for (int i = 0; i < kReads; ++i)
                {
                    const unsigned off = static_cast<unsigned>(t * 7919 + i * 104729) % (64u * 1024u - kLen);
                    unsigned char buf[kLen];
                    volatile int* lk = &g_locks[Duet32FileIoStripe(kHandle)];
                    Duet32FileIoAcquire(lk);
                    f.seek(off);  // Duet32OverlappedBegin: SYS_FILE_SEEK
                    sched_yield(); // widen the seek -> read window
                    const unsigned got = f.read(buf, kLen); // SYS_FILE_READ
                    Duet32FileIoRelease(lk);
                    if (got != kLen)
                    {
                        ++bad;
                        continue;
                    }
                    for (unsigned k = 0; k < kLen; ++k)
                    {
                        if (buf[k] != f.data[off + k])
                        {
                            ++bad;
                            break;
                        }
                    }
                }
            });
    }
    go.store(1);
    for (auto& x : th)
        x.join();
    EXPECT_EQ(bad.load(), 0);
    for (unsigned i = 0; i < DUET32_FILE_IO_STRIPES; ++i)
        EXPECT_EQ(g_locks[i], 0);
}

void test_stripe_hash()
{
    // One handle, one stripe; in range; distinct handles reach every stripe.
    bool seen[DUET32_FILE_IO_STRIPES] = {};
    for (unsigned h = 1; h < 4096; ++h)
    {
        const unsigned s = Duet32FileIoStripe(h);
        EXPECT_TRUE(s < DUET32_FILE_IO_STRIPES);
        EXPECT_EQ(s, Duet32FileIoStripe(h));
        seen[s] = true;
    }
    int covered = 0;
    for (bool b : seen)
        covered += b ? 1 : 0;
    EXPECT_EQ(covered, static_cast<int>(DUET32_FILE_IO_STRIPES));
}

} // namespace

int main()
{
    test_overlapped_reads_do_not_share_cursor();
    test_stripe_hash();
    return duetos_host_test::finish_main("kernel32_32_fileio");
}
