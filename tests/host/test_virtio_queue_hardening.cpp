// test_virtio_queue_hardening.cpp -- hosted regression test for S13: a hostile
// virtio device must not be able to make VirtioQueueTryPop return forged
// completions or spin the drain loop.
//
// VirtioQueueTryPop (kernel/drivers/virtio/virtio_queue.cpp) is compiled
// verbatim (host_kernel_function). It used to return true whenever
// used->idx != last_used_idx and hand back whatever id the ring slot held, so
// a forged idx produced up to 65,535 completions inside the vq_lock/IRQ drain
// and a forged id marked an arbitrary request done. The contract now:
//   - the device cannot complete more buffers than the driver published
//     ((u16)(used->idx - last_used_idx) <= (u16)(next_avail - last_used_idx));
//   - every id is a descriptor index inside the ring;
//   - a violation faults the queue: nothing is consumed, and it stays that way
//     until the driver re-programs the queue.

#include "host_test_helper.h"

#include "drivers/virtio/virtio_pci.h"
#include "log/klog.h"

#include <fstream>
#include <sstream>
#include <string>

using namespace duetos_host_test;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
duetos::u32 g_fault_logs = 0;
} // namespace

// TryPop logs the fault through KLOG_WARN_V; count it.
namespace duetos::core
{
void LogWithValue(LogLevel level, const char*, const char*, u64, const char*, u32)
{
    if (level == LogLevel::Warn)
        ++g_fault_logs;
}
} // namespace duetos::core

namespace duetos::drivers::virtio
{
#include "vqh_try_pop.inc"
} // namespace duetos::drivers::virtio

namespace
{

using namespace duetos::drivers::virtio;

constexpr u16 kSize = 8;

struct Ring
{
    VirtqUsedHdr hdr;
    VirtqUsedElem elems[kSize];
};

Ring g_ring;

VirtioQueue MakeQueue()
{
    g_ring = {};
    VirtioQueue q{};
    q.up = true;
    q.queue_size = kSize;
    q.used_hdr = &g_ring.hdr;
    q.used_ring = g_ring.elems;
    return q;
}

// The device completes `n` buffers: ring entries first, idx last.
void DeviceCompletes(u16 first_slot_idx, u16 n, u32 id_base)
{
    for (u16 i = 0; i < n; ++i)
    {
        const u16 slot = static_cast<u16>((first_slot_idx + i) % kSize);
        g_ring.elems[slot].id = id_base + i;
        g_ring.elems[slot].len = 100u + i;
    }
    g_ring.hdr.idx = static_cast<u16>(first_slot_idx + n);
}

u32 Drain(VirtioQueue* q, u32 cap)
{
    u32 id = 0;
    u32 len = 0;
    u32 n = 0;
    while (n < cap && VirtioQueueTryPop(q, &id, &len))
        ++n;
    return n;
}

void TestHonestDeviceStillDrains()
{
    VirtioQueue q = MakeQueue();
    q.next_avail = 3; // three buffers published
    DeviceCompletes(0, 3, 0);
    u32 id = 99;
    u32 len = 0;
    EXPECT_TRUE(VirtioQueueTryPop(&q, &id, &len));
    EXPECT_EQ(id, 0u);
    EXPECT_EQ(len, 100u);
    EXPECT_EQ(Drain(&q, 16), 2u);
    EXPECT_FALSE(q.faulted);
    EXPECT_FALSE(VirtioQueueTryPop(&q, &id, &len));
    // Index wrap: last_used_idx and next_avail both cross 0xFFFF.
    q = MakeQueue();
    q.last_used_idx = 0xFFFEu;
    q.next_avail = 0x0001u; // 3 outstanding across the wrap
    g_ring.hdr.idx = 0x0001u;
    for (u16 i = 0; i < 3; ++i)
    {
        const u16 slot = static_cast<u16>((0xFFFEu + i) % kSize);
        g_ring.elems[slot].id = i;
    }
    EXPECT_EQ(Drain(&q, 16), 3u);
    EXPECT_FALSE(q.faulted);
}

// Forged idx far ahead of anything published: zero completions, queue faulted.
void TestForgedIdxFaultsWithoutCompletions()
{
    VirtioQueue q = MakeQueue();
    q.next_avail = 0;
    g_ring.hdr.idx = static_cast<u16>(q.last_used_idx + 0x8000u);
    EXPECT_EQ(Drain(&q, 70000), 0u);
    EXPECT_TRUE(q.faulted);
    EXPECT_EQ(q.last_used_idx, 0u);
}

// idx within the ring size but past what the driver published is still a lie.
void TestMoreCompletionsThanPublishedFaults()
{
    VirtioQueue q = MakeQueue();
    q.next_avail = 2;
    DeviceCompletes(0, 5, 0);
    EXPECT_EQ(Drain(&q, 16), 0u);
    EXPECT_TRUE(q.faulted);
}

// An id outside the ring is never handed to the driver.
void TestOutOfRangeIdFaults()
{
    VirtioQueue q = MakeQueue();
    q.next_avail = 1;
    DeviceCompletes(0, 1, /*id_base=*/kSize);
    u32 id = 0;
    u32 len = 0;
    EXPECT_FALSE(VirtioQueueTryPop(&q, &id, &len));
    EXPECT_TRUE(q.faulted);
    EXPECT_EQ(q.last_used_idx, 0u);
}

// A faulted queue stays silent even once the ring looks sane again.
void TestFaultIsSticky()
{
    VirtioQueue q = MakeQueue();
    q.next_avail = 1;
    DeviceCompletes(0, 1, kSize + 3);
    u32 id = 0;
    u32 len = 0;
    EXPECT_FALSE(VirtioQueueTryPop(&q, &id, &len));
    g_ring.elems[0].id = 0;
    EXPECT_FALSE(VirtioQueueTryPop(&q, &id, &len));
    q.faulted = false; // what VirtioQueueReprogram does
    EXPECT_TRUE(VirtioQueueTryPop(&q, &id, &len));
}

// Every fault is logged exactly once: a faulted queue goes quiet on drivers
// that never read `faulted`, so the one line is the only trace.
void TestFaultLogsOnce()
{
    g_fault_logs = 0;
    VirtioQueue q = MakeQueue();
    q.next_avail = 0;
    g_ring.hdr.idx = 5;
    u32 id = 0;
    u32 len = 0;
    EXPECT_FALSE(VirtioQueueTryPop(&q, &id, &len));
    EXPECT_EQ(g_fault_logs, 1u);
    EXPECT_FALSE(VirtioQueueTryPop(&q, &id, &len));
    EXPECT_FALSE(VirtioQueueTryPop(&q, &id, &len));
    EXPECT_EQ(g_fault_logs, 1u);
    q = MakeQueue();
    q.next_avail = 1;
    DeviceCompletes(0, 1, kSize);
    EXPECT_FALSE(VirtioQueueTryPop(&q, &id, &len));
    EXPECT_EQ(g_fault_logs, 2u);
}

// A device that keeps bumping used->idx cannot keep the drain loop alive past
// the buffers the driver published.
void TestRunawayDeviceCannotLivelockDrain()
{
    VirtioQueue q = MakeQueue();
    q.next_avail = 4;
    DeviceCompletes(0, 4, 0);
    u32 id = 0;
    u32 len = 0;
    u32 popped = 0;
    for (u32 guard = 0; guard < 100000u; ++guard)
    {
        if (!VirtioQueueTryPop(&q, &id, &len))
            break;
        ++popped;
        // The hostile device announces another completion after every pop.
        g_ring.hdr.idx = static_cast<u16>(g_ring.hdr.idx + 1u);
    }
    EXPECT_TRUE(popped <= 4u);
    EXPECT_TRUE(q.faulted);
}

} // namespace

// Drains that repost every popped buffer restore the outstanding count the
// used-index bound relies on, so they carry their own per-call budget.
// Source contract: those TUs are not linkable on the host.
std::string ReadDriver(const char* file)
{
    std::ifstream in(std::string(DUETOS_KERNEL_DIR) + "/drivers/virtio/" + file, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string BodyOf(const std::string& src, const std::string& signature)
{
    const size_t start = src.find("\n" + signature);
    if (start == std::string::npos)
        return std::string();
    const size_t end = src.find("\n}\n", start);
    return end == std::string::npos ? std::string() : src.substr(start, end - start);
}

void TestRepostingDrainsAreBudgeted()
{
    const std::string scsi = BodyOf(ReadDriver("virtio_scsi.cpp"), "void DrainEventsLocked(");
    EXPECT_TRUE(!scsi.empty());
    EXPECT_TRUE(scsi.find("budget != 0u && VirtioQueueTryPop(") != std::string::npos);
    const std::string con = BodyOf(ReadDriver("virtio_console.cpp"), "bool DrainCtrlRxLocked(");
    EXPECT_TRUE(!con.empty());
    EXPECT_TRUE(con.find("budget != 0u && VirtioQueueTryPop(") != std::string::npos);
    const std::string vs = BodyOf(ReadDriver("virtio_vsock.cpp"), "void DrainTxAndEventsLocked(");
    EXPECT_TRUE(!vs.empty());
    EXPECT_TRUE(vs.find("event_budget != 0u && VirtioQueueTryPop(") != std::string::npos);
}

int main()
{
    TestRepostingDrainsAreBudgeted();
    TestHonestDeviceStillDrains();
    TestForgedIdxFaultsWithoutCompletions();
    TestMoreCompletionsThanPublishedFaults();
    TestOutOfRangeIdFaults();
    TestFaultIsSticky();
    TestFaultLogsOnce();
    TestRunawayDeviceCannotLivelockDrain();
    return finish_main("virtio_queue_hardening");
}
