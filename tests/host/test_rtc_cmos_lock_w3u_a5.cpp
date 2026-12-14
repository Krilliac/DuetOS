// Hosted test (w3u-a5, deep-pass B14): the CMOS 0x70 / 0x71 index/data pair
// is one shared index register. rtc.cpp did unlocked Outb(index) / Inb(data)
// pairs, so a second CPU selecting another index in between made a reader
// return the wrong CMOS byte, and two RtcWrite calls interleaved inside each
// other's SET-bit window.
//
// Compiles the real kernel/arch/x86_64/rtc.cpp against a fake CMOS (a shim
// arch/x86_64/cpu.h routes Outb / Inb here) and a SpinLock backed by a host
// mutex. "The other CPU" is a thread the fake port fires while the code under
// test sits between its index write and its data access; with the lock it
// must block there until the transaction ends.

#include "host_test_helper.h"

#include "arch/x86_64/cpu.h" // the shim (tests/host/w3u_a5_cmos_shim)
#include "arch/x86_64/rtc.h"
#include "log/klog.h"
#include "sync/spinlock.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <functional>
#include <future>
#include <mutex>
#include <thread>
#include <vector>

using namespace duetos;

namespace
{

constexpr u16 kIndexPort = 0x70;
constexpr u16 kDataPort = 0x71;
constexpr u8 kRegStatusB = 0x0B;

std::atomic<u8> g_index{0};
std::atomic<u8> g_cmos[128];
std::atomic<bool> g_nmi_bit_seen{false};

struct PortWrite
{
    bool main_thread;
    u16 port;
    u8 value;
};
std::mutex g_log_mutex;
std::vector<PortWrite> g_log;
std::thread::id g_main_id;

// Interleave injection: when `g_trigger` matches a port write from the main
// thread, run `g_other` on a second thread and give it 200 ms to finish
// before the main thread continues (it cannot finish while the main thread
// holds the CMOS lock).
std::function<bool(u16, u8)> g_trigger;
std::function<void()> g_other;
std::thread g_other_thread;
bool g_other_finished_inside = false;

void Record(u16 port, u8 value)
{
    std::lock_guard<std::mutex> lk(g_log_mutex);
    g_log.push_back(PortWrite{std::this_thread::get_id() == g_main_id, port, value});
}

void MaybeInterleave(u16 port, u8 value)
{
    if (std::this_thread::get_id() != g_main_id || !g_trigger || !g_trigger(port, value))
        return;
    g_trigger = nullptr;
    std::packaged_task<void()> task(g_other);
    std::future<void> done = task.get_future();
    g_other_thread = std::thread(std::move(task));
    g_other_finished_inside = done.wait_for(std::chrono::milliseconds(200)) == std::future_status::ready;
}

void JoinOther()
{
    if (g_other_thread.joinable())
        g_other_thread.join();
}

void ResetCmos()
{
    for (u32 i = 0; i < 128; ++i)
        g_cmos[i] = static_cast<u8>(0xA0 ^ i);
    // Binary mode, 24-hour; UIP clear.
    g_cmos[0x0A] = 0x26;
    g_cmos[kRegStatusB] = 0x06;
    g_index = 0;
    std::lock_guard<std::mutex> lk(g_log_mutex);
    g_log.clear();
}

} // namespace

namespace duetos::arch
{
void Outb(u16 port, u8 value)
{
    Record(port, value);
    if (port == kIndexPort)
    {
        if ((value & 0x80) != 0)
            g_nmi_bit_seen = true;
        g_index = static_cast<u8>(value & 0x7F);
    }
    else if (port == kDataPort)
    {
        g_cmos[g_index.load()] = value;
    }
    MaybeInterleave(port, value);
}
u8 Inb(u16 port)
{
    return port == kDataPort ? g_cmos[g_index.load()].load() : static_cast<u8>(0xFF);
}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sync
{
// The only lock in rtc.cpp is the CMOS lock: one host mutex stands in.
std::mutex g_spin_mutex;
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_spin_mutex.lock();
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_spin_mutex.unlock();
}
} // namespace duetos::sync

namespace
{

// A reader's index+data pair is atomic against another CPU's access.
void TestCmosReadByteNotInterleaved()
{
    ResetCmos();
    u8 other_value = 0;
    g_trigger = [](u16 port, u8 value) { return port == kIndexPort && value == 0x10; };
    g_other = [&]() { other_value = arch::CmosReadByte(0x20); };
    const u8 mine = arch::CmosReadByte(0x10);
    JoinOther();
    EXPECT_FALSE(g_other_finished_inside); // blocked on the lock, not run in our window
    EXPECT_EQ(mine, static_cast<u8>(0xA0 ^ 0x10));
    EXPECT_EQ(other_value, static_cast<u8>(0xA0 ^ 0x20));
}

// RtcRead's samples are not corrupted by another CPU's CMOS RAM read.
void TestRtcReadNotInterleaved()
{
    ResetCmos();
    g_cmos[0x00] = 30; // sec
    g_cmos[0x02] = 15; // min
    g_cmos[0x04] = 9;  // hour
    g_cmos[0x07] = 28; // day
    g_cmos[0x08] = 2;  // month
    g_cmos[0x09] = 25; // year
    u8 other_value = 0;
    g_trigger = [](u16 port, u8 value) { return port == kIndexPort && value == 0x04; };
    g_other = [&]() { other_value = arch::CmosReadByte(0x40); };
    arch::RtcTime t{};
    arch::RtcRead(&t);
    JoinOther();
    EXPECT_FALSE(g_other_finished_inside);
    EXPECT_EQ(u32(t.hour), 9u);
    EXPECT_EQ(u32(t.minute), 15u);
    EXPECT_EQ(u32(t.day), 28u);
    EXPECT_EQ(u32(t.year), 2025u);
    EXPECT_EQ(other_value, static_cast<u8>(0xA0 ^ 0x40));
}

// Two RtcWrite calls never interleave inside each other's SET window: the
// second runs after the first restored Status-B, so it wins and the clock
// is left running (SET clear).
void TestRtcWritesSerialized()
{
    ResetCmos();
    g_trigger = [](u16 port, u8 value) { return port == kDataPort && g_index.load() == kRegStatusB && (value & 0x80); };
    g_other = []()
    {
        const arch::RtcTime other{23, 59, 58, 31, 12, 2099};
        (void)arch::RtcWrite(&other);
    };
    const arch::RtcTime mine{1, 2, 3, 4, 5, 2030};
    EXPECT_TRUE(arch::RtcWrite(&mine));
    JoinOther();
    EXPECT_FALSE(g_other_finished_inside);

    // The main writer's SET..restore window holds only main-thread writes.
    bool in_window = false;
    bool foreign_in_window = false;
    u8 last_index = 0;
    for (const PortWrite& w : g_log)
    {
        if (w.port == kIndexPort)
            last_index = static_cast<u8>(w.value & 0x7F);
        if (w.main_thread && w.port == kDataPort && last_index == kRegStatusB)
            in_window = (w.value & 0x80) != 0;
        else if (in_window && !w.main_thread)
            foreign_in_window = true;
    }
    EXPECT_FALSE(foreign_in_window);
    EXPECT_EQ(u32(g_cmos[kRegStatusB].load()), 0x06u); // SET clear: the clock runs
    EXPECT_EQ(u32(g_cmos[0x04].load()), 23u);          // the later writer won
    EXPECT_EQ(u32(g_cmos[0x09].load()), 99u);
    EXPECT_FALSE(g_nmi_bit_seen.load()); // no access ever masked NMIs
}

} // namespace

int main()
{
    g_main_id = std::this_thread::get_id();
    TestCmosReadByteNotInterleaved();
    TestRtcReadNotInterleaved();
    TestRtcWritesSerialized();
    return duetos_host_test::finish_main("rtc_cmos_lock_w3u_a5");
}
