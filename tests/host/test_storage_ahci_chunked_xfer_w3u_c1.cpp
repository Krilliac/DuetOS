// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass finding C-B18 (lane w3u-c1): an AHCI
// READ/WRITE DMA EXT command has a driver limit the block layer does not know.
// AhciBlockRead / AhciBlockWrite used to return -1 for any longer request, so
// the GPT installer's 32-sector entries write failed on SATA and a RAID-1
// member write marked a healthy AHCI member Faulted. They split the request
// into commands of at most kAhciMaxXferBytes (1 MiB; it was 8 sectors).
//
// Compiled verbatim from kernel/drivers/storage/ahci.cpp via
// host_kernel_function: AhciBlockRead, AhciBlockWrite and (optional, so the
// test also builds against the pre-fix source and fails there)
// AhciTransferChunked. BuildCmd / IssueSlot0 are fakes that run each command
// against an in-memory disk; physical addresses are identity-mapped host
// pointers.

#include "host_test_helper.h"

#include "diag/kdbg.h"
#include "drivers/storage/ahci.h"
#include "log/klog.h"
#include "sched/sched.h"

#include <cstring>
#include <vector>

namespace duetos::mm
{
using PhysAddr = u64;
bool TryVirtToPhys(uptr virt, PhysAddr* out_phys)
{
    *out_phys = virt;
    return true;
}
} // namespace duetos::mm

namespace duetos::sched
{
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
bool DbgIsEnabled(DbgChannel)
{
    return false;
}
void DbgEmit2V(DbgChannel, const char*, const char*, const char*, u64, const char*, u64) {}
} // namespace duetos::core

namespace duetos::drivers::storage
{
bool BlockBufferIsDmaDirect(const void*, u64)
{
    return true;
}
bool AhciNoDiskWriteEnabled()
{
    return false;
}

namespace
{
// ---- mirrored constants / types from ahci.cpp -------------------------------
constexpr u8 kAtaCmdReadDmaExt = 0x25;
constexpr u8 kAtaCmdWriteDmaExt = 0x35;
constexpr u32 kPrdtMaxBytes = 0x400000u; // one PRDT entry: 4 MiB

constexpr u64 kMaxPorts = 32;

struct Port
{
    volatile u8* regs;
    u32 ctrl_idx;
    u64 sector_count;
    u32 sector_size;
    u32 cookie_gen;
    bool online;
    sched::Mutex lock;
};

Port g_ports[kMaxPorts];

u32 g_ahci_in_flight = 0;
struct AhciIoFlightScope
{
    AhciIoFlightScope() { ++g_ahci_in_flight; }
    ~AhciIoFlightScope() { --g_ahci_in_flight; }
};
struct PortLockScope
{
    explicit PortLockScope(sched::Mutex&) {}
};

bool ControllerSupports64BitDma(u32)
{
    return true;
}
bool AhciDmaReachable(const Port&, mm::PhysAddr, u64)
{
    return true;
}
bool ControllerUsesMsi(u32)
{
    return false;
}
bool AhciPortVanished(volatile u8*)
{
    return false;
}
void AhciMarkGone(Port&, const char*) {}

// ---- fake HBA: BuildCmd latches one command, IssueSlot0 executes it ----------
struct Cmd
{
    u8 ata_cmd;
    u64 lba;
    u16 sectors;
    mm::PhysAddr phys;
    u32 bytes;
    bool write;
};
std::vector<Cmd> g_cmds;
std::vector<u8> g_disk;
u32 g_fail_on_cmd = 0xFFFFFFFFu; // index of the command that fails

void BuildCmd(Port&, u8 ata_cmd, u64 lba, u16 sectors, mm::PhysAddr buf_phys, u32 buf_bytes, bool dir_write, bool)
{
    g_cmds.push_back({ata_cmd, lba, sectors, buf_phys, buf_bytes, dir_write});
}

bool IssueSlot0(Port& p, bool)
{
    const Cmd& c = g_cmds.back();
    if (g_cmds.size() - 1u == g_fail_on_cmd)
        return false;
    // One PRDT entry, at most the per-command cap, bytes consistent with sectors.
    if (c.sectors == 0u || c.bytes > kPrdtMaxBytes || c.bytes > kAhciMaxXferBytes ||
        c.bytes != c.sectors * p.sector_size)
        return false;
    u8* host = reinterpret_cast<u8*>(c.phys);
    u8* media = g_disk.data() + c.lba * p.sector_size;
    if (c.write)
        std::memcpy(media, host, c.bytes);
    else
        std::memcpy(host, media, c.bytes);
    return true;
}

// clang-format off
#include "w3uc1_ahci_chunked.inc"
#include "w3uc1_ahci_read.inc"
#include "w3uc1_ahci_write.inc"
// clang-format on

} // namespace
} // namespace duetos::drivers::storage

namespace
{
using namespace duetos::drivers::storage;
using duetos::u32;
using duetos::u64;
using duetos::u8;

void* MakePort(u32 sector_size, u64 sectors)
{
    static duetos::u8 regs[0x80] = {};
    g_ports[0] = Port{};
    g_ports[0].regs = regs;
    g_ports[0].sector_size = sector_size;
    g_ports[0].sector_count = sectors;
    g_ports[0].cookie_gen = 1u;
    g_ports[0].online = true;
    g_disk.assign(static_cast<std::size_t>(sector_size * sectors), 0u);
    g_cmds.clear();
    g_fail_on_cmd = 0xFFFFFFFFu;
    return reinterpret_cast<void*>(static_cast<duetos::uptr>(AhciPortCookieEncode(0u, 1u)));
}

// The GPT installer writes the 128-entry array as one 32-sector write.
void TestGptEntriesWrite32Sectors()
{
    void* cookie = MakePort(512u, 4096u);
    std::vector<u8> buf(32u * 512u);
    for (std::size_t i = 0; i < buf.size(); ++i)
        buf[i] = static_cast<u8>(i * 7u + 3u);
    EXPECT_EQ(AhciBlockWrite(cookie, 2u, 32u, buf.data()), 0);
    EXPECT_EQ(g_cmds.size(), 1u);
    if (!g_cmds.empty())
    {
        EXPECT_EQ(g_cmds[0].ata_cmd, kAtaCmdWriteDmaExt);
        EXPECT_EQ(g_cmds[0].lba, 2u);
        EXPECT_EQ(g_cmds[0].sectors, 32u);
        EXPECT_EQ(g_cmds[0].phys, reinterpret_cast<u64>(buf.data()));
    }
    EXPECT_EQ(std::memcmp(g_disk.data() + 2u * 512u, buf.data(), buf.size()), 0);

    // Read it back as one 32-sector read.
    std::vector<u8> back(buf.size(), 0u);
    g_cmds.clear();
    EXPECT_EQ(AhciBlockRead(cookie, 2u, 32u, back.data()), 0);
    EXPECT_EQ(g_cmds.size(), 1u);
    if (!g_cmds.empty())
        EXPECT_EQ(g_cmds[0].ata_cmd, kAtaCmdReadDmaExt);
    EXPECT_EQ(std::memcmp(back.data(), buf.data(), buf.size()), 0);
}

// A count that is not a multiple of the cap: full commands, then a short tail,
// contiguous on the disk and in memory. 4Kn and 512-byte drives.
void TestOddCountSplits(u32 ss)
{
    const u32 cap = AhciMaxSectorsPerXfer(ss);
    EXPECT_EQ(cap, 1024u * 1024u / ss);
    const u32 count = 2u * cap + 5u;
    void* cookie = MakePort(ss, count + 64u);
    std::vector<u8> buf(static_cast<std::size_t>(count) * ss);
    for (std::size_t i = 0; i < buf.size(); ++i)
        buf[i] = static_cast<u8>(i ^ (i >> 11) ^ 0x5Au);
    EXPECT_EQ(AhciBlockWrite(cookie, 5u, count, buf.data()), 0);
    EXPECT_EQ(g_cmds.size(), 3u);
    u32 done = 0;
    for (const Cmd& c : g_cmds)
    {
        const u32 want = (count - done < cap) ? count - done : cap;
        EXPECT_EQ(c.sectors, want);
        EXPECT_EQ(c.lba, 5u + done);
        EXPECT_EQ(c.bytes, want * ss);
        EXPECT_EQ(c.phys, reinterpret_cast<u64>(buf.data()) + static_cast<u64>(done) * ss);
        done += want;
    }
    EXPECT_EQ(done, count);
    EXPECT_EQ(std::memcmp(g_disk.data() + 5u * ss, buf.data(), buf.size()), 0);
}

// The FIS count field is 16 bits and 0 there means 65536: no sector size may
// yield a cap that truncates.
void TestSectorCapFitsTheCountField()
{
    EXPECT_EQ(AhciMaxSectorsPerXfer(0u), 0u);
    for (u32 ss = 1u; ss <= kAhciMaxSectorBytes; ss *= 2u)
    {
        EXPECT_TRUE(AhciMaxSectorsPerXfer(ss) >= 1u);
        EXPECT_TRUE(AhciMaxSectorsPerXfer(ss) <= 0xFFFFu);
        EXPECT_TRUE(static_cast<u64>(AhciMaxSectorsPerXfer(ss)) * ss <= kPrdtMaxBytes);
    }
}

// A failed command stops the transfer and reports -1; later chunks are never issued.
void TestFailureStopsTransfer()
{
    const u32 cap = AhciMaxSectorsPerXfer(512u);
    void* cookie = MakePort(512u, 3u * cap);
    std::vector<u8> buf(3u * static_cast<std::size_t>(cap) * 512u, 0xA5u);
    g_fail_on_cmd = 1u;
    EXPECT_EQ(AhciBlockWrite(cookie, 0u, 3u * cap, buf.data()), -1);
    EXPECT_EQ(g_cmds.size(), 2u);
}

// Bounds and argument checks still apply to the whole request.
void TestWholeRequestBounds()
{
    void* cookie = MakePort(512u, 100u);
    std::vector<u8> buf(32u * 512u);
    EXPECT_EQ(AhciBlockWrite(cookie, 80u, 32u, buf.data()), -1); // past the end
    EXPECT_EQ(AhciBlockRead(cookie, 0u, 0u, buf.data()), -1);    // zero count
    EXPECT_EQ(AhciBlockRead(cookie, 0u, 8u, nullptr), -1);       // null buffer
    EXPECT_TRUE(g_cmds.empty());
    EXPECT_EQ(AhciBlockRead(cookie, 0u, 8u, buf.data()), 0); // the old single-command case
    EXPECT_EQ(g_cmds.size(), 1u);
    EXPECT_EQ(g_ahci_in_flight, 0u);
}

// A 1 MiB transfer is one or two commands, not one per 8 sectors.
void TestOneMiBTakesAtMostTwoCommands(u32 sector_size)
{
    constexpr u32 kMiB = 1024u * 1024u;
    void* cookie = MakePort(sector_size, 4u * kMiB / sector_size);
    std::vector<u8> buf(kMiB);
    for (std::size_t i = 0; i < buf.size(); ++i)
        buf[i] = static_cast<u8>(i * 13u + (i >> 9));
    EXPECT_EQ(AhciBlockWrite(cookie, 3u, kMiB / sector_size, buf.data()), 0);
    EXPECT_FALSE(g_cmds.empty());
    EXPECT_TRUE(g_cmds.size() <= 2u);
    EXPECT_EQ(std::memcmp(g_disk.data() + 3u * sector_size, buf.data(), buf.size()), 0);
    std::vector<u8> back(buf.size(), 0u);
    g_cmds.clear();
    EXPECT_EQ(AhciBlockRead(cookie, 3u, kMiB / sector_size, back.data()), 0);
    EXPECT_FALSE(g_cmds.empty());
    EXPECT_TRUE(g_cmds.size() <= 2u);
    EXPECT_EQ(std::memcmp(back.data(), buf.data(), buf.size()), 0);
}
} // namespace

int main()
{
    TestGptEntriesWrite32Sectors();
    TestOddCountSplits(512u);
    TestOddCountSplits(4096u);
    TestSectorCapFitsTheCountField();
    TestFailureStopsTransfer();
    TestWholeRequestBounds();
    TestOneMiBTakesAtMostTwoCommands(512u);
    TestOneMiBTakesAtMostTwoCommands(4096u);
    return ::duetos_host_test::finish_main("storage_ahci_chunked_xfer_w3u_c1");
}
