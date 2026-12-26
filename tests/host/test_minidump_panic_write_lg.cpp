// SPDX-License-Identifier: MIT
//
// Hosted regression test for ledger item DP-12 (lane LG-minidump-panic-write):
//
//   (a) kernel/diag/minidump.cpp handed out a raw pointer into g_buf
//       (AccessLastMinidump) with no claim, so `lastdump` could read the
//       buffer while a ring-3 crash dump on another CPU was rebuilding it.
//       ReadLastMinidump now copies under the dump writers' emit claim and
//       returns Busy while a dump holds the buffer.
//   (b) MinidumpSelfTest rebuilt g_buf without invalidating the last-dump
//       length, so `lastdump` presented the synthetic self-test bytes as the
//       last crash. Every build now zeroes it first.
//   (c) The gdb `duet dump` / crash-dump persist and the boot disk-persist
//       self-test reported FAILED / FAIL when the try-lock-only panic writer
//       found the device busy; they now report a skip.
//   Also pins the self-test's use of the emit claim (w3s-e4 "MinidumpSelfTest
//   claim untested").
//
// The claim helpers, PersistToDisk, the emitters, ReadLastMinidump and both
// self-tests are compiled verbatim from kernel/diag/minidump.cpp
// (host_kernel_function). The dump builder, register capture, debugcon, the
// storage panic writers and the fix-journal writer are recording fakes.

#include "host_test_helper.h"

#include "diag/minidump.h"
#include "drivers/storage/ahci.h"
#include "drivers/storage/nvme.h"
#include "util/types.h"

#include <cstring>
#include <string>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
bool g_panic_in_progress = false;
bool g_if = true; // fake RFLAGS.IF
std::string g_serial;
int g_builds = 0;
int g_panics = 0;
int g_journal_writes = 0;
} // namespace

namespace duetos::arch
{
struct TrapFrame
{
    u64 rip;
};
void SerialWrite(const char* s)
{
    g_serial += s;
}
void SerialWriteHex(u64) {}
u64 ReadRsp()
{
    return 0;
}
u64 ReadRbp()
{
    return 0;
}
u64 ReadRflags()
{
    return g_if ? (1ULL << 9) : 0ULL;
}
void Cli()
{
    g_if = false;
}
void Sti()
{
    g_if = true;
}
bool PanicInProgress()
{
    return g_panic_in_progress;
}
} // namespace duetos::arch

namespace duetos::core
{
void PanicWithValue(const char*, const char*, u64)
{
    ++g_panics;
}
} // namespace duetos::core

namespace duetos::diag
{
bool FixJournalPanicWriteToNvme()
{
    ++g_journal_writes;
    return true;
}
} // namespace duetos::diag

namespace duetos::diag::debugcon
{
void Write(const u8*, u64) {}
} // namespace duetos::diag::debugcon

// ---- storage panic writers (fakes) ------------------------------------------
namespace
{
struct FakeDisk
{
    bool available = false;
    u64 reserved_lba = 0;
    bool write_ok = true;
    bool busy = false;
    u64 last_bytes = 0;
    u32 writes = 0;
};
FakeDisk g_nvme;
FakeDisk g_ahci;
void (*g_persist_hook)() = nullptr; // runs inside the panic write (dump being persisted)

bool FakeWrite(FakeDisk& d, u64 len)
{
    if (g_persist_hook != nullptr)
        g_persist_hook();
    ++d.writes;
    d.last_bytes = d.write_ok ? len : 0;
    return d.write_ok;
}
} // namespace

namespace duetos::drivers::storage
{
bool NvmeAvailable()
{
    return g_nvme.available;
}
u64 NvmeDumpReservedLba()
{
    return g_nvme.reserved_lba;
}
bool NvmePanicWriteDump(const u8*, u64 len)
{
    return FakeWrite(g_nvme, len);
}
u64 NvmePanicLastWriteBytes()
{
    return g_nvme.last_bytes;
}
bool NvmePanicLastWriteDeviceBusy()
{
    return g_nvme.busy;
}
bool AhciAvailable()
{
    return g_ahci.available;
}
u64 AhciDumpReservedLba()
{
    return g_ahci.reserved_lba;
}
bool AhciPanicWriteDump(const u8*, u64 len)
{
    return FakeWrite(g_ahci, len);
}
u64 AhciPanicLastWriteBytes()
{
    return g_ahci.last_bytes;
}
bool AhciPanicLastWriteDeviceBusy()
{
    return g_ahci.busy;
}
} // namespace duetos::drivers::storage

namespace duetos::diag::minidump
{
namespace
{
// ---- mirrored / faked file-local pieces of minidump.cpp ---------------------
constexpr u32 kMinidumpSignature = 0x504D444D;
constexpr u32 kMinidumpVersion = 0x0000A793;
constexpr u32 kStreamCount = 5;
constexpr u64 kFakeDumpBytes = 64;

struct ContextRegs
{
    u64 rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi;
    u64 r8, r9, r10, r11, r12, r13, r14, r15;
    u64 rip, rflags;
    u16 cs, ds, es, fs, gs, ss;
};
u8 g_buf[kMinidumpBufBytes];
constinit u64 g_last_dump_bytes = 0;
constinit bool g_emit_busy = false;
void (*g_build_hook)() = nullptr; // runs half-way through a build

ContextRegs RegsFromSoftPanic(u64 rip, u64, u64)
{
    ContextRegs r{};
    r.rip = rip;
    return r;
}
ContextRegs RegsFromTrapFrame(const arch::TrapFrame* f)
{
    ContextRegs r{};
    r.rip = f->rip;
    return r;
}
void Put32(u64 off, u32 v)
{
    for (u32 i = 0; i < 4; ++i)
        g_buf[off + i] = static_cast<u8>((v >> (8u * i)) & 0xFFu);
}
// A valid header, then the dump's RIP low byte as a stamp. The hook runs
// after the header is written but before the stamp: a reader there sees a
// half-built dump.
u64 BuildMinidumpInto(const ContextRegs& regs, u32)
{
    ++g_builds;
    Put32(0, kMinidumpSignature);
    Put32(4, kMinidumpVersion);
    Put32(8, kStreamCount);
    if (g_build_hook != nullptr)
        g_build_hook();
    std::memset(g_buf + 12, static_cast<int>(regs.rip & 0xFFu), kFakeDumpBytes - 12);
    return kFakeDumpBytes;
}

// Production code, verbatim. MinidumpReadClaim is absent before the DP-12 fix.
#include "mdl_emit_claim.inc"
#include "mdl_emit_release.inc"
#include "mdl_read_claim.inc"
} // namespace

#include "mdl_persist_to_disk.inc"
#include "mdl_emit_minidump.inc"
#include "mdl_emit_from_trap_frame.inc"
#include "mdl_read_last.inc"
#include "mdl_self_test.inc"
#include "mdl_disk_self_test.inc"
} // namespace duetos::diag::minidump

namespace
{
using namespace duetos;
namespace md = duetos::diag::minidump;

void Reset()
{
    g_panic_in_progress = false;
    g_if = true;
    g_serial.clear();
    g_builds = 0;
    g_panics = 0;
    g_journal_writes = 0;
    g_nvme = FakeDisk{};
    g_ahci = FakeDisk{};
    g_persist_hook = nullptr;
    md::g_build_hook = nullptr;
    md::g_emit_busy = false;
    md::g_last_dump_bytes = 0;
    std::memset(md::g_buf, 0, sizeof(md::g_buf));
}

bool Has(const char* needle)
{
    return g_serial.find(needle) != std::string::npos;
}

md::LastMinidumpRead g_mid_result = md::LastMinidumpRead::None;
u8 g_mid_header[16] = {};
u64 g_mid_len = 0;
void ReaderOnAnotherCpu()
{
    std::memset(g_mid_header, 0, sizeof(g_mid_header));
    g_mid_len = 0;
    g_mid_result = md::ReadLastMinidump(g_mid_header, sizeof(g_mid_header), &g_mid_len);
}

// (a) A reader on another CPU while a crash dump is built and persisted gets
// Busy and no bytes; afterwards it gets the finished dump, header intact.
void TestReadWhileDumpInProgressIsBusy()
{
    Reset();
    arch::TrapFrame a{0x11};
    md::EmitMinidumpFromTrapFrame(&a, 0xC0000005u);
    u8 hdr[16] = {};
    u64 len = 0;
    EXPECT_TRUE(md::ReadLastMinidump(hdr, sizeof(hdr), &len) == md::LastMinidumpRead::Ok);
    EXPECT_EQ(len, md::kFakeDumpBytes);
    EXPECT_EQ(static_cast<u32>(hdr[12]), 0x11u);

    // Second crash: a reader arrives mid-build, then mid-persist.
    md::g_build_hook = &ReaderOnAnotherCpu;
    arch::TrapFrame b{0x22};
    md::EmitMinidumpFromTrapFrame(&b, 0xC0000005u);
    EXPECT_TRUE(g_mid_result == md::LastMinidumpRead::Busy);
    EXPECT_EQ(g_mid_len, 0u);
    EXPECT_EQ(static_cast<u32>(g_mid_header[0]), 0u);
    md::g_build_hook = nullptr;

    g_nvme.available = true;
    g_nvme.reserved_lba = 0x1000;
    g_persist_hook = &ReaderOnAnotherCpu;
    arch::TrapFrame c{0x33};
    md::EmitMinidumpFromTrapFrame(&c, 0xC0000005u);
    EXPECT_TRUE(g_mid_result == md::LastMinidumpRead::Busy);
    EXPECT_EQ(g_mid_len, 0u);
    g_persist_hook = nullptr;
    EXPECT_FALSE(md::g_emit_busy); // the reader never stole or kept the claim

    std::memset(hdr, 0, sizeof(hdr));
    EXPECT_TRUE(md::ReadLastMinidump(hdr, sizeof(hdr), &len) == md::LastMinidumpRead::Ok);
    EXPECT_EQ(len, md::kFakeDumpBytes);
    EXPECT_EQ(static_cast<u32>(hdr[0]), static_cast<u32>('M'));
    EXPECT_EQ(static_cast<u32>(hdr[12]), 0x33u);
    EXPECT_TRUE(g_if); // IRQ state restored
    EXPECT_FALSE(md::g_emit_busy);

    // Size-only query; a null length pointer is refused.
    EXPECT_TRUE(md::ReadLastMinidump(nullptr, 0, &len) == md::LastMinidumpRead::Ok);
    EXPECT_EQ(len, md::kFakeDumpBytes);
    EXPECT_TRUE(md::ReadLastMinidump(hdr, sizeof(hdr), nullptr) == md::LastMinidumpRead::None);
}

// (a) A reader called with IRQs already off leaves them off.
void TestReadKeepsIrqsOffWhenCalledWithIrqsOff()
{
    Reset();
    arch::TrapFrame a{0x44};
    md::EmitMinidumpFromTrapFrame(&a, 0xC0000005u);
    g_if = false;
    u8 hdr[4] = {};
    u64 len = 0;
    EXPECT_TRUE(md::ReadLastMinidump(hdr, sizeof(hdr), &len) == md::LastMinidumpRead::Ok);
    EXPECT_FALSE(g_if);
    g_if = true;
}

// (b) The boot self-tests overwrite g_buf: afterwards there is no "last dump"
// to report, never the synthetic bytes.
void TestSelfTestsInvalidateLastDump()
{
    Reset();
    arch::TrapFrame a{0x55};
    md::EmitMinidumpFromTrapFrame(&a, 0xC0000005u);
    md::MinidumpSelfTest();
    EXPECT_EQ(g_panics, 0);
    EXPECT_TRUE(Has("self-test OK"));
    u8 hdr[16] = {};
    u64 len = 0;
    EXPECT_TRUE(md::ReadLastMinidump(hdr, sizeof(hdr), &len) == md::LastMinidumpRead::None);
    EXPECT_EQ(len, 0u);

    md::EmitMinidumpFromTrapFrame(&a, 0xC0000005u);
    g_nvme.available = true;
    g_nvme.reserved_lba = 0x1000;
    md::DiskPersistSelfTest();
    EXPECT_TRUE(md::ReadLastMinidump(hdr, sizeof(hdr), &len) == md::LastMinidumpRead::None);
    EXPECT_FALSE(md::g_emit_busy);
}

// w3s-e4: the self-test takes the emit claim. With a crash dump in progress
// it skips and leaves g_buf (and the dump's claim) alone.
void TestSelfTestSkipsWhileDumpInProgress()
{
    Reset();
    md::g_emit_busy = true; // another CPU is mid-dump
    md::g_buf[12] = 0x66;
    md::MinidumpSelfTest();
    EXPECT_EQ(g_builds, 0);
    EXPECT_TRUE(Has("self-test SKIP (crash dump in progress)"));
    EXPECT_EQ(static_cast<u32>(md::g_buf[12]), 0x66u);
    EXPECT_TRUE(md::g_emit_busy);
}

// (c) A busy device (try-lock writer outside a real panic) is a skip, not a
// failure, for both backends and both the crash-dump persist and the boot
// self-test. A real write failure is still reported as one.
void TestBusyDeviceIsSkipNotFail()
{
    Reset();
    g_nvme.available = true;
    g_nvme.reserved_lba = 0x1000;
    g_nvme.write_ok = false;
    g_nvme.busy = true;
    md::EmitMinidump(0x77u, 0u, 0u, 0u);
    EXPECT_TRUE(Has("disk persist SKIPPED (NVMe busy)"));
    EXPECT_FALSE(Has("FAILED"));
    g_serial.clear();
    md::DiskPersistSelfTest();
    EXPECT_TRUE(Has("disk-persist self-test SKIP (NVMe busy)"));
    EXPECT_FALSE(Has("FAIL"));

    Reset();
    g_ahci.available = true;
    g_ahci.reserved_lba = 0x2000;
    g_ahci.write_ok = false;
    g_ahci.busy = true;
    md::EmitMinidump(0x78u, 0u, 0u, 0u);
    EXPECT_TRUE(Has("disk persist SKIPPED (AHCI busy)"));
    EXPECT_FALSE(Has("FAILED"));
    g_serial.clear();
    md::DiskPersistSelfTest();
    EXPECT_TRUE(Has("disk-persist self-test SKIP (AHCI busy)"));
    EXPECT_FALSE(Has("FAIL"));

    // A real failure (device not busy) still says so.
    Reset();
    g_nvme.available = true;
    g_nvme.reserved_lba = 0x1000;
    g_nvme.write_ok = false;
    md::EmitMinidump(0x79u, 0u, 0u, 0u);
    EXPECT_TRUE(Has("disk persist PARTIAL/FAILED"));
    g_serial.clear();
    md::DiskPersistSelfTest();
    EXPECT_TRUE(Has("disk-persist self-test FAIL (NVMe)"));
}

// The dump goes to the disk that has the crash-dump partition. A PC with
// DuetOS on a SATA disk beside somebody else's NVMe disk lost every dump: the
// NVMe disk was chosen because it was there. A disk without the partition is
// never written, and the log says why, not "FAILED".
void TestTheDumpGoesToTheDiskWithTheReservation()
{
    for (const u32 have : {0u, 1u, 2u, 3u}) // bit 0 NVMe, bit 1 AHCI
    {
        for (const u32 reserved : {0u, 1u, 2u, 3u}) // the same bits
        {
            Reset();
            g_nvme.available = (have & 1u) != 0;
            g_ahci.available = (have & 2u) != 0;
            g_nvme.reserved_lba = (have & reserved & 1u) != 0 ? 0x1000 : 0;
            g_ahci.reserved_lba = (have & reserved & 2u) != 0 ? 0x2000 : 0;
            md::EmitMinidump(0x80u, 0u, 0u, 0u);
            const bool nvme = g_nvme.reserved_lba != 0;
            const bool ahci = !nvme && g_ahci.reserved_lba != 0;
            EXPECT_EQ(g_nvme.writes, nvme ? 1u : 0u);
            EXPECT_EQ(g_ahci.writes, ahci ? 1u : 0u);
            EXPECT_EQ(g_journal_writes, nvme ? 1 : 0);
            EXPECT_EQ(Has("disk persist OK (NVMe)"), nvme);
            EXPECT_EQ(Has("disk persist OK (AHCI)"), ahci);
            EXPECT_EQ(Has("disk persist SKIPPED (no DuetOS crash-dump partition)"), !nvme && !ahci && have != 0);
            EXPECT_FALSE(Has("FAILED"));
        }
    }
}
} // namespace

int main()
{
    TestReadWhileDumpInProgressIsBusy();
    TestReadKeepsIrqsOffWhenCalledWithIrqsOff();
    TestSelfTestsInvalidateLastDump();
    TestSelfTestSkipsWhileDumpInProgress();
    TestBusyDeviceIsSkipNotFail();
    TestTheDumpGoesToTheDiskWithTheReservation();
    return duetos_host_test::finish_main("minidump_panic_write_lg");
}
