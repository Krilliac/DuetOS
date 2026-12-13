// Hosted ASan + UBSan regression test suite for Phase 3 driver/subsystem
// hardening across storage (block/NVMe/AHCI contracts), ACPI/AML/EC, and
// USB/xHCI ring, transfer, and SMP concurrency fixes.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "acpi/ec.h"
#include "arch/x86_64/serial.h"
#include "core/boot_safety_policy.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "diag/cleanroom_trace.h"
#include "diag/fma/ereport.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/storage/block.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_internal.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <thread>
#include <vector>

namespace
{

std::array<duetos::u8, 4096> g_xhci_alloc_page{};
std::atomic<duetos::u64> g_kmalloc_calls{0};
std::atomic<duetos::u64> g_kmalloc_max_req{0};

constexpr bool HpetDeadlineReached(duetos::u64 now, duetos::u64 deadline)
{
    return static_cast<duetos::i64>(now - deadline) >= 0;
}

} // namespace

namespace duetos::drivers::usb::xhci::internal
{
constinit ControllerInfo g_controllers[kMaxControllers] = {};
constinit u32 g_controller_count = 0;
constinit bool g_init_done = false;
constinit DeviceState g_devices[kMaxDevicesTotal] = {};
constinit u32 g_device_count = 0;
constinit PollTaskArg g_poll_args[kMaxControllers] = {};
constinit Runtime g_poll_rt[kMaxControllers] = {};

void BuildConfigureEndpointInputContext(void*, u32, u8, u8, u8, u32, u32, u32, u64, u8) {}
const char* CompletionCodeName(u32)
{
    return "stub";
}
bool DoControlInActual(Runtime&, DeviceState*, u8, u8, u16, u16, u16, const char*, u16*)
{
    return false;
}
bool ControlOutWithData(Runtime&, DeviceState*, u8, u8, u16, u16, const void*, u16, const char*)
{
    return false;
}
} // namespace duetos::drivers::usb::xhci::internal

namespace duetos::acpi
{
const void* AcpiMapTable(u64, u64)
{
    return nullptr;
}
const AmlNamespaceEntry* AmlNamespaceFind(const char*)
{
    return nullptr;
}
u32 AmlNamespaceCountByKind(AmlObjectKind)
{
    return 0;
}
const AmlRegionInfo* AmlRegionFind(const char*)
{
    return nullptr;
}
const AmlFieldInfo* AmlFieldFind(const char*)
{
    return nullptr;
}
bool AmlMethodBody(const AmlNamespaceEntry*, const u8**, u32*, u8*)
{
    return false;
}
bool AmlNameValue(const AmlNamespaceEntry*, const u8**, u32*)
{
    return false;
}
} // namespace duetos::acpi

namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrame()
{
    return reinterpret_cast<PhysAddr>(g_xhci_alloc_page.data());
}
void* PhysToVirt(PhysAddr phys)
{
    return reinterpret_cast<void*>(phys);
}
void* KMalloc(u64 bytes)
{
    g_kmalloc_calls.fetch_add(1, std::memory_order_relaxed);
    u64 prev = g_kmalloc_max_req.load(std::memory_order_relaxed);
    while (bytes > prev && !g_kmalloc_max_req.compare_exchange_weak(prev, bytes))
    {
    }
    if (bytes == 0)
        return nullptr;
    return std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::time
{
u64 MonotonicNs()
{
    return 1'000'000ULL;
}
} // namespace duetos::time

namespace duetos::drivers::input
{
void GamepadDisconnect(u32) {}
} // namespace duetos::drivers::input

namespace duetos::sched
{
void SchedSleepTicks(u64) {}
// block.cpp binds an install grant to the writing task; one fake task here.
u64 CurrentTaskId()
{
    return 1;
}
} // namespace duetos::sched

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& lock)
{
#if defined(_MSC_VER) && !defined(__clang__)
    const u32 ticket =
        static_cast<u32>(_InterlockedExchangeAdd(reinterpret_cast<volatile long*>(&lock.next_ticket), 1));
    while (static_cast<u32>(_InterlockedCompareExchange(reinterpret_cast<volatile long*>(&lock.now_serving), 0, 0)) !=
           ticket)
    {
        std::this_thread::yield();
    }
#else
    const u32 ticket = __atomic_fetch_add(&lock.next_ticket, 1u, __ATOMIC_RELAXED);
    while (__atomic_load_n(&lock.now_serving, __ATOMIC_ACQUIRE) != ticket)
    {
        std::this_thread::yield();
    }
#endif
    return IrqFlags{0};
}

void SpinLockRelease(SpinLock& lock, IrqFlags)
{
#if defined(_MSC_VER) && !defined(__clang__)
    (void)_InterlockedExchangeAdd(reinterpret_cast<volatile long*>(&lock.now_serving), 1);
#else
    __atomic_fetch_add(&lock.now_serving, 1u, __ATOMIC_RELEASE);
#endif
}
} // namespace duetos::sync

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::diag::fma
{
void EreportPost(EreportClass, EreportSeverity, u64, u64, u64, const char*) {}
} // namespace duetos::diag::fma

namespace duetos::core
{
void CleanroomTraceRecord(const char*, const char*, u64, u64, u64) {}
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64 val)
{
    std::fprintf(stderr, "PanicWithValue(%s): %s val=0x%llx\n", sub ? sub : "", msg ? msg : "",
                 static_cast<unsigned long long>(val));
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope() {}
} // namespace duetos::core

namespace
{

void TestStorageHardening()
{
    using namespace duetos;
    using namespace duetos::drivers::storage;

    // S1: BlockRangesOverlap must never wrap u64 near UINT64_MAX.
    EXPECT_FALSE(BlockRangesOverlap(~0ULL - 2ULL, 8ULL, 0ULL, 4ULL));
    EXPECT_FALSE(BlockRangesOverlap(0ULL, 4ULL, ~0ULL - 2ULL, 8ULL));
    EXPECT_TRUE(BlockRangesOverlap(~0ULL - 2ULL, 8ULL, ~0ULL, 1ULL));
    EXPECT_TRUE(BlockRangesOverlap(~0ULL, 1ULL, ~0ULL, 1ULL));
    EXPECT_TRUE(BlockRangesOverlap(10ULL, 5ULL, 14ULL, 1ULL));
    EXPECT_FALSE(BlockRangesOverlap(10ULL, 5ULL, 15ULL, 1ULL));
    EXPECT_FALSE(BlockRangesOverlap(0ULL, 0ULL, 0ULL, 10ULL));

    // S2: BlockCheckedTotalBytes must reject u64 multiplication wraparound.
    u64 total = 0;
    EXPECT_FALSE(BlockCheckedTotalBytes(0u, 16ULL, &total));
    EXPECT_FALSE(BlockCheckedTotalBytes(512u, 0ULL, &total));
    EXPECT_FALSE(BlockCheckedTotalBytes(512u, (1ULL << 60), &total));
    EXPECT_TRUE(BlockCheckedTotalBytes(512u, 16ULL, &total));
    EXPECT_EQ(total, 8192ULL);

    // Live block.cpp RamBlockDeviceCreate + write-guard tests.
    BlockLayerInit();
    g_kmalloc_calls.store(0);
    // sector_size=512, sector_count=2^55 + 1 wraps without overflow guard to 512!
    const u32 bad_ram = RamBlockDeviceCreate("badram", 512u, (1ULL << 55) + 1ULL);
    EXPECT_EQ(bad_ram, kBlockHandleInvalid);
    EXPECT_EQ(g_kmalloc_calls.load(), 0ULL);

    const u32 ram = RamBlockDeviceCreate("ram0", 512u, 16ULL);
    EXPECT_NE(ram, kBlockHandleInvalid);

    // Guard [0, 2), enable Deny, verify wraparound/edge LBA write & discard
    // cannot slip past via integer overflow, and guarded LBA write fails.
    BlockWriteGuardAddRule(ram, ~0ULL - 1ULL, 4u, "top-wrap");
    BlockWriteGuardAddRule(ram, 0ULL, 2u, "mbr-gpt");
    BlockWriteGuardSetMode(WriteGuardMode::Deny);

    std::array<u8, 512> sector{};
    sector.fill(0xA5);
    EXPECT_EQ(BlockDeviceWrite(ram, 0ULL, 1u, sector.data()), -1);
    EXPECT_EQ(BlockDeviceDiscard(ram, 1ULL, 1u), -1);
    EXPECT_EQ(BlockDeviceWrite(ram, 2ULL, 1u, sector.data()), 0);
    EXPECT_EQ(BlockDeviceDiscard(ram, 2ULL, 1u), 0);

    // Wave 23 BLOCKING #2: BootNoDiskWrite() must fail-closed on non-RAM
    // persistent block devices & their partitions while allowing RAM disks
    // and partition views over RAM disks.
    {
        BlockWriteGuardSetMode(WriteGuardMode::Off);
        struct PersistOpsState
        {
            std::atomic<int> writes{0};
            std::atomic<int> flushes{0};
            std::atomic<int> discards{0};
        } state;
        static const BlockOps persist_ops = {
            [](void*, u64, u32, void*) -> i32 { return 0; },
            [](void* c, u64, u32, const void*) -> i32
            {
                static_cast<PersistOpsState*>(c)->writes.fetch_add(1);
                return 0;
            },
            [](void* c) -> i32
            {
                static_cast<PersistOpsState*>(c)->flushes.fetch_add(1);
                return 0;
            },
            [](void* c, u64, u32) -> i32
            {
                static_cast<PersistOpsState*>(c)->discards.fetch_add(1);
                return 0;
            },
        };
        BlockDesc persist_desc{};
        persist_desc.name = "nvme_mock";
        persist_desc.ops = &persist_ops;
        persist_desc.cookie = &state;
        persist_desc.sector_size = 512u;
        persist_desc.sector_count = 16ULL;

        BlockDesc ram_composite_desc{};
        ram_composite_desc.name = "ram_raid_mock";
        ram_composite_desc.ops = &persist_ops;
        ram_composite_desc.cookie = &state;
        ram_composite_desc.sector_size = 512u;
        ram_composite_desc.sector_count = 16ULL;
        ram_composite_desc.is_ram_backed = true;

        const u32 persist_h = BlockDeviceRegister(persist_desc);
        const u32 persist_part = PartitionBlockDeviceCreate("nvme_mock_p1", persist_h, 1ULL, 15ULL);
        const u32 ram_part = PartitionBlockDeviceCreate("ram0_p1", ram, 2ULL, 15ULL);
        const u32 ram_composite_h = BlockDeviceRegister(ram_composite_desc);
        EXPECT_NE(persist_h, kBlockHandleInvalid);
        EXPECT_NE(persist_part, kBlockHandleInvalid);
        EXPECT_NE(ram_part, kBlockHandleInvalid);
        EXPECT_NE(ram_composite_h, kBlockHandleInvalid);

        EXPECT_FALSE(BlockDeviceIsRamBacked(persist_h));
        EXPECT_FALSE(BlockDeviceIsRamBacked(persist_part));
        EXPECT_TRUE(BlockDeviceIsRamBacked(ram));
        EXPECT_TRUE(BlockDeviceIsRamBacked(ram_part));
        EXPECT_TRUE(BlockDeviceIsRamBacked(ram_composite_h));

        core::BootSafetyPolicyInit("");
        EXPECT_TRUE(BlockDeviceIsWritable(persist_h));
        EXPECT_TRUE(BlockDeviceIsWritable(persist_part));
        EXPECT_TRUE(BlockDeviceSupportsDiscard(persist_h));

        core::BootSafetyPolicyInit("no-disk-write=1");
        EXPECT_FALSE(BlockDeviceIsWritable(persist_h));
        EXPECT_FALSE(BlockDeviceIsWritable(persist_part));
        EXPECT_FALSE(BlockDeviceSupportsDiscard(persist_h));
        EXPECT_EQ(BlockDeviceWrite(persist_h, 0ULL, 1u, sector.data()), -1);
        EXPECT_EQ(BlockDeviceWrite(persist_part, 0ULL, 1u, sector.data()), -1);
        EXPECT_EQ(BlockDeviceDiscard(persist_h, 0ULL, 1u), -1);
        EXPECT_EQ(BlockDeviceDiscard(persist_part, 0ULL, 1u), -1);
        EXPECT_EQ(BlockDeviceFlush(persist_h), 0);
        EXPECT_EQ(state.writes.load(), 0);
        EXPECT_EQ(state.flushes.load(), 0);
        EXPECT_EQ(state.discards.load(), 0);

        EXPECT_TRUE(BlockDeviceIsWritable(ram));
        EXPECT_TRUE(BlockDeviceIsWritable(ram_part));
        EXPECT_TRUE(BlockDeviceIsWritable(ram_composite_h));
        EXPECT_EQ(BlockDeviceWrite(ram_part, 0ULL, 1u, sector.data()), 0);
        EXPECT_EQ(BlockDeviceDiscard(ram_part, 0ULL, 1u), 0);
        EXPECT_EQ(BlockDeviceWrite(ram_composite_h, 0ULL, 1u, sector.data()), 0);
        EXPECT_EQ(state.writes.load(), 1);

        core::BootSafetyPolicyInit("");
        EXPECT_TRUE(BlockDeviceIsWritable(persist_h));
        EXPECT_TRUE(BlockDeviceUnregister(persist_h));
        EXPECT_FALSE(BlockDeviceIsAlive(persist_part));
        EXPECT_TRUE(BlockDeviceUnregister(ram_part));
        EXPECT_TRUE(BlockDeviceUnregister(ram_composite_h));
        EXPECT_TRUE(BlockDeviceUnregister(ram));
    }

    // S7: Signed modular HPET deadline comparison across 64-bit counter wrap.
    const u64 start_near_max = ~0ULL - 5ULL;
    const u64 deadline = start_near_max + 20ULL; // wraps cleanly to 14
    EXPECT_FALSE(HpetDeadlineReached(start_near_max, deadline));
    EXPECT_FALSE(HpetDeadlineReached(13ULL, deadline));
    EXPECT_TRUE(HpetDeadlineReached(14ULL, deadline));
    EXPECT_TRUE(HpetDeadlineReached(100ULL, deadline));
}

void TestAcpiAndAmlHardening()
{
    using namespace duetos;
    using namespace duetos::acpi;

    // A4: AcpiDirectMapFits must reject u64 wraparound near UINT64_MAX.
    EXPECT_FALSE(AcpiDirectMapFits(0xFFFFFFFFFFFFFFF0ULL, 32ULL, 1ULL << 30));
    EXPECT_FALSE(AcpiDirectMapFits(0ULL, 0ULL, 1ULL << 30));
    EXPECT_FALSE(AcpiDirectMapFits(1ULL << 30, 1ULL, 1ULL << 30));
    EXPECT_TRUE(AcpiDirectMapFits((1ULL << 30) - 64ULL, 64ULL, 1ULL << 30));

    EXPECT_FALSE(AcpiTableLengthValid(0u));
    EXPECT_FALSE(AcpiTableLengthValid(35u));
    EXPECT_TRUE(AcpiTableLengthValid(36u));
    EXPECT_TRUE(AcpiTableLengthValid(kMaxAcpiTableBytes));
    EXPECT_FALSE(AcpiTableLengthValid(kMaxAcpiTableBytes + 1u));

    // A5: EcAddressInRange must reject u64 address + width_bits overflows.
    EXPECT_FALSE(EcAddressInRange(0xFFFFFFFFFFFFFFFCULL, 32u));
    EXPECT_FALSE(EcAddressInRange(0ULL, 0u));
    EXPECT_FALSE(EcAddressInRange(0ULL, 0xFFFFFFFFu));
    EXPECT_FALSE(EcAddressInRange(0xFEULL, 32u));
    EXPECT_TRUE(EcAddressInRange(0xFCULL, 32u));
    EXPECT_TRUE(EcAddressInRange(0xFFULL, 8u));

    // A1: Malformed PkgLength where len < consumed must fail immediately
    // instead of rewinding pos backwards into an infinite loop.
    // Case 1: If (One) with 2-byte PkgLength {0x40, 0x00} -> follow=1, len=0 (< 2).
    {
        const u8 aml_if_rewind[] = {0xA0, 0x40, 0x00, 0x01};
        AmlValue out{};
        EXPECT_FALSE(AmlEvaluateRaw(aml_if_rewind, sizeof(aml_if_rewind), nullptr, 0, &out).has_value());
    }
    // Case 2: If (One) with 1-byte zero PkgLength {0x00} -> follow=0, len=0 (< 1).
    {
        const u8 aml_if_zero[] = {0xA0, 0x00, 0x01};
        AmlValue out{};
        EXPECT_FALSE(AmlEvaluateRaw(aml_if_zero, sizeof(aml_if_zero), nullptr, 0, &out).has_value());
    }
    // Case 3: Buffer with 2-byte PkgLength {0x41, 0x00} -> len=1 (< consumed=2).
    {
        const u8 aml_buf_rewind[] = {0x11, 0x41, 0x00, 0x0A, 0x01};
        AmlValue out{};
        EXPECT_FALSE(AmlEvaluateRaw(aml_buf_rewind, sizeof(aml_buf_rewind), nullptr, 0, &out).has_value());
    }
    // Case 4: Package with 2-byte PkgLength {0x40, 0x00} -> len=0 (< consumed=2).
    {
        const u8 aml_pkg_rewind[] = {0x12, 0x40, 0x00, 0x01};
        AmlValue out{};
        EXPECT_FALSE(AmlEvaluateRaw(aml_pkg_rewind, sizeof(aml_pkg_rewind), nullptr, 0, &out).has_value());
    }
    // Case 5: While (One) with 2-byte PkgLength {0x40, 0x00} -> len=0 (< consumed=2).
    {
        const u8 aml_while_rewind[] = {0xA2, 0x40, 0x00, 0x01};
        AmlValue out{};
        EXPECT_FALSE(AmlEvaluateRaw(aml_while_rewind, sizeof(aml_while_rewind), nullptr, 0, &out).has_value());
    }

    // A2: Deeply nested If(One){...} blocks must hit kMaxTermDepth cleanly
    // instead of blowing the kernel stack.
    {
        constexpr u32 kDeep = 48u;
        std::vector<u8> aml;
        aml.reserve(kDeep * 3u + 3u);
        for (u32 lvl = 0; lvl < kDeep; ++lvl)
        {
            const u32 rem = (kDeep - lvl - 1u) * 3u + 3u;
            // For total block <= 63 bytes we could use 1-byte PkgLength,
            // so build from outside in with 2-byte PkgLength (12 bits).
            const u32 plen = rem + 3u;
            const u8 lead = static_cast<u8>(0x40u | (plen & 0x0Fu));
            const u8 ext = static_cast<u8>((plen >> 4) & 0xFFu);
            aml.push_back(0xA0);
            aml.push_back(lead);
            aml.push_back(ext);
            aml.push_back(0x01); // One predicate
        }
        aml.push_back(0xA4); // Return(ByteConst 42)
        aml.push_back(0x0A);
        aml.push_back(42u);

        AmlValue out{};
        EXPECT_FALSE(AmlEvaluateRaw(aml.data(), static_cast<u32>(aml.size()), nullptr, 0, &out).has_value());
    }
    // Moderate nesting (8 levels) must still succeed and return 42.
    {
        constexpr u32 kOkDepth = 8u;
        std::vector<u8> aml;
        for (u32 lvl = 0; lvl < kOkDepth; ++lvl)
        {
            const u32 inner_bytes = (kOkDepth - lvl - 1u) * 3u + 3u;
            const u32 plen = inner_bytes + 2u;
            aml.push_back(0xA0);
            aml.push_back(static_cast<u8>(plen & 0x3Fu));
            aml.push_back(0x01);
        }
        aml.push_back(0xA4);
        aml.push_back(0x0A);
        aml.push_back(42u);

        AmlValue out{};
        EXPECT_TRUE(AmlEvaluateRaw(aml.data(), static_cast<u32>(aml.size()), nullptr, 0, &out).has_value());
        EXPECT_EQ(out.type, AmlType::Integer);
        EXPECT_EQ(out.integer, 42ULL);
    }

    // A3: Store(..., ArgN) when argc == 0 (nullptr args) or idx >= argc must
    // neither null-deref nor scribble past caller args, and Store to a live
    // Arg0 must not mutate caller's const input array.
    {
        // Store(ByteConst 0x55, Arg0); Return(Arg0)
        const u8 store_arg0[] = {0x70, 0x0A, 0x55, 0x68, 0xA4, 0x68};
        AmlValue out{};
        EXPECT_TRUE(AmlEvaluateRaw(store_arg0, sizeof(store_arg0), nullptr, 0, &out).has_value());
        EXPECT_EQ(out.type, AmlType::Uninit);

        // Pass argc=3 with args=nullptr -> must still treat argc as 0 safely.
        out = AmlValue{};
        EXPECT_TRUE(AmlEvaluateRaw(store_arg0, sizeof(store_arg0), nullptr, 3, &out).has_value());
        EXPECT_EQ(out.type, AmlType::Uninit);

        // Pass 1 const AmlValue and verify Store(0x55, Arg0) updates local copy
        // while leaving caller's input unmodified, and Store(0x99, Arg6) ignores OOB.
        const u8 store_arg0_and_arg6[] = {0x70, 0x0A, 0x99, 0x6E, 0x70, 0x0A, 0x55, 0x68, 0xA4, 0x68};
        const AmlValue caller_arg0 = AmlValue::Int(7ULL);
        out = AmlValue{};
        EXPECT_TRUE(
            AmlEvaluateRaw(store_arg0_and_arg6, sizeof(store_arg0_and_arg6), &caller_arg0, 1, &out).has_value());
        EXPECT_EQ(out.integer, 0x55ULL);
        EXPECT_EQ(caller_arg0.integer, 7ULL);
    }
}

void TestUsbXhciHardening()
{
    using namespace duetos;
    using namespace duetos::drivers::usb::xhci;
    using namespace duetos::drivers::usb::xhci::internal;

    std::array<Trb, 16> fake_evt{};
    std::array<Trb, 16> fake_cmd{};
    std::array<Trb, 16> fake_bulk_in{};
    std::array<Trb, 16> fake_intr_in{};
    std::array<u32, 32> fake_db{};
    std::array<u32, 16> fake_op{};

    // Initialize link TRBs at last slots.
    fake_bulk_in[15].control = (kTrbTypeLink << 10) | (1u << 1) | 1u;
    fake_intr_in[15].control = (kTrbTypeLink << 10) | (1u << 1) | 1u;

    g_controllers[0] = {};
    g_controllers[0].init_ok = true;
    g_controller_count = 1;

    Runtime& rt = g_poll_rt[0];
    rt = {};
    rt.op = reinterpret_cast<volatile u8*>(fake_op.data());
    rt.evt_ring = fake_evt.data();
    rt.evt_slots = 16;
    rt.evt_cycle = 1;
    rt.cmd_ring = fake_cmd.data();
    rt.cmd_slots = 16;
    rt.cmd_cycle = 1;
    rt.db_base = fake_db.data();
    rt.max_slots = 8;
    rt.info = &g_controllers[0];

    DeviceState& dev = g_devices[0];
    dev = {};
    dev.in_use = true;
    dev.slot_id = 1;
    dev.port_num = 1;
    dev.ctrlr_idx = 0;
    dev.bulk_in_ready = true;
    dev.bulk_in_ep_addr = 0x81;
    dev.bulk_in_dci = 3;
    dev.bulk_in_ring_phys = 0x10000ULL;
    dev.bulk_in_ring = fake_bulk_in.data();
    dev.bulk_in_ring_slots = 16;
    dev.bulk_in_ring_cycle = 1;
    dev.evt_in_ready = true;
    dev.evt_in_ep_addr = 0x82;
    dev.evt_in_dci = 5;
    dev.evt_in_ring_phys = 0x20000ULL;
    dev.evt_in_ring = fake_intr_in.data();
    dev.evt_in_ring_slots = 16;
    dev.evt_in_ring_cycle = 1;
    g_device_count = 1;

    // U3: EnqueueRingTrb must reject invalid rings / indices.
    u32 idx = 0, cycle = 1;
    EXPECT_EQ(EnqueueRingTrb(nullptr, 0x1000, 16, idx, cycle, kTrbTypeNormal, 0, 0, 8, 0), 0ULL);
    EXPECT_EQ(EnqueueRingTrb(fake_cmd.data(), 0ULL, 16, idx, cycle, kTrbTypeNormal, 0, 0, 8, 0), 0ULL);
    EXPECT_EQ(EnqueueRingTrb(fake_cmd.data(), 0x1000, 1, idx, cycle, kTrbTypeNormal, 0, 0, 8, 0), 0ULL);
    idx = 16;
    EXPECT_EQ(EnqueueRingTrb(fake_cmd.data(), 0x1000, 16, idx, cycle, kTrbTypeNormal, 0, 0, 8, 0), 0ULL);

    // U3: Endpoint configure rejects ep_num == 0 (clobbers EP0) & max_packet == 0.
    EXPECT_FALSE(XhciConfigureBulkEndpoint(1, 0x00, 512));
    EXPECT_FALSE(XhciConfigureBulkEndpoint(1, 0x80, 512));
    EXPECT_FALSE(XhciConfigureBulkEndpoint(1, 0x83, 0));
    EXPECT_FALSE(XhciConfigureBulkEndpoint(1, 0x83, 512)); // mismatched ep when already ready
    EXPECT_FALSE(XhciConfigureInterruptInEndpoint(1, 0x80, 64, 4));
    EXPECT_FALSE(XhciConfigureInterruptInEndpoint(1, 0x84, 0, 4));

    // U3: Normal TRB length validation rejects 0, > 17-bit kMaxNormalTrbLen, and null buf_phys.
    EXPECT_EQ(XhciBulkSubmit(1, 0x81, 0x3000, 0), 0ULL);
    EXPECT_EQ(XhciBulkSubmit(1, 0x81, 0x3000, kMaxNormalTrbLen + 1u), 0ULL);
    EXPECT_EQ(XhciBulkSubmit(1, 0x81, 0ULL, 64), 0ULL);
    EXPECT_EQ(XhciInterruptInSubmit(1, 0x82, 0x3000, 0), 0ULL);
    EXPECT_EQ(XhciInterruptInSubmit(1, 0x82, 0x3000, kMaxNormalTrbLen + 1u), 0ULL);
    EXPECT_EQ(XhciInterruptInSubmit(1, 0x82, 0ULL, 64), 0ULL);

    // Valid kMaxNormalTrbLen succeeds cleanly without overflowing status bits.
    const u64 max_trb = XhciBulkSubmit(1, 0x81, 0x4000, kMaxNormalTrbLen);
    EXPECT_EQ(max_trb, 0x10000ULL);
    EXPECT_EQ(fake_bulk_in[0].status, kMaxNormalTrbLen);

    // U2: WaitEvent must pick up Transfer Events stashed into side cache by HidPollEntry.
    TrbEventCacheStash(0xDEAD0000ULL, kCompletionCodeSuccess, 0u, 8u);
    Trb cached_evt{};
    EXPECT_TRUE(WaitEvent(rt, 0xDEAD0000ULL, kTrbTypeTransferEvent, &cached_evt, 10));
    EXPECT_EQ((cached_evt.status >> 24) & 0xFFu, kCompletionCodeSuccess);

    // U1 + U2: Multi-threaded contention on TrbEventCacheStash/Take and
    // XhciBulkSubmit across ring Link-TRB wraps must not race or drop unique TRBs.
    constexpr int kThreads = 4;
    constexpr int kIters = 200;
    std::vector<std::thread> workers;
    std::atomic<int> stash_hits{0};
    for (int t = 0; t < kThreads; ++t)
    {
        workers.emplace_back(
            [&, t]()
            {
                for (int k = 0; k < kIters; ++k)
                {
                    const u64 tag = 0xABCD0000ULL + static_cast<u64>(t * 1000 + k);
                    TrbEventCacheStash(tag, kCompletionCodeSuccess, static_cast<u32>(k), 64u);
                    u32 cc = 0;
                    u32 res = 0;
                    u32 len = 0;
                    if (TrbEventCacheTake(tag, &cc, &res, &len))
                    {
                        stash_hits.fetch_add(1, std::memory_order_relaxed);
                    }
                    const u64 trb = XhciBulkSubmit(1, 0x81, 0x5000, 64u);
                    EXPECT_NE(trb, 0ULL);
                    const u64 itrb = XhciInterruptInSubmit(1, 0x82, 0x6000, 16u);
                    EXPECT_NE(itrb, 0ULL);
                }
            });
    }
    for (auto& w : workers)
    {
        w.join();
    }
    EXPECT_TRUE(stash_hits.load() > 0);
}

} // namespace

int main()
{
    TestStorageHardening();
    TestAcpiAndAmlHardening();
    TestUsbXhciHardening();
    return duetos_host_test::finish_main("storage_acpi_usb_hardening");
}
