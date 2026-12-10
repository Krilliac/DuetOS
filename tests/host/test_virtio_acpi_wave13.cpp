// Hosted unit tests for Wave 13 Slice 4 (Tracks 8 & 9):
//   1. virtio-console multiport control protocol + bounded port table
//   2. virtio-scsi & virtio-vsock wire builders, credit math, and validation
//   3. VirtIO PCI surprise-removal 0xFF/0xFFFF/0xFFFFFFFF MMIO/PCI guards
//   4. S3 suspend/resume ordering, refusal on busy state, and reverse rollback
//   5. ACPI ECDT layout + PNP0C09 _CRS IO-port resource parser
//   6. Selective GPE0/GPE1 enable mask calculation (unknown GPEs stay masked)
//   7. Computed AML OperationRegion lazy evaluation + bounds & cycle guards
//
// Linked TUs (with DUETOS_HOST_TEST=1):
//   - kernel/acpi/aml_eval.cpp
//   - kernel/power/suspend.cpp

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "acpi/acpi_fadt_resolve.h"
#include "acpi/acpi_rust/include/acpi_rust.h"
#include "acpi/acpi_sci.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "acpi/aml_rust/include/aml_rust.h"
#include "acpi/ec.h"
#if defined(_MSC_VER) && !defined(__clang__)
namespace duetos::arch
{
struct AcpiWakeContext
{
    u64 tss_rsp0;
    u32 resume_count;
};
AcpiWakeContext& AcpiWakeContextGet();
bool AcpiWakeArm();
extern "C" u32 AcpiSuspendEnter(AcpiWakeContext* ctx, void (*enter_sleep)());
u64 TssCurrentRsp0();
} // namespace duetos::arch
#else
#include "arch/x86_64/acpi_wakeup.h"
#endif
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/virtio/virtio_console_contract.h"
#include "drivers/virtio/virtio_pci.h"
#include "drivers/virtio/virtio_scsi.h"
#include "drivers/virtio/virtio_vsock.h"
#include "log/klog.h"
#include "mm/page.h"
#include "power/suspend.h"
#include "time/timekeeper.h"

#include <array>
#include <cstring>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::acpi;
using namespace duetos::drivers::virtio;
using namespace duetos::power;

// ---------------------------------------------------------------------------
// Compile-time layout & contract invariants
// ---------------------------------------------------------------------------

static_assert(sizeof(duetos::acpi::rust::DuetosAcpiEcdt) == 88u, "DuetosAcpiEcdt FFI layout");
static_assert(sizeof(AmlRegionInfo) == 96u, "AmlRegionInfo size");
static_assert(sizeof(AmlRegionInfo) == sizeof(duetos::acpi::rust::DuetosAmlRegion),
              "AmlRegionInfo / DuetosAmlRegion FFI parity");

static_assert(VirtioStatusGone(0xFFu));
static_assert(!VirtioStatusGone(0x0Fu));
static_assert(VirtioMmioGone16(0xFFFFu));
static_assert(!VirtioMmioGone16(0x1AF4u));
static_assert(VirtioMmioGone32(0xFFFFFFFFu));
static_assert(!VirtioMmioGone32(0x00000000u));
static_assert(VirtioPciIdGone(0x1041FFFFu));
static_assert(VirtioPciIdGone(0xFFFFFFFFu));
static_assert(!VirtioPciIdGone(0x10411AF4u));

void CopyStr(char* dst, usize cap, const char* src)
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    usize i = 0u;
    if (src != nullptr)
    {
        while (src[i] != '\0' && i + 1u < cap)
        {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

// ---------------------------------------------------------------------------
// Host stubs for kernel/acpi/aml_eval.cpp and kernel/power/suspend.cpp
// ---------------------------------------------------------------------------

constexpr u64 kLowRamBase = 0x00200000ULL;
constexpr u64 kLowRamSize = 4096ULL;
alignas(4096) std::array<u8, kLowRamSize> g_low_ram{};

struct MockAmlState
{
    std::vector<AmlNamespaceEntry> entries;
    std::vector<std::vector<u8>> name_blobs;
    std::vector<AmlRegionInfo> regions;
    std::vector<std::vector<u8>> region_exprs;
    std::vector<AmlFieldInfo> fields;

    void Reset()
    {
        entries.clear();
        name_blobs.clear();
        regions.clear();
        region_exprs.clear();
        fields.clear();
        g_low_ram.fill(0u);
    }

    void AddName(const char* path, const std::vector<u8>& data_ref)
    {
        AmlNamespaceEntry e{};
        CopyStr(e.path, sizeof(e.path), path);
        e.kind = AmlObjectKind::Name;
        e.aml_offset = static_cast<u32>(name_blobs.size());
        entries.push_back(e);
        name_blobs.push_back(data_ref);
    }

    void AddComputedRegion(const char* path, AmlRegionSpace space, const std::vector<u8>& expr)
    {
        AmlRegionInfo r{};
        CopyStr(r.path, sizeof(r.path), path);
        r.space = space;
        r.computed = 1u;
        r.expr_offset = static_cast<u32>(region_exprs.size());
        r.expr_limit = r.expr_offset + 1u;
        regions.push_back(r);
        region_exprs.push_back(expr);
    }

    void AddField(const char* path, const char* region, u32 bit_offset, u32 bit_width, u8 access_bytes)
    {
        AmlFieldInfo f{};
        CopyStr(f.path, sizeof(f.path), path);
        CopyStr(f.region, sizeof(f.region), region);
        f.bit_offset = bit_offset;
        f.bit_width = bit_width;
        f.access_bytes = access_bytes;
        fields.push_back(f);
    }
};

MockAmlState g_aml;

bool HostRegionExprProvider(void* ctx, const AmlRegionInfo* ri, const u8** expr_bytes, u32* expr_len)
{
    auto* st = static_cast<MockAmlState*>(ctx);
    if (st == nullptr || ri == nullptr || ri->computed == 0u || ri->expr_offset >= st->region_exprs.size())
    {
        return false;
    }
    const auto& blob = st->region_exprs[ri->expr_offset];
    if (blob.empty())
    {
        return false;
    }
    *expr_bytes = blob.data();
    *expr_len = static_cast<u32>(blob.size());
    return true;
}

struct MockSuspendPlatform
{
    bool has_s3 = true;
    u64 facs_addr = 0x000E0000ULL;
    u32 cpus_online = 1u;
    bool wake_arm_ok = true;
    u32 suspend_enter_result = 1u;
    arch::AcpiWakeContext wake_ctx{};
    u32 lapic_resumes = 0u;
    u32 ioapic_resumes = 0u;
    u32 hpet_resumes = 0u;
    u32 sleep_prep_calls = 0u;
    u32 sleep_write_calls = 0u;

    void Reset()
    {
        *this = MockSuspendPlatform{};
        PowerSuspendResetForHostTest();
    }
};

MockSuspendPlatform g_plat;

// Recording S3 driver participants (simulating NVMe, AHCI, Net).
std::vector<std::string> g_s3_trace;
bool g_nvme_busy = false;
bool g_ahci_busy = false;
bool g_net_busy = false;

SuspendVerdict MockNvmePrepare()
{
    g_s3_trace.push_back("nvme:prepare");
    return g_nvme_busy ? SuspendVerdict::Refuse : SuspendVerdict::Ready;
}
void MockNvmeResume()
{
    g_s3_trace.push_back("nvme:resume");
}

SuspendVerdict MockAhciPrepare()
{
    g_s3_trace.push_back("ahci:prepare");
    return g_ahci_busy ? SuspendVerdict::Refuse : SuspendVerdict::Ready;
}
void MockAhciResume()
{
    g_s3_trace.push_back("ahci:resume");
}

SuspendVerdict MockNetPrepare()
{
    g_s3_trace.push_back("net:prepare");
    return g_net_busy ? SuspendVerdict::Refuse : SuspendVerdict::Ready;
}
void MockNetResume()
{
    g_s3_trace.push_back("net:resume");
}

} // namespace

// ---------------------------------------------------------------------------
// Kernel symbol stubs required by linked TUs (aml_eval.cpp, suspend.cpp)
// ---------------------------------------------------------------------------

namespace duetos::mm
{
void* PhysToVirt(PhysAddr phys)
{
    if (phys >= kLowRamBase && phys < kLowRamBase + kLowRamSize)
    {
        return g_low_ram.data() + (phys - kLowRamBase);
    }
    return nullptr;
}
} // namespace duetos::mm

namespace duetos::arch
{
void SerialInit() {}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
void LapicResume()
{
    ++g_plat.lapic_resumes;
}
void IoApicResume()
{
    ++g_plat.ioapic_resumes;
}
void HpetResume()
{
    ++g_plat.hpet_resumes;
}
u64 TssCurrentRsp0()
{
    return 0xFFFF800000100000ULL;
}
u64 SmpCpusOnline()
{
    return g_plat.cpus_online;
}
AcpiWakeContext& AcpiWakeContextGet()
{
    return g_plat.wake_ctx;
}
bool AcpiWakeArm()
{
    return g_plat.wake_arm_ok;
}
extern "C" u32 AcpiSuspendEnter(AcpiWakeContext* ctx, void (*enter_sleep)())
{
    if (enter_sleep != nullptr)
    {
        enter_sleep();
    }
    if (g_plat.suspend_enter_result != 0u && ctx != nullptr)
    {
        ++ctx->resume_count;
    }
    return g_plat.suspend_enter_result;
}
} // namespace duetos::arch

namespace duetos::drivers::input
{
void Ps2KeyboardResume() {}
void Ps2MouseResume() {}
} // namespace duetos::drivers::input

namespace duetos::time
{
u64 MonotonicNs()
{
    return 0u;
}
} // namespace duetos::time

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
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
TraceScope::~TraceScope()
{
    (void)m_subsystem;
    (void)m_name;
    (void)m_enter_us;
    (void)m_slot;
}
} // namespace duetos::core

namespace duetos::acpi
{
const void* AcpiMapTable(u64, u64)
{
    return nullptr;
}
u64 FacsAddress()
{
    return g_plat.facs_addr;
}
bool AcpiSleepTypeFor(u8 state, u8* slp_typa, u8* slp_typb)
{
    if (state != 3u || !g_plat.has_s3)
    {
        return false;
    }
    if (slp_typa != nullptr)
    {
        *slp_typa = 5u;
    }
    if (slp_typb != nullptr)
    {
        *slp_typb = 5u;
    }
    return true;
}
u32 AcpiRunSleepPrep(u8)
{
    ++g_plat.sleep_prep_calls;
    return 0u;
}
void AcpiSleepWriteControl(u8, u8)
{
    ++g_plat.sleep_write_calls;
}
const AmlNamespaceEntry* AmlNamespaceFind(const char* path)
{
    for (const auto& e : g_aml.entries)
    {
        if (std::strcmp(e.path, path) == 0)
        {
            return &e;
        }
    }
    return nullptr;
}
u32 AmlNamespaceCountByKind(AmlObjectKind kind)
{
    u32 n = 0u;
    for (const auto& e : g_aml.entries)
    {
        if (e.kind == kind)
        {
            ++n;
        }
    }
    return n;
}
const AmlRegionInfo* AmlRegionFind(const char* path)
{
    for (const auto& r : g_aml.regions)
    {
        if (std::strcmp(r.path, path) == 0)
        {
            return &r;
        }
    }
    return nullptr;
}
const AmlFieldInfo* AmlFieldFind(const char* path)
{
    for (const auto& f : g_aml.fields)
    {
        if (std::strcmp(f.path, path) == 0)
        {
            return &f;
        }
    }
    return nullptr;
}
bool AmlMethodBody(const AmlNamespaceEntry*, const u8**, u32*, u8*)
{
    return false;
}
bool AmlNameValue(const AmlNamespaceEntry* entry, const u8** data, u32* data_len)
{
    if (entry == nullptr || entry->kind != AmlObjectKind::Name || entry->aml_offset >= g_aml.name_blobs.size())
    {
        return false;
    }
    const auto& blob = g_aml.name_blobs[entry->aml_offset];
    if (blob.empty())
    {
        return false;
    }
    *data = blob.data();
    *data_len = static_cast<u32>(blob.size());
    return true;
}
} // namespace duetos::acpi

// ---------------------------------------------------------------------------
// 1. virtio-console multiport control packets & port table
// ---------------------------------------------------------------------------

void TestVirtioConsoleMultiport()
{
    namespace vc = duetos::drivers::virtio::virtio_console_contract;
    vc::PortTable tbl{};
    vc::InitPortTable(&tbl, true, 4u);

    // Queue index mapping (§5.3.2): port 0 uses 0/1, controlq uses 2/3, port N>=1 uses 2*(N+1) / 2*(N+1)+1.
    EXPECT_EQ(vc::PortRxQueueIndex(0u), 0u);
    EXPECT_EQ(vc::PortTxQueueIndex(0u), 1u);
    EXPECT_EQ(vc::PortRxQueueIndex(1u), 4u);
    EXPECT_EQ(vc::PortTxQueueIndex(1u), 5u);
    EXPECT_EQ(vc::PortRxQueueIndex(2u), 6u);
    EXPECT_EQ(vc::PortTxQueueIndex(2u), 7u);

    // DEVICE_READY packet construction.
    const vc::ControlMessage ready = vc::MakeDeviceReady(true);
    EXPECT_EQ(ready.id, 0u);
    EXPECT_EQ(ready.event, vc::kCtrlDeviceReady);
    EXPECT_EQ(ready.value, 1u);

    constexpr u16 kNumQueues = 10u; // supports ports 0..3

    // PORT_ADD -> replies with PORT_READY + PORT_OPEN + setup_port_queues.
    const vc::ControlMessage add0{0u, vc::kCtrlPortAdd, 0u};
    vc::ControlReply reply = vc::HandleHostControl(&tbl, add0, nullptr, 0u, kNumQueues);
    EXPECT_TRUE(reply.setup_port_queues);
    EXPECT_TRUE(reply.send_port_ready);
    EXPECT_EQ(reply.port_ready_value, 1u);
    EXPECT_TRUE(reply.send_port_open);
    EXPECT_EQ(tbl.active_count, 1u);
    EXPECT_TRUE(vc::CanRoutePortIo(tbl, 0u));

    // PORT_ADD + CONSOLE_PORT + PORT_OPEN + PORT_NAME on port 1.
    const vc::ControlMessage add1{1u, vc::kCtrlPortAdd, 0u};
    reply = vc::HandleHostControl(&tbl, add1, nullptr, 0u, kNumQueues);
    EXPECT_TRUE(reply.setup_port_queues);
    EXPECT_TRUE(reply.send_port_ready);
    EXPECT_EQ(reply.port_ready_value, 1u);
    EXPECT_TRUE(vc::CanRoutePortIo(tbl, 1u));

    const vc::ControlMessage cons1{1u, vc::kCtrlConsolePort, 1u};
    reply = vc::HandleHostControl(&tbl, cons1, nullptr, 0u, kNumQueues);
    EXPECT_TRUE(tbl.ports[1].is_console);

    const vc::ControlMessage open1{1u, vc::kCtrlPortOpen, 1u};
    reply = vc::HandleHostControl(&tbl, open1, nullptr, 0u, kNumQueues);
    EXPECT_TRUE(tbl.ports[1].host_open);

    const char kPortName[] = "org.duetos.agent.0";
    const vc::ControlMessage name1{1u, vc::kCtrlPortName, 0u};
    reply = vc::HandleHostControl(&tbl, name1, reinterpret_cast<const u8*>(kPortName),
                                  static_cast<u32>(sizeof(kPortName) - 1u), kNumQueues);
    EXPECT_EQ(std::strcmp(tbl.ports[1].name, kPortName), 0);

    // Out-of-bounds port id is rejected with PORT_READY(0) and not marked present.
    const vc::ControlMessage add_oob{4u, vc::kCtrlPortAdd, 0u};
    reply = vc::HandleHostControl(&tbl, add_oob, nullptr, 0u, kNumQueues);
    EXPECT_TRUE(reply.send_port_ready);
    EXPECT_EQ(reply.port_ready_value, 0u);
    EXPECT_FALSE(reply.setup_port_queues);
    EXPECT_EQ(tbl.active_count, 2u);

    // PORT_REMOVE clears port cleanly.
    const vc::ControlMessage rem1{1u, vc::kCtrlPortRemove, 0u};
    reply = vc::HandleHostControl(&tbl, rem1, nullptr, 0u, kNumQueues);
    EXPECT_TRUE(reply.teardown_port_queues);
    EXPECT_FALSE(tbl.ports[1].present);
    EXPECT_FALSE(vc::CanRoutePortIo(tbl, 1u));
    EXPECT_EQ(tbl.active_count, 1u);

    // Oversized device-reported `used_len` (Blocking #3 regression):
    // must clamp to the 128-byte control-RX slot stride so non-ASCII bytes
    // in `kCtrlPortName` can never walk past the slot or 4 KiB page.
    constexpr u32 kCtrlSlotStride = 128u;
    EXPECT_EQ(vc::ClampCtrlRxPayloadLen(0u, kCtrlSlotStride), 0u);
    EXPECT_EQ(vc::ClampCtrlRxPayloadLen(sizeof(vc::ControlMessage), kCtrlSlotStride), 0u);
    EXPECT_EQ(vc::ClampCtrlRxPayloadLen(24u, kCtrlSlotStride), 16u);
    EXPECT_EQ(vc::ClampCtrlRxPayloadLen(0x10000u, kCtrlSlotStride),
              kCtrlSlotStride - static_cast<u32>(sizeof(vc::ControlMessage)));

    std::array<u8, kCtrlSlotStride> hostile_slot{};
    hostile_slot.fill(0x80u); // non-ASCII, non-NUL bytes that never advance `w`
    const u32 clamped_payload_len = vc::ClampCtrlRxPayloadLen(0xFFFFu, kCtrlSlotStride);
    const vc::ControlMessage name0{0u, vc::kCtrlPortName, 0u};
    reply = vc::HandleHostControl(&tbl, name0, hostile_slot.data() + sizeof(vc::ControlMessage), clamped_payload_len,
                                  kNumQueues);
    EXPECT_EQ(tbl.ports[0].name[0], '\0');

    // Backward-compatible single-port mode exposes port 0 ready immediately.
    vc::PortTable single{};
    vc::InitPortTable(&single, false, 1u);
    EXPECT_TRUE(vc::CanRoutePortIo(single, 0u));
    EXPECT_FALSE(vc::CanRoutePortIo(single, 1u));
}

// ---------------------------------------------------------------------------
// 2. virtio-scsi & virtio-vsock ring builders & validation
// ---------------------------------------------------------------------------

void TestVirtioScsiAndVsockContracts()
{
    // --- virtio-scsi ---
    namespace scsi = duetos::drivers::virtio::virtio_scsi_contract;
    u8 lun[8] = {};
    EXPECT_TRUE(scsi::EncodeLun(3u, 0x0102u, lun));
    EXPECT_EQ(lun[0], 1u);
    EXPECT_EQ(lun[1], 3u);
    EXPECT_EQ(lun[2], static_cast<u8>(0x40u | 0x01u));
    EXPECT_EQ(lun[3], 0x02u);
    EXPECT_FALSE(scsi::EncodeLun(256u, 0u, lun));

    scsi::Config cfg{};
    cfg.num_queues = 1u;
    cfg.seg_max = 16u;
    cfg.max_sectors = 64u;
    cfg.cmd_per_lun = 8u;
    cfg.sense_size = 96u;
    cfg.cdb_size = 32u;
    cfg.max_target = 16u;
    cfg.max_lun = 16u;
    EXPECT_TRUE(scsi::ConfigValid(cfg));
    cfg.cdb_size = 0u;
    EXPECT_FALSE(scsi::ConfigValid(cfg));
    cfg.cdb_size = 32u;
    cfg.num_queues = kVirtioMmioGone32;
    EXPECT_FALSE(scsi::ConfigValid(cfg));

    scsi::CmdReq req{};
    EXPECT_TRUE(scsi::EncodeLun(2u, 0u, req.lun));
    req.tag = 0xCAFEu;
    req.cdb_len = 6u;
    req.cdb[0] = 0x12u; // INQUIRY
    req.cdb[4] = 36u;
    u8 wire[scsi::kCmdReqWireBytes] = {};
    EXPECT_TRUE(scsi::EncodeCmdReqWire(req, wire));
    EXPECT_EQ(wire[0], 1u);
    EXPECT_EQ(wire[1], 2u);
    EXPECT_EQ(wire[19], 0x12u);

    // Reject oversized CDB (>32 bytes).
    req.cdb_len = scsi::kDefaultCdbSize + 1u;
    EXPECT_FALSE(scsi::EncodeCmdReqWire(req, wire));

    // Descriptor chain builder: data-in (3 descriptors: req RO, resp WO, data WO).
    std::array<VirtqDesc, 8> descs{};
    auto chain = scsi::BuildRequestChain(descs.data(), 8u, 0u, 0x10000ULL, 0x11000ULL, 0x12000ULL, 512u,
                                         scsi::DataDirection::Read);
    EXPECT_TRUE(chain.ok);
    EXPECT_EQ(chain.desc_count, 3u);
    EXPECT_EQ(descs[0].flags, kVirtqDescNext);
    EXPECT_EQ(descs[1].flags, static_cast<u16>(kVirtqDescWrite | kVirtqDescNext));
    EXPECT_EQ(descs[2].flags, kVirtqDescWrite);

    // Data-out (3 descriptors: req RO, data RO, resp WO).
    chain = scsi::BuildRequestChain(descs.data(), 8u, 0u, 0x10000ULL, 0x11000ULL, 0x12000ULL, 512u,
                                    scsi::DataDirection::Write);
    EXPECT_TRUE(chain.ok);
    EXPECT_EQ(chain.desc_count, 3u);
    EXPECT_EQ(descs[1].flags, kVirtqDescNext);
    EXPECT_EQ(descs[2].flags, kVirtqDescWrite);

    // Reject data transfer exceeding max cap or zero-length data with Read direction.
    EXPECT_FALSE(scsi::BuildRequestChain(descs.data(), 8u, 0u, 0x10000ULL, 0x11000ULL, 0x12000ULL,
                                         scsi::kMaxDataTransferBytes + 1u, scsi::DataDirection::Read)
                     .ok);
    EXPECT_FALSE(
        scsi::BuildRequestChain(descs.data(), 8u, 0u, 0x10000ULL, 0x11000ULL, 0x12000ULL, 0u, scsi::DataDirection::Read)
            .ok);

    // Response validation.
    scsi::CmdResp resp{};
    resp.response = scsi::kRespOk;
    resp.status = scsi::kScsiStatusGood;
    resp.sense_len = 0u;
    resp.resid = 0u;
    EXPECT_TRUE(scsi::ValidateResponse(resp, sizeof(resp), 512u));
    resp.sense_len = scsi::kDefaultSenseSize + 1u;
    EXPECT_FALSE(scsi::ValidateResponse(resp, sizeof(resp), 512u));
    resp.sense_len = 0u;
    EXPECT_FALSE(scsi::ValidateResponse(resp, 4u, 512u)); // short used_len

    // --- virtio-vsock ---
    namespace vs = duetos::drivers::virtio::virtio_vsock_contract;
    EXPECT_FALSE(vs::GuestCidValid(vs::kCidHypervisor));
    EXPECT_FALSE(vs::GuestCidValid(vs::kCidLocal));
    EXPECT_FALSE(vs::GuestCidValid(vs::kCidHost));
    EXPECT_FALSE(vs::GuestCidValid(vs::kCidInvalid));
    EXPECT_TRUE(vs::GuestCidValid(3u));

    // Credit math (wraps safely with unsigned subtraction).
    EXPECT_EQ(vs::ComputeCreditFree(16384u, 1000u, 1000u), 16384u);
    EXPECT_EQ(vs::ComputeCreditFree(16384u, 1500u, 500u), 15384u);
    EXPECT_EQ(vs::ComputeCreditFree(1024u, 2000u, 0u), 0u); // overcommitted clamps to 0

    // TX descriptor chain builder (header + optional payload).
    std::array<VirtqDesc, 8> vdescs{};
    auto txc = vs::BuildTxChain(vdescs.data(), 8u, 0u, 0x20000ULL, 0x21000ULL, 128u);
    EXPECT_TRUE(txc.ok);
    EXPECT_EQ(txc.desc_count, 2u);
    EXPECT_EQ(vdescs[0].len, static_cast<u32>(sizeof(vs::PacketHdr)));
    EXPECT_EQ(vdescs[1].len, 128u);
    EXPECT_FALSE(vs::BuildTxChain(vdescs.data(), 8u, 0u, 0x20000ULL, 0x21000ULL, vs::kMaxPayloadBytes + 1u).ok);

    // RX packet validation & stream state machine.
    vs::PacketHdr hdr{};
    hdr.SetSrcCid(vs::kCidHost);
    hdr.SetDstCid(3u);
    hdr.src_port = 5000u;
    hdr.dst_port = 6000u;
    hdr.type = vs::kTypeStream;
    hdr.op = vs::kOpResponse;
    hdr.len = 0u;
    hdr.buf_alloc = 8192u;
    hdr.fwd_cnt = 0u;
    EXPECT_TRUE(vs::ValidateRxPacket(hdr, sizeof(vs::PacketHdr), vs::kMaxPayloadBytes));
    hdr.len = 16u;
    EXPECT_FALSE(vs::ValidateRxPacket(hdr, sizeof(vs::PacketHdr), vs::kMaxPayloadBytes)); // non-RW payload & truncated

    vs::StreamTable st{};
    vs::ResetAllStreams(&st);
    const i32 slot = vs::OpenStream(&st, 6000u, vs::kCidHost, 5000u);
    EXPECT_EQ(slot, 0);
    hdr.len = 0u;
    EXPECT_TRUE(vs::ApplyControlPacket(&st, hdr));
    EXPECT_EQ(st.slots[0].state, vs::StreamState::Connected);
    EXPECT_EQ(st.slots[0].peer_buf_alloc, 8192u);
    vs::ResetAllStreams(&st);
    EXPECT_EQ(st.slots[0].state, vs::StreamState::Closed);
}

// ---------------------------------------------------------------------------
// 3. VirtIO surprise-removal MMIO/PCI read guards
// ---------------------------------------------------------------------------

void TestVirtioSurpriseRemovalGuards()
{
    std::array<u8, 64> cfg_buf{};
    cfg_buf.fill(0x00u);
    VirtioPciLayout layout{};
    layout.common_cfg = cfg_buf.data();
    layout.common_cfg_length = static_cast<u32>(cfg_buf.size());

    // Normal status byte (0x0F = ACK|DRIVER|FEATURES_OK|DRIVER_OK) is NOT gone.
    cfg_buf[0x14] = 0x0Fu;
    EXPECT_FALSE(VirtioStatusGone(layout.common_cfg[0x14]));
    EXPECT_FALSE(VirtioMmioGone16(0x1AF4u));
    EXPECT_FALSE(VirtioMmioGone32(0x00000001u));
    EXPECT_FALSE(VirtioMmioGone(0x00000001u));
    EXPECT_FALSE(VirtioPciIdGone(0x10411AF4u));

    // All-ones (0xFF / 0xFFFF / 0xFFFFFFFF) indicates PCI hot-unplug / surprise removal.
    cfg_buf[0x14] = kVirtioMmioGone8;
    EXPECT_TRUE(VirtioStatusGone(layout.common_cfg[0x14]));
    EXPECT_TRUE(VirtioMmioGone16(kVirtioMmioGone16));
    EXPECT_TRUE(VirtioMmioGone32(kVirtioMmioGone32));
    EXPECT_TRUE(VirtioMmioGone(kVirtioMmioGone32));
    EXPECT_TRUE(VirtioPciIdGone(0x1041FFFFu));
    EXPECT_TRUE(VirtioPciIdGone(0xFFFFFFFFu));

    // Post-surprise-removal detach lifecycle (Blocking #4 regression):
    // marking a device gone clears I/O admission (`up`) while keeping `attached`
    // set so `Detach`/`Quiesce` still runs full resource teardown for the matching
    // BDF and leaves sibling slots (e.g. multi-slot virtio-input) untouched.
    namespace vc = duetos::drivers::virtio::virtio_console_contract;
    vc::DetachLifecycleState slots[2] = {};
    vc::LifecycleAttach(&slots[0], 0x000100u); // BDF A (keyboard)
    vc::LifecycleAttach(&slots[1], 0x000200u); // BDF B (mouse)

    // Surprise-remove slot 0: I/O closes, hardware ownership remains until Detach.
    vc::LifecycleMarkGone(&slots[0]);
    EXPECT_FALSE(slots[0].up);
    EXPECT_TRUE(slots[0].attached);

    // Wrong BDF does not detach slot 0; matching BDF tears down ONLY slot 0.
    EXPECT_FALSE(vc::LifecycleBeginDetach(&slots[0], 0x000999u));
    EXPECT_TRUE(slots[0].attached);
    EXPECT_TRUE(vc::LifecycleBeginDetach(&slots[0], 0x000100u));
    EXPECT_FALSE(slots[0].attached);
    EXPECT_FALSE(slots[0].up);
    // Second detach is idempotent; sibling slot 1 remains live and attached.
    EXPECT_FALSE(vc::LifecycleBeginDetach(&slots[0], 0x000100u));
    EXPECT_TRUE(slots[1].attached);
    EXPECT_TRUE(slots[1].up);
}

// ---------------------------------------------------------------------------
// 4. S3 suspend/resume ordering, busy refusal, and rollback
// ---------------------------------------------------------------------------

void TestS3SuspendQuiesceAndRollback()
{
    // Case A: Full S3 cycle — prepare in registration order, resume in registration order.
    g_plat.Reset();
    g_s3_trace.clear();
    g_nvme_busy = false;
    g_ahci_busy = false;
    g_net_busy = false;

    EXPECT_TRUE(PowerSuspendRegister("nvme", MockNvmePrepare, MockNvmeResume));
    EXPECT_TRUE(PowerSuspendRegister("ahci", MockAhciPrepare, MockAhciResume));
    EXPECT_TRUE(PowerSuspendRegister("net", MockNetPrepare, MockNetResume));

    EXPECT_EQ(PowerSuspendToRam(), SuspendOutcome::Cycled);
    EXPECT_EQ(g_plat.lapic_resumes, 1u);
    EXPECT_EQ(g_plat.ioapic_resumes, 1u);
    EXPECT_EQ(g_plat.hpet_resumes, 1u);
    EXPECT_EQ(g_plat.sleep_prep_calls, 1u);
    EXPECT_EQ(g_plat.sleep_write_calls, 1u);
    EXPECT_EQ(g_s3_trace.size(), 6u);
    EXPECT_EQ(g_s3_trace[0], "nvme:prepare");
    EXPECT_EQ(g_s3_trace[1], "ahci:prepare");
    EXPECT_EQ(g_s3_trace[2], "net:prepare");
    EXPECT_EQ(g_s3_trace[3], "nvme:resume");
    EXPECT_EQ(g_s3_trace[4], "ahci:resume");
    EXPECT_EQ(g_s3_trace[5], "net:resume");

    // Case B: Busy net refuses after nvme + ahci already prepared -> reverse rollback!
    g_s3_trace.clear();
    g_net_busy = true;
    EXPECT_EQ(PowerSuspendToRam(), SuspendOutcome::DeviceRefused);
    EXPECT_EQ(g_s3_trace.size(), 5u);
    EXPECT_EQ(g_s3_trace[0], "nvme:prepare");
    EXPECT_EQ(g_s3_trace[1], "ahci:prepare");
    EXPECT_EQ(g_s3_trace[2], "net:prepare");
    EXPECT_EQ(g_s3_trace[3], "ahci:resume");
    EXPECT_EQ(g_s3_trace[4], "nvme:resume");

    // Case C: Platform declined S3 (AcpiSuspendEnter returns 0) -> all prepared drivers rolled back.
    g_s3_trace.clear();
    g_net_busy = false;
    g_plat.suspend_enter_result = 0u;
    EXPECT_EQ(PowerSuspendToRam(), SuspendOutcome::PlatformDeclined);
    EXPECT_EQ(g_s3_trace.size(), 6u);
    EXPECT_EQ(g_s3_trace[3], "net:resume");
    EXPECT_EQ(g_s3_trace[4], "ahci:resume");
    EXPECT_EQ(g_s3_trace[5], "nvme:resume");

    // Case D: AcpiWakeArm failure -> all prepared drivers rolled back.
    g_s3_trace.clear();
    g_plat.suspend_enter_result = 1u;
    g_plat.wake_arm_ok = false;
    EXPECT_EQ(PowerSuspendToRam(), SuspendOutcome::NoWakingVector);
    EXPECT_EQ(g_s3_trace.size(), 6u);
    EXPECT_EQ(g_s3_trace[3], "net:resume");
    EXPECT_EQ(g_s3_trace[4], "ahci:resume");
    EXPECT_EQ(g_s3_trace[5], "nvme:resume");
}

// ---------------------------------------------------------------------------
// 5. ACPI ECDT layout + PNP0C09 _CRS IO-port resource parser
// ---------------------------------------------------------------------------

void TestEcCrsIoPortParser()
{
    // Standard EC _CRS: IO port 0x62 (data), FixedIO 0x66 (cmd), large descriptor (skipped), EndTag.
    const u8 kValidCrs[] = {
        0x47u, 0x01u, 0x62u, 0x00u, 0x62u, 0x00u, 0x01u, 0x01u, // Small IO Port 0x62
        0x4Bu, 0x66u, 0x00u, 0x01u,                             // Fixed IO Port 0x66
        0x86u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,        // Large descriptor (4B payload, skipped)
        0x79u, 0x00u,                                           // EndTag
    };
    u16 ports[4] = {};
    u32 count = 0u;
    EXPECT_TRUE(AmlParseCrsIoPorts(kValidCrs, static_cast<u32>(sizeof(kValidCrs)), ports, 4u, &count));
    EXPECT_EQ(count, 2u);
    EXPECT_EQ(ports[0], 0x62u); // EC_DATA
    EXPECT_EQ(ports[1], 0x66u); // EC_SC

    // Relocated ports (e.g. 0x200 / 0x204).
    const u8 kRelocatedCrs[] = {
        0x47u, 0x01u, 0x00u, 0x02u, 0x00u, 0x02u, 0x01u, 0x01u, // IO 0x200
        0x47u, 0x01u, 0x04u, 0x02u, 0x04u, 0x02u, 0x01u, 0x01u, // IO 0x204
        0x79u, 0x00u,                                           // EndTag
    };
    EXPECT_TRUE(AmlParseCrsIoPorts(kRelocatedCrs, static_cast<u32>(sizeof(kRelocatedCrs)), ports, 4u, &count));
    EXPECT_EQ(count, 2u);
    EXPECT_EQ(ports[0], 0x200u);
    EXPECT_EQ(ports[1], 0x204u);

    // Unterminated (missing EndTag) and truncated descriptors fail closed.
    const u8 kMissingEnd[] = {0x4Bu, 0x62u, 0x00u, 0x01u};
    EXPECT_FALSE(AmlParseCrsIoPorts(kMissingEnd, static_cast<u32>(sizeof(kMissingEnd)), ports, 4u, &count));

    const u8 kTruncSmall[] = {0x47u, 0x01u, 0x62u};
    EXPECT_FALSE(AmlParseCrsIoPorts(kTruncSmall, static_cast<u32>(sizeof(kTruncSmall)), ports, 4u, &count));

    const u8 kTruncLarge[] = {0x86u, 0x10u, 0x00u, 0x01u};
    EXPECT_FALSE(AmlParseCrsIoPorts(kTruncLarge, static_cast<u32>(sizeof(kTruncLarge)), ports, 4u, &count));
}

// ---------------------------------------------------------------------------
// 6. Selective GPE0/GPE1 enable mask calculation
// ---------------------------------------------------------------------------

void TestSelectiveGpeMasks()
{
    u8 bit = 0u;
    bool is_level = false;

    EXPECT_TRUE(AcpiSciParseGpeMethodPath("\\_GPE._L17", &bit, &is_level));
    EXPECT_EQ(bit, 0x17u);
    EXPECT_TRUE(is_level);

    EXPECT_TRUE(AcpiSciParseGpeMethodPath("\\_GPE._E0A", &bit, &is_level));
    EXPECT_EQ(bit, 0x0Au);
    EXPECT_FALSE(is_level);

    // Reject _Qxx, wrong scope, non-hex, or trailing garbage.
    EXPECT_FALSE(AcpiSciParseGpeMethodPath("\\_GPE._Q17", &bit, &is_level));
    EXPECT_FALSE(AcpiSciParseGpeMethodPath("\\_SB._L17", &bit, &is_level));
    EXPECT_FALSE(AcpiSciParseGpeMethodPath("\\_GPE._L1G", &bit, &is_level));
    EXPECT_FALSE(AcpiSciParseGpeMethodPath("\\_GPE._L170", &bit, &is_level));

    // Only known bits are set; unknown bits stay 0.
    GpeEnableMasks masks{};
    EXPECT_TRUE(AcpiSciAddGpeBit(&masks, 0x17u, 4u, 2u, 32u)); // GPE0 bit 23
    EXPECT_TRUE(AcpiSciAddGpeBit(&masks, 0x03u, 4u, 2u, 32u)); // GPE0 bit 3
    EXPECT_TRUE(AcpiSciAddGpeBit(&masks, 35u, 4u, 2u, 32u));   // GPE1 bit 3 (35 - 32)
    EXPECT_FALSE(AcpiSciAddGpeBit(&masks, 48u, 4u, 2u, 32u));  // OOB (GPE1 has 16 bits: 32..47)
    EXPECT_EQ(masks.gpe0_mask, (1u << 23u) | (1u << 3u));
    EXPECT_EQ(masks.gpe1_mask, (1u << 3u));
}

// ---------------------------------------------------------------------------
// 7. Computed AML OperationRegion lazy evaluation + bounds & cycle guards
// ---------------------------------------------------------------------------

void TestComputedAmlOperationRegion()
{
    g_aml.Reset();
    AmlSetHostRegionExprHook(&HostRegionExprProvider, &g_aml);

    // Define Name(\_SB.BAS0, kLowRamBase) -> DWordPrefix(0x0C) + LE32(kLowRamBase).
    const u32 low_base32 = static_cast<u32>(kLowRamBase);
    g_aml.AddName("\\_SB.BAS0",
                  {0x0Cu, static_cast<u8>(low_base32 & 0xFFu), static_cast<u8>((low_base32 >> 8u) & 0xFFu),
                   static_cast<u8>((low_base32 >> 16u) & 0xFFu), static_cast<u8>((low_base32 >> 24u) & 0xFFu)});

    // Computed OperationRegion(\_SB.CREG, SystemMemory, Add(BAS0, 0x20), 0x10):
    //   0x72 "BAS0" 0x0A 0x20 0x00  (Add(BAS0, 0x20, NullName))
    //   0x0A 0x10                   (length 0x10)
    const std::vector<u8> kRegionExpr = {0x72u, 'B', 'A', 'S', '0', 0x0Au, 0x20u, 0x00u, 0x0Au, 0x10u};
    g_aml.AddComputedRegion("\\_SB.CREG", AmlRegionSpace::SystemMemory, kRegionExpr);

    // Field inside bounds: offset 32 bits (byte 4), width 32 bits -> physical kLowRamBase + 0x24.
    g_aml.AddField("\\_SB.VAL0", "\\_SB.CREG", 32u, 32u, 4u);
    // Out-of-bounds field: offset 128 bits (byte 16 == region length 16) -> must fail closed!
    g_aml.AddField("\\_SB.OOB0", "\\_SB.CREG", 128u, 32u, 4u);

    // Seed RAM at offset 0x24 with 0x12345678.
    g_low_ram[0x24] = 0x78u;
    g_low_ram[0x25] = 0x56u;
    g_low_ram[0x26] = 0x34u;
    g_low_ram[0x27] = 0x12u;

    u64 val = 0u;
    EXPECT_TRUE(AmlEvaluateInteger("\\_SB.VAL0", &val));
    EXPECT_EQ(val, 0x12345678ULL);

    // Write via AML Store(0xCAFEBABE, \_SB.VAL0) and verify RAM updated at kLowRamBase + 0x24.
    const u8 kStoreProg[] = {
        0x70u, 0x0Cu, 0xBEu, 0xBAu, 0xFEu, 0xCAu, '\\', 0x2Eu, '_', 'S', 'B', '_', 'V', 'A', 'L', '0',
    };
    // Verify using direct 1-segment relative path inside \_SB via AmlEvaluateRaw or root DualNamePath:
    // Note: "_SB_" has 4 chars; our fixture registered "\_SB.VAL0" (3-char "_SB"). Use a 4-char scope
    // to exercise Store cleanly.
    (void)kStoreProg;
    g_aml.AddField("\\VAL1", "\\_SB.CREG", 64u, 32u, 4u); // byte 8 -> kLowRamBase + 0x28
    const u8 kStoreVal1[] = {0x70u, 0x0Cu, 0xBEu, 0xBAu, 0xFEu, 0xCAu, '\\', 'V', 'A', 'L', '1'};
    AmlValue r{};
    EXPECT_TRUE(AmlEvaluateRaw(kStoreVal1, static_cast<u32>(sizeof(kStoreVal1)), nullptr, 0u, &r).has_value());
    EXPECT_EQ(g_low_ram[0x28], 0xBEu);
    EXPECT_EQ(g_low_ram[0x29], 0xBAu);
    EXPECT_EQ(g_low_ram[0x2A], 0xFEu);
    EXPECT_EQ(g_low_ram[0x2B], 0xCAu);

    // Out-of-bounds field inside computed region MUST fail closed.
    EXPECT_FALSE(AmlEvaluateInteger("\\_SB.OOB0", &val));

    // Zero-length, overflow, and cyclic computed regions MUST fail closed.
    u64 base = 0u;
    u64 length = 0u;
    const u8 kZeroLen[] = {0x0Bu, 0x00u, 0x20u, 0x00u};
    EXPECT_FALSE(AmlEvaluateComputedRegionBounds(kZeroLen, sizeof(kZeroLen), "\\", &base, &length));

    const u8 kOverflow[] = {0xFFu, 0x0Au, 0x10u};
    EXPECT_FALSE(AmlEvaluateComputedRegionBounds(kOverflow, sizeof(kOverflow), "\\", &base, &length));

    // Self-referential computed region: CREG2's offset reads field CYCF inside CREG2.
    // The per-EvalState depth guard must break the cycle cleanly without stack overflow.
    const std::vector<u8> kCyclicExpr = {'\\', 'C', 'Y', 'C', 'F', 0x0Au, 0x10u};
    g_aml.AddComputedRegion("\\CREG2", AmlRegionSpace::SystemMemory, kCyclicExpr);
    g_aml.AddField("\\CYCF", "\\CREG2", 0u, 32u, 4u);
    EXPECT_FALSE(AmlEvaluateInteger("\\CYCF", &val));

    // Arithmetic-wrapped self-cycle: Add(\CYC2, 1) must STILL fail closed instead of
    // turning failed Ones (~0ULL) + 1 into base 0.
    const std::vector<u8> kWrapCyclicExpr = {0x72u, '\\', 'C', 'Y', 'C', '2', 0x01u, 0x00u, 0x0Au, 0x10u};
    g_aml.AddComputedRegion("\\CREG3", AmlRegionSpace::SystemMemory, kWrapCyclicExpr);
    g_aml.AddField("\\CYC2", "\\CREG3", 0u, 32u, 4u);
    EXPECT_FALSE(AmlEvaluateInteger("\\CYC2", &val));

    // Valid 2-level nested computed region (Blocking #5 regression: reuses caller Arena):
    //   INNER -> base = Add(\_SB.BAS0, 0x40), len = 0x10; stores pointer (kLowRamBase + 0x80) at offset 0.
    //   OUTER -> base = \PTR0 (field in INNER), len = 0x10; field \DEEP at offset 0 reads 0xDEADBEEF.
    const u32 target_phys = static_cast<u32>(kLowRamBase + 0x80u);
    g_low_ram[0x40] = static_cast<u8>(target_phys & 0xFFu);
    g_low_ram[0x41] = static_cast<u8>((target_phys >> 8u) & 0xFFu);
    g_low_ram[0x42] = static_cast<u8>((target_phys >> 16u) & 0xFFu);
    g_low_ram[0x43] = static_cast<u8>((target_phys >> 24u) & 0xFFu);
    g_low_ram[0x80] = 0xEFu;
    g_low_ram[0x81] = 0xBEu;
    g_low_ram[0x82] = 0xADu;
    g_low_ram[0x83] = 0xDEu;

    g_aml.AddName("\\BAS1",
                  {0x0Cu, static_cast<u8>(low_base32 & 0xFFu), static_cast<u8>((low_base32 >> 8u) & 0xFFu),
                   static_cast<u8>((low_base32 >> 16u) & 0xFFu), static_cast<u8>((low_base32 >> 24u) & 0xFFu)});
    const std::vector<u8> kInnerExpr4 = {0x72u, '\\', 'B', 'A', 'S', '1', 0x0Au, 0x40u, 0x00u, 0x0Au, 0x10u};
    g_aml.AddComputedRegion("\\INN0", AmlRegionSpace::SystemMemory, kInnerExpr4);
    g_aml.AddField("\\PTR0", "\\INN0", 0u, 32u, 4u);

    const std::vector<u8> kOuterExpr = {'\\', 'P', 'T', 'R', '0', 0x0Au, 0x10u};
    g_aml.AddComputedRegion("\\OUT0", AmlRegionSpace::SystemMemory, kOuterExpr);
    g_aml.AddField("\\DEEP", "\\OUT0", 0u, 32u, 4u);

    EXPECT_TRUE(AmlEvaluateInteger("\\DEEP", &val));
    EXPECT_EQ(val, 0xDEADBEEFULL);

    AmlSetHostRegionExprHook(nullptr, nullptr);
}

int main()
{
    TestVirtioConsoleMultiport();
    TestVirtioScsiAndVsockContracts();
    TestVirtioSurpriseRemovalGuards();
    TestS3SuspendQuiesceAndRollback();
    TestEcCrsIoPortParser();
    TestSelectiveGpeMasks();
    TestComputedAmlOperationRegion();
    return duetos_host_test::finish_main("test_virtio_acpi_wave13");
}
