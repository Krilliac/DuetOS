// tests/host/test_nvidia_gsp_rpc_wave24.cpp
//
// Wave 24 Track 7 host unit tests covering:
//   - kernel/drivers/gpu/nvidia_gsp_rpc.{h,cpp}
//   - kernel/drivers/gpu/nvidia_gpu.{h,cpp}
//
// Test sections:
//   1. OpenRM-aligned `GspMsgQueue` / `GspDualQueue` 4 KiB-page framing,
//      TX/RX headers, embedded PTE table (contiguous & scatter-gather),
//      multi-page (>4 KiB) splitting/reassembly across ring wrap boundaries,
//      64-bit XOR checksum (`GspRpcComputeChecksum64`), and sequence tracking.
//   2. Hostile queue corruption, tamper, truncation, replay, header corruption,
//      buffer-too-small non-destructive retry, and overflow rejection.
//   3. WPR2 metadata (`GspWpr2Meta`) for Blackwell GB203 (RTX 5070 Ti 16 GiB,
//      with & without SR-IOV/vGPU partition), Ada, Ampere, Turing, wire
//      encode/decode round-trip, and hostile alignment/overlap/overflow checks.
//   4. 3-level Radix-3 page-table builder (`GspRadix3Builder`: lvl0->lvl1->lvl2)
//      for contiguous & >4 GiB scatter-gather firmware pages, multi-lvl1 scale,
//      walk verification, and hostile PTE/overflow rejection.
//   5. LibOS boot arguments (`LibosMemoryRegionInitArgument` / `GspLibosBootArgs`)
//      for CMDQ/MSGQ/LOGINIT/LOGINTR/LOGRM/WPR2META + hostile validation.
//   6. Concrete GSP-RM RPC command & event codecs (`GSP_SET_SYSTEM_INFO`,
//      `GSP_SET_REGISTRY`, `GSP_RM_ALLOC`, `GSP_RM_CONTROL`, `GSP_RM_FREE`,
//      `GSP_INIT_DONE`, `GSP_POST_NOCAT_RECORD`, `GSP_RUN_CPU_SEQUENCER`)
//      plus end-to-end dual-queue Host <-> GSP transport.
//   7. Read-only `nvidia::Probe` `[hw-probe]` WPR2 summary across Blackwell/Ada/
//      Ampere/Turing (ZERO MMIO writes) and `NvidiaGspSelfTest()` sentinels.

#include "host_test_helper.h"

#undef ASSERT_TRUE
#define ASSERT_TRUE(cond)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FATAL: ASSERT_TRUE(%s)\n", __FILE__, __LINE__, #cond);                        \
            ++::duetos_host_test::failure_count();                                                                     \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

#include "crypto_host_shims.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/nvidia_gpu.h"
#include "drivers/gpu/nvidia_gsp_fw.h"
#include "drivers/gpu/nvidia_gsp_rpc.h"
#include "drivers/pci/pci.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/dma.h"

#include <cstring>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// Host stubs for kernel services referenced by nvidia_gpu.cpp & nvidia_gsp_rpc.cpp
// ---------------------------------------------------------------------------

namespace
{

std::vector<duetos::drivers::gpu::GpuInfo> g_mock_gpus;
duetos::drivers::pci::Bar g_mock_bar1{};
duetos::u64 g_next_dma_phys = 0x10000000ull;

void StoreLe32Test(duetos::u8* p, duetos::u32 v)
{
    p[0] = static_cast<duetos::u8>(v & 0xFFu);
    p[1] = static_cast<duetos::u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<duetos::u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<duetos::u8>((v >> 24u) & 0xFFu);
}

void StoreLe64Test(duetos::u8* p, duetos::u64 v)
{
    StoreLe32Test(p, static_cast<duetos::u32>(v & 0xFFFFFFFFull));
    StoreLe32Test(p + 4u, static_cast<duetos::u32>((v >> 32u) & 0xFFFFFFFFull));
}

} // namespace

namespace duetos::core
{

void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}

Result<FwBlob> FwLoad(const FwLoadRequest&)
{
    return Err{ErrorCode::NotFound};
}

void FwRelease(const FwBlob&) {}

} // namespace duetos::core

namespace duetos::mm
{

::duetos::core::Result<DmaBuffer> AllocDmaCoherent(u64 bytes, Zone zone)
{
    if (bytes == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u64 alloc_bytes = (bytes + kPageSize - 1u) & ~(kPageSize - 1u);
    auto* mem = new u8[static_cast<usize>(alloc_bytes)]();
    DmaBuffer buf{};
    buf.phys = g_next_dma_phys;
    g_next_dma_phys += alloc_bytes;
    buf.virt = mem;
    buf.bytes = alloc_bytes;
    buf.zone = zone;
    return buf;
}

void FreeDmaCoherent(const DmaBuffer& buf)
{
    if (buf.virt != nullptr)
        delete[] static_cast<u8*>(buf.virt);
}

void DmaSyncForDevice(const DmaBuffer&, u64, u64) {}
void DmaSyncForCpu(const DmaBuffer&, u64, u64) {}

} // namespace duetos::mm

namespace duetos::drivers::pci
{

Bar PciReadBar(DeviceAddress, u8 index)
{
    if (index == 1u)
        return g_mock_bar1;
    return Bar{};
}

} // namespace duetos::drivers::pci

namespace duetos::drivers::gpu
{

u64 GpuCount()
{
    return static_cast<u64>(g_mock_gpus.size());
}

const GpuInfo& Gpu(u64 index)
{
    return g_mock_gpus[static_cast<usize>(index)];
}

// GpuSnapshot is the lock-checked reader the kernel uses outside GpuInit;
// here it reads the same fake table.
bool GpuSnapshot(u64 index, GpuInfo* out, u64* count_out)
{
    if (count_out != nullptr)
        *count_out = GpuCount();
    if (out == nullptr || index >= GpuCount())
        return false;
    *out = Gpu(index);
    return true;
}

void ProbeFirmwareBlob(const char*, const char*, const char*) {}

} // namespace duetos::drivers::gpu

// ---------------------------------------------------------------------------
// Test suite implementation
// ---------------------------------------------------------------------------

namespace
{

using namespace duetos;
using duetos::core::ErrorCode;
namespace nv = duetos::drivers::gpu::nvidia;
namespace gpu = duetos::drivers::gpu;

struct QueueArena
{
    std::vector<u8> mem;
    mm::DmaBuffer dma{};

    QueueArena(u32 data_pages, u64 phys_base)
    {
        auto req = nv::GspMsgQueueRequiredBytes(data_pages);
        const u64 sz = req.has_value() ? req.value() : 0u;
        mem.assign(static_cast<usize>(sz), 0xA5u);
        dma.phys = phys_base;
        dma.virt = mem.data();
        dma.bytes = sz;
        dma.zone = mm::Zone::Dma32;
    }
};

// Recompute and patch the 64-bit XOR checksum of the element sitting at `read_ptr`
// so hostile tests can isolate non-checksum structural checks (signature, seq, length).
void RecomputeFrontChecksum(QueueArena& arena, u32 msg_count, u32 read_ptr, u32 elem_count, u32 total_bytes)
{
    const u64 first_off = static_cast<u64>(nv::kGspQueueEntryOffset) +
                          static_cast<u64>(read_ptr) * static_cast<u64>(nv::kGspQueuePageSize);
    u8* first_page = arena.mem.data() + first_off;
    StoreLe64Test(first_page, 0u);

    u64 csum = nv::GspRpcComputeChecksum64(first_page, nv::kGspMsgFrameHeaderBytes, 0u);
    u32 rem = total_bytes - nv::kGspMsgFrameHeaderBytes;
    const u32 first_cap = nv::kGspQueuePageSize - nv::kGspMsgFrameHeaderBytes;
    const u32 first_chunk = (rem < first_cap) ? rem : first_cap;
    if (first_chunk > 0u)
    {
        csum = nv::GspRpcComputeChecksum64(first_page + nv::kGspMsgFrameHeaderBytes, first_chunk, csum);
        rem -= first_chunk;
    }
    for (u32 p = 1u; p < elem_count; ++p)
    {
        const u32 idx = (read_ptr + p) % msg_count;
        const u64 off = static_cast<u64>(nv::kGspQueueEntryOffset) +
                        static_cast<u64>(idx) * static_cast<u64>(nv::kGspQueuePageSize);
        const u32 chunk = (rem < nv::kGspQueuePageSize) ? rem : nv::kGspQueuePageSize;
        if (chunk > 0u)
        {
            csum = nv::GspRpcComputeChecksum64(arena.mem.data() + off, chunk, csum);
            rem -= chunk;
        }
    }
    StoreLe64Test(first_page, csum);
}

// ===========================================================================
// 1. Multi-page wrap-around cmdq/msgq framing, PTE tables, & 64-bit XOR checksum
// ===========================================================================

void TestDualQueueFramingAndWrap()
{
    // Queue sizing bounds.
    EXPECT_FALSE(nv::GspMsgQueueRequiredBytes(0u).has_value());
    EXPECT_FALSE(nv::GspMsgQueueRequiredBytes(1u).has_value());
    EXPECT_FALSE(nv::GspMsgQueueRequiredBytes(nv::kGspQueueMaxDataPages + 1u).has_value());
    auto req4 = nv::GspMsgQueueRequiredBytes(4u);
    ASSERT_TRUE(req4.has_value());
    EXPECT_EQ(req4.value(), 6ull * nv::kGspQueuePageSize);

    // PTE table builders: contiguous & scatter-gather + hostile rejects.
    nv::GspQueuePteTable pte{};
    ASSERT_TRUE(nv::GspQueueBuildPteTable(0x1'4000'0000ull, 6u, &pte).has_value());
    EXPECT_TRUE(nv::GspQueueValidatePteTable(pte, 6u).has_value());
    EXPECT_EQ(pte.ptes[0], 0x1'4000'0000ull);
    EXPECT_EQ(pte.ptes[5], 0x1'4000'5000ull);
    EXPECT_FALSE(nv::GspQueueBuildPteTable(0x1001ull, 6u, &pte).has_value());
    EXPECT_FALSE(nv::GspQueueBuildPteTable(~u64{0} - 0x2000ull, 6u, &pte).has_value());

    const u64 scatter_pa[4] = {0x2'0001'0000ull, 0x1'0005'0000ull, 0x3'0009'0000ull, 0x1'0002'0000ull};
    ASSERT_TRUE(nv::GspQueueBuildPteTableScatter(scatter_pa, 4u, &pte).has_value());
    EXPECT_TRUE(nv::GspQueueValidatePteTable(pte, 4u).has_value());
    EXPECT_EQ(pte.ptes[2], 0x3'0009'0000ull);
    const u64 bad_scatter[2] = {0x2000ull, 0x3001ull};
    EXPECT_FALSE(nv::GspQueueBuildPteTableScatter(bad_scatter, 2u, &pte).has_value());

    // 64-bit XOR checksum: incremental page-boundary equivalence + 1..7 trailing bytes.
    std::vector<u8> buf(nv::kGspQueuePageSize + 13u, 0u);
    for (usize i = 0u; i < buf.size(); ++i)
        buf[i] = static_cast<u8>((i * 73u + 19u) & 0xFFu);
    const u64 linear_csum = nv::GspRpcComputeChecksum64(buf.data(), static_cast<u64>(buf.size()), 0u);
    const u64 split_part0 = nv::GspRpcComputeChecksum64(buf.data(), nv::kGspQueuePageSize, 0u);
    const u64 split_total = nv::GspRpcComputeChecksum64(buf.data() + nv::kGspQueuePageSize, 13u, split_part0);
    EXPECT_EQ(linear_csum, split_total);
    EXPECT_NE(linear_csum, 0ull);

    // Dual-queue initialization (`cmdq` + `msgq`, 4 data pages each).
    QueueArena cmd_arena(4u, 0x1'8000'0000ull);
    QueueArena msg_arena(4u, 0x1'8010'0000ull);
    nv::GspDualQueue dq{};
    ASSERT_TRUE(nv::GspDualQueueInit(&dq, cmd_arena.dma, msg_arena.dma, 4u).has_value());

    nv::GspQueueTxHeader tx{};
    nv::GspQueueRxHeader rx{};
    nv::GspQueuePteTable embedded_pte{};
    ASSERT_TRUE(nv::GspMsgQueueReadTxHeader(dq.cmdq, &tx).has_value());
    ASSERT_TRUE(nv::GspMsgQueueReadRxHeader(dq.cmdq, &rx).has_value());
    ASSERT_TRUE(nv::GspMsgQueueReadPteTable(dq.cmdq, &embedded_pte).has_value());
    EXPECT_EQ(tx.version, nv::kGspQueueVersion);
    EXPECT_EQ(tx.msg_size, nv::kGspQueuePageSize);
    EXPECT_EQ(tx.msg_count, 4u);
    EXPECT_EQ(tx.write_ptr, 0u);
    EXPECT_EQ(tx.rx_hdr_off, nv::kGspQueueRxHdrOffset);
    EXPECT_EQ(tx.entry_off, nv::kGspQueueEntryOffset);
    EXPECT_EQ(rx.read_ptr, 0u);
    EXPECT_EQ(embedded_pte.page_count, 6u);
    EXPECT_EQ(embedded_pte.ptes[0], 0x1'8000'0000ull);
    EXPECT_EQ(embedded_pte.ptes[5], 0x1'8000'5000ull);
    EXPECT_EQ(nv::GspMsgQueueUsedPages(dq.cmdq).value(), 0u);
    EXPECT_EQ(nv::GspMsgQueueFreePages(dq.cmdq).value(), 3u);

    // Advance cmdq pointers to page 3 via 3 single-page messages so the next 3-page message wraps 3 -> 0 -> 1.
    for (u32 i = 0u; i < 3u; ++i)
    {
        const u8 small[5] = {static_cast<u8>(i), 0x11u, 0x22u, 0x33u, 0x44u};
        u32 seq = 0xFFFFu;
        ASSERT_TRUE(
            nv::GspMsgQueuePush(&dq.cmdq, nv::kGspRpcFnFree, nv::kGspRpcFlagCommand, 0u, small, 5u, &seq).has_value());
        EXPECT_EQ(seq, i);
        nv::GspRpcMessageHeader rh{};
        u8 out[8] = {};
        u32 out_len = 0u;
        ASSERT_TRUE(nv::GspMsgQueuePop(&dq.cmdq, &rh, out, 8u, &out_len).has_value());
        EXPECT_EQ(out_len, 5u);
        EXPECT_EQ(rh.sequence, i);
        EXPECT_EQ(out[0], static_cast<u8>(i));
    }

    ASSERT_TRUE(nv::GspMsgQueueReadTxHeader(dq.cmdq, &tx).has_value());
    ASSERT_TRUE(nv::GspMsgQueueReadRxHeader(dq.cmdq, &rx).has_value());
    EXPECT_EQ(tx.write_ptr, 3u);
    EXPECT_EQ(rx.read_ptr, 3u);

    // Push a 10,000-byte payload (>2 pages -> 3 pages total: 64B hdr + 10000B = 10064B).
    // Must split across ring page 3 -> wrapped page 0 -> page 1!
    std::vector<u8> big_tx(10000u, 0u);
    for (usize i = 0u; i < big_tx.size(); ++i)
        big_tx[i] = static_cast<u8>((i * 41u + 3u) & 0xFFu);

    u32 big_seq = 0u;
    ASSERT_TRUE(nv::GspMsgQueuePush(&dq.cmdq, nv::kGspRpcFnSetRegistry, nv::kGspRpcFlagCommand, 0u, big_tx.data(),
                                    static_cast<u32>(big_tx.size()), &big_seq)
                    .has_value());
    EXPECT_EQ(big_seq, 3u);
    EXPECT_EQ(nv::GspMsgQueueUsedPages(dq.cmdq).value(), 3u);
    EXPECT_EQ(nv::GspMsgQueueFreePages(dq.cmdq).value(), 0u);

    // Queue is now full (3 of 3 usable pages occupied); any further push must return Busy.
    const u8 extra = 0xAAu;
    auto busy = nv::GspMsgQueuePush(&dq.cmdq, nv::kGspRpcFnFree, nv::kGspRpcFlagCommand, 0u, &extra, 1u);
    EXPECT_FALSE(busy.has_value());
    EXPECT_EQ(busy.error(), ErrorCode::Busy);

    // Non-destructive peek.
    nv::GspMsgElementHeader peek_elem{};
    nv::GspRpcMessageHeader peek_rpc{};
    ASSERT_TRUE(nv::GspMsgQueuePeek(dq.cmdq, &peek_elem, &peek_rpc).has_value());
    EXPECT_EQ(peek_elem.elem_count, 3u);
    EXPECT_EQ(peek_elem.flags, nv::kGspMsgFlagMultiPage);
    EXPECT_EQ(peek_rpc.signature, nv::kGspRpcSignatureValid);
    EXPECT_EQ(peek_rpc.header_version, nv::kGspRpcHeaderVersion);
    EXPECT_EQ(peek_rpc.function, nv::kGspRpcFnSetRegistry);

    // Short output buffer returns BufferTooSmall without consuming the message.
    std::vector<u8> short_buf(100u, 0u);
    u32 needed_len = 0u;
    nv::GspRpcMessageHeader tmp_rpc{};
    auto too_small =
        nv::GspMsgQueuePop(&dq.cmdq, &tmp_rpc, short_buf.data(), static_cast<u32>(short_buf.size()), &needed_len);
    EXPECT_FALSE(too_small.has_value());
    EXPECT_EQ(too_small.error(), ErrorCode::BufferTooSmall);
    EXPECT_EQ(needed_len, 10000u);
    EXPECT_EQ(nv::GspMsgQueueUsedPages(dq.cmdq).value(), 3u);

    // Full pop reassembles all 10,000 bytes identically across pages 3 -> 0 -> 1.
    std::vector<u8> big_rx(10000u, 0u);
    nv::GspMsgElementHeader pop_elem{};
    nv::GspRpcMessageHeader pop_rpc{};
    u32 pop_len = 0u;
    ASSERT_TRUE(
        nv::GspMsgQueuePop(&dq.cmdq, &pop_rpc, big_rx.data(), static_cast<u32>(big_rx.size()), &pop_len, &pop_elem)
            .has_value());
    EXPECT_EQ(pop_len, 10000u);
    EXPECT_EQ(pop_elem.elem_count, 3u);
    EXPECT_EQ(pop_elem.seq_num, 3u);
    EXPECT_EQ(std::memcmp(big_tx.data(), big_rx.data(), big_tx.size()), 0);

    // Verify pointers landed cleanly at page 2, then do a second wrap across 2 -> 3 -> 0!
    ASSERT_TRUE(nv::GspMsgQueueReadTxHeader(dq.cmdq, &tx).has_value());
    ASSERT_TRUE(nv::GspMsgQueueReadRxHeader(dq.cmdq, &rx).has_value());
    EXPECT_EQ(tx.write_ptr, 2u);
    EXPECT_EQ(rx.read_ptr, 2u);

    std::vector<u8> wrap2_tx(8500u, 0u);
    for (usize i = 0u; i < wrap2_tx.size(); ++i)
        wrap2_tx[i] = static_cast<u8>((i * 17u + 0x5Au) & 0xFFu);
    ASSERT_TRUE(nv::GspMsgQueuePush(&dq.cmdq, nv::kGspRpcFnRmControl, nv::kGspRpcFlagCommand, 0u, wrap2_tx.data(),
                                    static_cast<u32>(wrap2_tx.size()))
                    .has_value());
    std::vector<u8> wrap2_rx(8500u, 0u);
    ASSERT_TRUE(nv::GspMsgQueuePop(&dq.cmdq, &pop_rpc, wrap2_rx.data(), static_cast<u32>(wrap2_rx.size()), &pop_len)
                    .has_value());
    EXPECT_EQ(pop_len, 8500u);
    EXPECT_EQ(pop_rpc.sequence, 4u);
    EXPECT_EQ(std::memcmp(wrap2_tx.data(), wrap2_rx.data(), wrap2_tx.size()), 0);

    // Empty queue pop returns NotReady.
    auto empty = nv::GspMsgQueuePop(&dq.cmdq, &pop_rpc, wrap2_rx.data(), static_cast<u32>(wrap2_rx.size()), &pop_len);
    EXPECT_FALSE(empty.has_value());
    EXPECT_EQ(empty.error(), ErrorCode::NotReady);
}

// ===========================================================================
// 2. Hostile corruption, tamper, truncation, replay, & overflow rejection
// ===========================================================================

void TestQueueHostileRejection()
{
    QueueArena arena(4u, 0x2'0000'0000ull);
    nv::GspMsgQueue q{};
    ASSERT_TRUE(nv::GspMsgQueueInit(&q, arena.dma, 4u).has_value());

    // Oversize payload (> (msg_count - 1) * 4096) and u32 overflow rejected.
    std::vector<u8> dummy(16u, 0u);
    auto ovf = nv::GspMsgQueuePush(&q, nv::kGspRpcFnRmAlloc, 0u, 0u, dummy.data(), ~u32{0} - 16u);
    EXPECT_FALSE(ovf.has_value());
    EXPECT_EQ(ovf.error(), ErrorCode::Overflow);

    std::vector<u8> huge(3u * nv::kGspQueuePageSize, 0u);
    auto too_big = nv::GspMsgQueuePush(&q, nv::kGspRpcFnRmAlloc, 0u, 0u, huge.data(), static_cast<u32>(huge.size()));
    EXPECT_FALSE(too_big.has_value());
    EXPECT_EQ(too_big.error(), ErrorCode::BufferTooSmall);

    // Prime to page 3 and push a 2-page wrapped message (pages 3 -> 0).
    for (u32 i = 0u; i < 3u; ++i)
    {
        const u8 b = static_cast<u8>(i);
        ASSERT_TRUE(nv::GspMsgQueuePush(&q, nv::kGspRpcFnFree, 0u, 0u, &b, 1u).has_value());
        nv::GspRpcMessageHeader r{};
        u8 out = 0u;
        u32 len = 0u;
        ASSERT_TRUE(nv::GspMsgQueuePop(&q, &r, &out, 1u, &len).has_value());
    }

    std::vector<u8> payload(5000u, 0x3Cu);
    ASSERT_TRUE(
        nv::GspMsgQueuePush(&q, nv::kGspRpcFnRmControl, 0u, 0u, payload.data(), static_cast<u32>(payload.size()))
            .has_value());

    std::vector<u8> rx_buf(5000u, 0u);
    nv::GspRpcMessageHeader rh{};
    u32 rx_len = 0u;

    // 2a. Bit flip in wrapped page 0 (ring page 0 = entry offset).
    arena.mem[nv::kGspQueueEntryOffset + 50u] ^= 0x80u;
    auto c1 = nv::GspMsgQueuePop(&q, &rh, rx_buf.data(), static_cast<u32>(rx_buf.size()), &rx_len);
    EXPECT_FALSE(c1.has_value());
    EXPECT_EQ(c1.error(), ErrorCode::Corrupt);
    arena.mem[nv::kGspQueueEntryOffset + 50u] ^= 0x80u;

    // 2b. Bit flip in page 3 RPC header.
    const u64 page3_off = nv::kGspQueueEntryOffset + 3ull * nv::kGspQueuePageSize;
    arena.mem[page3_off + nv::kGspMsgElemHeaderBytes + 4u] ^= 0x01u;
    auto c2 = nv::GspMsgQueuePop(&q, &rh, rx_buf.data(), static_cast<u32>(rx_buf.size()), &rx_len);
    EXPECT_FALSE(c2.has_value());
    EXPECT_EQ(c2.error(), ErrorCode::Corrupt);
    arena.mem[page3_off + nv::kGspMsgElemHeaderBytes + 4u] ^= 0x01u;

    // 2c. Bad RPC signature even with valid recomputed checksum -> Corrupt.
    const std::vector<u8> good_snapshot = arena.mem;
    StoreLe32Test(arena.mem.data() + page3_off + nv::kGspMsgElemHeaderBytes + 0u, 0x11223344u);
    RecomputeFrontChecksum(arena, 4u, 3u, 2u, nv::kGspMsgFrameHeaderBytes + 5000u);
    auto c3 = nv::GspMsgQueuePop(&q, &rh, rx_buf.data(), static_cast<u32>(rx_buf.size()), &rx_len);
    EXPECT_FALSE(c3.has_value());
    EXPECT_EQ(c3.error(), ErrorCode::Corrupt);
    arena.mem = good_snapshot;

    // 2d. Non-monotonic / replayed sequence number even with valid checksum -> Corrupt.
    StoreLe32Test(arena.mem.data() + page3_off + 8u, 2u); // expected 3
    RecomputeFrontChecksum(arena, 4u, 3u, 2u, nv::kGspMsgFrameHeaderBytes + 5000u);
    auto c4 = nv::GspMsgQueuePop(&q, &rh, rx_buf.data(), static_cast<u32>(rx_buf.size()), &rx_len);
    EXPECT_FALSE(c4.has_value());
    EXPECT_EQ(c4.error(), ErrorCode::Corrupt);
    arena.mem = good_snapshot;

    // 2e. Truncated queue (write_ptr pulled back so used_pages=1 < elem_count=2) -> Corrupt.
    StoreLe32Test(arena.mem.data() + nv::kGspQueueTxHdrOffset + 16u, 0u); // write_ptr=0 vs read_ptr=3 => used=1
    auto c5 = nv::GspMsgQueuePop(&q, &rh, rx_buf.data(), static_cast<u32>(rx_buf.size()), &rx_len);
    EXPECT_FALSE(c5.has_value());
    EXPECT_EQ(c5.error(), ErrorCode::Corrupt);
    arena.mem = good_snapshot;

    // 2f. Out-of-range DMA write_ptr >= msg_count -> Corrupt.
    StoreLe32Test(arena.mem.data() + nv::kGspQueueTxHdrOffset + 16u, 99u);
    auto c6 = nv::GspMsgQueuePop(&q, &rh, rx_buf.data(), static_cast<u32>(rx_buf.size()), &rx_len);
    EXPECT_FALSE(c6.has_value());
    EXPECT_EQ(c6.error(), ErrorCode::Corrupt);
    arena.mem = good_snapshot;

    // 2g. Non-zero reserved element field even with valid checksum -> Corrupt.
    StoreLe64Test(arena.mem.data() + page3_off + 24u, 1ull);
    RecomputeFrontChecksum(arena, 4u, 3u, 2u, nv::kGspMsgFrameHeaderBytes + 5000u);
    auto c7 = nv::GspMsgQueuePop(&q, &rh, rx_buf.data(), static_cast<u32>(rx_buf.size()), &rx_len);
    EXPECT_FALSE(c7.has_value());
    EXPECT_EQ(c7.error(), ErrorCode::Corrupt);
    arena.mem = good_snapshot;

    // 2h. Clean snapshot still pops intact (no prior failure corrupted read_ptr or next_rx_seq).
    ASSERT_TRUE(nv::GspMsgQueuePop(&q, &rh, rx_buf.data(), static_cast<u32>(rx_buf.size()), &rx_len).has_value());
    EXPECT_EQ(rx_len, 5000u);
    EXPECT_EQ(rh.sequence, 3u);
}

// ===========================================================================
// 3. WPR2 metadata layouts for Blackwell 16 GiB / Ada / Ampere / Turing
// ===========================================================================

void TestWpr2MetaLayouts()
{
    constexpr u64 k16GiB = 16ull * 1024ull * 1024ull * 1024ull;
    constexpr u64 k24GiB = 24ull * 1024ull * 1024ull * 1024ull;
    constexpr u64 k8GiB = 8ull * 1024ull * 1024ull * 1024ull;

    // 3a. Blackwell GB203 (RTX 5070 Ti 16 GiB) bare-metal + >4 GiB VRAM offsets.
    nv::GspWpr2Config gb_cfg{};
    gb_cfg.arch = nv::GspWpr2Arch::Blackwell;
    gb_cfg.fb_size = k16GiB;
    gb_cfg.gsp_fw_size = 0x03200000ull; // 50 MiB
    gb_cfg.signature_size = 4096u;
    gb_cfg.sysmem_radix3_elf_pa = 0x2'1000'0000ull;
    gb_cfg.sysmem_boot_args_pa = 0x2'1010'0000ull;

    nv::GspWpr2Meta gb_meta{};
    ASSERT_TRUE(nv::GspComputeWpr2Meta(gb_cfg, &gb_meta).has_value());
    EXPECT_EQ(gb_meta.magic, nv::kGspWpr2MetaMagic);
    EXPECT_EQ(gb_meta.revision, nv::kGspWpr2MetaRev2);
    EXPECT_EQ(gb_meta.fb_size, k16GiB);
    EXPECT_EQ(gb_meta.gsp_fw_heap_size, 128ull * 1024ull * 1024ull);
    EXPECT_EQ(gb_meta.vgpu_partition_size, 0ull);
    EXPECT_TRUE(gb_meta.gsp_fw_wpr_start > 0x3'0000'0000ull); // >4 GiB 64-bit VRAM placement
    EXPECT_TRUE(gb_meta.gsp_fw_wpr_end < k16GiB);
    EXPECT_EQ(gb_meta.gsp_fw_wpr_start % nv::kGspWpr2Align, 0ull);
    EXPECT_EQ(gb_meta.gsp_fw_wpr_end % nv::kGspWpr2Align, 0ull);
    EXPECT_EQ(gb_meta.gsp_fw_offset % nv::kGspWpr2ElfAlign, 0ull);
    EXPECT_TRUE(gb_meta.non_wpr_heap_offset + gb_meta.non_wpr_heap_size <= gb_meta.gsp_fw_wpr_start);
    EXPECT_TRUE(gb_meta.gsp_fw_heap_offset + gb_meta.gsp_fw_heap_size <= gb_meta.gsp_fw_wpr_meta_offset);
    EXPECT_TRUE(gb_meta.gsp_fw_wpr_meta_offset + gb_meta.gsp_fw_wpr_meta_size <= gb_meta.gsp_fw_offset);
    EXPECT_TRUE(gb_meta.gsp_fw_offset + gb_meta.gsp_fw_size <= gb_meta.boot_bin_offset);
    EXPECT_TRUE(gb_meta.boot_bin_offset + gb_meta.boot_bin_size <= gb_meta.frts_offset);
    EXPECT_TRUE(gb_meta.frts_offset + gb_meta.frts_size <= gb_meta.gsp_fw_wpr_end);

    // Wire encode/decode round-trip.
    u8 wire[nv::kGspWpr2MetaWireBytes] = {};
    u32 wire_len = 0u;
    ASSERT_TRUE(nv::GspWpr2MetaEncode(gb_meta, wire, static_cast<u32>(sizeof(wire)), &wire_len).has_value());
    EXPECT_EQ(wire_len, nv::kGspWpr2MetaWireBytes);

    nv::GspWpr2Meta gb_dec{};
    ASSERT_TRUE(nv::GspWpr2MetaDecode(wire, wire_len, &gb_dec).has_value());
    EXPECT_EQ(gb_dec.magic, gb_meta.magic);
    EXPECT_EQ(gb_dec.revision, gb_meta.revision);
    EXPECT_EQ(gb_dec.sysmem_addr_of_radix3_elf, gb_meta.sysmem_addr_of_radix3_elf);
    EXPECT_EQ(gb_dec.gsp_fw_wpr_start, gb_meta.gsp_fw_wpr_start);
    EXPECT_EQ(gb_dec.gsp_fw_wpr_end, gb_meta.gsp_fw_wpr_end);
    EXPECT_EQ(gb_dec.frts_offset, gb_meta.frts_offset);

    // 3b. Blackwell with SR-IOV / vGPU 256 MiB partition inside WPR2.
    gb_cfg.vgpu_partition_size = 256ull * 1024ull * 1024ull;
    nv::GspWpr2Meta vgpu_meta{};
    ASSERT_TRUE(nv::GspComputeWpr2Meta(gb_cfg, &vgpu_meta).has_value());
    EXPECT_EQ(vgpu_meta.vgpu_partition_size, 256ull * 1024ull * 1024ull);
    EXPECT_TRUE(vgpu_meta.vgpu_partition_offset >= vgpu_meta.gsp_fw_wpr_start);
    EXPECT_TRUE(vgpu_meta.vgpu_partition_offset + vgpu_meta.vgpu_partition_size <= vgpu_meta.gsp_fw_heap_offset);

    // 3c. Ada (24 GiB, rev 1, 80 MiB heap), Ampere (16 GiB, rev 1), Turing (8 GiB, rev 1).
    nv::GspWpr2Config ada_cfg{};
    ada_cfg.arch = nv::GspWpr2Arch::Ada;
    ada_cfg.fb_size = k24GiB;
    ada_cfg.gsp_fw_size = 0x02800000ull;
    nv::GspWpr2Meta ada_meta{};
    ASSERT_TRUE(nv::GspComputeWpr2Meta(ada_cfg, &ada_meta).has_value());
    EXPECT_EQ(ada_meta.revision, nv::kGspWpr2MetaRev1);
    EXPECT_EQ(ada_meta.gsp_fw_heap_size, 80ull * 1024ull * 1024ull);

    nv::GspWpr2Config tur_cfg{};
    tur_cfg.arch = nv::GspWpr2Arch::Turing;
    tur_cfg.fb_size = k8GiB;
    tur_cfg.gsp_fw_size = 0x02000000ull;
    nv::GspWpr2Meta tur_meta{};
    ASSERT_TRUE(nv::GspComputeWpr2Meta(tur_cfg, &tur_meta).has_value());
    EXPECT_EQ(tur_meta.revision, nv::kGspWpr2MetaRev1);
    EXPECT_EQ(tur_meta.gsp_fw_heap_size, 64ull * 1024ull * 1024ull);

    // 3d. Hostile WPR2 rejections: undersize VRAM, u64 overflow, tampered magic/overlap/rev.
    nv::GspWpr2Config bad_cfg = gb_cfg;
    bad_cfg.fb_size = 64ull * 1024ull * 1024ull; // smaller than 128 MiB Blackwell heap
    EXPECT_FALSE(nv::GspComputeWpr2Meta(bad_cfg, &gb_dec).has_value());

    bad_cfg = gb_cfg;
    bad_cfg.gsp_fw_size = ~u64{0} - 16u;
    auto ovf_wpr = nv::GspComputeWpr2Meta(bad_cfg, &gb_dec);
    EXPECT_FALSE(ovf_wpr.has_value());
    EXPECT_EQ(ovf_wpr.error(), ErrorCode::Overflow);

    nv::GspWpr2Meta corrupt_meta = gb_meta;
    corrupt_meta.magic ^= 1ull;
    EXPECT_FALSE(nv::GspWpr2MetaValidate(corrupt_meta).has_value());

    corrupt_meta = gb_meta;
    corrupt_meta.revision = nv::kGspWpr2MetaRev1; // Blackwell requires rev 2
    EXPECT_FALSE(nv::GspWpr2MetaValidate(corrupt_meta).has_value());

    corrupt_meta = gb_meta;
    corrupt_meta.boot_bin_offset = corrupt_meta.gsp_fw_offset; // overlap ELF & bootloader
    EXPECT_FALSE(nv::GspWpr2MetaValidate(corrupt_meta).has_value());

    EXPECT_FALSE(nv::GspWpr2MetaDecode(wire, nv::kGspWpr2MetaWireBytes - 1u, &gb_dec).has_value());
}

// ===========================================================================
// 4. 3-level Radix-3 page-table builder & walker
// ===========================================================================

void TestRadix3PageTables()
{
    // 4a. Layout geometry across scales (4 KiB, 50 MiB GB203 ELF, and >1 GiB multi-lvl1).
    auto l_small = nv::GspRadix3Builder::ComputeLayout(4096ull);
    ASSERT_TRUE(l_small.has_value());
    EXPECT_EQ(l_small.value().fw_pages, 1ull);
    EXPECT_EQ(l_small.value().lvl2_pages, 1ull);
    EXPECT_EQ(l_small.value().lvl1_pages, 1ull);
    EXPECT_EQ(l_small.value().total_pt_pages, 3ull);

    auto l_50m = nv::GspRadix3Builder::ComputeLayout(50ull * 1024ull * 1024ull);
    ASSERT_TRUE(l_50m.has_value());
    EXPECT_EQ(l_50m.value().fw_pages, 12800ull);
    EXPECT_EQ(l_50m.value().lvl2_pages, 25ull);
    EXPECT_EQ(l_50m.value().lvl1_pages, 1ull);
    EXPECT_EQ(l_50m.value().total_pt_pages, 27ull);

    const u64 over_1gib = (1024ull * 1024ull * 1024ull) + 3ull * 4096ull;
    auto l_big = nv::GspRadix3Builder::ComputeLayout(over_1gib);
    ASSERT_TRUE(l_big.has_value());
    EXPECT_EQ(l_big.value().fw_pages, 262147ull);
    EXPECT_EQ(l_big.value().lvl2_pages, 513ull);
    EXPECT_EQ(l_big.value().lvl1_pages, 2ull);
    EXPECT_EQ(l_big.value().total_pt_pages, 516ull);

    // Reject zero & oversize (>2 GiB).
    EXPECT_FALSE(nv::GspRadix3Builder::ComputeLayout(0ull).has_value());
    EXPECT_FALSE(nv::GspRadix3Builder::ComputeLayout(nv::kGspRadix3MaxFwBytes + 1ull).has_value());

    // 4b. Contiguous build spanning 2 lvl2 pages (515 FW pages -> 1 lvl0 + 1 lvl1 + 2 lvl2 = 4 PT pages).
    const u64 fw_pages = 515ull;
    const u64 fw_bytes = fw_pages * 4096ull - 123ull; // non-page-multiple size rounds up to 515 pages
    std::vector<u8> pt_buf(4u * 4096u, 0xCCu);
    nv::GspRadix3Layout layout{};
    const u64 pt_phys = 0x1'5000'0000ull;
    const u64 fw_phys = 0x1'6000'0000ull;
    ASSERT_TRUE(nv::GspRadix3Builder::BuildContiguous(pt_buf.data(), static_cast<u64>(pt_buf.size()), pt_phys, fw_phys,
                                                      fw_bytes, &layout)
                    .has_value());
    EXPECT_EQ(layout.fw_pages, 515ull);
    EXPECT_EQ(layout.lvl2_pages, 2ull);
    EXPECT_EQ(layout.total_pt_pages, 4ull);

    const u64 check_indices[4] = {0ull, 511ull, 512ull, 514ull};
    for (u64 idx : check_indices)
    {
        auto pa =
            nv::GspRadix3Builder::ResolvePage(pt_buf.data(), static_cast<u64>(pt_buf.size()), pt_phys, layout, idx);
        ASSERT_TRUE(pa.has_value());
        EXPECT_EQ(pa.value(), fw_phys + idx * 4096ull);
    }
    EXPECT_FALSE(
        nv::GspRadix3Builder::ResolvePage(pt_buf.data(), static_cast<u64>(pt_buf.size()), pt_phys, layout, 515ull)
            .has_value());

    // 4c. Scatter-gather build with >4 GiB non-contiguous physical pages.
    std::vector<u64> sg_pages(515u, 0u);
    for (u32 i = 0u; i < 515u; ++i)
        sg_pages[i] = 0x2'0000'0000ull + static_cast<u64>(514u - i) * 0x2000ull;

    ASSERT_TRUE(nv::GspRadix3Builder::BuildScatterGather(pt_buf.data(), static_cast<u64>(pt_buf.size()), pt_phys,
                                                         sg_pages.data(), static_cast<u64>(sg_pages.size()), fw_bytes,
                                                         &layout)
                    .has_value());
    for (u64 idx : check_indices)
    {
        auto pa =
            nv::GspRadix3Builder::ResolvePage(pt_buf.data(), static_cast<u64>(pt_buf.size()), pt_phys, layout, idx);
        ASSERT_TRUE(pa.has_value());
        EXPECT_EQ(pa.value(), sg_pages[static_cast<usize>(idx)]);
    }

    // 4d. Hostile Radix-3 checks: undersize buffer, unaligned/overflow PA, corrupted lvl1 pointer.
    auto small_pt =
        nv::GspRadix3Builder::BuildContiguous(pt_buf.data(), 3u * 4096u, pt_phys, fw_phys, fw_bytes, &layout);
    EXPECT_FALSE(small_pt.has_value());
    EXPECT_EQ(small_pt.error(), ErrorCode::BufferTooSmall);

    EXPECT_FALSE(nv::GspRadix3Builder::BuildContiguous(pt_buf.data(), static_cast<u64>(pt_buf.size()), 0x1001ull,
                                                       fw_phys, fw_bytes, &layout)
                     .has_value());
    EXPECT_FALSE(nv::GspRadix3Builder::BuildContiguous(pt_buf.data(), static_cast<u64>(pt_buf.size()), pt_phys,
                                                       ~u64{0} - 0x4000ull, fw_bytes, &layout)
                     .has_value());

    // Corrupt lvl0[0] to point outside PT buffer -> ResolvePage returns Corrupt.
    StoreLe64Test(pt_buf.data() + layout.lvl0_offset, pt_phys + 0x90000ull);
    auto bad_walk =
        nv::GspRadix3Builder::ResolvePage(pt_buf.data(), static_cast<u64>(pt_buf.size()), pt_phys, layout, 0ull);
    EXPECT_FALSE(bad_walk.has_value());
    EXPECT_EQ(bad_walk.error(), ErrorCode::Corrupt);
}

// ===========================================================================
// 5. LibOS boot arguments (`LibosMemoryRegionInitArgument`)
// ===========================================================================

void TestLibosBootArgs()
{
    nv::GspLibosStandardRegions spec{};
    spec.cmdq_pa = 0x1'8000'0000ull;
    spec.cmdq_size = 0x10000ull;
    spec.msgq_pa = 0x1'8001'0000ull;
    spec.msgq_size = 0x10000ull;
    spec.loginit_pa = 0x1'8002'0000ull;
    spec.loginit_size = 0x10000ull;
    spec.logintr_pa = 0x1'8003'0000ull;
    spec.logintr_size = 0x10000ull;
    spec.logrm_pa = 0x1'8004'0000ull;
    spec.logrm_size = 0x20000ull;
    spec.wpr2_meta_fb_off = 0x3'FCBD'F000ull;
    spec.wpr2_meta_size = 4096ull;
    spec.log_uses_radix3 = true;

    nv::GspLibosBootArgs args{};
    ASSERT_TRUE(nv::GspLibosBootArgsBuildStandard(spec, &args).has_value());
    EXPECT_EQ(args.region_count, 6u);

    // Encode into 4 KiB page + decode back.
    std::vector<u8> page(nv::kGspQueuePageSize, 0xFFu);
    u32 encoded_len = 0u;
    ASSERT_TRUE(nv::GspLibosBootArgsEncode(args, page.data(), static_cast<u32>(page.size()), &encoded_len).has_value());
    EXPECT_EQ(encoded_len, 7u * nv::kLibosMemRegionWireBytes); // 6 entries + 1 zero terminator

    nv::GspLibosBootArgs decoded{};
    ASSERT_TRUE(nv::GspLibosBootArgsDecode(page.data(), static_cast<u32>(page.size()), &decoded).has_value());
    EXPECT_EQ(decoded.region_count, 6u);

    const auto* cmdq = nv::GspLibosBootArgsFindRegion(decoded, nv::kLibosRegionIdCmdq);
    const auto* logrm = nv::GspLibosBootArgsFindRegion(decoded, nv::kLibosRegionIdLogRm);
    const auto* wpr2 = nv::GspLibosBootArgsFindRegion(decoded, nv::kLibosRegionIdWpr2Meta);
    ASSERT_TRUE(cmdq != nullptr && logrm != nullptr && wpr2 != nullptr);
    EXPECT_EQ(cmdq->pa, spec.cmdq_pa);
    EXPECT_EQ(cmdq->loc, nv::LibosMemoryRegionLoc::Sysmem);
    EXPECT_EQ(logrm->kind, nv::LibosMemoryRegionKind::Radix3);
    EXPECT_EQ(wpr2->pa, spec.wpr2_meta_fb_off);
    EXPECT_EQ(wpr2->loc, nv::LibosMemoryRegionLoc::Fb);

    // Reject duplicate region ID.
    auto dup = nv::GspLibosBootArgsAddRegion(&args, *cmdq);
    EXPECT_FALSE(dup.has_value());
    EXPECT_EQ(dup.error(), ErrorCode::AlreadyExists);

    // Reject unaligned PA, zero size, PA+size overflow.
    nv::LibosMemoryRegionInitArgument bad_reg = *cmdq;
    bad_reg.id8 = nv::kLibosRegionIdRmArgs;
    bad_reg.pa = 0x1001ull;
    EXPECT_FALSE(nv::GspLibosBootArgsAddRegion(&args, bad_reg).has_value());

    bad_reg.pa = ~u64{0} - 0xFFFull;
    bad_reg.size = 0x2000ull;
    EXPECT_FALSE(nv::GspLibosBootArgsAddRegion(&args, bad_reg).has_value());

    // Reject non-zero reserved pad byte and unterminated table on decode.
    page[26u] = 0x01u;
    EXPECT_FALSE(nv::GspLibosBootArgsDecode(page.data(), static_cast<u32>(page.size()), &decoded).has_value());
    page[26u] = 0x00u;

    std::vector<u8> unterminated(nv::kLibosMemRegionWireBytes, 0u);
    std::memcpy(unterminated.data(), page.data(), nv::kLibosMemRegionWireBytes);
    EXPECT_FALSE(
        nv::GspLibosBootArgsDecode(unterminated.data(), static_cast<u32>(unterminated.size()), &decoded).has_value());
}

// ===========================================================================
// 6. Concrete GSP-RM RPC command & event codecs + dual-queue transport
// ===========================================================================

void TestTypedRpcCodecs()
{
    u8 wire[2048u] = {};
    u32 wire_len = 0u;

    // 6a. GSP_SET_SYSTEM_INFO (Blackwell RTX 5070 Ti GB203).
    nv::GspRpcSetSystemInfo sys_in{};
    sys_in.gpu_phys_addr = 0xF4000000ull;
    sys_in.gpu_phys_fb_addr = 0x4000000000ull;
    sys_in.gpu_phys_inst_addr = 0x4400000000ull;
    sys_in.gpu_vram_size_bytes = 16ull * 1024ull * 1024ull * 1024ull;
    sys_in.nv_domain_bus_device_func = 0x0000000000000100ull;
    sys_in.pci_domain = 0u;
    sys_in.pci_vendor_id = 0x10DEu;
    sys_in.pci_device_id = 0x2C05u;
    sys_in.pci_subsys_vendor_id = 0x1462u;
    sys_in.pci_subsys_device_id = 0x5310u;
    sys_in.pci_bus = 1u;
    sys_in.pci_device = 0u;
    sys_in.pci_function = 0u;
    sys_in.pci_revision_id = 0xA1u;
    sys_in.iommu_enabled = 1u;
    sys_in.rebar_enabled = 1u;
    sys_in.max_pcie_link_speed = 5u;
    sys_in.max_pcie_link_width = 16u;
    sys_in.chip_arch = 0x1Bu;
    sys_in.chip_impl = 0x3u;

    ASSERT_TRUE(nv::GspRpcEncodeSetSystemInfo(sys_in, wire, static_cast<u32>(sizeof(wire)), &wire_len).has_value());
    EXPECT_EQ(wire_len, nv::kGspRpcSetSystemInfoWireBytes);
    nv::GspRpcSetSystemInfo sys_out{};
    ASSERT_TRUE(nv::GspRpcDecodeSetSystemInfo(wire, wire_len, &sys_out).has_value());
    EXPECT_EQ(sys_out.gpu_phys_fb_addr, sys_in.gpu_phys_fb_addr);
    EXPECT_EQ(sys_out.gpu_vram_size_bytes, sys_in.gpu_vram_size_bytes);
    EXPECT_EQ(sys_out.pci_device_id, static_cast<u16>(0x2C05u));
    EXPECT_EQ(sys_out.iommu_enabled, static_cast<u8>(1u));
    EXPECT_EQ(sys_out.max_pcie_link_speed, static_cast<u8>(5u));
    // Reject invalid bool byte & truncation.
    wire[56u] = 2u;
    EXPECT_FALSE(nv::GspRpcDecodeSetSystemInfo(wire, wire_len, &sys_out).has_value());
    EXPECT_FALSE(nv::GspRpcDecodeSetSystemInfo(wire, wire_len - 1u, &sys_out).has_value());

    // 6b. GSP_SET_REGISTRY (Dword + String + Binary).
    nv::GspRpcSetRegistry reg_in{};
    ASSERT_TRUE(nv::GspRegistryAddDword(&reg_in, "EnableGpuFirmware", 1u).has_value());
    ASSERT_TRUE(nv::GspRegistryAddString(&reg_in, "RmLogLevel", "verbose").has_value());
    const u8 bin_val[4] = {0xCAu, 0xFEu, 0xBAu, 0xBEu};
    ASSERT_TRUE(nv::GspRegistryAddBinary(&reg_in, "RmPolicyBlob", bin_val, 4u).has_value());

    ASSERT_TRUE(nv::GspRpcEncodeSetRegistry(reg_in, wire, static_cast<u32>(sizeof(wire)), &wire_len).has_value());
    nv::GspRpcSetRegistry reg_out{};
    ASSERT_TRUE(nv::GspRpcDecodeSetRegistry(wire, wire_len, &reg_out).has_value());
    EXPECT_EQ(reg_out.entry_count, 3u);
    EXPECT_STREQ(reg_out.entries[0].name, "EnableGpuFirmware");
    EXPECT_EQ(reg_out.entries[0].type, nv::GspRegistryValueType::Dword);
    EXPECT_EQ(reg_out.entries[0].dword_value, 1u);
    EXPECT_STREQ(reg_out.entries[1].name, "RmLogLevel");
    EXPECT_EQ(reg_out.entries[1].type, nv::GspRegistryValueType::String);
    EXPECT_STREQ(reinterpret_cast<const char*>(reg_out.entries[1].data), "verbose");
    EXPECT_STREQ(reg_out.entries[2].name, "RmPolicyBlob");
    EXPECT_EQ(reg_out.entries[2].type, nv::GspRegistryValueType::Binary);
    EXPECT_EQ(reg_out.entries[2].data_len, 4u);
    EXPECT_EQ(std::memcmp(reg_out.entries[2].data, bin_val, 4u), 0);
    // Reject corrupt entry offset pointing into header.
    StoreLe32Test(wire + 8u, 0u);
    EXPECT_FALSE(nv::GspRpcDecodeSetRegistry(wire, wire_len, &reg_out).has_value());

    // 6c. GSP_RM_ALLOC.
    nv::GspRpcRmAlloc alloc_in{};
    alloc_in.h_client = 0xC1D00001u;
    alloc_in.h_parent = 0xC1D00001u;
    alloc_in.h_object = 0x00800001u;
    alloc_in.h_class = 0x00000080u; // NV01_DEVICE_0
    alloc_in.status = 0u;
    alloc_in.params_size = 12u;
    for (u32 i = 0u; i < 12u; ++i)
        alloc_in.params[i] = static_cast<u8>(0x30u + i);
    ASSERT_TRUE(nv::GspRpcEncodeRmAlloc(alloc_in, wire, static_cast<u32>(sizeof(wire)), &wire_len).has_value());
    nv::GspRpcRmAlloc alloc_out{};
    ASSERT_TRUE(nv::GspRpcDecodeRmAlloc(wire, wire_len, &alloc_out).has_value());
    EXPECT_EQ(alloc_out.h_client, alloc_in.h_client);
    EXPECT_EQ(alloc_out.h_class, alloc_in.h_class);
    EXPECT_EQ(alloc_out.params_size, 12u);
    EXPECT_EQ(std::memcmp(alloc_out.params, alloc_in.params, 12u), 0);
    // Reject truncated params.
    EXPECT_FALSE(nv::GspRpcDecodeRmAlloc(wire, wire_len - 1u, &alloc_out).has_value());

    // 6d. GSP_RM_CONTROL.
    nv::GspRpcRmControl ctrl_in{};
    ctrl_in.h_client = 0xC1D00001u;
    ctrl_in.h_object = 0x20800001u;
    ctrl_in.cmd = 0x20800102u;
    ctrl_in.status = 0u;
    ctrl_in.flags = 0x00000001u;
    ctrl_in.params_size = 8u;
    StoreLe64Test(ctrl_in.params, 0x1122334455667788ull);
    ASSERT_TRUE(nv::GspRpcEncodeRmControl(ctrl_in, wire, static_cast<u32>(sizeof(wire)), &wire_len).has_value());
    nv::GspRpcRmControl ctrl_out{};
    ASSERT_TRUE(nv::GspRpcDecodeRmControl(wire, wire_len, &ctrl_out).has_value());
    EXPECT_EQ(ctrl_out.cmd, ctrl_in.cmd);
    EXPECT_EQ(ctrl_out.flags, ctrl_in.flags);
    EXPECT_EQ(ctrl_out.params_size, 8u);
    EXPECT_EQ(std::memcmp(ctrl_out.params, ctrl_in.params, 8u), 0);

    // 6e. GSP_RM_FREE.
    nv::GspRpcRmFree free_in{0xC1D00001u, 0xC1D00001u, 0x00800001u, 0u};
    ASSERT_TRUE(nv::GspRpcEncodeRmFree(free_in, wire, static_cast<u32>(sizeof(wire)), &wire_len).has_value());
    EXPECT_EQ(wire_len, nv::kGspRpcRmFreeWireBytes);
    nv::GspRpcRmFree free_out{};
    ASSERT_TRUE(nv::GspRpcDecodeRmFree(wire, wire_len, &free_out).has_value());
    EXPECT_EQ(free_out.h_object, free_in.h_object);
    EXPECT_FALSE(nv::GspRpcDecodeRmFree(wire, wire_len - 1u, &free_out).has_value());

    // 6f. GSP_INIT_DONE event.
    nv::GspRpcInitDone init_in{0u, 570u, 133u, 7u, 145000ull, 0x000000FFu, 0x3u};
    ASSERT_TRUE(nv::GspRpcEncodeInitDone(init_in, wire, static_cast<u32>(sizeof(wire)), &wire_len).has_value());
    EXPECT_EQ(wire_len, nv::kGspRpcInitDoneWireBytes);
    nv::GspRpcInitDone init_out{};
    ASSERT_TRUE(nv::GspRpcDecodeInitDone(wire, wire_len, &init_out).has_value());
    EXPECT_EQ(init_out.fw_version_major, 570u);
    EXPECT_EQ(init_out.gsp_init_time_us, 145000ull);
    EXPECT_EQ(init_out.active_engines_mask, 0xFFu);

    // 6g. GSP_POST_NOCAT_RECORD event (including control-byte sanitization).
    nv::GspRpcPostNocatRecord nocat_in{};
    nocat_in.error_code = 0x0000001Fu;
    nocat_in.severity = 2u;
    nocat_in.timestamp_ns = 9876543210ull;
    nocat_in.source_engine = 4u;
    const char diag_raw[] = "GSP-RM\nboot-ok";
    nocat_in.diag_len = static_cast<u32>(sizeof(diag_raw) - 1u);
    std::memcpy(nocat_in.diag, diag_raw, nocat_in.diag_len);
    ASSERT_TRUE(nv::GspRpcEncodePostNocatRecord(nocat_in, wire, static_cast<u32>(sizeof(wire)), &wire_len).has_value());
    nv::GspRpcPostNocatRecord nocat_out{};
    ASSERT_TRUE(nv::GspRpcDecodePostNocatRecord(wire, wire_len, &nocat_out).has_value());
    EXPECT_EQ(nocat_out.error_code, 0x1Fu);
    EXPECT_EQ(nocat_out.timestamp_ns, 9876543210ull);
    EXPECT_STREQ(nocat_out.diag, "GSP-RM?boot-ok"); // '\n' sanitized to '?'

    // 6h. GSP_RUN_CPU_SEQUENCER event (all 5 opcodes + invalid opcode rejection).
    nv::GspRpcRunCpuSequencer seq_in{};
    seq_in.cmd_index = 2u;
    seq_in.op_count = 5u;
    seq_in.ops[0] = {nv::GspSeqOpcode::RegWrite, 0x00110000u, 0xFFFFFFFFu, 0x00000001u, 0u};
    seq_in.ops[1] = {nv::GspSeqOpcode::RegModify, 0x00110004u, 0x000000FFu, 0x0000005Au, 0u};
    seq_in.ops[2] = {nv::GspSeqOpcode::RegPoll, 0x00110008u, 0x00000001u, 0x00000001u, 5000u};
    seq_in.ops[3] = {nv::GspSeqOpcode::DelayUs, 0u, 0u, 0u, 250u};
    seq_in.ops[4] = {nv::GspSeqOpcode::RegStore, 0x0011000Cu, 0u, 0u, 0u};
    ASSERT_TRUE(nv::GspRpcEncodeRunCpuSequencer(seq_in, wire, static_cast<u32>(sizeof(wire)), &wire_len).has_value());
    nv::GspRpcRunCpuSequencer seq_out{};
    ASSERT_TRUE(nv::GspRpcDecodeRunCpuSequencer(wire, wire_len, &seq_out).has_value());
    EXPECT_EQ(seq_out.op_count, 5u);
    EXPECT_EQ(seq_out.ops[2].opcode, nv::GspSeqOpcode::RegPoll);
    EXPECT_EQ(seq_out.ops[2].timeout_us, 5000u);
    EXPECT_EQ(seq_out.ops[3].opcode, nv::GspSeqOpcode::DelayUs);
    EXPECT_EQ(seq_out.ops[3].timeout_us, 250u);
    // Reject unknown opcode.
    StoreLe32Test(wire + nv::kGspRpcCpuSeqHeaderBytes, 99u);
    EXPECT_FALSE(nv::GspRpcDecodeRunCpuSequencer(wire, wire_len, &seq_out).has_value());

    // 6i. End-to-end dual-queue Host -> GSP cmdq + GSP -> Host msgq transport.
    QueueArena cmd_arena(8u, 0x3'0000'0000ull);
    QueueArena msg_arena(8u, 0x3'0010'0000ull);
    nv::GspDualQueue dq{};
    ASSERT_TRUE(nv::GspDualQueueInit(&dq, cmd_arena.dma, msg_arena.dma, 8u).has_value());

    ASSERT_TRUE(nv::GspRpcEncodeSetSystemInfo(sys_in, wire, static_cast<u32>(sizeof(wire)), &wire_len).has_value());
    ASSERT_TRUE(nv::GspMsgQueuePush(&dq.cmdq, nv::kGspRpcFnSetSystemInfo, nv::kGspRpcFlagCommand, 0u, wire, wire_len)
                    .has_value());

    ASSERT_TRUE(nv::GspRpcEncodeInitDone(init_in, wire, static_cast<u32>(sizeof(wire)), &wire_len).has_value());
    ASSERT_TRUE(
        nv::GspMsgQueuePush(&dq.msgq, nv::kGspRpcEvtInitDone, nv::kGspRpcFlagEvent, 0u, wire, wire_len).has_value());

    nv::GspRpcMessageHeader cmd_hdr{};
    u8 rx_wire[256u] = {};
    u32 rx_wire_len = 0u;
    ASSERT_TRUE(
        nv::GspMsgQueuePop(&dq.cmdq, &cmd_hdr, rx_wire, static_cast<u32>(sizeof(rx_wire)), &rx_wire_len).has_value());
    EXPECT_EQ(cmd_hdr.function, nv::kGspRpcFnSetSystemInfo);
    ASSERT_TRUE(nv::GspRpcDecodeSetSystemInfo(rx_wire, rx_wire_len, &sys_out).has_value());
    EXPECT_EQ(sys_out.pci_device_id, static_cast<u16>(0x2C05u));

    nv::GspRpcMessageHeader evt_hdr{};
    ASSERT_TRUE(
        nv::GspMsgQueuePop(&dq.msgq, &evt_hdr, rx_wire, static_cast<u32>(sizeof(rx_wire)), &rx_wire_len).has_value());
    EXPECT_EQ(evt_hdr.function, nv::kGspRpcEvtInitDone);
    EXPECT_EQ(evt_hdr.flags, nv::kGspRpcFlagEvent);
    ASSERT_TRUE(nv::GspRpcDecodeInitDone(rx_wire, rx_wire_len, &init_out).has_value());
    EXPECT_EQ(init_out.fw_version_major, 570u);
}

// ===========================================================================
// 7. Read-only `nvidia::Probe` [hw-probe] WPR2 summary & NvidiaGspSelfTest
// ===========================================================================

void TestNvidiaProbeWpr2AndSelfTest()
{
    struct ArchProbeCase
    {
        u32 boot42;
        u32 local_mem_reg;
        u64 expected_vram;
        const char* expected_arch_tag;
        u64 expected_rev;
    };

    const ArchProbeCase cases[4] = {
        {0x1B310000u, 0x0000010Au, 16ull * 1024ull * 1024ull * 1024ull, "GB203-blackwell", nv::kGspWpr2MetaRev2},
        {0x19200000u, 0x0000018Au, 24ull * 1024ull * 1024ull * 1024ull, "AD10x-ada", nv::kGspWpr2MetaRev1},
        {0x17200000u, 0x000000AAu, 10ull * 1024ull * 1024ull * 1024ull, "GA10x-ampere", nv::kGspWpr2MetaRev1},
        {0x16200000u, 0x0000008Au, 8ull * 1024ull * 1024ull * 1024ull, "TU10x-turing", nv::kGspWpr2MetaRev1},
    };

    for (const auto& tc : cases)
    {
        g_crypto_serial.clear();
        g_mock_bar1 = {};
        g_mock_bar1.address = 0x4000000000ull;
        g_mock_bar1.size = 256ull * 1024ull * 1024ull; // non-ReBAR BAR1; PFB local VRAM must win
        g_mock_bar1.is_64bit = true;

        std::vector<u8> mmio(0x110000u, 0u);
        StoreLe32Test(&mmio[static_cast<usize>(nv::kNvidiaRegPmcBoot0)], tc.boot42);
        StoreLe32Test(&mmio[static_cast<usize>(nv::kNvidiaRegPmcBoot42)], tc.boot42);
        StoreLe32Test(&mmio[static_cast<usize>(nv::kNvidiaRegPfbMmuLocalMemoryRange)], tc.local_mem_reg);
        const std::vector<u8> mmio_snapshot = mmio;

        gpu::GpuInfo g{};
        g.vendor_id = gpu::kVendorNvidia;
        g.device_id = 0x2C05u;
        g.vendor = "NVIDIA";
        g.mmio_virt = mmio.data();
        g.mmio_size = static_cast<u64>(mmio.size());

        nv::Probe(g);

        // Hardware-safety contract: ZERO bytes of MMIO written during Probe!
        EXPECT_EQ(std::memcmp(mmio.data(), mmio_snapshot.data(), mmio.size()), 0);
        EXPECT_TRUE(nv::HasWpr2Summary());
        const nv::GspWpr2Meta summary = nv::LastWpr2Summary();
        EXPECT_TRUE(nv::GspWpr2MetaValidate(summary).has_value());
        EXPECT_EQ(summary.fb_size, tc.expected_vram);
        EXPECT_EQ(summary.revision, tc.expected_rev);

        const std::string expected_prefix = std::string("[hw-probe] nvidia_wpr2 arch=") + tc.expected_arch_tag;
        EXPECT_TRUE(g_crypto_serial.find(expected_prefix) != std::string::npos);
    }

    // Verify NvidiaGspSelfTest preserves all legacy sentinels AND runs GspRpcSelfTest().
    g_crypto_serial.clear();
    g_mock_gpus.clear();
    nv::NvidiaGspSelfTest();
    EXPECT_TRUE(g_crypto_serial.find(
                    "[nvidia-gsp-selftest] PASS (rpc encode/decode, bounded ring, ring wrap, wpr layout, blackwell)") !=
                std::string::npos);
    EXPECT_TRUE(
        g_crypto_serial.find("[nvidia-gsp-rpc-selftest] PASS (msgq wrap, wpr2, radix3, libos args, rpc codecs)") !=
        std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[gpu/nvidia/gsp] no NVIDIA device — skipped") != std::string::npos);
}

} // namespace

int main()
{
    TestDualQueueFramingAndWrap();
    TestQueueHostileRejection();
    TestWpr2MetaLayouts();
    TestRadix3PageTables();
    TestLibosBootArgs();
    TestTypedRpcCodecs();
    TestNvidiaProbeWpr2AndSelfTest();
    return ::duetos_host_test::finish_main("nvidia_gsp_rpc_wave24");
}
