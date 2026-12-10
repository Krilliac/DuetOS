/*
 * DuetOS — NVIDIA GSP-RM RPC dual-queue framing, WPR2 metadata layout,
 * Radix-3 page-table builder, LibOS boot arguments, and typed RPC codecs:
 * implementation.
 *
 * Pure freestanding C++; zero GPU MMIO access and zero heap allocation.
 */

#include "drivers/gpu/nvidia_gsp_rpc.h"

#include "arch/x86_64/serial.h"

namespace duetos::drivers::gpu::nvidia
{

namespace
{

// ---------------------------------------------------------------------------
// Checked arithmetic & little-endian wire helpers (UBSan-clean, zero UB casts)
// ---------------------------------------------------------------------------

void StoreLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void StoreLe64(u8* p, u64 v)
{
    StoreLe32(p, static_cast<u32>(v & 0xFFFFFFFFull));
    StoreLe32(p + 4u, static_cast<u32>((v >> 32u) & 0xFFFFFFFFull));
}

u16 LoadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u));
}

u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 LoadLe64(const u8* p)
{
    const u64 lo = static_cast<u64>(LoadLe32(p));
    const u64 hi = static_cast<u64>(LoadLe32(p + 4u));
    return lo | (hi << 32u);
}

void ZeroBytes(u8* dst, u64 len)
{
    for (u64 i = 0u; i < len; ++i)
        dst[i] = 0u;
}

void CopyBytes(u8* dst, const u8* src, u64 len)
{
    for (u64 i = 0u; i < len; ++i)
        dst[i] = src[i];
}

bool AddCheckedU32(u32 a, u32 b, u32* out)
{
    if (a > (~u32{0} - b))
        return false;
    *out = a + b;
    return true;
}

bool AddCheckedU64(u64 a, u64 b, u64* out)
{
    if (a > (~u64{0} - b))
        return false;
    *out = a + b;
    return true;
}

bool AlignUpCheckedU64(u64 v, u64 align, u64* out)
{
    if (align == 0u || (align & (align - 1u)) != 0u)
        return false;
    const u64 mask = align - 1u;
    if (v > (~u64{0} - mask))
        return false;
    *out = (v + mask) & ~mask;
    return true;
}

u64 AlignDownU64(u64 v, u64 align)
{
    return v & ~(align - 1u);
}

bool IsAlignedU64(u64 v, u64 align)
{
    return align != 0u && (v & (align - 1u)) == 0u;
}

bool SpanFitsU32(u32 offset, u32 size, u32 total)
{
    if (offset > total)
        return false;
    return size <= (total - offset);
}

bool StrLenBounded(const char* s, u32 max_len, u32* out_len)
{
    if (s == nullptr)
        return false;
    for (u32 i = 0u; i < max_len; ++i)
    {
        if (s[i] == '\0')
        {
            *out_len = i;
            return true;
        }
    }
    return false;
}

bool ValidQueueHandle(const GspMsgQueue* q)
{
    if (q == nullptr || !q->initialized || q->dma.virt == nullptr || q->dma.phys == 0u)
        return false;
    if (!IsAlignedU64(q->dma.phys, kGspQueuePageSize))
        return false;
    if (q->msg_count < kGspQueueMinDataPages || q->msg_count > kGspQueueMaxDataPages)
        return false;
    const u64 total_pages = static_cast<u64>(kGspQueueHeaderPages) + static_cast<u64>(q->msg_count);
    const u64 required = total_pages * static_cast<u64>(kGspQueuePageSize);
    if (q->dma.bytes < required)
        return false;
    u64 phys_end = 0u;
    if (!AddCheckedU64(q->dma.phys, required, &phys_end))
        return false;
    return true;
}

u8* QueuePagePtr(const GspMsgQueue& q, u32 data_page_index)
{
    const u64 page_offset = static_cast<u64>(data_page_index) * static_cast<u64>(kGspQueuePageSize);
    const u64 byte_off = static_cast<u64>(kGspQueueEntryOffset) + page_offset;
    return static_cast<u8*>(q.dma.virt) + byte_off;
}

void StoreTxHeader(u8* base, const GspQueueTxHeader& hdr)
{
    StoreLe32(base + 0u, hdr.version);
    StoreLe32(base + 4u, hdr.size);
    StoreLe32(base + 8u, hdr.msg_size);
    StoreLe32(base + 12u, hdr.msg_count);
    StoreLe32(base + 16u, hdr.write_ptr);
    StoreLe32(base + 20u, hdr.flags);
    StoreLe32(base + 24u, hdr.rx_hdr_off);
    StoreLe32(base + 28u, hdr.entry_off);
}

GspQueueTxHeader LoadTxHeader(const u8* base)
{
    GspQueueTxHeader hdr{};
    hdr.version = LoadLe32(base + 0u);
    hdr.size = LoadLe32(base + 4u);
    hdr.msg_size = LoadLe32(base + 8u);
    hdr.msg_count = LoadLe32(base + 12u);
    hdr.write_ptr = LoadLe32(base + 16u);
    hdr.flags = LoadLe32(base + 20u);
    hdr.rx_hdr_off = LoadLe32(base + 24u);
    hdr.entry_off = LoadLe32(base + 28u);
    return hdr;
}

void StoreRxHeader(u8* base, const GspQueueRxHeader& hdr)
{
    StoreLe32(base + 0u, hdr.read_ptr);
    StoreLe32(base + 4u, hdr.flags);
    StoreLe32(base + 8u, hdr.reserved0);
    StoreLe32(base + 12u, hdr.reserved1);
}

GspQueueRxHeader LoadRxHeader(const u8* base)
{
    GspQueueRxHeader hdr{};
    hdr.read_ptr = LoadLe32(base + 0u);
    hdr.flags = LoadLe32(base + 4u);
    hdr.reserved0 = LoadLe32(base + 8u);
    hdr.reserved1 = LoadLe32(base + 12u);
    return hdr;
}

void StoreElementHeader(u8* dst, const GspMsgElementHeader& hdr)
{
    StoreLe64(dst + 0u, hdr.checksum);
    StoreLe32(dst + 8u, hdr.seq_num);
    StoreLe32(dst + 12u, hdr.elem_count);
    StoreLe32(dst + 16u, hdr.total_bytes);
    StoreLe32(dst + 20u, hdr.flags);
    StoreLe64(dst + 24u, hdr.reserved);
}

GspMsgElementHeader LoadElementHeader(const u8* src)
{
    GspMsgElementHeader hdr{};
    hdr.checksum = LoadLe64(src + 0u);
    hdr.seq_num = LoadLe32(src + 8u);
    hdr.elem_count = LoadLe32(src + 12u);
    hdr.total_bytes = LoadLe32(src + 16u);
    hdr.flags = LoadLe32(src + 20u);
    hdr.reserved = LoadLe64(src + 24u);
    return hdr;
}

void StoreRpcHeader(u8* dst, const GspRpcMessageHeader& hdr)
{
    StoreLe32(dst + 0u, hdr.signature);
    StoreLe32(dst + 4u, hdr.header_version);
    StoreLe32(dst + 8u, hdr.rpc_result);
    StoreLe32(dst + 12u, hdr.rpc_result_private);
    StoreLe32(dst + 16u, hdr.function);
    StoreLe32(dst + 20u, hdr.length);
    StoreLe32(dst + 24u, hdr.sequence);
    StoreLe32(dst + 28u, hdr.flags);
}

GspRpcMessageHeader LoadRpcHeader(const u8* src)
{
    GspRpcMessageHeader hdr{};
    hdr.signature = LoadLe32(src + 0u);
    hdr.header_version = LoadLe32(src + 4u);
    hdr.rpc_result = LoadLe32(src + 8u);
    hdr.rpc_result_private = LoadLe32(src + 12u);
    hdr.function = LoadLe32(src + 16u);
    hdr.length = LoadLe32(src + 20u);
    hdr.sequence = LoadLe32(src + 24u);
    hdr.flags = LoadLe32(src + 28u);
    return hdr;
}

::duetos::core::Result<void> ReadAndValidateQueueState(const GspMsgQueue& q, GspQueueTxHeader* out_tx,
                                                       GspQueueRxHeader* out_rx)
{
    if (!ValidQueueHandle(&q))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    mm::DmaSyncForCpu(q.dma, kGspQueueTxHdrOffset, kGspQueueTxHdrBytes);
    mm::DmaSyncForCpu(q.dma, kGspQueueRxHdrOffset, kGspQueueRxHdrBytes);

    const auto* base = static_cast<const u8*>(q.dma.virt);
    const GspQueueTxHeader tx = LoadTxHeader(base + kGspQueueTxHdrOffset);
    const GspQueueRxHeader rx = LoadRxHeader(base + kGspQueueRxHdrOffset);

    const u32 expected_size = (kGspQueueHeaderPages + q.msg_count) * kGspQueuePageSize;
    if (tx.version != kGspQueueVersion || tx.msg_size != kGspQueuePageSize || tx.msg_count != q.msg_count ||
        tx.size != expected_size || tx.rx_hdr_off != kGspQueueRxHdrOffset || tx.entry_off != kGspQueueEntryOffset ||
        tx.write_ptr >= q.msg_count || rx.read_ptr >= q.msg_count)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    *out_tx = tx;
    *out_rx = rx;
    return {};
}

u32 ComputeUsedPages(u32 write_ptr, u32 read_ptr, u32 msg_count)
{
    return (write_ptr + msg_count - read_ptr) % msg_count;
}

// Validate the message sitting at `read_ptr` across all wrapped pages and verify its 64-bit XOR checksum.
::duetos::core::Result<void> InspectFrontMessage(const GspMsgQueue& q, u32 read_ptr, u32 used_pages,
                                                 GspMsgElementHeader* out_elem, GspRpcMessageHeader* out_rpc)
{
    if (used_pages == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    const u64 first_off =
        static_cast<u64>(kGspQueueEntryOffset) + static_cast<u64>(read_ptr) * static_cast<u64>(kGspQueuePageSize);
    mm::DmaSyncForCpu(q.dma, first_off, kGspQueuePageSize);

    const u8* first_page = QueuePagePtr(q, read_ptr);
    const GspMsgElementHeader elem = LoadElementHeader(first_page);
    const GspRpcMessageHeader rpc = LoadRpcHeader(first_page + kGspMsgElemHeaderBytes);

    if (elem.reserved != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    if (elem.total_bytes < kGspMsgFrameHeaderBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u32 max_ring_bytes = (q.msg_count - 1u) * kGspQueuePageSize;
    const u32 max_msg_bytes = kGspQueueMaxMsgPages * kGspQueuePageSize;
    const u32 max_bytes = (max_ring_bytes < max_msg_bytes) ? max_ring_bytes : max_msg_bytes;
    if (elem.total_bytes > max_bytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u32 expected_pages = (elem.total_bytes + (kGspQueuePageSize - 1u)) / kGspQueuePageSize;
    if (elem.elem_count == 0u || elem.elem_count != expected_pages || elem.elem_count > used_pages)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    if (rpc.signature != kGspRpcSignatureValid || rpc.header_version != kGspRpcHeaderVersion)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u32 expected_rpc_len = elem.total_bytes - kGspMsgElemHeaderBytes;
    if (rpc.length != expected_rpc_len || rpc.length < kGspRpcMsgHeaderBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    if (q.enforce_seq_monotonic && elem.seq_num != q.next_rx_seq)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    // Compute 64-bit XOR checksum over header (checksum field = 0) + payload across wrapped pages.
    u8 hdr_zeroed[kGspMsgFrameHeaderBytes] = {};
    CopyBytes(hdr_zeroed, first_page, kGspMsgFrameHeaderBytes);
    ZeroBytes(hdr_zeroed, 8u); // checksum field sits at [0..7]
    u64 computed = GspRpcComputeChecksum64(hdr_zeroed, kGspMsgFrameHeaderBytes, 0u);

    u32 remaining = elem.total_bytes - kGspMsgFrameHeaderBytes;
    const u32 first_cap = kGspQueuePageSize - kGspMsgFrameHeaderBytes;
    const u32 first_payload = (remaining < first_cap) ? remaining : first_cap;
    if (first_payload > 0u)
    {
        computed = GspRpcComputeChecksum64(first_page + kGspMsgFrameHeaderBytes, first_payload, computed);
        remaining -= first_payload;
    }

    for (u32 p = 1u; p < elem.elem_count; ++p)
    {
        const u32 ring_idx = (read_ptr + p) % q.msg_count;
        const u64 page_off =
            static_cast<u64>(kGspQueueEntryOffset) + static_cast<u64>(ring_idx) * static_cast<u64>(kGspQueuePageSize);
        mm::DmaSyncForCpu(q.dma, page_off, kGspQueuePageSize);
        const u8* page = QueuePagePtr(q, ring_idx);
        const u32 chunk = (remaining < kGspQueuePageSize) ? remaining : kGspQueuePageSize;
        if (chunk > 0u)
        {
            computed = GspRpcComputeChecksum64(page, chunk, computed);
            remaining -= chunk;
        }
    }

    if (remaining != 0u || computed != elem.checksum)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    *out_elem = elem;
    *out_rpc = rpc;
    return {};
}

bool ValidWpr2Arch(u32 arch_val)
{
    return arch_val >= static_cast<u32>(GspWpr2Arch::Turing) && arch_val <= static_cast<u32>(GspWpr2Arch::Blackwell);
}

bool ValidLibosRegion(const LibosMemoryRegionInitArgument& r)
{
    if (r.id8 == 0u || r.size == 0u)
        return false;
    if (!IsAlignedU64(r.pa, kGspQueuePageSize) || !IsAlignedU64(r.size, kGspQueuePageSize))
        return false;
    u64 end_pa = 0u;
    if (!AddCheckedU64(r.pa, r.size, &end_pa))
        return false;
    const u8 kind_v = static_cast<u8>(r.kind);
    const u8 loc_v = static_cast<u8>(r.loc);
    if (kind_v != static_cast<u8>(LibosMemoryRegionKind::Contiguous) &&
        kind_v != static_cast<u8>(LibosMemoryRegionKind::Radix3))
    {
        return false;
    }
    if (loc_v != static_cast<u8>(LibosMemoryRegionLoc::Sysmem) && loc_v != static_cast<u8>(LibosMemoryRegionLoc::Fb) &&
        loc_v != static_cast<u8>(LibosMemoryRegionLoc::Prf))
    {
        return false;
    }
    for (u32 i = 0u; i < 6u; ++i)
    {
        if (r.reserved[i] != 0u)
            return false;
    }
    return true;
}

bool ValidSeqOpcode(u32 raw)
{
    return raw <= static_cast<u32>(GspSeqOpcode::RegStore);
}

} // namespace

// ===========================================================================
// 1. GSP Dual-Queue (`GspMsgQueue`) implementation
// ===========================================================================

u64 GspRpcComputeChecksum64(const u8* data, u64 len, u64 seed)
{
    if (data == nullptr || len == 0u)
        return seed;

    u64 acc = seed;
    u64 offset = 0u;
    while (offset + 8u <= len)
    {
        acc ^= LoadLe64(data + offset);
        offset += 8u;
    }
    if (offset < len)
    {
        u64 tail = 0u;
        const u64 rem = len - offset;
        for (u64 i = 0u; i < rem; ++i)
            tail |= static_cast<u64>(data[offset + i]) << (i * 8u);
        acc ^= tail;
    }
    return acc;
}

::duetos::core::Result<u64> GspMsgQueueRequiredBytes(u32 msg_count)
{
    if (msg_count < kGspQueueMinDataPages || msg_count > kGspQueueMaxDataPages)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u64 total_pages = static_cast<u64>(kGspQueueHeaderPages) + static_cast<u64>(msg_count);
    return total_pages * static_cast<u64>(kGspQueuePageSize);
}

::duetos::core::Result<void> GspQueueBuildPteTable(u64 base_phys, u32 total_pages, GspQueuePteTable* out_table)
{
    if (out_table == nullptr || base_phys == 0u || !IsAlignedU64(base_phys, kGspQueuePageSize) || total_pages == 0u ||
        total_pages > kGspQueueMaxTotalPages)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    const u64 total_bytes = static_cast<u64>(total_pages) * static_cast<u64>(kGspQueuePageSize);
    u64 end_phys = 0u;
    if (!AddCheckedU64(base_phys, total_bytes, &end_phys))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    *out_table = {};
    out_table->page_count = total_pages;
    for (u32 i = 0u; i < total_pages; ++i)
        out_table->ptes[i] = base_phys + static_cast<u64>(i) * static_cast<u64>(kGspQueuePageSize);
    return {};
}

::duetos::core::Result<void> GspQueueBuildPteTableScatter(const u64* page_phys, u32 total_pages,
                                                          GspQueuePteTable* out_table)
{
    if (page_phys == nullptr || out_table == nullptr || total_pages == 0u || total_pages > kGspQueueMaxTotalPages)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    *out_table = {};
    out_table->page_count = total_pages;
    for (u32 i = 0u; i < total_pages; ++i)
    {
        const u64 pa = page_phys[i];
        u64 end_pa = 0u;
        if (pa == 0u || !IsAlignedU64(pa, kGspQueuePageSize) || !AddCheckedU64(pa, kGspQueuePageSize, &end_pa))
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        out_table->ptes[i] = pa;
    }
    return {};
}

::duetos::core::Result<void> GspQueueValidatePteTable(const GspQueuePteTable& table, u32 expected_pages)
{
    if (expected_pages == 0u || expected_pages > kGspQueueMaxTotalPages)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (table.page_count != expected_pages || table.reserved != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    for (u32 i = 0u; i < expected_pages; ++i)
    {
        const u64 pa = table.ptes[i];
        u64 end_pa = 0u;
        if (pa == 0u || !IsAlignedU64(pa, kGspQueuePageSize) || !AddCheckedU64(pa, kGspQueuePageSize, &end_pa))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    return {};
}

::duetos::core::Result<void> GspMsgQueueInit(GspMsgQueue* queue, const mm::DmaBuffer& dma, u32 msg_count)
{
    if (queue == nullptr || dma.virt == nullptr || dma.phys == 0u || !IsAlignedU64(dma.phys, kGspQueuePageSize))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    auto req = GspMsgQueueRequiredBytes(msg_count);
    if (!req.has_value())
        return ::duetos::core::Err{req.error()};
    const u64 required_bytes = req.value();
    if (dma.bytes < required_bytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    u64 phys_end = 0u;
    if (!AddCheckedU64(dma.phys, required_bytes, &phys_end))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    const u32 total_pages = kGspQueueHeaderPages + msg_count;
    GspQueuePteTable pte_table{};
    auto pte_res = GspQueueBuildPteTable(dma.phys, total_pages, &pte_table);
    if (!pte_res.has_value())
        return ::duetos::core::Err{pte_res.error()};

    auto* base = static_cast<u8*>(dma.virt);
    ZeroBytes(base, required_bytes);

    GspQueueTxHeader tx{};
    tx.version = kGspQueueVersion;
    tx.size = static_cast<u32>(required_bytes);
    tx.msg_size = kGspQueuePageSize;
    tx.msg_count = msg_count;
    tx.write_ptr = 0u;
    tx.flags = 0u;
    tx.rx_hdr_off = kGspQueueRxHdrOffset;
    tx.entry_off = kGspQueueEntryOffset;
    StoreTxHeader(base + kGspQueueTxHdrOffset, tx);

    // Embed PTE array in page 0 at kGspQueuePteTableOffset.
    for (u32 i = 0u; i < total_pages; ++i)
        StoreLe64(base + kGspQueuePteTableOffset + static_cast<u64>(i) * 8u, pte_table.ptes[i]);

    GspQueueRxHeader rx{};
    rx.read_ptr = 0u;
    StoreRxHeader(base + kGspQueueRxHdrOffset, rx);

    mm::DmaSyncForDevice(dma, 0u, required_bytes);

    *queue = {};
    queue->dma = dma;
    queue->msg_count = msg_count;
    queue->next_tx_seq = 0u;
    queue->next_rx_seq = 0u;
    queue->initialized = true;
    queue->enforce_seq_monotonic = true;
    return {};
}

::duetos::core::Result<void> GspMsgQueueReadTxHeader(const GspMsgQueue& queue, GspQueueTxHeader* out)
{
    if (out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    GspQueueTxHeader tx{};
    GspQueueRxHeader rx{};
    auto r = ReadAndValidateQueueState(queue, &tx, &rx);
    if (!r.has_value())
        return ::duetos::core::Err{r.error()};
    *out = tx;
    return {};
}

::duetos::core::Result<void> GspMsgQueueReadRxHeader(const GspMsgQueue& queue, GspQueueRxHeader* out)
{
    if (out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    GspQueueTxHeader tx{};
    GspQueueRxHeader rx{};
    auto r = ReadAndValidateQueueState(queue, &tx, &rx);
    if (!r.has_value())
        return ::duetos::core::Err{r.error()};
    *out = rx;
    return {};
}

::duetos::core::Result<void> GspMsgQueueReadPteTable(const GspMsgQueue& queue, GspQueuePteTable* out)
{
    if (out == nullptr || !ValidQueueHandle(&queue))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 total_pages = kGspQueueHeaderPages + queue.msg_count;
    mm::DmaSyncForCpu(queue.dma, kGspQueuePteTableOffset, static_cast<u64>(total_pages) * 8u);

    const auto* base = static_cast<const u8*>(queue.dma.virt);
    *out = {};
    out->page_count = total_pages;
    for (u32 i = 0u; i < total_pages; ++i)
        out->ptes[i] = LoadLe64(base + kGspQueuePteTableOffset + static_cast<u64>(i) * 8u);

    return GspQueueValidatePteTable(*out, total_pages);
}

::duetos::core::Result<u32> GspMsgQueueUsedPages(const GspMsgQueue& queue)
{
    GspQueueTxHeader tx{};
    GspQueueRxHeader rx{};
    auto r = ReadAndValidateQueueState(queue, &tx, &rx);
    if (!r.has_value())
        return ::duetos::core::Err{r.error()};
    return ComputeUsedPages(tx.write_ptr, rx.read_ptr, queue.msg_count);
}

::duetos::core::Result<u32> GspMsgQueueFreePages(const GspMsgQueue& queue)
{
    auto used = GspMsgQueueUsedPages(queue);
    if (!used.has_value())
        return ::duetos::core::Err{used.error()};
    return (queue.msg_count - 1u) - used.value();
}

::duetos::core::Result<void> GspMsgQueuePush(GspMsgQueue* queue, u32 function, u32 rpc_flags, u32 rpc_result,
                                             const u8* payload, u32 payload_len, u32* out_seq)
{
    if (queue == nullptr || (payload == nullptr && payload_len != 0u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    GspQueueTxHeader tx{};
    GspQueueRxHeader rx{};
    auto st = ReadAndValidateQueueState(*queue, &tx, &rx);
    if (!st.has_value())
        return ::duetos::core::Err{st.error()};

    u32 total_bytes = 0u;
    if (!AddCheckedU32(kGspMsgFrameHeaderBytes, payload_len, &total_bytes))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    const u32 max_pages =
        ((queue->msg_count - 1u) < kGspQueueMaxMsgPages) ? (queue->msg_count - 1u) : kGspQueueMaxMsgPages;
    const u32 max_bytes = max_pages * kGspQueuePageSize;
    if (total_bytes > max_bytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    const u32 pages_needed = (total_bytes + (kGspQueuePageSize - 1u)) / kGspQueuePageSize;
    const u32 used = ComputeUsedPages(tx.write_ptr, rx.read_ptr, queue->msg_count);
    const u32 free_pages = (queue->msg_count - 1u) - used;
    if (pages_needed > free_pages)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};

    const u32 seq = queue->next_tx_seq;

    GspMsgElementHeader elem{};
    elem.checksum = 0u;
    elem.seq_num = seq;
    elem.elem_count = pages_needed;
    elem.total_bytes = total_bytes;
    elem.flags = (pages_needed > 1u) ? kGspMsgFlagMultiPage : kGspMsgFlagNone;
    elem.reserved = 0u;

    GspRpcMessageHeader rpc{};
    rpc.signature = kGspRpcSignatureValid;
    rpc.header_version = kGspRpcHeaderVersion;
    rpc.rpc_result = rpc_result;
    rpc.rpc_result_private = 0u;
    rpc.function = function;
    rpc.length = kGspRpcMsgHeaderBytes + payload_len;
    rpc.sequence = seq;
    rpc.flags = rpc_flags;

    u8 frame_hdr[kGspMsgFrameHeaderBytes] = {};
    StoreElementHeader(frame_hdr, elem);
    StoreRpcHeader(frame_hdr + kGspMsgElemHeaderBytes, rpc);

    u64 csum = GspRpcComputeChecksum64(frame_hdr, kGspMsgFrameHeaderBytes, 0u);
    if (payload_len > 0u)
        csum = GspRpcComputeChecksum64(payload, payload_len, csum);
    elem.checksum = csum;
    StoreLe64(frame_hdr, csum);

    // Split across `pages_needed` 4 KiB ring pages, wrapping at `msg_count`.
    u32 src_off = 0u;
    for (u32 p = 0u; p < pages_needed; ++p)
    {
        const u32 ring_idx = (tx.write_ptr + p) % queue->msg_count;
        u8* dst_page = QueuePagePtr(*queue, ring_idx);
        u32 dst_off = 0u;

        if (p == 0u)
        {
            CopyBytes(dst_page, frame_hdr, kGspMsgFrameHeaderBytes);
            dst_off = kGspMsgFrameHeaderBytes;
        }

        const u32 page_space = kGspQueuePageSize - dst_off;
        const u32 rem = payload_len - src_off;
        const u32 chunk = (rem < page_space) ? rem : page_space;
        if (chunk > 0u)
        {
            CopyBytes(dst_page + dst_off, payload + src_off, chunk);
            src_off += chunk;
            dst_off += chunk;
        }
        if (dst_off < kGspQueuePageSize)
            ZeroBytes(dst_page + dst_off, kGspQueuePageSize - dst_off);

        const u64 page_off =
            static_cast<u64>(kGspQueueEntryOffset) + static_cast<u64>(ring_idx) * static_cast<u64>(kGspQueuePageSize);
        mm::DmaSyncForDevice(queue->dma, page_off, kGspQueuePageSize);
    }

    tx.write_ptr = (tx.write_ptr + pages_needed) % queue->msg_count;
    StoreTxHeader(static_cast<u8*>(queue->dma.virt) + kGspQueueTxHdrOffset, tx);
    mm::DmaSyncForDevice(queue->dma, kGspQueueTxHdrOffset, kGspQueueTxHdrBytes);

    queue->next_tx_seq = seq + 1u;
    if (out_seq != nullptr)
        *out_seq = seq;
    return {};
}

::duetos::core::Result<void> GspMsgQueuePeek(const GspMsgQueue& queue, GspMsgElementHeader* out_elem,
                                             GspRpcMessageHeader* out_rpc)
{
    if (out_elem == nullptr || out_rpc == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    GspQueueTxHeader tx{};
    GspQueueRxHeader rx{};
    auto st = ReadAndValidateQueueState(queue, &tx, &rx);
    if (!st.has_value())
        return ::duetos::core::Err{st.error()};

    const u32 used = ComputeUsedPages(tx.write_ptr, rx.read_ptr, queue.msg_count);
    return InspectFrontMessage(queue, rx.read_ptr, used, out_elem, out_rpc);
}

::duetos::core::Result<void> GspMsgQueuePop(GspMsgQueue* queue, GspRpcMessageHeader* out_rpc, u8* payload_out,
                                            u32 payload_capacity, u32* out_payload_len, GspMsgElementHeader* out_elem)
{
    if (queue == nullptr || out_rpc == nullptr || out_payload_len == nullptr ||
        (payload_out == nullptr && payload_capacity != 0u))
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    GspQueueTxHeader tx{};
    GspQueueRxHeader rx{};
    auto st = ReadAndValidateQueueState(*queue, &tx, &rx);
    if (!st.has_value())
        return ::duetos::core::Err{st.error()};

    const u32 used = ComputeUsedPages(tx.write_ptr, rx.read_ptr, queue->msg_count);
    GspMsgElementHeader elem{};
    GspRpcMessageHeader rpc{};
    auto insp = InspectFrontMessage(*queue, rx.read_ptr, used, &elem, &rpc);
    if (!insp.has_value())
        return ::duetos::core::Err{insp.error()};

    const u32 payload_len = elem.total_bytes - kGspMsgFrameHeaderBytes;
    *out_payload_len = payload_len;
    if (payload_len > payload_capacity || (payload_len != 0u && payload_out == nullptr))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    // Reassemble payload linearly from wrapped 4 KiB pages.
    u32 dst_off = 0u;
    for (u32 p = 0u; p < elem.elem_count && dst_off < payload_len; ++p)
    {
        const u32 ring_idx = (rx.read_ptr + p) % queue->msg_count;
        const u8* src_page = QueuePagePtr(*queue, ring_idx);
        const u32 src_start = (p == 0u) ? kGspMsgFrameHeaderBytes : 0u;
        const u32 page_avail = kGspQueuePageSize - src_start;
        const u32 rem = payload_len - dst_off;
        const u32 chunk = (rem < page_avail) ? rem : page_avail;
        CopyBytes(payload_out + dst_off, src_page + src_start, chunk);
        dst_off += chunk;
    }

    *out_rpc = rpc;
    if (out_elem != nullptr)
        *out_elem = elem;

    rx.read_ptr = (rx.read_ptr + elem.elem_count) % queue->msg_count;
    StoreRxHeader(static_cast<u8*>(queue->dma.virt) + kGspQueueRxHdrOffset, rx);
    mm::DmaSyncForDevice(queue->dma, kGspQueueRxHdrOffset, kGspQueueRxHdrBytes);

    queue->next_rx_seq = elem.seq_num + 1u;
    return {};
}

::duetos::core::Result<void> GspDualQueueInit(GspDualQueue* dual, const mm::DmaBuffer& cmdq_dma,
                                              const mm::DmaBuffer& msgq_dma, u32 msg_count)
{
    if (dual == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    auto c = GspMsgQueueInit(&dual->cmdq, cmdq_dma, msg_count);
    if (!c.has_value())
        return ::duetos::core::Err{c.error()};
    auto m = GspMsgQueueInit(&dual->msgq, msgq_dma, msg_count);
    if (!m.has_value())
        return ::duetos::core::Err{m.error()};
    return {};
}

// ===========================================================================
// 2. WPR2 metadata, Radix-3 page tables, & LibOS boot arguments
// ===========================================================================

u64 GspWpr2DefaultHeapBytes(GspWpr2Arch arch)
{
    switch (arch)
    {
    case GspWpr2Arch::Turing:
        return 64ull * 1024ull * 1024ull;
    case GspWpr2Arch::Ampere:
        return 64ull * 1024ull * 1024ull;
    case GspWpr2Arch::Ada:
        return 80ull * 1024ull * 1024ull;
    case GspWpr2Arch::Hopper:
        return 128ull * 1024ull * 1024ull;
    case GspWpr2Arch::Blackwell:
        return 128ull * 1024ull * 1024ull;
    case GspWpr2Arch::Unknown:
    default:
        return 0ull;
    }
}

::duetos::core::Result<void> GspComputeWpr2Meta(const GspWpr2Config& cfg, GspWpr2Meta* out)
{
    if (out == nullptr || !ValidWpr2Arch(static_cast<u32>(cfg.arch)) || cfg.fb_size == 0u || cfg.gsp_fw_size == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    if (cfg.sysmem_radix3_elf_pa != 0u && !IsAlignedU64(cfg.sysmem_radix3_elf_pa, kGspQueuePageSize))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (cfg.sysmem_boot_args_pa != 0u && !IsAlignedU64(cfg.sysmem_boot_args_pa, kGspQueuePageSize))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u64 raw_tail = (cfg.reserved_tail_size != 0u) ? cfg.reserved_tail_size : kGspWpr2ReservedTailDefaultBytes;
    const u64 raw_frts = (cfg.frts_size != 0u) ? cfg.frts_size : kGspWpr2FrtsDefaultBytes;
    const u64 raw_boot = (cfg.bootloader_size != 0u) ? cfg.bootloader_size : kGspWpr2BootloaderDefaultBytes;
    const u64 raw_heap = (cfg.heap_size_override != 0u) ? cfg.heap_size_override : GspWpr2DefaultHeapBytes(cfg.arch);

    u64 tail_size = 0u;
    u64 frts_size = 0u;
    u64 boot_size = 0u;
    u64 fw_size = 0u;
    u64 heap_size = 0u;
    u64 vgpu_size = 0u;
    if (!AlignUpCheckedU64(raw_tail, kGspWpr2Align, &tail_size) ||
        !AlignUpCheckedU64(raw_frts, kGspWpr2Align, &frts_size) ||
        !AlignUpCheckedU64(raw_boot, kGspQueuePageSize, &boot_size) ||
        !AlignUpCheckedU64(cfg.gsp_fw_size, kGspWpr2ElfAlign, &fw_size) ||
        !AlignUpCheckedU64(raw_heap, kGspWpr2HeapAlign, &heap_size))
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
    }
    if (cfg.vgpu_partition_size != 0u)
    {
        if (!AlignUpCheckedU64(cfg.vgpu_partition_size, kGspWpr2HeapAlign, &vgpu_size))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
    }

    const u64 aligned_fb = AlignDownU64(cfg.fb_size, kGspWpr2Align);
    if (aligned_fb <= tail_size)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u64 cursor = AlignDownU64(aligned_fb - tail_size, kGspWpr2Align);
    const u64 wpr_end = cursor;

    // 1. FRTS (128 KiB aligned).
    if (cursor <= frts_size)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    cursor = AlignDownU64(cursor - frts_size, kGspWpr2Align);
    const u64 frts_off = cursor;

    // 2. GSP-RM bootloader (4 KiB aligned).
    if (cursor <= boot_size)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    cursor = AlignDownU64(cursor - boot_size, kGspQueuePageSize);
    const u64 boot_off = cursor;

    // 3. GSP-RM ELF image (64 KiB aligned).
    if (cursor <= fw_size)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    cursor = AlignDownU64(cursor - fw_size, kGspWpr2ElfAlign);
    const u64 fw_off = cursor;

    // 4. GspWpr2Meta page (4 KiB aligned).
    if (cursor <= kGspWpr2MetaPageBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    cursor = AlignDownU64(cursor - kGspWpr2MetaPageBytes, kGspQueuePageSize);
    const u64 meta_off = cursor;

    // 5. GSP-RM heap (1 MiB aligned).
    if (cursor <= heap_size)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    cursor = AlignDownU64(cursor - heap_size, kGspWpr2HeapAlign);
    const u64 heap_off = cursor;

    // 6. Optional vGPU / SR-IOV partition (1 MiB aligned).
    u64 vgpu_off = 0u;
    if (vgpu_size != 0u)
    {
        if (cursor <= vgpu_size)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        cursor = AlignDownU64(cursor - vgpu_size, kGspWpr2HeapAlign);
        vgpu_off = cursor;
    }

    // 7. WPR2 start (128 KiB aligned).
    const u64 wpr_start = AlignDownU64(cursor, kGspWpr2Align);

    // 8. Non-WPR heap immediately below WPR2 (leave non-zero low VRAM below it).
    if (wpr_start <= kGspWpr2NonWprHeapDefaultBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u64 non_wpr_off = AlignDownU64(wpr_start - kGspWpr2NonWprHeapDefaultBytes, kGspWpr2HeapAlign);
    if (non_wpr_off == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    GspWpr2Meta meta{};
    meta.magic = kGspWpr2MetaMagic;
    meta.revision =
        (cfg.arch == GspWpr2Arch::Hopper || cfg.arch == GspWpr2Arch::Blackwell) ? kGspWpr2MetaRev2 : kGspWpr2MetaRev1;
    meta.sysmem_addr_of_radix3_elf = cfg.sysmem_radix3_elf_pa;
    meta.size_of_radix3_elf = cfg.gsp_fw_size;
    meta.sysmem_addr_of_boot_args = cfg.sysmem_boot_args_pa;
    meta.size_of_bootloader = boot_size;
    meta.size_of_signature = cfg.signature_size;
    meta.fb_size = cfg.fb_size;
    meta.gsp_fw_wpr_start = wpr_start;
    meta.gsp_fw_wpr_end = wpr_end;
    meta.frts_offset = frts_off;
    meta.frts_size = frts_size;
    meta.boot_bin_offset = boot_off;
    meta.boot_bin_size = boot_size;
    meta.gsp_fw_offset = fw_off;
    meta.gsp_fw_size = fw_size;
    meta.gsp_fw_wpr_meta_offset = meta_off;
    meta.gsp_fw_wpr_meta_size = kGspWpr2MetaPageBytes;
    meta.gsp_fw_heap_offset = heap_off;
    meta.gsp_fw_heap_size = heap_size;
    meta.vgpu_partition_offset = vgpu_off;
    meta.vgpu_partition_size = vgpu_size;
    meta.non_wpr_heap_offset = non_wpr_off;
    meta.non_wpr_heap_size = kGspWpr2NonWprHeapDefaultBytes;
    meta.arch = static_cast<u32>(cfg.arch);
    meta.verified = 0u;

    auto val = GspWpr2MetaValidate(meta);
    if (!val.has_value())
        return ::duetos::core::Err{val.error()};

    *out = meta;
    return {};
}

::duetos::core::Result<void> GspWpr2MetaValidate(const GspWpr2Meta& meta)
{
    if (meta.magic != kGspWpr2MetaMagic)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    if (!ValidWpr2Arch(meta.arch))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u64 expected_rev =
        (meta.arch == static_cast<u32>(GspWpr2Arch::Hopper) || meta.arch == static_cast<u32>(GspWpr2Arch::Blackwell))
            ? kGspWpr2MetaRev2
            : kGspWpr2MetaRev1;
    if (meta.revision != expected_rev)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    if (meta.fb_size == 0u || meta.gsp_fw_wpr_start >= meta.gsp_fw_wpr_end || meta.gsp_fw_wpr_end > meta.fb_size)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    if (!IsAlignedU64(meta.gsp_fw_wpr_start, kGspWpr2Align) || !IsAlignedU64(meta.gsp_fw_wpr_end, kGspWpr2Align) ||
        !IsAlignedU64(meta.frts_offset, kGspWpr2Align) || !IsAlignedU64(meta.frts_size, kGspWpr2Align) ||
        !IsAlignedU64(meta.boot_bin_offset, kGspQueuePageSize) ||
        !IsAlignedU64(meta.boot_bin_size, kGspQueuePageSize) || !IsAlignedU64(meta.gsp_fw_offset, kGspWpr2ElfAlign) ||
        !IsAlignedU64(meta.gsp_fw_size, kGspWpr2ElfAlign) ||
        !IsAlignedU64(meta.gsp_fw_wpr_meta_offset, kGspQueuePageSize) ||
        meta.gsp_fw_wpr_meta_size != kGspWpr2MetaPageBytes ||
        !IsAlignedU64(meta.gsp_fw_heap_offset, kGspWpr2HeapAlign) ||
        !IsAlignedU64(meta.gsp_fw_heap_size, kGspWpr2HeapAlign) ||
        !IsAlignedU64(meta.non_wpr_heap_offset, kGspWpr2HeapAlign) ||
        !IsAlignedU64(meta.non_wpr_heap_size, kGspWpr2HeapAlign))
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    if (meta.frts_size == 0u || meta.boot_bin_size == 0u || meta.gsp_fw_size == 0u || meta.gsp_fw_heap_size == 0u ||
        meta.non_wpr_heap_size == 0u)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    u64 non_wpr_end = 0u;
    u64 heap_end = 0u;
    u64 meta_end = 0u;
    u64 fw_end = 0u;
    u64 boot_end = 0u;
    u64 frts_end = 0u;
    if (!AddCheckedU64(meta.non_wpr_heap_offset, meta.non_wpr_heap_size, &non_wpr_end) ||
        !AddCheckedU64(meta.gsp_fw_heap_offset, meta.gsp_fw_heap_size, &heap_end) ||
        !AddCheckedU64(meta.gsp_fw_wpr_meta_offset, meta.gsp_fw_wpr_meta_size, &meta_end) ||
        !AddCheckedU64(meta.gsp_fw_offset, meta.gsp_fw_size, &fw_end) ||
        !AddCheckedU64(meta.boot_bin_offset, meta.boot_bin_size, &boot_end) ||
        !AddCheckedU64(meta.frts_offset, meta.frts_size, &frts_end))
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    if (meta.non_wpr_heap_offset == 0u || non_wpr_end > meta.gsp_fw_wpr_start)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    if (meta.vgpu_partition_size != 0u)
    {
        u64 vgpu_end = 0u;
        if (!IsAlignedU64(meta.vgpu_partition_offset, kGspWpr2HeapAlign) ||
            !IsAlignedU64(meta.vgpu_partition_size, kGspWpr2HeapAlign) ||
            !AddCheckedU64(meta.vgpu_partition_offset, meta.vgpu_partition_size, &vgpu_end))
        {
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        if (meta.vgpu_partition_offset < meta.gsp_fw_wpr_start || vgpu_end > meta.gsp_fw_heap_offset)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    else
    {
        if (meta.vgpu_partition_offset != 0u || meta.gsp_fw_heap_offset < meta.gsp_fw_wpr_start)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    if (heap_end > meta.gsp_fw_wpr_meta_offset || meta_end > meta.gsp_fw_offset || fw_end > meta.boot_bin_offset ||
        boot_end > meta.frts_offset || frts_end > meta.gsp_fw_wpr_end)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    return {};
}

::duetos::core::Result<void> GspWpr2MetaEncode(const GspWpr2Meta& meta, u8* out_buf, u32 out_cap, u32* out_bytes)
{
    if (out_buf == nullptr || out_bytes == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (out_cap < kGspWpr2MetaWireBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    auto val = GspWpr2MetaValidate(meta);
    if (!val.has_value())
        return ::duetos::core::Err{val.error()};

    StoreLe64(out_buf + 0u, meta.magic);
    StoreLe64(out_buf + 8u, meta.revision);
    StoreLe64(out_buf + 16u, meta.sysmem_addr_of_radix3_elf);
    StoreLe64(out_buf + 24u, meta.size_of_radix3_elf);
    StoreLe64(out_buf + 32u, meta.sysmem_addr_of_boot_args);
    StoreLe64(out_buf + 40u, meta.size_of_bootloader);
    StoreLe64(out_buf + 48u, meta.size_of_signature);
    StoreLe64(out_buf + 56u, meta.fb_size);
    StoreLe64(out_buf + 64u, meta.gsp_fw_wpr_start);
    StoreLe64(out_buf + 72u, meta.gsp_fw_wpr_end);
    StoreLe64(out_buf + 80u, meta.frts_offset);
    StoreLe64(out_buf + 88u, meta.frts_size);
    StoreLe64(out_buf + 96u, meta.boot_bin_offset);
    StoreLe64(out_buf + 104u, meta.boot_bin_size);
    StoreLe64(out_buf + 112u, meta.gsp_fw_offset);
    StoreLe64(out_buf + 120u, meta.gsp_fw_size);
    StoreLe64(out_buf + 128u, meta.gsp_fw_wpr_meta_offset);
    StoreLe64(out_buf + 136u, meta.gsp_fw_wpr_meta_size);
    StoreLe64(out_buf + 144u, meta.gsp_fw_heap_offset);
    StoreLe64(out_buf + 152u, meta.gsp_fw_heap_size);
    StoreLe64(out_buf + 160u, meta.vgpu_partition_offset);
    StoreLe64(out_buf + 168u, meta.vgpu_partition_size);
    StoreLe64(out_buf + 176u, meta.non_wpr_heap_offset);
    StoreLe64(out_buf + 184u, meta.non_wpr_heap_size);
    StoreLe32(out_buf + 192u, meta.arch);
    StoreLe32(out_buf + 196u, meta.verified);
    *out_bytes = kGspWpr2MetaWireBytes;
    return {};
}

::duetos::core::Result<void> GspWpr2MetaDecode(const u8* buf, u32 buf_len, GspWpr2Meta* out)
{
    if (buf == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (buf_len < kGspWpr2MetaWireBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};

    GspWpr2Meta meta{};
    meta.magic = LoadLe64(buf + 0u);
    meta.revision = LoadLe64(buf + 8u);
    meta.sysmem_addr_of_radix3_elf = LoadLe64(buf + 16u);
    meta.size_of_radix3_elf = LoadLe64(buf + 24u);
    meta.sysmem_addr_of_boot_args = LoadLe64(buf + 32u);
    meta.size_of_bootloader = LoadLe64(buf + 40u);
    meta.size_of_signature = LoadLe64(buf + 48u);
    meta.fb_size = LoadLe64(buf + 56u);
    meta.gsp_fw_wpr_start = LoadLe64(buf + 64u);
    meta.gsp_fw_wpr_end = LoadLe64(buf + 72u);
    meta.frts_offset = LoadLe64(buf + 80u);
    meta.frts_size = LoadLe64(buf + 88u);
    meta.boot_bin_offset = LoadLe64(buf + 96u);
    meta.boot_bin_size = LoadLe64(buf + 104u);
    meta.gsp_fw_offset = LoadLe64(buf + 112u);
    meta.gsp_fw_size = LoadLe64(buf + 120u);
    meta.gsp_fw_wpr_meta_offset = LoadLe64(buf + 128u);
    meta.gsp_fw_wpr_meta_size = LoadLe64(buf + 136u);
    meta.gsp_fw_heap_offset = LoadLe64(buf + 144u);
    meta.gsp_fw_heap_size = LoadLe64(buf + 152u);
    meta.vgpu_partition_offset = LoadLe64(buf + 160u);
    meta.vgpu_partition_size = LoadLe64(buf + 168u);
    meta.non_wpr_heap_offset = LoadLe64(buf + 176u);
    meta.non_wpr_heap_size = LoadLe64(buf + 184u);
    meta.arch = LoadLe32(buf + 192u);
    meta.verified = LoadLe32(buf + 196u);

    auto val = GspWpr2MetaValidate(meta);
    if (!val.has_value())
        return ::duetos::core::Err{val.error()};

    *out = meta;
    return {};
}

// --- 3-Level Radix-3 Page-Table Builder ---

::duetos::core::Result<GspRadix3Layout> GspRadix3Builder::ComputeLayout(u64 fw_size)
{
    if (fw_size == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (fw_size > kGspRadix3MaxFwBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    const u64 page_sz = static_cast<u64>(kGspQueuePageSize);
    const u64 fw_pages = (fw_size + (page_sz - 1u)) / page_sz;
    const u64 lvl2_pages = (fw_pages + (kGspRadix3EntriesPerPage - 1u)) / kGspRadix3EntriesPerPage;
    const u64 lvl1_pages = (lvl2_pages + (kGspRadix3EntriesPerPage - 1u)) / kGspRadix3EntriesPerPage;
    if (lvl1_pages == 0u || lvl1_pages > kGspRadix3EntriesPerPage)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    GspRadix3Layout layout{};
    layout.fw_size = fw_size;
    layout.fw_pages = fw_pages;
    layout.lvl0_pages = 1u;
    layout.lvl1_pages = lvl1_pages;
    layout.lvl2_pages = lvl2_pages;
    layout.total_pt_pages = layout.lvl0_pages + layout.lvl1_pages + layout.lvl2_pages;
    layout.lvl0_offset = 0u;
    layout.lvl1_offset = layout.lvl0_pages * page_sz;
    layout.lvl2_offset = (layout.lvl0_pages + layout.lvl1_pages) * page_sz;
    layout.total_pt_bytes = layout.total_pt_pages * page_sz;
    return layout;
}

::duetos::core::Result<void> GspRadix3Builder::BuildContiguous(u8* pt_virt, u64 pt_bytes, u64 pt_phys, u64 fw_phys,
                                                               u64 fw_size, GspRadix3Layout* out_layout)
{
    if (pt_virt == nullptr || pt_phys == 0u || fw_phys == 0u || !IsAlignedU64(pt_phys, kGspQueuePageSize) ||
        !IsAlignedU64(fw_phys, kGspQueuePageSize))
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    auto layout_res = ComputeLayout(fw_size);
    if (!layout_res.has_value())
        return ::duetos::core::Err{layout_res.error()};
    const GspRadix3Layout layout = layout_res.value();

    if (pt_bytes < layout.total_pt_bytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    u64 pt_end = 0u;
    u64 fw_end = 0u;
    const u64 fw_span = layout.fw_pages * static_cast<u64>(kGspQueuePageSize);
    if (!AddCheckedU64(pt_phys, layout.total_pt_bytes, &pt_end) || !AddCheckedU64(fw_phys, fw_span, &fw_end))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    ZeroBytes(pt_virt, layout.total_pt_bytes);

    const u64 page_sz = static_cast<u64>(kGspQueuePageSize);
    for (u64 i = 0u; i < layout.lvl1_pages; ++i)
        StoreLe64(pt_virt + layout.lvl0_offset + i * 8u, pt_phys + layout.lvl1_offset + i * page_sz);

    for (u64 j = 0u; j < layout.lvl2_pages; ++j)
        StoreLe64(pt_virt + layout.lvl1_offset + j * 8u, pt_phys + layout.lvl2_offset + j * page_sz);

    for (u64 k = 0u; k < layout.fw_pages; ++k)
        StoreLe64(pt_virt + layout.lvl2_offset + k * 8u, fw_phys + k * page_sz);

    if (out_layout != nullptr)
        *out_layout = layout;
    return {};
}

::duetos::core::Result<void> GspRadix3Builder::BuildScatterGather(u8* pt_virt, u64 pt_bytes, u64 pt_phys,
                                                                  const u64* fw_page_phys, u64 fw_page_count,
                                                                  u64 fw_size, GspRadix3Layout* out_layout)
{
    if (pt_virt == nullptr || fw_page_phys == nullptr || pt_phys == 0u || !IsAlignedU64(pt_phys, kGspQueuePageSize))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    auto layout_res = ComputeLayout(fw_size);
    if (!layout_res.has_value())
        return ::duetos::core::Err{layout_res.error()};
    const GspRadix3Layout layout = layout_res.value();

    if (fw_page_count < layout.fw_pages)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (pt_bytes < layout.total_pt_bytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    u64 pt_end = 0u;
    if (!AddCheckedU64(pt_phys, layout.total_pt_bytes, &pt_end))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    for (u64 k = 0u; k < layout.fw_pages; ++k)
    {
        const u64 pa = fw_page_phys[k];
        u64 pa_end = 0u;
        if (pa == 0u || !IsAlignedU64(pa, kGspQueuePageSize) || !AddCheckedU64(pa, kGspQueuePageSize, &pa_end))
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    ZeroBytes(pt_virt, layout.total_pt_bytes);

    const u64 page_sz = static_cast<u64>(kGspQueuePageSize);
    for (u64 i = 0u; i < layout.lvl1_pages; ++i)
        StoreLe64(pt_virt + layout.lvl0_offset + i * 8u, pt_phys + layout.lvl1_offset + i * page_sz);

    for (u64 j = 0u; j < layout.lvl2_pages; ++j)
        StoreLe64(pt_virt + layout.lvl1_offset + j * 8u, pt_phys + layout.lvl2_offset + j * page_sz);

    for (u64 k = 0u; k < layout.fw_pages; ++k)
        StoreLe64(pt_virt + layout.lvl2_offset + k * 8u, fw_page_phys[k]);

    if (out_layout != nullptr)
        *out_layout = layout;
    return {};
}

::duetos::core::Result<u64> GspRadix3Builder::ResolvePage(const u8* pt_virt, u64 pt_bytes, u64 pt_phys,
                                                          const GspRadix3Layout& layout, u64 fw_page_index)
{
    if (pt_virt == nullptr || pt_phys == 0u || !IsAlignedU64(pt_phys, kGspQueuePageSize) ||
        fw_page_index >= layout.fw_pages || pt_bytes < layout.total_pt_bytes || layout.total_pt_bytes == 0u)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    const u64 idx0 = (fw_page_index >> 18u) & 0x1FFull;
    const u64 idx1 = (fw_page_index >> 9u) & 0x1FFull;
    const u64 idx2 = fw_page_index & 0x1FFull;
    const u64 page_sz = static_cast<u64>(kGspQueuePageSize);

    if (idx0 >= layout.lvl1_pages)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u64 lvl1_pa = LoadLe64(pt_virt + layout.lvl0_offset + idx0 * 8u);
    if (lvl1_pa < pt_phys || !IsAlignedU64(lvl1_pa, kGspQueuePageSize))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    const u64 lvl1_off = lvl1_pa - pt_phys;
    if (lvl1_off > pt_bytes || (pt_bytes - lvl1_off) < page_sz)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u64 lvl2_pa = LoadLe64(pt_virt + lvl1_off + idx1 * 8u);
    if (lvl2_pa < pt_phys || !IsAlignedU64(lvl2_pa, kGspQueuePageSize))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    const u64 lvl2_off = lvl2_pa - pt_phys;
    if (lvl2_off > pt_bytes || (pt_bytes - lvl2_off) < page_sz)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u64 leaf_pa = LoadLe64(pt_virt + lvl2_off + idx2 * 8u);
    if (leaf_pa == 0u || !IsAlignedU64(leaf_pa, kGspQueuePageSize))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    return leaf_pa;
}

// --- LibOS Boot Arguments (`LibosMemoryRegionInitArgument`) ---

void GspLibosBootArgsInit(GspLibosBootArgs* args)
{
    if (args != nullptr)
        *args = {};
}

::duetos::core::Result<void> GspLibosBootArgsAddRegion(GspLibosBootArgs* args,
                                                       const LibosMemoryRegionInitArgument& region)
{
    if (args == nullptr || !ValidLibosRegion(region))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (args->region_count >= kGspLibosMaxRegions)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    for (u32 i = 0u; i < args->region_count; ++i)
    {
        if (args->regions[i].id8 == region.id8)
            return ::duetos::core::Err{::duetos::core::ErrorCode::AlreadyExists};
    }

    args->regions[args->region_count] = region;
    ++args->region_count;
    return {};
}

::duetos::core::Result<void> GspLibosBootArgsBuildStandard(const GspLibosStandardRegions& spec,
                                                           GspLibosBootArgs* out_args)
{
    if (out_args == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    GspLibosBootArgs tmp{};
    const LibosMemoryRegionKind log_kind =
        spec.log_uses_radix3 ? LibosMemoryRegionKind::Radix3 : LibosMemoryRegionKind::Contiguous;

    const LibosMemoryRegionInitArgument entries[6] = {
        {kLibosRegionIdCmdq,
         spec.cmdq_pa,
         spec.cmdq_size,
         LibosMemoryRegionKind::Contiguous,
         LibosMemoryRegionLoc::Sysmem,
         {}},
        {kLibosRegionIdMsgq,
         spec.msgq_pa,
         spec.msgq_size,
         LibosMemoryRegionKind::Contiguous,
         LibosMemoryRegionLoc::Sysmem,
         {}},
        {kLibosRegionIdLogInit, spec.loginit_pa, spec.loginit_size, log_kind, LibosMemoryRegionLoc::Sysmem, {}},
        {kLibosRegionIdLogIntr, spec.logintr_pa, spec.logintr_size, log_kind, LibosMemoryRegionLoc::Sysmem, {}},
        {kLibosRegionIdLogRm, spec.logrm_pa, spec.logrm_size, log_kind, LibosMemoryRegionLoc::Sysmem, {}},
        {kLibosRegionIdWpr2Meta,
         spec.wpr2_meta_fb_off,
         spec.wpr2_meta_size,
         LibosMemoryRegionKind::Contiguous,
         LibosMemoryRegionLoc::Fb,
         {}},
    };

    for (u32 i = 0u; i < 6u; ++i)
    {
        auto r = GspLibosBootArgsAddRegion(&tmp, entries[i]);
        if (!r.has_value())
            return ::duetos::core::Err{r.error()};
    }

    *out_args = tmp;
    return {};
}

const LibosMemoryRegionInitArgument* GspLibosBootArgsFindRegion(const GspLibosBootArgs& args, u64 id8)
{
    const u32 count = (args.region_count <= kGspLibosMaxRegions) ? args.region_count : kGspLibosMaxRegions;
    for (u32 i = 0u; i < count; ++i)
    {
        if (args.regions[i].id8 == id8)
            return &args.regions[i];
    }
    return nullptr;
}

::duetos::core::Result<void> GspLibosBootArgsEncode(const GspLibosBootArgs& args, u8* out_page, u32 out_cap,
                                                    u32* out_bytes)
{
    if (out_page == nullptr || out_bytes == nullptr || args.region_count > kGspLibosMaxRegions)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    // Include trailing 32-byte all-zero sentinel entry.
    const u32 needed = (args.region_count + 1u) * kLibosMemRegionWireBytes;
    if (out_cap < needed)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    for (u32 i = 0u; i < args.region_count; ++i)
    {
        if (!ValidLibosRegion(args.regions[i]))
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    ZeroBytes(out_page, out_cap);
    for (u32 i = 0u; i < args.region_count; ++i)
    {
        u8* dst = out_page + static_cast<u64>(i) * kLibosMemRegionWireBytes;
        StoreLe64(dst + 0u, args.regions[i].id8);
        StoreLe64(dst + 8u, args.regions[i].pa);
        StoreLe64(dst + 16u, args.regions[i].size);
        dst[24u] = static_cast<u8>(args.regions[i].kind);
        dst[25u] = static_cast<u8>(args.regions[i].loc);
        // bytes 26..31 already zeroed
    }

    *out_bytes = needed;
    return {};
}

::duetos::core::Result<void> GspLibosBootArgsDecode(const u8* page, u32 page_bytes, GspLibosBootArgs* out_args)
{
    if (page == nullptr || out_args == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (page_bytes < kLibosMemRegionWireBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};

    GspLibosBootArgs parsed{};
    const u32 max_slots = page_bytes / kLibosMemRegionWireBytes;
    bool found_terminator = false;

    for (u32 i = 0u; i < max_slots; ++i)
    {
        const u8* src = page + static_cast<u64>(i) * kLibosMemRegionWireBytes;
        const u64 id8 = LoadLe64(src + 0u);
        const u64 pa = LoadLe64(src + 8u);
        const u64 sz = LoadLe64(src + 16u);
        const u8 kind_raw = src[24u];
        const u8 loc_raw = src[25u];

        bool pad_zero = true;
        for (u32 b = 26u; b < 32u; ++b)
        {
            if (src[b] != 0u)
                pad_zero = false;
        }

        if (id8 == 0u && pa == 0u && sz == 0u && kind_raw == 0u && loc_raw == 0u && pad_zero)
        {
            found_terminator = true;
            break;
        }

        if (!pad_zero || parsed.region_count >= kGspLibosMaxRegions)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

        LibosMemoryRegionInitArgument entry{};
        entry.id8 = id8;
        entry.pa = pa;
        entry.size = sz;
        entry.kind = static_cast<LibosMemoryRegionKind>(kind_raw);
        entry.loc = static_cast<LibosMemoryRegionLoc>(loc_raw);

        auto add = GspLibosBootArgsAddRegion(&parsed, entry);
        if (!add.has_value())
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    if (!found_terminator)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    *out_args = parsed;
    return {};
}

// ===========================================================================
// 3. Concrete GSP-RM RPC Command & Event Codecs
// ===========================================================================

::duetos::core::Result<void> GspRegistryAddDword(GspRpcSetRegistry* reg, const char* name, u32 value)
{
    u32 name_len = 0u;
    if (reg == nullptr || !StrLenBounded(name, kGspRegistryNameMax, &name_len) || name_len == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (reg->entry_count >= kGspRegistryMaxEntries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    GspRegistryEntry& e = reg->entries[reg->entry_count];
    e = {};
    for (u32 i = 0u; i < name_len; ++i)
        e.name[i] = name[i];
    e.name[name_len] = '\0';
    e.type = GspRegistryValueType::Dword;
    e.dword_value = value;
    e.data_len = 4u;
    ++reg->entry_count;
    return {};
}

::duetos::core::Result<void> GspRegistryAddString(GspRpcSetRegistry* reg, const char* name, const char* value)
{
    u32 name_len = 0u;
    u32 val_len = 0u;
    if (reg == nullptr || !StrLenBounded(name, kGspRegistryNameMax, &name_len) || name_len == 0u ||
        !StrLenBounded(value, kGspRegistryDataMax, &val_len))
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    if (reg->entry_count >= kGspRegistryMaxEntries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    GspRegistryEntry& e = reg->entries[reg->entry_count];
    e = {};
    for (u32 i = 0u; i < name_len; ++i)
        e.name[i] = name[i];
    e.name[name_len] = '\0';
    e.type = GspRegistryValueType::String;
    e.data_len = val_len;
    for (u32 i = 0u; i < val_len; ++i)
        e.data[i] = static_cast<u8>(value[i]);
    e.data[val_len] = 0u;
    ++reg->entry_count;
    return {};
}

::duetos::core::Result<void> GspRegistryAddBinary(GspRpcSetRegistry* reg, const char* name, const u8* data,
                                                  u32 data_len)
{
    u32 name_len = 0u;
    if (reg == nullptr || !StrLenBounded(name, kGspRegistryNameMax, &name_len) || name_len == 0u ||
        (data == nullptr && data_len != 0u) || data_len > kGspRegistryDataMax)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    if (reg->entry_count >= kGspRegistryMaxEntries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    GspRegistryEntry& e = reg->entries[reg->entry_count];
    e = {};
    for (u32 i = 0u; i < name_len; ++i)
        e.name[i] = name[i];
    e.name[name_len] = '\0';
    e.type = GspRegistryValueType::Binary;
    e.data_len = data_len;
    if (data_len > 0u)
        CopyBytes(e.data, data, data_len);
    ++reg->entry_count;
    return {};
}

::duetos::core::Result<void> GspRpcEncodeSetSystemInfo(const GspRpcSetSystemInfo& in, u8* out, u32 cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || in.iommu_enabled > 1u || in.rebar_enabled > 1u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (cap < kGspRpcSetSystemInfoWireBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    StoreLe64(out + 0u, in.gpu_phys_addr);
    StoreLe64(out + 8u, in.gpu_phys_fb_addr);
    StoreLe64(out + 16u, in.gpu_phys_inst_addr);
    StoreLe64(out + 24u, in.gpu_vram_size_bytes);
    StoreLe64(out + 32u, in.nv_domain_bus_device_func);
    StoreLe32(out + 40u, in.pci_domain);
    StoreLe16(out + 44u, in.pci_vendor_id);
    StoreLe16(out + 46u, in.pci_device_id);
    StoreLe16(out + 48u, in.pci_subsys_vendor_id);
    StoreLe16(out + 50u, in.pci_subsys_device_id);
    out[52u] = in.pci_bus;
    out[53u] = in.pci_device;
    out[54u] = in.pci_function;
    out[55u] = in.pci_revision_id;
    out[56u] = in.iommu_enabled;
    out[57u] = in.rebar_enabled;
    out[58u] = in.max_pcie_link_speed;
    out[59u] = in.max_pcie_link_width;
    StoreLe32(out + 60u, in.chip_arch);
    StoreLe32(out + 64u, in.chip_impl);
    *out_len = kGspRpcSetSystemInfoWireBytes;
    return {};
}

::duetos::core::Result<void> GspRpcDecodeSetSystemInfo(const u8* in, u32 len, GspRpcSetSystemInfo* out)
{
    if (in == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (len < kGspRpcSetSystemInfoWireBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};

    if (in[56u] > 1u || in[57u] > 1u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    GspRpcSetSystemInfo info{};
    info.gpu_phys_addr = LoadLe64(in + 0u);
    info.gpu_phys_fb_addr = LoadLe64(in + 8u);
    info.gpu_phys_inst_addr = LoadLe64(in + 16u);
    info.gpu_vram_size_bytes = LoadLe64(in + 24u);
    info.nv_domain_bus_device_func = LoadLe64(in + 32u);
    info.pci_domain = LoadLe32(in + 40u);
    info.pci_vendor_id = LoadLe16(in + 44u);
    info.pci_device_id = LoadLe16(in + 46u);
    info.pci_subsys_vendor_id = LoadLe16(in + 48u);
    info.pci_subsys_device_id = LoadLe16(in + 50u);
    info.pci_bus = in[52u];
    info.pci_device = in[53u];
    info.pci_function = in[54u];
    info.pci_revision_id = in[55u];
    info.iommu_enabled = in[56u];
    info.rebar_enabled = in[57u];
    info.max_pcie_link_speed = in[58u];
    info.max_pcie_link_width = in[59u];
    info.chip_arch = LoadLe32(in + 60u);
    info.chip_impl = LoadLe32(in + 64u);
    *out = info;
    return {};
}

::duetos::core::Result<void> GspRpcEncodeSetRegistry(const GspRpcSetRegistry& in, u8* out, u32 cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || in.entry_count > kGspRegistryMaxEntries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 header_and_table = 8u + in.entry_count * 16u;
    u32 pool_cursor = header_and_table;

    // Pass 1: validate entries and compute total wire size.
    for (u32 i = 0u; i < in.entry_count; ++i)
    {
        const GspRegistryEntry& e = in.entries[i];
        u32 name_len = 0u;
        if (!StrLenBounded(e.name, kGspRegistryNameMax, &name_len) || name_len == 0u)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        if (!AddCheckedU32(pool_cursor, name_len + 1u, &pool_cursor))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

        if (e.type == GspRegistryValueType::Dword)
        {
            continue;
        }
        if (e.type == GspRegistryValueType::String)
        {
            if (e.data_len >= kGspRegistryDataMax)
                return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
            if (!AddCheckedU32(pool_cursor, e.data_len, &pool_cursor))
                return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
        }
        else if (e.type == GspRegistryValueType::Binary)
        {
            if (e.data_len > kGspRegistryDataMax)
                return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
            if (!AddCheckedU32(pool_cursor, e.data_len, &pool_cursor))
                return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
        }
        else
        {
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        }
    }

    if (cap < pool_cursor)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    StoreLe32(out + 0u, pool_cursor);
    StoreLe32(out + 4u, in.entry_count);

    u32 write_cursor = header_and_table;
    for (u32 i = 0u; i < in.entry_count; ++i)
    {
        const GspRegistryEntry& e = in.entries[i];
        u32 name_len = 0u;
        (void)StrLenBounded(e.name, kGspRegistryNameMax, &name_len);

        const u32 name_off = write_cursor;
        for (u32 c = 0u; c < name_len; ++c)
            out[write_cursor + c] = static_cast<u8>(e.name[c]);
        out[write_cursor + name_len] = 0u;
        write_cursor += name_len + 1u;

        u32 data_or_val = 0u;
        u32 wire_len = 0u;
        if (e.type == GspRegistryValueType::Dword)
        {
            data_or_val = e.dword_value;
            wire_len = 4u;
        }
        else
        {
            wire_len = e.data_len;
            if (e.data_len > 0u)
            {
                data_or_val = write_cursor;
                CopyBytes(out + write_cursor, e.data, e.data_len);
                write_cursor += e.data_len;
            }
        }

        u8* desc = out + 8u + i * 16u;
        StoreLe32(desc + 0u, name_off);
        StoreLe32(desc + 4u, static_cast<u32>(e.type));
        StoreLe32(desc + 8u, data_or_val);
        StoreLe32(desc + 12u, wire_len);
    }

    *out_len = pool_cursor;
    return {};
}

::duetos::core::Result<void> GspRpcDecodeSetRegistry(const u8* in, u32 len, GspRpcSetRegistry* out)
{
    if (in == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (len < 8u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};

    const u32 total_bytes = LoadLe32(in + 0u);
    const u32 num_entries = LoadLe32(in + 4u);
    if (total_bytes < 8u || total_bytes > len || num_entries > kGspRegistryMaxEntries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u32 pool_start = 8u + num_entries * 16u;
    if (pool_start > total_bytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    GspRpcSetRegistry parsed{};
    parsed.entry_count = num_entries;

    for (u32 i = 0u; i < num_entries; ++i)
    {
        const u8* desc = in + 8u + i * 16u;
        const u32 name_off = LoadLe32(desc + 0u);
        const u32 type_raw = LoadLe32(desc + 4u);
        const u32 val_or_off = LoadLe32(desc + 8u);
        const u32 val_len = LoadLe32(desc + 12u);

        if (name_off < pool_start || name_off >= total_bytes)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

        GspRegistryEntry& e = parsed.entries[i];
        u32 name_len = 0u;
        bool found_nul = false;
        const u32 avail_name = total_bytes - name_off;
        const u32 scan_limit = (avail_name < kGspRegistryNameMax) ? avail_name : kGspRegistryNameMax;
        for (u32 c = 0u; c < scan_limit; ++c)
        {
            const u8 ch = in[name_off + c];
            if (ch == 0u)
            {
                name_len = c;
                found_nul = true;
                break;
            }
            e.name[c] = static_cast<char>(ch);
        }
        if (!found_nul || name_len == 0u)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        e.name[name_len] = '\0';

        if (type_raw == static_cast<u32>(GspRegistryValueType::Dword))
        {
            if (val_len != 4u)
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            e.type = GspRegistryValueType::Dword;
            e.dword_value = val_or_off;
            e.data_len = 4u;
        }
        else if (type_raw == static_cast<u32>(GspRegistryValueType::Binary) ||
                 type_raw == static_cast<u32>(GspRegistryValueType::String))
        {
            const bool is_str = (type_raw == static_cast<u32>(GspRegistryValueType::String));
            if ((is_str && val_len >= kGspRegistryDataMax) || (!is_str && val_len > kGspRegistryDataMax))
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            e.type = static_cast<GspRegistryValueType>(type_raw);
            e.data_len = val_len;
            if (val_len > 0u)
            {
                if (val_or_off < pool_start || !SpanFitsU32(val_or_off, val_len, total_bytes))
                    return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
                CopyBytes(e.data, in + val_or_off, val_len);
            }
            if (is_str)
                e.data[val_len] = 0u;
        }
        else
        {
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
    }

    *out = parsed;
    return {};
}

::duetos::core::Result<void> GspRpcEncodeRmAlloc(const GspRpcRmAlloc& in, u8* out, u32 cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || in.params_size > kGspRpcMaxInlineParams)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u32 total = kGspRpcRmAllocHeaderBytes + in.params_size;
    if (cap < total)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    StoreLe32(out + 0u, in.h_client);
    StoreLe32(out + 4u, in.h_parent);
    StoreLe32(out + 8u, in.h_object);
    StoreLe32(out + 12u, in.h_class);
    StoreLe32(out + 16u, in.status);
    StoreLe32(out + 20u, in.params_size);
    if (in.params_size > 0u)
        CopyBytes(out + kGspRpcRmAllocHeaderBytes, in.params, in.params_size);
    *out_len = total;
    return {};
}

::duetos::core::Result<void> GspRpcDecodeRmAlloc(const u8* in, u32 len, GspRpcRmAlloc* out)
{
    if (in == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (len < kGspRpcRmAllocHeaderBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};

    const u32 params_size = LoadLe32(in + 20u);
    if (params_size > kGspRpcMaxInlineParams || !SpanFitsU32(kGspRpcRmAllocHeaderBytes, params_size, len))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    GspRpcRmAlloc parsed{};
    parsed.h_client = LoadLe32(in + 0u);
    parsed.h_parent = LoadLe32(in + 4u);
    parsed.h_object = LoadLe32(in + 8u);
    parsed.h_class = LoadLe32(in + 12u);
    parsed.status = LoadLe32(in + 16u);
    parsed.params_size = params_size;
    if (params_size > 0u)
        CopyBytes(parsed.params, in + kGspRpcRmAllocHeaderBytes, params_size);
    *out = parsed;
    return {};
}

::duetos::core::Result<void> GspRpcEncodeRmControl(const GspRpcRmControl& in, u8* out, u32 cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || in.params_size > kGspRpcMaxInlineParams)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u32 total = kGspRpcRmControlHeaderBytes + in.params_size;
    if (cap < total)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    StoreLe32(out + 0u, in.h_client);
    StoreLe32(out + 4u, in.h_object);
    StoreLe32(out + 8u, in.cmd);
    StoreLe32(out + 12u, in.status);
    StoreLe32(out + 16u, in.flags);
    StoreLe32(out + 20u, in.params_size);
    if (in.params_size > 0u)
        CopyBytes(out + kGspRpcRmControlHeaderBytes, in.params, in.params_size);
    *out_len = total;
    return {};
}

::duetos::core::Result<void> GspRpcDecodeRmControl(const u8* in, u32 len, GspRpcRmControl* out)
{
    if (in == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (len < kGspRpcRmControlHeaderBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};

    const u32 params_size = LoadLe32(in + 20u);
    if (params_size > kGspRpcMaxInlineParams || !SpanFitsU32(kGspRpcRmControlHeaderBytes, params_size, len))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    GspRpcRmControl parsed{};
    parsed.h_client = LoadLe32(in + 0u);
    parsed.h_object = LoadLe32(in + 4u);
    parsed.cmd = LoadLe32(in + 8u);
    parsed.status = LoadLe32(in + 12u);
    parsed.flags = LoadLe32(in + 16u);
    parsed.params_size = params_size;
    if (params_size > 0u)
        CopyBytes(parsed.params, in + kGspRpcRmControlHeaderBytes, params_size);
    *out = parsed;
    return {};
}

::duetos::core::Result<void> GspRpcEncodeRmFree(const GspRpcRmFree& in, u8* out, u32 cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (cap < kGspRpcRmFreeWireBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    StoreLe32(out + 0u, in.h_client);
    StoreLe32(out + 4u, in.h_parent);
    StoreLe32(out + 8u, in.h_object);
    StoreLe32(out + 12u, in.status);
    *out_len = kGspRpcRmFreeWireBytes;
    return {};
}

::duetos::core::Result<void> GspRpcDecodeRmFree(const u8* in, u32 len, GspRpcRmFree* out)
{
    if (in == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (len < kGspRpcRmFreeWireBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};

    GspRpcRmFree parsed{};
    parsed.h_client = LoadLe32(in + 0u);
    parsed.h_parent = LoadLe32(in + 4u);
    parsed.h_object = LoadLe32(in + 8u);
    parsed.status = LoadLe32(in + 12u);
    *out = parsed;
    return {};
}

::duetos::core::Result<void> GspRpcEncodeInitDone(const GspRpcInitDone& in, u8* out, u32 cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (cap < kGspRpcInitDoneWireBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    StoreLe32(out + 0u, in.status);
    StoreLe32(out + 4u, in.fw_version_major);
    StoreLe32(out + 8u, in.fw_version_minor);
    StoreLe32(out + 12u, in.fw_version_patch);
    StoreLe64(out + 16u, in.gsp_init_time_us);
    StoreLe32(out + 24u, in.active_engines_mask);
    StoreLe32(out + 28u, in.flags);
    *out_len = kGspRpcInitDoneWireBytes;
    return {};
}

::duetos::core::Result<void> GspRpcDecodeInitDone(const u8* in, u32 len, GspRpcInitDone* out)
{
    if (in == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (len < kGspRpcInitDoneWireBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};

    GspRpcInitDone parsed{};
    parsed.status = LoadLe32(in + 0u);
    parsed.fw_version_major = LoadLe32(in + 4u);
    parsed.fw_version_minor = LoadLe32(in + 8u);
    parsed.fw_version_patch = LoadLe32(in + 12u);
    parsed.gsp_init_time_us = LoadLe64(in + 16u);
    parsed.active_engines_mask = LoadLe32(in + 24u);
    parsed.flags = LoadLe32(in + 28u);
    *out = parsed;
    return {};
}

::duetos::core::Result<void> GspRpcEncodePostNocatRecord(const GspRpcPostNocatRecord& in, u8* out, u32 cap,
                                                         u32* out_len)
{
    if (out == nullptr || out_len == nullptr || in.diag_len >= kGspRpcNocatDiagMax)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u32 total = kGspRpcPostNocatHeaderBytes + in.diag_len;
    if (cap < total)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    StoreLe32(out + 0u, in.error_code);
    StoreLe32(out + 4u, in.severity);
    StoreLe64(out + 8u, in.timestamp_ns);
    StoreLe32(out + 16u, in.source_engine);
    StoreLe32(out + 20u, in.diag_len);
    for (u32 i = 0u; i < in.diag_len; ++i)
        out[kGspRpcPostNocatHeaderBytes + i] = static_cast<u8>(in.diag[i]);
    *out_len = total;
    return {};
}

::duetos::core::Result<void> GspRpcDecodePostNocatRecord(const u8* in, u32 len, GspRpcPostNocatRecord* out)
{
    if (in == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (len < kGspRpcPostNocatHeaderBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};

    const u32 diag_len = LoadLe32(in + 20u);
    if (diag_len >= kGspRpcNocatDiagMax || !SpanFitsU32(kGspRpcPostNocatHeaderBytes, diag_len, len))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    GspRpcPostNocatRecord parsed{};
    parsed.error_code = LoadLe32(in + 0u);
    parsed.severity = LoadLe32(in + 4u);
    parsed.timestamp_ns = LoadLe64(in + 8u);
    parsed.source_engine = LoadLe32(in + 16u);
    parsed.diag_len = diag_len;
    for (u32 i = 0u; i < diag_len; ++i)
    {
        const u8 ch = in[kGspRpcPostNocatHeaderBytes + i];
        parsed.diag[i] = (ch >= 0x20u && ch < 0x7Fu) ? static_cast<char>(ch) : '?';
    }
    parsed.diag[diag_len] = '\0';
    *out = parsed;
    return {};
}

::duetos::core::Result<void> GspRpcEncodeRunCpuSequencer(const GspRpcRunCpuSequencer& in, u8* out, u32 cap,
                                                         u32* out_len)
{
    if (out == nullptr || out_len == nullptr || in.op_count > kGspSeqMaxOps)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 total = kGspRpcCpuSeqHeaderBytes + in.op_count * kGspRpcCpuSeqOpWireBytes;
    if (cap < total)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    for (u32 i = 0u; i < in.op_count; ++i)
    {
        if (!ValidSeqOpcode(static_cast<u32>(in.ops[i].opcode)))
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    const u32 dwords = (in.buffer_size_dwords != 0u) ? in.buffer_size_dwords : (in.op_count * 5u);
    StoreLe32(out + 0u, dwords);
    StoreLe32(out + 4u, in.cmd_index);
    StoreLe32(out + 8u, in.op_count);

    for (u32 i = 0u; i < in.op_count; ++i)
    {
        u8* dst = out + kGspRpcCpuSeqHeaderBytes + i * kGspRpcCpuSeqOpWireBytes;
        StoreLe32(dst + 0u, static_cast<u32>(in.ops[i].opcode));
        StoreLe32(dst + 4u, in.ops[i].addr);
        StoreLe32(dst + 8u, in.ops[i].mask);
        StoreLe32(dst + 12u, in.ops[i].value);
        StoreLe32(dst + 16u, in.ops[i].timeout_us);
    }

    *out_len = total;
    return {};
}

::duetos::core::Result<void> GspRpcDecodeRunCpuSequencer(const u8* in, u32 len, GspRpcRunCpuSequencer* out)
{
    if (in == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (len < kGspRpcCpuSeqHeaderBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Truncated};

    const u32 buf_dwords = LoadLe32(in + 0u);
    const u32 cmd_idx = LoadLe32(in + 4u);
    const u32 op_count = LoadLe32(in + 8u);
    if (op_count > kGspSeqMaxOps)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u32 needed = op_count * kGspRpcCpuSeqOpWireBytes;
    if (!SpanFitsU32(kGspRpcCpuSeqHeaderBytes, needed, len))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    if (buf_dwords < op_count * 5u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    GspRpcRunCpuSequencer parsed{};
    parsed.buffer_size_dwords = buf_dwords;
    parsed.cmd_index = cmd_idx;
    parsed.op_count = op_count;

    for (u32 i = 0u; i < op_count; ++i)
    {
        const u8* src = in + kGspRpcCpuSeqHeaderBytes + i * kGspRpcCpuSeqOpWireBytes;
        const u32 op_raw = LoadLe32(src + 0u);
        if (!ValidSeqOpcode(op_raw))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        parsed.ops[i].opcode = static_cast<GspSeqOpcode>(op_raw);
        parsed.ops[i].addr = LoadLe32(src + 4u);
        parsed.ops[i].mask = LoadLe32(src + 8u);
        parsed.ops[i].value = LoadLe32(src + 12u);
        parsed.ops[i].timeout_us = LoadLe32(src + 16u);
    }

    *out = parsed;
    return {};
}

// ===========================================================================
// 4. Boot-time freestanding self-test (zero MMIO, static scratch buffers)
// ===========================================================================

bool GspRpcSelfTest()
{
    // 1. Multi-page wrap-around GspMsgQueue (4 data pages + 2 header pages = 24 KiB).
    static constexpr u32 kTestDataPages = 4u;
    static constexpr u32 kTestTotalBytes = (kGspQueueHeaderPages + kTestDataPages) * kGspQueuePageSize;
    static u8 s_queue_mem[kTestTotalBytes] = {};
    static u8 s_tx_payload[9000u] = {};
    static u8 s_rx_payload[9000u] = {};

    mm::DmaBuffer dma{};
    dma.phys = 0x20000000ull;
    dma.virt = s_queue_mem;
    dma.bytes = kTestTotalBytes;
    dma.zone = mm::Zone::Dma32;

    GspMsgQueue q{};
    if (!GspMsgQueueInit(&q, dma, kTestDataPages).has_value())
    {
        arch::SerialWrite("[nvidia-gsp-rpc-selftest] FAIL (queue init)\n");
        return false;
    }

    // Advance write_ptr & read_ptr to page 3 via 3 small messages so the next 3-page message wraps 3 -> 0 -> 1.
    const u8 ping[4] = {0xDEu, 0xADu, 0xBEu, 0xEFu};
    for (u32 i = 0u; i < 3u; ++i)
    {
        if (!GspMsgQueuePush(&q, kGspRpcFnFree, kGspRpcFlagCommand, 0u, ping, 4u).has_value())
        {
            arch::SerialWrite("[nvidia-gsp-rpc-selftest] FAIL (prime push)\n");
            return false;
        }
        GspRpcMessageHeader rpc{};
        u8 tmp[8] = {};
        u32 tmp_len = 0u;
        if (!GspMsgQueuePop(&q, &rpc, tmp, 8u, &tmp_len).has_value() || tmp_len != 4u)
        {
            arch::SerialWrite("[nvidia-gsp-rpc-selftest] FAIL (prime pop)\n");
            return false;
        }
    }

    for (u32 i = 0u; i < static_cast<u32>(sizeof(s_tx_payload)); ++i)
        s_tx_payload[i] = static_cast<u8>((i * 31u + 7u) & 0xFFu);

    u32 wrap_seq = 0u;
    if (!GspMsgQueuePush(&q, kGspRpcFnSetSystemInfo, kGspRpcFlagCommand, 0u, s_tx_payload,
                         static_cast<u32>(sizeof(s_tx_payload)), &wrap_seq)
             .has_value())
    {
        arch::SerialWrite("[nvidia-gsp-rpc-selftest] FAIL (multi-page wrap push)\n");
        return false;
    }

    // Tamper 1 byte in wrapped page 0 (ring data page 0 sits at kGspQueueEntryOffset) and verify rejection.
    s_queue_mem[kGspQueueEntryOffset + 123u] ^= 0x01u;
    GspRpcMessageHeader bad_rpc{};
    u32 bad_len = 0u;
    auto corrupt = GspMsgQueuePop(&q, &bad_rpc, s_rx_payload, static_cast<u32>(sizeof(s_rx_payload)), &bad_len);
    if (corrupt.has_value() || corrupt.error() != ::duetos::core::ErrorCode::Corrupt)
    {
        arch::SerialWrite("[nvidia-gsp-rpc-selftest] FAIL (wrap tamper undetected)\n");
        return false;
    }
    s_queue_mem[kGspQueueEntryOffset + 123u] ^= 0x01u;

    GspMsgElementHeader elem{};
    GspRpcMessageHeader rpc{};
    u32 rx_len = 0u;
    if (!GspMsgQueuePop(&q, &rpc, s_rx_payload, static_cast<u32>(sizeof(s_rx_payload)), &rx_len, &elem).has_value() ||
        elem.elem_count != 3u || elem.seq_num != wrap_seq || rx_len != static_cast<u32>(sizeof(s_tx_payload)) ||
        s_rx_payload[0u] != s_tx_payload[0u] || s_rx_payload[8999u] != s_tx_payload[8999u])
    {
        arch::SerialWrite("[nvidia-gsp-rpc-selftest] FAIL (multi-page wrap pop)\n");
        return false;
    }

    // 2. 16 GiB Blackwell GB203 WPR2 metadata + encode/decode round-trip.
    GspWpr2Config wcfg{};
    wcfg.arch = GspWpr2Arch::Blackwell;
    wcfg.fb_size = 16ull * 1024ull * 1024ull * 1024ull;
    wcfg.gsp_fw_size = kGspWpr2DefaultFwEstimateBytes;
    wcfg.sysmem_radix3_elf_pa = 0x30000000ull;
    wcfg.sysmem_boot_args_pa = 0x30100000ull;

    GspWpr2Meta meta{};
    u8 meta_wire[kGspWpr2MetaWireBytes] = {};
    u32 meta_len = 0u;
    GspWpr2Meta meta_dec{};
    if (!GspComputeWpr2Meta(wcfg, &meta).has_value() ||
        !GspWpr2MetaEncode(meta, meta_wire, static_cast<u32>(sizeof(meta_wire)), &meta_len).has_value() ||
        !GspWpr2MetaDecode(meta_wire, meta_len, &meta_dec).has_value() || meta_dec.revision != kGspWpr2MetaRev2 ||
        meta_dec.gsp_fw_wpr_start != meta.gsp_fw_wpr_start)
    {
        arch::SerialWrite("[nvidia-gsp-rpc-selftest] FAIL (wpr2 blackwell)\n");
        return false;
    }

    // 3. 3-level Radix-3 page-table build + walk (4 FW pages -> 3 PT pages = 12 KiB).
    static u8 s_radix3_pt[3u * kGspQueuePageSize] = {};
    GspRadix3Layout r3{};
    if (!GspRadix3Builder::BuildContiguous(s_radix3_pt, static_cast<u64>(sizeof(s_radix3_pt)), 0x40000000ull,
                                           0x50000000ull, 4ull * kGspQueuePageSize, &r3)
             .has_value())
    {
        arch::SerialWrite("[nvidia-gsp-rpc-selftest] FAIL (radix3 build)\n");
        return false;
    }
    auto resolved =
        GspRadix3Builder::ResolvePage(s_radix3_pt, static_cast<u64>(sizeof(s_radix3_pt)), 0x40000000ull, r3, 3u);
    if (!resolved.has_value() || resolved.value() != (0x50000000ull + 3ull * kGspQueuePageSize))
    {
        arch::SerialWrite("[nvidia-gsp-rpc-selftest] FAIL (radix3 resolve)\n");
        return false;
    }

    // 4. LibOS boot args standard 6-region encode/decode.
    static u8 s_boot_args_page[kGspQueuePageSize] = {};
    GspLibosStandardRegions spec{};
    spec.cmdq_pa = 0x20000000ull;
    spec.cmdq_size = kTestTotalBytes;
    spec.msgq_pa = 0x20010000ull;
    spec.msgq_size = kTestTotalBytes;
    spec.loginit_pa = 0x20020000ull;
    spec.loginit_size = 0x10000ull;
    spec.logintr_pa = 0x20030000ull;
    spec.logintr_size = 0x10000ull;
    spec.logrm_pa = 0x20040000ull;
    spec.logrm_size = 0x10000ull;
    spec.wpr2_meta_fb_off = meta.gsp_fw_wpr_meta_offset;
    spec.wpr2_meta_size = meta.gsp_fw_wpr_meta_size;

    GspLibosBootArgs bargs{};
    GspLibosBootArgs bargs_dec{};
    u32 bargs_len = 0u;
    if (!GspLibosBootArgsBuildStandard(spec, &bargs).has_value() ||
        !GspLibosBootArgsEncode(bargs, s_boot_args_page, static_cast<u32>(sizeof(s_boot_args_page)), &bargs_len)
             .has_value() ||
        !GspLibosBootArgsDecode(s_boot_args_page, bargs_len, &bargs_dec).has_value() || bargs_dec.region_count != 6u ||
        GspLibosBootArgsFindRegion(bargs_dec, kLibosRegionIdWpr2Meta) == nullptr)
    {
        arch::SerialWrite("[nvidia-gsp-rpc-selftest] FAIL (libos boot args)\n");
        return false;
    }

    // 5. Typed RPC codecs round-trip check.
    GspRpcSetSystemInfo sys_in{};
    sys_in.gpu_phys_addr = 0xF4000000ull;
    sys_in.gpu_phys_fb_addr = 0x4000000000ull;
    sys_in.gpu_vram_size_bytes = wcfg.fb_size;
    sys_in.pci_vendor_id = 0x10DEu;
    sys_in.pci_device_id = 0x2C05u;
    sys_in.iommu_enabled = 1u;
    sys_in.rebar_enabled = 1u;
    sys_in.chip_arch = 0x1Bu;
    sys_in.chip_impl = 0x3u;

    u8 codec_buf[256u] = {};
    u32 codec_len = 0u;
    GspRpcSetSystemInfo sys_out{};
    if (!GspRpcEncodeSetSystemInfo(sys_in, codec_buf, static_cast<u32>(sizeof(codec_buf)), &codec_len).has_value() ||
        !GspRpcDecodeSetSystemInfo(codec_buf, codec_len, &sys_out).has_value() ||
        sys_out.pci_device_id != static_cast<u16>(0x2C05u) || sys_out.gpu_vram_size_bytes != wcfg.fb_size)
    {
        arch::SerialWrite("[nvidia-gsp-rpc-selftest] FAIL (rpc codec)\n");
        return false;
    }

    arch::SerialWrite("[nvidia-gsp-rpc-selftest] PASS (msgq wrap, wpr2, radix3, libos args, rpc codecs)\n");
    return true;
}

} // namespace duetos::drivers::gpu::nvidia
