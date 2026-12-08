#pragma once

#include "mm/dma.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — NVIDIA GSP-RM RPC dual-queue (`cmdq`/`msgq`) framing, WPR2
 * metadata layout, Radix-3 firmware page-table builder, LibOS boot
 * arguments, and typed RPC command/event codecs.
 *
 * Mirrors NVIDIA's open-gpu-kernel-modules GSP-RM protocol for Turing
 * (TU10x), Ampere (GA10x), Ada Lovelace (AD10x), Hopper (GH10x), and
 * Blackwell (GB10x / GB20x, including RTX 5070 Ti GB203 16 GiB).
 *
 * HARDWARE-SAFETY CONTRACT:
 *   This module is 100% pure freestanding host-memory framing, layout
 *   arithmetic, and codec logic. It performs ZERO GPU MMIO reads or
 *   writes and ZERO dynamic heap allocations.
 *
 * Context: kernel + hosted unit tests (`DUETOS_HOST_TEST`).
 */

namespace duetos::drivers::gpu::nvidia
{

// ===========================================================================
// 1. OpenRM-aligned GSP `cmdq` / `msgq` 4 KiB-page dual-queue framing
// ===========================================================================

inline constexpr u32 kGspQueuePageSize = 4096u;
inline constexpr u32 kGspQueuePageShift = 12u;
inline constexpr u32 kGspQueueHeaderPages = 2u; // page 0: TX hdr + PTEs, page 1: RX hdr
inline constexpr u32 kGspQueueTxHdrOffset = 0u;
inline constexpr u32 kGspQueueTxHdrBytes = 32u;
inline constexpr u32 kGspQueuePteTableOffset = 64u; // cacheline-aligned after TX header
inline constexpr u32 kGspQueueRxHdrOffset = kGspQueuePageSize;
inline constexpr u32 kGspQueueRxHdrBytes = 16u;
inline constexpr u32 kGspQueueEntryOffset = kGspQueueHeaderPages * kGspQueuePageSize;

inline constexpr u32 kGspQueueVersion = 0u;
inline constexpr u32 kGspQueueMinDataPages = 2u;
inline constexpr u32 kGspQueueMaxDataPages = 128u; // up to 512 KiB data ring
inline constexpr u32 kGspQueueMaxTotalPages = kGspQueueHeaderPages + kGspQueueMaxDataPages;
inline constexpr u32 kGspQueueMaxMsgPages = 64u; // max single framed RPC = 256 KiB

// OpenRM `NV_VGPU_MSG_SIGNATURE_VALID` ("VRPC" in little-endian) & v3.0 header.
inline constexpr u32 kGspRpcSignatureValid = 0x43505256u;
inline constexpr u32 kGspRpcHeaderVersion = 0x03000000u;

inline constexpr u32 kGspMsgElemHeaderBytes = 32u;
inline constexpr u32 kGspRpcMsgHeaderBytes = 32u;
inline constexpr u32 kGspMsgFrameHeaderBytes = kGspMsgElemHeaderBytes + kGspRpcMsgHeaderBytes;

inline constexpr u32 kGspMsgFlagNone = 0u;
inline constexpr u32 kGspMsgFlagMultiPage = 1u << 0u;

inline constexpr u32 kGspRpcFlagCommand = 0u;
inline constexpr u32 kGspRpcFlagEvent = 1u << 0u;

/// Producer-owned TX queue header (OpenRM `msgqTxHeader`), placed at page 0 offset 0.
struct GspQueueTxHeader
{
    u32 version;    // kGspQueueVersion (0)
    u32 size;       // total queue allocation bytes: (2 + msg_count) * 4096
    u32 msg_size;   // kGspQueuePageSize (4096)
    u32 msg_count;  // number of 4 KiB data pages in the ring
    u32 write_ptr;  // producer page index in [0, msg_count)
    u32 flags;      // queue flags
    u32 rx_hdr_off; // byte offset of GspQueueRxHeader (kGspQueueRxHdrOffset)
    u32 entry_off;  // byte offset of first data page (kGspQueueEntryOffset)
};

/// Consumer-owned RX queue header (OpenRM `msgqRxHeader`), placed at page 1 offset 0
/// so host and GSP never false-share the TX/RX cachelines.
struct GspQueueRxHeader
{
    u32 read_ptr; // consumer page index in [0, msg_count)
    u32 flags;
    u32 reserved0;
    u32 reserved1;
};

/// 64-bit DMA physical page-table array embedded in page 0 at `kGspQueuePteTableOffset`,
/// mapping every 4 KiB page of the queue (header pages + data ring pages).
struct GspQueuePteTable
{
    u32 page_count;
    u32 reserved;
    u64 ptes[kGspQueueMaxTotalPages];
};

/// Outer queue element header (`GSP_MSG_QUEUE_ELEMENT` analog, 32 bytes LE).
/// Always begins at offset 0 of a message's first 4 KiB ring page.
struct GspMsgElementHeader
{
    u64 checksum;    // 64-bit XOR checksum over header (checksum=0) + RPC hdr + payload
    u32 seq_num;     // monotonically increasing queue sequence number
    u32 elem_count;  // number of 4 KiB ring pages occupied by this message
    u32 total_bytes; // kGspMsgFrameHeaderBytes + payload_bytes
    u32 flags;       // kGspMsgFlag*
    u64 reserved;    // must be 0
};

/// Inner OpenRM RPC message header (`rpc_message_header_v` analog, 32 bytes LE).
struct GspRpcMessageHeader
{
    u32 signature;          // kGspRpcSignatureValid (0x43505256)
    u32 header_version;     // kGspRpcHeaderVersion (0x03000000)
    u32 rpc_result;         // NV_STATUS (0 = NV_OK)
    u32 rpc_result_private; // auxiliary status
    u32 function;           // kGspRpcFn* or kGspRpcEvt*
    u32 length;             // kGspRpcMsgHeaderBytes + payload_bytes
    u32 sequence;           // RPC sequence number
    u32 flags;              // kGspRpcFlagCommand / kGspRpcFlagEvent
};

/// Host-side handle for one 4 KiB-page-granularity GSP queue (`cmdq` or `msgq`).
struct GspMsgQueue
{
    mm::DmaBuffer dma;
    u32 msg_count;
    u32 next_tx_seq;
    u32 next_rx_seq;
    bool initialized;
    bool enforce_seq_monotonic;
    u8 pad[2];
};

/// Paired command queue (CPU -> GSP) and message/event queue (GSP -> CPU).
struct GspDualQueue
{
    GspMsgQueue cmdq;
    GspMsgQueue msgq;
};

/// Compute the 64-bit XOR checksum over `[data, data + len)`, processing 8-byte
/// little-endian words and zero-padding any trailing 1..7 bytes.
/// Composes incrementally across 8-byte-multiple chunk boundaries via `seed`.
u64 GspRpcComputeChecksum64(const u8* data, u64 len, u64 seed = 0u);

/// Return the total DMA byte allocation required for a queue with `msg_count` data pages.
::duetos::core::Result<u64> GspMsgQueueRequiredBytes(u32 msg_count);

/// Build a contiguous PTE table mapping `total_pages` 4 KiB pages from `base_phys`.
::duetos::core::Result<void> GspQueueBuildPteTable(u64 base_phys, u32 total_pages, GspQueuePteTable* out_table);

/// Build a scatter-gather PTE table from explicit per-page 4 KiB-aligned DMA physical addresses.
::duetos::core::Result<void> GspQueueBuildPteTableScatter(const u64* page_phys, u32 total_pages,
                                                          GspQueuePteTable* out_table);

/// Validate a PTE table for non-zero 4 KiB-aligned physical page entries and exact count.
::duetos::core::Result<void> GspQueueValidatePteTable(const GspQueuePteTable& table, u32 expected_pages);

/// Initialize a `GspMsgQueue` over caller-provided coherent DMA backing storage:
/// zeroes the buffer, writes TX/RX headers and page-table PTEs, and syncs for device.
::duetos::core::Result<void> GspMsgQueueInit(GspMsgQueue* queue, const mm::DmaBuffer& dma, u32 msg_count);

/// Read and structurally validate the embedded TX header, RX header, or PTE table.
::duetos::core::Result<void> GspMsgQueueReadTxHeader(const GspMsgQueue& queue, GspQueueTxHeader* out);
::duetos::core::Result<void> GspMsgQueueReadRxHeader(const GspMsgQueue& queue, GspQueueRxHeader* out);
::duetos::core::Result<void> GspMsgQueueReadPteTable(const GspMsgQueue& queue, GspQueuePteTable* out);

/// Query used/free 4 KiB data pages (1 sentinel page is always kept unused so full != empty).
::duetos::core::Result<u32> GspMsgQueueUsedPages(const GspMsgQueue& queue);
::duetos::core::Result<u32> GspMsgQueueFreePages(const GspMsgQueue& queue);

/// Push one framed RPC message onto the queue, splitting payloads > 4 KiB across
/// multiple 4 KiB pages and wrapping seamlessly from `msg_count - 1` to page 0.
/// Returns `Busy` if insufficient free pages, `BufferTooSmall` if message exceeds ring max.
::duetos::core::Result<void> GspMsgQueuePush(GspMsgQueue* queue, u32 function, u32 rpc_flags, u32 rpc_result,
                                             const u8* payload, u32 payload_len, u32* out_seq = nullptr);

/// Non-destructively validate and inspect the next pending message at `read_ptr`
/// (including multi-page wrap-around 64-bit XOR checksum verification).
::duetos::core::Result<void> GspMsgQueuePeek(const GspMsgQueue& queue, GspMsgElementHeader* out_elem,
                                             GspRpcMessageHeader* out_rpc);

/// Pop and reassemble one framed RPC message (single- or multi-page, including wrap-around)
/// into `payload_out`. Never advances `read_ptr` on `Corrupt` or `BufferTooSmall`.
::duetos::core::Result<void> GspMsgQueuePop(GspMsgQueue* queue, GspRpcMessageHeader* out_rpc, u8* payload_out,
                                            u32 payload_capacity, u32* out_payload_len,
                                            GspMsgElementHeader* out_elem = nullptr);

/// Initialize both `cmdq` and `msgq` in a dual-queue pair.
::duetos::core::Result<void> GspDualQueueInit(GspDualQueue* dual, const mm::DmaBuffer& cmdq_dma,
                                              const mm::DmaBuffer& msgq_dma, u32 msg_count);

// ===========================================================================
// 2. WPR2 metadata (`GspWpr2Meta`), Radix-3 builder, & LibOS boot arguments
// ===========================================================================

/// Target GSP-capable NVIDIA architecture for WPR2 policy & sizing.
enum class GspWpr2Arch : u8
{
    Unknown = 0,
    Turing = 1,    // TU10x
    Ampere = 2,    // GA10x
    Ada = 3,       // AD10x
    Hopper = 4,    // GH10x
    Blackwell = 5, // GB10x / GB20x (e.g. RTX 5070 Ti GB203)
};

// OpenRM `GSP_FW_WPR_META_MAGIC` and revisions.
inline constexpr u64 kGspWpr2MetaMagic = 0xDC3AAE21371A60B3ull;
inline constexpr u64 kGspWpr2MetaRev1 = 1ull; // Turing / Ampere / Ada
inline constexpr u64 kGspWpr2MetaRev2 = 2ull; // Hopper / Blackwell
inline constexpr u32 kGspWpr2MetaWireBytes = 200u;

inline constexpr u64 kGspWpr2Align = 0x20000ull;      // 128 KiB WPR2 boundary granularity
inline constexpr u64 kGspWpr2ElfAlign = 0x10000ull;   // 64 KiB GSP-RM ELF alignment
inline constexpr u64 kGspWpr2HeapAlign = 0x100000ull; // 1 MiB heap & vGPU alignment
inline constexpr u64 kGspWpr2MetaPageBytes = 4096ull; // 4 KiB WPR2 metadata page
inline constexpr u64 kGspWpr2FrtsDefaultBytes = 0x100000ull;
inline constexpr u64 kGspWpr2BootloaderDefaultBytes = 0x20000ull;
inline constexpr u64 kGspWpr2ReservedTailDefaultBytes = 0x100000ull;
inline constexpr u64 kGspWpr2NonWprHeapDefaultBytes = 0x100000ull;
inline constexpr u64 kGspWpr2DefaultFwEstimateBytes = 0x03200000ull; // ~50 MiB typical GSP-RM ELF

/// Input configuration for top-down WPR2 subregion calculation.
struct GspWpr2Config
{
    GspWpr2Arch arch;
    u64 fb_size;             // full physical VRAM bytes (handles >4 GiB, e.g. 16 GiB GB203)
    u64 gsp_fw_size;         // GSP-RM ELF size in bytes
    u64 bootloader_size;     // 0 -> kGspWpr2BootloaderDefaultBytes
    u64 signature_size;      // optional signature byte count
    u64 frts_size;           // 0 -> kGspWpr2FrtsDefaultBytes
    u64 heap_size_override;  // 0 -> GspWpr2DefaultHeapBytes(arch)
    u64 vgpu_partition_size; // 0 -> bare metal (no vGPU/SR-IOV carve-out)
    u64 reserved_tail_size;  // 0 -> kGspWpr2ReservedTailDefaultBytes
    u64 sysmem_radix3_elf_pa;
    u64 sysmem_boot_args_pa;
};

/// OpenRM-aligned `GspFwWprMeta` describing top-down VRAM carve-up for WPR2.
struct GspWpr2Meta
{
    u64 magic;
    u64 revision;
    u64 sysmem_addr_of_radix3_elf;
    u64 size_of_radix3_elf;
    u64 sysmem_addr_of_boot_args;
    u64 size_of_bootloader;
    u64 size_of_signature;
    u64 fb_size;
    u64 gsp_fw_wpr_start;
    u64 gsp_fw_wpr_end;
    u64 frts_offset;
    u64 frts_size;
    u64 boot_bin_offset;
    u64 boot_bin_size;
    u64 gsp_fw_offset;
    u64 gsp_fw_size;
    u64 gsp_fw_wpr_meta_offset;
    u64 gsp_fw_wpr_meta_size;
    u64 gsp_fw_heap_offset;
    u64 gsp_fw_heap_size;
    u64 vgpu_partition_offset;
    u64 vgpu_partition_size;
    u64 non_wpr_heap_offset;
    u64 non_wpr_heap_size;
    u32 arch;
    u32 verified;
};

/// Arch-specific default GSP-RM heap size inside WPR2.
u64 GspWpr2DefaultHeapBytes(GspWpr2Arch arch);

/// Compute a validated top-down WPR2 layout for Turing/Ampere/Ada/Hopper/Blackwell.
::duetos::core::Result<void> GspComputeWpr2Meta(const GspWpr2Config& cfg, GspWpr2Meta* out);

/// Validate every magic/revision/alignment/ordering/bounds invariant of `GspWpr2Meta`.
::duetos::core::Result<void> GspWpr2MetaValidate(const GspWpr2Meta& meta);

/// Wire little-endian encode/decode of `GspWpr2Meta`.
::duetos::core::Result<void> GspWpr2MetaEncode(const GspWpr2Meta& meta, u8* out_buf, u32 out_cap, u32* out_bytes);
::duetos::core::Result<void> GspWpr2MetaDecode(const u8* buf, u32 buf_len, GspWpr2Meta* out);

// --- 3-Level Radix-3 Page-Table Builder (`lvl0 -> lvl1 -> lvl2 -> 4 KiB FW pages`) ---

inline constexpr u64 kGspRadix3EntriesPerPage = 512ull;                         // 512 * 8B = 4096B per table page
inline constexpr u64 kGspRadix3MaxFwBytes = 2ull * 1024ull * 1024ull * 1024ull; // 2 GiB cap

/// Computed 3-level Radix-3 page-table geometry for staging a GSP ELF in host DMA memory.
struct GspRadix3Layout
{
    u64 fw_size;
    u64 fw_pages;
    u64 lvl0_pages; // always 1
    u64 lvl1_pages;
    u64 lvl2_pages;
    u64 total_pt_pages;
    u64 lvl0_offset;
    u64 lvl1_offset;
    u64 lvl2_offset;
    u64 total_pt_bytes;
};

/// Pure freestanding 3-level Radix-3 page-table layout calculator, PTE writer, and walker.
struct GspRadix3Builder
{
    static ::duetos::core::Result<GspRadix3Layout> ComputeLayout(u64 fw_size);

    static ::duetos::core::Result<void> BuildContiguous(u8* pt_virt, u64 pt_bytes, u64 pt_phys, u64 fw_phys,
                                                        u64 fw_size, GspRadix3Layout* out_layout);

    static ::duetos::core::Result<void> BuildScatterGather(u8* pt_virt, u64 pt_bytes, u64 pt_phys,
                                                           const u64* fw_page_phys, u64 fw_page_count, u64 fw_size,
                                                           GspRadix3Layout* out_layout);

    static ::duetos::core::Result<u64> ResolvePage(const u8* pt_virt, u64 pt_bytes, u64 pt_phys,
                                                   const GspRadix3Layout& layout, u64 fw_page_index);
};

// --- LibOS Boot Arguments (`LibosMemoryRegionInitArgument` array) ---

enum class LibosMemoryRegionKind : u8
{
    None = 0,
    Contiguous = 1,
    Radix3 = 2,
};

enum class LibosMemoryRegionLoc : u8
{
    None = 0,
    Sysmem = 1,
    Fb = 2,
    Prf = 3,
};

/// Pack an 8-character ASCII identifier into a big-endian 64-bit LibOS `id8` tag.
constexpr u64 GspLibosMakeId8(const char (&tag)[9])
{
    return (static_cast<u64>(static_cast<u8>(tag[0])) << 56u) | (static_cast<u64>(static_cast<u8>(tag[1])) << 48u) |
           (static_cast<u64>(static_cast<u8>(tag[2])) << 40u) | (static_cast<u64>(static_cast<u8>(tag[3])) << 32u) |
           (static_cast<u64>(static_cast<u8>(tag[4])) << 24u) | (static_cast<u64>(static_cast<u8>(tag[5])) << 16u) |
           (static_cast<u64>(static_cast<u8>(tag[6])) << 8u) | static_cast<u64>(static_cast<u8>(tag[7]));
}

inline constexpr u64 kLibosRegionIdCmdq = GspLibosMakeId8("CMDQ    ");
inline constexpr u64 kLibosRegionIdMsgq = GspLibosMakeId8("MSGQ    ");
inline constexpr u64 kLibosRegionIdLogInit = GspLibosMakeId8("LOGINIT ");
inline constexpr u64 kLibosRegionIdLogIntr = GspLibosMakeId8("LOGINTR ");
inline constexpr u64 kLibosRegionIdLogRm = GspLibosMakeId8("LOGRM   ");
inline constexpr u64 kLibosRegionIdWpr2Meta = GspLibosMakeId8("WPR2META");
inline constexpr u64 kLibosRegionIdRmArgs = GspLibosMakeId8("RMARGS  ");

inline constexpr u32 kLibosMemRegionWireBytes = 32u;
inline constexpr u32 kGspLibosMaxRegions = 16u;

/// Single LibOS boot-time memory region descriptor (32 bytes on the wire).
struct LibosMemoryRegionInitArgument
{
    u64 id8;
    u64 pa;
    u64 size;
    LibosMemoryRegionKind kind;
    LibosMemoryRegionLoc loc;
    u8 reserved[6];
};

/// Builder/container for a LibOS `LibosMemoryRegionInitArgument[]` boot-args table.
struct GspLibosBootArgs
{
    u32 region_count;
    u32 reserved;
    LibosMemoryRegionInitArgument regions[kGspLibosMaxRegions];
};

/// Standard set of memory regions passed to GSP LibOS at boot.
struct GspLibosStandardRegions
{
    u64 cmdq_pa;
    u64 cmdq_size;
    u64 msgq_pa;
    u64 msgq_size;
    u64 loginit_pa;
    u64 loginit_size;
    u64 logintr_pa;
    u64 logintr_size;
    u64 logrm_pa;
    u64 logrm_size;
    u64 wpr2_meta_fb_off;
    u64 wpr2_meta_size;
    bool log_uses_radix3;
};

void GspLibosBootArgsInit(GspLibosBootArgs* args);
::duetos::core::Result<void> GspLibosBootArgsAddRegion(GspLibosBootArgs* args,
                                                       const LibosMemoryRegionInitArgument& region);
::duetos::core::Result<void> GspLibosBootArgsBuildStandard(const GspLibosStandardRegions& spec,
                                                           GspLibosBootArgs* out_args);
const LibosMemoryRegionInitArgument* GspLibosBootArgsFindRegion(const GspLibosBootArgs& args, u64 id8);
::duetos::core::Result<void> GspLibosBootArgsEncode(const GspLibosBootArgs& args, u8* out_page, u32 out_cap,
                                                    u32* out_bytes);
::duetos::core::Result<void> GspLibosBootArgsDecode(const u8* page, u32 page_bytes, GspLibosBootArgs* out_args);

// ===========================================================================
// 3. Concrete GSP-RM RPC Command & Event Codecs
// ===========================================================================

// OpenRM `NV_VGPU_MSG_FUNCTION_*` command IDs (CPU -> GSP).
inline constexpr u32 kGspRpcFnFree = 2u;
inline constexpr u32 kGspRpcFnRmAlloc = 72u;
inline constexpr u32 kGspRpcFnRmControl = 73u;
inline constexpr u32 kGspRpcFnSetSystemInfo = 76u;
inline constexpr u32 kGspRpcFnSetRegistry = 77u;

// OpenRM `NV_VGPU_MSG_EVENT_*` event/response IDs (GSP -> CPU).
inline constexpr u32 kGspRpcEvtInitDone = 0x1000u;
inline constexpr u32 kGspRpcEvtRunCpuSequencer = 0x1001u;
inline constexpr u32 kGspRpcEvtPostNocatRecord = 0x1002u;

inline constexpr u32 kGspRpcSetSystemInfoWireBytes = 68u;
inline constexpr u32 kGspRpcRmAllocHeaderBytes = 24u;
inline constexpr u32 kGspRpcRmControlHeaderBytes = 24u;
inline constexpr u32 kGspRpcRmFreeWireBytes = 16u;
inline constexpr u32 kGspRpcInitDoneWireBytes = 32u;
inline constexpr u32 kGspRpcPostNocatHeaderBytes = 24u;
inline constexpr u32 kGspRpcCpuSeqHeaderBytes = 12u;
inline constexpr u32 kGspRpcCpuSeqOpWireBytes = 20u;

inline constexpr u32 kGspRpcMaxInlineParams = 256u;
inline constexpr u32 kGspRegistryMaxEntries = 16u;
inline constexpr u32 kGspRegistryNameMax = 48u;
inline constexpr u32 kGspRegistryDataMax = 64u;
inline constexpr u32 kGspRpcNocatDiagMax = 128u;
inline constexpr u32 kGspSeqMaxOps = 32u;

/// Typed payload for `GSP_SET_SYSTEM_INFO` (PCI BDF/VID/DID/subsys/IOMMU/VRAM).
struct GspRpcSetSystemInfo
{
    u64 gpu_phys_addr;      // BAR0 physical base
    u64 gpu_phys_fb_addr;   // BAR1 physical base
    u64 gpu_phys_inst_addr; // BAR2/BAR3 physical base
    u64 gpu_vram_size_bytes;
    u64 nv_domain_bus_device_func;
    u32 pci_domain;
    u16 pci_vendor_id;
    u16 pci_device_id;
    u16 pci_subsys_vendor_id;
    u16 pci_subsys_device_id;
    u8 pci_bus;
    u8 pci_device;
    u8 pci_function;
    u8 pci_revision_id;
    u8 iommu_enabled;
    u8 rebar_enabled;
    u8 max_pcie_link_speed;
    u8 max_pcie_link_width;
    u32 chip_arch;
    u32 chip_impl;
};

enum class GspRegistryValueType : u8
{
    Dword = 1,
    Binary = 2,
    String = 3,
};

struct GspRegistryEntry
{
    char name[kGspRegistryNameMax];
    GspRegistryValueType type;
    u8 pad[3];
    u32 dword_value;
    u32 data_len;
    u8 data[kGspRegistryDataMax];
};

/// Typed payload for `GSP_SET_REGISTRY` (packed registry key-value table).
struct GspRpcSetRegistry
{
    u32 entry_count;
    GspRegistryEntry entries[kGspRegistryMaxEntries];
};

/// Typed payload for `GSP_RM_ALLOC`.
struct GspRpcRmAlloc
{
    u32 h_client;
    u32 h_parent;
    u32 h_object;
    u32 h_class;
    u32 status;
    u32 params_size;
    u8 params[kGspRpcMaxInlineParams];
};

/// Typed payload for `GSP_RM_CONTROL`.
struct GspRpcRmControl
{
    u32 h_client;
    u32 h_object;
    u32 cmd;
    u32 status;
    u32 flags;
    u32 params_size;
    u8 params[kGspRpcMaxInlineParams];
};

/// Typed payload for `GSP_RM_FREE`.
struct GspRpcRmFree
{
    u32 h_client;
    u32 h_parent;
    u32 h_object;
    u32 status;
};

/// Typed payload for `GSP_INIT_DONE` event/response.
struct GspRpcInitDone
{
    u32 status;
    u32 fw_version_major;
    u32 fw_version_minor;
    u32 fw_version_patch;
    u64 gsp_init_time_us;
    u32 active_engines_mask;
    u32 flags;
};

/// Typed payload for `GSP_POST_NOCAT_RECORD` diagnostic event.
struct GspRpcPostNocatRecord
{
    u32 error_code;
    u32 severity;
    u64 timestamp_ns;
    u32 source_engine;
    u32 diag_len;
    char diag[kGspRpcNocatDiagMax];
};

/// Opcode set for `GSP_RUN_CPU_SEQUENCER` (decode/validate only; never executed on HW here).
enum class GspSeqOpcode : u32
{
    RegWrite = 0u,
    RegModify = 1u,
    RegPoll = 2u,
    DelayUs = 3u,
    RegStore = 4u,
};

struct GspSeqOp
{
    GspSeqOpcode opcode;
    u32 addr;
    u32 mask;
    u32 value;
    u32 timeout_us;
};

/// Typed payload for `GSP_RUN_CPU_SEQUENCER` event/response.
struct GspRpcRunCpuSequencer
{
    u32 buffer_size_dwords;
    u32 cmd_index;
    u32 op_count;
    GspSeqOp ops[kGspSeqMaxOps];
};

// Registry builder helpers.
::duetos::core::Result<void> GspRegistryAddDword(GspRpcSetRegistry* reg, const char* name, u32 value);
::duetos::core::Result<void> GspRegistryAddString(GspRpcSetRegistry* reg, const char* name, const char* value);
::duetos::core::Result<void> GspRegistryAddBinary(GspRpcSetRegistry* reg, const char* name, const u8* data,
                                                  u32 data_len);

// Typed RPC payload encode/decode functions.
::duetos::core::Result<void> GspRpcEncodeSetSystemInfo(const GspRpcSetSystemInfo& in, u8* out, u32 cap, u32* out_len);
::duetos::core::Result<void> GspRpcDecodeSetSystemInfo(const u8* in, u32 len, GspRpcSetSystemInfo* out);

::duetos::core::Result<void> GspRpcEncodeSetRegistry(const GspRpcSetRegistry& in, u8* out, u32 cap, u32* out_len);
::duetos::core::Result<void> GspRpcDecodeSetRegistry(const u8* in, u32 len, GspRpcSetRegistry* out);

::duetos::core::Result<void> GspRpcEncodeRmAlloc(const GspRpcRmAlloc& in, u8* out, u32 cap, u32* out_len);
::duetos::core::Result<void> GspRpcDecodeRmAlloc(const u8* in, u32 len, GspRpcRmAlloc* out);

::duetos::core::Result<void> GspRpcEncodeRmControl(const GspRpcRmControl& in, u8* out, u32 cap, u32* out_len);
::duetos::core::Result<void> GspRpcDecodeRmControl(const u8* in, u32 len, GspRpcRmControl* out);

::duetos::core::Result<void> GspRpcEncodeRmFree(const GspRpcRmFree& in, u8* out, u32 cap, u32* out_len);
::duetos::core::Result<void> GspRpcDecodeRmFree(const u8* in, u32 len, GspRpcRmFree* out);

::duetos::core::Result<void> GspRpcEncodeInitDone(const GspRpcInitDone& in, u8* out, u32 cap, u32* out_len);
::duetos::core::Result<void> GspRpcDecodeInitDone(const u8* in, u32 len, GspRpcInitDone* out);

::duetos::core::Result<void> GspRpcEncodePostNocatRecord(const GspRpcPostNocatRecord& in, u8* out, u32 cap,
                                                         u32* out_len);
::duetos::core::Result<void> GspRpcDecodePostNocatRecord(const u8* in, u32 len, GspRpcPostNocatRecord* out);

::duetos::core::Result<void> GspRpcEncodeRunCpuSequencer(const GspRpcRunCpuSequencer& in, u8* out, u32 cap,
                                                         u32* out_len);
::duetos::core::Result<void> GspRpcDecodeRunCpuSequencer(const u8* in, u32 len, GspRpcRunCpuSequencer* out);

/// Boot-time self-test exercising multi-page wrap-around `cmdq`/`msgq` framing,
/// 16 GiB Blackwell WPR2 metadata, Radix-3 page tables, LibOS boot args, and
/// typed RPC codecs. Zero MMIO access; returns true on PASS.
bool GspRpcSelfTest();

} // namespace duetos::drivers::gpu::nvidia
