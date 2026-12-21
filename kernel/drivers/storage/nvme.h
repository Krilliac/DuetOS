#pragma once

#include "drivers/storage/nvme_ns.h"
#include "drivers/storage/nvme_quirks.h"
#include "power/shutdown.h"
#include "power/suspend.h"
#include "util/types.h"

/*
 * DuetOS NVMe driver — v0.
 *
 * Minimum viable driver for the "SSD path" — M.2 NVMe is the
 * dominant storage form factor for modern PCs, and QEMU's
 * `-device nvme` exercises the same register + queue model as
 * real silicon (PCIe class 0x01 / subclass 0x08 / prog_if 0x02).
 *
 * Scope limits (v0):
 *   - Polling-mode only. No IRQ wiring. Each I/O busy-waits
 *     on the completion queue's phase tag flip, with an
 *     HPET-based deadline derived from CAP.TO. Fine for a
 *     boot-time self-test + initial filesystem bring-up;
 *     MSI-X wiring lands when a workload cares about CPU
 *     time during I/O.
 *   - One admin queue pair (QID 0) + one I/O queue pair
 *     (QID 1), each sized against CAP.MQES (capped at 64
 *     entries so both queues fit on one 4 KiB page each).
 *     No per-CPU queues, no interrupt coalescing.
 *   - Namespace 1 only. NVMe supports 1..65535; NSID=1 is the
 *     only namespace QEMU exposes by default and covers every
 *     consumer-class SSD.
 *   - 512-byte or 4 KiB sector support (whichever the
 *     namespace reports via LBA Format 0). No multi-format
 *     namespaces.
 *   - Multi-page transfers via PRP1 + PRP2 (two pages) or
 *     PRP1 + single-level PRP list (up to 16 pages per
 *     command, bounded by the staging buffer + MDTS from
 *     Identify Controller). Chained PRP lists not yet
 *     implemented — a single list page covers 2 MiB of
 *     payload, well above our staging cap.
 *   - All I/O goes through a pre-allocated 64 KiB contiguous
 *     staging buffer (physically contiguous by construction,
 *     required because user buffers aren't guaranteed to be).
 *     Read = device-to-staging + staging-to-user memcpy;
 *     write = user-to-staging memcpy + staging-to-device.
 *   - No write path beyond `NvmeWrite` — there's no write
 *     coalescing, no FUA flag, no Flush command. Writes hit
 *     the device immediately.
 *
 * Real-hardware hardening (present, differs from QEMU-only v0):
 *   - CAP.MPSMIN / MPSMAX validated against the host 4 KiB page
 *     size before CC.MPS is programmed. A controller that
 *     refuses 4 KiB fails init cleanly rather than locking up.
 *   - CAP.TO honoured as the upper bound on every CSTS.RDY
 *     transition (spec says this is the wall-clock limit the
 *     controller is allowed). Replaces the fixed pause-loop
 *     budget that happened to be ~1 second on a modern CPU.
 *   - NVMe completion status (SC + SCT + DNR/M bits) logged on
 *     every failed command so a real-disk error surfaces with
 *     enough information to triage without a bus analyser.
 *
 * Discovery + bring-up sequence:
 *   1. PCI scan for {class 0x01, subclass 0x08, prog_if 0x02}.
 *   2. BAR0 -> MapMmio; read CAP, VS, derive doorbell stride.
 *   3. Reset (CC.EN=0, wait CSTS.RDY=0).
 *   4. Allocate admin SQ + CQ (one 4 KiB frame each).
 *   5. Program AQA, ASQ, ACQ. Enable (CC.EN=1, wait RDY=1).
 *   6. Identify Controller (CNS=1) + Identify Namespace
 *      (CNS=0, NSID=1). Derive namespace size + LBA size.
 *   7. Create I/O CQ then I/O SQ (queue id 1).
 *   8. Register as a BlockDevice via the block layer.
 *
 * Context: kernel. `NvmeInit` runs once at boot after
 * PciEnumerate + BlockLayerInit. Safe no-op when no NVMe
 * controller is present.
 */

namespace duetos::drivers::storage
{

/// Discover and bring up up to `kMaxNvmeControllers` (4) NVMe controllers
/// on the PCI bus. Registers each controller's active namespaces as block
/// devices (`nvme0n1..n8`, `nvme1n1..n8`, ...). Logs one banner line per
/// phase so boot-log grep can follow progress. No-op when no NVMe
/// controller exists. Idempotent: returns early when already initialized
/// (the fault-domain restart path runs Teardown first).
void NvmeInit();

/// Global fail-closed write lock (`no-disk-write=1` cmdline safety).
/// When enabled, refuses all NVMe block writes, discards, and panic-time
/// crash-dump / fix-journal disk writes with zero hardware commands issued.
void NvmeSetNoDiskWrite(bool enable);
bool NvmeNoDiskWriteEnabled();

/// Free the controller's DMA-backed queues, staging buffer, and
/// PRP list, then reset every cached field so a subsequent
/// `NvmeInit` re-walks PCI cleanly. The MMIO mapping for BAR0
/// and the block-layer handle leak (same caveat ahci / pci /
/// framebuffer document for their MMIO mappings + block
/// handles). Idempotent.
void NvmeTeardown();

/// S3 suspend hooks. Prepare refuses when any I/O is in flight; otherwise
/// sends the normal shutdown notification (CC.SHN=01b, CSTS.SHST=10b; a
/// controller that does not complete it refuses the suspend), disables
/// CC.EN (waiting for CSTS.RDY=0), masks MSI-X, and clears PCI BME while
/// retaining mapped MMIO and DMA queue/staging buffers. Resume re-programs
/// the controller over existing MMIO/DMA buffers without calling
/// `mm::MapMmio` or allocating frames.
::duetos::power::SuspendVerdict NvmeSuspendPrepare();
void NvmeSuspendResume();

/// Shutdown hook (power/shutdown.h, ControllerOff phase; reboot and
/// power-off): close I/O admission, drain in-flight commands (bounded,
/// 2 s), then CC.SHN=01b and poll CSTS.SHST==10b (bounded, 5 s). Prints
/// `[nvme] shutdown-notify ctrl=N shst=S`. Controllers stay offline
/// afterwards; late I/O fails cleanly. Process context.
void NvmeShutdownPrepare(::duetos::power::ShutdownKind kind);

/// Boot-time self-test: if an NVMe block device exists, reads
/// LBA 0 and asserts the first 8 bytes match the marker
/// `tools/qemu/run.sh` seeded into the scratch disk image
/// ("DUETOS"). Prints one PASS/FAIL line to COM1. If no NVMe
/// device is present (no controller or register failed), logs
/// "skipped" — not a test failure.
void NvmeSelfTest();

/// Surprise-removal sweep: if a controller is online, read CSTS and
/// latch it offline when the MMIO decode reads all-ones (controller
/// hot-unplugged) or the fatal-status bit (CFS) is set. Called from
/// the kernel heartbeat so a drive yanked while idle is noticed
/// within one beat instead of only at the next I/O. Silent when the
/// controller is healthy.
void NvmeHealthPoll();

// -------------------------------------------------------------
// Live hot-unplug detach + re-attach recovery (Wave 19).
// -------------------------------------------------------------

inline constexpr u32 kNvmeMmioGone = 0xFFFFFFFFu;
inline constexpr u32 kNvmeCstsReady = 1u << 0;
inline constexpr u32 kNvmeCstsCfs = 1u << 1;

// NVMe 2.0 sec 3.1: BAR0 must cover controller property registers (0x00..0x37)
// and at least the admin SQ0/CQ0 doorbells (0x1000..0x1007) before reading CAP.
inline constexpr u64 kNvmeBar0MinInitialBytes = 0x1008ULL;
inline constexpr u64 kNvmeBar0DoorbellBase = 0x1000ULL;

/// True iff NVMe BAR0 is large enough to map and read CAP/VS/CC/CSTS/AQA/ASQ/ACQ
/// and the initial admin SQ/CQ doorbells.
constexpr bool NvmeBar0InitialSizeValid(u64 bar0_size)
{
    return bar0_size >= kNvmeBar0MinInitialBytes;
}

/// True iff NVMe BAR0 covers all SQ/CQ doorbells for queue IDs `0..max_qid`
/// given `CAP.DSTRD` (`dstrd` in `0..15`, doorbell stride = `4 << dstrd`).
constexpr bool NvmeBar0DoorbellSizeValid(u64 bar0_size, u32 dstrd, u32 max_qid)
{
    if (dstrd > 15u || max_qid > 0xFFFFu)
        return false;
    const u64 stride = 4ULL << dstrd;
    const u64 last_db_index = 2ULL * static_cast<u64>(max_qid) + 1ULL;
    const u64 required = kNvmeBar0DoorbellBase + last_db_index * stride + 4ULL;
    return bar0_size >= required;
}

enum class NvmeHotplugAction : u8
{
    None = 0,
    Detach,
    Reattach,
};

/// True when a freshly read CSTS register indicates surprise-removal
/// (all-ones MMIO decode) or Controller Fatal Status (CFS).
constexpr bool NvmeCstsIsGone(u32 csts)
{
    return csts == kNvmeMmioGone || (csts & kNvmeCstsCfs) != 0u;
}

/// Pure transition classifier for NVMe hot-unplug / hot-reattach polling.
/// `pending_detach` covers mid-I/O surprise removal where `SubmitAndWait`
/// latched `online = false` while holding a queue lock and deferred full
/// detach + block-handle teardown to the hotplug poll.
constexpr NvmeHotplugAction NvmeEvaluateHotplugTransition(bool was_online, bool was_detached, u32 csts,
                                                          bool pending_detach = false)
{
    if (pending_detach)
        return NvmeHotplugAction::Detach;
    if (was_online && NvmeCstsIsGone(csts))
        return NvmeHotplugAction::Detach;
    if (!was_online && was_detached && !NvmeCstsIsGone(csts))
        return NvmeHotplugAction::Reattach;
    return NvmeHotplugAction::None;
}

/// Cleanly detach the NVMe controller: drain in-flight I/O, quiesce CC.EN
/// when MMIO is decoded, mask MSI-X, and unregister all active `nvme0n1..nK`
/// block handles without leaking MMIO or crashing in-flight callers.
/// Idempotent: returns false if already detached and offline.
bool NvmeHandleDetach();

/// Re-attach a detached NVMe controller: restore PCI BAR0/BME, reset CC.EN,
/// reprogram admin queues over existing DMA pages, re-run Identify Controller
/// + CNS=0x02 Active Namespace List, recreate I/O SQ/CQ, and re-register
/// `nvme0n1..nK` block handles. Preserves S3 zero-MapMmio/zero-KMalloc caches.
bool NvmeReattach();

/// Live hotplug poll: detaches on surprise-removal/CFS and attempts clean
/// re-attach once a detached controller returns valid non-CFS CSTS.
void NvmeHotplugPoll();

/// Translate an NVMe status-code-type / status-code pair into a
/// short human-readable name. SCT 0 = Generic Command Status,
/// SCT 1 = Command Specific Status, SCT 2 = Media and Data
/// Integrity Errors, SCT 7 = Vendor specific. The most common
/// codes (success, invalid opcode, internal error, LBA out of
/// range, etc.) get explicit names; anything we haven't catalogued
/// returns "unknown" so callers can still print the raw (sct, sc)
/// pair.
const char* NvmeStatusName(u8 sct, u8 sc);

/// Translate an NVMe admin-set opcode (set 0) or NVM-set opcode
/// (set 1) to its name. `set` matches the I/O queue convention:
/// 0 = admin queue, 1 = an NVM I/O queue. Returns "unknown" for
/// codes outside the small subset this driver issues.
const char* NvmeOpcodeName(u8 set, u8 opcode);

// -------------------------------------------------------------
// Panic-time surface.
//
// The polled-completion path in the regular I/O loop already
// works without scheduler / IRQ / slab dependencies — it
// busy-waits on the CQ phase tag, no allocations along the way.
// The only thing missing for crash-dump persistence is a
// stable LBA range to write into and a thin wrapper that
// chunks an arbitrary byte buffer through the per-command
// staging cap. Both live here so the diag/minidump module can
// reach them without pulling in the block layer.
//
// Reservation policy: crash dumps are written ONLY into a GPT
// partition DuetOS positively owns — one the installer laid with
// kDuetCrashDumpTypeGuid (discovered via GptFindCrashDumpRegion and
// bounds-checked by GptCrashDumpRegionSane). There is no "tail of the
// namespace" fallback: on a disk DuetOS didn't partition (a real
// machine's SSD with Windows/Linux installed) the namespace tail is
// the user's data + the backup GPT, and writing there corrupts the
// partition table. No owned region → no disk persistence (the
// serial/debugcon copy of the dump still emits). `kNvmeDumpReserved-
// Sectors` is now only the MINIMUM size an owned crash-dump partition
// must be, not a tail offset.
// -------------------------------------------------------------

inline constexpr u64 kNvmeDumpReservedSectors = 8192; // 4 MiB at 512B sectors

/// True iff an NVMe namespace was discovered + brought up. Read
/// as a precondition by the panic path before calling
/// NvmePanicWriteDump.
bool NvmeAvailable();

/// Block-layer handle for the primary namespace (index 0 / nvme0n1).
/// Returns kBlockHandleInvalid (0xFFFFFFFFu) when offline or no namespace.
u32 NvmeBlockHandle();

/// Sector size of namespace 0 (512..4096). 0 if no namespace.
u32 NvmeNamespaceSectorSize();

/// Sector count of namespace 0. 0 if no namespace.
u64 NvmeNamespaceSectorCount();

/// Number of active namespaces enumerated and registered (0..kNvmeMaxNamespaces).
u32 NvmeNamespaceCount();

/// Read-only descriptor for active namespace slot `idx` (0 .. NvmeNamespaceCount()-1).
/// Returns nullptr when offline or `idx` is out of range.
const NvmeNamespaceDesc* NvmeNamespaceInfo(u32 idx);

/// Block-layer handle for active namespace slot `idx` (0 .. NvmeNamespaceCount()-1).
/// Returns kBlockHandleInvalid (0xFFFFFFFFu) when offline or `idx` is out of range.
u32 NvmeBlockHandleAt(u32 idx);

// -------------------------------------------------------------
// Multi-controller (0 .. kMaxNvmeControllers-1) & telemetry surface (Wave 23).
// -------------------------------------------------------------

/// Number of discovered NVMe controllers tracked by the driver (0..kMaxNvmeControllers).
u32 NvmeControllerCount();

/// True iff controller slot `ctrl_idx` is currently online.
bool NvmeControllerOnline(u32 ctrl_idx);

/// Completions, over all controllers since boot, that a waiter found only by
/// its timeout because no interrupt arrived. Stays 0 on a healthy interrupt
/// path; each one cost that request up to a timer tick. Shown by `lsblk`.
u64 NvmeMissedIrqCompletions();

/// Number of active namespaces on controller `ctrl_idx`.
u32 NvmeControllerNamespaceCount(u32 ctrl_idx);

/// Read-only descriptor for namespace `ns_idx` on controller `ctrl_idx`.
const NvmeNamespaceDesc* NvmeControllerNamespaceInfo(u32 ctrl_idx, u32 ns_idx);

/// Block-layer handle for namespace `ns_idx` on controller `ctrl_idx`.
u32 NvmeControllerBlockHandleAt(u32 ctrl_idx, u32 ns_idx);

/// Read-only Identify Controller capability snapshot (HMB/APST/MDTS/SANICAP/VWC)
/// for controller `ctrl_idx`, or nullptr if out of range / not initialized.
const NvmeControllerCaps* NvmeControllerCapsInfo(u32 ctrl_idx);

/// Read-only CMB (Controller Memory Buffer) decode for controller `ctrl_idx`,
/// or nullptr if out of range / not initialized.
const NvmeCmbInfo* NvmeControllerCmbInfo(u32 ctrl_idx);

/// Issue a read-only Admin `Get Log Page` (LID 0x02 SMART/Health Information)
/// command against controller `ctrl_idx` and decode into `*out`. Returns true
/// on success; safe to call on any online controller (returns false when
/// offline, out of range, or unsupported).
bool NvmeReadSmartLog(u32 ctrl_idx, NvmeSmartLog* out);

/// Issue a multi-range NVM Dataset Management / TRIM (Opcode 0x09, AD=1)
/// command against namespace slot `ns_idx` on controller `ctrl_idx`.
/// Strictly refuses with zero hardware commands issued when `no-disk-write` /
/// `BootNoDiskWrite()` is active, controller/namespace is offline, or any range
/// overflows namespace capacity.
bool NvmeSubmitDsmTrim(u32 ctrl_idx, u32 ns_idx, const NvmeDsmRange* ranges, u32 range_count);

/// First LBA of the reserved crash-dump region — the start of the
/// DuetOS-owned kDuetCrashDumpTypeGuid partition, bounds-checked sane.
/// Returns 0 when no namespace OR no owned/sane region exists (e.g. a
/// disk DuetOS didn't partition); a 0 return means "skip disk
/// persistence". Callers MUST treat 0 as "no reservation".
u64 NvmeDumpReservedLba();

/// Write `len` bytes of `bytes` to the reserved crash-dump
/// region starting at `NvmeDumpReservedLba()`. Splits the
/// buffer into per-command chunks bounded by the staging
/// buffer + MDTS, copies each chunk into the staging buffer,
/// issues a polled NVM Write, and walks to the next chunk.
/// Returns true iff EVERY command completed without error.
///
/// Safe to call from panic / trap context: no allocations,
/// no locks, no scheduler dependencies. The driver's existing
/// SubmitAndWait already polls on the CQ phase tag with an
/// HPET-bounded deadline. Worst case at panic time is the
/// HPET deadline fires and we report a partial write — the
/// debugcon copy of the same bytes is still on the host.
bool NvmePanicWriteDump(const u8* bytes, u64 len);

/// True iff the most recent `NvmePanicWriteDump` call
/// succeeded. Reset to false on every call. Used by the
/// `lastdump` shell command to confirm whether a dump
/// landed on the reserved region this boot.
bool NvmePanicWriteSucceededLast();

/// Number of bytes the most recent `NvmePanicWriteDump`
/// successfully wrote. Even on a partial write this counts
/// the bytes that DID land — useful for triage when a real
/// disk hits a write error part-way through.
u64 NvmePanicLastWriteBytes();

/// True iff the most recent `NvmePanicWriteDump` call stopped because the
/// device was busy (DP-12): outside a real panic the writer only try-locks the
/// staging / queue / admin locks (trap context, IF=0), and a held lock, or a
/// command still outstanding from an earlier timed-out dump write, skips the
/// persist. That is a skip, not a device failure.
bool NvmePanicLastWriteDeviceBusy();

/// First LBA of the reserved fix-journal region — the second
/// half of the crash-dump reservation. The minidump owns the
/// first half (2 MiB at v0); the fix journal owns the back half.
/// 0 if no namespace.
u64 NvmeFixJournalReservedLba();

/// Same contract as `NvmePanicWriteDump`, but writes to the
/// second half of the reserved region — used by the panic path
/// to durably persist the in-RAM fix journal before halting.
/// Capped at half the reserved size (2 MiB at v0); fix journal
/// payloads are bounded at 128 KiB so this is comfortable.
bool NvmePanicWriteFixJournal(const u8* bytes, u64 len);

} // namespace duetos::drivers::storage
