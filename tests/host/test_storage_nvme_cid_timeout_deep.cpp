// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass findings C-S2 and C-S8 (NVMe part):
//
//   S2  SubmitAndWait must match a completion to its command by CID/SQID
//       (NVMe base spec 2.0 sec 4.6), discard stale CQEs, and reclaim a
//       timed-out command before it reports failure: Abort (admin 08h), or a
//       controller reset (CC.EN=0, CSTS.RDY=0) when the Abort fails. The DSM
//       path must not free its range page while the controller may still own it.
//   S8  The panic writer must never read (and persist) bytes past the end of
//       the caller's payload when the payload is not sector-sized.
//
// The production functions are compiled verbatim from kernel/drivers/storage/
// nvme.cpp via host_kernel_function (SubmitAndWait and its helpers,
// SubmitDsmTrimInternal, NvmeDoIo/NvmeDoIoBounded, BuildPrp,
// PanicWriteChunked). Mirrored (not linked): the file-local Controller/Queue/
// SqEntry/CqEntry layouts and constants, the lock scopes, and the register
// accessors. Physical addresses are identity-mapped host pointers.
//
// A fake controller runs on every CpuPause / HpetDeadlinePassed call: it
// consumes SQEs up to the SQ tail doorbell, performs reads/writes against an
// in-memory medium, and posts CQEs per scenario (immediately, after a delay,
// never, as a late completion, or preceded by a stray CQE). It honours or
// ignores Abort and drops CSTS.RDY (aborting everything) when CC.EN is cleared.

#include "host_test_helper.h"

#include "diag/fma/ereport.h"
#include "drivers/pci/pci.h"
#include "drivers/storage/nvme.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <cstdint>
#include <cstring>
#include <vector>

namespace duetos::mm
{
using PhysAddr = u64;
constexpr u64 kPageSize = 4096;
} // namespace duetos::mm

namespace
{
int g_mutex_depth = 0;
int g_mutex_acquires = 0;
bool g_panic_in_progress = false;
std::vector<duetos::u64> g_freed_frames;
} // namespace

namespace duetos::sched
{
void MutexLock(Mutex*)
{
    ++g_mutex_depth;
    ++g_mutex_acquires;
}
void MutexUnlock(Mutex*)
{
    --g_mutex_depth;
}
bool WaitQueueBlockTimeout(WaitQueue*, u64)
{
    return false;
}
} // namespace duetos::sched

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::arch
{
void Cli() {}
void Sti() {}
bool IsEmulator()
{
    return false;
}
// Production: arch/x86_64/traps.cpp, set by core::Panic / the trap panic path
// before the NMI broadcast; never set by the ring-3 crash minidump path.
bool PanicInProgress()
{
    return g_panic_in_progress;
}
} // namespace duetos::arch

namespace duetos::diag::fma
{
void EreportPost(EreportClass, EreportSeverity, u64, u64, u64, const char*) {}
} // namespace duetos::diag::fma

namespace duetos::fs::gpt
{
bool GptFindCrashDumpRegion(u32, u64*, u64*)
{
    return false;
}
} // namespace duetos::fs::gpt

namespace
{
struct PciCfgWrite
{
    duetos::u8 offset;
    duetos::u32 value;
};
std::vector<PciCfgWrite> g_pci_writes;
duetos::u32 g_pci_cmd = 0x0006u; // MMIO + bus master
} // namespace

namespace duetos::drivers::pci
{
u32 PciConfigRead32(DeviceAddress, u8 offset)
{
    return offset == 0x04 ? g_pci_cmd : 0u;
}
void PciConfigWrite32(DeviceAddress, u8 offset, u32 value)
{
    g_pci_writes.push_back({offset, value});
    if (offset == 0x04)
        g_pci_cmd = value;
}
} // namespace duetos::drivers::pci

namespace duetos::drivers::storage
{
const char* NvmeStatusName(u8, u8)
{
    return "status";
}
const char* NvmeOpcodeName(u8, u8)
{
    return "opcode";
}
bool NvmeNoDiskWriteEnabled()
{
    return false;
}
u64 NvmeDumpReservedLba()
{
    return 100u;
}

void ModelTick(); // fake controller step (defined below)

namespace
{
// ---- mirrored constants / types from nvme.cpp -----------------------------
constexpr u64 kRegCc = 0x14;
constexpr u64 kRegCsts = 0x1C;
constexpr u64 kDoorbellBase = 0x1000;
constexpr u32 kCcEnable = 1U << 0;
constexpr u32 kCstsReady = 1U << 0;
constexpr u32 kCstsCfs = 1U << 1;
constexpr u16 kPciCmdBusMaster = 1U << 2;
constexpr u8 kAdminOpAbort = 0x08;
constexpr u8 kIoOpWrite = 0x01;
constexpr u8 kIoOpRead = 0x02;
constexpr u32 kIoBufPages = 16;
constexpr u32 kIoBufBytes = kIoBufPages * mm::kPageSize;
constexpr u64 kFallbackPauseBudget = 500ULL * 1000ULL * 1000ULL;
constexpr u32 kMmioGone = 0xFFFFFFFFu;

struct alignas(64) SqEntry
{
    u32 cdw0;
    u32 nsid;
    u64 rsvd;
    u64 mptr;
    u64 prp1;
    u64 prp2;
    u32 cdw10;
    u32 cdw11;
    u32 cdw12;
    u32 cdw13;
    u32 cdw14;
    u32 cdw15;
};
static_assert(sizeof(SqEntry) == 64);

struct alignas(16) CqEntry
{
    u32 cmd_specific;
    u32 rsvd;
    u32 sqhd_sqid;
    u32 cid_phase_status;
};
static_assert(sizeof(CqEntry) == 16);

struct Queue
{
    volatile SqEntry* sq;
    volatile CqEntry* cq;
    mm::PhysAddr sq_phys;
    mm::PhysAddr cq_phys;
    u32 entries;
    u32 sq_tail;
    u32 cq_head;
    u32 expected_phase;
    u32 id;
    sched::Mutex lock;
};

struct Controller
{
    u32 index;
    volatile u8* mmio;
    u64 cap_to_ms;
    u32 doorbell_stride_bytes;
    u32 mdts_max_bytes;
    Queue admin;
    Queue io;
    u32 ns_sector_size;
    NvmeNamespaceDesc namespaces[kNvmeMaxNamespaces];
    u32 ns_count;
    u32 next_cid;
    mm::PhysAddr io_buf_phys;
    u8* io_buf_virt;
    mm::PhysAddr prp_list_phys;
    u64* prp_list_virt;
    u32 block_handle;
    bool online;
    bool has_pci_addr;
    pci::DeviceAddress pci_addr;
    sched::Mutex staging_lock;
    sync::SpinLock cq_irq_lock;
    u64 cq_irq_seq;
    bool io_cq_ready_hint;
    u8 irq_vector;
    sched::WaitQueue cq_wait;
    bool pending_detach;
    bool faulted;
    bool dma_quiesce_failed;
};

Controller g_ctrls[1];
constinit bool g_panic_write_active = false;
constinit bool g_panic_last_ok = false;
constinit u64 g_panic_last_bytes = 0;
constinit u32 g_nvme_in_flight = 0;

struct PanicWriteScope
{
    PanicWriteScope() { g_panic_write_active = true; }
    ~PanicWriteScope() { g_panic_write_active = false; }
};

// Pre-fix lock-bypass rule (HEAD QueueSubmitScope: held = !g_panic_write_active),
// used only when the production NvmePanicBypassLocks is absent from the source:
// a non-template function of the same name always wins overload resolution.
template <int = 0> bool NvmePanicBypassLocks()
{
    return g_panic_write_active;
}
#include "nvc_panic_bypass.inc"

// Mirror of the production QueueSubmitScope (lock skipped iff bypass).
struct QueueSubmitScope
{
    sched::Mutex* m;
    bool held;
    explicit QueueSubmitScope(sched::Mutex& mu) : m(&mu), held(!NvmePanicBypassLocks())
    {
        if (held)
            sched::MutexLock(m);
    }
    ~QueueSubmitScope()
    {
        if (held)
            sched::MutexUnlock(m);
    }
};

struct NvmeIoFlightScope
{
    NvmeIoFlightScope() { ++g_nvme_in_flight; }
    ~NvmeIoFlightScope() { --g_nvme_in_flight; }
};

volatile u32* SqTailDoorbell(Controller& ctrl, u32 qid)
{
    return reinterpret_cast<volatile u32*>(ctrl.mmio + kDoorbellBase +
                                           static_cast<u64>(2u * qid) * ctrl.doorbell_stride_bytes);
}
volatile u32* CqHeadDoorbell(Controller& ctrl, u32 qid)
{
    return reinterpret_cast<volatile u32*>(ctrl.mmio + kDoorbellBase +
                                           static_cast<u64>(2u * qid + 1u) * ctrl.doorbell_stride_bytes);
}
inline volatile u32& Reg32(Controller& ctrl, u64 offset)
{
    return *reinterpret_cast<volatile u32*>(ctrl.mmio + offset);
}
void CpuPause()
{
    ModelTick();
}
bool NvmeCstsGone(u32 csts)
{
    return csts == kMmioGone || (csts & kCstsCfs) != 0;
}
void NvmeMarkGone(Controller& ctrl, u32)
{
    if (__atomic_exchange_n(&ctrl.online, false, __ATOMIC_SEQ_CST))
        __atomic_store_n(&ctrl.pending_detach, true, __ATOMIC_RELEASE);
}

// Fake HPET: 1 ms per deadline poll; every poll also steps the controller.
u64 g_clock_ms = 0;
bool HpetOnline()
{
    return true;
}
u64 HpetDeadlineMs(u64 ms)
{
    return g_clock_ms + ms;
}
bool HpetDeadlinePassed(u64 deadline)
{
    ++g_clock_ms;
    ModelTick();
    return g_clock_ms >= deadline;
}

// ---- mm fakes (identity-mapped) -------------------------------------------
alignas(4096) u8 g_dsm_page[4096];
u64 g_dsm_page_allocs = 0;
mm::PhysAddr AllocZeroedPage()
{
    ++g_dsm_page_allocs;
    std::memset(g_dsm_page, 0, sizeof(g_dsm_page));
    return reinterpret_cast<mm::PhysAddr>(g_dsm_page);
}
} // namespace
} // namespace duetos::drivers::storage

namespace duetos::mm
{
void* PhysToVirt(PhysAddr p)
{
    return reinterpret_cast<void*>(p);
}
void FreeFrame(PhysAddr p)
{
    g_freed_frames.push_back(p);
}
} // namespace duetos::mm

namespace duetos::drivers::storage
{
namespace
{
// Production code, verbatim. Optional extracts are empty when the function
// does not exist in the source (pre-fix tree has CompleteCqSlot; the fixed
// tree has the CID-matching helpers and NvmeDoIoBounded).
#include "nvc_complete_cq_slot.inc"
#include "nvc_consume_cq_slot.inc"
#include "nvc_cqe_status_ok.inc"
enum class CqeWait : u8
{
    Matched,
    Gone,
    TimedOut,
};
#include "nvc_wait_for_cqe.inc"
#include "nvc_post_sqe.inc"
#include "nvc_wait_not_ready.inc"
#include "nvc_quiesce_controller.inc"
#include "nvc_recover_timed_out.inc"
#include "nvc_submit_and_wait.inc"
#include "nvc_dsm_trim.inc"
#include "nvc_build_prp.inc"
#include "nvc_do_io_bounded.inc"
#include "nvc_do_io.inc"
#include "nvc_panic_write_chunked.inc"
} // namespace

// ---- fake controller --------------------------------------------------------
enum class Mode
{
    Immediate, // complete on the tick the SQE is seen
    Hold,      // never complete (until Abort or reset)
    Delay,     // complete after `delay_ticks`
};

struct Pending
{
    u32 qid;
    u16 cid;
    SqEntry sqe;
    u64 due; // tick at which to complete
    bool hold;
};

struct Model
{
    u64 tick = 0;
    u32 sq_head[2] = {0, 0};
    u32 cq_tail[2] = {0, 0};
    u32 phase[2] = {1, 1};
    std::vector<Pending> pending;
    Mode io_mode = Mode::Immediate;
    Mode admin_mode = Mode::Immediate;
    u64 delay_ticks = 5;
    bool honor_abort = true;        // Abort: DW0 bit0 = 0 and post the target CQE (SC 07h)
    bool ready_drops = true;        // CC.EN=0 -> CSTS.RDY=0 and drop all commands
    bool late_release = false;      // on the next I/O SQE, first complete a held command (status 0)
    bool stray_before_next = false; // on the next I/O SQE, first post a CQE with a bogus CID
    std::vector<SqEntry> admin_seen;
    std::vector<SqEntry> io_seen;
    std::vector<u8> media; // sector-addressed, sector size = ss
    u32 ss = 512;
    bool enabled = true;
};

Model g_m;
Controller& C()
{
    return g_ctrls[0];
}

void PostCqe(u32 qid, u16 cid, u32 status_full, u32 dw0)
{
    Queue& q = (qid == 0u) ? C().admin : C().io;
    volatile CqEntry& e = q.cq[g_m.cq_tail[qid]];
    e.cmd_specific = dw0;
    e.rsvd = 0;
    e.sqhd_sqid = (qid << 16u) | (g_m.sq_head[qid] & 0xFFFFu);
    e.cid_phase_status = static_cast<u32>(cid) | (g_m.phase[qid] << 16u) | ((status_full & 0x7FFFu) << 17u);
    g_m.cq_tail[qid] = (g_m.cq_tail[qid] + 1u) % q.entries;
    if (g_m.cq_tail[qid] == 0u)
        g_m.phase[qid] ^= 1u;
}

void Execute(const Pending& p)
{
    const u8 op = static_cast<u8>(p.sqe.cdw0 & 0xFFu);
    if (p.qid == 1u && (op == kIoOpRead || op == kIoOpWrite))
    {
        const u64 lba = p.sqe.cdw10 | (static_cast<u64>(p.sqe.cdw11) << 32u);
        const u64 n = (p.sqe.cdw12 & 0xFFFFu) + 1u;
        const u64 bytes = n * g_m.ss;
        if ((lba + n) * g_m.ss > g_m.media.size())
        {
            PostCqe(1u, p.cid, 0x80u /* LBA out of range */, 0);
            return;
        }
        // The staging buffer is contiguous; PRP1 is its identity-mapped base.
        u8* buf = reinterpret_cast<u8*>(p.sqe.prp1);
        if (op == kIoOpRead)
            std::memcpy(buf, g_m.media.data() + lba * g_m.ss, bytes);
        else
            std::memcpy(g_m.media.data() + lba * g_m.ss, buf, bytes);
    }
    PostCqe(p.qid, p.cid, 0u, 0u);
}

void HandleAbort(const SqEntry& sqe)
{
    const u16 abort_cid = static_cast<u16>(sqe.cdw0 >> 16u);
    const u32 tgt_sq = sqe.cdw10 & 0xFFFFu;
    const u16 tgt_cid = static_cast<u16>(sqe.cdw10 >> 16u);
    if (!g_m.honor_abort)
    {
        PostCqe(0u, abort_cid, 0u, 1u); // DW0 bit 0 = 1: command not aborted
        return;
    }
    for (size_t i = 0; i < g_m.pending.size(); ++i)
    {
        if (g_m.pending[i].qid == tgt_sq && g_m.pending[i].cid == tgt_cid)
        {
            g_m.pending.erase(g_m.pending.begin() + static_cast<long>(i));
            PostCqe(0u, abort_cid, 0u, 0u);
            PostCqe(tgt_sq, tgt_cid, 0x07u /* Command Abort Requested */, 0u);
            return;
        }
    }
    PostCqe(0u, abort_cid, 0u, 1u);
}
} // namespace duetos::drivers::storage

namespace duetos::drivers::storage
{
void ModelTick()
{
    ++g_m.tick;
    Controller& ctrl = C();
    const u32 cc = Reg32(ctrl, kRegCc);
    if ((cc & kCcEnable) == 0u)
    {
        if (g_m.enabled && g_m.ready_drops)
        {
            Reg32(ctrl, kRegCsts) = Reg32(ctrl, kRegCsts) & ~kCstsReady;
            g_m.pending.clear(); // controller reset aborts everything, no CQEs
        }
        g_m.enabled = false;
        return;
    }
    for (u32 qid = 0; qid < 2u; ++qid)
    {
        Queue& q = (qid == 0u) ? ctrl.admin : ctrl.io;
        const u32 tail = *SqTailDoorbell(ctrl, qid);
        while (g_m.sq_head[qid] != tail)
        {
            SqEntry sqe;
            std::memcpy(&sqe, const_cast<const SqEntry*>(&q.sq[g_m.sq_head[qid]]), sizeof(sqe));
            g_m.sq_head[qid] = (g_m.sq_head[qid] + 1u) % q.entries;
            const u16 cid = static_cast<u16>(sqe.cdw0 >> 16u);
            if (qid == 0u)
            {
                g_m.admin_seen.push_back(sqe);
                if ((sqe.cdw0 & 0xFFu) == kAdminOpAbort)
                {
                    HandleAbort(sqe);
                    continue;
                }
            }
            else
            {
                g_m.io_seen.push_back(sqe);
                if (g_m.late_release)
                {
                    g_m.late_release = false;
                    for (size_t i = 0; i < g_m.pending.size(); ++i)
                    {
                        if (g_m.pending[i].qid == 1u && g_m.pending[i].hold)
                        {
                            const Pending late = g_m.pending[i];
                            g_m.pending.erase(g_m.pending.begin() + static_cast<long>(i));
                            Execute(late);
                            break;
                        }
                    }
                }
                if (g_m.stray_before_next)
                {
                    g_m.stray_before_next = false;
                    PostCqe(1u, static_cast<u16>(cid ^ 0x5A5Au), 0u, 0u);
                }
            }
            const Mode mode = (qid == 0u) ? g_m.admin_mode : g_m.io_mode;
            Pending p{qid, cid, sqe, g_m.tick, mode == Mode::Hold};
            if (mode == Mode::Immediate)
                Execute(p);
            else
            {
                p.due = g_m.tick + g_m.delay_ticks;
                g_m.pending.push_back(p);
            }
        }
    }
    for (size_t i = 0; i < g_m.pending.size();)
    {
        if (!g_m.pending[i].hold && g_m.pending[i].due <= g_m.tick)
        {
            const Pending p = g_m.pending[i];
            g_m.pending.erase(g_m.pending.begin() + static_cast<long>(i));
            Execute(p);
            continue;
        }
        ++i;
    }
}

// Test entry points (the extracted functions live in an anonymous namespace).
bool TSubmit(Queue& q, SqEntry e)
{
    return SubmitAndWait(C(), q, e);
}
bool TDsm(const NvmeNamespaceDesc& ns, const NvmeDsmRange* r)
{
    return SubmitDsmTrimInternal(C(), ns, r, 1u);
}
u64 TPanic(u64 lba, const u8* bytes, u64 len)
{
    return PanicWriteChunked(lba, bytes, len);
}
i32 TDoIo(bool write, u64 lba, u32 count, void* buf)
{
    return NvmeDoIo(C(), C().namespaces[0], write, lba, count, buf);
}
} // namespace duetos::drivers::storage

namespace
{
using namespace duetos;
using namespace duetos::drivers::storage;

alignas(4096) u8 g_mmio[0x2000];
alignas(4096) SqEntry g_admin_sq[8];
alignas(4096) CqEntry g_admin_cq[8];
alignas(4096) SqEntry g_io_sq[64];
alignas(4096) CqEntry g_io_cq[64];
alignas(4096) u8 g_io_buf[kIoBufBytes];
alignas(4096) u64 g_prp_list[512];
alignas(4096) u8 g_buf_a[4096];
alignas(4096) u8 g_buf_b[4096];

u8 Pattern(u64 lba, u64 i)
{
    return static_cast<u8>((lba * 31u + i * 7u + 1u) & 0xFFu);
}

void Setup(u32 ss)
{
    std::memset(g_mmio, 0, sizeof(g_mmio));
    std::memset(static_cast<void*>(g_admin_sq), 0, sizeof(g_admin_sq));
    std::memset(static_cast<void*>(g_admin_cq), 0, sizeof(g_admin_cq));
    std::memset(static_cast<void*>(g_io_sq), 0, sizeof(g_io_sq));
    std::memset(static_cast<void*>(g_io_cq), 0, sizeof(g_io_cq));
    std::memset(g_io_buf, 0, sizeof(g_io_buf));
    std::memset(g_buf_a, 0, sizeof(g_buf_a));
    std::memset(g_buf_b, 0, sizeof(g_buf_b));
    g_freed_frames.clear();
    g_pci_writes.clear();
    g_pci_cmd = 0x0006u;
    g_clock_ms = 0;
    g_dsm_page_allocs = 0;
    g_panic_write_active = false;
    g_m = Model{};
    g_m.ss = ss;
    g_m.media.assign(static_cast<size_t>(512u) * ss, 0);
    for (u64 lba = 0; lba < 64; ++lba)
        for (u64 i = 0; i < ss; ++i)
            g_m.media[lba * ss + i] = Pattern(lba, i);

    Controller& c = g_ctrls[0];
    std::memset(static_cast<void*>(&c), 0, sizeof(c));
    c.index = 0;
    c.mmio = g_mmio;
    c.cap_to_ms = 0; // budget = 500 fake ms
    c.doorbell_stride_bytes = 4;
    c.admin.sq = g_admin_sq;
    c.admin.cq = g_admin_cq;
    c.admin.entries = 8;
    c.admin.expected_phase = 1;
    c.admin.id = 0;
    c.io.sq = g_io_sq;
    c.io.cq = g_io_cq;
    c.io.entries = 64;
    c.io.expected_phase = 1;
    c.io.id = 1;
    c.io_buf_virt = g_io_buf;
    c.io_buf_phys = reinterpret_cast<u64>(g_io_buf);
    c.prp_list_virt = g_prp_list;
    c.prp_list_phys = reinterpret_cast<u64>(g_prp_list);
    c.online = true;
    c.has_pci_addr = false;
    c.ns_count = 1;
    c.ns_sector_size = ss;
    c.namespaces[0].nsid = 1;
    c.namespaces[0].sector_size = ss;
    c.namespaces[0].sector_count = 1u << 20;
    c.namespaces[0].active = true;
    c.block_handle = 0;
    Reg32(c, kRegCc) = kCcEnable;
    Reg32(c, kRegCsts) = kCstsReady;
}

SqEntry ReadCmd(u64 lba, u8* buf)
{
    SqEntry e{};
    e.cdw0 = kIoOpRead;
    e.nsid = 1;
    e.prp1 = reinterpret_cast<u64>(buf);
    e.cdw10 = static_cast<u32>(lba);
    e.cdw12 = 0; // one sector
    return e;
}

bool BufIsLba(const u8* buf, u64 lba)
{
    for (u64 i = 0; i < g_m.ss; ++i)
        if (buf[i] != Pattern(lba, i))
            return false;
    return true;
}

u16 CidOf(const SqEntry& e)
{
    return static_cast<u16>(e.cdw0 >> 16u);
}

// S2: command A times out and completes late. The late CQE must never be
// taken as command B's result: before the fix B "succeeded" on A's CQE
// before the controller had executed B (B's buffer still empty).
void TestLateCompletionNotTakenAsNextResult()
{
    Setup(512);
    g_m.io_mode = Mode::Hold;
    EXPECT_FALSE(TSubmit(C().io, ReadCmd(3, g_buf_a)));
    // The fix reclaims A with Abort (SQID 1, CID A) and consumes its CQE.
    EXPECT_EQ(g_m.io_seen.size(), 1u);
    const u16 cid_a = CidOf(g_m.io_seen[0]);
    bool saw_abort = false;
    for (const auto& a : g_m.admin_seen)
        if ((a.cdw0 & 0xFFu) == kAdminOpAbort && a.cdw10 == (1u | (static_cast<u32>(cid_a) << 16u)))
            saw_abort = true;
    EXPECT_TRUE(saw_abort);
    EXPECT_FALSE(C().faulted); // Abort succeeded: no controller reset needed
    EXPECT_TRUE(C().online);

    // B: the model first releases A's late completion (if A is still held),
    // then executes B after a delay.
    g_m.io_mode = Mode::Delay;
    g_m.late_release = true;
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(7, g_buf_b)));
    EXPECT_TRUE(BufIsLba(g_buf_b, 7)); // B's own data, not a premature return
    EXPECT_TRUE(g_m.pending.empty());
    EXPECT_EQ(g_mutex_depth, 0);
}

// S2: a stray CQE (CID/SQID of no outstanding command) at the CQ head is
// discarded; the driver keeps waiting for its own command.
void TestStrayCqeDiscarded()
{
    Setup(512);
    g_m.io_mode = Mode::Delay;
    g_m.stray_before_next = true;
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(9, g_buf_a)));
    EXPECT_TRUE(BufIsLba(g_buf_a, 9));
    // Both CQEs were consumed: the next command lines up again.
    EXPECT_EQ(C().io.cq_head, 2u);
    g_m.io_mode = Mode::Immediate;
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(10, g_buf_b)));
    EXPECT_TRUE(BufIsLba(g_buf_b, 10));
}

// S2: Abort refused and the command never completes -> controller reset
// (CC.EN=0, wait RDY=0), faulted + offline, later commands refused.
void TestAbortRefusedResetsController()
{
    Setup(512);
    g_m.io_mode = Mode::Hold;
    g_m.honor_abort = false;
    EXPECT_FALSE(TSubmit(C().io, ReadCmd(3, g_buf_a)));
    EXPECT_EQ(Reg32(C(), kRegCc) & kCcEnable, 0u);
    EXPECT_EQ(Reg32(C(), kRegCsts) & kCstsReady, 0u);
    EXPECT_TRUE(C().faulted);
    EXPECT_FALSE(C().online);
    EXPECT_TRUE(C().pending_detach);
    EXPECT_FALSE(C().dma_quiesce_failed);
    const size_t admin_before = g_m.admin_seen.size();
    EXPECT_FALSE(TSubmit(C().admin, SqEntry{})); // admin also refused while faulted
    EXPECT_EQ(g_m.admin_seen.size(), admin_before);
    EXPECT_EQ(g_mutex_depth, 0);
}

// S2: admin-queue timeout -> reset directly (no Abort on the hung queue).
void TestAdminTimeoutResets()
{
    Setup(512);
    g_m.admin_mode = Mode::Hold;
    SqEntry ident{};
    ident.cdw0 = 0x06;
    EXPECT_FALSE(TSubmit(C().admin, ident));
    EXPECT_EQ(g_m.admin_seen.size(), 1u);
    EXPECT_EQ(Reg32(C(), kRegCc) & kCcEnable, 0u);
    EXPECT_TRUE(C().faulted);
}

// S2: DSM timeout where the controller never drops RDY and bus mastering
// cannot be cleared: the range page must not be freed (it may still be read).
void TestDsmTimeoutDoesNotFreeRangePageWhileOwned()
{
    Setup(512);
    g_m.io_mode = Mode::Hold;
    g_m.honor_abort = false;
    g_m.ready_drops = false;
    const NvmeDsmRange r{0u, 8u, 16u};
    EXPECT_FALSE(TDsm(C().namespaces[0], &r));
    EXPECT_EQ(g_dsm_page_allocs, 1u);
    EXPECT_TRUE(C().dma_quiesce_failed);
    bool freed = false;
    for (u64 f : g_freed_frames)
        if (f == reinterpret_cast<u64>(g_dsm_page))
            freed = true;
    EXPECT_FALSE(freed);
}

// S2: same, but the controller has a PCI address: clearing Command.BME
// quiesces it, so the range page is safe to free.
void TestDsmTimeoutBusMasterClearedThenFrees()
{
    Setup(512);
    g_m.io_mode = Mode::Hold;
    g_m.honor_abort = false;
    g_m.ready_drops = false;
    C().has_pci_addr = true;
    const NvmeDsmRange r{0u, 8u, 16u};
    EXPECT_FALSE(TDsm(C().namespaces[0], &r));
    EXPECT_FALSE(C().dma_quiesce_failed);
    EXPECT_EQ(g_pci_cmd & kPciCmdBusMaster, 0u);
    bool freed = false;
    for (u64 f : g_freed_frames)
        if (f == reinterpret_cast<u64>(g_dsm_page))
            freed = true;
    EXPECT_TRUE(freed);
}

// S8: the panic writer persists exactly `len` payload bytes; the rest of the
// last sector is zero even though the source buffer continues with other data.
void PanicCase(u32 ss)
{
    Setup(ss);
    constexpr u64 kLen = 16u + 1024u * 128u;  // full fix journal: 131,088 B
    std::vector<u8> src(kLen + 8192u, 0xA5u); // guard bytes after the payload
    for (u64 i = 0; i < kLen; ++i)
        src[i] = static_cast<u8>((i * 13u + 5u) & 0xFFu) | 1u; // never zero
    const u64 base = 100u;
    const u64 written = TPanic(base, src.data(), kLen);
    EXPECT_EQ(written, kLen);
    EXPECT_TRUE(g_panic_last_ok);
    const u64 sectors = (kLen + ss - 1u) / ss;
    const u8* media = g_m.media.data() + base * ss;
    bool payload_ok = true;
    for (u64 i = 0; i < kLen; ++i)
        if (media[i] != src[i])
            payload_ok = false;
    EXPECT_TRUE(payload_ok);
    u64 leaked = 0;
    for (u64 i = kLen; i < sectors * ss; ++i)
        if (media[i] != 0u)
            ++leaked;
    EXPECT_EQ(leaked, 0u);
}

void TestPanicWriterNoOverread512()
{
    PanicCase(512);
}
void TestPanicWriterNoOverread4096()
{
    PanicCase(4096);
}

// The regular block path (NvmeDoIo -> staging buffer) still moves whole
// sectors in both directions.
void TestRegularIoRoundTrip()
{
    Setup(512);
    std::vector<u8> out(4u * 512u);
    for (size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<u8>((i * 5u + 3u) & 0xFFu);
    EXPECT_EQ(TDoIo(/*write=*/true, 200u, 4u, out.data()), 0);
    std::vector<u8> in(4u * 512u, 0u);
    EXPECT_EQ(TDoIo(/*write=*/false, 200u, 4u, in.data()), 0);
    EXPECT_TRUE(in == out);
}
// B21: a ring-3 crash minidump runs the panic writer on a live system
// (g_panic_write_active set, no kernel panic). The staging and queue locks
// must still be taken, by the writer and by every other CPU's I/O.
void TestRing3MinidumpWriteStillTakesQueueLocks()
{
    Setup(512);
    g_panic_in_progress = false;
    std::vector<u8> src(1024u, 0x5Au); // whole sectors: independent of S8
    g_mutex_acquires = 0;
    EXPECT_EQ(TPanic(100u, src.data(), src.size()), 1024u);
    EXPECT_TRUE(g_mutex_acquires >= 2); // staging_lock + io.lock per chunk
    EXPECT_EQ(g_mutex_depth, 0);

    // Another CPU's live I/O while the writer's flag is up still locks.
    g_panic_write_active = true;
    g_mutex_acquires = 0;
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(3, g_buf_a)));
    EXPECT_EQ(g_mutex_acquires, 1);
    g_panic_write_active = false;
    EXPECT_EQ(g_mutex_depth, 0);
}

// A real kernel panic (PanicInProgress, other CPUs NMI-halted) keeps the
// lock bypass so a CPU that died holding a queue lock cannot block the dump.
void TestRealPanicWriteBypassesQueueLocks()
{
    Setup(512);
    g_panic_in_progress = true;
    std::vector<u8> src(1024u, 0x5Au); // whole sectors: independent of S8
    g_mutex_acquires = 0;
    EXPECT_EQ(TPanic(100u, src.data(), src.size()), 1024u);
    EXPECT_EQ(g_mutex_acquires, 0);
    g_panic_in_progress = false;
}
} // namespace

int main()
{
    TestRing3MinidumpWriteStillTakesQueueLocks();
    TestRealPanicWriteBypassesQueueLocks();
    TestRegularIoRoundTrip();
    TestLateCompletionNotTakenAsNextResult();
    TestStrayCqeDiscarded();
    TestAbortRefusedResetsController();
    TestAdminTimeoutResets();
    TestDsmTimeoutDoesNotFreeRangePageWhileOwned();
    TestDsmTimeoutBusMasterClearedThenFrees();
    TestPanicWriterNoOverread512();
    TestPanicWriterNoOverread4096();
    return ::duetos_host_test::finish_main("storage_nvme_cid_timeout_deep");
}
