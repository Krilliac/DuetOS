// Deep Pass FIX-dp-sec-core-diag host regressions:
//   - gm:s26:00: PeExportLookupName/Ordinal, DllResolveExport/Ordinal, and
//                TryResolveViaPreloadedDlls* must reject non-forwarder export
//                RVAs >= SizeOfImage / dll.size.
//   - gm:s26:01: MapSectionsStream must detect header mutations against `hdr`
//                and stream/hash the full [0, file_len) range past max_copy_end.
//   - gm:s35:00: SignalTaskLocked must never clear fork-quiescence or wake a
//                sibling held by SchedQuiesceForkSiblings before
//                SchedResumeForkSiblings runs.
//   - gm:s09:00: BpHandleDebug must validate owner_pid + live DR address (never
//                misattributing stale DRs across processes/kernel watches);
//                ring-3 kCapDebug callers must be capped below 4 HW slots so
//                kernel watches cannot be starved.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "arch/x86_64/user_rflags.h"
#include "crypto/sha256.h"
#include "debug/bp_syscall.h"
#include "debug/breakpoints.h"
#include "debug/probes.h"
#include "loader/dll_loader.h"
#include "loader/pe_exports.h"
#include "loader/pe_loader.h"
#include "loader/image_patch.h"
#include "loader/loader_trace.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "proc/process.h"
#include "util/result.h"
#include "util/types.h"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <vector>

using namespace duetos;

namespace
{

// ---- Fake physical frames & AddressSpace for MapSectionsStream ----
std::map<u64, std::unique_ptr<u8[]>> g_frames;
std::map<u64, u64> g_pte_frame;
std::map<u64, u64> g_pte_flags;
u64 g_next_frame = 0x100000;

void ResetFrames()
{
    g_frames.clear();
    g_pte_frame.clear();
    g_pte_flags.clear();
    g_next_frame = 0x100000;
}

// ---- Fake DR0..DR3, DR6, DR7 + current Process for breakpoints ----
u64 g_dr[4] = {};
u64 g_dr6 = 0;
u64 g_dr7 = 0;
core::Process g_proc_a{};
core::Process g_proc_b{};
core::Process* g_cur_proc = nullptr;
u64 g_cur_tid = 100;
u32 g_kernel_watch_hits = 0;
u32 g_suspend_calls = 0;

void KernelWatchOnHit(debug::BreakpointId, arch::TrapFrame*)
{
    ++g_kernel_watch_hits;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
u64 ReadRflags()
{
    return 1ULL << 9;
}
void Cli() {}
u32 SmpCpuIdLimit()
{
    return 1;
}
void SmpSendReschedIpi(u32) {}
u64 SmpCpusOnline()
{
    return 1;
}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogAreaWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
Process* CurrentProcess()
{
    return g_cur_proc;
}
} // namespace duetos::core

namespace duetos::loader
{
void SxsCacheRelease(const u8*) {} // the images here are not from the side-by-side cache
} // namespace duetos::loader

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::cpu
{
struct PerCpu
{
    u32 cpu_id = 0;
    void* current_task = nullptr;
};
PerCpu g_bsp_percpu{0, nullptr};
bool BspInstalled()
{
    return true;
}
PerCpu* CurrentCpu()
{
    return &g_bsp_percpu;
}
u32 CurrentCpuIdOrBsp()
{
    return 0;
}
} // namespace duetos::cpu

namespace duetos::arch
{
cpu::PerCpu* SmpGetPercpu(u32 id)
{
    return id == 0 ? &cpu::g_bsp_percpu : nullptr;
}
} // namespace duetos::arch

namespace duetos::mm
{
constexpr u64 kPageMask = kPageSize - 1;
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
}
void KFree(void* p)
{
    std::free(p);
}
core::Result<PhysAddr> AllocateFrame()
{
    const u64 pa = g_next_frame;
    g_next_frame += kPageSize;
    g_frames[pa] = std::make_unique<u8[]>(kPageSize);
    std::memset(g_frames[pa].get(), 0, kPageSize);
    return PhysAddr{pa};
}
core::Result<PhysAddr> AllocateUserFrame()
{
    return AllocateFrame();
}
void FreeFrame(PhysAddr pa)
{
    g_frames.erase(pa);
}
void* PhysToVirt(PhysAddr pa)
{
    auto it = g_frames.find(pa & ~kPageMask);
    return it == g_frames.end() ? nullptr : it->second.get() + (pa & kPageMask);
}
PhysAddr AddressSpaceProbePte(const AddressSpace*, u64 va)
{
    auto it = g_pte_frame.find(va & ~kPageMask);
    return it == g_pte_frame.end() ? kNullFrame : PhysAddr{it->second};
}
u64 AddressSpaceProbePteRaw(const AddressSpace*, u64 va)
{
    auto it = g_pte_flags.find(va & ~kPageMask);
    return it == g_pte_flags.end() ? 0ULL : it->second;
}
bool AddressSpaceMapUserPage(AddressSpace*, u64 va, PhysAddr frame, u64 flags)
{
    g_pte_frame[va & ~kPageMask] = frame;
    g_pte_flags[va & ~kPageMask] = flags | kPagePresent;
    return true;
}
bool AddressSpaceProtectUserPage(AddressSpace*, u64 va, u64 flags)
{
    g_pte_flags[va & ~kPageMask] = flags | kPagePresent;
    return true;
}
bool AddressSpaceUnmapUserPage(AddressSpace*, u64 va)
{
    auto it = g_pte_frame.find(va & ~kPageMask);
    if (it != g_pte_frame.end())
    {
        FreeFrame(PhysAddr{it->second});
        g_pte_frame.erase(it);
    }
    g_pte_flags.erase(va & ~kPageMask);
    return true;
}
void SetPteFlags4K(u64, u64) {}
bool IsUserAddressRange(u64 va, u64 len)
{
    return va > 0 && va < 0x0000800000000000ULL && len <= 0x0000800000000000ULL - va;
}
PhysAddr AddressSpaceLookupUserFrame(const AddressSpace* as, u64 va)
{
    return AddressSpaceProbePte(as, va);
}
bool AddressSpaceReserveUserRange(AddressSpace*, u64, u64, AddressSpaceReservationToken*)
{
    return true;
}
bool AddressSpaceMapReservedUserPage(AddressSpace* as, const AddressSpaceReservationToken&, u64 va, PhysAddr frame,
                                     u64 flags)
{
    return AddressSpaceMapUserPage(as, va, frame, flags);
}
bool AddressSpaceCommitUserReservation(AddressSpace*, const AddressSpaceReservationToken&, u64, u64)
{
    return true;
}
bool AddressSpaceReleaseUserReservation(AddressSpace*, const AddressSpaceReservationToken&, u64, u64)
{
    return true;
}
} // namespace duetos::mm

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
core::Result<IrqFlags> SpinLockTryAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
void SpinLockAssertHeld(const SpinLock&) {}
} // namespace duetos::sync

namespace duetos::sched
{
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

// ===========================================================================
// Part 1: PE export RVA bounds + streamed section copy (gm:s26:00, gm:s26:01)
// ===========================================================================
namespace duetos::core
{
namespace
{
struct PeHeaders
{
    u64 nt_base;
    u64 opt_base;
    u64 section_base;
    u16 section_count;
    u16 opt_header_size;
    u64 image_base;
    u64 preferred_image_base;
    u64 image_size;
    u64 entry_rva;
    bool is_pe32;
    u32 data_dir_offset;
    u32 number_of_rva_and_sizes;
};
constexpr u64 kSectionHeaderSize = 40;
constexpr u64 kSectionHeaderVirtualSize = 8;
constexpr u64 kSectionHeaderVirtualAddress = 12;
constexpr u64 kSectionHeaderSizeOfRawData = 16;
constexpr u64 kSectionHeaderPointerToRawData = 20;
constexpr u64 kSectionHeaderCharacteristics = 36;
constexpr u32 kScnMemExecute = 0x20000000u;
constexpr u32 kScnMemWrite = 0x80000000u;
constexpr u32 kMaxForwarderDepth = 4;
constexpr u64 kMaxForwarderDllLen = 64;

inline u32 LeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}
inline char AsciiToLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}
bool DllNameEqCI(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    while (*a && *b)
    {
        if (AsciiToLower(*a) != AsciiToLower(*b))
            return false;
        ++a;
        ++b;
    }
    return *a == *b;
}
const char* CanonicalizeDllAlias(const char*)
{
    return nullptr;
}
struct ParsedForwarder
{
    bool is_ordinal;
    u32 ordinal;
    const char* func;
};
bool ParseForwarder(const char*, char (&)[kMaxForwarderDllLen], ParsedForwarder&)
{
    return false;
}
struct LoaderUnwindGuard
{
    duetos::mm::AddressSpace* as = nullptr;
    std::vector<u64> vas;
    bool Track(u64 va)
    {
        vas.push_back(va);
        return true;
    }
};
#include "dp_sec_pe_resolve_budget.inc"
bool TryResolveViaPreloadedDllsByOrdinalImpl(const char* dll_name, u32 ordinal, const DllImage* dlls, u64 count,
                                             u32 depth, ForwarderBudget& budget, u64* out_va);

#include "dp_sec_pe_resolve_name.inc"
#include "dp_sec_pe_resolve_ord.inc"
#include "dp_sec_pe_map_stream.inc"
} // namespace
} // namespace duetos::core

// ===========================================================================
// Part 2: Scheduler fork-quiescence vs SignalTaskLocked (gm:s35:00)
// ===========================================================================
namespace duetos::sched
{
struct Task
{
    u64 id = 0;
    const core::Process* process = nullptr;
    TaskState state = TaskState::Ready;
    u32 suspend_count = 0;
    u32 fork_quiesce_count = 0;
    u32 on_cpu = 0;
    bool kill_pending = false;
    bool wait_cancellable = false;
    bool wake_by_cancel = false;
    WaitQueue* waiting_on = nullptr;
    u64 wake_tick = 0;
    u64 block_start_tick = 0;
    bool in_suspended_list = false;
    bool in_runqueue = false;
    bool in_sleep_queue = false;
    Task* all_next = nullptr;
};

namespace
{
sync::SpinLock g_sched_lock{};
Task* g_all_tasks_head = nullptr;
Task* g_current_task = nullptr;
int g_wq_detached = 0;
} // namespace

Task* CurrentTask()
{
    return g_current_task;
}
void SchedYield() {}

namespace
{
Task* FindTaskByTidLocked(u64 tid)
{
    for (Task* t = g_all_tasks_head; t != nullptr; t = t->all_next)
    {
        if (t->id == tid)
            return t;
    }
    return nullptr;
}
bool PublishKillIntent(Task* t, KillReason, u32)
{
    t->kill_pending = true;
    return true;
}
void WaitQueueDetachTaskLocked(WaitQueue* wq, Task* t)
{
    if (wq != nullptr)
        ++g_wq_detached;
    t->waiting_on = nullptr;
}
void MlfqBoostOnVoluntaryWakeLocked(Task*) {}
void RunqueuePush(Task* t, bool = false)
{
    t->in_runqueue = true;
}
void SuspendedListPush(Task* t)
{
    t->in_suspended_list = true;
}
bool SuspendedListRemove(Task* t)
{
    if (!t->in_suspended_list)
        return false;
    t->in_suspended_list = false;
    return true;
}
void SleepQueueRemove(Task* t)
{
    t->in_sleep_queue = false;
}

#include "dp_sec_sched_or_suspend.inc"
#include "dp_sec_sched_signal.inc"
} // namespace

#include "dp_sec_sched_suspend.inc"
#include "dp_sec_sched_resume.inc"
#include "dp_sec_sched_fork_quiesce.inc"
#include "dp_sec_sched_fork_resume.inc"
} // namespace duetos::sched

// ===========================================================================
// Part 3: Hardware breakpoints isolation + slot cap (gm:s09:00)
// ===========================================================================
namespace duetos::sched
{
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
u64 CurrentTaskId()
{
    return g_cur_tid;
}
} // namespace duetos::sched

namespace duetos::debug
{
namespace dr
{
inline constexpr u64 kDr6Bn = 0xFULL;
inline constexpr u64 kDr6Bs = 1ULL << 14;
inline constexpr u64 kDr6InitValue = 0xFFFF0FF0ULL;
inline constexpr u64 kDr7Mbs = 1ULL << 10;
inline constexpr u64 kDr7RwExecute = 0;
inline constexpr u64 kDr7RwWrite = 1;
inline constexpr u64 kDr7RwReadWrite = 3;
inline constexpr u64 kDr7Len1 = 0;
inline constexpr u64 kDr7Len2 = 1;
inline constexpr u64 kDr7Len4 = 3;
inline constexpr u64 kDr7Len8 = 2;
inline u64 Dr7SlotEnableBit(u8 slot)
{
    return 1ULL << (slot * 2u);
}
inline u64 Dr7SlotMask(u8 slot)
{
    return 0xFULL << (16u + slot * 4u);
}
inline u64 MakeDr7SlotBits(u8 slot, u64 rw, u64 len)
{
    return ((rw & 3ULL) | ((len & 3ULL) << 2u)) << (16u + slot * 4u);
}
inline u64 ReadDr0()
{
    return g_dr[0];
}
inline u64 ReadDr1()
{
    return g_dr[1];
}
inline u64 ReadDr2()
{
    return g_dr[2];
}
inline u64 ReadDr3()
{
    return g_dr[3];
}
inline u64 ReadDr6()
{
    return g_dr6;
}
inline u64 ReadDr7()
{
    return g_dr7;
}
inline void WriteDr0(u64 v)
{
    g_dr[0] = v;
}
inline void WriteDr1(u64 v)
{
    g_dr[1] = v;
}
inline void WriteDr2(u64 v)
{
    g_dr[2] = v;
}
inline void WriteDr3(u64 v)
{
    g_dr[3] = v;
}
inline void WriteDr6(u64 v)
{
    g_dr6 = v;
}
inline void WriteDr7(u64 v)
{
    g_dr7 = v;
}
} // namespace dr

namespace
{
constexpr usize kMaxSwSlots = 16;
constexpr usize kMaxHwSlots = 4;
constexpr usize kMaxReinsertSlots = 8;
constexpr usize kMaxBpCpus = 32;
constexpr u64 kNoTask = ~0ULL;

struct BpEntry
{
    u32 id;
    BpKind kind;
    BpLen len;
    u8 hw_slot;
    bool suspend_on_hit;
    u64 address;
    u64 hit_count;
    u64 owner_pid;
    u8 orig_byte;
    sched::WaitQueue wq;
    u64 stopped_task_id;
    arch::TrapFrame* stopped_frame;
    mm::AddressSpace* stopped_as;
    BpHitCallback on_hit;
};

struct ReinsertSlot
{
    bool pending;
    bool debugger_step;
    u32 owner_cpu;
    u64 owner_task;
    u64 addr;
    u64 seq;
};

struct SteppingSlot
{
    u64 task_id;
    u32 bp_id;
};

sync::SpinLock g_lock{};
BpEntry g_sw_table[kMaxSwSlots]{};
BpEntry g_hw_table[kMaxHwSlots]{};
u32 g_next_id = 1;
ReinsertSlot g_reinsert[kMaxReinsertSlots]{};
u32 g_handler_depth[kMaxBpCpus]{};
SteppingSlot g_stepping{};
constexpr u32 kMaxRing3HwSlotsTotal = 2;
struct HwDrSlotSnap
{
    u64 address;
    u64 owner_pid;
    u64 rw;
    u64 len;
    u8 active;
};
u64 g_hw_dr_seq = 0;
u8 g_hw_active_mask = 0;
HwDrSlotSnap g_hw_dr_snap[kMaxHwSlots]{};

bool InUnsafeRange(u64)
{
    return false;
}
void PokeByte(u64, u8) {}
void MaybeSuspend(u32, arch::TrapFrame*)
{
    ++g_suspend_calls;
}
BpEntry* FindSwByAddr(u64)
{
    return nullptr;
}
BpEntry* FindSwById(u32)
{
    return nullptr;
}
void DropSwEntry(BpEntry&) {}
ReinsertSlot* FindReinsertForCurrent()
{
    return nullptr;
}

#include "dp_sec_bp_find_hw_slot.inc"
#include "dp_sec_bp_find_hw_id.inc"
#include "dp_sec_bp_alloc_hw.inc"
#include "dp_sec_bp_write_dr.inc"
#include "dp_sec_bp_read_dr.inc"
#include "dp_sec_bp_kind_rw.inc"
#include "dp_sec_bp_len_dr7.inc"
#include "dp_sec_bp_publish_snap.inc"
#include "dp_sec_bp_apply_dr.inc"
#include "dp_sec_bp_clear_dr.inc"
#include "dp_sec_bp_drop_hw.inc"
} // namespace

#include "dp_sec_bp_install_hw.inc"
#include "dp_sec_bp_remove.inc"
#include "dp_sec_bp_remove_owner.inc"
#include "dp_sec_bp_handle_debug.inc"
#include "dp_sec_bp_do_install.inc"
} // namespace duetos::debug

// ===========================================================================
// Helper: craft a minimal PE32+ DLL with a single named export at `export_rva`
// ===========================================================================
namespace
{

void PutU16(std::vector<u8>& b, std::size_t off, u16 v)
{
    b[off + 0] = static_cast<u8>(v & 0xFF);
    b[off + 1] = static_cast<u8>((v >> 8) & 0xFF);
}
void PutU32(std::vector<u8>& b, std::size_t off, u32 v)
{
    b[off + 0] = static_cast<u8>(v & 0xFF);
    b[off + 1] = static_cast<u8>((v >> 8) & 0xFF);
    b[off + 2] = static_cast<u8>((v >> 16) & 0xFF);
    b[off + 3] = static_cast<u8>((v >> 24) & 0xFF);
}

std::vector<u8> BuildCraftedExportDll(u32 size_of_image, u32 export_rva)
{
    // Layout:
    //   0x000..0x1FF: DOS + NT + Optional (PE32+) + 1 section header (.rdata)
    //   0x200..0x3FF: .rdata (RVA 0x1000, RawOff 0x200, Size 0x200)
    //     RVA 0x1000 (off 0x200): IMAGE_EXPORT_DIRECTORY (40 bytes)
    //     RVA 0x1040 (off 0x240): EAT[1] = { export_rva }
    //     RVA 0x1050 (off 0x250): ENT[1] = { 0x1070 }
    //     RVA 0x1060 (off 0x260): EOT[1] = { 0 }
    //     RVA 0x1070 (off 0x270): "EvilExport\0"
    //     RVA 0x1090 (off 0x290): "evil.dll\0"
    std::vector<u8> pe(0x400, 0);
    PutU16(pe, 0x00, 0x5A4D); // MZ
    PutU32(pe, 0x3C, 0x80);   // e_lfanew
    PutU32(pe, 0x80, 0x00004550);
    PutU16(pe, 0x84, 0x8664); // AMD64
    PutU16(pe, 0x86, 1);      // NumberOfSections
    PutU16(pe, 0x94, 0xF0);   // SizeOfOptionalHeader (240)
    PutU16(pe, 0x96, 0x2022); // Characteristics (DLL | EXECUTABLE)

    const std::size_t opt = 0x98;
    PutU16(pe, opt + 0, 0x020B);         // PE32+
    PutU32(pe, opt + 56, size_of_image); // SizeOfImage
    PutU32(pe, opt + 60, 0x200);         // SizeOfHeaders
    PutU32(pe, opt + 108, 16);           // NumberOfRvaAndSizes
    PutU32(pe, opt + 112, 0x1000);       // Export Dir RVA
    PutU32(pe, opt + 116, 0x40);         // Export Dir Size (0x1000..0x1040)

    const std::size_t sec = opt + 0xF0; // 0x188
    std::memcpy(&pe[sec], ".rdata", 6);
    PutU32(pe, sec + 8, 0x200);   // VirtualSize
    PutU32(pe, sec + 12, 0x1000); // VirtualAddress
    PutU32(pe, sec + 16, 0x200);  // SizeOfRawData
    PutU32(pe, sec + 20, 0x200);  // PointerToRawData
    PutU32(pe, sec + 36, 0x40000040u);

    const std::size_t ed = 0x200;
    PutU32(pe, ed + 0x0C, 0x1090); // Name RVA
    PutU32(pe, ed + 0x10, 1);      // Base ordinal
    PutU32(pe, ed + 0x14, 1);      // NumberOfFunctions
    PutU32(pe, ed + 0x18, 1);      // NumberOfNames
    PutU32(pe, ed + 0x1C, 0x1040); // AddressOfFunctions
    PutU32(pe, ed + 0x20, 0x1050); // AddressOfNames
    PutU32(pe, ed + 0x24, 0x1060); // AddressOfNameOrdinals

    PutU32(pe, 0x240, export_rva);
    PutU32(pe, 0x250, 0x1070);
    PutU16(pe, 0x260, 0);
    std::memcpy(&pe[0x270], "EvilExport", 11);
    std::memcpy(&pe[0x290], "evil.dll", 9);
    return pe;
}

// gm:s26:00 -- Reject export RVAs >= SizeOfImage across pe_exports, dll_loader, pe_loader.
void TestGmS2600ExportRvaBounds()
{
    constexpr u32 kImgSize = 0x4000;
    constexpr u32 kOobRva = 0x20000; // far past SizeOfImage!
    std::vector<u8> evil = BuildCraftedExportDll(kImgSize, kOobRva);

    core::PeExports exp{};
    EXPECT_EQ(static_cast<u8>(core::PeParseExports(evil.data(), evil.size(), exp)),
              static_cast<u8>(core::PeExportStatus::Ok));

    // Parser itself must reject out-of-image non-forwarder RVA.
    core::PeExport entry{};
    EXPECT_FALSE(core::PeExportLookupName(exp, "EvilExport", entry));
    EXPECT_FALSE(core::PeExportLookupOrdinal(exp, 1, entry));

    // DllImage resolvers (dll_loader + pe_loader) must also reject if handed
    // an out-of-bounds RVA directly (defense-in-depth).
    core::DllImage img{};
    img.base_va = 0x180000000ULL;
    img.size = kImgSize;
    img.has_exports = true;
    img.exports = exp;
    img.state = core::DllLifecycleState::Attached;

    EXPECT_EQ(core::DllResolveExport(img, "EvilExport"), 0ULL);
    EXPECT_EQ(core::DllResolveOrdinal(img, 1), 0ULL);
    u64 resolved = 0xDEAD;
    core::ForwarderBudget budget{64, false}; // lookups one resolve may make
    EXPECT_FALSE(core::TryResolveViaPreloadedDllsImpl("evil.dll", "EvilExport", &img, 1, 0, budget, &resolved));
    EXPECT_FALSE(core::TryResolveViaPreloadedDllsByOrdinalImpl("evil.dll", 1, &img, 1, 0, budget, &resolved));

    // Control: valid in-image RVA 0x1100 resolves cleanly across all 3 layers.
    std::vector<u8> good = BuildCraftedExportDll(kImgSize, 0x1100);
    core::PeExports good_exp{};
    EXPECT_EQ(static_cast<u8>(core::PeParseExports(good.data(), good.size(), good_exp)),
              static_cast<u8>(core::PeExportStatus::Ok));
    EXPECT_TRUE(core::PeExportLookupName(good_exp, "EvilExport", entry));
    EXPECT_EQ(entry.rva, 0x1100u);
    img.exports = good_exp;
    EXPECT_EQ(core::DllResolveExport(img, "EvilExport"), 0x180001100ULL);
    EXPECT_EQ(core::DllResolveOrdinal(img, 1), 0x180001100ULL);
    EXPECT_TRUE(core::TryResolveViaPreloadedDllsImpl("evil.dll", "EvilExport", &img, 1, 0, budget, &resolved));
    EXPECT_EQ(resolved, 0x180001100ULL);
}

// gm:s26:01 -- MapSectionsStream must detect concurrent header mutation and
// stream through full file_len (including trailing overlay past max_copy_end).
void TestGmS2601StreamedPeToctouDetection()
{
    ResetFrames();
    // Synthetic 0x600-byte PE image:
    //   0x000..0x1FF: header prefix (`hdr`)
    //   0x200..0x3FF: .text section (RVA 0x1000, size 0x200)
    //   0x400..0x5FF: trailing overlay/cert data past max_copy_end
    std::vector<u8> file(0x600, 0x11);
    const std::size_t sec_base = 0x188;
    std::memcpy(&file[sec_base], ".text\0\0\0", 8);
    PutU32(file, sec_base + 8, 0x200);
    PutU32(file, sec_base + 12, 0x1000);
    PutU32(file, sec_base + 16, 0x200);
    PutU32(file, sec_base + 20, 0x200);
    PutU32(file, sec_base + 36, 0x60000020u);

    core::PeHeaders h{};
    h.image_base = 0x140000000ULL;
    h.image_size = 0x3000;
    h.section_base = static_cast<u32>(sec_base);
    h.section_count = 1;

    struct MutatingStreamCtx
    {
        std::vector<u8>* bytes;
        bool fail_tail;
        u64 max_offset_read;
    };
    auto read_at = [](void* raw, u64 off, void* dst, u64 len) -> bool
    {
        auto* c = static_cast<MutatingStreamCtx*>(raw);
        if (c->fail_tail && off + len > 0x400)
            return false;
        if (off + len > c->bytes->size())
            return false;
        if (off + len > c->max_offset_read)
            c->max_offset_read = off + len;
        std::memcpy(dst, c->bytes->data() + off, static_cast<std::size_t>(len));
        return true;
    };

    // Case 1: concurrent writer tampers header byte 0x10 after `hdr` snapshot.
    std::vector<u8> tampered = file;
    tampered[0x10] ^= 0xFF;
    MutatingStreamCtx ctx1{&tampered, false, 0};
    core::PeByteSource src1{tampered.size(), read_at, nullptr, &ctx1};
    mm::AddressSpace* fake_as = reinterpret_cast<mm::AddressSpace*>(0x1000);
    core::LoaderUnwindGuard guard1{fake_as, {}};
    EXPECT_FALSE(core::MapSectionsStream(src1, file.data(), 0x200, h, fake_as, guard1));

    // Case 2: untampered file must stream all the way to file_len (0x600), not
    // stop early at max_copy_end (0x400), and fail if tail read fails.
    ResetFrames();
    MutatingStreamCtx ctx2{&file, true, 0};
    core::PeByteSource src2{file.size(), read_at, nullptr, &ctx2};
    core::LoaderUnwindGuard guard2{fake_as, {}};
    EXPECT_FALSE(core::MapSectionsStream(src2, file.data(), 0x200, h, fake_as, guard2));

    // Case 3: healthy untampered stream reads entire [0, 0x600) and succeeds.
    ResetFrames();
    MutatingStreamCtx ctx3{&file, false, 0};
    core::PeByteSource src3{file.size(), read_at, nullptr, &ctx3};
    core::LoaderUnwindGuard guard3{fake_as, {}};
    EXPECT_TRUE(core::MapSectionsStream(src3, file.data(), 0x200, h, fake_as, guard3));
    EXPECT_EQ(ctx3.max_offset_read, file.size());
}

// gm:s35:00 -- SignalTaskLocked must NOT wake a fork-quiesced sibling or clobber
// its fork quiescence before SchedResumeForkSiblings runs.
void TestGmS3500SignalDoesNotBreakForkQuiescence()
{
    core::Process proc{};
    proc.pid = 77;

    sched::Task forker{};
    forker.id = 1;
    forker.process = &proc;
    forker.state = sched::TaskState::Running;
    forker.on_cpu = 1;

    sched::Task sib_suspended{};
    sib_suspended.id = 2;
    sib_suspended.process = &proc;
    sib_suspended.state = sched::TaskState::Blocked;
    sib_suspended.in_suspended_list = true;
    sib_suspended.suspend_count = 1; // already NT-suspended before fork!

    sched::WaitQueue cancel_wq{};
    sched::Task sib_cancel_wait{};
    sib_cancel_wait.id = 3;
    sib_cancel_wait.process = &proc;
    sib_cancel_wait.state = sched::TaskState::Blocked;
    sib_cancel_wait.waiting_on = &cancel_wq;
    sib_cancel_wait.wait_cancellable = true;

    sched::Task sib_sleeping{};
    sib_sleeping.id = 4;
    sib_sleeping.process = &proc;
    sib_sleeping.state = sched::TaskState::Sleeping;
    sib_sleeping.in_sleep_queue = true;

    forker.all_next = &sib_suspended;
    sib_suspended.all_next = &sib_cancel_wait;
    sib_cancel_wait.all_next = &sib_sleeping;
    sib_sleeping.all_next = nullptr;
    sched::g_all_tasks_head = &forker;
    sched::g_current_task = &forker;

    sched::ForkSiblingQuiesceSet qset{};
    EXPECT_EQ(static_cast<u8>(sched::SchedQuiesceForkSiblings(&proc, &qset)),
              static_cast<u8>(sched::ForkQuiesceStatus::Ok));
    EXPECT_EQ(qset.count, 3u);

    // Concurrent kill of all three siblings while DoFork holds quiescence.
    {
        sync::SpinLockGuard g(sched::g_sched_lock);
        (void)sched::SignalTaskLocked(&sib_suspended, sched::KillReason::UserKill, 9);
        (void)sched::SignalTaskLocked(&sib_cancel_wait, sched::KillReason::UserKill, 9);
        (void)sched::SignalTaskLocked(&sib_sleeping, sched::KillReason::UserKill, 9);
    }

    // NONE of the three siblings may be pushed onto the runqueue mid-fork!
    EXPECT_FALSE(sib_suspended.in_runqueue);
    EXPECT_FALSE(sib_cancel_wait.in_runqueue);
    EXPECT_FALSE(sib_sleeping.in_runqueue);
    EXPECT_TRUE(sib_suspended.kill_pending);
    EXPECT_TRUE(sib_cancel_wait.kill_pending);
    EXPECT_TRUE(sib_sleeping.kill_pending);

    // Once DoFork finishes and resumes siblings, killed siblings wake onto runqueue!
    sched::SchedResumeForkSiblings(&qset);
    EXPECT_TRUE(sib_suspended.in_runqueue);
    EXPECT_TRUE(sib_cancel_wait.in_runqueue);
    EXPECT_TRUE(sib_sleeping.in_runqueue);

    // Control: an NT-suspended sibling NOT killed stays suspended after fork resume!
    sib_suspended.state = sched::TaskState::Blocked;
    sib_suspended.in_runqueue = false;
    sib_suspended.in_suspended_list = true;
    sib_suspended.suspend_count = 1;
    sib_suspended.fork_quiesce_count = 0;
    sib_suspended.all_next = nullptr;
    forker.all_next = &sib_suspended;
    EXPECT_EQ(static_cast<u8>(sched::SchedQuiesceForkSiblings(&proc, &qset)),
              static_cast<u8>(sched::ForkQuiesceStatus::Ok));
    sched::SchedResumeForkSiblings(&qset);
    EXPECT_EQ(sib_suspended.suspend_count, 1u);
    EXPECT_FALSE(sib_suspended.in_runqueue);
}

// gm:s09:00 -- Stale DR misattribution & ring-3 HW slot starvation.
void TestGmS0900HwBreakpointsIsolationAndQuota()
{
    for (auto& e : debug::g_hw_table)
        e = {};
    for (auto& e : debug::g_sw_table)
        e = {};
    for (auto& v : g_dr)
        v = 0;
    g_dr6 = 0;
    g_dr7 = 0;
    g_kernel_watch_hits = 0;
    g_suspend_calls = 0;

    g_proc_a = core::Process{};
    g_proc_a.pid = 10;
    g_proc_b = core::Process{};
    g_proc_b.pid = 20;

    // 1. Ring-3 process A cannot exhaust all 4 HW DR slots (kernel retains >= 2).
    g_cur_proc = &g_proc_a;
    u32 installed_by_a = 0;
    debug::BreakpointId a_ids[4] = {};
    for (u32 i = 0; i < 4; ++i)
    {
        arch::TrapFrame tf{};
        tf.rdi = 0x400000ULL + i * 0x1000ULL;
        tf.rsi = 2; // HwWrite
        tf.rdx = 4; // 4 bytes
        debug::DoBpInstall(&tf);
        if (tf.rax != static_cast<u64>(-1))
        {
            a_ids[installed_by_a++] = debug::BreakpointId{static_cast<u32>(tf.rax)};
        }
    }
    EXPECT_TRUE(installed_by_a <= 2u);
    EXPECT_TRUE(installed_by_a >= 1u);

    // Kernel watch MUST still get a slot even while ring-3 process A is at cap.
    debug::BpError kerr = debug::BpError::None;
    const debug::BreakpointId kbp =
        debug::BpInstallHardware(0xFFFF800000200000ULL, debug::BpKind::HwWrite, debug::BpLen::Eight, /*owner_pid=*/0,
                                 false, &kerr, &KernelWatchOnHit);
    EXPECT_EQ(static_cast<u8>(kerr), static_cast<u8>(debug::BpError::None));
    EXPECT_TRUE(kbp.value != 0);

    // 2. Stale DR cross-process & user-to-kernel misattribution:
    //    Process A installed slot 0 at 0x400000 (saved in T1's DR0).
    //    Process A removes it (e.g. from T2 or exit cleanup), then:
    //      (a) Process B reuses slot 0 with suspend_on_hit = true at 0x500000.
    //      (b) T1 (still in Process A with stale DR0 = 0x400000) fires #DB (DR6=1).
    //    BpHandleDebug MUST NOT attribute the hit to Process B or suspend T1,
    //    and MUST disarm stale DR0!
    for (u32 i = 0; i < installed_by_a; ++i)
        EXPECT_EQ(static_cast<u8>(debug::BpRemove(a_ids[i], g_proc_a.pid)), static_cast<u8>(debug::BpError::None));

    g_cur_proc = &g_proc_b;
    debug::BpError berr = debug::BpError::None;
    const debug::BreakpointId bbp = debug::BpInstallHardware(0x500000ULL, debug::BpKind::HwWrite, debug::BpLen::Four,
                                                             g_proc_b.pid, /*suspend_on_hit=*/true, &berr);
    EXPECT_EQ(static_cast<u8>(berr), static_cast<u8>(debug::BpError::None));
    EXPECT_TRUE(bbp.value != 0);

    // Simulate T1 of Process A resuming with its stale DR0 = 0x400000 and taking #DB.
    g_cur_proc = &g_proc_a;
    g_dr[0] = 0x400000ULL;
    g_dr7 = debug::dr::Dr7SlotEnableBit(0) | debug::dr::kDr7Mbs |
            debug::dr::MakeDr7SlotBits(0, debug::dr::kDr7RwWrite, debug::dr::kDr7Len4);
    g_dr6 = 1ULL << 0;
    arch::TrapFrame db_frame{};
    db_frame.cs = 0x23;
    db_frame.rip = 0x401000ULL;
    EXPECT_FALSE(debug::BpHandleDebug(&db_frame));
    EXPECT_EQ(g_suspend_calls, 0u);
    EXPECT_EQ(g_dr[0], 0ULL);
    EXPECT_EQ(g_dr7 & debug::dr::Dr7SlotEnableBit(0), 0ULL);

    // Verify Process B's entry hit_count remained 0.
    for (const auto& e : debug::g_hw_table)
    {
        if (e.id == bbp.value)
            EXPECT_EQ(e.hit_count, 0ULL);
    }

    // 3. Stale user DR0 hitting a slot now owned by a KERNEL watch (owner_pid == 0,
    //    on_hit = KernelWatchOnHit at 0xFFFF800000300000) MUST NOT invoke on_hit!
    EXPECT_EQ(static_cast<u8>(debug::BpRemove(bbp, g_proc_b.pid)), static_cast<u8>(debug::BpError::None));
    const debug::BreakpointId kbp2 =
        debug::BpInstallHardware(0xFFFF800000300000ULL, debug::BpKind::HwWrite, debug::BpLen::Eight, /*owner_pid=*/0,
                                 false, &kerr, &KernelWatchOnHit);
    EXPECT_EQ(static_cast<u8>(kerr), static_cast<u8>(debug::BpError::None));
    EXPECT_TRUE(kbp2.value != 0);

    // T1 of Process A fires stale user DR0 = 0x400000 against kernel watch slot 0.
    g_cur_proc = &g_proc_a;
    g_dr[0] = 0x400000ULL;
    g_dr7 = debug::dr::Dr7SlotEnableBit(0) | debug::dr::kDr7Mbs |
            debug::dr::MakeDr7SlotBits(0, debug::dr::kDr7RwWrite, debug::dr::kDr7Len4);
    g_dr6 = 1ULL << 0;
    EXPECT_FALSE(debug::BpHandleDebug(&db_frame));
    EXPECT_EQ(g_kernel_watch_hits, 0u);

    // Clean up kernel watches.
    EXPECT_EQ(static_cast<u8>(debug::BpRemove(kbp, 0)), static_cast<u8>(debug::BpError::None));
    EXPECT_EQ(static_cast<u8>(debug::BpRemove(kbp2, 0)), static_cast<u8>(debug::BpError::None));
}

} // namespace

int main()
{
    TestGmS2600ExportRvaBounds();
    TestGmS2601StreamedPeToctouDetection();
    TestGmS3500SignalDoesNotBreakForkQuiescence();
    TestGmS0900HwBreakpointsIsolationAndQuota();
    return duetos_host_test::finish_main("dp_sec_pe_sched_bp");
}
