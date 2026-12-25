// Link stubs for kernel symbols referenced by pe_loader.cpp's
// heavyweight path (PeLoad / PeResolveImports*) but never by the
// pure parse/validate path the PE fuzzer exercises.
//
// pe_loader.cpp is one translation unit: compiling it emits code
// for PeLoad too, so the linker needs every mm/proc/security/
// win32 symbol PeLoad calls resolved even though fuzz_pe.cpp only
// drives PeValidate / PeReport / PeIsPe32 / … . Each stub aborts:
// if the fuzzed "pure" path ever reaches one of these, the
// function is not actually allocation-free / state-free and that
// divergence is itself a finding worth a crash.

#include "pe_fake_as.h"

#include "crypto/sha256.h"
#include "debug/probes.h"
#include "diag/fix_journal.h"
#include "diag/kdbg.h"
#include "loader/builtin_image.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "security/guard.h"
#include "subsystems/win32/proc_env.h"
#include "subsystems/win32/thunks.h"
#include "util/random.h"

#include <cstdlib>

// The duetos_exec_meta staticlib pulls precompiled `core`, whose
// objects reference the unwind personality even though our shim is
// panic=abort. Nothing ever unwinds here (the panic handler calls
// abort()), so an empty personality satisfies the linker.
extern "C" void rust_eh_personality() {}

namespace fuzz_pe
{
FuzzAs* g_fuzz_as = nullptr;
} // namespace fuzz_pe

namespace
{
// Fake-AS frames are the page offset into the flat buffer plus a tag,
// so no fake frame equals kNullFrame (0).
constexpr duetos::u64 kFuzzFrameTag = 0x100000000ULL;

[[noreturn]] void Trap(const char* what)
{
    // A pure validator reached a PeLoad-only kernel sink. ASan /
    // libFuzzer record the SIGABRT with a reproducer.
    (void)what;
    abort();
}
} // namespace

namespace duetos::mm
{
bool AddressSpaceMapUserPage(AddressSpace*, u64, PhysAddr, u64)
{
    Trap("AddressSpaceMapUserPage");
}
bool AddressSpaceReserveUserRange(AddressSpace*, u64, u64, AddressSpaceReservationToken*)
{
    Trap("AddressSpaceReserveUserRange");
}
bool AddressSpaceMapReservedUserPage(AddressSpace*, const AddressSpaceReservationToken&, u64, PhysAddr, u64)
{
    Trap("AddressSpaceMapReservedUserPage");
}
bool AddressSpaceReleaseUserReservation(AddressSpace*, const AddressSpaceReservationToken&, u64, u64)
{
    Trap("AddressSpaceReleaseUserReservation");
}
bool AddressSpaceCommitUserReservation(AddressSpace*, const AddressSpaceReservationToken&, u64, u64)
{
    Trap("AddressSpaceCommitUserReservation");
}
bool AddressSpaceReadUserMemory(AddressSpace*, u64 va, void* dst, u64 len)
{
    fuzz_pe::FuzzAs* f = fuzz_pe::g_fuzz_as;
    if (f == nullptr)
        Trap("AddressSpaceReadUserMemory");
    if (va < f->base || len > f->size || va - f->base > f->size - len)
        return false;
    auto* out = static_cast<u8*>(dst);
    for (u64 i = 0; i < len; ++i)
        out[i] = f->bytes[va - f->base + i];
    return true;
}
bool AddressSpaceWriteUserMemory(AddressSpace*, u64 va, const void* src, u64 len)
{
    fuzz_pe::FuzzAs* f = fuzz_pe::g_fuzz_as;
    if (f == nullptr)
        Trap("AddressSpaceWriteUserMemory");
    if (va < f->base || len > f->size || va - f->base > f->size - len)
        return false;
    const auto* in = static_cast<const u8*>(src);
    for (u64 i = 0; i < len; ++i)
        f->bytes[va - f->base + i] = in[i];
    return true;
}
bool AddressSpaceUnmapUserPage(AddressSpace*, u64)
{
    Trap("AddressSpaceUnmapUserPage");
}
// MapSection's section-overlap reuse path (GS-03) re-stamps the shared page;
// the parse-driven harness never reaches a full section map, same as the
// MapUserPage stub above.
u64 AddressSpaceProbePteRaw(const AddressSpace*, u64)
{
    Trap("AddressSpaceProbePteRaw");
}
PhysAddr AddressSpaceProbePte(const AddressSpace*, u64)
{
    Trap("AddressSpaceProbePte");
}
bool AddressSpaceIsExclusivePrePublication(const AddressSpace*)
{
    return true;
}
bool AddressSpaceProtectUserPage(AddressSpace*, u64, u64)
{
    Trap("AddressSpaceProtectUserPage");
}
PhysAddr AddressSpaceLookupUserFrame(const AddressSpace*, u64 va)
{
    fuzz_pe::FuzzAs* f = fuzz_pe::g_fuzz_as;
    if (f == nullptr)
        Trap("AddressSpaceLookupUserFrame");
    // Only ImageDirect{Read,Write}* call this, and their contract (see
    // loader/image_patch.h) is that the caller already proved the target
    // lies inside the image. So any page that starts outside
    // [base, base + size) is a loader bug (a missing ImageRangeInBounds
    // guard), not an unmapped page: fail closed instead of returning
    // kNullFrame, which the callers would silently treat as a refusal.
    // size is the exact image size (not page-rounded) and the backing
    // buffer is an exact-size heap allocation, so a write that runs past
    // the image end inside the last page hits ASan's redzone.
    if ((va & (kPageSize - 1)) != 0 || va < f->base || va - f->base >= f->size)
        Trap("AddressSpaceLookupUserFrame: page outside the fake image (missing in-bounds guard)");
    return kFuzzFrameTag + (va - f->base);
}
core::Result<PhysAddr> AllocateFrame()
{
    Trap("AllocateFrame");
}
core::Result<PhysAddr> AllocateUserFrame()
{
    Trap("AllocateUserFrame");
}
// ElfLoad calls this on the MapUserPage-refused path (the frame was
// never taken over by the AS, so the loader hands it back). fuzz_elf
// links elf_loader.cpp directly, so the shim must mirror it or the
// link fails — the recurring "host shim drifts behind kernel API"
// trap. Trap() rather than a silent no-op: the fuzzer should stop at
// an unmodelled call instead of pretending it succeeded.
void FreeFrame(PhysAddr)
{
    Trap("FreeFrame");
}
core::Result<PhysAddr> AllocateContiguousFrames(u64)
{
    Trap("AllocateContiguousFrames");
}
void* PhysToVirt(PhysAddr pa)
{
    fuzz_pe::FuzzAs* f = fuzz_pe::g_fuzz_as;
    if (f == nullptr || pa < kFuzzFrameTag || pa - kFuzzFrameTag >= f->size)
        Trap("PhysToVirt");
    return f->bytes + (pa - kFuzzFrameTag);
}
// ElfLoad path (fuzz_elf reuses this TU). Never reached by the
// pure ElfValidate/ElfForEachPtLoad surface the harness drives.
core::Result<AddressSpace*> AddressSpaceCreate(u64)
{
    Trap("AddressSpaceCreate");
}
void AddressSpaceRelease(AddressSpace*)
{
    Trap("AddressSpaceRelease");
}
u64 FreeFramesCount()
{
    return 0;
}
void FrameAllocatorDrainPools() {}
void FrameAllocatorSetFailAfter(u64) {}
u64 FrameAllocatorGetFailAfter()
{
    return 0;
}
// ElfLoaderUnwindSelfTest brackets its cases in a per-task accounting window.
// The fuzz harness never runs that self-test, so report the window as
// unavailable and return empty counts instead of linking the real allocator.
bool FrameAllocatorTaskAccountingBegin()
{
    return false;
}
FrameTaskAccounting FrameAllocatorTaskAccountingEnd()
{
    return FrameTaskAccounting{};
}
// ElfLoaderUnwindSelfTest asserts the unwind invariant per-address-space
// rather than against a global frame count (which is not a valid oracle once
// APs are online). Report "no summary available" so the fuzz harness — which
// never runs that self-test — links without pulling in the address-space
// regions ledger.
bool AddressSpaceTrySnapshotUserRegionSummary(const AddressSpace*, AddressSpaceUserRegionSummary*)
{
    return false;
}
} // namespace duetos::mm

namespace duetos::arch
{
// The fuzz harness is single-threaded, so the self-test's global free-frame
// oracle would be valid here. Report uniprocessor.
u64 SmpCpusOnline()
{
    return 1;
}
} // namespace duetos::arch

namespace duetos::core
{
u64 RandomU64()
{
    Trap("RandomU64");
}
bool DbgIsEnabled(DbgChannel)
{
    return false;
}
void DbgEmit(DbgChannel, const char*, const char*) {}
void DbgEmitV(DbgChannel, const char*, const char*, u64) {}
void DbgEmitS(DbgChannel, const char*, const char*, const char*, const char*) {}
void DbgEmit2V(DbgChannel, const char*, const char*, const char*, u64, const char*, u64) {}
void DbgEmit3V(DbgChannel, const char*, const char*, const char*, u64, const char*, u64, const char*, u64) {}
// The kernel caches digests of built-in images only; fuzz input never is one.
u64 ImageSha256(const u8* bytes, u32 len, u8 out[32])
{
    crypto::Sha256Hash(bytes, len, out);
    return len;
}
} // namespace duetos::core

// kernel/loader/image_patch.h serialises direct image writes behind a
// sched::Mutex (ImagePatchMutationGuard), so pe_loader.cpp now pulls in
// the scheduler lock symbols. The fuzz harness is single-threaded, so
// the locks are no-ops here — same shape as fs_stubs.cpp.
namespace duetos::sched
{
struct Mutex;
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
u64 SchedCurrentUserTebVa(bool*)
{
    Trap("SchedCurrentUserTebVa");
}
} // namespace duetos::sched

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::diag
{
::duetos::core::Result<void> FixJournalRecord(FixDetector, const char*, const char*, u64, u64)
{
    return {};
}

// Code-path ledger flag — kernel-side defaults to 0 (disabled) and
// the kpath KPATH_* macros in pe_loader.cpp early-out on the load.
// Host fuzz harness keeps it 0 so no kpath tracking fires.
volatile ::duetos::u8 g_kpath_enabled = 0;
} // namespace duetos::diag

namespace duetos::loader
{
// ApiSet contract resolver — the static curated table is populated
// at kernel boot from a generator script. Host fuzz harness has no
// API-set table; returning false makes pe_loader.cpp treat every
// `api-ms-*` import as "no static contract", which routes through
// the regular DLL miss-logger and is the correct behaviour under
// fuzz (we're parsing PE bytes, not resolving real api-set names).
bool ApiSetResolveStatic(const char*, const char**)
{
    return false;
}
} // namespace duetos::loader

namespace duetos::security
{
bool Gate(const ImageDescriptor&)
{
    Trap("security::Gate");
}
bool GateStreamedPe(ImageDescriptor&, u64, PeImportReadFn, void*, StreamedPeJudgement&)
{
    Trap("security::GateStreamedPe");
}
bool GateBoundPeImports(const ImageDescriptor&, u32, StreamedPeJudgement&)
{
    Trap("security::GateBoundPeImports");
}
u32 GuardInjectionApis(const char*)
{
    Trap("security::GuardInjectionApis");
}
// Load-time Exploit Guard admission (security/guard.cpp). Only
// PeLoadInternal calls these, never the validate/report path.
bool GuardAdmitHostImage(const ExploitGuardHostId&, const u8*, u64)
{
    Trap("security::GuardAdmitHostImage");
}
bool GuardAdmitDllImage(const ExploitGuardHostId&, const char*, const u8*, u64)
{
    Trap("security::GuardAdmitDllImage");
}
ExploitGuardPolicy GuardGetExploitPolicy(const char*, const u8*)
{
    Trap("security::GuardGetExploitPolicy");
}
bool GuardIsSystemHostImage(const u8*, u64, const char*, const u8*)
{
    Trap("security::GuardIsSystemHostImage");
}
} // namespace duetos::security

namespace duetos::win32
{
bool IsLikelyDataImport(const char*)
{
    Trap("IsLikelyDataImport");
}
void Win32ProcEnvPopulate(u8*, const char*, u64, const char*)
{
    Trap("Win32ProcEnvPopulate");
}
void Win32Thunks32Populate(u8*)
{
    Trap("Win32Thunks32Populate");
}
void Win32ThunksPopulate(u8*)
{
    Trap("Win32ThunksPopulate");
}
bool Win32ThunksLookupMiss(const char*, const char*, u64*)
{
    Trap("Win32ThunksLookupMiss");
}
bool Win32ThunksLookupDataCatchAll(u64*)
{
    Trap("Win32ThunksLookupDataCatchAll");
}
bool Win32ThunksLookupDataNamed(const char*, u64*)
{
    Trap("Win32ThunksLookupDataNamed");
}
bool Win32ThunksLookupKind(const char*, const char*, u64*, bool*)
{
    Trap("Win32ThunksLookupKind");
}
void Win32KuserSharedDataPopulate(u8*)
{
    Trap("Win32KuserSharedDataPopulate");
}
} // namespace duetos::win32
