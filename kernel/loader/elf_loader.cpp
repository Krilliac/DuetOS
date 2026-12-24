#include "loader/elf_loader.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "exec_meta_rust.h"
#include "loader/image_patch.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "security/guard.h"
#include "log/klog.h"

namespace duetos::core
{

namespace
{

// Little-endian readers — the buffer is byte-addressed and may
// not be naturally aligned at the offsets we need.
inline u16 LeU16(const u8* p)
{
    return u16(p[0]) | (u16(p[1]) << 8);
}
inline u32 LeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}
inline u64 LeU64(const u8* p)
{
    return static_cast<u64>(LeU32(p)) | (static_cast<u64>(LeU32(p + 4)) << 32);
}

constexpr u32 kPtLoad = 1;

} // namespace

const char* ElfStatusName(ElfStatus s)
{
    switch (s)
    {
    case ElfStatus::Ok:
        return "Ok";
    case ElfStatus::TooSmall:
        return "TooSmall";
    case ElfStatus::BadMagic:
        return "BadMagic";
    case ElfStatus::NotElf64:
        return "NotElf64";
    case ElfStatus::NotLittleEndian:
        return "NotLittleEndian";
    case ElfStatus::BadVersion:
        return "BadVersion";
    case ElfStatus::BadMachine:
        return "BadMachine";
    case ElfStatus::NoProgramHeaders:
        return "NoProgramHeaders";
    case ElfStatus::HeaderOutOfBounds:
        return "HeaderOutOfBounds";
    case ElfStatus::SegmentOutOfBounds:
        return "SegmentOutOfBounds";
    case ElfStatus::UnalignedSegment:
        return "UnalignedSegment";
    default:
        KLOG_ONCE_WARN("elf-loader", "ElfStatusName: unrecognised ElfStatus enumerator");
        return "<unknown>";
    }
}

ElfStatus ElfValidate(const u8* file, u64 file_len)
{
    // Validation lives in the Rust crate `duetos_exec_meta` —
    // bounds-checked slice traversal of the ELF64 header + every
    // PT_LOAD segment, with overflow-safe arithmetic against
    // attacker-crafted file offsets near U64_MAX. The status
    // enumerators are byte-identical to ElfStatus so the FFI
    // round-trips cleanly through a u32 cast.
    const u32 raw = ::duetos::loader::exec_meta::duetos_exec_meta_elf_validate(file, static_cast<usize>(file_len));
    return static_cast<ElfStatus>(raw);
}

u64 ElfEntry(const u8* file)
{
    // ElfValidate guarantees a 64-byte ehdr exists; defensively
    // refuse a null caller rather than dereferencing into low memory.
    if (file == nullptr)
        return 0;
    return LeU64(file + 24);
}

void ElfProgramHeaderInfo(const u8* file, u64* phoff_out, u16* phnum_out, u16* phentsize_out)
{
    if (file == nullptr)
        return;
    if (phoff_out != nullptr)
        *phoff_out = LeU64(file + 32);
    if (phentsize_out != nullptr)
        *phentsize_out = LeU16(file + 54);
    if (phnum_out != nullptr)
        *phnum_out = LeU16(file + 56);
}

u32 ElfForEachPtLoad(const u8* file, u64 file_len, ElfSegmentCb cb, void* cookie)
{
    if (file == nullptr || cb == nullptr)
        return 0;
    // file_len was previously ignored and the header / program
    // headers were read unconditionally — a caller that invokes
    // this directly (the public signature takes file_len, and
    // `readelf` / `exec` can) on a short or empty buffer drove
    // LeU64 off the end. The fuzz harness hits this on a 0-byte
    // input. Honour the length: need the full 64-byte ELF64 ehdr
    // before touching e_phoff/e_phentsize/e_phnum, and 56 readable
    // bytes per program header (the largest field read is
    // p_align at p+48..p+55).
    constexpr u64 kElf64EhdrSize = 64;
    constexpr u64 kPhdrReadSpan = 56;
    if (file_len < kElf64EhdrSize)
        return 0;
    const u64 e_phoff = LeU64(file + 32);
    const u16 e_phentsize = LeU16(file + 54);
    const u16 e_phnum = LeU16(file + 56);
    if (e_phoff > file_len)
        return 0;
    u32 visited = 0;
    for (u16 i = 0; i < e_phnum; ++i)
    {
        const u64 off = e_phoff + static_cast<u64>(i) * e_phentsize;
        // No u64 wrap: e_phoff <= file_len and i*e_phentsize is
        // bounded by 2^32, so off stays well below U64_MAX for any
        // sane file_len. A header whose 56-byte read would run
        // past EOF ends the walk (entries only move outward when
        // e_phentsize > 0; when it is 0 every entry shares this
        // out-of-bounds offset).
        if (off > file_len - kPhdrReadSpan)
            break;
        const u8* p = file + off;
        if (LeU32(p) != kPtLoad)
            continue;
        ElfSegment seg;
        seg.flags = static_cast<u8>(LeU32(p + 4) & 0x7);
        seg.file_offset = LeU64(p + 8);
        seg.vaddr = LeU64(p + 16);
        // p_paddr at offset 24, skipped
        seg.filesz = LeU64(p + 32);
        seg.memsz = LeU64(p + 40);
        seg.align = LeU64(p + 48);
        for (u32 k = 0; k < sizeof(seg._pad); ++k)
            seg._pad[k] = 0;
        cb(seg, cookie);
        ++visited;
    }
    return visited;
}

// ---------------------------------------------------------------
// ElfLoad implementation
//
// Stack VA is fixed at 0x7FFFE000 for v0 — a page below the top of
// the 32-bit low-canonical range. Well clear of any PT_LOAD we'd
// see (Intel convention is 0x400000, which is 256 MiB below this).
// When a real toolchain ships that grows stacks or uses TLS, this
// picks out of a per-process stack arena instead.
// ---------------------------------------------------------------

namespace
{

// Defensive per-segment span bound. ElfValidate (the Rust crate)
// checks p_filesz against the file but a *valid* ELF may still
// declare an enormous p_memsz (legitimate .bss is small; a malformed
// or hostile header is not). 256 MiB is orders of magnitude above any
// real test/userland image yet far below the frame pool. Shared by the
// page-counting pre-walk and the mapping walk so both reject the same
// pathological segment — the pre-walk's copy is what stops a hostile
// p_memsz driving a multi-megabyte unwind-tracker KMalloc before the
// mapping walk ever runs.
constexpr u64 kMaxSegmentSpanBytes = 256ULL * 1024 * 1024;
constexpr u64 kUserTopExclusive = ::duetos::mm::kUserVaTopExclusive;
// What all segments of an image may add up to, shared pages counted each time:
// LoadSegment visits every page of every segment, however many share it.
constexpr u64 kMaxMappingSteps = 262144;
constexpr u64 kMaxStackPages = 512; // 2 MiB hard cap

// Allocation-ladder unwind for ElfLoad. PT_LOAD segments and the
// stack pages each AllocateFrame + map; a partial failure leaves the
// pages mapped before the failing leg leaked. Track every successful
// map and unmap+free on early-return. Disarmed on full success.
//
// The tracked-VA array is heap-backed and sized per-image by Init(),
// NOT a fixed inline array — same shape as the PE loader's guard
// (kernel/loader/pe_loader.cpp:214). The previous `u64 vas[1024]`
// made 1024 the hard IMAGE-SIZE limit, not a tripwire: Track's
// KASSERT is compile-in-always (kernel/core/panic.h) and routes to
// core::Panic, so any image mapping more than 4 MiB — well below the
// loader's own 256 MiB per-segment bound and below the AS's 8192-page
// frame budget — halted the kernel. Reachable from SYS_EXECVE with an
// arbitrary on-disk ELF, and from any legitimate >4 MiB static binary.
//
// A hard ceiling (kMaxTrackedVas) bounds the allocation so a crafted
// p_memsz cannot request an absurd array, and Track fails CLOSED
// (`if (count >= cap) return;`) so a softened assert can never turn
// into an out-of-bounds write of attacker-chosen page VAs.
struct LoaderUnwindGuard
{
    static constexpr u64 kMaxTrackedVas = 262144; // 1 GiB of 4 KiB pages — hard ceiling
    duetos::mm::AddressSpace* as = nullptr;
    u64* vas = nullptr;
    u64 cap = 0;
    u32 count = 0;
    bool armed = true;

    // Allocate the tracking array for `capacity` page VAs. Returns
    // false on OOM or an over-ceiling request; the caller must fail
    // the load (the destructor then no-ops — vas stays null).
    bool Init(u64 capacity)
    {
        if (capacity == 0 || capacity > kMaxTrackedVas)
            return false;
        vas = static_cast<u64*>(duetos::mm::KMalloc(capacity * sizeof(u64)));
        if (vas == nullptr)
            return false;
        cap = capacity;
        return true;
    }

    void Track(u64 va)
    {
        // cap is sized from the image's own PT_LOAD page count plus
        // stack pages and fixed slack, so a well-formed image never
        // exceeds it. If it ever does, fail closed: stop tracking
        // rather than write past the array. The destructor still
        // unwinds everything tracked so far.
        KASSERT(count < cap, "loader/elf", "LoaderUnwindGuard cap exceeded");
        if (count >= cap)
            return;
        vas[count++] = va;
    }

    void Disarm() { armed = false; }

    ~LoaderUnwindGuard()
    {
        if (armed && as != nullptr)
        {
            for (u32 i = count; i > 0; --i)
                duetos::mm::AddressSpaceUnmapUserPage(as, vas[i - 1]);
        }
        if (vas != nullptr)
            duetos::mm::KFree(vas);
    }
};

// Context struct passed through ElfForEachPtLoad via the void*
// cookie so we can plumb state into the lambda.
struct LoadCtx
{
    const u8* file;
    duetos::mm::AddressSpace* as;
    LoaderUnwindGuard* guard;
    u64 load_bias;
    u64 forbidden_lo;
    u64 forbidden_hi;
    bool ok;
};

// Walk the pages covering one segment's [vaddr + load_bias, vaddr + load_bias + memsz)
// and install them. Separate from the dispatcher so the OOM / partial-failure
// path is one clear bail-out instead of nested loops.
void LoadSegment(LoadCtx& ctx, const ElfSegment& seg)
{
    using namespace duetos::mm;
    if (!ctx.ok)
        return; // a prior segment already failed; fall through

    // Page-aligned bounds. memsz can exceed filesz: the tail is
    // zero-init (.bss in practice). We copy [file[p_offset],
    // file[p_offset + filesz]) and leave the rest at 0 — frames
    // from AllocateFrame are zeroed-on-alloc already (see frame
    // allocator zero-frame path), so the .bss half is free.
    const u64 page_mask = kPageSize - 1;
    if (seg.memsz == 0)
        return; // zero-length memsz: nothing to do
    if (ctx.load_bias >= kUserTopExclusive || seg.vaddr >= kUserTopExclusive - ctx.load_bias)
    {
        ctx.ok = false;
        return;
    }
    const u64 biased_vaddr = seg.vaddr + ctx.load_bias;
    if (seg.memsz > kUserTopExclusive - biased_vaddr)
    {
        ctx.ok = false;
        return;
    }
    const u64 start = biased_vaddr & ~page_mask;
    const u64 seg_end = biased_vaddr + seg.memsz;
    if (seg_end > (~u64(0)) - page_mask)
    {
        ctx.ok = false;
        return;
    }
    const u64 end = (seg_end + page_mask) & ~page_mask;
    if (end <= start || end > kUserTopExclusive)
    {
        ctx.ok = false;
        return;
    }
    if (ctx.forbidden_hi > ctx.forbidden_lo && start < ctx.forbidden_hi && end > ctx.forbidden_lo)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Loader, "elf-loader",
                     "PT_LOAD segment overlaps stack/guard region — rejecting load", start);
        ctx.ok = false;
        return;
    }

    // Defensive span bound. ElfValidate (the Rust crate) checks
    // p_filesz against the file but a *valid* ELF may still declare
    // an enormous p_memsz (legitimate .bss is small; a malformed or
    // hostile header is not). Without this guard the loop below
    // calls AllocateFrame per page until the physical pool is dry,
    // and the AS walker then hard-PANICS (PanicAs "AllocateFrame
    // returned null inside AS walker") instead of failing the load.
    // 256 MiB is orders of magnitude above any real test/userland
    // image yet far below the frame pool, so a pathological segment
    // now takes the graceful ctx.ok=false bail the rest of the
    // loader already handles. (Constant hoisted to namespace scope —
    // the page-counting pre-walk in ElfLoadEx applies the same bound.)
    if (end - start > kMaxSegmentSpanBytes)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Loader, "elf-loader",
                     "segment span exceeds sanity bound — rejecting load", end - start);
        KBP_PROBE_V(::duetos::debug::ProbeId::kElfLoaderOom, end - start);
        ctx.ok = false;
        return;
    }

    // Derive page-level flags from the ELF PF_* bits. Always set
    // Present + User. Writable iff PF_W. Non-exec iff !PF_X — EFER.NXE
    // is on so the bit is honoured.
    // SEC-006: reject a PF_W|PF_X (W+X) PT_LOAD segment gracefully.
    // W^X is enforced centrally in AddressSpaceMapUserPage (PanicAs on
    // writable+!NX), so a hostile or malformed image declaring a
    // writable+executable segment would HALT the kernel (DoS) rather
    // than mapping shellcode-friendly RWX. Bail the same way the span
    // guard above does — fail the load (ctx.ok=false) before any page
    // reaches MapUserPage — so a bad image is reaped, not the box.
    if ((seg.flags & kElfPfW) && (seg.flags & kElfPfX))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Loader, "elf-loader",
                     "PT_LOAD segment requests W+X (W^X violation) — rejecting load", seg.flags);
        ctx.ok = false;
        return;
    }

    u64 flags = kPagePresent | kPageUser;
    if (seg.flags & kElfPfW)
        flags |= kPageWritable;
    if (!(seg.flags & kElfPfX))
        flags |= kPageNoExecute;

    for (u64 page_va = start; page_va < end; page_va += kPageSize)
    {
        // Two PT_LOADs may legitimately share a 4 KiB page (small p_align,
        // or one segment's BSS tail spilling into the next segment's first
        // page), and a hostile ELF may declare two PT_LOADs at the same
        // p_vaddr outright. ElfForEachPtLoad invokes this callback once per
        // PT_LOAD with no dedupe, and the Rust validator checks each header
        // only in isolation, so nothing upstream rejects the overlap. Mapping
        // the same VA twice reaches AddressSpaceMapUserPage's "virt already
        // mapped" PanicAs — a kernel panic from a crafted file, reachable by
        // anything that can exec.
        //
        // Reuse the existing mapping on conflict, exactly as the PE loader
        // does: probe via O(1) page-table walk instead of O(N) region scan,
        // and write reused-page overlaps through mutation-locked
        // `loader::ImageDirectWriteBytes` so no raw `PhysAddr` escapes outside
        // newly allocated private frames. Every caller of ElfLoadEx holds
        // either an unpublished AddressSpace (`refcount == 1`) or sole-task
        // `execve` ownership under `Process::vm_transaction_lock`.
        const bool reusing = AddressSpaceProbePte(ctx.as, page_va) != kNullFrame;
        const u64 page_end = page_va + kPageSize;
        const u64 seg_file_end = biased_vaddr + seg.filesz;
        const u64 copy_lo = (biased_vaddr > page_va) ? biased_vaddr : page_va;
        const u64 copy_hi = (seg_file_end < page_end) ? seg_file_end : page_end;

        if (!reusing)
        {
            auto frame_r = AllocateUserFrame();
            if (!frame_r)
            {
                KBP_PROBE_V(::duetos::debug::ProbeId::kElfLoaderOom, page_va);
                ctx.ok = false;
                return;
            }
            const PhysAddr frame = frame_r.value();
            // AllocateFrame zeroes the page for us (frame allocator
            // contract for frames under the direct map). The frame is
            // private and unpublished until AddressSpaceMapUserPage.
            auto* frame_direct = static_cast<u8*>(PhysToVirt(frame));
            if (copy_hi > copy_lo)
            {
                const u64 page_off = copy_lo - page_va;
                const u64 file_off = seg.file_offset + (copy_lo - biased_vaddr);
                const u64 n = copy_hi - copy_lo;
                for (u64 i = 0; i < n; ++i)
                {
                    frame_direct[page_off + i] = ctx.file[file_off + i];
                }
            }
            if (!AddressSpaceMapUserPage(ctx.as, page_va, frame, flags))
            {
                // MapUserPage can refuse three recoverable resource failures
                // (address_space.cpp: frame budget exhausted, region-table
                // grow OOM, page-table walker OOM). Probe the leaf PTE as a
                // defensive check: absent means ownership remained here.
                if ((AddressSpaceProbePteRaw(ctx.as, page_va) & kPagePresent) == 0)
                {
                    FreeFrame(frame);
                    KLOG_WARN_AV(::duetos::core::LogArea::Loader, "elf-loader",
                                 "MapUserPage refused (frame budget / OOM) — rejecting load", page_va);
                    KBP_PROBE_V(::duetos::debug::ProbeId::kElfLoaderOom, page_va);
                    ctx.ok = false;
                    return;
                }
            }
            if (ctx.guard != nullptr)
                ctx.guard->Track(page_va);
        }
        else
        {
            if (copy_hi > copy_lo)
            {
                const u64 file_off = seg.file_offset + (copy_lo - biased_vaddr);
                const u64 n = copy_hi - copy_lo;
                if (!loader::ImageDirectWriteBytes(ctx.as, copy_lo, ctx.file + file_off, n))
                {
                    ctx.ok = false;
                    return;
                }
            }
            // Same W^X-safe merge the PE loader applies to shared section
            // pages (pe_loader.cpp:536, GS-03 / CWE-281). Keeping only the
            // FIRST segment's protection would let a later segment's bytes
            // land in an executable or read-only page, or give a writable
            // page the execute bit. Writable if EITHER segment wants write;
            // executable only if BOTH are executable; any writable page is
            // forced NX. AddressSpaceProtectUserPage rejects RWX outright.
            //
            // No Track() here: the page was already mapped and tracked by
            // the segment that first claimed it, and this arm allocates no
            // frame of its own.
            const u64 existing_flags = AddressSpaceProbePteRaw(ctx.as, page_va);
            u64 merged = kPagePresent | kPageUser;
            if ((existing_flags & kPageWritable) || (flags & kPageWritable))
                merged |= kPageWritable;
            if ((existing_flags & kPageNoExecute) || (flags & kPageNoExecute) || (merged & kPageWritable))
                merged |= kPageNoExecute;
            AddressSpaceProtectUserPage(ctx.as, page_va, merged);
        }
    }
}

struct MinVaddrCtx
{
    u64 min_vaddr;
    bool found;
};

bool ComputeImageLoadBias(const u8* img, u64 img_len, u64 requested_base, u64* bias_out)
{
    if (bias_out == nullptr)
        return false;
    if (!ElfIsPie(img, img_len))
    {
        *bias_out = 0;
        return true;
    }
    MinVaddrCtx mv{~u64(0), false};
    ElfForEachPtLoad(
        img, img_len,
        [](const ElfSegment& seg, void* cookie)
        {
            auto* c = static_cast<MinVaddrCtx*>(cookie);
            if (seg.memsz == 0)
                return;
            if (!c->found || seg.vaddr < c->min_vaddr)
            {
                c->min_vaddr = seg.vaddr;
                c->found = true;
            }
        },
        &mv);
    if (!mv.found)
        return false;
    const u64 page_mask = duetos::mm::kPageSize - 1;
    const u64 min_page = mv.min_vaddr & ~page_mask;
    const u64 base_page = requested_base & ~page_mask;
    if (base_page < min_page || base_page >= kUserTopExclusive)
        return false;
    *bias_out = base_page - min_page;
    return true;
}

// Page-count pre-walk. ElfAdmit holds the count against the frame budget
// and the unwind tracker is sized per-image. The PE loader gets that count
// free from SizeOfImage — ELF has no equivalent header field, so count the
// PT_LOAD pages before the mapping walk. `pages` counts a page that several
// segments share once: exact for segments in ascending order, which the ELF
// format demands, and never too low for any other order (a page can count
// again there). `steps` counts it each time. Applying kMaxSegmentSpanBytes
// here too keeps a hostile p_memsz from inflating the count into a
// multi-megabyte KMalloc; `over` makes PlanElfLayout refuse the image.
struct PageCountCtx
{
    u64 load_bias;
    u64 forbidden_lo;
    u64 forbidden_hi;
    u64 pages;
    u64 steps;
    u64 run_start; // the newest stretch of counted pages without a hole
    u64 run_end;
    u64 min_vaddr_start;
    u64 max_vaddr_end;
    bool has_range;
    bool over;
};

void CountSegmentPages(PageCountCtx& ctx, const ElfSegment& seg)
{
    const u64 page_mask = duetos::mm::kPageSize - 1;
    if (seg.memsz == 0)
        return;
    if (ctx.load_bias >= kUserTopExclusive || seg.vaddr >= kUserTopExclusive - ctx.load_bias)
    {
        ctx.over = true;
        return;
    }
    const u64 biased_vaddr = seg.vaddr + ctx.load_bias;
    if (seg.memsz > kUserTopExclusive - biased_vaddr)
    {
        ctx.over = true;
        return;
    }
    const u64 start = biased_vaddr & ~page_mask;
    const u64 seg_end = biased_vaddr + seg.memsz;
    if (seg_end > (~u64(0)) - page_mask)
    {
        ctx.over = true;
        return;
    }
    const u64 end = (seg_end + page_mask) & ~page_mask;
    if (end <= start || end > kUserTopExclusive)
    {
        ctx.over = true;
        return;
    }
    if (ctx.forbidden_hi > ctx.forbidden_lo && start < ctx.forbidden_hi && end > ctx.forbidden_lo)
    {
        ctx.over = true;
        return;
    }
    if (end - start > kMaxSegmentSpanBytes)
    {
        ctx.over = true;
        return;
    }
    if (!ctx.has_range || start < ctx.min_vaddr_start)
        ctx.min_vaddr_start = start;
    if (!ctx.has_range || end > ctx.max_vaddr_end)
        ctx.max_vaddr_end = end;
    ctx.has_range = true;

    const u64 span = end - start;
    u64 counted = 0; // of this segment, the part inside the run
    if (start <= ctx.run_end && end >= ctx.run_start)
    {
        const u64 shared_start = start > ctx.run_start ? start : ctx.run_start;
        const u64 shared_end = end < ctx.run_end ? end : ctx.run_end;
        counted = shared_end - shared_start;
        ctx.run_start = start < ctx.run_start ? start : ctx.run_start;
        ctx.run_end = end > ctx.run_end ? end : ctx.run_end;
    }
    else if (start > ctx.run_end)
    {
        ctx.run_start = start;
        ctx.run_end = end;
    }
    ctx.pages += (span - counted) / duetos::mm::kPageSize;
    ctx.steps += span / duetos::mm::kPageSize;
}

// Where an image, its dynamic linker and the stack go.
struct ElfLayoutPlan
{
    u64 main_load_bias;
    u64 interp_load_bias; // 0 without a PT_INTERP image
    u64 main_entry_va;
    u64 initial_entry_va; // the dynamic linker's, if there is one
    u64 stack_va;
    u64 stack_guard_va;
    u64 segment_pages; // both images; a page two segments share counts once
    u64 mapping_steps; // both images; it counts each time
    u64 main_max_vaddr_end;
};

// Decides the layout from the file bytes and the options alone, and refuses an
// image that has none: a segment outside user space, longer than
// kMaxSegmentSpanBytes or over the stack or its guard page, an entry point
// outside user space, a dynamic linker over the program. Both images have
// passed ElfValidate. ElfAdmit asks this while a refusal costs nothing;
// ElfLoadEx loads by the same answer.
bool PlanElfLayout(const u8* file, u64 file_len, const ElfLoadOptions& opts, ElfLayoutPlan* out)
{
    *out = ElfLayoutPlan{};
    const bool has_interp = opts.interp_bytes != nullptr;
    if (opts.stack_pages == 0 || opts.stack_pages > kMaxStackPages)
    {
        KLOG_WARN_AV(LogArea::Loader, "elf-loader", "invalid stack_pages option", opts.stack_pages);
        return false;
    }
    static_assert((kMaxStackPages + 1) * duetos::mm::kPageSize < kElfStackTopVa, "the stack must fit below its top");
    out->stack_va = kElfStackTopVa - opts.stack_pages * duetos::mm::kPageSize;
    out->stack_guard_va = out->stack_va - duetos::mm::kPageSize;

    if (!ComputeImageLoadBias(file, file_len, opts.pie_base, &out->main_load_bias))
    {
        KLOG_WARN("elf-loader", "unable to compute main ELF load bias");
        return false;
    }
    if (has_interp &&
        !ComputeImageLoadBias(opts.interp_bytes, opts.interp_len, opts.interp_base, &out->interp_load_bias))
    {
        KLOG_WARN("elf-loader", "unable to compute PT_INTERP load bias");
        return false;
    }

    const u64 raw_main_entry = ElfEntry(file);
    if (out->main_load_bias >= kUserTopExclusive || raw_main_entry >= kUserTopExclusive - out->main_load_bias)
    {
        KLOG_WARN("elf-loader", "main ELF entry VA out of user range");
        return false;
    }
    out->main_entry_va = raw_main_entry + out->main_load_bias;
    out->initial_entry_va = out->main_entry_va;
    if (has_interp)
    {
        const u64 raw_interp_entry = ElfEntry(opts.interp_bytes);
        if (out->interp_load_bias >= kUserTopExclusive || raw_interp_entry >= kUserTopExclusive - out->interp_load_bias)
        {
            KLOG_WARN("elf-loader", "PT_INTERP entry VA out of user range");
            return false;
        }
        out->initial_entry_va = raw_interp_entry + out->interp_load_bias;
    }

    const auto count_pages = [](const ElfSegment& seg, void* cookie)
    { CountSegmentPages(*static_cast<PageCountCtx*>(cookie), seg); };
    PageCountCtx main_pc{out->main_load_bias, out->stack_guard_va, kElfStackTopVa, 0, 0, 0, 0, 0, 0, false, false};
    ElfForEachPtLoad(file, file_len, count_pages, &main_pc);
    if (main_pc.over)
    {
        KLOG_WARN_AV(LogArea::Loader, "elf-loader", "main ELF segment bounds rejected in pre-walk", main_pc.pages);
        KBP_PROBE_V(::duetos::debug::ProbeId::kElfLoaderOom, main_pc.pages);
        return false;
    }
    PageCountCtx interp_pc{out->interp_load_bias, out->stack_guard_va, kElfStackTopVa, 0, 0, 0, 0, 0, 0, false, false};
    if (has_interp)
    {
        ElfForEachPtLoad(opts.interp_bytes, opts.interp_len, count_pages, &interp_pc);
        if (interp_pc.over)
        {
            KLOG_WARN_AV(LogArea::Loader, "elf-loader", "PT_INTERP segment bounds rejected in pre-walk",
                         interp_pc.pages);
            return false;
        }
        if (main_pc.has_range && interp_pc.has_range && main_pc.min_vaddr_start < interp_pc.max_vaddr_end &&
            interp_pc.min_vaddr_start < main_pc.max_vaddr_end)
        {
            KLOG_WARN("elf-loader", "PT_INTERP virtual range overlaps main ELF image");
            return false;
        }
    }
    out->segment_pages = main_pc.pages + interp_pc.pages;
    out->mapping_steps = main_pc.steps + interp_pc.steps;
    out->main_max_vaddr_end = main_pc.max_vaddr_end;
    return true;
}

// Format and W^X for one image; the guard is not asked here.
ElfAdmitStatus AdmitImageFormat(const u8* bytes, u64 len)
{
    if (bytes == nullptr || len == 0 || ElfValidate(bytes, len) != ElfStatus::Ok)
        return ElfAdmitStatus::InvalidImage;
    bool writable_executable = false;
    ElfForEachPtLoad(
        bytes, len,
        [](const ElfSegment& seg, void* cookie)
        {
            if ((seg.flags & kElfPfW) != 0 && (seg.flags & kElfPfX) != 0)
                *static_cast<bool*>(cookie) = true;
        },
        &writable_executable);
    return writable_executable ? ElfAdmitStatus::WritableExecutable : ElfAdmitStatus::Ok;
}

} // namespace

ElfAdmitStatus ElfAdmit(const u8* file, u64 file_len, const ElfLoadOptions& opts)
{
    const bool has_interp = opts.interp_bytes != nullptr;
    ElfAdmitStatus status = AdmitImageFormat(file, file_len);
    if (status == ElfAdmitStatus::Ok && has_interp)
        status = AdmitImageFormat(opts.interp_bytes, opts.interp_len);
    if (status != ElfAdmitStatus::Ok)
        return status;
    ElfLayoutPlan plan{};
    if (!PlanElfLayout(file, file_len, opts, &plan))
        return ElfAdmitStatus::LayoutRefused;
    const u64 budget =
        opts.frame_budget < duetos::mm::kFrameBudgetTrusted ? opts.frame_budget : duetos::mm::kFrameBudgetTrusted;
    if (opts.stack_pages > budget || plan.segment_pages > budget - opts.stack_pages ||
        plan.mapping_steps > kMaxMappingSteps)
    {
        KLOG_WARN_AV(LogArea::Loader, "elf-loader", "image needs more pages than its address space may own",
                     plan.segment_pages);
        return ElfAdmitStatus::TooLarge;
    }

    // Only now the guard, which may put a prompt on the screen: never for an
    // image the loader would refuse anyway. Under the program's own name, so
    // the prompt, the event and the name deny list mean something.
    const duetos::security::ImageDescriptor image{
        duetos::security::ImageKind::NativeElf, opts.image_name != nullptr ? opts.image_name : "(elf)", file, file_len};
    if (!duetos::security::Gate(image))
        return ElfAdmitStatus::GuardRefused;
    if (has_interp)
    {
        const duetos::security::ImageDescriptor interp{duetos::security::ImageKind::NativeElf,
                                                       opts.interp_name != nullptr ? opts.interp_name : "(elf-interp)",
                                                       opts.interp_bytes, opts.interp_len};
        if (!duetos::security::Gate(interp))
            return ElfAdmitStatus::GuardRefused;
    }
    return ElfAdmitStatus::Ok;
}

ElfLoadResult ElfLoadEx(const u8* file, u64 file_len, duetos::mm::AddressSpace* as, const ElfLoadOptions& opts)
{
    KLOG_TRACE_SCOPE("elf-loader", "ElfLoadEx");
    ElfLoadResult r{};
    if (as == nullptr)
    {
        KLOG_WARN("elf-loader", "ElfLoadEx called with null AddressSpace");
        return r;
    }
    // Every image passes ElfAdmit (format, W^X, layout, the security guard)
    // before a single page is mapped: here, or in a caller that had to know the answer
    // before it tore anything down and says so with opts.admitted.
    if (!opts.admitted)
    {
        const ElfAdmitStatus admitted = ElfAdmit(file, file_len, opts);
        if (admitted != ElfAdmitStatus::Ok)
        {
            KLOG_WARN_V("elf-loader", "ELF load refused at admission, ElfAdmitStatus", static_cast<u64>(admitted));
            return r;
        }
    }
    // Validated again even when admitted: everything below indexes the
    // headers, and that must not rest on a caller's flag.
    const ElfStatus vs = ElfValidate(file, file_len);
    if (vs != ElfStatus::Ok)
    {
        KLOG_WARN_S("elf-loader", "ElfValidate rejected file", "status", ElfStatusName(vs));
        return r;
    }
    if (opts.interp_bytes != nullptr)
    {
        const ElfStatus ivs = ElfValidate(opts.interp_bytes, opts.interp_len);
        if (ivs != ElfStatus::Ok)
        {
            KLOG_WARN_S("elf-loader", "ElfValidate rejected PT_INTERP image", "status", ElfStatusName(ivs));
            return r;
        }
    }

    // Where everything goes: worked out again too, from the same inputs.
    ElfLayoutPlan plan{};
    if (!PlanElfLayout(file, file_len, opts, &plan))
        return r;
    const u64 main_load_bias = plan.main_load_bias;
    const u64 interp_load_bias = plan.interp_load_bias;
    const u64 stack_va = plan.stack_va;
    const u64 stack_guard_va = plan.stack_guard_va; // intentionally unmapped guard page

    using namespace duetos::mm;
    LoaderUnwindGuard guard;
    guard.as = as;
    // Size the unwind tracker to THIS image (+ optional interpreter + stack)
    // before mapping anything. Heap-backed, so multi-MiB binaries never hit
    // a fixed tracker ceiling.
    const u64 total_track = plan.segment_pages + opts.stack_pages + 8;
    if (!guard.Init(total_track))
    {
        KLOG_WARN_AV(LogArea::Loader, "elf-loader", "unwind-guard alloc failed (image too large or OOM)", total_track);
        KBP_PROBE_V(::duetos::debug::ProbeId::kElfLoaderOom, total_track);
        return r;
    }

    LoadCtx ctx{file, as, &guard, main_load_bias, stack_guard_va, kElfStackTopVa, true};
    ElfForEachPtLoad(
        file, file_len, [](const ElfSegment& seg, void* cookie) { LoadSegment(*static_cast<LoadCtx*>(cookie), seg); },
        &ctx);
    if (!ctx.ok)
    {
        KLOG_ERROR("elf-loader", "PT_LOAD segment mapping failed mid-load");
        return r;
    }

    if (opts.interp_bytes != nullptr)
    {
        LoadCtx ictx{opts.interp_bytes, as, &guard, interp_load_bias, stack_guard_va, kElfStackTopVa, true};
        ElfForEachPtLoad(
            opts.interp_bytes, opts.interp_len,
            [](const ElfSegment& seg, void* cookie) { LoadSegment(*static_cast<LoadCtx*>(cookie), seg); }, &ictx);
        if (!ictx.ok)
        {
            KLOG_ERROR("elf-loader", "PT_INTERP PT_LOAD mapping failed mid-load");
            return r;
        }
    }

    // Stack pages: [stack_va, kElfStackTopVa) writable + NX + User.
    // The page at stack_guard_va (= stack_va - kPageSize) stays unmapped
    // as a stack-overflow guard page.
    for (u64 i = 0; i < opts.stack_pages; ++i)
    {
        const u64 page_va = stack_va + i * kPageSize;
        auto stack_frame_r = AllocateUserFrame();
        if (!stack_frame_r)
        {
            KLOG_ERROR("elf-loader", "stack frame allocation failed (OOM)");
            KBP_PROBE(::duetos::debug::ProbeId::kElfLoaderOom);
            return r;
        }
        const PhysAddr stack_frame = stack_frame_r.value();
        if (!AddressSpaceMapUserPage(as, page_va, stack_frame,
                                     kPagePresent | kPageUser | kPageWritable | kPageNoExecute))
            // Same unchecked-map/unconditional-Track shape as the segment loop
            // above: MapUserPage can silently refuse (budget / OOM) without
            // taking ownership of `stack_frame`. Probe before tracking so a
            // refusal frees the frame instead of leaking it, and fails the load
            // rather than handing back a stackless image. The guard is still
            // armed here, so the destructor unwinds the segment + earlier stack pages.
            if ((AddressSpaceProbePteRaw(as, page_va) & kPagePresent) == 0)
            {
                FreeFrame(stack_frame);
                KLOG_WARN_AV(LogArea::Loader, "elf-loader", "stack-page MapUserPage refused (frame budget / OOM)",
                             page_va);
                KBP_PROBE_V(::duetos::debug::ProbeId::kElfLoaderOom, page_va);
                return r;
            }
        guard.Track(page_va);
    }

    u64 phoff = 0;
    u16 phnum = 0;
    u16 phentsize = 0;
    ElfProgramHeaderInfo(file, &phoff, &phnum, &phentsize);
    (void)phoff;

    r.ok = true;
    r.entry_va = plan.initial_entry_va;
    r.stack_va = stack_va;
    r.stack_top = kElfStackTopVa;
    r.load_bias = main_load_bias;
    r.phdr_va = ElfComputePhdrVa(file, file_len, main_load_bias);
    r.phentsize = phentsize;
    r.phnum = phnum;
    r.max_vaddr_end = plan.main_max_vaddr_end;
    r.interp_base = (opts.interp_bytes != nullptr) ? interp_load_bias : 0;
    r.main_entry_va = plan.main_entry_va;
    // Image now owned by the AddressSpace; suppress the unwind so
    // the destructor doesn't roll back what's now legitimately mapped.
    guard.Disarm();
    KBP_PROBE_V(::duetos::debug::ProbeId::kElfLoadOk, r.entry_va);
    return r;
}

ElfLoadResult ElfLoad(const u8* file, u64 file_len, duetos::mm::AddressSpace* as)
{
    ElfLoadOptions opts{};
    return ElfLoadEx(file, file_len, as, opts);
}

// ---------------------------------------------------------------
// LoaderUnwindGuard self-test
//
// Case 1 — OOM mid-segment: builds a minimal in-memory ELF64 image
// with one PT_LOAD segment covering a few pages, primes
// FrameAllocatorSetFailAfter to fail partway through the segment
// loop, and asserts that ElfLoad's LoaderUnwindGuard rolled back
// every prior page so the global free-frame count matches the
// pre-test baseline.
//
// Case 2 — oversize image + budget refusal: re-declares the same
// segment with a 5 MiB p_memsz (1280 pages, past the old fixed
// 1024-entry tracker) against a 64-frame address space. This pins
// two properties at once:
//   - tracking past 1024 pages no longer panics the box (the old
//     inline `vas[1024]` + always-on KASSERT halted here);
//   - when AddressSpaceMapUserPage silently refuses the 65th page
//     (frame budget exhausted), the loader frees the frame the AS
//     did NOT take ownership of and fails the load — so the
//     free-frame count still balances instead of leaking one frame
//     per refused page.
// ---------------------------------------------------------------

void ElfLoaderUnwindSelfTest()
{
    using arch::SerialWrite;
    using namespace duetos::mm;

    // Build a minimal valid ELF64 buffer on the heap (well, the
    // bss-resident static): one PT_LOAD covering 4 pages of memsz so
    // the OOM injection has multiple successful Track() calls to
    // unwind. ElfValidate is strict; getting through it requires:
    // - "\x7FELF" magic, ELFCLASS64, ELFDATA2LSB, EV_CURRENT
    // - e_machine = EM_X86_64
    // - e_phoff in bounds, e_phentsize >= 56, e_phnum > 0
    // - PT_LOAD p_offset + p_filesz in bounds; p_memsz >= p_filesz
    // - p_vaddr in canonical low half
    // - p_offset % p_align == p_vaddr % p_align (we use align=0x1000
    //   and place the segment at offset 0x1000 → page-aligned)
    constexpr u64 kFileLen = 0x2000; // 8 KiB: 1 page header + 4 pages payload
    static u8 file[kFileLen];
    for (u64 i = 0; i < kFileLen; ++i)
        file[i] = 0;

    // ELF identification.
    file[0] = 0x7F;
    file[1] = 'E';
    file[2] = 'L';
    file[3] = 'F';
    file[4] = 2; // ELFCLASS64
    file[5] = 1; // ELFDATA2LSB
    file[6] = 1; // EV_CURRENT

    auto write_u16 = [](u8* p, u16 v)
    {
        p[0] = static_cast<u8>(v);
        p[1] = static_cast<u8>(v >> 8);
    };
    auto write_u32 = [](u8* p, u32 v)
    {
        p[0] = static_cast<u8>(v);
        p[1] = static_cast<u8>(v >> 8);
        p[2] = static_cast<u8>(v >> 16);
        p[3] = static_cast<u8>(v >> 24);
    };
    auto write_u64 = [](u8* p, u64 v)
    {
        for (int i = 0; i < 8; ++i)
            p[i] = static_cast<u8>(v >> (i * 8));
    };

    write_u16(file + 16, 2);        // e_type = ET_EXEC
    write_u16(file + 18, 0x3E);     // e_machine = EM_X86_64
    write_u32(file + 20, 1);        // e_version
    write_u64(file + 24, 0x400000); // e_entry
    write_u64(file + 32, 64);       // e_phoff (right after Ehdr)
    write_u16(file + 54, 56);       // e_phentsize
    write_u16(file + 56, 1);        // e_phnum

    // Program header at offset 64.
    u8* ph = file + 64;
    write_u32(ph, 1);           // p_type = PT_LOAD
    write_u32(ph + 4, 0x4);     // p_flags = PF_R
    write_u64(ph + 8, 0x1000);  // p_offset (page-aligned)
    write_u64(ph + 16, 0x1000); // p_vaddr (also page-aligned → same residue)
    // p_paddr at +24 (zero ok)
    write_u64(ph + 32, 0x1000); // p_filesz: 4 KiB
    write_u64(ph + 40, 0x4000); // p_memsz: 16 KiB → 4 mapped pages
    write_u64(ph + 48, 0x1000); // p_align

    // Shared leak check for both cases. The unwind guard's invariant is
    // "no frames go missing". Two oracles, both hard failures:
    //
    // 1. Task-scoped accounting (primary). Every frame THIS task took
    //    from the allocator inside the window must be back by the end
    //    of it. Frames other tasks or IRQ handlers allocate are counted
    //    separately, so this holds on one CPU or many, whatever the rest
    //    of the kernel is doing. The old oracle was the global
    //    FreeFramesCount() diff alone, which is only sound when nothing
    //    else can allocate in the window -- untrue once the scheduler
    //    runs, even on one CPU: CI #503 (1 vCPU, TCG) lost exactly
    //    0x300 frames, one 1024x768x32bpp surface, to a compositor-side
    //    allocation while this task was switched out, and panicked.
    //    Disabling preemption across the window is not an option: the
    //    AS paths take sleeping mutexes, which assert critnest == 0.
    //
    // 2. Global FreeFramesCount() diff (secondary). It also sees frames
    //    that left the bitmap without passing the public API. A drop is
    //    only explained by frames someone ELSE allocated in the window,
    //    so a drop larger than the foreign allocation count is a leak
    //    even when (1) balanced. With no foreign allocation this is the
    //    old exact check. A gain is background frees (reaper, ...).
    //    Begin/End take both free-count samples in the same allocator
    //    critical section as the counters, and every allocation charges
    //    itself before it drops the allocator lock, so a foreign
    //    allocation that lowered the end sample is always counted, even
    //    if its task was preempted right after the allocation.
    auto check_no_leak = [](const FrameTaskAccounting& acct, const char* tag)
    {
        const u64 before = acct.free_frames_begin;
        const u64 after = acct.free_frames_end;
        const bool task_leak = acct.task_allocated > acct.task_freed;
        const u64 drop = (after < before) ? before - after : 0;
        const bool global_leak = drop > acct.foreign_allocated;
        if (!task_leak && !global_leak)
        {
            if (drop != 0)
            {
                KLOG_WARN_V("elf-loader",
                            "unwind self-test: free-frame count dropped by concurrent allocations "
                            "(not this test), frames",
                            drop);
                KBP_PROBE_V(::duetos::debug::ProbeId::kElfUnwindSmpNoise, drop);
            }
            return;
        }
        auto write_hex = [](u64 v)
        {
            for (int i = 60; i >= 0; i -= 4)
            {
                const u64 nibble = (v >> i) & 0xF;
                char c = static_cast<char>(nibble < 10 ? '0' + nibble : 'a' + nibble - 10);
                char buf[2] = {c, 0};
                SerialWrite(buf);
            }
        };
        SerialWrite("[elf-test] FAIL frame leak (");
        SerialWrite(tag);
        SerialWrite(task_leak ? ") oracle=task" : ") oracle=global");
        SerialWrite(" before=");
        write_hex(before);
        SerialWrite(" after=");
        write_hex(after);
        SerialWrite(" task_alloc=");
        write_hex(acct.task_allocated);
        SerialWrite(" task_free=");
        write_hex(acct.task_freed);
        SerialWrite(" foreign_alloc=");
        write_hex(acct.foreign_allocated);
        SerialWrite("\n");
        core::Panic("elf-loader", "ElfLoaderUnwindSelfTest: frame leak detected");
    };

    // Open the task-scoped accounting window. Only one exists at a time;
    // failing to get it means the harness itself is broken, and running
    // on without it would quietly drop the primary oracle.
    auto begin_accounting = []()
    {
        if (!FrameAllocatorTaskAccountingBegin())
        {
            SerialWrite("[elf-test] FAIL frame accounting window unavailable\n");
            core::Panic("elf-loader", "ElfLoaderUnwindSelfTest: frame accounting window unavailable");
        }
    };

    // Open the window (and sample the free-frame count) BEFORE
    // AddressSpaceCreate so the post-release balance includes the PML4
    // frame returned by Release. Otherwise the end sample would be +1
    // vs the begin sample because Release returns a frame Create
    // allocated outside the test's window.
    //
    // Begin and End drain the per-CPU warm pools before sampling.
    // `FreeFramesCount` reports bitmap-free frames only; pool-resident
    // frames count as USED. Without draining, the pre/post diff is
    // dominated by frames that drift in and out of the pool (AS create
    // may pop from pool; AS release pushes back into pool), making the
    // balance non-deterministic.
    begin_accounting();

    auto as_r = AddressSpaceCreate(/*frame_budget=*/64);
    if (!as_r)
    {
        // A self-test must not panic the box on a legitimate OOM. The full
        // boot battery can drive the kheap to its ceiling, so a 128 KiB
        // AddressSpaceCreate here may genuinely fail under pressure — that
        // is NOT the unwind-leak regression this test exists to catch.
        // Skip cleanly (greppable sentinel) and let boot continue.
        (void)FrameAllocatorTaskAccountingEnd();
        SerialWrite("[elf-test] SKIP ElfLoaderUnwindSelfTest: AddressSpaceCreate OOM (kheap pressure)\n");
        return;
    }
    AddressSpace* as = as_r.value();

    // Inject OOM mid-load so the unwind guard has work to do.
    //
    // The `FailAfter(N)` injection decrements on every successful
    // AllocateFrame and trips on the Nth call. The test's LoadSegment
    // loop maps four 4 KiB pages, but each call to
    // `AddressSpaceMapUserPage` may consume additional frames for
    // intermediate page tables (PDPT / PD / PT) when the walker
    // creates a new branch. On a freshly-created AS, the FIRST
    // mapping at va=0x1000 allocates three page-table frames before
    // installing the leaf PTE, then each subsequent mapping at
    // va=0x2000, 0x3000, ... uses only the user-page allocation
    // because the page-table branch is already in place.
    //
    // Total successful allocations to map 2 of 4 pages = 3 (tables)
    // + 1 (page 0) + 1 (page 1) = 5. Setting FailAfter to 6 means
    // the 6th call — page 2's user-page allocation — returns
    // kNullFrame. The guard tracks the two successfully-mapped user
    // pages and unwinds them; the page tables remain in the AS and
    // are freed by AddressSpaceRelease via FreeUserHalfTables.
    FrameAllocatorSetFailAfter(6);

    ElfLoadResult r = ElfLoad(file, kFileLen, as);

    // Make sure injection actually fired and is now disabled.
    if (FrameAllocatorGetFailAfter() != 0)
    {
        SerialWrite("[elf-test] FAIL injection counter not consumed\n");
        core::Panic("elf-loader", "ElfLoaderUnwindSelfTest: FrameAllocatorSetFailAfter didn't fire");
    }
    if (r.ok)
    {
        SerialWrite("[elf-test] FAIL ElfLoad returned ok despite OOM injection\n");
        core::Panic("elf-loader", "ElfLoaderUnwindSelfTest: ElfLoad ignored OOM");
    }

    // The guard should have unwound the two pages it tracked. Assert
    // that directly, against THIS address space, before tearing it
    // down: a per-AS page count no other task can perturb. It covers
    // mapped user pages only; the frame accounting below covers the
    // rest (page tables, refused frames).
    {
        AddressSpaceUserRegionSummary summary{};
        if (AddressSpaceTrySnapshotUserRegionSummary(as, &summary) && summary.page_count != 0)
        {
            SerialWrite("[elf-test] FAIL unwind left user pages mapped: ");
            arch::SerialWriteHex(static_cast<u64>(summary.page_count));
            SerialWrite("\n");
            core::Panic("elf-loader", "ElfLoaderUnwindSelfTest: unwind left user pages mapped");
        }
    }

    // The address space itself still owns its PML4/PDPT/PD frames; tear
    // it down before closing the window. End drains the pools again, so
    // frames Release pushed into a warm pool show up in its sample.
    AddressSpaceRelease(as);
    check_no_leak(FrameAllocatorTaskAccountingEnd(), "oom-midsegment");

    // -----------------------------------------------------------
    // Case 2 — image larger than the old fixed 1024-VA tracker,
    // loaded into an AS whose frame budget refuses partway through.
    //
    // p_memsz = 5 MiB → 1280 pages. Under the old inline `vas[1024]`
    // the 1025th Track() hit an always-on KASSERT and panicked the
    // kernel; now the tracker is sized from the image's own page
    // count. p_filesz stays 4 KiB (the rest is .bss), so the test
    // image on the stack/bss stays 8 KiB.
    //
    // The AS budget is 64 frames, so AddressSpaceMapUserPage starts
    // silently refusing at the 65th page. ElfLoad must free the frame
    // that refusal did NOT take ownership of, fail the load, and
    // unwind — leaving the free-frame count balanced.
    // -----------------------------------------------------------
    write_u64(ph + 40, 0x500000); // p_memsz: 5 MiB → 1280 mapped pages

    begin_accounting();

    auto as_big_r = AddressSpaceCreate(/*frame_budget=*/64);
    if (!as_big_r)
    {
        // Same contract as case 1's skip: a legitimate kheap-pressure
        // OOM is not the regression this test exists to catch. Emit the
        // greppable SKIP sentinel and do NOT claim a PASS for a case
        // that never ran.
        (void)FrameAllocatorTaskAccountingEnd();
        SerialWrite("[elf-test] SKIP oversize case: AddressSpaceCreate OOM (kheap pressure)\n");
        return;
    }
    AddressSpace* as_big = as_big_r.value();

    // No OOM injection here — the refusal comes from the AS frame
    // budget, which is the guest-reachable path (a >4 MiB ELF via
    // SYS_EXECVE or SpawnElfFile). Reaching this line at all proves
    // the >1024-page tracking no longer panics.
    const ElfLoadResult big = ElfLoad(file, kFileLen, as_big);
    if (big.ok)
    {
        SerialWrite("[elf-test] FAIL oversize ElfLoad returned ok despite budget refusal\n");
        core::Panic("elf-loader", "ElfLoaderUnwindSelfTest: budget-refused load reported success");
    }

    AddressSpaceRelease(as_big);
    check_no_leak(FrameAllocatorTaskAccountingEnd(), "oversize-budget-refusal");

    SerialWrite("[elf-test] unwind-guard PASS\n");
}

} // namespace duetos::core
