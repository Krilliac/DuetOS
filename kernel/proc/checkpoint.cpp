#include "proc/checkpoint.h"

#include "util/crc32.h"

namespace duetos::proc::checkpoint
{

namespace
{

void PutLe32(u8* dst, u32 val)
{
    dst[0] = static_cast<u8>(val & 0xFFu);
    dst[1] = static_cast<u8>((val >> 8u) & 0xFFu);
    dst[2] = static_cast<u8>((val >> 16u) & 0xFFu);
    dst[3] = static_cast<u8>((val >> 24u) & 0xFFu);
}

void PutLe64(u8* dst, u64 val)
{
    PutLe32(dst, static_cast<u32>(val & 0xFFFFFFFFULL));
    PutLe32(dst + 4u, static_cast<u32>((val >> 32u) & 0xFFFFFFFFULL));
}

u32 GetLe32(const u8* src)
{
    return static_cast<u32>(src[0]) | (static_cast<u32>(src[1]) << 8u) | (static_cast<u32>(src[2]) << 16u) |
           (static_cast<u32>(src[3]) << 24u);
}

u64 GetLe64(const u8* src)
{
    const u64 lo = static_cast<u64>(GetLe32(src));
    const u64 hi = static_cast<u64>(GetLe32(src + 4u));
    return lo | (hi << 32u);
}

bool RangesOverlap(u64 a_base, u64 a_size, u64 b_base, u64 b_size)
{
    // Callers guarantee a_base + a_size and b_base + b_size do not overflow.
    const u64 a_end = a_base + a_size;
    const u64 b_end = b_base + b_size;
    return (a_base < b_end) && (b_base < a_end);
}

bool RangeContains(u64 outer_base, u64 outer_size, u64 inner_base, u64 inner_size)
{
    const u64 outer_end = outer_base + outer_size;
    const u64 inner_end = inner_base + inner_size;
    return (inner_base >= outer_base) && (inner_end <= outer_end);
}

bool IsValidFdKind(u32 kind)
{
    return kind >= static_cast<u32>(FdKind::RegularFile) && kind <= static_cast<u32>(FdKind::Directory);
}

bool PathIsNulTerminated(const char* path, usize cap)
{
    for (usize i = 0u; i < cap; ++i)
    {
        if (path[i] == '\0')
        {
            return true;
        }
    }
    return false;
}

bool PathEquals(const char* a, const char* b, usize cap)
{
    for (usize i = 0u; i < cap; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
        if (a[i] == '\0')
        {
            return true;
        }
    }
    return true;
}

void ZeroBytes(u8* dst, usize len)
{
    for (usize i = 0u; i < len; ++i)
    {
        dst[i] = 0u;
    }
}

void CopyBytes(u8* dst, const u8* src, usize len)
{
    for (usize i = 0u; i < len; ++i)
    {
        dst[i] = src[i];
    }
}

bool BytesEqual(const u8* a, const u8* b, usize len)
{
    for (usize i = 0u; i < len; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

CheckpointStatus ValidateHeaderFields(const CheckpointHeader& hdr)
{
    if (hdr.magic != kCheckpointMagic)
    {
        return CheckpointStatus::InvalidMagic;
    }
    if (hdr.version != kCheckpointVersion)
    {
        return CheckpointStatus::UnsupportedVersion;
    }
    if ((hdr.flags & ~kCheckpointFlagValidMask) != 0u || hdr.reserved != 0u || hdr.reserved2 != 0u)
    {
        return CheckpointStatus::InvalidFlags;
    }
    if (hdr.vma_count > kMaxVmas || hdr.fd_count > kMaxFds || hdr.mem_region_count > kMaxMemChunks)
    {
        return CheckpointStatus::CountOutOfBounds;
    }
    return CheckpointStatus::Ok;
}

CheckpointStatus ValidateRegs(const CheckpointRegs& regs)
{
    if (!IsCanonicalUserAddress(regs.rip) || !IsCanonicalUserAddress(regs.rsp))
    {
        return CheckpointStatus::NonCanonicalAddress;
    }
    if (regs.fsbase != 0u && !IsCanonicalUserAddress(regs.fsbase))
    {
        return CheckpointStatus::NonCanonicalAddress;
    }
    if (regs.gsbase != 0u && !IsCanonicalUserAddress(regs.gsbase))
    {
        return CheckpointStatus::NonCanonicalAddress;
    }
    return CheckpointStatus::Ok;
}

CheckpointStatus ValidateSingleVma(const CheckpointVma& vma)
{
    if (vma.size == 0u)
    {
        return CheckpointStatus::InvalidVma;
    }
    if ((vma.base & (kPageSize - 1ULL)) != 0u || (vma.size & (kPageSize - 1ULL)) != 0u)
    {
        return CheckpointStatus::InvalidVma;
    }
    if (!IsCanonicalUserRange(vma.base, vma.size))
    {
        return CheckpointStatus::NonCanonicalAddress;
    }
    if ((vma.prot & ~kVmaProtValidMask) != 0u || (vma.flags & ~kVmaFlagValidMask) != 0u)
    {
        return CheckpointStatus::InvalidVma;
    }
    if ((vma.prot & (kVmaProtWrite | kVmaProtExec)) == (kVmaProtWrite | kVmaProtExec))
    {
        return CheckpointStatus::WxViolation;
    }
    return CheckpointStatus::Ok;
}

CheckpointStatus ValidateSingleFd(const CheckpointFd& desc)
{
    if (desc.fd < 0 || !IsValidFdKind(desc.kind) || desc.reserved != 0u)
    {
        return CheckpointStatus::InvalidFd;
    }
    if (!PathIsNulTerminated(desc.path, kCheckpointFdPathCap))
    {
        return CheckpointStatus::InvalidFd;
    }
    return CheckpointStatus::Ok;
}

CheckpointStatus ValidateSingleChunkHeader(const CheckpointMemChunk& chunk)
{
    if (chunk.length == 0u || chunk.length > kMaxMemChunkBytes)
    {
        return CheckpointStatus::InvalidMemChunk;
    }
    if ((chunk.flags & ~kMemChunkFlagValidMask) != 0u || chunk.reserved != 0u)
    {
        return CheckpointStatus::InvalidMemChunk;
    }
    if (!IsCanonicalUserRange(chunk.vaddr, static_cast<u64>(chunk.length)))
    {
        return CheckpointStatus::NonCanonicalAddress;
    }
    return CheckpointStatus::Ok;
}

void EncodeRegs(const CheckpointRegs& r, u8* dst)
{
    PutLe64(dst + 0u, r.rip);
    PutLe64(dst + 8u, r.rsp);
    PutLe64(dst + 16u, r.rbp);
    PutLe64(dst + 24u, r.rflags);
    PutLe64(dst + 32u, r.fsbase);
    PutLe64(dst + 40u, r.gsbase);
    PutLe64(dst + 48u, r.rax);
    PutLe64(dst + 56u, r.rbx);
    PutLe64(dst + 64u, r.rcx);
    PutLe64(dst + 72u, r.rdx);
    PutLe64(dst + 80u, r.rsi);
    PutLe64(dst + 88u, r.rdi);
    PutLe64(dst + 96u, r.r8);
    PutLe64(dst + 104u, r.r9);
    PutLe64(dst + 112u, r.r10);
    PutLe64(dst + 120u, r.r11);
    PutLe64(dst + 128u, r.r12);
    PutLe64(dst + 136u, r.r13);
    PutLe64(dst + 144u, r.r14);
    PutLe64(dst + 152u, r.r15);
}

void DecodeRegs(const u8* src, CheckpointRegs* out)
{
    out->rip = GetLe64(src + 0u);
    out->rsp = GetLe64(src + 8u);
    out->rbp = GetLe64(src + 16u);
    out->rflags = GetLe64(src + 24u);
    out->fsbase = GetLe64(src + 32u);
    out->gsbase = GetLe64(src + 40u);
    out->rax = GetLe64(src + 48u);
    out->rbx = GetLe64(src + 56u);
    out->rcx = GetLe64(src + 64u);
    out->rdx = GetLe64(src + 72u);
    out->rsi = GetLe64(src + 80u);
    out->rdi = GetLe64(src + 88u);
    out->r8 = GetLe64(src + 96u);
    out->r9 = GetLe64(src + 104u);
    out->r10 = GetLe64(src + 112u);
    out->r11 = GetLe64(src + 120u);
    out->r12 = GetLe64(src + 128u);
    out->r13 = GetLe64(src + 136u);
    out->r14 = GetLe64(src + 144u);
    out->r15 = GetLe64(src + 152u);
}

void DecodeHeader(const u8* src, CheckpointHeader* out)
{
    out->magic = GetLe32(src + 0u);
    out->version = GetLe32(src + 4u);
    out->flags = GetLe32(src + 8u);
    out->pid = GetLe32(src + 12u);
    out->ppid = GetLe32(src + 16u);
    out->uid = GetLe32(src + 20u);
    out->gid = GetLe32(src + 24u);
    out->vma_count = GetLe32(src + 28u);
    out->fd_count = GetLe32(src + 32u);
    out->mem_region_count = GetLe32(src + 36u);
    out->reserved = GetLe32(src + 40u);
    out->payload_bytes = GetLe64(src + 44u);
    out->payload_crc32 = GetLe32(src + 52u);
    out->reserved2 = GetLe32(src + 56u);
    out->header_crc32 = GetLe32(src + 60u);
}

void DecodeVma(const u8* src, CheckpointVma* out)
{
    out->base = GetLe64(src + 0u);
    out->size = GetLe64(src + 8u);
    out->prot = GetLe32(src + 16u);
    out->flags = GetLe32(src + 20u);
}

void DecodeFd(const u8* src, CheckpointFd* out)
{
    out->fd = static_cast<i32>(GetLe32(src + 0u));
    out->kind = GetLe32(src + 4u);
    out->flags = GetLe32(src + 8u);
    out->reserved = GetLe32(src + 12u);
    out->offset = GetLe64(src + 16u);
    for (usize i = 0u; i < kCheckpointFdPathCap; ++i)
    {
        out->path[i] = static_cast<char>(src[24u + i]);
    }
}

void DecodeChunkHeader(const u8* src, CheckpointMemChunk* out)
{
    out->vaddr = GetLe64(src + 0u);
    out->length = GetLe32(src + 8u);
    out->flags = GetLe32(src + 12u);
    out->data_crc32 = GetLe32(src + 16u);
    out->reserved = GetLe32(src + 20u);
    out->data = nullptr;
}

bool RegsEqual(const CheckpointRegs& a, const CheckpointRegs& b)
{
    return a.rip == b.rip && a.rsp == b.rsp && a.rbp == b.rbp && a.rflags == b.rflags && a.fsbase == b.fsbase &&
           a.gsbase == b.gsbase && a.rax == b.rax && a.rbx == b.rbx && a.rcx == b.rcx && a.rdx == b.rdx &&
           a.rsi == b.rsi && a.rdi == b.rdi && a.r8 == b.r8 && a.r9 == b.r9 && a.r10 == b.r10 && a.r11 == b.r11 &&
           a.r12 == b.r12 && a.r13 == b.r13 && a.r14 == b.r14 && a.r15 == b.r15;
}

CheckpointStatus ValidateWireImage(const u8* buf, usize buf_len, CheckpointHeader* out_header,
                                   CheckpointSnapshot* out_snap)
{
    if (buf == nullptr)
    {
        return CheckpointStatus::InvalidArg;
    }
    if (buf_len < kCheckpointHeaderWireSize)
    {
        return CheckpointStatus::Truncated;
    }

    // 1. Verify header CRC32 BEFORE trusting any header field.
    const u32 stored_hdr_crc = GetLe32(buf + (kCheckpointHeaderWireSize - 4u));
    const u32 calc_hdr_crc = util::Crc32(buf, static_cast<u64>(kCheckpointHeaderWireSize - 4u));
    if (stored_hdr_crc != calc_hdr_crc)
    {
        return CheckpointStatus::HeaderCrcMismatch;
    }

    CheckpointHeader hdr{};
    DecodeHeader(buf, &hdr);

    // 2. Verify payload bounds without overflow, then verify payload CRC32
    //    BEFORE trusting any section payload bytes.
    const u64 avail_payload = static_cast<u64>(buf_len - kCheckpointHeaderWireSize);
    if (hdr.payload_bytes > avail_payload)
    {
        return CheckpointStatus::Truncated;
    }
    if (hdr.payload_bytes != avail_payload)
    {
        return CheckpointStatus::SizeMismatch;
    }

    const u32 calc_payload_crc = util::Crc32(buf + kCheckpointHeaderWireSize, static_cast<u64>(hdr.payload_bytes));
    if (calc_payload_crc != hdr.payload_crc32)
    {
        return CheckpointStatus::PayloadCrcMismatch;
    }

    // 3. Header fields & counts are now authenticated; check invariants.
    const CheckpointStatus hdr_st = ValidateHeaderFields(hdr);
    if (hdr_st != CheckpointStatus::Ok)
    {
        return hdr_st;
    }

    // Overflow-safe fixed-section size math.
    const u64 vma_bytes = static_cast<u64>(hdr.vma_count) * static_cast<u64>(kCheckpointVmaWireSize);
    const u64 fd_bytes = static_cast<u64>(hdr.fd_count) * static_cast<u64>(kCheckpointFdWireSize);
    const u64 fixed_payload = static_cast<u64>(kCheckpointRegsWireSize) + vma_bytes + fd_bytes;
    if (hdr.payload_bytes < fixed_payload)
    {
        return CheckpointStatus::Truncated;
    }

    // 4. Validate registers.
    const usize regs_off = kCheckpointHeaderWireSize;
    CheckpointRegs regs{};
    DecodeRegs(buf + regs_off, &regs);
    const CheckpointStatus regs_st = ValidateRegs(regs);
    if (regs_st != CheckpointStatus::Ok)
    {
        return regs_st;
    }

    // 5. Validate VMAs (bounds, alignment, W^X, pairwise non-overlap).
    const usize vmas_off = regs_off + kCheckpointRegsWireSize;
    for (u32 i = 0u; i < hdr.vma_count; ++i)
    {
        CheckpointVma vi{};
        DecodeVma(buf + vmas_off + static_cast<usize>(i) * kCheckpointVmaWireSize, &vi);
        const CheckpointStatus vst = ValidateSingleVma(vi);
        if (vst != CheckpointStatus::Ok)
        {
            return vst;
        }
        for (u32 j = 0u; j < i; ++j)
        {
            CheckpointVma vj{};
            DecodeVma(buf + vmas_off + static_cast<usize>(j) * kCheckpointVmaWireSize, &vj);
            if (RangesOverlap(vi.base, vi.size, vj.base, vj.size))
            {
                return CheckpointStatus::OverlappingVma;
            }
        }
        if (out_snap != nullptr)
        {
            out_snap->vmas[i] = vi;
        }
    }

    // 6. Validate FDs (valid kind, non-negative unique fd, NUL-terminated path).
    const usize fds_off = vmas_off + static_cast<usize>(vma_bytes);
    for (u32 i = 0u; i < hdr.fd_count; ++i)
    {
        CheckpointFd fi{};
        DecodeFd(buf + fds_off + static_cast<usize>(i) * kCheckpointFdWireSize, &fi);
        const CheckpointStatus fst = ValidateSingleFd(fi);
        if (fst != CheckpointStatus::Ok)
        {
            return fst;
        }
        for (u32 j = 0u; j < i; ++j)
        {
            const i32 prev_fd =
                static_cast<i32>(GetLe32(buf + fds_off + static_cast<usize>(j) * kCheckpointFdWireSize));
            if (fi.fd == prev_fd)
            {
                return CheckpointStatus::DuplicateFd;
            }
        }
        if (out_snap != nullptr)
        {
            out_snap->fds[i] = fi;
        }
    }

    // 7. Validate memory chunks (overflow-safe cursor, VMA containment,
    //    chunk non-overlap, per-chunk CRC32).
    usize cursor = fds_off + static_cast<usize>(fd_bytes);
    u64 seen_bases[kMaxMemChunks] = {};
    u32 seen_lens[kMaxMemChunks] = {};

    for (u32 i = 0u; i < hdr.mem_region_count; ++i)
    {
        if (buf_len - cursor < kCheckpointMemChunkWireSize)
        {
            return CheckpointStatus::Truncated;
        }
        CheckpointMemChunk mc{};
        DecodeChunkHeader(buf + cursor, &mc);
        cursor += kCheckpointMemChunkWireSize;

        const CheckpointStatus mst = ValidateSingleChunkHeader(mc);
        if (mst != CheckpointStatus::Ok)
        {
            return mst;
        }

        const bool is_zero = (mc.flags & kMemChunkFlagZeroFill) != 0u;
        if (is_zero)
        {
            if (mc.data_crc32 != 0u)
            {
                return CheckpointStatus::ChunkCrcMismatch;
            }
            mc.data = nullptr;
        }
        else
        {
            if (buf_len - cursor < static_cast<usize>(mc.length))
            {
                return CheckpointStatus::Truncated;
            }
            const u8* chunk_ptr = buf + cursor;
            const u32 calc_chunk_crc = util::Crc32(chunk_ptr, static_cast<u64>(mc.length));
            if (calc_chunk_crc != mc.data_crc32)
            {
                return CheckpointStatus::ChunkCrcMismatch;
            }
            mc.data = chunk_ptr;
            cursor += static_cast<usize>(mc.length);
        }

        // Verify chunk lies completely within at least one declared VMA.
        bool covered = false;
        for (u32 v = 0u; v < hdr.vma_count; ++v)
        {
            CheckpointVma vm{};
            DecodeVma(buf + vmas_off + static_cast<usize>(v) * kCheckpointVmaWireSize, &vm);
            if (RangeContains(vm.base, vm.size, mc.vaddr, static_cast<u64>(mc.length)))
            {
                covered = true;
                break;
            }
        }
        if (!covered)
        {
            return CheckpointStatus::ChunkOutsideVma;
        }

        // Verify chunk does not overlap any earlier chunk.
        for (u32 j = 0u; j < i; ++j)
        {
            if (RangesOverlap(mc.vaddr, static_cast<u64>(mc.length), seen_bases[j], static_cast<u64>(seen_lens[j])))
            {
                return CheckpointStatus::OverlappingMemChunk;
            }
        }
        seen_bases[i] = mc.vaddr;
        seen_lens[i] = mc.length;

        if (out_snap != nullptr)
        {
            out_snap->mem_chunks[i] = mc;
        }
    }

    if (cursor != buf_len)
    {
        return CheckpointStatus::SizeMismatch;
    }

    if (out_header != nullptr)
    {
        *out_header = hdr;
    }
    if (out_snap != nullptr)
    {
        out_snap->header = hdr;
        out_snap->regs = regs;
        for (u32 i = hdr.vma_count; i < kMaxVmas; ++i)
        {
            out_snap->vmas[i] = CheckpointVma{};
        }
        for (u32 i = hdr.fd_count; i < kMaxFds; ++i)
        {
            out_snap->fds[i] = CheckpointFd{};
        }
        for (u32 i = hdr.mem_region_count; i < kMaxMemChunks; ++i)
        {
            out_snap->mem_chunks[i] = CheckpointMemChunk{};
        }
    }

    return CheckpointStatus::Ok;
}

} // namespace

bool IsCanonicalUserAddress(u64 addr)
{
    return addr >= kUserVaMin && addr < kUserVaLimit;
}

bool IsCanonicalUserRange(u64 base, u64 size)
{
    if (size == 0u || base < kUserVaMin || base >= kUserVaLimit)
    {
        return false;
    }
    if (size > kUserVaLimit - base)
    {
        return false;
    }
    return true;
}

u64 CheckpointEncodedSize(const CheckpointSnapshot& snap)
{
    if (snap.header.vma_count > kMaxVmas || snap.header.fd_count > kMaxFds ||
        snap.header.mem_region_count > kMaxMemChunks)
    {
        return 0u;
    }

    u64 total = static_cast<u64>(kCheckpointHeaderWireSize) + static_cast<u64>(kCheckpointRegsWireSize);
    total += static_cast<u64>(snap.header.vma_count) * static_cast<u64>(kCheckpointVmaWireSize);
    total += static_cast<u64>(snap.header.fd_count) * static_cast<u64>(kCheckpointFdWireSize);

    for (u32 i = 0u; i < snap.header.mem_region_count; ++i)
    {
        const CheckpointMemChunk& mc = snap.mem_chunks[i];
        if (mc.length == 0u || mc.length > kMaxMemChunkBytes)
        {
            return 0u;
        }
        const u64 chunk_bytes = static_cast<u64>(kCheckpointMemChunkWireSize) +
                                (((mc.flags & kMemChunkFlagZeroFill) != 0u) ? 0ULL : static_cast<u64>(mc.length));
        if (chunk_bytes > (~0ULL) - total)
        {
            return 0u;
        }
        total += chunk_bytes;
    }
    return total;
}

CheckpointStatus CheckpointValidateSnapshot(const CheckpointSnapshot& snap)
{
    const CheckpointStatus hdr_st = ValidateHeaderFields(snap.header);
    if (hdr_st != CheckpointStatus::Ok)
    {
        return hdr_st;
    }
    const CheckpointStatus reg_st = ValidateRegs(snap.regs);
    if (reg_st != CheckpointStatus::Ok)
    {
        return reg_st;
    }

    for (u32 i = 0u; i < snap.header.vma_count; ++i)
    {
        const CheckpointStatus vst = ValidateSingleVma(snap.vmas[i]);
        if (vst != CheckpointStatus::Ok)
        {
            return vst;
        }
        for (u32 j = 0u; j < i; ++j)
        {
            if (RangesOverlap(snap.vmas[i].base, snap.vmas[i].size, snap.vmas[j].base, snap.vmas[j].size))
            {
                return CheckpointStatus::OverlappingVma;
            }
        }
    }

    for (u32 i = 0u; i < snap.header.fd_count; ++i)
    {
        const CheckpointStatus fst = ValidateSingleFd(snap.fds[i]);
        if (fst != CheckpointStatus::Ok)
        {
            return fst;
        }
        for (u32 j = 0u; j < i; ++j)
        {
            if (snap.fds[i].fd == snap.fds[j].fd)
            {
                return CheckpointStatus::DuplicateFd;
            }
        }
    }

    for (u32 i = 0u; i < snap.header.mem_region_count; ++i)
    {
        const CheckpointMemChunk& mc = snap.mem_chunks[i];
        const CheckpointStatus mst = ValidateSingleChunkHeader(mc);
        if (mst != CheckpointStatus::Ok)
        {
            return mst;
        }
        const bool is_zero = (mc.flags & kMemChunkFlagZeroFill) != 0u;
        if (!is_zero && mc.data == nullptr)
        {
            return CheckpointStatus::InvalidMemChunk;
        }
        bool covered = false;
        for (u32 v = 0u; v < snap.header.vma_count; ++v)
        {
            if (RangeContains(snap.vmas[v].base, snap.vmas[v].size, mc.vaddr, static_cast<u64>(mc.length)))
            {
                covered = true;
                break;
            }
        }
        if (!covered)
        {
            return CheckpointStatus::ChunkOutsideVma;
        }
        for (u32 j = 0u; j < i; ++j)
        {
            if (RangesOverlap(mc.vaddr, static_cast<u64>(mc.length), snap.mem_chunks[j].vaddr,
                              static_cast<u64>(snap.mem_chunks[j].length)))
            {
                return CheckpointStatus::OverlappingMemChunk;
            }
        }
    }

    return CheckpointStatus::Ok;
}

CheckpointStatus CheckpointEncode(const CheckpointSnapshot& snap, u8* out_buf, usize out_cap, usize* out_written)
{
    if (out_written != nullptr)
    {
        *out_written = 0u;
    }
    if (out_buf == nullptr)
    {
        return CheckpointStatus::InvalidArg;
    }

    const CheckpointStatus vst = CheckpointValidateSnapshot(snap);
    if (vst != CheckpointStatus::Ok)
    {
        return vst;
    }

    const u64 needed = CheckpointEncodedSize(snap);
    if (needed == 0u)
    {
        return CheckpointStatus::SizeOverflow;
    }
    if (static_cast<u64>(out_cap) < needed)
    {
        return CheckpointStatus::BufferTooSmall;
    }

    usize pos = kCheckpointHeaderWireSize;

    // 1. Registers.
    EncodeRegs(snap.regs, out_buf + pos);
    pos += kCheckpointRegsWireSize;

    // 2. VMAs.
    for (u32 i = 0u; i < snap.header.vma_count; ++i)
    {
        const CheckpointVma& v = snap.vmas[i];
        PutLe64(out_buf + pos + 0u, v.base);
        PutLe64(out_buf + pos + 8u, v.size);
        PutLe32(out_buf + pos + 16u, v.prot);
        PutLe32(out_buf + pos + 20u, v.flags);
        pos += kCheckpointVmaWireSize;
    }

    // 3. FDs (zero-pad trailing path bytes after NUL for determinism).
    for (u32 i = 0u; i < snap.header.fd_count; ++i)
    {
        const CheckpointFd& f = snap.fds[i];
        PutLe32(out_buf + pos + 0u, static_cast<u32>(f.fd));
        PutLe32(out_buf + pos + 4u, f.kind);
        PutLe32(out_buf + pos + 8u, f.flags);
        PutLe32(out_buf + pos + 12u, 0u);
        PutLe64(out_buf + pos + 16u, f.offset);
        ZeroBytes(out_buf + pos + 24u, kCheckpointFdPathCap);
        for (usize c = 0u; c + 1u < kCheckpointFdPathCap && f.path[c] != '\0'; ++c)
        {
            out_buf[pos + 24u + c] = static_cast<u8>(f.path[c]);
        }
        pos += kCheckpointFdWireSize;
    }

    // 4. Memory chunks.
    for (u32 i = 0u; i < snap.header.mem_region_count; ++i)
    {
        const CheckpointMemChunk& mc = snap.mem_chunks[i];
        const bool is_zero = (mc.flags & kMemChunkFlagZeroFill) != 0u;
        const u32 chunk_crc = is_zero ? 0u : util::Crc32(mc.data, static_cast<u64>(mc.length));
        PutLe64(out_buf + pos + 0u, mc.vaddr);
        PutLe32(out_buf + pos + 8u, mc.length);
        PutLe32(out_buf + pos + 12u, mc.flags);
        PutLe32(out_buf + pos + 16u, chunk_crc);
        PutLe32(out_buf + pos + 20u, 0u);
        pos += kCheckpointMemChunkWireSize;
        if (!is_zero)
        {
            CopyBytes(out_buf + pos, mc.data, static_cast<usize>(mc.length));
            pos += static_cast<usize>(mc.length);
        }
    }

    const u64 payload_bytes = static_cast<u64>(pos - kCheckpointHeaderWireSize);
    const u32 payload_crc = util::Crc32(out_buf + kCheckpointHeaderWireSize, payload_bytes);

    // 5. Header + header CRC32.
    PutLe32(out_buf + 0u, kCheckpointMagic);
    PutLe32(out_buf + 4u, kCheckpointVersion);
    PutLe32(out_buf + 8u, snap.header.flags);
    PutLe32(out_buf + 12u, snap.header.pid);
    PutLe32(out_buf + 16u, snap.header.ppid);
    PutLe32(out_buf + 20u, snap.header.uid);
    PutLe32(out_buf + 24u, snap.header.gid);
    PutLe32(out_buf + 28u, snap.header.vma_count);
    PutLe32(out_buf + 32u, snap.header.fd_count);
    PutLe32(out_buf + 36u, snap.header.mem_region_count);
    PutLe32(out_buf + 40u, 0u);
    PutLe64(out_buf + 44u, payload_bytes);
    PutLe32(out_buf + 52u, payload_crc);
    PutLe32(out_buf + 56u, 0u);
    const u32 header_crc = util::Crc32(out_buf, static_cast<u64>(kCheckpointHeaderWireSize - 4u));
    PutLe32(out_buf + 60u, header_crc);

    if (out_written != nullptr)
    {
        *out_written = pos;
    }
    return CheckpointStatus::Ok;
}

CheckpointStatus CheckpointValidate(const u8* buf, usize buf_len, CheckpointHeader* out_header)
{
    return ValidateWireImage(buf, buf_len, out_header, nullptr);
}

CheckpointStatus CheckpointDecode(const u8* buf, usize buf_len, CheckpointSnapshot* out_snap)
{
    if (out_snap == nullptr)
    {
        return CheckpointStatus::InvalidArg;
    }
    return ValidateWireImage(buf, buf_len, nullptr, out_snap);
}

CheckpointStatus CheckpointVerifyRestoreConsistency(const CheckpointSnapshot& expected,
                                                    const CheckpointSnapshot& restored, CheckpointDiff* out_diff)
{
    auto report = [&](CheckpointStatus st, u32 idx) -> CheckpointStatus
    {
        if (out_diff != nullptr)
        {
            out_diff->status = st;
            out_diff->index = idx;
        }
        return st;
    };

    if (expected.header.pid != restored.header.pid || expected.header.ppid != restored.header.ppid ||
        expected.header.uid != restored.header.uid || expected.header.gid != restored.header.gid ||
        expected.header.flags != restored.header.flags || expected.header.vma_count != restored.header.vma_count ||
        expected.header.fd_count != restored.header.fd_count ||
        expected.header.mem_region_count != restored.header.mem_region_count)
    {
        return report(CheckpointStatus::MetaMismatch, 0u);
    }

    if (!RegsEqual(expected.regs, restored.regs))
    {
        return report(CheckpointStatus::RegsMismatch, 0u);
    }

    for (u32 i = 0u; i < expected.header.vma_count; ++i)
    {
        const CheckpointVma& a = expected.vmas[i];
        const CheckpointVma& b = restored.vmas[i];
        if (a.base != b.base || a.size != b.size || a.prot != b.prot || a.flags != b.flags)
        {
            return report(CheckpointStatus::VmaMismatch, i);
        }
    }

    for (u32 i = 0u; i < expected.header.fd_count; ++i)
    {
        const CheckpointFd& a = expected.fds[i];
        const CheckpointFd& b = restored.fds[i];
        if (a.fd != b.fd || a.kind != b.kind || a.flags != b.flags || a.offset != b.offset ||
            !PathEquals(a.path, b.path, kCheckpointFdPathCap))
        {
            return report(CheckpointStatus::FdMismatch, i);
        }
    }

    for (u32 i = 0u; i < expected.header.mem_region_count; ++i)
    {
        const CheckpointMemChunk& a = expected.mem_chunks[i];
        const CheckpointMemChunk& b = restored.mem_chunks[i];
        if (a.vaddr != b.vaddr || a.length != b.length || a.flags != b.flags)
        {
            return report(CheckpointStatus::MemMismatch, i);
        }
        const bool is_zero = (a.flags & kMemChunkFlagZeroFill) != 0u;
        if (is_zero)
        {
            if (b.data_crc32 != 0u)
            {
                return report(CheckpointStatus::MemMismatch, i);
            }
        }
        else
        {
            if (a.data == nullptr || b.data == nullptr)
            {
                return report(CheckpointStatus::MemMismatch, i);
            }
            if (!BytesEqual(a.data, b.data, static_cast<usize>(a.length)))
            {
                return report(CheckpointStatus::MemMismatch, i);
            }
        }
    }

    return report(CheckpointStatus::Ok, 0u);
}

const char* CheckpointStatusName(CheckpointStatus status)
{
    switch (status)
    {
    case CheckpointStatus::Ok:
        return "Ok";
    case CheckpointStatus::InvalidArg:
        return "InvalidArg";
    case CheckpointStatus::BufferTooSmall:
        return "BufferTooSmall";
    case CheckpointStatus::Truncated:
        return "Truncated";
    case CheckpointStatus::HeaderCrcMismatch:
        return "HeaderCrcMismatch";
    case CheckpointStatus::PayloadCrcMismatch:
        return "PayloadCrcMismatch";
    case CheckpointStatus::InvalidMagic:
        return "InvalidMagic";
    case CheckpointStatus::UnsupportedVersion:
        return "UnsupportedVersion";
    case CheckpointStatus::InvalidFlags:
        return "InvalidFlags";
    case CheckpointStatus::CountOutOfBounds:
        return "CountOutOfBounds";
    case CheckpointStatus::SizeOverflow:
        return "SizeOverflow";
    case CheckpointStatus::SizeMismatch:
        return "SizeMismatch";
    case CheckpointStatus::NonCanonicalAddress:
        return "NonCanonicalAddress";
    case CheckpointStatus::WxViolation:
        return "WxViolation";
    case CheckpointStatus::InvalidVma:
        return "InvalidVma";
    case CheckpointStatus::OverlappingVma:
        return "OverlappingVma";
    case CheckpointStatus::InvalidFd:
        return "InvalidFd";
    case CheckpointStatus::DuplicateFd:
        return "DuplicateFd";
    case CheckpointStatus::InvalidMemChunk:
        return "InvalidMemChunk";
    case CheckpointStatus::OverlappingMemChunk:
        return "OverlappingMemChunk";
    case CheckpointStatus::ChunkOutsideVma:
        return "ChunkOutsideVma";
    case CheckpointStatus::ChunkCrcMismatch:
        return "ChunkCrcMismatch";
    case CheckpointStatus::MetaMismatch:
        return "MetaMismatch";
    case CheckpointStatus::RegsMismatch:
        return "RegsMismatch";
    case CheckpointStatus::VmaMismatch:
        return "VmaMismatch";
    case CheckpointStatus::FdMismatch:
        return "FdMismatch";
    case CheckpointStatus::MemMismatch:
        return "MemMismatch";
    }
    return "Unknown";
}

} // namespace duetos::proc::checkpoint
