#pragma once

#include "util/types.h"
#include "mm/uaccess_bounds.h"

/*
 * DuetOS — Process Checkpoint / Restore Binary Image Codec.
 *
 * Deterministic, endian-safe (little-endian wire) serialization and strict
 * validation for a user process snapshot:
 *   - Fixed 64-byte header (`CheckpointHeader`) with magic `"DKCP"`
 *     (`0x44434B50`), format version 1, process metadata (`pid`, `ppid`,
 *     `uid`, `gid`), bounded section counts, exact payload byte count,
 *     payload CRC32, and header CRC32 (`duetos::util::Crc32`).
 *   - x86_64 GP register snapshot (`CheckpointRegs`: RIP, RSP, RBP, RFLAGS,
 *     FSBASE, GSBASE, RAX..R15).
 *   - Bounded VMA descriptors (`CheckpointVma`, max 64) enforcing page
 *     alignment, canonical user virtual-address bounds, W^X sanity, and
 *     pairwise non-overlap.
 *   - Bounded FD descriptors (`CheckpointFd`, max 64) with validated kind,
 *     non-negative unique fd numbers, and NUL-terminated bounded paths.
 *   - Bounded memory payload chunks (`CheckpointMemChunk`, max 32) validated
 *     against declared VMAs, non-overlap, and per-chunk CRC32.
 *
 * Decode and validate verify header CRC32 and payload CRC32 before trusting
 * any decoded field, and perform all offset arithmetic with overflow guards.
 *
 * NOTE: `CheckpointSnapshot` exceeds the 2 KiB kernel stack-frame ceiling;
 * allocate it in BSS / heap / caller storage, never as a kernel stack local.
 *
 * Pure freestanding C++23 depending only on `util/types.h` (and `util/crc32.h`
 * in the implementation). Safe in both bare-metal kernel and host tests.
 */

namespace duetos::proc::checkpoint
{

inline constexpr u32 kCheckpointMagic = 0x44434B50u; // "DKCP"
inline constexpr u32 kCheckpointVersion = 1u;

inline constexpr u32 kMaxVmas = 64u;
inline constexpr u32 kMaxFds = 64u;
inline constexpr u32 kMaxMemChunks = 32u;
inline constexpr u32 kCheckpointFdPathCap = 64u;
inline constexpr u32 kMaxMemChunkBytes = 65536u;

inline constexpr u64 kPageSize = 4096ULL;
inline constexpr u64 kUserVaMin = 0x0000000000001000ULL;
// Wire-format bound only: restore never maps, and every live mapping is
// refused above mm::kUserVaTopExclusive by the AddressSpace chokepoint.
inline constexpr u64 kUserVaLimit = ::duetos::mm::kUserCanonicalTopExclusive;

// Fixed wire sizes (little-endian).
inline constexpr usize kCheckpointHeaderWireSize = 64u;
inline constexpr usize kCheckpointRegsWireSize = 160u;
inline constexpr usize kCheckpointVmaWireSize = 24u;
inline constexpr usize kCheckpointFdWireSize = 88u;
inline constexpr usize kCheckpointMemChunkWireSize = 24u;

// Checkpoint header flags.
inline constexpr u32 kCheckpointFlagNone = 0u;
inline constexpr u32 kCheckpointFlagFrozen = 1u << 0;
inline constexpr u32 kCheckpointFlagHasMemory = 1u << 1;
inline constexpr u32 kCheckpointFlagValidMask = kCheckpointFlagFrozen | kCheckpointFlagHasMemory;

// VMA protection bits (W^X enforced: Write + Exec simultaneously is rejected).
inline constexpr u32 kVmaProtRead = 1u << 0;
inline constexpr u32 kVmaProtWrite = 1u << 1;
inline constexpr u32 kVmaProtExec = 1u << 2;
inline constexpr u32 kVmaProtValidMask = kVmaProtRead | kVmaProtWrite | kVmaProtExec;

// VMA mapping flags.
inline constexpr u32 kVmaFlagPrivate = 1u << 0;
inline constexpr u32 kVmaFlagShared = 1u << 1;
inline constexpr u32 kVmaFlagAnonymous = 1u << 2;
inline constexpr u32 kVmaFlagStack = 1u << 3;
inline constexpr u32 kVmaFlagHeap = 1u << 4;
inline constexpr u32 kVmaFlagValidMask =
    kVmaFlagPrivate | kVmaFlagShared | kVmaFlagAnonymous | kVmaFlagStack | kVmaFlagHeap;

// Memory chunk flags.
inline constexpr u32 kMemChunkFlagRaw = 0u;
inline constexpr u32 kMemChunkFlagZeroFill = 1u << 0;
inline constexpr u32 kMemChunkFlagValidMask = kMemChunkFlagZeroFill;

enum class FdKind : u32
{
    Unknown = 0u,
    RegularFile = 1u,
    PipeRead = 2u,
    PipeWrite = 3u,
    Socket = 4u,
    Device = 5u,
    Console = 6u,
    Directory = 7u,
};

enum class CheckpointStatus : u32
{
    Ok = 0u,
    InvalidArg = 1u,
    BufferTooSmall = 2u,
    Truncated = 3u,
    HeaderCrcMismatch = 4u,
    PayloadCrcMismatch = 5u,
    InvalidMagic = 6u,
    UnsupportedVersion = 7u,
    InvalidFlags = 8u,
    CountOutOfBounds = 9u,
    SizeOverflow = 10u,
    SizeMismatch = 11u,
    NonCanonicalAddress = 12u,
    WxViolation = 13u,
    InvalidVma = 14u,
    OverlappingVma = 15u,
    InvalidFd = 16u,
    DuplicateFd = 17u,
    InvalidMemChunk = 18u,
    OverlappingMemChunk = 19u,
    ChunkOutsideVma = 20u,
    ChunkCrcMismatch = 21u,
    MetaMismatch = 22u,
    RegsMismatch = 23u,
    VmaMismatch = 24u,
    FdMismatch = 25u,
    MemMismatch = 26u,
};

struct CheckpointHeader
{
    u32 magic = kCheckpointMagic;
    u32 version = kCheckpointVersion;
    u32 flags = kCheckpointFlagNone;
    u32 pid = 0u;
    u32 ppid = 0u;
    u32 uid = 0u;
    u32 gid = 0u;
    u32 vma_count = 0u;
    u32 fd_count = 0u;
    u32 mem_region_count = 0u;
    u32 reserved = 0u;
    u64 payload_bytes = 0u;
    u32 payload_crc32 = 0u;
    u32 reserved2 = 0u;
    u32 header_crc32 = 0u;
};

struct CheckpointRegs
{
    u64 rip = 0u;
    u64 rsp = 0u;
    u64 rbp = 0u;
    u64 rflags = 0u;
    u64 fsbase = 0u;
    u64 gsbase = 0u;
    u64 rax = 0u;
    u64 rbx = 0u;
    u64 rcx = 0u;
    u64 rdx = 0u;
    u64 rsi = 0u;
    u64 rdi = 0u;
    u64 r8 = 0u;
    u64 r9 = 0u;
    u64 r10 = 0u;
    u64 r11 = 0u;
    u64 r12 = 0u;
    u64 r13 = 0u;
    u64 r14 = 0u;
    u64 r15 = 0u;
};

struct CheckpointVma
{
    u64 base = 0u;
    u64 size = 0u;
    u32 prot = 0u;
    u32 flags = 0u;
};

struct CheckpointFd
{
    i32 fd = -1;
    u32 kind = 0u;
    u32 flags = 0u;
    u32 reserved = 0u;
    u64 offset = 0u;
    char path[kCheckpointFdPathCap] = {};
};

struct CheckpointMemChunk
{
    u64 vaddr = 0u;
    u32 length = 0u;
    u32 flags = kMemChunkFlagRaw;
    u32 data_crc32 = 0u;
    u32 reserved = 0u;
    // Non-owning pointer: caller-owned payload bytes on encode, or a direct
    // view into the validated image buffer on decode (nullptr if ZeroFill).
    const u8* data = nullptr;
};

struct CheckpointSnapshot
{
    CheckpointHeader header{};
    CheckpointRegs regs{};
    CheckpointVma vmas[kMaxVmas]{};
    CheckpointFd fds[kMaxFds]{};
    CheckpointMemChunk mem_chunks[kMaxMemChunks]{};
};

struct CheckpointDiff
{
    CheckpointStatus status = CheckpointStatus::Ok;
    u32 index = 0u; // Offending VMA / FD / chunk index, or 0 for header/regs.
};

/// True iff `addr` is within the x86_64 canonical user-space half
/// `[kUserVaMin, kUserVaLimit)`.
bool IsCanonicalUserAddress(u64 addr);

/// True iff `[base, base + size)` is non-empty, overflow-free, and within
/// `[kUserVaMin, kUserVaLimit)`.
bool IsCanonicalUserRange(u64 base, u64 size);

/// Compute the exact encoded wire byte size of `snap`, or 0 if counts/sizes
/// exceed bounds or would overflow.
u64 CheckpointEncodedSize(const CheckpointSnapshot& snap);

/// Validate in-memory snapshot invariants (header fields, canonical user
/// register pointers, W^X & non-overlapping VMAs, unique valid FDs, and
/// memory chunk containment/non-overlap).
CheckpointStatus CheckpointValidateSnapshot(const CheckpointSnapshot& snap);

/// Serialize `snap` into a deterministic little-endian binary image with
/// header and payload CRC32s. On success writes the byte count to
/// `*out_written` (if non-null).
CheckpointStatus CheckpointEncode(const CheckpointSnapshot& snap, u8* out_buf, usize out_cap, usize* out_written);

/// Strictly validate an encoded checkpoint image buffer without decoding into
/// a full `CheckpointSnapshot`. Verifies header CRC32 and payload CRC32 before
/// trusting any field, checks overflow-safe offset math, and validates all
/// regs, VMA, FD, and memory chunk invariants.
CheckpointStatus CheckpointValidate(const u8* buf, usize buf_len, CheckpointHeader* out_header = nullptr);

/// Strictly validate and decode a checkpoint image into `*out_snap`.
/// Decoded raw `mem_chunks[i].data` pointers reference slices directly inside
/// `buf`, which must outlive use of `out_snap`.
CheckpointStatus CheckpointDecode(const u8* buf, usize buf_len, CheckpointSnapshot* out_snap);

/// Compare a restored process state against the original checkpoint snapshot
/// across process metadata, GP registers, VMAs, FDs, and memory chunks.
CheckpointStatus CheckpointVerifyRestoreConsistency(const CheckpointSnapshot& expected,
                                                    const CheckpointSnapshot& restored,
                                                    CheckpointDiff* out_diff = nullptr);

/// Human-readable name for a `CheckpointStatus` value.
const char* CheckpointStatusName(CheckpointStatus status);

} // namespace duetos::proc::checkpoint
