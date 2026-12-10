#pragma once

#include "arch/aarch64/gicv3.h"
#include "util/types.h"

/*
 * DuetOS — AArch64 Synchronous Exception & IRQ Dispatcher (portable contract).
 *
 * Defines `Arm64TrapFrame` matching `kernel/arch/aarch64/exceptions.S`
 * byte-for-byte (288 bytes), `EsrEl1` syndrome bitfield & DFSC/IFSC decoders,
 * non-crashing synchronous exception routing (EL0 SVC #0, data/instruction
 * aborts, BRK), and GICv3-aware IRQ dispatch with safe spurious INTID
 * (1020..1023) handling — all in pure freestanding C++23 with zero inline asm.
 */

namespace duetos::arch::aarch64
{

// Exact match for SAVE_TRAP_FRAME / RESTORE_TRAP_FRAME in exceptions.S.
struct Arm64TrapFrame
{
    u64 x[31];
    u64 sp_el0;
    u64 elr_el1;
    u64 spsr_el1;
    u64 esr_el1;
    u64 far_el1;
};

static_assert(sizeof(Arm64TrapFrame) == 288u, "Arm64TrapFrame must be exactly 288 bytes to match exceptions.S");
static_assert(__builtin_offsetof(Arm64TrapFrame, x) == 0x00u, "Arm64TrapFrame::x offset mismatch");
static_assert(__builtin_offsetof(Arm64TrapFrame, sp_el0) == 0xF8u, "Arm64TrapFrame::sp_el0 offset mismatch");
static_assert(__builtin_offsetof(Arm64TrapFrame, elr_el1) == 0x100u, "Arm64TrapFrame::elr_el1 offset mismatch");
static_assert(__builtin_offsetof(Arm64TrapFrame, spsr_el1) == 0x108u, "Arm64TrapFrame::spsr_el1 offset mismatch");
static_assert(__builtin_offsetof(Arm64TrapFrame, esr_el1) == 0x110u, "Arm64TrapFrame::esr_el1 offset mismatch");
static_assert(__builtin_offsetof(Arm64TrapFrame, far_el1) == 0x118u, "Arm64TrapFrame::far_el1 offset mismatch");

// ESR_EL1.EC[31:26] Exception Class encodings (ARMv8-A ARM D13.2.37).
enum class ExceptionClass : u8
{
    kUnknown = 0x00u,
    kWfiWfe = 0x01u,
    kFpSimdAccess = 0x07u,
    kIllegalExecState = 0x0Eu,
    kSvc32 = 0x11u,
    kSvc64 = 0x15u,
    kHvc64 = 0x16u,
    kSmc64 = 0x17u,
    kMsrMrsTrap = 0x18u,
    kInstAbortLower = 0x20u,
    kInstAbortCurr = 0x21u,
    kPcAlignment = 0x22u,
    kDataAbortLower = 0x24u,
    kDataAbortCurr = 0x25u,
    kSpAlignment = 0x26u,
    kFpException64 = 0x2Cu,
    kSError = 0x2Fu,
    kBreakpointLower = 0x30u,
    kBreakpointCurr = 0x31u,
    kSoftStepLower = 0x32u,
    kSoftStepCurr = 0x33u,
    kWatchpointLower = 0x34u,
    kWatchpointCurr = 0x35u,
    kBrk = 0x3Cu,
};

// ESR_EL1 bitfield helper (EC[31:26], IL[25], ISS[24:0]).
struct EsrEl1
{
    u64 raw = 0u;

    constexpr u8 EcRaw() const { return static_cast<u8>((raw >> 26u) & 0x3FULL); }

    constexpr ExceptionClass Ec() const { return static_cast<ExceptionClass>(EcRaw()); }

    constexpr bool Il() const { return ((raw >> 25u) & 1ULL) != 0u; }

    constexpr u32 Iss() const { return static_cast<u32>(raw & 0x01FFFFFFULL); }

    constexpr u16 SvcImm16() const { return static_cast<u16>(raw & 0xFFFFULL); }

    // DFSC / IFSC fault status code bits [5:0].
    constexpr u8 Fsc() const { return static_cast<u8>(raw & 0x3FULL); }

    // Data Abort Write-not-Read bit [6].
    constexpr bool WnR() const { return ((raw >> 6u) & 1ULL) != 0u; }

    // Stage 2 fault on Stage 1 translation table walk bit [7].
    constexpr bool S1Ptw() const { return ((raw >> 7u) & 1ULL) != 0u; }

    // Cache maintenance instruction bit [8].
    constexpr bool Cm() const { return ((raw >> 8u) & 1ULL) != 0u; }

    // FAR not Valid bit [10].
    constexpr bool FnV() const { return ((raw >> 10u) & 1ULL) != 0u; }
};

constexpr u64 MakeEsrEl1(ExceptionClass ec, bool il, u32 iss)
{
    u64 val = (static_cast<u64>(static_cast<u8>(ec)) & 0x3FULL) << 26u;
    if (il)
    {
        val |= (1ULL << 25u);
    }
    val |= static_cast<u64>(iss & 0x01FFFFFFu);
    return val;
}

// DFSC / IFSC fault categories (ARMv8-A ARM Table D13-39).
enum class FaultStatusKind : u8
{
    kAddressSize = 0,
    kTranslation = 1,
    kAccessFlag = 2,
    kPermission = 3,
    kSyncExternal = 4,
    kAlignment = 5,
    kTlbConflict = 6,
    kUnknown = 7,
};

struct FaultStatusInfo
{
    FaultStatusKind kind = FaultStatusKind::kUnknown;
    u8 raw_fsc = 0u;
    u8 level = 0u;
    bool has_level = false;
    bool is_write = false;
    bool far_valid = false;
    bool is_instruction = false;
    bool is_from_el0 = false;
};

FaultStatusInfo DecodeFaultStatus(EsrEl1 esr, bool is_instruction, bool is_from_el0);
const char* ExceptionClassName(ExceptionClass ec);
const char* FaultStatusName(FaultStatusKind kind);

// Default -ENOSYS returned in x0 when EL0 issues an unhandled SVC.
inline constexpr i64 kArm64SyscallEnosys = -38;

enum class Arm64TrapAction : u8
{
    kResume = 0,
    kTerminateTask = 1,
    kKernelFault = 2,
    kUnhandled = 3,
};

struct Arm64SyncCallbacks
{
    void* ctx = nullptr;
    i64 (*on_syscall)(void* ctx, Arm64TrapFrame* frame, u64 syscall_nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4,
                      u64 a5) = nullptr;
    bool (*on_abort)(void* ctx, Arm64TrapFrame* frame, const FaultStatusInfo& fault, u64 far_el1) = nullptr;
    bool (*on_brk)(void* ctx, Arm64TrapFrame* frame, u16 imm16, bool from_el0) = nullptr;
};

struct Arm64SyncDispatchResult
{
    Arm64TrapAction action = Arm64TrapAction::kUnhandled;
    ExceptionClass ec = ExceptionClass::kUnknown;
    u32 iss = 0u;
    u16 imm16 = 0u;
    u64 far_el1 = 0u;
    i64 syscall_ret = 0;
    FaultStatusInfo fault{};
    bool from_el0 = false;
    bool handled = false;
};

Arm64SyncDispatchResult DispatchArm64SyncException(Arm64TrapFrame* frame, bool from_el0,
                                                   const Arm64SyncCallbacks& callbacks);

struct Arm64IrqOps
{
    void* ctx = nullptr;
    u32 (*read_iar1)(void* ctx) = nullptr;
    void (*write_eoir1)(void* ctx, u32 intid) = nullptr;
    bool (*on_irq)(void* ctx, u32 intid, Arm64TrapFrame* frame) = nullptr;
};

struct Arm64IrqDispatchResult
{
    u32 intid = kIntIdSpurious;
    IntIdClass intid_class = IntIdClass::kSpecial;
    bool spurious = false;
    bool eoi_written = false;
    bool handled = false;
    bool valid_for_gic = false;
};

Arm64IrqDispatchResult DispatchArm64Irq(Arm64TrapFrame* frame, const GicV3State* gic, const Arm64IrqOps& ops);

// Pure-software GICv3 CPU interface (ICC_IAR1_EL1 / ICC_EOIR1_EL1) for tests.
struct SyntheticGicCpuInterface
{
    static constexpr u32 kQueueCap = 16u;

    u32 pending_queue[kQueueCap]{};
    u32 queue_head = 0u;
    u32 queue_tail = 0u;
    u32 queue_count = 0u;

    u32 iar_reads = 0u;
    u32 eoi_writes = 0u;
    u32 last_eoi_intid = kIntIdSpurious;
    u32 dispatched_count = 0u;
    u32 last_dispatched_intid = kIntIdSpurious;
    bool default_handle_result = true;

    void* handler_ctx = nullptr;
    bool (*irq_handler)(void* ctx, u32 intid, Arm64TrapFrame* frame) = nullptr;

    void Reset();
    bool EnqueueIntId(u32 intid);
    u32 ReadIar1();
    void WriteEoir1(u32 intid);
    bool HandleIrq(u32 intid, Arm64TrapFrame* frame);
};

Arm64IrqOps MakeSyntheticIrqOps(SyntheticGicCpuInterface* cpu_if);

void Aarch64PlatformSelfTest();

} // namespace duetos::arch::aarch64
