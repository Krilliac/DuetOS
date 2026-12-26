#include "subsystems/graphics/graphics_vk_spirv.h"

#include "mm/kheap.h"
#include "subsystems/graphics/graphics_vk_internal.h"
#include "util/soft_float.h"

#if defined(_MSC_VER)
#include <intrin.h>
#endif

// SampleImageRgba8 / QueryImageSize / SamplerAddressModeFor live
// in `duetos::subsystems::graphics::internal` and are declared in
// graphics_vk_internal.h, which is already included above. The
// callers below use fully-qualified names.

/*
 * DuetOS — SPIR-V interpreter, execution engine.
 *
 * Drives a parsed Program's instruction tape one basic block at
 * a time. Float math goes through `util::soft_float`. Int math
 * runs in native u32 / i32.
 *
 * SSA values are kept in a per-execution-frame array indexed by
 * SPIR-V id. For a 32-bit scalar each id stores 1 Value (4 bytes);
 * for vectors and structs we allocate a contiguous run starting at
 * a flat heap offset and store the offset in the id table.
 *
 * Control flow is straight basic-block jumps. Phi is handled by
 * recording the predecessor block id before each branch and
 * consulting it at the next OpPhi. OpFunctionCall is a real call:
 * each argument is bound to the matching OpFunctionParameter, the
 * callee's basic blocks run to completion on the shared ExecContext
 * (SPIR-V ids are module-unique, so the SSA table needs no per-frame
 * save/restore beyond the caller's control-flow cursor), and the
 * callee's OpReturnValue is copied into the call result. Vulkan
 * forbids shader recursion, so each function is live at most once on
 * the call stack — no explicit call-stack model is needed. Pointer
 * (inout) parameters bind by aliasing the argument's storage; an
 * OpAccessChain whose base is itself a pointer parameter resolves through
 * the parameter's packed storage/offset (DoAccessChain's IdKind::Param
 * branch), so chained access into an inout struct parameter works.
 *
 * The interpreter has a per-shader instruction budget (`kStepBudget`)
 * to bound runaway loops. Exceeding the budget aborts execution
 * with a false return; the caller treats this as a draw-no-paint
 * regression and falls back to the fixed-function path.
 *
 * Opcodes recognised (full list in the switch below):
 *   - Memory: OpLoad, OpStore, OpAccessChain
 *   - Composite: OpVectorShuffle, OpCompositeConstruct,
 *                OpCompositeExtract, OpCompositeInsert
 *   - Arithmetic int: SNegate, IAdd, ISub, IMul, SDiv, UDiv
 *   - Arithmetic float: FNegate, FAdd, FSub, FMul, FDiv
 *   - Vector ops: VectorTimesScalar, MatrixTimesVector, Dot
 *   - Conversion: ConvertFToS, ConvertSToF, ConvertUToF, Bitcast
 *   - Compare: IEqual, INotEqual, SLessThan, FOrdLessThan
 *   - Control: Branch, BranchConditional, Phi, Return, ReturnValue,
 *              LoopMerge / SelectionMerge (no-op markers)
 *   - Function call: OpFunctionCall (inline)
 *   - ExtInst GLSL.std.450: Sqrt, FMin, FMax, FClamp, FMix, Step,
 *                           Length, Normalize, Cross, Sin, Cos, Pow
 *
 * In scope but partial:
 *   - OpImageSample{Implicit,Explicit}Lod: descriptor fetch via
 *     `LookupDescriptor(0, 0)` + `SampleImageRgba8`. The addressing
 *     mode comes from the bound VkSampler's `SamplerRecord` —
 *     REPEAT / MIRRORED_REPEAT / CLAMP_TO_EDGE / CLAMP_TO_BORDER
 *     all execute. Explicit LOD operand is parsed but ignored (no
 *     mipmap chain). Unbound samples return the UV coordinate as
 *     the "missing texture" diagnostic.
 *
 * Also executed: OpAtomic* (Workgroup / StorageBuffer cells),
 * OpControlBarrier / OpMemoryBarrier (cooperative workgroup scheduler in
 * ExecuteComputeWorkgroup), OpImageRead / OpImageWrite / OpImageFetch,
 * OpKill (reported per call), and the derivative ops (2x2 quad path).
 *
 * Unrecognised opcodes are a silent no-op rather than an abort (see the
 * switch's default arm). That includes OpSwitch: as a block terminator it
 * falls off the block end, which the executor treats as OpReturn.
 */

namespace duetos::subsystems::graphics::spirv
{

namespace
{

using ::duetos::core::Sf32;
using ::duetos::core::Sf32FromBits;
using ::duetos::core::Sf32ToBits;

constexpr u32 kStepBudget = 32768; // max steps per invocation
// An instruction costs one step plus one per this many words, so that work
// which follows the length of an instruction (up to 65535 words) is counted.
constexpr u32 kWordsPerExtraStep = 16;
constexpr u32 kArenaBytesPerWorkUnit = 256;
constexpr u32 kSsaHeapBytes = 16384;
constexpr u32 kMultiSsaHeapBytes = 4096;
// Max native recursion depth of OpFunctionCall. Real shader call
// graphs are shallow; this only bounds a malicious self-/mutually-
// recursive module so it can't overflow the kernel stack.
constexpr u32 kMaxCallDepth = 16;

inline void MemoryBarrierFence()
{
#if defined(_MSC_VER)
    _ReadWriteBarrier();
#else
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
}

// SPIR-V opcodes the executor switches on. Numbering = SPIRV-Headers.
constexpr u16 kOpExtInst = 12;
constexpr u16 kOpFunctionCall = 57;
// Texture sampling opcodes (Khronos numbering).
constexpr u16 kOpSampledImage = 86;
constexpr u16 kOpImageSampleImplicitLod = 87;
constexpr u16 kOpImageSampleExplicitLod = 88;
constexpr u16 kOpImageFetch = 95;
constexpr u16 kOpImageRead = 98;
constexpr u16 kOpImageWrite = 99;
constexpr u16 kOpImageQuerySize = 104;
constexpr u16 kOpImageQuerySizeLod = 103;
// Boolean + selection opcodes.
constexpr u16 kOpAny = 154;
constexpr u16 kOpAll = 155;
constexpr u16 kOpSelect = 169;
constexpr u16 kOpKill = 252; // fragment discard
[[maybe_unused]] constexpr u16 kOpVariable = 59;
constexpr u16 kOpLoad = 61;
constexpr u16 kOpStore = 62;
constexpr u16 kOpAccessChain = 65;
constexpr u16 kOpVectorExtractDynamic = 77;
constexpr u16 kOpVectorInsertDynamic = 78;
constexpr u16 kOpVectorShuffle = 79;
constexpr u16 kOpCompositeConstruct = 80;
constexpr u16 kOpCompositeExtract = 81;
constexpr u16 kOpCompositeInsert = 82;
constexpr u16 kOpConvertFToU = 109;
constexpr u16 kOpConvertFToS = 110;
constexpr u16 kOpConvertSToF = 111;
constexpr u16 kOpConvertUToF = 112;
constexpr u16 kOpUConvert = 113;
constexpr u16 kOpSConvert = 114;
constexpr u16 kOpFConvert = 115;
constexpr u16 kOpBitcast = 124;
constexpr u16 kOpSNegate = 126;
constexpr u16 kOpFNegate = 127;
constexpr u16 kOpIAdd = 128;
constexpr u16 kOpFAdd = 129;
constexpr u16 kOpISub = 130;
constexpr u16 kOpFSub = 131;
constexpr u16 kOpIMul = 132;
constexpr u16 kOpFMul = 133;
constexpr u16 kOpUDiv = 134;
constexpr u16 kOpSDiv = 135;
constexpr u16 kOpFDiv = 136;
constexpr u16 kOpVectorTimesScalar = 142;
constexpr u16 kOpMatrixTimesVector = 145;
constexpr u16 kOpDot = 148;
constexpr u16 kOpIEqual = 170;
constexpr u16 kOpINotEqual = 171;
constexpr u16 kOpULessThan = 176;
constexpr u16 kOpSLessThan = 177;
constexpr u16 kOpUGreaterThan = 172;
constexpr u16 kOpSGreaterThan = 173;
constexpr u16 kOpULessThanEqual = 178;
constexpr u16 kOpSLessThanEqual = 179;
constexpr u16 kOpUGreaterThanEqual = 174;
constexpr u16 kOpSGreaterThanEqual = 175;
constexpr u16 kOpFOrdEqual = 180;
constexpr u16 kOpFOrdNotEqual = 182;
constexpr u16 kOpFOrdLessThan = 184;
constexpr u16 kOpFOrdGreaterThan = 186;
constexpr u16 kOpFOrdLessThanEqual = 188;
constexpr u16 kOpFOrdGreaterThanEqual = 190;
// Bitwise / logical / shifts.
constexpr u16 kOpShiftRightLogical = 194;
constexpr u16 kOpShiftRightArithmetic = 195;
constexpr u16 kOpShiftLeftLogical = 196;
constexpr u16 kOpBitwiseOr = 197;
constexpr u16 kOpBitwiseXor = 198;
constexpr u16 kOpBitwiseAnd = 199;
constexpr u16 kOpNot = 200; // ~x
constexpr u16 kOpLogicalEqual = 164;
constexpr u16 kOpLogicalNotEqual = 165;
constexpr u16 kOpLogicalOr = 166;
constexpr u16 kOpLogicalAnd = 167;
constexpr u16 kOpLogicalNot = 168;
constexpr u16 kOpUMod = 137;
constexpr u16 kOpSMod = 139;
constexpr u16 kOpSRem = 138;
constexpr u16 kOpFRem = 140;
constexpr u16 kOpFMod = 141;
// Derivative opcodes — in 2x2-quad mode (`ExecuteFragmentQuad`) these
// synchronize all 4 lanes of the quad and compute true finite
// differences across neighbor invocations on arbitrary computed values.
// In single-invocation mode (`ExecuteEntryPoint`) they fall back to the
// precomputed per-input-location analytic derivatives.
constexpr u16 kOpDPdx = 207;
constexpr u16 kOpDPdy = 208;
constexpr u16 kOpFwidth = 209;
constexpr u16 kOpDPdxFine = 210;
constexpr u16 kOpDPdyFine = 211;
constexpr u16 kOpFwidthFine = 212;
constexpr u16 kOpDPdxCoarse = 213;
constexpr u16 kOpDPdyCoarse = 214;
constexpr u16 kOpFwidthCoarse = 215;
// Workgroup / memory barriers — in cooperative compute workgroup
// execution (`ExecuteComputeWorkgroup`), `OpControlBarrier` pauses each
// invocation until every active invocation in the workgroup arrives,
// then flushes shared/storage writes before releasing all lanes.
constexpr u16 kOpControlBarrier = 224;
constexpr u16 kOpMemoryBarrier = 225;
// Atomic ops — execute read-modify-write directly against the resolved
// memory cell in Workgroup / StorageBuffer / Uniform / Private / Function
// storage.
constexpr u16 kOpAtomicLoad = 227;
constexpr u16 kOpAtomicStore = 228;
constexpr u16 kOpAtomicExchange = 229;
constexpr u16 kOpAtomicCompareExchange = 230;
constexpr u16 kOpAtomicIIncrement = 232;
constexpr u16 kOpAtomicIDecrement = 233;
constexpr u16 kOpAtomicIAdd = 234;
constexpr u16 kOpAtomicISub = 235;
constexpr u16 kOpAtomicSMin = 236;
constexpr u16 kOpAtomicUMin = 237;
constexpr u16 kOpAtomicSMax = 238;
constexpr u16 kOpAtomicUMax = 239;
constexpr u16 kOpAtomicAnd = 240;
constexpr u16 kOpAtomicOr = 241;
constexpr u16 kOpAtomicXor = 242;
constexpr u16 kOpPhi = 245;
constexpr u16 kOpLoopMerge = 246;
constexpr u16 kOpSelectionMerge = 247;
[[maybe_unused]] constexpr u16 kOpLabel = 248; // labels open basic blocks at parse time, not at exec time
constexpr u16 kOpBranch = 249;
constexpr u16 kOpBranchConditional = 250;
constexpr u16 kOpReturn = 253;
constexpr u16 kOpReturnValue = 254;

// GLSL.std.450 sub-opcodes. Sin/Cos/Pow dispatch through the
// soft-float polynomial approximations in util/soft_float;
// accuracy ~5e-4 max — plenty for shader work.
constexpr u32 kGlslFAbs = 4;
constexpr u32 kGlslSAbs = 5;
constexpr u32 kGlslFloor = 8;
constexpr u32 kGlslCeil = 9;
constexpr u32 kGlslFract = 10;
constexpr u32 kGlslRound = 1;
constexpr u32 kGlslSin = 13;
constexpr u32 kGlslCos = 14;
constexpr u32 kGlslPow = 26;
constexpr u32 kGlslSqrt = 31;
constexpr u32 kGlslFMin = 37;
constexpr u32 kGlslFMax = 40;
constexpr u32 kGlslFClamp = 43;
constexpr u32 kGlslFMix = 46;
constexpr u32 kGlslStep = 48;
constexpr u32 kGlslLength = 66;
constexpr u32 kGlslCross = 68;
constexpr u32 kGlslNormalize = 69;

// Per-invocation SSA state. All variable-sized arrays are carved from
// a single `mm::KMalloc` arena (sized to `prog->id_bound`), keeping the
// kernel stack (kKernelStackPages = 32 pages, mm/kstack.h) and `.bss` free
// of 64 KiB allocations.
struct ExecContext
{
    Program* prog;
    u32 id_cap;
    u32 heap_cap;
    Value* scalar;
    u32* composite_offset;
    u8* heap;
    u32 heap_used;
    u32* type_of;         // type_id per result-id; cached at first def
    u32* var_index;       // 1-based Variable index for pointer results / params
    u32* sampled_binding; // (set<<8)|binding|0x80000000 for UniformConstant loads
    u32* input_loc;       // 1-based Input location for single-lane OpDPdx/OpDPdy fallback
    // Per-invocation storage overrides (non-null in multi-invocation
    // compute workgroup or 2x2-quad fragment execution).
    u8* input_override;
    u32 input_override_cap;
    u8* output_override;
    u32 output_override_cap;
    u8* private_override;
    u32 private_override_cap;
    u32 prev_block_label; // for Phi resolution
    u32 cur_block_label;
    u32 cur_bb;
    u32 cur_instr;
    u32 jump_target; // 0 = no jump
    bool returned;
    bool killed;
    bool failed;
    bool cooperative_barrier;
    bool paused_at_barrier;
    bool quad_mode;
    bool paused_at_deriv;
    u16 paused_deriv_op;
    u32 paused_deriv_tid;
    u32 paused_deriv_rid;
    u32 paused_deriv_src_id;
    u32 step_count;
    u32 return_value_id;
    u32 call_depth;
};

inline u64 AlignUp8(u64 n)
{
    return (n + 7u) & ~7ull;
}

// Allocate `count` ExecContext instances plus all of their SSA and
// optional per-invocation storage arrays in one `mm::KMalloc` block.
// Returns `nullptr` on OOM or invalid bounds; caller frees via
// `mm::KFree(contexts)`.
ExecContext* AllocExecContexts(Program* prog, u32 count, u32 heap_cap, bool need_input_override,
                               bool need_output_override, bool need_private_override)
{
    if (prog == nullptr || count == 0)
        return nullptr;
    u32 id_cap = prog->id_bound;
    if (id_cap == 0)
        id_cap = 1;
    if (id_cap > kMaxIds)
        id_cap = kMaxIds;

    const u32 in_bytes = need_input_override ? (prog->input.used > 0 ? prog->input.used : 4u) : 0u;
    const u32 out_bytes = need_output_override ? (prog->output.used > 0 ? prog->output.used : 4u) : 0u;
    const u32 priv_bytes =
        need_private_override ? (prog->private_storage.used > 0 ? prog->private_storage.used : 4u) : 0u;

    const u64 hdr_bytes = AlignUp8(static_cast<u64>(count) * sizeof(ExecContext));
    const u64 scalar_bytes = AlignUp8(static_cast<u64>(id_cap) * sizeof(Value));
    const u64 u32_arr_bytes = AlignUp8(static_cast<u64>(id_cap) * sizeof(u32));
    const u64 heap_aligned = AlignUp8(heap_cap);
    const u64 in_aligned = AlignUp8(in_bytes);
    const u64 out_aligned = AlignUp8(out_bytes);
    const u64 priv_aligned = AlignUp8(priv_bytes);
    // 5 u32 arrays: composite_offset, type_of, var_index, sampled_binding, input_loc
    const u64 per_ctx = scalar_bytes + 5u * u32_arr_bytes + heap_aligned + in_aligned + out_aligned + priv_aligned;
    const u64 total_bytes = hdr_bytes + static_cast<u64>(count) * per_ctx;
    constexpr u64 kMaxArenaBytes = 16ull * 1024u * 1024u;
    if (total_bytes == 0 || total_bytes > kMaxArenaBytes)
        return nullptr;

    void* raw = ::duetos::mm::KMalloc(total_bytes);
    if (raw == nullptr)
        return nullptr;
    prog->last_run_work = static_cast<u32>(total_bytes / kArenaBytesPerWorkUnit);
    auto* bytes = static_cast<u8*>(raw);
    for (u64 i = 0; i < total_bytes; ++i)
        bytes[i] = 0u;

    auto* ctxs = reinterpret_cast<ExecContext*>(bytes);
    u8* cursor = bytes + hdr_bytes;
    for (u32 c = 0; c < count; ++c)
    {
        ExecContext& ec = ctxs[c];
        ec.prog = prog;
        ec.id_cap = id_cap;
        ec.heap_cap = heap_cap;
        ec.scalar = reinterpret_cast<Value*>(cursor);
        cursor += scalar_bytes;
        ec.composite_offset = reinterpret_cast<u32*>(cursor);
        cursor += u32_arr_bytes;
        ec.type_of = reinterpret_cast<u32*>(cursor);
        cursor += u32_arr_bytes;
        ec.var_index = reinterpret_cast<u32*>(cursor);
        cursor += u32_arr_bytes;
        ec.sampled_binding = reinterpret_cast<u32*>(cursor);
        cursor += u32_arr_bytes;
        ec.input_loc = reinterpret_cast<u32*>(cursor);
        cursor += u32_arr_bytes;
        ec.heap = cursor;
        cursor += heap_aligned;
        if (in_bytes > 0)
        {
            ec.input_override = cursor;
            ec.input_override_cap = in_bytes;
            cursor += in_aligned;
        }
        if (out_bytes > 0)
        {
            ec.output_override = cursor;
            ec.output_override_cap = out_bytes;
            cursor += out_aligned;
        }
        if (priv_bytes > 0)
        {
            ec.private_override = cursor;
            ec.private_override_cap = priv_bytes;
            cursor += priv_aligned;
        }
    }
    return ctxs;
}

struct SamplerState
{
    ::duetos::subsystems::graphics::internal::SamplerAddressMode mode_u;
    ::duetos::subsystems::graphics::internal::SamplerAddressMode mode_v;
    u8 filter;
};

// What a VkSampler says about addressing and filtering. Each of the three
// lookups takes the ICD lock, so a draw asks once per sampler.
SamplerState ResolveSampler(Program* prog, u64 sampler)
{
    using ::duetos::subsystems::graphics::internal::DrawLookups;
    DrawLookups* const lookups = prog->draw_lookups;
    if (lookups != nullptr)
    {
        for (u32 i = 0; i < lookups->sampler_count; ++i)
        {
            const DrawLookups::SamplerSlot& s = lookups->samplers[i];
            if (s.handle == sampler)
                return SamplerState{s.mode_u, s.mode_v, s.filter};
        }
    }
    const SamplerState state{::duetos::subsystems::graphics::internal::SamplerAddressModeFor(sampler),
                             ::duetos::subsystems::graphics::internal::SamplerAddressModeVFor(sampler),
                             ::duetos::subsystems::graphics::internal::SamplerMagFilterFor(sampler)};
    if (lookups != nullptr && lookups->sampler_count < DrawLookups::kSlots)
        lookups->samplers[lookups->sampler_count++] =
            DrawLookups::SamplerSlot{sampler, state.mode_u, state.mode_v, state.filter};
    return state;
}

template <typename T> u64 ZeroArray(T* p, u64 count)
{
    for (u64 i = 0; i < count; ++i)
        p[i] = T{};
    return count * sizeof(T);
}

// Make a context that has run as good as a new one: the per-id tables, the part
// of the heap that was handed out, the per-invocation storage and the run state.
// Returns the bytes cleared.
u64 RecycleExecContext(ExecContext& ec)
{
    u64 cleared = ZeroArray(ec.scalar, ec.id_cap);
    cleared += ZeroArray(ec.composite_offset, ec.id_cap);
    cleared += ZeroArray(ec.type_of, ec.id_cap);
    cleared += ZeroArray(ec.var_index, ec.id_cap);
    cleared += ZeroArray(ec.sampled_binding, ec.id_cap);
    cleared += ZeroArray(ec.input_loc, ec.id_cap);
    cleared += ZeroArray(ec.heap, (ec.heap_used < ec.heap_cap) ? ec.heap_used : ec.heap_cap);
    if (ec.input_override != nullptr)
        cleared += ZeroArray(ec.input_override, ec.input_override_cap);
    if (ec.output_override != nullptr)
        cleared += ZeroArray(ec.output_override, ec.output_override_cap);
    if (ec.private_override != nullptr)
        cleared += ZeroArray(ec.private_override, ec.private_override_cap);
    ExecContext fresh{};
    fresh.prog = ec.prog;
    fresh.id_cap = ec.id_cap;
    fresh.heap_cap = ec.heap_cap;
    fresh.scalar = ec.scalar;
    fresh.composite_offset = ec.composite_offset;
    fresh.heap = ec.heap;
    fresh.type_of = ec.type_of;
    fresh.var_index = ec.var_index;
    fresh.sampled_binding = ec.sampled_binding;
    fresh.input_loc = ec.input_loc;
    fresh.input_override = ec.input_override;
    fresh.input_override_cap = ec.input_override_cap;
    fresh.output_override = ec.output_override;
    fresh.output_override_cap = ec.output_override_cap;
    fresh.private_override = ec.private_override;
    fresh.private_override_cap = ec.private_override_cap;
    ec = fresh;
    return cleared;
}

// The contexts of one run: the block the draw keeps (BeginRuns), made new again,
// or a fresh one. Sets prog->last_run_work to the cost of the clearing.
ExecContext* TakeExecContexts(Program* prog, u32 count, u32 heap_cap, bool per_invocation_storage)
{
    if (prog == nullptr)
        return nullptr;
    auto* kept = static_cast<ExecContext*>(prog->run_arena);
    prog->run_arena = nullptr;
    if (kept != nullptr)
    {
        // The shape of a block follows from the shader and these three numbers;
        // a draw asks for the same shape every time.
        if (prog->run_arena_lanes == count && kept[0].heap_cap == heap_cap &&
            (kept[0].input_override != nullptr) == per_invocation_storage)
        {
            u64 cleared = 0;
            for (u32 c = 0; c < count; ++c)
                cleared += RecycleExecContext(kept[c]);
            prog->last_run_work = static_cast<u32>(cleared / kArenaBytesPerWorkUnit);
            return kept;
        }
        ::duetos::mm::KFree(kept);
    }
    return AllocExecContexts(prog, count, heap_cap, per_invocation_storage, per_invocation_storage,
                             per_invocation_storage);
}

// Give the contexts back: kept for the next run of the draw, or freed.
void ReturnExecContexts(Program* prog, ExecContext* ctxs, u32 count)
{
    if (prog->keep_run_arena)
    {
        prog->run_arena = ctxs;
        prog->run_arena_lanes = count;
        return;
    }
    ::duetos::mm::KFree(ctxs);
}

const TypeRecord* TypeOf(const Program* p, u32 type_id)
{
    if (type_id == 0 || type_id >= kMaxIds || p->id_kinds[type_id] != IdKind::Type)
        return nullptr;
    const u32 idx = p->id_to_index[type_id];
    if (idx >= kMaxTypes)
        return nullptr;
    return &p->types[idx];
}

// Matches the parser's type-nesting cap (graphics_vk_spirv_parse.cpp
// kMaxTypeDepth). Parse() rejects cyclic types and deeper nesting, so this
// guard only matters for a Program that did not come from Parse().
constexpr u32 kMaxTypeWalkDepth = 16;

u32 SaturateU32(u64 n)
{
    return (n > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(n);
}

// Decompose any composite type into its scalar-component count
// (vec3 = 3, mat4 = 16, struct of {float, vec3} = 4). Used by
// the heap allocator and by extract/insert. u64 arithmetic,
// saturating at 0xFFFFFFFF: a huge array count must never wrap
// to a small count (AllocComposite then rejects it against the
// SSA heap cap).
u32 ComponentCount(const Program* p, u32 type_id, u32 depth = 0)
{
    if (depth > kMaxTypeWalkDepth)
        return 0;
    const TypeRecord* t = TypeOf(p, type_id);
    if (t == nullptr)
        return 0;
    switch (t->kind)
    {
    case TypeKind::Void:
        return 0;
    case TypeKind::Bool:
    case TypeKind::Int:
    case TypeKind::Float:
        return 1;
    case TypeKind::Vector:
        return t->component_count;
    case TypeKind::Matrix:
    case TypeKind::Array:
        return SaturateU32(static_cast<u64>(ComponentCount(p, t->component_id, depth + 1u)) *
                           static_cast<u64>(t->component_count));
    case TypeKind::Struct:
    {
        u64 sum = 0;
        for (u32 i = 0; i < t->member_count; ++i)
            sum += ComponentCount(p, t->members[i], depth + 1u);
        return SaturateU32(sum);
    }
    case TypeKind::Pointer:
    case TypeKind::Function:
    case TypeKind::Image:
    case TypeKind::Sampler:
    case TypeKind::SampledImage:
        return 1;
    }
    return 0;
}

u32 TypeByteSize(const Program* p, u32 type_id, u32 depth = 0)
{
    if (depth >= 8)
        return 4u;
    const TypeRecord* t = TypeOf(p, type_id);
    if (t == nullptr)
        return 4u;
    if (t->byte_size != 0)
        return t->byte_size;
    switch (t->kind)
    {
    case TypeKind::Bool:
        return 4u;
    // u64 arithmetic saturating at 0xFFFFFFFF (callers range-check the
    // resulting offsets against kInvalidPtrOffset / storage bounds).
    case TypeKind::Int:
    case TypeKind::Float:
    {
        const u64 b = (static_cast<u64>(t->width) + 7u) / 8u;
        return SaturateU32((b < 4u) ? 4u : b);
    }
    case TypeKind::Vector:
    case TypeKind::Matrix:
        return SaturateU32(static_cast<u64>(TypeByteSize(p, t->component_id, depth + 1)) *
                           static_cast<u64>(t->component_count));
    case TypeKind::Array:
    {
        const u32 es = (t->array_stride != 0) ? t->array_stride : TypeByteSize(p, t->component_id, depth + 1);
        return SaturateU32(static_cast<u64>(es) * static_cast<u64>(t->component_count));
    }
    case TypeKind::Struct:
    {
        u64 sz = 0;
        for (u32 i = 0; i < t->member_count; ++i)
        {
            const u64 ms = TypeByteSize(p, t->members[i], depth + 1);
            const u64 end = (t->member_offsets[i] != 0) ? (t->member_offsets[i] + ms) : (sz + ms);
            sz = (end > sz) ? end : (sz + ms);
        }
        return SaturateU32((sz + 3u) & ~3ull);
    }
    default:
        return 4u;
    }
}

bool AllocComposite(ExecContext& ec, u32 id, u32 type_id, u32* out_offset, u32* out_count)
{
    if (id == 0 || id >= ec.id_cap)
        return false;
    const u32 n = ComponentCount(ec.prog, type_id);
    if (n == 0)
        return false;
    // Reuse the existing SSA composite slot when a loop re-executes the same
    // defining instruction, preventing per-iteration heap exhaustion.
    if (ec.composite_offset[id] != 0u && ec.type_of[id] == type_id && ec.prog->id_kinds[id] != IdKind::Param)
    {
        *out_offset = ec.composite_offset[id] - 1u;
        *out_count = n;
        return true;
    }
    // u64: `n * 4u` in u32 wraps for n >= 0x40000000 and would hand back
    // a 4-byte slot that callers then fill with `n` words.
    const u64 bytes = static_cast<u64>(n) * 4u;
    if (bytes > ec.heap_cap || ec.heap_used > ec.heap_cap - bytes)
        return false;
    *out_offset = ec.heap_used;
    *out_count = n;
    ec.heap_used += static_cast<u32>(bytes);
    ec.composite_offset[id] = *out_offset + 1u; // bias so 0 = unset
    ec.type_of[id] = type_id;
    return true;
}

bool IsComposite(const ExecContext& ec, u32 id)
{
    if (id == 0 || id >= ec.id_cap)
        return false;
    return ec.composite_offset[id] != 0u;
}

u32* CompositeData(ExecContext& ec, u32 id)
{
    if (!IsComposite(ec, id))
        return nullptr;
    const u32 offset = ec.composite_offset[id] - 1u;
    return reinterpret_cast<u32*>(&ec.heap[offset]);
}

const u32* CompositeDataC(const ExecContext& ec, u32 id)
{
    if (!IsComposite(ec, id))
        return nullptr;
    const u32 offset = ec.composite_offset[id] - 1u;
    return reinterpret_cast<const u32*>(&ec.heap[offset]);
}

void SetScalar(ExecContext& ec, u32 id, u32 type_id, u32 bits)
{
    if (id == 0 || id >= ec.id_cap)
        return;
    ec.scalar[id].bits = bits;
    ec.composite_offset[id] = 0u;
    ec.type_of[id] = type_id;
}

u32 GetScalarBits(const ExecContext& ec, u32 id)
{
    if (id == 0 || id >= ec.id_cap)
        return 0;
    if (ec.prog->id_kinds[id] == IdKind::Constant)
        return ec.prog->constants[ec.prog->id_to_index[id]].components[0].bits;
    return ec.scalar[id].bits;
}

// Read a scalar or composite source id into a flat u32 buffer of
// `count_words` 4-byte components. Returns the number of words
// actually written. Used by binary ops that need to handle scalar
// or vector operands uniformly.
u32 LoadOperandComponents(const ExecContext& ec, u32 id, u32* out, u32 cap)
{
    if (id == 0 || id >= ec.id_cap || cap == 0)
        return 0;
    if (ec.prog->id_kinds[id] == IdKind::Constant)
    {
        const ConstantRecord& c = ec.prog->constants[ec.prog->id_to_index[id]];
        const u32 n = (c.component_count < cap) ? c.component_count : cap;
        for (u32 i = 0; i < n; ++i)
            out[i] = c.components[i].bits;
        return n;
    }
    if (IsComposite(ec, id))
    {
        const u32* src = CompositeDataC(ec, id);
        const u32 type_id = ec.type_of[id];
        const u32 n = ComponentCount(ec.prog, type_id);
        const u32 m = (n < cap) ? n : cap;
        for (u32 i = 0; i < m; ++i)
            out[i] = src[i];
        return m;
    }
    out[0] = ec.scalar[id].bits;
    return 1;
}

// Store `count_words` components into an SSA result. If count==1
// the result is a scalar; else a composite.
void StoreResultComponents(ExecContext& ec, u32 id, u32 type_id, const u32* in, u32 count)
{
    if (count == 0)
        return;
    if (count == 1)
    {
        SetScalar(ec, id, type_id, in[0]);
        return;
    }
    u32 offset = 0;
    u32 actual_count = 0;
    if (!AllocComposite(ec, id, type_id, &offset, &actual_count))
        return;
    u32* dst = CompositeData(ec, id);
    if (dst == nullptr)
        return;
    const u32 n = (count < actual_count) ? count : actual_count;
    for (u32 i = 0; i < n; ++i)
        dst[i] = in[i];
}

// --------------------------------------------------------------
// Op handlers — small and uniform. Caller has already pre-fetched
// the operand window pointer + word count.
// --------------------------------------------------------------

void DoBinaryIntOp(ExecContext& ec, u16 op, u32 type_id, u32 result_id, u32 a_id, u32 b_id)
{
    u32 a[16]{}, b[16]{}, r[16]{};
    const u32 n = LoadOperandComponents(ec, a_id, a, 16);
    LoadOperandComponents(ec, b_id, b, 16);
    for (u32 i = 0; i < n; ++i)
    {
        const i32 ai = static_cast<i32>(a[i]);
        const i32 bi = static_cast<i32>(b[i]);
        switch (op)
        {
        case kOpIAdd:
            r[i] = a[i] + b[i];
            break;
        case kOpISub:
            r[i] = a[i] - b[i];
            break;
        case kOpIMul:
            r[i] = a[i] * b[i];
            break;
        case kOpSDiv:
            if (bi == 0)
                r[i] = 0u;
            else if (a[i] == 0x80000000u && bi == -1)
                r[i] = 0x80000000u;
            else
                r[i] = static_cast<u32>(ai / bi);
            break;
        case kOpUDiv:
            r[i] = (b[i] == 0) ? 0u : (a[i] / b[i]);
            break;
        case kOpUMod:
            r[i] = (b[i] == 0) ? 0u : (a[i] % b[i]);
            break;
        case kOpSMod:
        {
            if (bi == 0 || (a[i] == 0x80000000u && bi == -1))
            {
                r[i] = 0;
                break;
            }
            // GLSL `mod` semantics: result has same sign as divisor.
            const i32 q = ai % bi;
            const i32 m = ((q != 0) && ((q < 0) != (bi < 0))) ? q + bi : q;
            r[i] = static_cast<u32>(m);
            break;
        }
        case kOpSRem:
            if (bi == 0 || (a[i] == 0x80000000u && bi == -1))
                r[i] = 0u;
            else
                r[i] = static_cast<u32>(ai % bi); // C remainder semantics
            break;
        case kOpSNegate:
            r[i] = 0u - a[i];
            break;
        case kOpNot:
            r[i] = ~a[i];
            break;
        case kOpBitwiseAnd:
            r[i] = a[i] & b[i];
            break;
        case kOpBitwiseOr:
            r[i] = a[i] | b[i];
            break;
        case kOpBitwiseXor:
            r[i] = a[i] ^ b[i];
            break;
        case kOpShiftLeftLogical:
            r[i] = (b[i] >= 32u) ? 0u : (a[i] << b[i]);
            break;
        case kOpShiftRightLogical:
            r[i] = (b[i] >= 32u) ? 0u : (a[i] >> b[i]);
            break;
        case kOpShiftRightArithmetic:
            r[i] = (b[i] >= 32u) ? (ai < 0 ? 0xFFFFFFFFu : 0u) : static_cast<u32>(ai >> b[i]);
            break;
        case kOpLogicalEqual:
            r[i] = ((a[i] != 0) == (b[i] != 0)) ? 1u : 0u;
            break;
        case kOpLogicalNotEqual:
            r[i] = ((a[i] != 0) != (b[i] != 0)) ? 1u : 0u;
            break;
        case kOpLogicalAnd:
            r[i] = ((a[i] != 0) && (b[i] != 0)) ? 1u : 0u;
            break;
        case kOpLogicalOr:
            r[i] = ((a[i] != 0) || (b[i] != 0)) ? 1u : 0u;
            break;
        case kOpLogicalNot:
            r[i] = (a[i] == 0) ? 1u : 0u;
            break;
        case kOpIEqual:
            r[i] = (a[i] == b[i]) ? 1u : 0u;
            break;
        case kOpINotEqual:
            r[i] = (a[i] != b[i]) ? 1u : 0u;
            break;
        case kOpULessThan:
            r[i] = (a[i] < b[i]) ? 1u : 0u;
            break;
        case kOpSLessThan:
            r[i] = (ai < bi) ? 1u : 0u;
            break;
        case kOpUGreaterThan:
            r[i] = (a[i] > b[i]) ? 1u : 0u;
            break;
        case kOpSGreaterThan:
            r[i] = (ai > bi) ? 1u : 0u;
            break;
        case kOpULessThanEqual:
            r[i] = (a[i] <= b[i]) ? 1u : 0u;
            break;
        case kOpSLessThanEqual:
            r[i] = (ai <= bi) ? 1u : 0u;
            break;
        case kOpUGreaterThanEqual:
            r[i] = (a[i] >= b[i]) ? 1u : 0u;
            break;
        case kOpSGreaterThanEqual:
            r[i] = (ai >= bi) ? 1u : 0u;
            break;
        default:
            r[i] = 0;
            break;
        }
    }
    StoreResultComponents(ec, result_id, type_id, r, n);
}

void DoBinaryFloatOp(ExecContext& ec, u16 op, u32 type_id, u32 result_id, u32 a_id, u32 b_id)
{
    u32 a[16]{}, b[16]{}, r[16]{};
    const u32 n = LoadOperandComponents(ec, a_id, a, 16);
    LoadOperandComponents(ec, b_id, b, 16);
    for (u32 i = 0; i < n; ++i)
    {
        const Sf32 af = Sf32FromBits(a[i]);
        const Sf32 bf = Sf32FromBits(b[i]);
        Sf32 rf{0};
        switch (op)
        {
        case kOpFAdd:
            rf = ::duetos::core::Sf32Add(af, bf);
            break;
        case kOpFSub:
            rf = ::duetos::core::Sf32Sub(af, bf);
            break;
        case kOpFMul:
            rf = ::duetos::core::Sf32Mul(af, bf);
            break;
        case kOpFDiv:
            rf = ::duetos::core::Sf32Div(af, bf);
            break;
        case kOpFRem:
        case kOpFMod:
        {
            // FRem: result has same sign as dividend (a - trunc(a/b)*b).
            // FMod: result has same sign as divisor (a - floor(a/b)*b).
            // v0 collapses both to a - trunc(a/b)*b for FRem and
            // adjusts for FMod when signs differ; no GLSL.std.450
            // dependency.
            if (::duetos::core::Sf32IsZero(bf))
            {
                rf = ::duetos::core::Sf32Zero();
                break;
            }
            const Sf32 quot = ::duetos::core::Sf32Div(af, bf);
            const i32 tq = ::duetos::core::Sf32ToI32(quot);
            const Sf32 trunc_q = ::duetos::core::Sf32FromI32(tq);
            Sf32 rem = ::duetos::core::Sf32Sub(af, ::duetos::core::Sf32Mul(trunc_q, bf));
            if (op == kOpFMod && !::duetos::core::Sf32IsZero(rem) &&
                ::duetos::core::Sf32IsNegative(rem) != ::duetos::core::Sf32IsNegative(bf))
                rem = ::duetos::core::Sf32Add(rem, bf);
            rf = rem;
            break;
        }
        case kOpFNegate:
            rf = ::duetos::core::Sf32Neg(af);
            break;
        case kOpFOrdLessThan:
            r[i] = ::duetos::core::Sf32LessThan(af, bf) ? 1u : 0u;
            continue;
        case kOpFOrdGreaterThan:
            r[i] = ::duetos::core::Sf32GreaterThan(af, bf) ? 1u : 0u;
            continue;
        case kOpFOrdLessThanEqual:
            r[i] = ::duetos::core::Sf32LessOrEqual(af, bf) ? 1u : 0u;
            continue;
        case kOpFOrdGreaterThanEqual:
            r[i] = ::duetos::core::Sf32GreaterOrEqual(af, bf) ? 1u : 0u;
            continue;
        case kOpFOrdEqual:
            r[i] = ::duetos::core::Sf32Equal(af, bf) ? 1u : 0u;
            continue;
        case kOpFOrdNotEqual:
            r[i] = ::duetos::core::Sf32NotEqual(af, bf) ? 1u : 0u;
            continue;
        default:
            break;
        }
        r[i] = Sf32ToBits(rf);
    }
    StoreResultComponents(ec, result_id, type_id, r, n);
}

constexpr u32 kInvalidPtrOffset = 0x00FFFFFFu;
constexpr u32 kSampledBindingValidBit = 0x80000000u;
constexpr u32 kSampledBindingInvalidBit = 0x40000000u;

bool DecodeSampledBinding(const ExecContext& ec, u32 id, u32* dset_out, u32* dbind_out)
{
    if (id < ec.id_cap && (ec.sampled_binding[id] & kSampledBindingValidBit) != 0u)
    {
        if ((ec.sampled_binding[id] & kSampledBindingInvalidBit) != 0u)
            return false;
        *dset_out = (ec.sampled_binding[id] >> 8) & 0xFFu;
        *dbind_out = ec.sampled_binding[id] & 0xFFu;
        return true;
    }
    *dset_out = 0u;
    *dbind_out = 0u;
    return true;
}

struct ResolvedPtr
{
    const u8* read_ptr;
    u8* write_ptr;
    u32 avail_bytes;
    StorageClass sc;
    u32 var_plus1;
};

ResolvedPtr ResolvePointer(ExecContext& ec, u32 ptr_id)
{
    ResolvedPtr res{};
    if (ptr_id == 0 || ptr_id >= ec.id_cap)
        return res;
    Program* p = ec.prog;
    u32 byte_offset = 0;
    if (p->id_kinds[ptr_id] == IdKind::Variable)
    {
        res.var_plus1 = p->id_to_index[ptr_id] + 1u;
        const VariableRecord& v = p->variables[p->id_to_index[ptr_id]];
        res.sc = v.storage;
        byte_offset = v.storage_offset;
    }
    else
    {
        res.var_plus1 = ec.var_index[ptr_id];
        const u32 packed = ec.scalar[ptr_id].bits;
        res.sc = static_cast<StorageClass>((packed >> 24) & 0xFFu);
        byte_offset = packed & 0x00FFFFFFu;
        if (byte_offset == kInvalidPtrOffset)
            return res;
    }

    const u8* ro_base = nullptr;
    u8* rw_base = nullptr;
    u32 limit = kMaxStorageBytes;
    switch (res.sc)
    {
    case StorageClass::Input:
        if (ec.input_override != nullptr)
        {
            ro_base = ec.input_override;
            rw_base = ec.input_override;
            limit = ec.input_override_cap;
        }
        else
        {
            ro_base = p->input.bytes;
            rw_base = p->input.bytes;
        }
        break;
    case StorageClass::Output:
        if (ec.output_override != nullptr)
        {
            ro_base = ec.output_override;
            rw_base = ec.output_override;
            limit = ec.output_override_cap;
        }
        else
        {
            ro_base = p->output.bytes;
            rw_base = p->output.bytes;
        }
        break;
    case StorageClass::UniformConstant:
        ro_base = p->uniform_constant.bytes;
        rw_base = p->uniform_constant.bytes;
        break;
    case StorageClass::Workgroup:
        ro_base = p->workgroup.bytes;
        rw_base = p->workgroup.bytes;
        if (res.var_plus1 != 0)
        {
            const VariableRecord& v = p->variables[res.var_plus1 - 1u];
            if (v.storage_offset > kMaxStorageBytes || v.byte_size > kMaxStorageBytes - v.storage_offset)
                return res;
            const u32 var_end = v.storage_offset + v.byte_size;
            if (byte_offset < v.storage_offset || byte_offset >= var_end)
                return res;
            limit = var_end;
        }
        break;
    case StorageClass::Uniform:
    case StorageClass::StorageBuffer:
        if (res.sc == StorageClass::Uniform)
        {
            ro_base = p->uniform.bytes;
            rw_base = p->uniform.bytes;
        }
        if (res.var_plus1 != 0)
        {
            const VariableRecord& v = p->variables[res.var_plus1 - 1u];
            const bool has_set = (v.descriptor_set != 0xFFFFFFFFu);
            const bool has_bind = (v.descriptor_binding != 0xFFFFFFFFu);
            if (has_set || has_bind)
            {
                const u32 dset = has_set ? v.descriptor_set : 0u;
                const u32 dbind = has_bind ? v.descriptor_binding : 0u;
                if (dset >= Program::kMaxDescriptorSets || dbind >= Program::kMaxBindingsPerSet)
                {
                    ro_base = nullptr;
                    rw_base = nullptr;
                    limit = 0u;
                }
                else if (p->descriptor_data[dset][dbind] != nullptr)
                {
                    // Descriptor buffers always start at offset 0 for this variable,
                    // independent of its fallback offset inside p->uniform.bytes.
                    if (byte_offset < v.storage_offset)
                        return res;
                    byte_offset -= v.storage_offset;
                    ro_base = p->descriptor_data[dset][dbind];
                    rw_base = p->descriptor_rw_data[dset][dbind];
                    limit = p->descriptor_data_size[dset][dbind];
                }
            }
        }
        break;
    case StorageClass::PushConstant:
        ro_base = p->push_constant.bytes;
        rw_base = p->push_constant.bytes;
        break;
    case StorageClass::Private:
    case StorageClass::Function:
    default:
        if (ec.private_override != nullptr)
        {
            ro_base = ec.private_override;
            rw_base = ec.private_override;
            limit = ec.private_override_cap;
        }
        else
        {
            ro_base = p->private_storage.bytes;
            rw_base = p->private_storage.bytes;
        }
        break;
    }

    if (byte_offset >= limit)
        return res;
    res.avail_bytes = limit - byte_offset;
    if (ro_base != nullptr)
        res.read_ptr = ro_base + byte_offset;
    if (rw_base != nullptr)
        res.write_ptr = rw_base + byte_offset;
    return res;
}

inline u32 ReadLeU32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

inline void WriteLeU32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

void DoLoad(ExecContext& ec, u32 type_id, u32 result_id, u32 ptr_id)
{
    if (ptr_id == 0 || ptr_id >= ec.id_cap)
        return;
    const Program* p = ec.prog;
    const ResolvedPtr rp = ResolvePointer(ec, ptr_id);
    if (result_id != 0 && result_id < ec.id_cap && rp.var_plus1 != 0)
    {
        const VariableRecord& v = p->variables[rp.var_plus1 - 1u];
        if (rp.sc == StorageClass::Input && v.location < Program::kMaxInputLocations)
            ec.input_loc[result_id] = v.location + 1u;
        else if (rp.sc == StorageClass::UniformConstant)
        {
            const u32 dset = (v.descriptor_set == 0xFFFFFFFFu) ? 0u : v.descriptor_set;
            const u32 dbind = (v.descriptor_binding == 0xFFFFFFFFu) ? 0u : v.descriptor_binding;
            if (dset < Program::kMaxDescriptorSets && dbind < Program::kMaxBindingsPerSet)
                ec.sampled_binding[result_id] = (dset << 8) | dbind | kSampledBindingValidBit;
            else
                ec.sampled_binding[result_id] = kSampledBindingValidBit | kSampledBindingInvalidBit;
        }
    }
    // `buf` holds at most 16 words; StoreResultComponents copies `count`
    // words out of it, so the count passed must not exceed that.
    const u32 total = ComponentCount(p, type_id);
    const u32 n = (total < 16u) ? total : 16u;
    u32 buf[16]{};
    if (rp.read_ptr != nullptr)
    {
        for (u32 i = 0; i < n; ++i)
        {
            const u32 b = i * 4u;
            if (b + 4u > rp.avail_bytes)
                break;
            buf[i] = ReadLeU32(rp.read_ptr + b);
        }
    }
    StoreResultComponents(ec, result_id, type_id, buf, n);
}

void DoStore(ExecContext& ec, u32 ptr_id, u32 value_id)
{
    if (ptr_id == 0 || ptr_id >= ec.id_cap)
        return;
    const ResolvedPtr rp = ResolvePointer(ec, ptr_id);
    if (rp.write_ptr == nullptr)
        return;
    u32 buf[16]{};
    const u32 n = LoadOperandComponents(ec, value_id, buf, 16);
    for (u32 i = 0; i < n; ++i)
    {
        const u32 b = i * 4u;
        if (b + 4u > rp.avail_bytes)
            break;
        WriteLeU32(rp.write_ptr + b, buf[i]);
    }
}

void DoAccessChain(ExecContext& ec, u32 type_id, u32 result_id, u32 base_ptr_id, const u32* idx_ids, u32 idx_count)
{
    // Resolve a pointer (OpVariable, OpFunctionParameter, or prior
    // OpAccessChain result) + chain of index ids into (storage<<24 | offset).
    // Any out-of-bounds index or offset overflow encodes `kInvalidPtrOffset`
    // so subsequent loads return 0 and stores are dropped instead of aliasing
    // offset 0.
    Program* p = ec.prog;
    StorageClass base_storage = StorageClass::Private;
    u32 var_plus1 = 0;
    auto store_invalid = [&]()
    {
        const u32 packed = (static_cast<u32>(base_storage) << 24) | kInvalidPtrOffset;
        SetScalar(ec, result_id, type_id, packed);
        if (result_id != 0 && result_id < ec.id_cap)
            ec.var_index[result_id] = var_plus1;
    };
    if (base_ptr_id == 0 || base_ptr_id >= ec.id_cap)
    {
        store_invalid();
        return;
    }
    u32 offset = 0;
    u32 cur_type_id = 0;
    if (p->id_kinds[base_ptr_id] == IdKind::Variable)
    {
        var_plus1 = p->id_to_index[base_ptr_id] + 1u;
        const VariableRecord& v = p->variables[p->id_to_index[base_ptr_id]];
        base_storage = v.storage;
        offset = v.storage_offset;
        cur_type_id = v.type_id;
    }
    else if (p->id_kinds[base_ptr_id] == IdKind::Param ||
             (ec.composite_offset[base_ptr_id] == 0 && ec.type_of[base_ptr_id] != 0))
    {
        var_plus1 = ec.var_index[base_ptr_id];
        const u32 packed_base = ec.scalar[base_ptr_id].bits;
        base_storage = static_cast<StorageClass>((packed_base >> 24) & 0xFFu);
        offset = packed_base & 0x00FFFFFFu;
        cur_type_id = ec.type_of[base_ptr_id];
        if (offset == kInvalidPtrOffset)
        {
            store_invalid();
            return;
        }
    }
    else
    {
        store_invalid();
        return;
    }
    // Strip the outer Pointer.
    if (const TypeRecord* tr = TypeOf(p, cur_type_id); tr != nullptr && tr->kind == TypeKind::Pointer)
        cur_type_id = tr->component_id;
    u64 offset64 = offset;
    for (u32 k = 0; k < idx_count; ++k)
    {
        const TypeRecord* ct = TypeOf(p, cur_type_id);
        if (ct == nullptr)
        {
            store_invalid();
            return;
        }
        const u32 idx_id = idx_ids[k];
        u32 idx = 0;
        if (idx_id < kMaxIds && p->id_kinds[idx_id] == IdKind::Constant)
            idx = p->constants[p->id_to_index[idx_id]].components[0].bits;
        else if (idx_id < ec.id_cap)
            idx = ec.scalar[idx_id].bits;
        switch (ct->kind)
        {
        case TypeKind::Struct:
        {
            if (idx >= ct->member_count)
            {
                store_invalid();
                return;
            }
            u64 moff = ct->member_offsets[idx];
            if (idx > 0 && moff == 0)
            {
                for (u32 m = 0; m < idx; ++m)
                    moff += TypeByteSize(p, ct->members[m]);
            }
            offset64 += moff;
            cur_type_id = ct->members[idx];
            break;
        }
        case TypeKind::Vector:
        {
            if (idx >= ct->component_count)
            {
                store_invalid();
                return;
            }
            offset64 += static_cast<u64>(idx) * 4u; // 32-bit components
            cur_type_id = ct->component_id;
            break;
        }
        case TypeKind::Array:
        {
            if (!ct->is_runtime_array && idx >= ct->component_count)
            {
                store_invalid();
                return;
            }
            const u64 elem_stride = (ct->array_stride != 0) ? ct->array_stride : TypeByteSize(p, ct->component_id);
            if (elem_stride == 0u || static_cast<u64>(idx) > kInvalidPtrOffset / elem_stride)
            {
                store_invalid();
                return;
            }
            offset64 += static_cast<u64>(idx) * elem_stride;
            cur_type_id = ct->component_id;
            break;
        }
        case TypeKind::Matrix:
        {
            if (idx >= ct->component_count)
            {
                store_invalid();
                return;
            }
            const TypeRecord* col = TypeOf(p, ct->component_id);
            const u64 col_size = (col != nullptr) ? static_cast<u64>(col->component_count) * 4u : 16u;
            offset64 += static_cast<u64>(idx) * col_size;
            cur_type_id = ct->component_id;
            break;
        }
        default:
            store_invalid();
            return;
        }
        if (offset64 >= kInvalidPtrOffset)
        {
            store_invalid();
            return;
        }
    }
    const u32 packed = (static_cast<u32>(base_storage) << 24) | static_cast<u32>(offset64);
    SetScalar(ec, result_id, type_id, packed);
    if (result_id != 0 && result_id < ec.id_cap)
        ec.var_index[result_id] = var_plus1;
}

void DoCompositeExtract(ExecContext& ec, u32 type_id, u32 result_id, u32 composite_id, const u32* idx_lits,
                        u32 idx_count)
{
    u32 buf[16]{};
    const u32 n = LoadOperandComponents(ec, composite_id, buf, 16);
    if (idx_count == 0 || idx_lits[0] >= n)
    {
        SetScalar(ec, result_id, type_id, 0u);
        return;
    }
    // v1 supports a single-level extract (most shaders only fetch
    // one scalar from a vec). Nested composite extracts walk
    // additional indices in idx_lits[1..] and need a richer model
    // — not in v1.
    SetScalar(ec, result_id, type_id, buf[idx_lits[0]]);
}

void DoCompositeConstruct(ExecContext& ec, u32 type_id, u32 result_id, const u32* operand_ids, u32 operand_count)
{
    // Every operand of a valid module fills at least one of the 16 components.
    // One that names no value fills none and must not keep the loop going.
    if (operand_count > 16u)
        operand_count = 16u;
    u32 buf[16]{};
    u32 cursor = 0;
    for (u32 i = 0; i < operand_count && cursor < 16; ++i)
    {
        u32 sub[16]{};
        const u32 m = LoadOperandComponents(ec, operand_ids[i], sub, 16);
        for (u32 j = 0; j < m && cursor < 16; ++j)
            buf[cursor++] = sub[j];
    }
    StoreResultComponents(ec, result_id, type_id, buf, cursor);
}

void DoVectorShuffle(ExecContext& ec, u32 type_id, u32 result_id, u32 v1_id, u32 v2_id, const u32* idx_lits,
                     u32 idx_count)
{
    u32 a[16]{}, b[16]{}, r[16]{};
    const u32 n1 = LoadOperandComponents(ec, v1_id, a, 16);
    const u32 n2 = LoadOperandComponents(ec, v2_id, b, 16);
    const u32 n = (idx_count < 16) ? idx_count : 16;
    for (u32 i = 0; i < n; ++i)
    {
        // Component literals come straight from the module. SPIR-V makes an
        // index past n1 + n2 invalid; read it (like the 0xFFFFFFFF "undef"
        // literal) as 0 rather than indexing past `b`.
        const u32 idx = idx_lits[i];
        if (idx < n1)
            r[i] = a[idx];
        else if (idx - n1 < n2)
            r[i] = b[idx - n1];
        else
            r[i] = 0;
    }
    StoreResultComponents(ec, result_id, type_id, r, n);
    if (result_id != 0 && result_id < ec.id_cap && v1_id < ec.id_cap && ec.input_loc[v1_id] != 0)
    {
        bool only_v1 = (v2_id == v1_id);
        if (!only_v1)
        {
            only_v1 = true;
            for (u32 i = 0; i < n; ++i)
            {
                if (idx_lits[i] != 0xFFFFFFFFu && idx_lits[i] >= n1)
                {
                    only_v1 = false;
                    break;
                }
            }
        }
        if (only_v1)
            ec.input_loc[result_id] = ec.input_loc[v1_id];
    }
}

void DoVectorTimesScalar(ExecContext& ec, u32 type_id, u32 result_id, u32 vec_id, u32 scalar_id)
{
    u32 v[16]{}, r[16]{};
    const u32 n = LoadOperandComponents(ec, vec_id, v, 16);
    u32 s_bits = GetScalarBits(ec, scalar_id);
    const Sf32 s = Sf32FromBits(s_bits);
    for (u32 i = 0; i < n; ++i)
        r[i] = Sf32ToBits(::duetos::core::Sf32Mul(Sf32FromBits(v[i]), s));
    StoreResultComponents(ec, result_id, type_id, r, n);
}

void DoMatrixTimesVector(ExecContext& ec, u32 type_id, u32 result_id, u32 mat_id, u32 vec_id)
{
    // Column-major matrix: mat[col][row]. Each column is a vector
    // of `rows` floats. Result = sum_over_cols(mat[col] *
    // vec[col]). v1 supports any (rows, cols) up to (4, 4).
    u32 m_data[16]{};
    u32 v_data[4]{};
    const u32 m_n = LoadOperandComponents(ec, mat_id, m_data, 16);
    const u32 v_n = LoadOperandComponents(ec, vec_id, v_data, 4);
    if (v_n == 0 || m_n == 0)
        return;
    const u32 cols = v_n;
    // At most 4 rows: `r` below is 4 words and is passed with `rows` as its count.
    const u32 rows = (m_n / cols < 4u) ? m_n / cols : 4u;
    u32 r[4]{};
    for (u32 row = 0; row < rows && row < 4; ++row)
    {
        Sf32 acc{0};
        for (u32 col = 0; col < cols && col < 4; ++col)
        {
            const Sf32 mij = Sf32FromBits(m_data[col * rows + row]);
            const Sf32 vj = Sf32FromBits(v_data[col]);
            acc = ::duetos::core::Sf32Add(acc, ::duetos::core::Sf32Mul(mij, vj));
        }
        r[row] = Sf32ToBits(acc);
    }
    StoreResultComponents(ec, result_id, type_id, r, rows);
}

void DoDot(ExecContext& ec, u32 type_id, u32 result_id, u32 a_id, u32 b_id)
{
    u32 a[16]{}, b[16]{};
    const u32 n = LoadOperandComponents(ec, a_id, a, 16);
    LoadOperandComponents(ec, b_id, b, 16);
    Sf32 acc{0};
    for (u32 i = 0; i < n; ++i)
        acc = ::duetos::core::Sf32Add(acc, ::duetos::core::Sf32Mul(Sf32FromBits(a[i]), Sf32FromBits(b[i])));
    SetScalar(ec, result_id, type_id, Sf32ToBits(acc));
}

void DoExtInst(ExecContext& ec, u32 type_id, u32 result_id, u32 sub_op, const u32* arg_ids, u32 arg_count)
{
    u32 a[16]{}, b[16]{}, c[16]{}, r[16]{};
    const u32 n = (arg_count > 0) ? LoadOperandComponents(ec, arg_ids[0], a, 16) : 0;
    const u32 n2 = (arg_count > 1) ? LoadOperandComponents(ec, arg_ids[1], b, 16) : 0;
    const u32 n3 = (arg_count > 2) ? LoadOperandComponents(ec, arg_ids[2], c, 16) : 0;
    (void)n2;
    (void)n3;
    switch (sub_op)
    {
    case kGlslSqrt:
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Sqrt(Sf32FromBits(a[i])));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslFAbs:
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Abs(Sf32FromBits(a[i])));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslSAbs:
        for (u32 i = 0; i < n; ++i)
            r[i] = ((a[i] & 0x80000000u) != 0u) ? (0u - a[i]) : a[i];
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslFloor:
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Floor(Sf32FromBits(a[i])));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslCeil:
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Ceil(Sf32FromBits(a[i])));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslFract:
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Fract(Sf32FromBits(a[i])));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslRound:
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Round(Sf32FromBits(a[i])));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslSin:
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Sin(Sf32FromBits(a[i])));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslCos:
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Cos(Sf32FromBits(a[i])));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslPow:
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Pow(Sf32FromBits(a[i]), Sf32FromBits(b[i])));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslFMin:
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Min(Sf32FromBits(a[i]), Sf32FromBits(b[i])));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslFMax:
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Max(Sf32FromBits(a[i]), Sf32FromBits(b[i])));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslFClamp:
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Clamp(Sf32FromBits(a[i]), Sf32FromBits(b[i]), Sf32FromBits(c[i])));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslFMix:
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Mix(Sf32FromBits(a[i]), Sf32FromBits(b[i]), Sf32FromBits(c[i])));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslStep:
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Step(Sf32FromBits(a[i]), Sf32FromBits(b[i])));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    case kGlslLength:
    {
        Sf32 acc{0};
        for (u32 i = 0; i < n; ++i)
        {
            const Sf32 ai = Sf32FromBits(a[i]);
            acc = ::duetos::core::Sf32Add(acc, ::duetos::core::Sf32Mul(ai, ai));
        }
        SetScalar(ec, result_id, type_id, Sf32ToBits(::duetos::core::Sf32Sqrt(acc)));
        break;
    }
    case kGlslNormalize:
    {
        Sf32 acc{0};
        for (u32 i = 0; i < n; ++i)
        {
            const Sf32 ai = Sf32FromBits(a[i]);
            acc = ::duetos::core::Sf32Add(acc, ::duetos::core::Sf32Mul(ai, ai));
        }
        const Sf32 len = ::duetos::core::Sf32Sqrt(acc);
        for (u32 i = 0; i < n; ++i)
            r[i] = Sf32ToBits(::duetos::core::Sf32Div(Sf32FromBits(a[i]), len));
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    }
    case kGlslCross:
        if (n >= 3 && n2 >= 3)
        {
            const Sf32 ax = Sf32FromBits(a[0]), ay = Sf32FromBits(a[1]), az = Sf32FromBits(a[2]);
            const Sf32 bx = Sf32FromBits(b[0]), by = Sf32FromBits(b[1]), bz = Sf32FromBits(b[2]);
            r[0] =
                Sf32ToBits(::duetos::core::Sf32Sub(::duetos::core::Sf32Mul(ay, bz), ::duetos::core::Sf32Mul(az, by)));
            r[1] =
                Sf32ToBits(::duetos::core::Sf32Sub(::duetos::core::Sf32Mul(az, bx), ::duetos::core::Sf32Mul(ax, bz)));
            r[2] =
                Sf32ToBits(::duetos::core::Sf32Sub(::duetos::core::Sf32Mul(ax, by), ::duetos::core::Sf32Mul(ay, bx)));
            StoreResultComponents(ec, result_id, type_id, r, 3);
        }
        break;
    default:
        // Unknown sub-op: zero-fill so subsequent ops see a defined
        // value (vs. uninitialized stack).
        for (u32 i = 0; i < n; ++i)
            r[i] = 0u;
        StoreResultComponents(ec, result_id, type_id, r, n);
        break;
    }
}

// Find the basic block in `prog->blocks` whose label_id matches.
i32 FindBlock(const Program* p, u32 label_id)
{
    for (u32 i = 0; i < p->block_count; ++i)
        if (p->blocks[i].label_id == label_id)
            return static_cast<i32>(i);
    return -1;
}

// --- OpFunctionCall support ------------------------------------------------
// SPIR-V helper functions are real here, not inlined-away: a call binds
// each argument to the matching OpFunctionParameter, runs the callee's
// basic blocks, and copies the callee's OpReturnValue back into the call
// result. Vulkan forbids recursion, so each function is live at most once
// on the call stack and the single shared SSA value table (ids are
// module-global and unique) needs no per-frame save/restore beyond the
// caller's control-flow cursor.

// Run a callee function to completion; returns the id of its
// OpReturnValue operand (0 for a void callee). Defined after
// ExecuteBlock; forward-declared here so the OpFunctionCall case can
// reach it.
u32 ExecuteCallee(ExecContext& ec, u32 fn_id);

// Bind one call argument to one callee parameter id.
void BindParam(ExecContext& ec, u32 param_id, u32 arg_id)
{
    const Program* p = ec.prog;
    if (param_id == 0 || param_id >= ec.id_cap || arg_id == 0 || arg_id >= ec.id_cap)
        return;
    if (p->id_kinds[arg_id] == IdKind::Variable)
    {
        // Pointer argument given as a direct OpVariable. Synthesize the
        // packed (storage_class<<24 | byte_offset) encoding that DoLoad /
        // DoStore expect for a non-Variable pointer id, so reads and
        // writes through the (IdKind::Param) parameter resolve to the
        // variable's storage. An OpAccessChain whose base is such a
        // parameter is handled by DoAccessChain's IdKind::Param branch,
        // which reads the packed storage/offset and pointee type set here.
        const VariableRecord& v = p->variables[p->id_to_index[arg_id]];
        const u32 packed = (static_cast<u32>(v.storage) << 24) | (v.storage_offset & 0x00FFFFFFu);
        ec.scalar[param_id].bits = packed;
        ec.composite_offset[param_id] = 0u;
        ec.type_of[param_id] = v.type_id;
        ec.var_index[param_id] = p->id_to_index[arg_id] + 1u;
        ec.input_loc[param_id] = 0u;
        ec.sampled_binding[param_id] = 0u;
        return;
    }
    // Value argument (scalar or composite) or an AccessChain pointer
    // already packed into the scalar slot. Params are immutable SSA
    // values, so aliasing the composite heap run is safe — the callee
    // never stores into the parameter id itself.
    ec.scalar[param_id] = ec.scalar[arg_id];
    ec.composite_offset[param_id] = ec.composite_offset[arg_id];
    ec.type_of[param_id] = ec.type_of[arg_id];
    ec.var_index[param_id] = ec.var_index[arg_id];
    ec.input_loc[param_id] = ec.input_loc[arg_id];
    ec.sampled_binding[param_id] = ec.sampled_binding[arg_id];
}

// Bind all call arguments (the words after the function id) to the
// callee's declared parameters, positionally.
void BindCallArgs(ExecContext& ec, u32 fn_id, const u32* args, u32 arg_count)
{
    const Program* p = ec.prog;
    if (fn_id >= kMaxIds || p->id_kinds[fn_id] != IdKind::Function)
        return;
    const FunctionRecord& f = p->functions[p->id_to_index[fn_id]];
    const u32 n = (arg_count < f.param_count) ? arg_count : f.param_count;
    for (u32 i = 0; i < n; ++i)
        BindParam(ec, f.params[i], args[i]);
}

// Copy a scalar-or-composite value from src_id into dst_id (the call
// result). Routes through Load/StoreOperandComponents so vec returns
// are handled the same as scalar ones.
void CopyValueId(ExecContext& ec, u32 dst_id, u32 dst_type_id, u32 src_id)
{
    u32 buf[16]{};
    const u32 n = LoadOperandComponents(ec, src_id, buf, 16);
    if (n == 0)
    {
        SetScalar(ec, dst_id, dst_type_id, 0u);
        return;
    }
    StoreResultComponents(ec, dst_id, dst_type_id, buf, n);
}

void ExecuteBlock(ExecContext& ec, u32 block_index, u32 start_instr)
{
    const Program* p = ec.prog;
    const BasicBlockRecord& bb = p->blocks[block_index];
    ec.cur_block_label = bb.label_id;
    for (u32 i = start_instr; i < bb.instr_end; ++i)
    {
        const InstructionRecord& ir = p->instructions[i];
        const u32 wc = ir.word_count;
        ec.step_count += 1u + wc / kWordsPerExtraStep;
        if (ec.step_count > kStepBudget)
        {
            ++::duetos::subsystems::graphics::internal::g_spirv_step_budget_exhausted;
            ec.failed = true;
            ec.returned = true;
            ec.jump_target = 0;
            return;
        }
        const u32* w = &p->words[ir.operands_word_offset];
        const u16 op = ir.opcode;
        const u32 tid = ir.type_id;
        const u32 rid = ir.result_id;
        switch (op)
        {
        case kOpLoad:
            if (wc >= 4)
                DoLoad(ec, tid, rid, w[3]);
            break;
        case kOpStore:
            if (wc >= 3)
                DoStore(ec, w[1], w[2]);
            break;
        case kOpAccessChain:
        {
            if (wc >= 4)
                DoAccessChain(ec, tid, rid, w[3], &w[4], wc - 4);
            break;
        }
        case kOpIAdd:
        case kOpISub:
        case kOpIMul:
        case kOpSDiv:
        case kOpUDiv:
        case kOpUMod:
        case kOpSMod:
        case kOpSRem:
        case kOpIEqual:
        case kOpINotEqual:
        case kOpULessThan:
        case kOpSLessThan:
        case kOpUGreaterThan:
        case kOpSGreaterThan:
        case kOpULessThanEqual:
        case kOpSLessThanEqual:
        case kOpUGreaterThanEqual:
        case kOpSGreaterThanEqual:
        case kOpBitwiseAnd:
        case kOpBitwiseOr:
        case kOpBitwiseXor:
        case kOpShiftLeftLogical:
        case kOpShiftRightLogical:
        case kOpShiftRightArithmetic:
        case kOpLogicalEqual:
        case kOpLogicalNotEqual:
        case kOpLogicalAnd:
        case kOpLogicalOr:
            if (wc >= 5)
                DoBinaryIntOp(ec, op, tid, rid, w[3], w[4]);
            break;
        case kOpSNegate:
        case kOpNot:
        case kOpLogicalNot:
            if (wc >= 4)
                DoBinaryIntOp(ec, op, tid, rid, w[3], w[3]);
            break;
        case kOpFAdd:
        case kOpFSub:
        case kOpFMul:
        case kOpFDiv:
        case kOpFRem:
        case kOpFMod:
        case kOpFOrdLessThan:
        case kOpFOrdGreaterThan:
        case kOpFOrdLessThanEqual:
        case kOpFOrdGreaterThanEqual:
        case kOpFOrdEqual:
        case kOpFOrdNotEqual:
            if (wc >= 5)
                DoBinaryFloatOp(ec, op, tid, rid, w[3], w[4]);
            break;
        case kOpFNegate:
            if (wc >= 4)
                DoBinaryFloatOp(ec, op, tid, rid, w[3], w[3]);
            break;
        case kOpVectorTimesScalar:
            if (wc >= 5)
                DoVectorTimesScalar(ec, tid, rid, w[3], w[4]);
            break;
        case kOpMatrixTimesVector:
            if (wc >= 5)
                DoMatrixTimesVector(ec, tid, rid, w[3], w[4]);
            break;
        case kOpDot:
            if (wc >= 5)
                DoDot(ec, tid, rid, w[3], w[4]);
            break;
        case kOpCompositeExtract:
            if (wc >= 5)
                DoCompositeExtract(ec, tid, rid, w[3], &w[4], wc - 4);
            break;
        case kOpCompositeInsert:
        {
            // Operands: (T, R, object, composite, lit*-indices).
            // Replace the indexed scalar in `composite` with
            // `object`. v0 single-level only (matches the
            // CompositeExtract limit).
            if (wc >= 6)
            {
                u32 buf[16]{};
                const u32 cn = LoadOperandComponents(ec, w[4], buf, 16);
                const u32 obj_bits = GetScalarBits(ec, w[3]);
                const u32 idx = w[5];
                if (idx < cn)
                    buf[idx] = obj_bits;
                StoreResultComponents(ec, rid, tid, buf, cn);
            }
            break;
        }
        case kOpVectorExtractDynamic:
        {
            // Operands: (T, R, vector, index-id).
            if (wc >= 5)
            {
                u32 buf[16]{};
                const u32 cn = LoadOperandComponents(ec, w[3], buf, 16);
                const u32 idx = GetScalarBits(ec, w[4]);
                SetScalar(ec, rid, tid, (idx < cn) ? buf[idx] : 0u);
            }
            break;
        }
        case kOpVectorInsertDynamic:
        {
            // Operands: (T, R, vector, component, index-id).
            if (wc >= 6)
            {
                u32 buf[16]{};
                const u32 cn = LoadOperandComponents(ec, w[3], buf, 16);
                const u32 comp = GetScalarBits(ec, w[4]);
                const u32 idx = GetScalarBits(ec, w[5]);
                if (idx < cn)
                    buf[idx] = comp;
                StoreResultComponents(ec, rid, tid, buf, cn);
            }
            break;
        }
        case kOpCompositeConstruct:
            if (wc >= 4)
                DoCompositeConstruct(ec, tid, rid, &w[3], wc - 3);
            break;
        case kOpVectorShuffle:
            if (wc >= 6)
                DoVectorShuffle(ec, tid, rid, w[3], w[4], &w[5], wc - 5);
            break;
        case kOpConvertSToF:
            if (wc >= 4)
            {
                const i32 v = static_cast<i32>(GetScalarBits(ec, w[3]));
                SetScalar(ec, rid, tid, Sf32ToBits(::duetos::core::Sf32FromI32(v)));
            }
            break;
        case kOpConvertUToF:
            if (wc >= 4)
                SetScalar(ec, rid, tid, Sf32ToBits(::duetos::core::Sf32FromU32(GetScalarBits(ec, w[3]))));
            break;
        case kOpConvertFToS:
            if (wc >= 4)
                SetScalar(ec, rid, tid,
                          static_cast<u32>(::duetos::core::Sf32ToI32(Sf32FromBits(GetScalarBits(ec, w[3])))));
            break;
        case kOpConvertFToU:
            if (wc >= 4)
            {
                // Truncate toward zero; spec says behaviour on
                // negative values is implementation-defined. The
                // Sf32 path clamps NaN to 0 and lets ordinary
                // negatives wrap through the i32-to-u32 cast.
                const Sf32 s = Sf32FromBits(GetScalarBits(ec, w[3]));
                if (::duetos::core::Sf32IsNaN(s) || ::duetos::core::Sf32IsNegative(s))
                {
                    SetScalar(ec, rid, tid, 0u);
                }
                else
                {
                    const i32 truncated = ::duetos::core::Sf32ToI32(s);
                    SetScalar(ec, rid, tid, (truncated < 0) ? 0u : static_cast<u32>(truncated));
                }
            }
            break;
        case kOpUConvert:
        case kOpSConvert:
        case kOpFConvert:
            // Width-only conversions. v0 only has 32-bit scalars
            // in the SSA value array — every "wider" or "narrower"
            // width collapses to a passthrough bit-copy. Future
            // 16-bit / 64-bit support lands when the value array
            // grows a per-id width field; until then preserving
            // bit-pattern keeps the compute paths that emit
            // implicit OpUConvert (storage-image coordinate widens,
            // etc.) functioning.
            if (wc >= 4)
                SetScalar(ec, rid, tid, GetScalarBits(ec, w[3]));
            break;
        case kOpBitcast:
            if (wc >= 4)
                SetScalar(ec, rid, tid, GetScalarBits(ec, w[3]));
            break;
        case kOpExtInst:
            // w[3] = ext-inst-set id, w[4] = sub-op, w[5..] = args.
            if (wc >= 5 && w[3] == ec.prog->ext_inst_glsl_id)
                DoExtInst(ec, tid, rid, w[4], (wc > 5) ? &w[5] : nullptr, (wc > 5) ? (wc - 5) : 0u);
            break;
        case kOpSampledImage:
            // Combines a SampledImage from an Image + Sampler.
            // Operands: (T, R, image, sampler). Propagate the image's
            // descriptor binding so OpImageSample* resolves the right
            // (set, binding) slot cleanly.
            if (wc >= 4)
            {
                SetScalar(ec, rid, tid, w[3]);
                if (rid != 0 && rid < ec.id_cap && w[3] < ec.id_cap)
                    ec.sampled_binding[rid] = ec.sampled_binding[w[3]];
            }
            break;
        case kOpImageQuerySize:
        case kOpImageQuerySizeLod:
        {
            if (wc >= 4)
            {
                u32 dset = 0;
                u32 dbind = 0;
                u32 w_dim = 0, h_dim = 0, d_dim = 0;
                if (DecodeSampledBinding(ec, w[3], &dset, &dbind))
                {
                    const u64 bound = LookupDescriptor(ec.prog, dset, dbind);
                    if (bound != 0)
                        ::duetos::subsystems::graphics::internal::QueryImageSize(bound, &w_dim, &h_dim, &d_dim,
                                                                                 ec.prog->draw_lookups);
                }
                u32 r3[3] = {w_dim, h_dim, d_dim};
                StoreResultComponents(ec, rid, tid, r3, 3);
            }
            break;
        }
        case kOpImageSampleImplicitLod:
        case kOpImageSampleExplicitLod:
        {
            // Operands: (T, R, sampled-image, coord, [ImageOperands, ...]).
            // Format-preserving 2D texture fetch via SampleImageSf32 (handles
            // RGBA8, BGRA8, RGBA8_SRGB, RGB565, R8, RGBA32F, etc. with nearest
            // & bilinear filtering and Repeat/MirroredRepeat/ClampToEdge/
            // ClampToBorder wrap modes). Unbound, out-of-range, or invalid
            // descriptor handles fail safely to opaque black (0, 0, 0, 1).
            if (wc >= 5)
            {
                u32 coord_buf[4]{};
                const u32 cn = LoadOperandComponents(ec, w[4], coord_buf, 4);
                u32 r4[4] = {0u, 0u, 0u, Sf32ToBits(::duetos::core::Sf32One())};
                u32 dset = 0;
                u32 dbind = 0;
                if (DecodeSampledBinding(ec, w[3], &dset, &dbind) && cn >= 2)
                {
                    const u64 bound = LookupDescriptor(ec.prog, dset, dbind);
                    if (bound != 0)
                    {
                        const SamplerState sampler = ResolveSampler(ec.prog, LookupSampler(ec.prog, dset, dbind));
                        (void)::duetos::subsystems::graphics::internal::SampleImageSf32(
                            bound, coord_buf[0], coord_buf[1], r4, sampler.mode_u, sampler.mode_v, sampler.filter,
                            ec.prog->draw_lookups);
                    }
                }
                StoreResultComponents(ec, rid, tid, r4, 4);
            }
            break;
        }
        case kOpImageFetch:
        case kOpImageRead:
        {
            // Unfiltered, integer-coordinate fetch from the bound image.
            // Out-of-bounds or invalid-binding reads return (0, 0, 0, 1).
            if (wc >= 5)
            {
                u32 coord_buf[4]{};
                const u32 cn = LoadOperandComponents(ec, w[4], coord_buf, 4);
                u32 r4[4] = {0, 0, 0, Sf32ToBits(::duetos::core::Sf32One())};
                u32 dset = 0;
                u32 dbind = 0;
                if (DecodeSampledBinding(ec, w[3], &dset, &dbind) && cn >= 1)
                {
                    const u64 bound = LookupDescriptor(ec.prog, dset, dbind);
                    if (bound != 0)
                    {
                        const i32 px = static_cast<i32>(coord_buf[0]);
                        const i32 py = (cn >= 2) ? static_cast<i32>(coord_buf[1]) : 0;
                        if (px >= 0 && py >= 0)
                        {
                            ::duetos::subsystems::graphics::internal::FetchTexel(
                                bound, static_cast<u32>(px), static_cast<u32>(py), r4, ec.prog->draw_lookups);
                        }
                    }
                }
                StoreResultComponents(ec, rid, tid, r4, 4);
            }
            break;
        }
        case kOpImageWrite:
        {
            // Storage-image write — no result id. Operands:
            // (image, coord, texel, [ImageOperands ...]). OOB writes and
            // invalid descriptor bindings are silently dropped per spec.
            if (wc >= 4)
            {
                u32 coord_buf[4]{};
                u32 texel_buf[4] = {0, 0, 0, Sf32ToBits(::duetos::core::Sf32One())};
                const u32 cn = LoadOperandComponents(ec, w[2], coord_buf, 4);
                (void)LoadOperandComponents(ec, w[3], texel_buf, 4);
                u32 dset = 0;
                u32 dbind = 0;
                if (DecodeSampledBinding(ec, w[1], &dset, &dbind) && cn >= 1)
                {
                    const u64 bound = LookupDescriptor(ec.prog, dset, dbind);
                    if (bound != 0)
                    {
                        const i32 px = static_cast<i32>(coord_buf[0]);
                        const i32 py = (cn >= 2) ? static_cast<i32>(coord_buf[1]) : 0;
                        if (px >= 0 && py >= 0)
                        {
                            ::duetos::subsystems::graphics::internal::WriteTexel(
                                bound, static_cast<u32>(px), static_cast<u32>(py), texel_buf, ec.prog->draw_lookups);
                        }
                    }
                }
            }
            break;
        }
        case kOpPhi:
        {
            // PairIdRefIdRef: (value, parent-label) repeated. Pick
            // the value matching `prev_block_label`.
            for (u32 k = 3; k + 1 < wc; k += 2)
            {
                if (w[k + 1] == ec.prev_block_label)
                {
                    CopyValueId(ec, rid, tid, w[k]);
                    break;
                }
            }
            break;
        }
        case kOpLoopMerge:
        case kOpSelectionMerge:
            // Control-flow structuring annotations — no exec effect.
            break;
        case kOpBranch:
            if (wc >= 2)
            {
                ec.jump_target = w[1];
                return;
            }
            break;
        case kOpBranchConditional:
            if (wc >= 4)
            {
                const u32 cond = GetScalarBits(ec, w[1]);
                ec.jump_target = (cond != 0) ? w[2] : w[3];
                return;
            }
            break;
        case kOpSelect:
        {
            // Operands: (T, R, condition, true_value, false_value).
            // GLSL `mix(a, b, bool(c))` lowers to OpSelect. v0
            // handles scalar conditions only; vector-of-bool
            // conditions need per-lane selection, deferred.
            if (wc >= 6)
            {
                const u32 cond = GetScalarBits(ec, w[3]);
                const u32 picked_id = (cond != 0) ? w[4] : w[5];
                u32 buf[16]{};
                const u32 mn = LoadOperandComponents(ec, picked_id, buf, 16);
                StoreResultComponents(ec, rid, tid, buf, mn);
            }
            break;
        }
        case kOpAny:
        {
            // Operands: (T, R, vector-of-bool). Reduces to true
            // if any lane is non-zero.
            if (wc >= 4)
            {
                u32 buf[16]{};
                const u32 mn = LoadOperandComponents(ec, w[3], buf, 16);
                u32 any_set = 0;
                for (u32 ai = 0; ai < mn; ++ai)
                    if (buf[ai] != 0)
                    {
                        any_set = 1;
                        break;
                    }
                SetScalar(ec, rid, tid, any_set);
            }
            break;
        }
        case kOpAll:
        {
            if (wc >= 4)
            {
                u32 buf[16]{};
                const u32 mn = LoadOperandComponents(ec, w[3], buf, 16);
                u32 all_set = 1;
                for (u32 ai = 0; ai < mn; ++ai)
                    if (buf[ai] == 0)
                    {
                        all_set = 0;
                        break;
                    }
                SetScalar(ec, rid, tid, all_set);
            }
            break;
        }
        case kOpKill:
            // Fragment discard. Sets both `killed` and `returned`;
            // the shader rasterizer's per-pixel loop reads the
            // ExecuteEntryPointReportKill() out-flag and skips
            // the pixel write when set. Without the killed bit the
            // hook can't distinguish "shader chose discard" from
            // "shader returned normally with output_color=0".
            ec.killed = true;
            ec.returned = true;
            ec.jump_target = 0;
            return;
        case kOpReturn:
            ec.returned = true;
            ec.jump_target = 0;
            return;
        case kOpReturnValue:
            // Record the returned value's id so an OpFunctionCall caller
            // can copy it into the call result. Operands: (value-id).
            if (wc >= 2)
                ec.return_value_id = w[1];
            ec.returned = true;
            ec.jump_target = 0;
            return;
        case kOpDPdx:
        case kOpDPdy:
        case kOpFwidth:
        case kOpDPdxFine:
        case kOpDPdyFine:
        case kOpFwidthFine:
        case kOpDPdxCoarse:
        case kOpDPdyCoarse:
        case kOpFwidthCoarse:
            if (rid != 0 && wc >= 4)
            {
                if (ec.quad_mode && ec.call_depth == 0)
                {
                    ec.paused_at_deriv = true;
                    ec.paused_deriv_op = op;
                    ec.paused_deriv_tid = tid;
                    ec.paused_deriv_rid = rid;
                    ec.paused_deriv_src_id = w[3];
                    ec.cur_instr = i + 1u;
                    return;
                }
                const u32 src_id = w[3];
                u32 comp[16]{};
                const u32 n = LoadOperandComponents(ec, src_id, comp, 16);
                u32 loc_plus1 = (src_id < ec.id_cap) ? ec.input_loc[src_id] : 0u;
                if (loc_plus1 != 0 && (loc_plus1 - 1u) < Program::kMaxInputLocations)
                {
                    const u32 loc = loc_plus1 - 1u;
                    const bool is_dx = (op == kOpDPdx || op == kOpDPdxFine || op == kOpDPdxCoarse);
                    const bool is_dy = (op == kOpDPdy || op == kOpDPdyFine || op == kOpDPdyCoarse);
                    for (u32 c = 0; c < n && c < 4; ++c)
                    {
                        if (is_dx)
                            comp[c] = ec.prog->input_ddx[loc][c];
                        else if (is_dy)
                            comp[c] = ec.prog->input_ddy[loc][c];
                        else
                            comp[c] = Sf32ToBits(::duetos::core::Sf32Add(
                                ::duetos::core::Sf32Abs(Sf32FromBits(ec.prog->input_ddx[loc][c])),
                                ::duetos::core::Sf32Abs(Sf32FromBits(ec.prog->input_ddy[loc][c]))));
                    }
                    for (u32 c = 4; c < n; ++c)
                        comp[c] = 0u;
                }
                else
                {
                    for (u32 c = 0; c < n; ++c)
                        comp[c] = 0u;
                }
                StoreResultComponents(ec, rid, tid, comp, (n > 0) ? n : 1u);
            }
            break;
        case kOpControlBarrier:
            MemoryBarrierFence();
            if (ec.cooperative_barrier && ec.call_depth == 0)
            {
                ec.paused_at_barrier = true;
                ec.cur_instr = i + 1u;
                return;
            }
            break;
        case kOpMemoryBarrier:
            MemoryBarrierFence();
            break;
        case kOpAtomicLoad:
        {
            // Operands: (T, R, pointer, scope, semantics).
            if (rid != 0 && wc >= 6u)
            {
                MemoryBarrierFence();
                const ResolvedPtr rp = ResolvePointer(ec, w[3]);
                const u32 val = (rp.read_ptr != nullptr && rp.avail_bytes >= 4u) ? ReadLeU32(rp.read_ptr) : 0u;
                SetScalar(ec, rid, tid, val);
            }
            break;
        }
        case kOpAtomicStore:
        {
            // Operands: (pointer, scope, semantics, value).
            if (wc >= 5u)
            {
                const ResolvedPtr rp = ResolvePointer(ec, w[1]);
                if (rp.write_ptr != nullptr && rp.avail_bytes >= 4u)
                    WriteLeU32(rp.write_ptr, GetScalarBits(ec, w[4]));
                MemoryBarrierFence();
            }
            break;
        }
        case kOpAtomicCompareExchange:
        {
            // Operands: (T, R, pointer, scope, equal_sem, unequal_sem, value, comparator).
            if (rid != 0 && wc >= 9u)
            {
                const ResolvedPtr rp = ResolvePointer(ec, w[3]);
                if (rp.read_ptr == nullptr || rp.write_ptr == nullptr || rp.avail_bytes < 4u)
                {
                    SetScalar(ec, rid, tid, 0u);
                    break;
                }
                const u32 old_bits = ReadLeU32(rp.read_ptr);
                SetScalar(ec, rid, tid, old_bits);
                const u32 val_bits = GetScalarBits(ec, w[7]);
                const u32 cmp_bits = GetScalarBits(ec, w[8]);
                if (old_bits == cmp_bits)
                    WriteLeU32(rp.write_ptr, val_bits);
                MemoryBarrierFence();
            }
            break;
        }
        case kOpAtomicExchange:
        case kOpAtomicIIncrement:
        case kOpAtomicIDecrement:
        case kOpAtomicIAdd:
        case kOpAtomicISub:
        case kOpAtomicSMin:
        case kOpAtomicUMin:
        case kOpAtomicSMax:
        case kOpAtomicUMax:
        case kOpAtomicAnd:
        case kOpAtomicOr:
        case kOpAtomicXor:
        {
            // RMW atomics return the OLD value from the real memory cell
            // and write back the updated value.
            // Operands: (T, R, pointer, scope, semantics, [value]).
            const u32 min_wc = (op == kOpAtomicIIncrement || op == kOpAtomicIDecrement) ? 6u : 7u;
            if (rid != 0 && wc >= min_wc)
            {
                const ResolvedPtr rp = ResolvePointer(ec, w[3]);
                if (rp.read_ptr == nullptr || rp.write_ptr == nullptr || rp.avail_bytes < 4u)
                {
                    SetScalar(ec, rid, tid, 0u);
                    break;
                }
                const u32 old_bits = ReadLeU32(rp.read_ptr);
                SetScalar(ec, rid, tid, old_bits);
                u32 new_bits = old_bits;
                const i32 ai = static_cast<i32>(old_bits);
                const u32 val_bits = (wc >= 7u) ? GetScalarBits(ec, w[6]) : 0u;
                const i32 bi = static_cast<i32>(val_bits);
                switch (op)
                {
                case kOpAtomicExchange:
                    new_bits = val_bits;
                    break;
                case kOpAtomicIIncrement:
                    new_bits = old_bits + 1u;
                    break;
                case kOpAtomicIDecrement:
                    new_bits = old_bits - 1u;
                    break;
                case kOpAtomicIAdd:
                    new_bits = old_bits + val_bits;
                    break;
                case kOpAtomicISub:
                    new_bits = old_bits - val_bits;
                    break;
                case kOpAtomicSMin:
                    new_bits = static_cast<u32>((ai < bi) ? ai : bi);
                    break;
                case kOpAtomicSMax:
                    new_bits = static_cast<u32>((ai > bi) ? ai : bi);
                    break;
                case kOpAtomicUMin:
                    new_bits = (old_bits < val_bits) ? old_bits : val_bits;
                    break;
                case kOpAtomicUMax:
                    new_bits = (old_bits > val_bits) ? old_bits : val_bits;
                    break;
                case kOpAtomicAnd:
                    new_bits = old_bits & val_bits;
                    break;
                case kOpAtomicOr:
                    new_bits = old_bits | val_bits;
                    break;
                case kOpAtomicXor:
                    new_bits = old_bits ^ val_bits;
                    break;
                default:
                    break;
                }
                WriteLeU32(rp.write_ptr, new_bits);
                MemoryBarrierFence();
            }
            break;
        }
        case kOpFunctionCall:
        {
            // Real call: bind args -> params, run the callee, copy its
            // OpReturnValue into the call result. Operands:
            // (result-type, result-id, function-id, arg0, arg1, ...).
            if (wc >= 4)
            {
                const u32 callee_fn = w[3];
                const u32 arg_count = wc - 4u;
                BindCallArgs(ec, callee_fn, &w[4], arg_count);
                const u32 ret_val_id = ExecuteCallee(ec, callee_fn);
                if (rid != 0)
                {
                    if (ret_val_id != 0)
                        CopyValueId(ec, rid, tid, ret_val_id);
                    else
                        SetScalar(ec, rid, tid, 0u); // void callee or no return value
                }
            }
            else if (rid != 0)
            {
                SetScalar(ec, rid, tid, 0u);
            }
            break;
        }
        default:
            // Unknown opcode — silently no-op. We don't abort the
            // whole shader on a single unsupported op because the
            // SPIR-V stream might contain instructions whose effect
            // doesn't matter for the visible output (e.g. an
            // unused OpExtInst with an unrecognised sub-op).
            break;
        }
    }
    // Fell off the end without a terminator — treat as Return.
    ec.returned = true;
    ec.jump_target = 0;
}

u32 ExecuteCallee(ExecContext& ec, u32 fn_id)
{
    Program* p = ec.prog;
    if (fn_id >= kMaxIds || p->id_kinds[fn_id] != IdKind::Function)
        return 0;
    const FunctionRecord& f = p->functions[p->id_to_index[fn_id]];
    if (f.bb_begin >= p->block_count || f.bb_end > p->block_count || f.bb_begin >= f.bb_end)
        return 0;

    // Bound native recursion so a self-/mutually-recursive module
    // can't overflow the kernel stack (kStepBudget bounds total
    // instructions, not stack depth). Treat over-depth as an
    // immediate void return.
    if (ec.call_depth >= kMaxCallDepth)
        return 0;
    ++ec.call_depth;

    // Save the caller's control-flow cursor; the callee reuses the
    // same shared ExecContext (SSA ids are module-unique) but its
    // block walk would otherwise clobber where the caller resumes.
    const u32 save_prev = ec.prev_block_label;
    const u32 save_cur = ec.cur_block_label;
    const u32 save_jump = ec.jump_target;
    const u32 save_retval = ec.return_value_id;

    ec.returned = false;
    ec.jump_target = 0;
    ec.return_value_id = 0;
    ec.prev_block_label = 0;
    ec.cur_block_label = 0;

    u32 cur_bb = f.bb_begin;
    while (cur_bb < f.bb_end && !ec.returned)
    {
        const u32 cur_label = p->blocks[cur_bb].label_id;
        ec.prev_block_label = ec.cur_block_label;
        ec.cur_block_label = cur_label;
        ExecuteBlock(ec, cur_bb, p->blocks[cur_bb].instr_begin);
        if (ec.returned || ec.killed)
            break;
        if (ec.jump_target == 0)
            break;
        const i32 next = FindBlock(p, ec.jump_target);
        // A callee branch must land inside the callee's own block range.
        if (next < 0 || static_cast<u32>(next) < f.bb_begin || static_cast<u32>(next) >= f.bb_end)
            break;
        ec.prev_block_label = cur_label;
        cur_bb = static_cast<u32>(next);
        ec.jump_target = 0;
    }

    const u32 ret_id = ec.return_value_id; // OpReturnValue operand, 0 for void

    // Restore the caller's cursor. ec.returned is cleared so the
    // caller's block continues after the call site; ec.killed is
    // sticky (a fragment that discarded inside a callee stays killed).
    ec.prev_block_label = save_prev;
    ec.cur_block_label = save_cur;
    ec.jump_target = save_jump;
    ec.return_value_id = save_retval;
    ec.returned = false;
    --ec.call_depth;
    return ret_id;
}

const FunctionRecord* FindEntryFunction(const Program* prog, const char* name)
{
    if (prog == nullptr || !prog->parse_ok || name == nullptr)
        return nullptr;
    u32 ep_idx = 0xFFFFFFFFu;
    for (u32 i = 0; i < prog->entry_point_count; ++i)
    {
        const EntryPointRecord& ep = prog->entry_points[i];
        u32 j = 0;
        bool match = true;
        while (ep.name[j] != '\0' && name[j] != '\0')
        {
            if (ep.name[j] != name[j])
            {
                match = false;
                break;
            }
            ++j;
        }
        if (match && ep.name[j] == name[j])
        {
            ep_idx = i;
            break;
        }
    }
    if (ep_idx == 0xFFFFFFFFu)
        return nullptr;
    const u32 fn_id = prog->entry_points[ep_idx].function_id;
    if (fn_id >= kMaxIds || prog->id_kinds[fn_id] != IdKind::Function)
        return nullptr;
    const FunctionRecord& f = prog->functions[prog->id_to_index[fn_id]];
    if (f.bb_begin >= prog->block_count || f.bb_end > prog->block_count || f.bb_begin >= f.bb_end)
        return nullptr;
    return &f;
}

void StepInvocation(ExecContext& ec, const FunctionRecord& f)
{
    const Program* prog = ec.prog;
    while (ec.cur_bb < f.bb_end && !ec.returned && !ec.killed && !ec.failed && !ec.paused_at_barrier &&
           !ec.paused_at_deriv)
    {
        const u32 cur_label = prog->blocks[ec.cur_bb].label_id;
        ExecuteBlock(ec, ec.cur_bb, ec.cur_instr);
        if (ec.returned || ec.killed || ec.failed || ec.paused_at_barrier || ec.paused_at_deriv)
            break;
        if (ec.jump_target == 0)
        {
            ec.returned = true;
            break;
        }
        const i32 next = FindBlock(prog, ec.jump_target);
        if (next < 0 || static_cast<u32>(next) >= f.bb_end)
        {
            ec.failed = true;
            ec.returned = true;
            break;
        }
        ec.prev_block_label = cur_label;
        ec.cur_bb = static_cast<u32>(next);
        ec.cur_block_label = prog->blocks[ec.cur_bb].label_id;
        ec.cur_instr = prog->blocks[ec.cur_bb].instr_begin;
        ec.jump_target = 0;
    }
}

void WriteInputBuiltinToBuf(const Program* prog, u8* buf, u32 cap, u32 builtin, const void* data, u32 byte_size)
{
    if (prog == nullptr || buf == nullptr || data == nullptr)
        return;
    for (u32 i = 0; i < prog->variable_count; ++i)
    {
        const VariableRecord& v = prog->variables[i];
        if (v.storage != StorageClass::Input || v.builtin != builtin)
            continue;
        if (v.storage_offset >= cap)
            continue;
        const u32 avail = cap - v.storage_offset;
        u32 n = (byte_size < v.byte_size) ? byte_size : v.byte_size;
        if (n > avail)
            n = avail;
        const auto* src = static_cast<const u8*>(data);
        for (u32 b = 0; b < n; ++b)
            buf[v.storage_offset + b] = src[b];
        return;
    }
}

void WriteInputLocationToBuf(const Program* prog, u8* buf, u32 cap, u32 location, const void* data, u32 byte_size)
{
    if (prog == nullptr || buf == nullptr || data == nullptr)
        return;
    for (u32 i = 0; i < prog->variable_count; ++i)
    {
        const VariableRecord& v = prog->variables[i];
        if (v.storage != StorageClass::Input || v.location != location)
            continue;
        if (v.storage_offset >= cap)
            continue;
        const u32 avail = cap - v.storage_offset;
        u32 n = (byte_size < v.byte_size) ? byte_size : v.byte_size;
        if (n > avail)
            n = avail;
        const auto* src = static_cast<const u8*>(data);
        for (u32 b = 0; b < n; ++b)
            buf[v.storage_offset + b] = src[b];
        return;
    }
}

bool ReadOutputLocationFromBuf(const Program* prog, const u8* buf, u32 cap, u32 location, void* out, u32 byte_size)
{
    if (prog == nullptr || buf == nullptr || out == nullptr)
        return false;
    for (u32 i = 0; i < prog->variable_count; ++i)
    {
        const VariableRecord& v = prog->variables[i];
        if (v.storage != StorageClass::Output || v.location != location)
            continue;
        if (v.storage_offset >= cap)
            return false;
        const u32 avail = cap - v.storage_offset;
        u32 n = (byte_size < v.byte_size) ? byte_size : v.byte_size;
        if (n > avail)
            n = avail;
        auto* dst = static_cast<u8*>(out);
        for (u32 b = 0; b < n; ++b)
            dst[b] = buf[v.storage_offset + b];
        return true;
    }
    return false;
}

} // namespace

// The OpKill result is returned per call through `out_killed`. It used to
// be a file-scope `g_last_killed` read back by `ExecuteEntryPointWasKilled()`,
// which a fragment shader on another CPU (or a task that preempted this one
// between the run and the read) could overwrite.
bool ExecuteEntryPointReportKill(Program* prog, const char* name, bool* out_killed)
{
    if (out_killed != nullptr)
        *out_killed = false;
    const FunctionRecord* f = FindEntryFunction(prog, name);
    if (f == nullptr)
        return false;
    prog->last_run_work = 0;

    ExecContext* ec_ptr = TakeExecContexts(prog, 1u, kSsaHeapBytes, /*per_invocation_storage=*/false);
    if (ec_ptr == nullptr)
        return false;

    ExecContext& ec = ec_ptr[0];
    ec.cur_bb = f->bb_begin;
    ec.cur_block_label = prog->blocks[ec.cur_bb].label_id;
    ec.cur_instr = prog->blocks[ec.cur_bb].instr_begin;

    StepInvocation(ec, *f);
    const bool ok = !ec.failed;
    const bool killed = ec.killed;
    prog->last_run_work += ec.step_count;
    ReturnExecContexts(prog, ec_ptr, 1u);

    if (!ok)
        return false;
    __atomic_fetch_add(&::duetos::subsystems::graphics::internal::g_spirv_entry_point_executions, 1u, __ATOMIC_RELAXED);
    if (out_killed != nullptr)
        *out_killed = killed;
    return true;
}

bool ExecuteEntryPoint(Program* prog, const char* name)
{
    return ExecuteEntryPointReportKill(prog, name, nullptr);
}

void BeginRuns(Program* prog)
{
    if (prog != nullptr)
        prog->keep_run_arena = true;
}

void EndRuns(Program* prog)
{
    if (prog == nullptr)
        return;
    prog->keep_run_arena = false;
    if (prog->run_arena != nullptr)
        ::duetos::mm::KFree(prog->run_arena);
    prog->run_arena = nullptr;
    prog->run_arena_lanes = 0;
}

bool ExecuteComputeWorkgroup(Program* prog, const char* name, const u32 num_workgroups[3], const u32 workgroup_id[3],
                             const u32 local_size[3])
{
    if (num_workgroups == nullptr || workgroup_id == nullptr || local_size == nullptr)
        return false;
    const FunctionRecord* f = FindEntryFunction(prog, name);
    if (f == nullptr)
        return false;

    // The seeding loops below write lx_dim * ly_dim * lz_dim contexts, so the
    // allocation must be sized from a product that cannot wrap.
    u32 dims[3] = {};
    const u32 inv_count = ResolveWorkgroupSize(local_size, dims);
    if (inv_count == 0u)
        return false;
    prog->last_run_work = 0;
    const u32 lx_dim = dims[0];
    const u32 ly_dim = dims[1];
    const u32 lz_dim = dims[2];

    // Zero workgroup-shared memory before launching this workgroup so
    // previous workgroups cannot leak stale state.
    for (u32 b = 0; b < prog->workgroup.used && b < kMaxStorageBytes; ++b)
        prog->workgroup.bytes[b] = 0u;

    ExecContext* ctxs = AllocExecContexts(prog, inv_count, kMultiSsaHeapBytes,
                                          /*need_input_override=*/true,
                                          /*need_output_override=*/false,
                                          /*need_private_override=*/true);
    if (ctxs == nullptr)
        return false;

    // Seed each invocation's isolated built-in inputs and initial cursor.
    u32 idx = 0;
    for (u32 lz = 0; lz < lz_dim; ++lz)
    {
        for (u32 ly = 0; ly < ly_dim; ++ly)
        {
            for (u32 lx = 0; lx < lx_dim; ++lx)
            {
                ExecContext& ec = ctxs[idx];
                const u32 li[3] = {lx, ly, lz};
                const u32 gi[3] = {workgroup_id[0] * lx_dim + lx, workgroup_id[1] * ly_dim + ly,
                                   workgroup_id[2] * lz_dim + lz};
                const u32 li_index = idx;
                WriteInputBuiltinToBuf(prog, ec.input_override, ec.input_override_cap, builtins::kNumWorkgroups,
                                       num_workgroups, 12u);
                WriteInputBuiltinToBuf(prog, ec.input_override, ec.input_override_cap, builtins::kWorkgroupId,
                                       workgroup_id, 12u);
                WriteInputBuiltinToBuf(prog, ec.input_override, ec.input_override_cap, builtins::kLocalInvocationId, li,
                                       12u);
                WriteInputBuiltinToBuf(prog, ec.input_override, ec.input_override_cap, builtins::kGlobalInvocationId,
                                       gi, 12u);
                WriteInputBuiltinToBuf(prog, ec.input_override, ec.input_override_cap, builtins::kLocalInvocationIndex,
                                       &li_index, 4u);
                ec.cur_bb = f->bb_begin;
                ec.cur_block_label = prog->blocks[ec.cur_bb].label_id;
                ec.cur_instr = prog->blocks[ec.cur_bb].instr_begin;
                ec.cooperative_barrier = true;
                ++idx;
            }
        }
    }

    // Cooperative lock-step barrier scheduler: every live invocation runs
    // until it either finishes or arrives at OpControlBarrier. Once every
    // active invocation has reached the barrier, flush memory and release
    // all invocations together.
    constexpr u32 kMaxBarrierRounds = 4096;
    for (u32 round = 0; round < kMaxBarrierRounds; ++round)
    {
        u32 active = 0;
        u32 at_barrier = 0;
        bool progressed = false;
        for (u32 i = 0; i < inv_count; ++i)
        {
            ExecContext& ec = ctxs[i];
            if (ec.returned || ec.failed)
                continue;
            ++active;
            if (ec.paused_at_barrier)
            {
                ++at_barrier;
                continue;
            }
            StepInvocation(ec, *f);
            progressed = true;
            if (ec.paused_at_barrier)
                ++at_barrier;
        }
        if (active == 0)
            break;
        if (at_barrier == active)
        {
            MemoryBarrierFence();
            for (u32 i = 0; i < inv_count; ++i)
            {
                if (!ctxs[i].returned && !ctxs[i].failed)
                    ctxs[i].paused_at_barrier = false;
            }
            continue;
        }
        if (!progressed)
            break;
    }

    u32 completed = 0;
    bool any_failed = false;
    for (u32 i = 0; i < inv_count; ++i)
    {
        if (ctxs[i].failed)
            any_failed = true;
        if (ctxs[i].returned && !ctxs[i].failed)
            ++completed;
        prog->last_run_work += ctxs[i].step_count;
    }
    ::duetos::mm::KFree(ctxs);

    __atomic_fetch_add(&::duetos::subsystems::graphics::internal::g_spirv_entry_point_executions, completed,
                       __ATOMIC_RELAXED);
    return (completed == inv_count) && !any_failed;
}

bool ExecuteFragmentQuad(Program* prog, const char* name, const QuadFragmentInputs inputs[4],
                         QuadFragmentOutputs outputs[4])
{
    if (inputs == nullptr || outputs == nullptr)
        return false;
    for (u32 l = 0; l < 4u; ++l)
        outputs[l] = QuadFragmentOutputs{};

    const FunctionRecord* f = FindEntryFunction(prog, name);
    if (f == nullptr)
        return false;
    prog->last_run_work = 0;

    ExecContext* lanes = TakeExecContexts(prog, 4u, kMultiSsaHeapBytes, /*per_invocation_storage=*/true);
    if (lanes == nullptr)
        return false;

    for (u32 l = 0; l < 4u; ++l)
    {
        ExecContext& ec = lanes[l];
        WriteInputBuiltinToBuf(prog, ec.input_override, ec.input_override_cap, builtins::kFragCoord,
                               inputs[l].frag_coord, 16u);
        const u32 vc = (inputs[l].varying_count < kMaxQuadVaryings) ? inputs[l].varying_count : kMaxQuadVaryings;
        for (u32 v = 0; v < vc; ++v)
        {
            const u32 comp_n = (inputs[l].varying_components[v] < kMaxQuadVaryingComponents)
                                   ? inputs[l].varying_components[v]
                                   : kMaxQuadVaryingComponents;
            WriteInputLocationToBuf(prog, ec.input_override, ec.input_override_cap, inputs[l].varying_locations[v],
                                    inputs[l].varying_data[v], comp_n * 4u);
        }
        ec.cur_bb = f->bb_begin;
        ec.cur_block_label = prog->blocks[ec.cur_bb].label_id;
        ec.cur_instr = prog->blocks[ec.cur_bb].instr_begin;
        ec.quad_mode = true;
    }

    constexpr u32 kMaxQuadRounds = 4096;
    for (u32 round = 0; round < kMaxQuadRounds; ++round)
    {
        u32 active = 0;
        u32 at_deriv = 0;
        bool progressed = false;
        for (u32 l = 0; l < 4u; ++l)
        {
            ExecContext& ec = lanes[l];
            if (ec.returned || ec.killed || ec.failed)
                continue;
            ++active;
            if (ec.paused_at_deriv)
            {
                ++at_deriv;
                continue;
            }
            StepInvocation(ec, *f);
            progressed = true;
            if (ec.paused_at_deriv)
                ++at_deriv;
        }
        if (active == 0)
            break;
        if (at_deriv == active)
        {
            // Every active lane has evaluated the operand of its derivative
            // instruction; compute real 2x2 finite differences across lanes:
            //   lane 0 = (0,0), lane 1 = (1,0), lane 2 = (0,1), lane 3 = (1,1).
            for (u32 l = 0; l < 4u; ++l)
            {
                ExecContext& ec = lanes[l];
                if (!ec.paused_at_deriv)
                    continue;
                const u16 dop = ec.paused_deriv_op;
                const u32 src_id = ec.paused_deriv_src_id;
                u32 lane_vals[4][16]{};
                u32 n = 0;
                for (u32 k = 0; k < 4u; ++k)
                {
                    const u32 kn = LoadOperandComponents(lanes[k], src_id, lane_vals[k], 16u);
                    if (kn > n)
                        n = kn;
                }
                if (n == 0)
                    n = 1;

                const bool is_coarse = (dop == kOpDPdxCoarse || dop == kOpDPdyCoarse || dop == kOpFwidthCoarse);
                const bool is_dx = (dop == kOpDPdx || dop == kOpDPdxFine || dop == kOpDPdxCoarse);
                const bool is_dy = (dop == kOpDPdy || dop == kOpDPdyFine || dop == kOpDPdyCoarse);

                // Neighbor pair selection per SPIR-V spec:
                //   Fine dPdx:   top row (0,1) -> v[1]-v[0]; bottom row (2,3) -> v[3]-v[2]
                //   Coarse dPdx: all lanes     -> v[1]-v[0]
                //   Fine dPdy:   left col (0,2)-> v[2]-v[0]; right col (1,3) -> v[3]-v[1]
                //   Coarse dPdy: all lanes     -> v[2]-v[0]
                const u32 x_lo = is_coarse ? 0u : ((l < 2u) ? 0u : 2u);
                const u32 x_hi = is_coarse ? 1u : ((l < 2u) ? 1u : 3u);
                const u32 y_lo = is_coarse ? 0u : (((l & 1u) == 0u) ? 0u : 1u);
                const u32 y_hi = is_coarse ? 2u : (((l & 1u) == 0u) ? 2u : 3u);

                u32 res[16]{};
                for (u32 c = 0; c < n && c < 16u; ++c)
                {
                    const Sf32 dx =
                        ::duetos::core::Sf32Sub(Sf32FromBits(lane_vals[x_hi][c]), Sf32FromBits(lane_vals[x_lo][c]));
                    const Sf32 dy =
                        ::duetos::core::Sf32Sub(Sf32FromBits(lane_vals[y_hi][c]), Sf32FromBits(lane_vals[y_lo][c]));
                    if (is_dx)
                        res[c] = Sf32ToBits(dx);
                    else if (is_dy)
                        res[c] = Sf32ToBits(dy);
                    else
                        res[c] = Sf32ToBits(
                            ::duetos::core::Sf32Add(::duetos::core::Sf32Abs(dx), ::duetos::core::Sf32Abs(dy)));
                }
                StoreResultComponents(ec, ec.paused_deriv_rid, ec.paused_deriv_tid, res, n);
            }
            for (u32 l = 0; l < 4u; ++l)
                lanes[l].paused_at_deriv = false;
            continue;
        }
        if (!progressed)
            break;
    }

    u32 completed = 0;
    for (u32 l = 0; l < 4u; ++l)
    {
        ExecContext& ec = lanes[l];
        outputs[l].killed = ec.killed;
        prog->last_run_work += ec.step_count;
        if (!ec.failed && (ec.returned || ec.killed))
        {
            outputs[l].ok = true;
            ++completed;
            if (!ec.killed)
            {
                outputs[l].color_bits[0] = 0u;
                outputs[l].color_bits[1] = 0u;
                outputs[l].color_bits[2] = 0u;
                outputs[l].color_bits[3] = Sf32ToBits(::duetos::core::Sf32One());
                (void)ReadOutputLocationFromBuf(prog, ec.output_override, ec.output_override_cap, 0u,
                                                outputs[l].color_bits, sizeof(outputs[l].color_bits));
            }
        }
    }
    ReturnExecContexts(prog, lanes, 4u);

    __atomic_fetch_add(&::duetos::subsystems::graphics::internal::g_spirv_entry_point_executions, completed,
                       __ATOMIC_RELAXED);
    return completed > 0;
}

} // namespace duetos::subsystems::graphics::spirv
