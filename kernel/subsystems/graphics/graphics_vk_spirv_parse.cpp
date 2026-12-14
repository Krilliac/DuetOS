#include "subsystems/graphics/graphics_vk_spirv.h"

#include "log/klog.h"

/*
 * DuetOS — SPIR-V module parser.
 *
 * Walks a SPIR-V word stream and populates the Program tables.
 * Two passes:
 *   1. First pass: scan every instruction to record each
 *      IdResult's kind (Type / Constant / Variable / Function /
 *      Label / ExtInst). Resolve all forward references this way
 *      so the second pass can dispatch on kind without lookahead.
 *   2. Second pass: build the actual records. Types resolve
 *      compositionally (TypeVector needs its TypeFloat; the
 *      first-pass kind table guarantees it's already known when
 *      we get here because SPIR-V requires types to be defined
 *      before use).
 *
 * Decorations are also applied in the second pass — OpDecorate /
 * OpMemberDecorate are walked separately after types/variables
 * are known. Order in the source stream doesn't matter for
 * decorations as long as the targets exist.
 *
 * Variable storage is assigned at parse time: each variable gets
 * a fixed offset into its storage-class heap. Loads / stores
 * resolve via `VariableRecord::storage_offset`. This sidesteps
 * an actual heap allocator for the interpreter.
 *
 * Strict bounds: every table is fixed-size. Modules that exceed
 * any cap (too many ids, too many instructions, …) are rejected
 * with `parse_ok=false` and the caller falls back to the
 * fixed-function rasterizer.
 */

namespace duetos::subsystems::graphics::spirv
{

namespace
{

// SPIR-V opcodes used by the parser. Numbers match SPIRV-Headers
// unified1/spirv.h (the canonical Khronos numbering). A handful
// are not switched on inside this TU but are kept for reference
// (they're the canonical "skip these — already handled elsewhere
// in the pipeline" set: debug strings, capability declarations).
[[maybe_unused]] constexpr u16 kOpSource = 3;
[[maybe_unused]] constexpr u16 kOpSourceExtension = 4;
[[maybe_unused]] constexpr u16 kOpName = 5;
[[maybe_unused]] constexpr u16 kOpMemberName = 6;
constexpr u16 kOpExtInstImport = 11;
[[maybe_unused]] constexpr u16 kOpExtInst = 12;
[[maybe_unused]] constexpr u16 kOpMemoryModel = 14;
constexpr u16 kOpEntryPoint = 15;
constexpr u16 kOpExecutionMode = 16;

// ExecutionMode enum values we recognise. LocalSize carries the
// compute-shader workgroup dimensions; everything else is parsed
// for entry-point inventory only.
constexpr u32 kExecutionModeLocalSize = 17;
[[maybe_unused]] constexpr u16 kOpCapability = 17;
constexpr u16 kOpTypeVoid = 19;
constexpr u16 kOpTypeBool = 20;
constexpr u16 kOpTypeInt = 21;
constexpr u16 kOpTypeFloat = 22;
constexpr u16 kOpTypeVector = 23;
constexpr u16 kOpTypeMatrix = 24;
constexpr u16 kOpTypeArray = 28;
constexpr u16 kOpTypeRuntimeArray = 29;
constexpr u16 kOpTypeStruct = 30;
constexpr u16 kOpTypePointer = 32;
constexpr u16 kOpTypeFunction = 33;
// Image / sampler / sampled-image type opcodes — accepted at parse
// time so OpImageSample* in the executor can route through the
// descriptor-set lookup path. The image-format / dimensionality
// operands are not yet honoured (v0 sampler treats every image
// as a 2D RGBA8 texture).
constexpr u16 kOpTypeImage = 25;
constexpr u16 kOpTypeSampler = 26;
constexpr u16 kOpTypeSampledImage = 27;
constexpr u16 kOpConstantTrue = 41;
constexpr u16 kOpConstantFalse = 42;
constexpr u16 kOpConstant = 43;
constexpr u16 kOpConstantComposite = 44;
constexpr u16 kOpConstantNull = 46;
constexpr u16 kOpFunction = 54;
constexpr u16 kOpFunctionParameter = 55;
constexpr u16 kOpFunctionEnd = 56;
constexpr u16 kOpVariable = 59;
constexpr u16 kOpDecorate = 71;
constexpr u16 kOpMemberDecorate = 72;
constexpr u16 kOpLabel = 248;

// Decoration enum values. Reference set covers everything we
// need to recognise; we currently apply Location, BuiltIn, and
// member Offset. Block / ArrayStride / Binding / DescriptorSet
// matter when descriptor / UBO/SSBO loads land in a future slice.
[[maybe_unused]] constexpr u32 kDecorationBlock = 2;
constexpr u32 kDecorationArrayStride = 6;
[[maybe_unused]] constexpr u32 kDecorationMatrixStride = 7;
constexpr u32 kDecorationBuiltIn = 11;
constexpr u32 kDecorationLocation = 30;
constexpr u32 kDecorationBinding = 33;
constexpr u32 kDecorationDescriptorSet = 34;
constexpr u32 kDecorationOffset = 35;

// Compare two SPIR-V LiteralString operands against a C string.
// `words` is a pointer to the first word of the string's
// payload. `max_words` bounds the comparison (so we don't run
// off the end of the operand window for a malformed string).
bool StringEqualsC(const u32* words, u32 max_words, const char* c)
{
    const u32 max_bytes = max_words * 4u;
    const auto* bytes = reinterpret_cast<const char*>(words);
    u32 i = 0;
    while (c[i] != '\0' && i < max_bytes)
    {
        if (bytes[i] != c[i])
            return false;
        ++i;
    }
    return i < max_bytes && bytes[i] == '\0';
}

void CopyString(char* dst, u32 dst_cap, const u32* src_words, u32 max_words)
{
    const u32 max_bytes = max_words * 4u;
    const auto* bytes = reinterpret_cast<const char*>(src_words);
    u32 i = 0;
    while (i + 1 < dst_cap && i < max_bytes && bytes[i] != '\0')
    {
        dst[i] = bytes[i];
        ++i;
    }
    dst[i] = '\0';
}

// Count the number of words occupied by a LiteralString starting
// at `words[0]`. The string is NUL-terminated; pads to 4 bytes.
// Returns 0 if the string runs off `max_words`.
u32 StringWordCount(const u32* words, u32 max_words)
{
    const u32 max_bytes = max_words * 4u;
    const auto* bytes = reinterpret_cast<const char*>(words);
    for (u32 i = 0; i < max_bytes; ++i)
    {
        if (bytes[i] == '\0')
            return (i / 4u) + 1u; // round up to whole word + 1 (the NUL word)
    }
    return 0;
}

// Record the kind + table index for a result id. SPIR-V requires
// every result id to be defined exactly once; a second definition
// would let `id_to_index` name a slot in a *different* table than
// the one the later passes index (e.g. a constant index up to
// kMaxConstants used against `types[kMaxTypes]`), so it rejects the
// module. Out-of-range ids are ignored, as before (callers that care
// range-check them first).
bool RegisterId(Program* p, u32 id, IdKind kind, u32 table_index)
{
    if (id == 0 || id >= kMaxIds)
        return true;
    if (p->id_kinds[id] != IdKind::None)
        return false;
    p->id_kinds[id] = kind;
    p->id_to_index[id] = table_index;
    if (id + 1u > p->id_bound)
        p->id_bound = id + 1u;
    return true;
}

// Round byte size up to 4-byte alignment for storage placement.
u32 AlignUp4(u32 n)
{
    return (n + 3u) & ~3u;
}

// Type-graph bounds. BuildTypesAndConstants only accepts composite type
// operands that name a type declared earlier in the module, so the type
// graph is a DAG. These caps also bound the work of every recursive walk
// over it (here and in the executor's ComponentCount / TypeByteSize):
//   - kMaxTypeDepth: longest composite nesting chain (stack depth).
//   - kMaxTypeWalk: node count of an unmemoised walk from one type (a
//     struct of 16 copies of a struct of 16 copies ... is a DAG, but an
//     unmemoised walk over it is exponential).
// Any byte size above kMaxTypeBytes saturates to the 0xFFFFFFFF "too
// large" sentinel the Array arm already used.
constexpr u32 kMaxTypeDepth = 16;
constexpr u32 kMaxTypeWalk = 4096;
constexpr u64 kMaxTypeBytes = 0x00FFFFFFull;
constexpr u32 kTypeSizeTooLarge = 0xFFFFFFFFu;

u32 SaturateTypeBytes(u64 n)
{
    return (n > kMaxTypeBytes) ? kTypeSizeTooLarge : static_cast<u32>(n);
}

// Resolve a type's byte size. Called after the type has been
// fully built (composite types depend on prior types being
// sized). All arithmetic is u64 and saturates to kTypeSizeTooLarge,
// so a hostile vector/array/struct cannot wrap a u32 size. The depth
// guard is belt-and-braces: BuildTypesAndConstants already rejects
// cycles and nesting deeper than kMaxTypeDepth.
u32 ComputeByteSize(Program* p, u32 type_id, u32 depth = 0)
{
    if (type_id == 0 || type_id >= kMaxIds || p->id_kinds[type_id] != IdKind::Type)
        return 0;
    if (depth > kMaxTypeDepth)
        return kTypeSizeTooLarge;
    TypeRecord& t = p->types[p->id_to_index[type_id]];
    if (t.byte_size != 0)
        return t.byte_size;
    switch (t.kind)
    {
    case TypeKind::Void:
        t.byte_size = 0;
        break;
    case TypeKind::Bool:
        t.byte_size = 4;
        break;
    case TypeKind::Int:
    case TypeKind::Float:
    {
        const u64 b = (static_cast<u64>(t.width) + 7u) / 8u;
        t.byte_size = SaturateTypeBytes((b < 4u) ? 4u : b);
        break;
    }
    case TypeKind::Vector:
    case TypeKind::Matrix:
    {
        // Matrix is column-major: `component_id` is the column-vector type and
        // `component_count` the column count, so size = column_count * column_size.
        const u64 elem = ComputeByteSize(p, t.component_id, depth + 1u);
        t.byte_size = SaturateTypeBytes(elem * static_cast<u64>(t.component_count));
        break;
    }
    case TypeKind::Array:
    {
        if (t.is_runtime_array)
        {
            t.byte_size = 0;
            break;
        }
        const u32 elem_size = (t.array_stride != 0) ? t.array_stride : ComputeByteSize(p, t.component_id, depth + 1u);
        t.byte_size = SaturateTypeBytes(static_cast<u64>(elem_size) * static_cast<u64>(t.component_count));
        break;
    }
    case TypeKind::Struct:
    {
        u64 sz = 0;
        for (u32 i = 0; i < t.member_count; ++i)
        {
            const u64 ms = ComputeByteSize(p, t.members[i], depth + 1u);
            const u64 effective = (t.member_offsets[i] != 0) ? t.member_offsets[i] + ms : sz + ms;
            if (effective > sz)
                sz = effective;
            else
                sz += ms;
        }
        t.byte_size = SaturateTypeBytes((sz + 3u) & ~3ull);
        break;
    }
    case TypeKind::Pointer:
        t.byte_size = 4; // pointer-as-id sized for the interpreter
        break;
    case TypeKind::Function:
        t.byte_size = 0;
        break;
    case TypeKind::Image:
    case TypeKind::Sampler:
    case TypeKind::SampledImage:
        // Opaque to the data path - the executor doesn't load/store
        // these directly. Reserve 4 bytes so a Pointer to one of
        // these still has a defined size and AccessChain doesn't
        // divide by zero.
        t.byte_size = 4;
        break;
    }
    return t.byte_size;
}

// Assign a fresh offset for `var` in its storage heap and bump
// `used`. Returns true on success, false if the heap would overflow.
bool AssignStorage(Program* p, VariableRecord& var)
{
    StorageHeap* h = nullptr;
    switch (var.storage)
    {
    case StorageClass::Input:
        h = &p->input;
        break;
    case StorageClass::Output:
        h = &p->output;
        break;
    case StorageClass::UniformConstant:
        h = &p->uniform_constant;
        break;
    case StorageClass::Uniform:
        h = &p->uniform;
        break;
    case StorageClass::Workgroup:
        p->has_workgroup_storage = true;
        h = &p->workgroup;
        break;
    case StorageClass::StorageBuffer:
        // SSBOs are backed directly by descriptor_rw_data[] / descriptor_data[],
        // never copied into the fixed 4 KiB per-storage heap.
        var.storage_offset = 0;
        return true;
    case StorageClass::PushConstant:
        h = &p->push_constant;
        break;
    case StorageClass::Private:
    case StorageClass::Function: // for v1 Function storage is treated as Private (no recursion)
        h = &p->private_storage;
        break;
    }
    if (h == nullptr)
        return false;
    if (var.byte_size > kMaxStorageBytes)
    {
        // UBOs bound via descriptor_data[] are read directly from their
        // host-visible VkBuffer backing rather than copied into the fixed
        // uniform heap, so large UBO declarations (e.g. uniform arrays)
        // must still succeed parsing cleanly.
        if (var.storage == StorageClass::Uniform)
        {
            var.storage_offset = 0;
            return true;
        }
        return false;
    }
    const u32 size = AlignUp4(var.byte_size);
    if (size > kMaxStorageBytes || h->used > kMaxStorageBytes - size)
    {
        if (var.storage == StorageClass::Uniform)
        {
            var.storage_offset = 0;
            return true;
        }
        return false;
    }
    var.storage_offset = h->used;
    h->used += size;
    // Zero-initialise the slot so undefined SPIR-V "default" reads
    // return zero (not stack-garbage).
    for (u32 i = 0; i < size; ++i)
        h->bytes[var.storage_offset + i] = 0u;
    return true;
}

// Walk every instruction and pre-record the IdKind for the
// instruction's IdResult. Builds the id table the second pass
// relies on to resolve operands without lookahead.
bool FirstPassScan(Program* p)
{
    u32 i = 5; // skip header
    u32 next_type_idx = 0;
    u32 next_const_idx = 0;
    u32 next_var_idx = 0;
    u32 next_func_idx = 0;
    while (i < p->word_count)
    {
        const u32 w0 = p->words[i];
        const u32 wc = w0 >> 16;
        const u16 op = static_cast<u16>(w0 & 0xFFFFu);
        if (wc == 0 || wc > p->word_count - i)
            return false;
        switch (op)
        {
        case kOpTypeVoid:
        case kOpTypeBool:
        case kOpTypeInt:
        case kOpTypeFloat:
        case kOpTypeVector:
        case kOpTypeMatrix:
        case kOpTypeArray:
        case kOpTypeRuntimeArray:
        case kOpTypeStruct:
        case kOpTypePointer:
        case kOpTypeFunction:
        case kOpTypeImage:
        case kOpTypeSampler:
        case kOpTypeSampledImage:
            if (wc < 2 || next_type_idx >= kMaxTypes || p->words[i + 1] == 0 || p->words[i + 1] >= kMaxIds)
                return false;
            if (!RegisterId(p, p->words[i + 1], IdKind::Type, next_type_idx++))
                return false;
            break;
        case kOpConstantTrue:
        case kOpConstantFalse:
        case kOpConstant:
        case kOpConstantComposite:
        case kOpConstantNull:
            if (wc < 3 || next_const_idx >= kMaxConstants || p->words[i + 2] == 0 || p->words[i + 2] >= kMaxIds)
                return false;
            if (!RegisterId(p, p->words[i + 2], IdKind::Constant, next_const_idx++))
                return false;
            break;
        case kOpVariable:
            if (wc < 4 || next_var_idx >= kMaxVariables || p->words[i + 2] == 0 || p->words[i + 2] >= kMaxIds)
                return false;
            if (!RegisterId(p, p->words[i + 2], IdKind::Variable, next_var_idx++))
                return false;
            break;
        case kOpFunction:
            if (wc < 3 || next_func_idx >= kMaxFunctions || p->words[i + 2] == 0 || p->words[i + 2] >= kMaxIds)
                return false;
            if (!RegisterId(p, p->words[i + 2], IdKind::Function, next_func_idx++))
                return false;
            break;
        case kOpFunctionParameter:
            if (wc < 3)
                return false;
            if (!RegisterId(p, p->words[i + 2], IdKind::Param, 0))
                return false;
            break;
        case kOpLabel:
            if (wc < 2)
                return false;
            if (!RegisterId(p, p->words[i + 1], IdKind::Label, 0))
                return false;
            break;
        case kOpExtInstImport:
            if (wc < 3)
                return false;
            if (!RegisterId(p, p->words[i + 1], IdKind::ExtInst, 0))
                return false;
            if (StringEqualsC(&p->words[i + 2], wc - 2, "GLSL.std.450"))
                p->ext_inst_glsl_id = p->words[i + 1];
            break;
        default:
            break;
        }
        i += wc;
    }
    p->type_count = next_type_idx;
    p->constant_count = next_const_idx;
    p->variable_count = next_var_idx;
    p->function_count = next_func_idx;
    return true;
}

// A composite type's operand must name a type declared earlier in the
// stream. FirstPassScan hands out type-table indices in stream order, so
// "declared earlier" is "smaller index": this rejects self references
// (index == cur_index) and forward references (index > cur_index), which
// keeps the type graph a DAG and every recursive walk over it finite.
// SPIR-V only permits forward type references through OpTypeForwardPointer,
// which this parser does not accept. Pointer pointees stay unchecked: no
// size / component-count walk follows a Pointer.
bool IsEarlierType(const Program* p, u32 id, u32 cur_index)
{
    return id != 0 && id < kMaxIds && p->id_kinds[id] == IdKind::Type && p->id_to_index[id] < cur_index;
}

TypeKind KindOfType(const Program* p, u32 id)
{
    return p->types[p->id_to_index[id]].kind;
}

// Record the nesting depth and unmemoised walk size of the composite at
// type index `idx` (operands already accepted by IsEarlierType) and enforce
// kMaxTypeDepth / kMaxTypeWalk. Entries for non-composite types stay 0 and
// count as 1 (a leaf: no walk recurses past a scalar, Pointer, Image, ...).
bool RecordTypeShape(const Program* p, u32 idx, u8* depth, u16* walk)
{
    const TypeRecord& t = p->types[idx];
    u32 d = 1;
    u32 w = 1;
    const auto child = [&](u32 child_id)
    {
        const u32 c = p->id_to_index[child_id];
        const u32 cd = (depth[c] != 0) ? depth[c] : 1u;
        const u32 cw = (walk[c] != 0) ? walk[c] : 1u;
        if (cd + 1u > d)
            d = cd + 1u;
        w += cw;
    };
    if (t.kind == TypeKind::Struct)
    {
        for (u32 m = 0; m < t.member_count; ++m)
        {
            child(t.members[m]);
            if (w > kMaxTypeWalk)
                return false;
        }
    }
    else
    {
        child(t.component_id);
    }
    if (d > kMaxTypeDepth || w > kMaxTypeWalk)
        return false;
    depth[idx] = static_cast<u8>(d);
    walk[idx] = static_cast<u16>(w);
    return true;
}

bool BuildTypesAndConstants(Program* p)
{
    // Per-type nesting depth / walk size for RecordTypeShape, indexed like
    // `p->types` (768 bytes of stack; FirstPassScan bounds indices).
    u8 type_depth[kMaxTypes] = {};
    u16 type_walk[kMaxTypes] = {};
    static_assert(kMaxTypeDepth <= 0xFFu && kMaxTypeWalk <= 0xFFFFu, "shape tables are u8 / u16");
    u32 i = 5;
    while (i < p->word_count)
    {
        const u32 w0 = p->words[i];
        const u32 wc = w0 >> 16;
        const u16 op = static_cast<u16>(w0 & 0xFFFFu);
        switch (op)
        {
        case kOpTypeVoid:
        {
            TypeRecord& t = p->types[p->id_to_index[p->words[i + 1]]];
            t.kind = TypeKind::Void;
            break;
        }
        case kOpTypeBool:
        {
            TypeRecord& t = p->types[p->id_to_index[p->words[i + 1]]];
            t.kind = TypeKind::Bool;
            t.width = 1;
            break;
        }
        case kOpTypeInt:
        {
            if (wc < 4)
                return false;
            TypeRecord& t = p->types[p->id_to_index[p->words[i + 1]]];
            t.kind = TypeKind::Int;
            t.width = p->words[i + 2];
            t.signedness = p->words[i + 3];
            break;
        }
        case kOpTypeFloat:
        {
            if (wc < 3)
                return false;
            TypeRecord& t = p->types[p->id_to_index[p->words[i + 1]]];
            t.kind = TypeKind::Float;
            t.width = p->words[i + 2];
            break;
        }
        case kOpTypeVector:
        {
            if (wc < 4)
                return false;
            const u32 idx = p->id_to_index[p->words[i + 1]];
            TypeRecord& t = p->types[idx];
            t.kind = TypeKind::Vector;
            t.component_id = p->words[i + 2];
            t.component_count = p->words[i + 3];
            // Vulkan SPIR-V vectors have 2..4 components (8 and 16 need the
            // Kernel-only Vector16 capability) of an earlier scalar type. An
            // unchecked count wraps the executor's u32 composite sizing.
            if (t.component_count < 2u || t.component_count > 4u || !IsEarlierType(p, t.component_id, idx))
                return false;
            const TypeKind ck = KindOfType(p, t.component_id);
            if (ck != TypeKind::Bool && ck != TypeKind::Int && ck != TypeKind::Float)
                return false;
            if (!RecordTypeShape(p, idx, type_depth, type_walk))
                return false;
            break;
        }
        case kOpTypeMatrix:
        {
            if (wc < 4)
                return false;
            const u32 idx = p->id_to_index[p->words[i + 1]];
            TypeRecord& t = p->types[idx];
            t.kind = TypeKind::Matrix;
            t.component_id = p->words[i + 2];
            t.component_count = p->words[i + 3];
            // 2..4 columns, each an earlier float vector (SPIR-V OpTypeMatrix).
            if (t.component_count < 2u || t.component_count > 4u || !IsEarlierType(p, t.component_id, idx))
                return false;
            const TypeRecord& col = p->types[p->id_to_index[t.component_id]];
            if (col.kind != TypeKind::Vector || KindOfType(p, col.component_id) != TypeKind::Float)
                return false;
            if (!RecordTypeShape(p, idx, type_depth, type_walk))
                return false;
            break;
        }
        case kOpTypeArray:
        {
            if (wc < 4)
                return false;
            const u32 idx = p->id_to_index[p->words[i + 1]];
            TypeRecord& t = p->types[idx];
            t.kind = TypeKind::Array;
            t.is_runtime_array = false;
            t.component_id = p->words[i + 2];
            // OpTypeArray's length is an id pointing at an OpConstant of int type.
            const u32 len_id = p->words[i + 3];
            if (len_id >= kMaxIds || p->id_kinds[len_id] != IdKind::Constant)
                return false;
            ConstantRecord& c = p->constants[p->id_to_index[len_id]];
            if (c.components[0].bits == 0u)
                return false;
            t.component_count = c.components[0].bits;
            if (!IsEarlierType(p, t.component_id, idx) || !RecordTypeShape(p, idx, type_depth, type_walk))
                return false;
            break;
        }
        case kOpTypeRuntimeArray:
        {
            if (wc < 3)
                return false;
            const u32 idx = p->id_to_index[p->words[i + 1]];
            TypeRecord& t = p->types[idx];
            t.kind = TypeKind::Array;
            t.is_runtime_array = true;
            t.component_id = p->words[i + 2];
            t.component_count = 0; // runtime-sized; bounds checked against descriptor_data_size
            if (!IsEarlierType(p, t.component_id, idx) || !RecordTypeShape(p, idx, type_depth, type_walk))
                return false;
            break;
        }
        case kOpTypeStruct:
        {
            const u32 idx = p->id_to_index[p->words[i + 1]];
            TypeRecord& t = p->types[idx];
            t.kind = TypeKind::Struct;
            t.member_count = wc - 2;
            if (t.member_count > 16)
                t.member_count = 16;
            for (u32 m = 0; m < t.member_count; ++m)
            {
                t.members[m] = p->words[i + 2 + m];
                if (!IsEarlierType(p, t.members[m], idx))
                    return false;
            }
            for (u32 m = 0; m < 16; ++m)
                t.member_builtins[m] = 0xFFFFFFFFu;
            if (!RecordTypeShape(p, idx, type_depth, type_walk))
                return false;
            break;
        }
        case kOpTypePointer:
        {
            if (wc < 4)
                return false;
            TypeRecord& t = p->types[p->id_to_index[p->words[i + 1]]];
            t.kind = TypeKind::Pointer;
            t.ptr_class = static_cast<StorageClass>(p->words[i + 2]);
            t.component_id = p->words[i + 3];
            break;
        }
        case kOpTypeFunction:
        {
            if (wc < 3)
                return false;
            TypeRecord& t = p->types[p->id_to_index[p->words[i + 1]]];
            t.kind = TypeKind::Function;
            t.return_id = p->words[i + 2];
            t.param_count = wc - 3;
            if (t.param_count > 8)
                t.param_count = 8;
            for (u32 m = 0; m < t.param_count; ++m)
                t.params[m] = p->words[i + 3 + m];
            break;
        }
        case kOpTypeImage:
        {
            // OpTypeImage operands: (result, sampled-type, Dim,
            // Depth, Arrayed, MS, Sampled, Image-Format, ...).
            // For v0 we record only the kind; the executor
            // routes any sample through a single 2D-RGBA8 path.
            TypeRecord& t = p->types[p->id_to_index[p->words[i + 1]]];
            t.kind = TypeKind::Image;
            t.component_id = (wc > 2) ? p->words[i + 2] : 0;
            break;
        }
        case kOpTypeSampler:
        {
            TypeRecord& t = p->types[p->id_to_index[p->words[i + 1]]];
            t.kind = TypeKind::Sampler;
            break;
        }
        case kOpTypeSampledImage:
        {
            // Operands: (result, image-type-id).
            TypeRecord& t = p->types[p->id_to_index[p->words[i + 1]]];
            t.kind = TypeKind::SampledImage;
            t.component_id = (wc > 2) ? p->words[i + 2] : 0;
            break;
        }
        case kOpConstantTrue:
        case kOpConstantFalse:
        {
            ConstantRecord& c = p->constants[p->id_to_index[p->words[i + 2]]];
            c.type_id = p->words[i + 1];
            c.component_count = 1;
            c.components[0].bits = (op == kOpConstantTrue) ? 1u : 0u;
            break;
        }
        case kOpConstant:
        {
            if (wc < 4)
                return false;
            ConstantRecord& c = p->constants[p->id_to_index[p->words[i + 2]]];
            c.type_id = p->words[i + 1];
            c.component_count = 1;
            c.components[0].bits = p->words[i + 3];
            break;
        }
        case kOpConstantComposite:
        {
            ConstantRecord& c = p->constants[p->id_to_index[p->words[i + 2]]];
            c.type_id = p->words[i + 1];
            const u32 n = wc - 3;
            c.component_count = (n > 16) ? 16 : n;
            for (u32 m = 0; m < c.component_count; ++m)
            {
                const u32 child_id = p->words[i + 3 + m];
                if (child_id >= kMaxIds || p->id_kinds[child_id] != IdKind::Constant)
                    return false;
                ConstantRecord& cc = p->constants[p->id_to_index[child_id]];
                // Composite of scalars: copy the scalar bits. For
                // composite-of-vector we copy the first component
                // (good enough for v1 — caller can still walk
                // the constant table directly).
                c.components[m].bits = cc.components[0].bits;
            }
            break;
        }
        case kOpConstantNull:
        {
            ConstantRecord& c = p->constants[p->id_to_index[p->words[i + 2]]];
            c.type_id = p->words[i + 1];
            c.component_count = 1;
            c.components[0].bits = 0u;
            break;
        }
        default:
            break;
        }
        i += wc;
    }
    return true;
}

bool BuildVariablesAndEntries(Program* p)
{
    u32 i = 5;
    u32 ep_idx = 0;
    while (i < p->word_count)
    {
        const u32 w0 = p->words[i];
        const u32 wc = w0 >> 16;
        const u16 op = static_cast<u16>(w0 & 0xFFFFu);
        switch (op)
        {
        case kOpVariable:
        {
            VariableRecord& v = p->variables[p->id_to_index[p->words[i + 2]]];
            v.type_id = p->words[i + 1];
            v.storage = static_cast<StorageClass>(p->words[i + 3]);
            v.initializer_id = (wc >= 5) ? p->words[i + 4] : 0u;
            v.location = 0xFFFFFFFFu;
            v.builtin = 0xFFFFFFFFu;
            v.descriptor_set = 0xFFFFFFFFu;
            v.descriptor_binding = 0xFFFFFFFFu;
            // Pointee type -> byte size.
            if (v.type_id < kMaxIds && p->id_kinds[v.type_id] == IdKind::Type)
            {
                const TypeRecord& tr = p->types[p->id_to_index[v.type_id]];
                if (tr.kind == TypeKind::Pointer)
                    v.byte_size = ComputeByteSize(p, tr.component_id);
                else
                    v.byte_size = ComputeByteSize(p, v.type_id);
            }
            if (v.byte_size == 0)
                v.byte_size = 4;
            if (!AssignStorage(p, v))
                return false;
            break;
        }
        case kOpEntryPoint:
        {
            if (wc < 4 || ep_idx >= kMaxEntryPoints)
                return false;
            EntryPointRecord& ep = p->entry_points[ep_idx++];
            ep.execution_model = p->words[i + 1];
            ep.function_id = p->words[i + 2];
            // String operand starts at i+3.
            const u32 max_str_words = wc - 3;
            const u32 nw = StringWordCount(&p->words[i + 3], max_str_words);
            if (nw == 0)
                return false;
            CopyString(ep.name, sizeof(ep.name), &p->words[i + 3], nw);
            const u32 iface_start = i + 3 + nw;
            const u32 iface_end = i + wc;
            const u32 iface_n = (iface_start < iface_end) ? iface_end - iface_start : 0u;
            ep.interface_count = (iface_n > 16) ? 16 : iface_n;
            for (u32 j = 0; j < ep.interface_count; ++j)
                ep.interface_ids[j] = p->words[iface_start + j];
            ep.local_size_x = 1;
            ep.local_size_y = 1;
            ep.local_size_z = 1;
            break;
        }
        case kOpExecutionMode:
        {
            // Operands: (entry-id, execution-mode, lit*). We only
            // act on LocalSize (3 literals: x, y, z); other modes
            // are recorded for stats by the existing parse counter
            // but ignored here.
            if (wc < 3)
                break;
            const u32 entry_id = p->words[i + 1];
            const u32 mode = p->words[i + 2];
            if (mode != kExecutionModeLocalSize || wc < 6)
                break;
            // LocalSize is guest-chosen and later sizes the per-invocation
            // context array. Every dimension must be 1..kMaxWorkgroupInvocations
            // (the interpreter's workgroup limit); the product is checked
            // overflow-safely at dispatch by ResolveWorkgroupSize.
            for (u32 d = 3; d < 6; ++d)
            {
                if (p->words[i + d] == 0u || p->words[i + d] > kMaxWorkgroupInvocations)
                    return false;
            }
            for (u32 e = 0; e < ep_idx; ++e)
            {
                if (p->entry_points[e].function_id == entry_id)
                {
                    p->entry_points[e].local_size_x = p->words[i + 3];
                    p->entry_points[e].local_size_y = p->words[i + 4];
                    p->entry_points[e].local_size_z = p->words[i + 5];
                    break;
                }
            }
            break;
        }
        default:
            break;
        }
        i += wc;
    }
    p->entry_point_count = ep_idx;
    return true;
}

void ApplyTypeDecorations(Program* p)
{
    u32 i = 5;
    while (i < p->word_count)
    {
        const u32 w0 = p->words[i];
        const u32 wc = w0 >> 16;
        const u16 op = static_cast<u16>(w0 & 0xFFFFu);
        if (op == kOpDecorate && wc >= 4)
        {
            const u32 target = p->words[i + 1];
            const u32 decoration = p->words[i + 2];
            if (target < kMaxIds && p->id_kinds[target] == IdKind::Type && decoration == kDecorationArrayStride)
            {
                TypeRecord& t = p->types[p->id_to_index[target]];
                t.array_stride = p->words[i + 3];
            }
        }
        else if (op == kOpMemberDecorate && wc >= 5)
        {
            const u32 target = p->words[i + 1];
            const u32 member = p->words[i + 2];
            const u32 decoration = p->words[i + 3];
            if (target < kMaxIds && p->id_kinds[target] == IdKind::Type && member < 16)
            {
                TypeRecord& t = p->types[p->id_to_index[target]];
                if (decoration == kDecorationOffset)
                    t.member_offsets[member] = p->words[i + 4];
                else if (decoration == kDecorationBuiltIn)
                    t.member_builtins[member] = p->words[i + 4];
            }
        }
        i += wc;
    }
}

void ApplyDecorations(Program* p)
{
    u32 i = 5;
    while (i < p->word_count)
    {
        const u32 w0 = p->words[i];
        const u32 wc = w0 >> 16;
        const u16 op = static_cast<u16>(w0 & 0xFFFFu);
        if (op == kOpDecorate && wc >= 3)
        {
            const u32 target = p->words[i + 1];
            const u32 decoration = p->words[i + 2];
            if (target < kMaxIds && p->id_kinds[target] == IdKind::Variable)
            {
                VariableRecord& v = p->variables[p->id_to_index[target]];
                if (decoration == kDecorationLocation && wc >= 4)
                    v.location = p->words[i + 3];
                else if (decoration == kDecorationBuiltIn && wc >= 4)
                    v.builtin = p->words[i + 3];
                else if (decoration == kDecorationDescriptorSet && wc >= 4)
                    v.descriptor_set = p->words[i + 3];
                else if (decoration == kDecorationBinding && wc >= 4)
                    v.descriptor_binding = p->words[i + 3];
            }
            else if (target < kMaxIds && p->id_kinds[target] == IdKind::Type && decoration == kDecorationArrayStride &&
                     wc >= 4)
            {
                TypeRecord& t = p->types[p->id_to_index[target]];
                t.array_stride = p->words[i + 3];
            }
        }
        else if (op == kOpMemberDecorate && wc >= 4)
        {
            const u32 target = p->words[i + 1];
            const u32 member = p->words[i + 2];
            const u32 decoration = p->words[i + 3];
            if (target < kMaxIds && p->id_kinds[target] == IdKind::Type)
            {
                TypeRecord& t = p->types[p->id_to_index[target]];
                if (decoration == kDecorationOffset && wc >= 5 && member < 16)
                    t.member_offsets[member] = p->words[i + 4];
            }
        }
        i += wc;
    }
}

bool BuildFunctionsAndInstructions(Program* p)
{
    u32 i = 5;
    u32 fn_idx = 0;
    u32 cur_fn = 0xFFFFFFFFu;
    u32 cur_bb_label = 0;
    u32 cur_bb_first_instr = 0;
    bool in_bb = false;
    while (i < p->word_count)
    {
        const u32 w0 = p->words[i];
        const u32 wc = w0 >> 16;
        const u16 op = static_cast<u16>(w0 & 0xFFFFu);
        switch (op)
        {
        case kOpFunction:
        {
            if (fn_idx >= kMaxFunctions)
                return false;
            FunctionRecord& f = p->functions[fn_idx];
            f.result_id = p->words[i + 2];
            f.type_id = p->words[i + 1];
            f.param_count = 0;
            f.bb_begin = p->block_count;
            cur_fn = fn_idx;
            ++fn_idx;
            break;
        }
        case kOpFunctionParameter:
        {
            if (cur_fn == 0xFFFFFFFFu)
                return false;
            FunctionRecord& f = p->functions[cur_fn];
            if (f.param_count >= 8)
                return false;
            f.params[f.param_count++] = p->words[i + 2];
            break;
        }
        case kOpFunctionEnd:
        {
            if (cur_fn == 0xFFFFFFFFu)
                return false;
            // Close any in-flight basic block.
            if (in_bb)
            {
                if (p->block_count >= kMaxBasicBlocks)
                    return false;
                BasicBlockRecord& bb = p->blocks[p->block_count++];
                bb.label_id = cur_bb_label;
                bb.instr_begin = cur_bb_first_instr;
                bb.instr_end = p->instruction_count;
                in_bb = false;
            }
            FunctionRecord& f = p->functions[cur_fn];
            f.bb_end = p->block_count;
            cur_fn = 0xFFFFFFFFu;
            break;
        }
        case kOpLabel:
        {
            // Start a new basic block. Close the prior one first
            // (a basic block always ends with a terminator, but we
            // close defensively in case the module is non-canonical).
            if (in_bb)
            {
                if (p->block_count >= kMaxBasicBlocks)
                    return false;
                BasicBlockRecord& bb = p->blocks[p->block_count++];
                bb.label_id = cur_bb_label;
                bb.instr_begin = cur_bb_first_instr;
                bb.instr_end = p->instruction_count;
            }
            cur_bb_label = p->words[i + 1];
            cur_bb_first_instr = p->instruction_count;
            in_bb = true;
            break;
        }
        default:
        {
            // Skip module-level instructions (capability,
            // extension, types, constants, decorations, names,
            // sources, entry points, execution modes, variables,
            // functions). Only instructions INSIDE a basic block
            // (between OpLabel and the block terminator) get
            // recorded as executable.
            if (in_bb)
            {
                if (p->instruction_count >= kMaxInstructions)
                    return false;
                InstructionRecord& ir = p->instructions[p->instruction_count++];
                ir.opcode = op;
                ir.word_count = static_cast<u16>(wc);
                ir.operands_word_offset = i;
                // For every opcode that takes the (type, result) prelude
                // — the overwhelming majority of arithmetic / memory /
                // composite / extension instructions — words[i+1] and
                // words[i+2] are exactly those slots. The executor only
                // reads `type_id` / `result_id` for ops where the prelude
                // is meaningful (the switch case knows), so eagerly
                // copying the bytes is safe even for the handful of ops
                // (OpStore, OpBranch, OpBranchConditional, OpReturnValue)
                // whose word[1] / word[2] mean something different —
                // their cases use the operand words directly via
                // `operands_word_offset` and never look at the prelude
                // fields.
                ir.type_id = (wc >= 2) ? p->words[i + 1] : 0;
                ir.result_id = (wc >= 3) ? p->words[i + 2] : 0;
                if (ir.result_id < kMaxIds && ir.result_id + 1u > p->id_bound)
                    p->id_bound = ir.result_id + 1u;
                // Flag modules containing screen-space derivative ops (OpDPdx..OpFwidthCoarse)
                // so the fragment rasterizer routes them through 2x2-quad execution.
                if (op >= 207u && op <= 215u)
                    p->has_derivatives = true;
                // Validate and flag workgroup/memory barriers and integer atomics.
                if (op == 224u) // OpControlBarrier
                {
                    if (wc < 4u)
                        return false;
                    p->has_barriers = true;
                }
                else if (op == 225u) // OpMemoryBarrier
                {
                    if (wc < 3u)
                        return false;
                    p->has_barriers = true;
                }
                else if (op == 227u || op == 232u || op == 233u) // OpAtomicLoad / IIncrement / IDecrement
                {
                    if (wc < 6u)
                        return false;
                    p->has_atomics = true;
                }
                else if (op == 228u) // OpAtomicStore
                {
                    if (wc < 5u)
                        return false;
                    p->has_atomics = true;
                }
                else if (op == 230u) // OpAtomicCompareExchange
                {
                    if (wc < 9u)
                        return false;
                    p->has_atomics = true;
                }
                else if (op == 229u || (op >= 234u && op <= 242u)) // Exchange/IAdd/ISub/SMin/UMin/SMax/UMax/And/Or/Xor
                {
                    if (wc < 7u)
                        return false;
                    p->has_atomics = true;
                }
            }
            break;
        }
        }
        i += wc;
    }
    return true;
}

} // namespace

bool Parse(const u32* words, u32 word_count, Program* prog)
{
    if (prog == nullptr || words == nullptr || word_count < 5)
        return false;
    if (words[0] != 0x07230203u)
        return false;
    // Zero everything; `Program` is plain-old-data.
    auto* bytes = reinterpret_cast<u8*>(prog);
    for (u64 i = 0; i < sizeof(Program); ++i)
        bytes[i] = 0u;
    prog->words = words;
    prog->word_count = word_count;
    prog->id_bound = (words[3] > 0u) ? words[3] : 1u;
    if (prog->id_bound > kMaxIds)
        prog->id_bound = kMaxIds;
    for (u32 i = 0; i < kMaxIds; ++i)
        prog->id_kinds[i] = IdKind::None;

    if (!FirstPassScan(prog))
        return false;
    if (!BuildTypesAndConstants(prog))
        return false;
    ApplyTypeDecorations(prog);
    if (!BuildVariablesAndEntries(prog))
        return false;
    ApplyDecorations(prog);
    if (!BuildFunctionsAndInstructions(prog))
        return false;
    if (prog->id_bound == 0u)
        prog->id_bound = 1u;
    if (prog->id_bound > kMaxIds)
        prog->id_bound = kMaxIds;
    prog->parse_ok = true;
    return true;
}

bool WriteInputLocation(Program* prog, u32 location, const void* data, u32 byte_size)
{
    if (prog == nullptr || data == nullptr)
        return false;
    for (u32 i = 0; i < prog->variable_count; ++i)
    {
        VariableRecord& v = prog->variables[i];
        if (v.storage != StorageClass::Input || v.location != location)
            continue;
        const u32 n = (byte_size < v.byte_size) ? byte_size : v.byte_size;
        const auto* src = static_cast<const u8*>(data);
        for (u32 b = 0; b < n; ++b)
            prog->input.bytes[v.storage_offset + b] = src[b];
        return true;
    }
    return false;
}

bool WriteInputBuiltin(Program* prog, u32 builtin, const void* data, u32 byte_size)
{
    if (prog == nullptr || data == nullptr)
        return false;
    for (u32 i = 0; i < prog->variable_count; ++i)
    {
        VariableRecord& v = prog->variables[i];
        if (v.storage != StorageClass::Input || v.builtin != builtin)
            continue;
        const u32 n = (byte_size < v.byte_size) ? byte_size : v.byte_size;
        const auto* src = static_cast<const u8*>(data);
        for (u32 b = 0; b < n; ++b)
            prog->input.bytes[v.storage_offset + b] = src[b];
        return true;
    }
    return false;
}

bool ReadOutputLocation(const Program* prog, u32 location, void* out, u32 byte_size)
{
    if (prog == nullptr || out == nullptr)
        return false;
    for (u32 i = 0; i < prog->variable_count; ++i)
    {
        const VariableRecord& v = prog->variables[i];
        if (v.storage != StorageClass::Output || v.location != location)
            continue;
        const u32 n = (byte_size < v.byte_size) ? byte_size : v.byte_size;
        auto* dst = static_cast<u8*>(out);
        for (u32 b = 0; b < n; ++b)
            dst[b] = prog->output.bytes[v.storage_offset + b];
        return true;
    }
    return false;
}

bool ReadOutputBuiltin(const Program* prog, u32 builtin, void* out, u32 byte_size)
{
    if (prog == nullptr || out == nullptr)
        return false;
    for (u32 i = 0; i < prog->variable_count; ++i)
    {
        const VariableRecord& v = prog->variables[i];
        if (v.storage != StorageClass::Output)
            continue;
        // Output vars with `Block` decoration carry per-member
        // BuiltIns (gl_PerVertex's Position). For v1 we look at
        // the variable's own BuiltIn AND the first member's
        // builtin via OpMemberDecorate. The Struct-member path is
        // wired via t.member_offsets[0]; if the variable points
        // at a Block struct, we fetch from offset 0 (the
        // canonical place glslang puts Position).
        if (v.builtin == builtin)
        {
            const u32 n = (byte_size < v.byte_size) ? byte_size : v.byte_size;
            auto* dst = static_cast<u8*>(out);
            for (u32 b = 0; b < n; ++b)
                dst[b] = prog->output.bytes[v.storage_offset + b];
            return true;
        }
        // Block-wrapped builtin (gl_PerVertex.gl_Position). Require a
        // Struct pointee and match either an explicit OpMemberDecorate
        // BuiltIn on member m OR (for undecorated synthetic Position blocks)
        // member 0 when requesting kPosition.
        if (v.type_id < kMaxIds && prog->id_kinds[v.type_id] == IdKind::Type)
        {
            const TypeRecord& ptr = prog->types[prog->id_to_index[v.type_id]];
            if (ptr.kind != TypeKind::Pointer)
                continue;
            const u32 pointee_id = ptr.component_id;
            if (pointee_id >= kMaxIds || prog->id_kinds[pointee_id] != IdKind::Type)
                continue;
            const TypeRecord& pointee = prog->types[prog->id_to_index[pointee_id]];
            if (pointee.kind != TypeKind::Struct)
                continue;
            for (u32 m = 0; m < pointee.member_count && m < 16; ++m)
            {
                const bool matched = (pointee.member_builtins[m] == builtin) ||
                                     (builtin == builtins::kPosition && m == 0 &&
                                      pointee.member_builtins[0] == 0xFFFFFFFFu && v.location == 0xFFFFFFFFu);
                if (!matched)
                    continue;
                const u32 off = v.storage_offset + pointee.member_offsets[m];
                if (off >= kMaxStorageBytes)
                    break;
                const u32 avail = kMaxStorageBytes - off;
                const u32 n = (byte_size < avail) ? byte_size : avail;
                auto* dst = static_cast<u8*>(out);
                for (u32 b = 0; b < n; ++b)
                    dst[b] = prog->output.bytes[off + b];
                return true;
            }
        }
    }
    return false;
}

void ResetIO(Program* prog)
{
    if (prog == nullptr)
        return;
    for (u32 i = 0; i < prog->input.used; ++i)
        prog->input.bytes[i] = 0u;
    for (u32 i = 0; i < prog->output.used; ++i)
        prog->output.bytes[i] = 0u;
    for (u32 loc = 0; loc < Program::kMaxInputLocations; ++loc)
    {
        for (u32 c = 0; c < 4; ++c)
        {
            prog->input_ddx[loc][c] = 0u;
            prog->input_ddy[loc][c] = 0u;
        }
    }
}

void BindDescriptor(Program* prog, u32 set, u32 binding, u64 resource_handle)
{
    if (prog == nullptr)
        return;
    if (set >= Program::kMaxDescriptorSets || binding >= Program::kMaxBindingsPerSet)
        return;
    prog->descriptor_bindings[set][binding] = resource_handle;
}

u64 LookupDescriptor(const Program* prog, u32 set, u32 binding)
{
    if (prog == nullptr)
        return 0;
    if (set >= Program::kMaxDescriptorSets || binding >= Program::kMaxBindingsPerSet)
        return 0;
    return prog->descriptor_bindings[set][binding];
}

void BindSampler(Program* prog, u32 set, u32 binding, u64 sampler_handle)
{
    if (prog == nullptr)
        return;
    if (set >= Program::kMaxDescriptorSets || binding >= Program::kMaxBindingsPerSet)
        return;
    prog->sampler_bindings[set][binding] = sampler_handle;
}

u64 LookupSampler(const Program* prog, u32 set, u32 binding)
{
    if (prog == nullptr)
        return 0;
    if (set >= Program::kMaxDescriptorSets || binding >= Program::kMaxBindingsPerSet)
        return 0;
    return prog->sampler_bindings[set][binding];
}

void BindDescriptorBuffer(Program* prog, u32 set, u32 binding, const void* data, u32 byte_size)
{
    if (prog == nullptr)
        return;
    if (set >= Program::kMaxDescriptorSets || binding >= Program::kMaxBindingsPerSet)
        return;
    prog->descriptor_data[set][binding] = static_cast<const u8*>(data);
    prog->descriptor_rw_data[set][binding] = nullptr;
    prog->descriptor_data_size[set][binding] = (data != nullptr) ? byte_size : 0u;
}

void BindDescriptorBufferRW(Program* prog, u32 set, u32 binding, void* data, u32 byte_size)
{
    if (prog == nullptr)
        return;
    if (set >= Program::kMaxDescriptorSets || binding >= Program::kMaxBindingsPerSet)
        return;
    auto* ptr = static_cast<u8*>(data);
    prog->descriptor_data[set][binding] = ptr;
    prog->descriptor_rw_data[set][binding] = ptr;
    prog->descriptor_data_size[set][binding] = (ptr != nullptr) ? byte_size : 0u;
}

void WriteInputLocationDerivatives(Program* prog, u32 location, const u32 ddx_bits[4], const u32 ddy_bits[4])
{
    if (prog == nullptr || location >= Program::kMaxInputLocations)
        return;
    for (u32 c = 0; c < 4; ++c)
    {
        prog->input_ddx[location][c] = (ddx_bits != nullptr) ? ddx_bits[c] : 0u;
        prog->input_ddy[location][c] = (ddy_bits != nullptr) ? ddy_bits[c] : 0u;
    }
}

u32 EnumerateLocationVars(const Program* prog, StorageClass storage, LocationVar* out, u32 cap)
{
    if (prog == nullptr || out == nullptr || cap == 0)
        return 0;
    u32 n = 0;
    for (u32 i = 0; i < prog->variable_count && n < cap; ++i)
    {
        const VariableRecord& v = prog->variables[i];
        if (v.storage != storage)
            continue;
        if (v.location == 0xFFFFFFFFu)
            continue;
        out[n].location = v.location;
        out[n].byte_size = v.byte_size;
        // Component count = round-up of byte_size / 4. The
        // interpolation loop walks one Sf32 lane per 4 bytes;
        // this works for scalar floats, vec2/3/4, mat columns,
        // any 32-bit-component composite.
        out[n].component_count = (v.byte_size + 3u) / 4u;
        ++n;
    }
    return n;
}

} // namespace duetos::subsystems::graphics::spirv
