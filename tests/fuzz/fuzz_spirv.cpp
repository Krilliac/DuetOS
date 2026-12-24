// tests/fuzz/fuzz_spirv.cpp
//
// libFuzzer harness for the kernel SPIR-V module parser and interpreter
// (`subsystems/graphics/graphics_vk_spirv_parse.cpp` +
// `graphics_vk_spirv_exec.cpp`). VkCreateShaderModule hands these the
// caller's word stream verbatim, so every byte is attacker-chosen.
//
// Each input is treated as a SPIR-V word stream (the magic word is forced
// so every input reaches the passes). A module that Parse() accepts is then
// run: every entry point through the single-invocation path, and the first
// one also through a compute workgroup sized by its own OpExecutionMode
// LocalSize (gated by ResolveWorkgroupSize, as ShaderDispatchCompute does,
// then again with the raw triple) and a 2x2 fragment quad. The
// interpreter's own step budget bounds each run.
//
// Built against the real kernel headers (no host_shim/), like fuzz_sdhci;
// the few kernel symbols the two TUs reach are defined below.

#include "subsystems/graphics/graphics_vk_internal.h"
#include "subsystems/graphics/graphics_vk_spirv.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace duetos::mm
{

void* KMalloc(u64 bytes)
{
    return std::malloc((bytes == 0) ? 1u : static_cast<std::size_t>(bytes));
}

void KFree(void* ptr)
{
    std::free(ptr);
}

} // namespace duetos::mm

namespace duetos::subsystems::graphics::internal
{

u32 g_spirv_entry_point_executions = 0;
u32 g_spirv_step_budget_exhausted = 0;

// No descriptors are bound, so every image handle the interpreter sees is
// 0; mirror the real helpers' "no live image" results.
bool QueryImageSize(u64, u32* out_w, u32* out_h, u32* out_d, DrawLookups*)
{
    if (out_w != nullptr)
        *out_w = 0;
    if (out_h != nullptr)
        *out_h = 0;
    if (out_d != nullptr)
        *out_d = 0;
    return false;
}

bool SampleImageSf32(u64, u32, u32, u32 out_rgba_sf32[4], SamplerAddressMode, SamplerAddressMode, u8, DrawLookups*)
{
    out_rgba_sf32[0] = 0u;
    out_rgba_sf32[1] = 0u;
    out_rgba_sf32[2] = 0u;
    out_rgba_sf32[3] = 0x3F800000u; // 1.0f
    return false;
}

void FetchTexel(u64, u32, u32, u32 out_components[4], DrawLookups*)
{
    for (u32 i = 0; i < 4u; ++i)
        out_components[i] = 0u;
}

void WriteTexel(u64, u32, u32, const u32*, DrawLookups*) {}

SamplerAddressMode SamplerAddressModeFor(u64)
{
    return SamplerAddressMode::ClampToEdge;
}

SamplerAddressMode SamplerAddressModeVFor(u64)
{
    return SamplerAddressMode::ClampToEdge;
}

u8 SamplerMagFilterFor(u64)
{
    return 1u;
}

} // namespace duetos::subsystems::graphics::internal

namespace
{

namespace spirv = duetos::subsystems::graphics::spirv;
using duetos::u32;

// Parse() fills the whole Program; keep one heap instance for the process
// (it is several hundred KiB, too large for the fuzzer thread's stack).
spirv::Program* SharedProgram()
{
    static auto* prog = static_cast<spirv::Program*>(std::malloc(sizeof(spirv::Program)));
    return prog;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // VkCreateShaderModule caps modules at 1 MiB.
    if (size < 20u || size > (1u << 20))
        return 0;
    const u32 word_count = static_cast<u32>(size / 4u);
    auto* words = static_cast<u32*>(std::malloc(static_cast<std::size_t>(word_count) * 4u));
    if (words == nullptr)
        return 0;
    std::memcpy(words, data, static_cast<std::size_t>(word_count) * 4u);
    words[0] = 0x07230203u;

    spirv::Program* prog = SharedProgram();
    if (prog != nullptr && spirv::Parse(words, word_count, prog))
    {
        for (u32 e = 0; e < prog->entry_point_count && e < spirv::kMaxEntryPoints; ++e)
        {
            spirv::ResetIO(prog);
            bool killed = false;
            (void)spirv::ExecuteEntryPointReportKill(prog, prog->entry_points[e].name, &killed);
        }
        if (prog->entry_point_count > 0)
        {
            const spirv::EntryPointRecord& ep = prog->entry_points[0];
            const char* name = ep.name;
            const u32 groups[3] = {1u, 1u, 1u};
            const u32 group_id[3] = {0u, 0u, 0u};
            // Size the workgroup from the module's own LocalSize through the
            // same gate the real dispatcher (ShaderDispatchCompute) uses, so
            // guest-chosen sizes reach ExecuteComputeWorkgroup.
            const u32 ep_local[3] = {ep.local_size_x, ep.local_size_y, ep.local_size_z};
            u32 local[3] = {};
            const bool size_valid = spirv::ResolveWorkgroupSize(ep_local, local) != 0u;
            if (size_valid)
            {
                spirv::ResetIO(prog);
                (void)spirv::ExecuteComputeWorkgroup(prog, name, groups, group_id, local);
            }
            // And a raw triple: ExecuteComputeWorkgroup must refuse an
            // oversized or wrapping size on its own. When the module size is
            // valid the raw triple would just re-run the same (up to 64
            // invocation) workgroup and cost ~100x throughput, so probe the
            // rejection path with a fixed size whose u64 product wraps to a
            // small value (only a real product check rejects it); an invalid
            // module size is itself the raw triple under test.
            const u32 hostile[3] = {4294836226u, 17362u, 247385u}; // x*y*z == 4 mod 2^64
            spirv::ResetIO(prog);
            (void)spirv::ExecuteComputeWorkgroup(prog, name, groups, group_id, size_valid ? hostile : ep_local);

            spirv::QuadFragmentInputs in[4]{};
            spirv::QuadFragmentOutputs out[4]{};
            for (u32 l = 0; l < 4u; ++l)
            {
                in[l].frag_coord[0] = l & 1u;
                in[l].frag_coord[1] = l >> 1;
            }
            spirv::ResetIO(prog);
            (void)spirv::ExecuteFragmentQuad(prog, name, in, out);
        }
    }
    std::free(words);
    return 0;
}
