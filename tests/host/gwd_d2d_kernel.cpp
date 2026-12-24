// g-win-draw: lets the C test of d2d1.dll call the real SYS_D2D_CALL handler.
#include "debug/probes.h"
#include "drivers/video/ttf.h"
#include "subsystems/graphics/d2d_syscall.h"

#include <fstream>
#include <iterator>
#include <vector>

using namespace duetos;
using namespace duetos::subsystems::graphics::d2d;

namespace
{

// The fonts the kernel registers at boot. They stay for the whole run.
const drivers::video::TtfFont* LoadFont(const char* name)
{
    static std::vector<std::vector<char>> bytes(2);
    static drivers::video::TtfFont fonts[2];
    static u32 loaded = 0;
    std::ifstream file(std::string(DUETOS_SOURCE_DIR "/userland/assets/fonts/") + name, std::ios::binary);
    bytes[loaded].assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
    const auto font = drivers::video::TtfLoad(reinterpret_cast<const u8*>(bytes[loaded].data()),
                                              static_cast<u32>(bytes[loaded].size()));
    if (!font.has_value())
        return nullptr;
    fonts[loaded] = font.value();
    return &fonts[loaded++];
}

} // namespace

extern "C"
{
    int gwd_d2d_load_fonts(void)
    {
        const auto* chrome = LoadFont("duet-chrome.ttf");
        const auto* latin = LoadFont("duet-fallback-latin.ttf");
        drivers::video::TtfChromeFontSet(chrome);
        return chrome != nullptr && drivers::video::TtfChromeFallbackAdd(latin);
    }
    unsigned long long g_gwd_d2d_bytes_read = 0;
    unsigned g_gwd_d2d_glyphs = 0;
    unsigned g_gwd_d2d_failed_batches = 0;

    long long gwd_d2d_kernel(unsigned long long op, void* req, unsigned long long bytes)
    {
        const long long rc = static_cast<long long>(D2dSyscallDispatch(op, reinterpret_cast<u64>(req), bytes));
        if (op == static_cast<u64>(D2dSyscallOp::ReadPixels) && rc == 0)
            g_gwd_d2d_bytes_read += static_cast<D2dReadPixelsReq*>(req)->out_bytes_written;
        if (op == static_cast<u64>(D2dSyscallOp::ExecuteBatch))
        {
            g_gwd_d2d_glyphs += static_cast<D2dExecuteBatchReq*>(req)->out_glyphs_rendered;
            g_gwd_d2d_failed_batches += rc != 0;
        }
        return rc;
    }
    void gwd_d2d_set_pid(unsigned long long pid)
    {
        D2dHostSetCurrentPid(pid);
    }
    void gwd_d2d_reap(unsigned long long pid)
    {
        D2dReapByOwner(pid);
    }
    unsigned gwd_d2d_live(void)
    {
        return D2dSyscallActiveTargetCount();
    }
}

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug
