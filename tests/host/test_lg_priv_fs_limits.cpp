// LG-fat32-trust-boundary US4: the privileged fs.read / fs.write binding
// (kernel/web/priv_binding.cpp) bounces content through a 64 KiB buffer. It
// used to truncate silently and report ok: a larger write stored a prefix, a
// larger read returned a prefix. The size policy lives in web/priv_fs_limits.h
// so it is testable against the real JS string conversion (ValueToChars).
#include <cstdio>
#include <cstdlib>
#include <vector>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "host_test_helper.h"
#include "util/string.h"
#include "web/js/arena.h"
#include "web/js/interp.h"
#include "web/priv_fs_limits.h"

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch
namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug
namespace duetos::core
{
[[noreturn]] void BoundsCheckedFailed(const char*, usize, usize)
{
    std::abort();
}
u64 RandomU64()
{
    return 0x123456789ABCDEF0ULL;
}
} // namespace duetos::core
namespace duetos::time
{
u64 RealtimeFiletime()
{
    return 116444736000000000ULL + 17000000000000000ULL;
}
} // namespace duetos::time

namespace
{
using namespace duetos;
using namespace duetos::web;

constexpr u64 kArenaBytes = 512u * 1024u;

// Run CaptureFsWritePayload over a JS string of `n` 'x' bytes.
bool CaptureOfLen(u32 n, u32* out_len)
{
    static std::vector<u8> mem(kArenaBytes);
    static std::vector<char> text;
    static std::vector<char> buf;
    js::Arena arena(mem.data(), kArenaBytes);
    text.assign(n, 'x');
    buf.assign(priv::kFsWriteCaptureCap, 0);
    js::JsString* s = js::MakeString(arena, text.data(), n);
    if (s == nullptr)
        return false;
    return priv::CaptureFsWritePayload(js::JsValue::Str(s), buf.data(), out_len);
}

void TestWriteBound()
{
    u32 len = 0;
    EXPECT_TRUE(CaptureOfLen(10, &len));
    EXPECT_EQ(len, 10u);
    EXPECT_TRUE(CaptureOfLen(priv::kMaxFsBounceBytes, &len));
    EXPECT_EQ(len, priv::kMaxFsBounceBytes);
    // One byte past the bounce size: must be refused, never stored as a prefix.
    EXPECT_FALSE(CaptureOfLen(priv::kMaxFsBounceBytes + 1u, &len));
    EXPECT_FALSE(CaptureOfLen(200u * 1024u, &len));
}

// An array payload whose last element is a float: ValueToChars cuts at its
// capacity and the float formatter then trims trailing '.'/'0' off the cut,
// which used to bring an over-limit payload back under the limit.
bool CaptureArrayWithFloat(u32 prefix_len, u32* out_len)
{
    static std::vector<u8> mem(kArenaBytes);
    static std::vector<char> text;
    static std::vector<char> buf;
    js::Arena arena(mem.data(), kArenaBytes);
    text.assign(prefix_len, 'x');
    buf.assign(priv::kFsWriteCaptureCap, 0);
    js::JsString* s = js::MakeString(arena, text.data(), prefix_len);
    js::JsObject* arr = js::ObjNew(arena, true);
    if (s == nullptr || arr == nullptr || !js::ArrPush(arr, arena, js::JsValue::Str(s)) ||
        !js::ArrPush(arr, arena, js::JsValue::Float(core::Sf64{0x3FF8000000000000ULL}))) // 1.5
        return false;
    return priv::CaptureFsWritePayload(js::JsValue::Obj(arr), buf.data(), out_len);
}

void TestWriteBoundArrayFloat()
{
    u32 len = 0;
    // "x...x,1.5" is 65538 bytes: over the limit, must be refused.
    EXPECT_FALSE(CaptureArrayWithFloat(65534u, &len));
    // Same shape but exactly at the limit ("x...x,1.5" = 65536) is accepted whole.
    EXPECT_TRUE(CaptureArrayWithFloat(65532u, &len));
    EXPECT_EQ(len, priv::kMaxFsBounceBytes);
    for (u32 n = 65520u; n < 65540u; ++n)
    {
        const u32 real = n + 4u; // prefix + ",1.5"
        EXPECT_EQ(CaptureArrayWithFloat(n, &len), real <= priv::kMaxFsBounceBytes);
    }
}

void TestReadBound()
{
    EXPECT_TRUE(priv::FsReadFits(0));
    EXPECT_TRUE(priv::FsReadFits(priv::kMaxFsBounceBytes));
    // A file larger than the cap must be reported, not returned as a prefix.
    EXPECT_FALSE(priv::FsReadFits(priv::kMaxFsBounceBytes + 1u));
    EXPECT_FALSE(priv::FsReadFits(0xFFFFFFFFu));
}
} // namespace

int main()
{
    TestWriteBound();
    TestWriteBoundArrayFloat();
    TestReadBound();
    return ::duetos_host_test::finish_main("lg_priv_fs_limits");
}
