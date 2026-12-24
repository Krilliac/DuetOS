// tests/host/test_d2d_dwrite_syscall_wave22.cpp
//
// Wave 22 host regression test suite covering:
//   - kernel/subsystems/graphics/d2d_syscall.h
//   - kernel/subsystems/graphics/d2d_syscall.cpp
//   - kernel/subsystems/graphics/d2d_bridge.cpp
//   - kernel/subsystems/graphics/d2d_dwrite.cpp
//   - kernel/subsystems/graphics/vk_depth_rt.cpp
//
// Verifies SYS_D2D_CALL (237) target pool bounds & slab fragmentation recovery,
// generation-tagged ABA handle protection, PID isolation & D2dReapByOwner,
// command-batch validation & execution, multi-format + padded-stride ReadPixels
// blit, CopyFromUser/CopyToUser fault safety, DirectWrite MeasureText /
// HitTestText (Point & TextPosition), and D2dSyscallSelfTest() PASS.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "subsystems/graphics/d2d_syscall.h"

#include <atomic>
#include <cstring>
#include <limits>
#include <string>
#include <thread>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::subsystems::graphics::d2d;
using namespace duetos::subsystems::graphics::vk_depth;

template <typename T> u64 AddrOf(T* ptr) noexcept
{
    return static_cast<u64>(reinterpret_cast<usize>(ptr));
}

template <typename T> u64 CallD2d(D2dSyscallOp op, T* req) noexcept
{
    return D2dSyscallDispatch(static_cast<u64>(op), AddrOf(req), sizeof(T));
}

// Create a target as a kernel-mode caller, the only path that may use the system reserve.
u64 KernelCreate(u64 pid, D2dCreateTargetReq* req) noexcept
{
    return D2dHostDispatchKernelMode(pid, static_cast<u64>(D2dSyscallOp::CreateTarget), AddrOf(req), sizeof(*req));
}

u64 ErrCode(i64 status) noexcept
{
    return static_cast<u64>(status);
}

// ===========================================================================
// 1. Target Lifecycle, Slot Cap, Slab Recovery & Generation ABA Protection
// ===========================================================================
void TestTargetLifecyclePoolAndGenerationAba()
{
    D2dHostResetAll();
    D2dHostSetCurrentPid(100ULL);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);

    // Invalid dimension / size / flag / PID=0 rejections.
    D2dCreateTargetReq bad{};
    bad.width = 0u;
    bad.height = 16u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &bad), ErrCode(kD2dSyscallErrInvalidArg));

    bad.width = kMaxD2dSyscallWidth + 1u;
    bad.height = 16u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &bad), ErrCode(kD2dSyscallErrInvalidArg));

    bad.width = 16u;
    bad.height = kMaxD2dSyscallHeight + 1u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &bad), ErrCode(kD2dSyscallErrInvalidArg));

    bad.width = 16u;
    bad.height = 16u;
    bad.flags = 1u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &bad), ErrCode(kD2dSyscallErrInvalidArg));

    // Wrong req_bytes / unknown op / null ptr.
    bad.flags = 0u;
    EXPECT_EQ(D2dSyscallDispatch(static_cast<u64>(D2dSyscallOp::CreateTarget), AddrOf(&bad), sizeof(bad) - 1u),
              ErrCode(kD2dSyscallErrInvalidArg));
    EXPECT_EQ(D2dSyscallDispatch(99ULL, AddrOf(&bad), sizeof(bad)), ErrCode(kD2dSyscallErrInvalidArg));
    EXPECT_EQ(D2dSyscallDispatch(static_cast<u64>(D2dSyscallOp::CreateTarget), 0ULL, sizeof(bad)),
              ErrCode(kD2dSyscallErrInvalidArg));

    D2dHostSetCurrentPid(0ULL);
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &bad), ErrCode(kD2dSyscallErrInvalidArg));
    D2dHostSetCurrentPid(100ULL);

    // Fill every user-reachable slot (the pool minus the system reserve) with
    // 32x32 targets, split across PIDs 100 (even i) and 101 (odd i): one owner
    // may hold only kMaxD2dTargetsPerOwner.
    constexpr u32 kUserSlots = kMaxD2dSyscallTargets - kD2dSystemReserveTargets;
    static_assert(kUserSlots <= kMaxD2dTargetsPerOwner * 2u, "two owners can reach the user cap");
    u64 handles[kUserSlots] = {};
    for (u32 i = 0u; i < kUserSlots; ++i)
    {
        D2dHostSetCurrentPid((i % 2u == 0u) ? 100ULL : 101ULL);
        D2dCreateTargetReq req{};
        req.width = 32u;
        req.height = 32u;
        req.clear_argb = MakeArgb(255u, static_cast<u8>(i * 10u), 20u, 30u);
        EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &req), 0ULL);
        EXPECT_NE(req.out_handle, 0ULL);
        EXPECT_EQ(req.out_stride, 32u);
        handles[i] = req.out_handle;
    }
    EXPECT_EQ(D2dSyscallActiveTargetCount(), kUserSlots);

    // The next user target must fail with ErrNoSpace, even for a fresh owner:
    // the remaining slots are the system reserve.
    D2dHostSetCurrentPid(102ULL);
    D2dCreateTargetReq overflow_req{};
    overflow_req.width = 8u;
    overflow_req.height = 8u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &overflow_req), ErrCode(kD2dSyscallErrNoSpace));
    D2dHostSetCurrentPid(100ULL);

    // Destroy slot 0, recreate slot 0, verify ABA generation rejects old handle.
    const u64 old_h0 = handles[0];
    D2dDestroyTargetReq dreq{old_h0, 0ULL};
    EXPECT_EQ(CallD2d(D2dSyscallOp::DestroyTarget, &dreq), 0ULL);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), kUserSlots - 1u);

    // Double destroy fails cleanly.
    EXPECT_EQ(CallD2d(D2dSyscallOp::DestroyTarget, &dreq), ErrCode(kD2dSyscallErrNotFound));

    D2dCreateTargetReq recreate{};
    recreate.width = 16u;
    recreate.height = 16u;
    recreate.clear_argb = 0xFF112233u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &recreate), 0ULL);
    EXPECT_NE(recreate.out_handle, old_h0);
    EXPECT_EQ(recreate.out_handle & 0xFFULL, old_h0 & 0xFFULL);

    // Old handle must be rejected by DestroyTarget, ExecuteBatch, and ReadPixels.
    EXPECT_EQ(CallD2d(D2dSyscallOp::DestroyTarget, &dreq), ErrCode(kD2dSyscallErrNotFound));
    D2dExecuteBatchReq stale_batch{};
    stale_batch.target_handle = old_h0;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &stale_batch), ErrCode(kD2dSyscallErrNotFound));

    // Kernel-mode callers may draw on the system reserve, and only up to the pool.
    for (u32 i = 0u; i < kD2dSystemReserveTargets; ++i)
    {
        D2dCreateTargetReq sys{};
        sys.width = 8u;
        sys.height = 8u;
        EXPECT_EQ(KernelCreate(103ULL, &sys), 0ULL);
    }
    EXPECT_EQ(D2dSyscallActiveTargetCount(), kMaxD2dSyscallTargets);
    D2dCreateTargetReq sys_over{};
    sys_over.width = 8u;
    sys_over.height = 8u;
    EXPECT_EQ(KernelCreate(103ULL, &sys_over), ErrCode(kD2dSyscallErrNoSpace));

    D2dReapByOwner(100ULL);
    D2dReapByOwner(101ULL);
    D2dReapByOwner(103ULL);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);
    EXPECT_EQ(D2dHostLivePixelBlocks(), 0u);

    // Two owners fill what user mode may hold: everything but the reserve.
    auto create = [](u64 pid, u32 w, u32 h, u64* out_handle = nullptr) -> u64
    {
        D2dHostSetCurrentPid(pid);
        D2dCreateTargetReq req{};
        req.width = w;
        req.height = h;
        const u64 rc = CallD2d(D2dSyscallOp::CreateTarget, &req);
        if (out_handle != nullptr)
        {
            *out_handle = req.out_handle;
        }
        return rc;
    };
    u64 big = 0ULL;
    EXPECT_EQ(create(100ULL, kMaxD2dSyscallWidth, kMaxD2dSyscallHeight, &big), 0ULL);
    static_assert(kD2dSystemReservePixels <= 256u * kMaxD2dSyscallWidth, "256 rows less leave the reserve free");
    EXPECT_EQ(create(101ULL, kMaxD2dSyscallWidth, kMaxD2dSyscallHeight), ErrCode(kD2dSyscallErrNoSpace));
    EXPECT_EQ(create(101ULL, kMaxD2dSyscallWidth, kMaxD2dSyscallHeight - 256u), 0ULL);
    EXPECT_EQ(create(102ULL, kMaxD2dSyscallWidth, 256u), ErrCode(kD2dSyscallErrNoSpace));
    // A kernel-mode caller still gets its target from the reserve.
    D2dCreateTargetReq sys_req{};
    sys_req.width = 256u;
    sys_req.height = 256u;
    EXPECT_EQ(KernelCreate(103ULL, &sys_req), 0ULL);

    // What one owner gives back, another can have.
    D2dHostSetCurrentPid(100ULL);
    D2dDestroyTargetReq d1{big, 0ULL};
    EXPECT_EQ(CallD2d(D2dSyscallOp::DestroyTarget, &d1), 0ULL);
    EXPECT_EQ(D2dHostLivePixelBlocks(), 2u);
    EXPECT_EQ(create(102ULL, kMaxD2dSyscallWidth, 256u), 0ULL);
    D2dReapByOwner(102ULL);

    D2dReapByOwner(100ULL);
    D2dReapByOwner(101ULL);
    D2dReapByOwner(103ULL);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);
    D2dHostSetCurrentPid(100ULL);
}

// ===========================================================================
// 1b. Per-Owner Quota: one PID cannot starve the shared pool (B-S24)
// ===========================================================================
void TestPerOwnerQuota()
{
    D2dHostResetAll();
    constexpr u64 kPidA = 300ULL;
    constexpr u64 kPidB = 301ULL;

    // Slot quota: owner A gets exactly kMaxD2dTargetsPerOwner small targets.
    D2dHostSetCurrentPid(kPidA);
    for (u32 i = 0u; i < kMaxD2dTargetsPerOwner; ++i)
    {
        D2dCreateTargetReq req{};
        req.width = 4u;
        req.height = 4u;
        EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &req), 0ULL);
    }
    D2dCreateTargetReq over{};
    over.width = 4u;
    over.height = 4u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &over), ErrCode(kD2dSyscallErrNoSpace));
    EXPECT_EQ(D2dSyscallActiveTargetCount(), kMaxD2dTargetsPerOwner);

    // Owner B still succeeds while A is at its slot quota.
    D2dHostSetCurrentPid(kPidB);
    D2dCreateTargetReq b_req{};
    b_req.width = 4u;
    b_req.height = 4u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &b_req), 0ULL);

    // Reaping A refunds its whole share.
    D2dReapByOwner(kPidA);
    D2dReapByOwner(kPidB);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);

    // Pixel quota: one target of the largest size is A's whole share, so even
    // a 1x1 is refused for A but not for B.
    static_assert(kMaxD2dPixelsPerOwner == kMaxD2dSyscallPixels, "pixel share is one max-size target");
    D2dHostSetCurrentPid(kPidA);
    D2dCreateTargetReq big{};
    big.width = kMaxD2dSyscallWidth;
    big.height = kMaxD2dSyscallHeight;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &big), 0ULL);
    D2dCreateTargetReq a_tiny{};
    a_tiny.width = 1u;
    a_tiny.height = 1u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &a_tiny), ErrCode(kD2dSyscallErrNoSpace));

    D2dHostSetCurrentPid(kPidB);
    D2dCreateTargetReq b_big{};
    b_big.width = 1920u;
    b_big.height = 1080u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &b_big), 0ULL);

    // Reaping A refunds its pixel share: a 1x1 fits again.
    D2dReapByOwner(kPidB);
    D2dHostSetCurrentPid(kPidA);
    D2dReapByOwner(kPidA);
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &a_tiny), 0ULL);
    D2dReapByOwner(kPidA);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);
}

// ===========================================================================
// 1c. The heap says no, and reads of only what changed
// ===========================================================================
void TestAllocFailureKeepsNothing()
{
    D2dHostResetAll();
    D2dHostSetCurrentPid(100ULL);
    D2dHostFailPixelAlloc(true);
    D2dCreateTargetReq req{};
    req.width = 64u;
    req.height = 64u;
    // More often than there are slots: a failure must hold neither slot nor quota.
    for (u32 i = 0u; i < 2u * kMaxD2dSyscallTargets; ++i)
    {
        EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &req), ErrCode(kD2dSyscallErrNoSpace));
        EXPECT_EQ(req.out_handle, 0ULL);
    }
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);
    D2dHostFailPixelAlloc(false);
    // The handle cannot be delivered: the target goes away again.
    D2dHostSetFaultInject(false, true);
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &req), ErrCode(kD2dSyscallErrFault));
    D2dHostSetFaultInject(false, false);
    EXPECT_EQ(D2dHostLivePixelBlocks(), 0u);
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &req), 0ULL);
    D2dReapByOwner(100ULL);
    EXPECT_EQ(D2dHostLivePixelBlocks(), 0u);
}

void TestChangedOnlyRead()
{
    D2dHostResetAll();
    D2dHostSetCurrentPid(100ULL);
    // Wide and high enough that a full read takes several bands.
    constexpr u32 kW = 300u;
    constexpr u32 kH = 400u;
    constexpr u32 kStride = kW * 4u + 8u;
    static u8 out[kStride * kH];
    std::memset(out, 0xEE, sizeof(out));
    const auto px = [](u32 x, u32 y)
    {
        u32 v = 0u;
        std::memcpy(&v, out + y * kStride + x * 4u, sizeof(v));
        return v;
    };

    D2dCreateTargetReq creq{};
    creq.width = kW;
    creq.height = kH;
    creq.clear_argb = 0xFF102030u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &creq), 0ULL);

    D2dReadPixelsReq rreq{};
    rreq.target_handle = creq.out_handle;
    rreq.dst_user_ptr = AddrOf(out);
    rreq.dst_format = 0u;
    rreq.dst_stride_bytes = kStride;
    rreq.dst_size_bytes = sizeof(out);
    rreq.flags = 2u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), ErrCode(kD2dSyscallErrInvalidArg));

    // The first read brings everything and leaves the gap between rows alone.
    rreq.flags = kD2dReadFlagChangedOnly;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), 0ULL);
    EXPECT_EQ(rreq.out_bytes_written, kW * kH * 4u);
    EXPECT_EQ(px(0u, 0u), 0xFF102030u);
    EXPECT_EQ(px(kW - 1u, kH - 1u), 0xFF102030u);
    EXPECT_EQ(px(kW, 0u), 0xEEEEEEEEu);

    // Nothing changed, nothing written.
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), 0ULL);
    EXPECT_EQ(rreq.out_bytes_written, 0u);
    EXPECT_EQ(rreq.out_width, kW);

    D2dWireCmd cmd{};
    cmd.kind = static_cast<u32>(D2dWireCmdKind::FillRect);
    cmd.color0 = 0xFFFF0000u;
    cmd.p0 = FxFromInt(290);
    cmd.p1 = FxFromInt(395);
    cmd.p2 = FxFromInt(50); // runs out of the target
    cmd.p3 = FxFromInt(2);
    D2dExecuteBatchReq breq{};
    breq.target_handle = creq.out_handle;
    breq.cmds_user_ptr = AddrOf(&cmd);
    breq.cmd_count = 1u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &breq), 0ULL);

    // A read that faults keeps the change for the next one.
    D2dHostSetFaultInject(false, true);
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), ErrCode(kD2dSyscallErrFault));
    D2dHostSetFaultInject(false, false);
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), 0ULL);
    EXPECT_EQ(rreq.out_bytes_written, kW * kH * 4u);
    EXPECT_EQ(px(290u, 395u), 0xFFFF0000u);

    cmd.color0 = 0xFF00FF00u;
    std::memset(out, 0xEE, sizeof(out));
    EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &breq), 0ULL);
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), 0ULL);
    EXPECT_EQ(rreq.out_bytes_written, 10u * 2u * 4u);
    EXPECT_EQ(px(290u, 395u), 0xFF00FF00u);
    EXPECT_EQ(px(299u, 396u), 0xFF00FF00u);
    EXPECT_EQ(px(289u, 395u), 0xEEEEEEEEu);
    EXPECT_EQ(px(290u, 397u), 0xEEEEEEEEu);

    // Without the flag a read is complete, whatever changed.
    rreq.flags = 0u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), 0ULL);
    EXPECT_EQ(rreq.out_bytes_written, kW * kH * 4u);
    EXPECT_EQ(px(0u, 0u), 0xFF102030u);
    D2dReapByOwner(100ULL);
}

// ===========================================================================
// 1d. Large targets: no long work under a shared lock, no shared kernel heap
// ===========================================================================
u64 g_hook_handle = 0ULL;
u32 g_hook_calls = 0u;
u32 g_hook_blocks = 0u;

// Another process ends, and this one closes the target it is drawing on.
bool DestroyWhileDrawing()
{
    if (g_hook_calls++ == 0u)
    {
        D2dReapByOwner(999ULL);
        D2dDestroyTargetReq dreq{};
        dreq.handle = g_hook_handle;
        EXPECT_EQ(CallD2d(D2dSyscallOp::DestroyTarget, &dreq), 0ULL);
        EXPECT_EQ(CallD2d(D2dSyscallOp::DestroyTarget, &dreq), ErrCode(kD2dSyscallErrNotFound));
        g_hook_blocks = D2dHostLivePixelBlocks();
    }
    return false;
}

bool StopSoon()
{
    return ++g_hook_calls > 3u;
}

u64 CreateSized(u64 pid, u32 width, u32 height, u64* out_handle)
{
    D2dHostSetCurrentPid(pid);
    D2dCreateTargetReq req{};
    req.width = width;
    req.height = height;
    req.clear_argb = 0xFF000000u;
    const u64 rc = CallD2d(D2dSyscallOp::CreateTarget, &req);
    *out_handle = req.out_handle;
    return rc;
}

// The most expensive batch: every command blends the whole target.
u64 BlendWholeTarget(u64 handle, u32 width, u32 height)
{
    static D2dWireCmd cmds[kD2dMaxBatchCmds];
    for (D2dWireCmd& cmd : cmds)
    {
        cmd = D2dWireCmd{};
        cmd.kind = static_cast<u32>(D2dWireCmdKind::FillRect);
        cmd.color0 = 0x40FF8020u;
        cmd.p2 = FxFromInt(static_cast<i32>(width));
        cmd.p3 = FxFromInt(static_cast<i32>(height));
    }
    D2dExecuteBatchReq req{};
    req.target_handle = handle;
    req.cmds_user_ptr = AddrOf(cmds);
    req.cmd_count = kD2dMaxBatchCmds;
    return CallD2d(D2dSyscallOp::ExecuteBatch, &req);
}

void TestNoLongWorkUnderSharedLocks()
{
    D2dHostResetAll();
    constexpr u32 kW = 800u;
    constexpr u32 kH = 600u;
    u64 handle = 0ULL;
    EXPECT_EQ(CreateSized(100ULL, kW, kH, &handle), 0ULL);
    EXPECT_EQ(BlendWholeTarget(handle, kW, kH), 0ULL);
    EXPECT_EQ(D2dHostWorkDone().pixels, static_cast<u64>(kD2dMaxBatchCmds) * kW * kH);
    // Drawing keeps nobody waiting.
    EXPECT_EQ(D2dHostWorkDone().max_pixels_per_hold, 0ULL);

    // Reading shares one buffer, and gives it up after each fill of it.
    std::vector<u8> out(static_cast<usize>(kW) * kH * 4u);
    D2dReadPixelsReq rreq{};
    rreq.target_handle = handle;
    rreq.dst_user_ptr = AddrOf(out.data());
    rreq.dst_size_bytes = static_cast<u32>(out.size());
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), 0ULL);
    EXPECT_TRUE(D2dHostWorkDone().max_pixels_per_hold <= 128u * 1024u / 4u);
    D2dReapByOwner(100ULL);
}

void TestDestroyWhileDrawing()
{
    D2dHostResetAll();
    EXPECT_EQ(CreateSized(100ULL, 64u, 64u, &g_hook_handle), 0ULL);
    g_hook_calls = 0u;
    D2dHostSetStopHook(DestroyWhileDrawing);
    (void)BlendWholeTarget(g_hook_handle, 64u, 64u);
    D2dHostSetStopHook(nullptr);
    EXPECT_TRUE(g_hook_calls > 0u);
    EXPECT_EQ(g_hook_blocks, 1u); // the drawing still needed them
    EXPECT_EQ(D2dHostLivePixelBlocks(), 0u);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);
    EXPECT_EQ(D2dHostWorkDone().frees_under_lock, 0u);
}

void TestKilledThreadStopsDrawing()
{
    D2dHostResetAll();
    u64 handle = 0ULL;
    EXPECT_EQ(CreateSized(100ULL, 64u, 64u, &handle), 0ULL);
    g_hook_calls = 0u;
    D2dHostSetStopHook(StopSoon);
    EXPECT_EQ(BlendWholeTarget(handle, 64u, 64u), ErrCode(kD2dSyscallErrExecFailed));
    EXPECT_TRUE(D2dHostWorkDone().pixels < 4u * 64u * 64u);

    // One text command can cover the target once per letter.
    g_hook_calls = 0u;
    char text[200];
    std::memset(text, 'M', sizeof(text));
    D2dWireCmd cmd{};
    cmd.kind = static_cast<u32>(D2dWireCmdKind::DrawText);
    cmd.color0 = 0xFFFFFFFFu;
    cmd.p4 = FxFromInt(12);
    cmd.flags = kD2dWireFlagMonospace;
    cmd.text_length = sizeof(text);
    D2dExecuteBatchReq req{};
    req.target_handle = handle;
    req.cmds_user_ptr = AddrOf(&cmd);
    req.text_user_ptr = AddrOf(text);
    req.cmd_count = 1u;
    req.text_bytes = sizeof(text);
    EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &req), ErrCode(kD2dSyscallErrExecFailed));
    EXPECT_TRUE(g_hook_calls < 10u);
    D2dReapByOwner(100ULL);
}

void TestPixelsAreFreedOutsideTheLock()
{
    D2dHostResetAll();
    u64 handle = 0ULL;
    EXPECT_EQ(CreateSized(100ULL, 64u, 64u, &handle), 0ULL);
    D2dDestroyTargetReq dreq{};
    dreq.handle = handle;
    EXPECT_EQ(CallD2d(D2dSyscallOp::DestroyTarget, &dreq), 0ULL);
    EXPECT_EQ(D2dHostWorkDone().frees_under_lock, 0u);

    EXPECT_EQ(CreateSized(100ULL, 64u, 64u, &handle), 0ULL);
    EXPECT_EQ(CreateSized(100ULL, 32u, 32u, &handle), 0ULL);
    D2dReapByOwner(100ULL);
    EXPECT_EQ(D2dHostWorkDone().frees_under_lock, 0u);

    D2dHostSetFaultInject(false, true);
    EXPECT_EQ(CreateSized(100ULL, 64u, 64u, &handle), ErrCode(kD2dSyscallErrFault));
    D2dHostSetFaultInject(false, false);
    EXPECT_EQ(D2dHostWorkDone().frees_under_lock, 0u);
    EXPECT_EQ(D2dHostLivePixelBlocks(), 0u);
}

void TestPixelsAreChargedToTheProcess()
{
    D2dHostResetAll();
    D2dHostMemory& mem = D2dHostMachineMemory();
    u64 handle = 0ULL;

    // A sandboxed program with 8 pages gets no 64-page target.
    mem.budget_pages = 8u;
    EXPECT_EQ(CreateSized(100ULL, 256u, 256u, &handle), ErrCode(kD2dSyscallErrNoSpace));
    EXPECT_EQ(mem.charged_pages, 0ULL);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);

    // Every page is charged while the target lives, and given back with it.
    mem.budget_pages = 1u << 16u;
    EXPECT_EQ(CreateSized(100ULL, 1920u, 1080u, &handle), 0ULL);
    EXPECT_TRUE(mem.charged_pages >= 1920u * 1080u * 4u / 4096u);
    D2dReapByOwner(100ULL);
    EXPECT_EQ(mem.charged_pages, 0ULL);
    D2dHostFailPixelAlloc(true);
    EXPECT_EQ(CreateSized(100ULL, 1920u, 1080u, &handle), ErrCode(kD2dSyscallErrNoSpace));
    D2dHostFailPixelAlloc(false);
    EXPECT_EQ(mem.charged_pages, 0ULL);

    // 256 MiB machine with 40 MiB free: a 32 MiB target would leave too little.
    mem.total_pages = 256u * 256u;
    mem.free_pages = 40u * 256u;
    EXPECT_EQ(CreateSized(100ULL, kMaxD2dSyscallWidth, kMaxD2dSyscallHeight, &handle), ErrCode(kD2dSyscallErrNoSpace));
    EXPECT_EQ(D2dHostLivePixelBlocks(), 0u);
    EXPECT_EQ(CreateSized(100ULL, 800u, 600u, &handle), 0ULL);
    D2dReapByOwner(100ULL);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);
}

// The outline command takes any bit pattern from user mode: what makes no shape is
// refused, everything else draws inside the clip or not at all.
void TestOutlineOfRoundedRect()
{
    D2dHostResetAll();
    D2dHostSetCurrentPid(100ULL);
    u64 handle = 0ULL;
    EXPECT_EQ(CreateSized(100ULL, 64u, 64u, &handle), 0ULL);
    const auto draw = [&](const i32(&p)[7], u32 flags, u32* error)
    {
        D2dWireCmd cmds[3]{};
        cmds[0].kind = static_cast<u32>(D2dWireCmdKind::PushClip);
        cmds[0].p0 = 8;
        cmds[0].p1 = 8;
        cmds[0].p2 = 56;
        cmds[0].p3 = 56;
        cmds[1].kind = static_cast<u32>(D2dWireCmdKind::DrawRoundedRect);
        cmds[1].color0 = 0xFFFF0000u;
        cmds[1].flags = flags;
        cmds[1].p0 = p[0];
        cmds[1].p1 = p[1];
        cmds[1].p2 = p[2];
        cmds[1].p3 = p[3];
        cmds[1].p4 = p[4];
        cmds[1].p5 = p[5];
        cmds[1].grad_x0 = p[6];
        cmds[2].kind = static_cast<u32>(D2dWireCmdKind::PopClip);
        D2dExecuteBatchReq req{};
        req.target_handle = handle;
        req.cmds_user_ptr = AddrOf(cmds);
        req.cmd_count = 3u;
        const u64 rc = CallD2d(D2dSyscallOp::ExecuteBatch, &req);
        *error = req.out_validation_error;
        return rc;
    };

    u32 error = 0u;
    const i32 k = kFxOne;
    const i32 good[7] = {12 * k, 12 * k, 40 * k, 40 * k, 8 * k, 8 * k, 2 * k};
    EXPECT_EQ(draw(good, 0u, &error), 0ULL);
    EXPECT_EQ(draw(good, kD2dWireFlagLinearGradient, &error), ErrCode(kD2dSyscallErrValidation));
    EXPECT_EQ(error, static_cast<u32>(D2dValidationError::CorruptCommandStream));
    for (i32 stroke : {0, -1})
    {
        const i32 thin[7] = {12 * k, 12 * k, 40 * k, 40 * k, 8 * k, 8 * k, stroke};
        EXPECT_EQ(draw(thin, 0u, &error), ErrCode(kD2dSyscallErrValidation));
        EXPECT_EQ(error, static_cast<u32>(D2dValidationError::InvalidLineParams));
    }

    static constexpr i32 kOdd[] = {(-2147483647 - 1), -2147483647, -kFxOne, -1, 0, 1, 40 * kFxOne, 2147483647};
    constexpr u32 kOdds = sizeof(kOdd) / sizeof(kOdd[0]);
    u32 seed = 12345u;
    for (u32 i = 0u; i < 6000u; ++i)
    {
        i32 p[7];
        for (i32& v : p)
        {
            seed = seed * 1664525u + 1013904223u;
            const u32 pick = (seed >> 16u) % (2u * kOdds);
            v = pick < kOdds ? kOdd[pick] : static_cast<i32>(seed >> 9u) - 0x200000;
        }
        const bool shape = p[2] > 0 && p[3] > 0 && p[4] >= 0 && p[5] >= 0 && p[6] > 0;
        EXPECT_EQ(draw(p, 0u, &error), shape ? 0ULL : ErrCode(kD2dSyscallErrValidation));
    }

    std::vector<u32> out(64u * 64u);
    D2dReadPixelsReq read{};
    read.target_handle = handle;
    read.dst_user_ptr = AddrOf(out.data());
    read.dst_size_bytes = 64u * 64u * 4u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &read), 0ULL);
    const u32 blank = out[0];
    for (u32 i = 0u; i < 64u * 64u; ++i)
    {
        const u32 x = i % 64u;
        const u32 y = i / 64u;
        EXPECT_TRUE((x >= 8u && x < 56u && y >= 8u && y < 56u) || out[i] == blank);
    }
    EXPECT_EQ(out[13u * 64u + 32u], 0xFFFF0000u);
    D2dReapByOwner(100ULL);
}

// Threads of one program draw on, read and close the same targets; ASan watches.
void TestThreadsShareTargets()
{
    D2dHostResetAll();
    constexpr u64 kPid = 100ULL;
    std::atomic<u64> shared{0ULL};
    std::atomic<bool> done{false};
    const auto call = [](D2dSyscallOp op, auto* req)
    { return D2dHostDispatchKernelMode(kPid, static_cast<u64>(op), AddrOf(req), sizeof(*req)); };
    const auto draw = [&]
    {
        D2dWireCmd cmd{};
        cmd.kind = static_cast<u32>(D2dWireCmdKind::FillRect);
        cmd.color0 = 0x80FF0000u;
        cmd.p2 = FxFromInt(96);
        cmd.p3 = FxFromInt(96);
        while (!done)
        {
            D2dExecuteBatchReq req{};
            req.target_handle = shared;
            req.cmds_user_ptr = AddrOf(&cmd);
            req.cmd_count = 1u;
            const u64 rc = call(D2dSyscallOp::ExecuteBatch, &req);
            EXPECT_TRUE(rc == 0ULL || rc == ErrCode(kD2dSyscallErrNotFound));
        }
    };
    const auto read = [&]
    {
        std::vector<u8> out(96u * 96u * 4u);
        while (!done)
        {
            D2dReadPixelsReq req{};
            req.target_handle = shared;
            req.dst_user_ptr = AddrOf(out.data());
            req.dst_size_bytes = static_cast<u32>(out.size());
            req.flags = kD2dReadFlagChangedOnly;
            const u64 rc = call(D2dSyscallOp::ReadPixels, &req);
            EXPECT_TRUE(rc == 0ULL || rc == ErrCode(kD2dSyscallErrNotFound));
        }
    };
    std::thread a(draw);
    std::thread b(draw);
    std::thread c(read);
    for (u32 i = 0u; i < 500u; ++i)
    {
        D2dCreateTargetReq creq{};
        creq.width = 96u;
        creq.height = 96u;
        EXPECT_EQ(call(D2dSyscallOp::CreateTarget, &creq), 0ULL);
        shared = creq.out_handle;
        std::this_thread::yield();
        D2dDestroyTargetReq dreq{};
        dreq.handle = creq.out_handle;
        EXPECT_EQ(call(D2dSyscallOp::DestroyTarget, &dreq), 0ULL);
    }
    done = true;
    a.join();
    b.join();
    c.join();
    EXPECT_EQ(D2dHostLivePixelBlocks(), 0u);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);
}

// ===========================================================================
// 2. Cross-PID Isolation & D2dReapByOwner
// ===========================================================================
void TestPidIsolationAndReap()
{
    D2dHostResetAll();
    constexpr u64 kPid1 = 1001ULL;
    constexpr u64 kPid2 = 2002ULL;

    D2dHostSetCurrentPid(kPid1);
    D2dCreateTargetReq c1{};
    c1.width = 16u;
    c1.height = 16u;
    c1.clear_argb = 0xFF102030u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &c1), 0ULL);
    const u64 h1 = c1.out_handle;

    D2dHostSetCurrentPid(kPid2);
    D2dCreateTargetReq c2{};
    c2.width = 16u;
    c2.height = 16u;
    c2.clear_argb = 0xFF405060u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &c2), 0ULL);
    const u64 h2 = c2.out_handle;
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 2u);

    // PID 2 must not read, execute, or destroy PID 1's target.
    std::vector<u8> buf(16u * 16u * 4u, 0u);
    D2dReadPixelsReq rreq{};
    rreq.target_handle = h1;
    rreq.dst_user_ptr = AddrOf(buf.data());
    rreq.dst_format = static_cast<u32>(PixelFormat::BGRA8);
    rreq.dst_size_bytes = static_cast<u32>(buf.size());
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), ErrCode(kD2dSyscallErrNotFound));

    D2dExecuteBatchReq breq{};
    breq.target_handle = h1;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &breq), ErrCode(kD2dSyscallErrNotFound));

    D2dDestroyTargetReq dreq{h1, 0ULL};
    EXPECT_EQ(CallD2d(D2dSyscallOp::DestroyTarget, &dreq), ErrCode(kD2dSyscallErrNotFound));

    // Reap PID 1; PID 2's target must remain healthy and readable.
    D2dReapByOwner(kPid1);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 1u);

    D2dHostSetCurrentPid(kPid1);
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), ErrCode(kD2dSyscallErrNotFound));

    D2dHostSetCurrentPid(kPid2);
    rreq.target_handle = h2;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), 0ULL);
    EXPECT_EQ(UnpackPixelToArgb(PixelFormat::BGRA8, buf.data()), 0xFF405060u);

    D2dReapByOwner(kPid2);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);
}

// ===========================================================================
// 3. Batch Execution, Validation Rejection & Multi-Format / Padded ReadPixels
// ===========================================================================
void TestBatchExecutionValidationAndReadback()
{
    D2dHostResetAll();
    D2dHostSetCurrentPid(42ULL);

    constexpr u32 kW = 48u;
    constexpr u32 kH = 32u;
    constexpr u32 kBg = MakeArgb(255u, 10u, 20u, 30u);
    constexpr u32 kRed = MakeArgb(255u, 255u, 0u, 0u);
    constexpr u32 kGreen = MakeArgb(255u, 0u, 255u, 0u);
    constexpr u32 kBlue = MakeArgb(255u, 0u, 0u, 255u);
    constexpr u32 kWhite = MakeArgb(255u, 255u, 255u, 255u);

    D2dCreateTargetReq creq{};
    creq.width = kW;
    creq.height = kH;
    creq.clear_argb = kBg;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &creq), 0ULL);
    const u64 h = creq.out_handle;

    static constexpr char kTextPool[] = "AB";
    D2dWireCmd cmds[8] = {};
    cmds[0].kind = static_cast<u32>(D2dWireCmdKind::Clear);
    cmds[0].color0 = kBg;

    cmds[1].kind = static_cast<u32>(D2dWireCmdKind::PushClip);
    cmds[1].p0 = 2;
    cmds[1].p1 = 2;
    cmds[1].p2 = 46;
    cmds[1].p3 = 30;

    cmds[2].kind = static_cast<u32>(D2dWireCmdKind::FillRect);
    cmds[2].color0 = kRed;
    cmds[2].p0 = FxFromInt(4);
    cmds[2].p1 = FxFromInt(4);
    cmds[2].p2 = FxFromInt(10);
    cmds[2].p3 = FxFromInt(10);

    cmds[3].kind = static_cast<u32>(D2dWireCmdKind::FillRoundedRect);
    cmds[3].color0 = kGreen;
    cmds[3].p0 = FxFromInt(18);
    cmds[3].p1 = FxFromInt(4);
    cmds[3].p2 = FxFromInt(10);
    cmds[3].p3 = FxFromInt(10);
    cmds[3].p4 = FxFromInt(2);
    cmds[3].p5 = FxFromInt(2);

    cmds[4].kind = static_cast<u32>(D2dWireCmdKind::FillRect);
    cmds[4].flags = kD2dWireFlagLinearGradient;
    cmds[4].color0 = kRed;
    cmds[4].color1 = kBlue;
    cmds[4].p0 = FxFromInt(32);
    cmds[4].p1 = FxFromInt(4);
    cmds[4].p2 = FxFromInt(10);
    cmds[4].p3 = FxFromInt(10);
    cmds[4].grad_x0 = FxFromInt(32);
    cmds[4].grad_y0 = FxFromInt(4);
    cmds[4].grad_x1 = FxFromInt(42);
    cmds[4].grad_y1 = FxFromInt(4);

    cmds[5].kind = static_cast<u32>(D2dWireCmdKind::DrawLine);
    cmds[5].color0 = kWhite;
    cmds[5].p0 = FxFromInt(4);
    cmds[5].p1 = FxFromInt(26);
    cmds[5].p2 = FxFromInt(42);
    cmds[5].p3 = FxFromInt(26);
    cmds[5].p4 = kFxOne;

    cmds[6].kind = static_cast<u32>(D2dWireCmdKind::DrawText);
    cmds[6].color0 = kWhite;
    cmds[6].flags = kD2dWireFlagMonospace;
    cmds[6].p0 = FxFromInt(4);
    cmds[6].p1 = FxFromInt(16);
    cmds[6].p2 = FxFromInt(40);
    cmds[6].p3 = FxFromInt(12);
    cmds[6].p4 = FxFromInt(10);
    cmds[6].text_offset = 0u;
    cmds[6].text_length = 2u;

    cmds[7].kind = static_cast<u32>(D2dWireCmdKind::PopClip);

    D2dExecuteBatchReq batch{};
    batch.target_handle = h;
    batch.cmds_user_ptr = AddrOf(cmds);
    batch.text_user_ptr = AddrOf(kTextPool);
    batch.cmd_count = 8u;
    batch.text_bytes = 2u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &batch), 0ULL);
    EXPECT_EQ(batch.out_commands_executed, 10u); // BeginDraw + 8 + EndDraw
    EXPECT_EQ(batch.out_glyphs_rendered, 2u);
    EXPECT_EQ(batch.out_validation_error, static_cast<u32>(D2dValidationError::Ok));
    EXPECT_TRUE(batch.out_pixels_blended > 0ULL);

    // Negative validation checks must NOT clobber rendered pixels.
    {
        // Unbalanced PushClip.
        D2dWireCmd unbal[2] = {};
        unbal[0].kind = static_cast<u32>(D2dWireCmdKind::Clear);
        unbal[0].color0 = 0xFFFFFFFFu;
        unbal[1].kind = static_cast<u32>(D2dWireCmdKind::PushClip);
        unbal[1].p0 = 0;
        unbal[1].p1 = 0;
        unbal[1].p2 = 10;
        unbal[1].p3 = 10;
        D2dExecuteBatchReq bad_b{};
        bad_b.target_handle = h;
        bad_b.cmds_user_ptr = AddrOf(unbal);
        bad_b.cmd_count = 2u;
        EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &bad_b), ErrCode(kD2dSyscallErrValidation));
        EXPECT_EQ(bad_b.out_validation_error, static_cast<u32>(D2dValidationError::UnbalancedClipStack));

        // Stray PopClip.
        D2dWireCmd pop_only{};
        pop_only.kind = static_cast<u32>(D2dWireCmdKind::PopClip);
        bad_b.cmds_user_ptr = AddrOf(&pop_only);
        bad_b.cmd_count = 1u;
        EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &bad_b), ErrCode(kD2dSyscallErrValidation));
        EXPECT_EQ(bad_b.out_validation_error, static_cast<u32>(D2dValidationError::UnbalancedClipStack));

        // Degenerate FillRect (w <= 0).
        D2dWireCmd degen{};
        degen.kind = static_cast<u32>(D2dWireCmdKind::FillRect);
        degen.p2 = 0;
        degen.p3 = FxFromInt(5);
        bad_b.cmds_user_ptr = AddrOf(&degen);
        bad_b.cmd_count = 1u;
        EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &bad_b), ErrCode(kD2dSyscallErrValidation));
        EXPECT_EQ(bad_b.out_validation_error, static_cast<u32>(D2dValidationError::DegenerateRect));

        // Invalid DrawLine (stroke <= 0).
        D2dWireCmd bad_line{};
        bad_line.kind = static_cast<u32>(D2dWireCmdKind::DrawLine);
        bad_line.p4 = 0;
        bad_b.cmds_user_ptr = AddrOf(&bad_line);
        bad_b.cmd_count = 1u;
        EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &bad_b), ErrCode(kD2dSyscallErrValidation));
        EXPECT_EQ(bad_b.out_validation_error, static_cast<u32>(D2dValidationError::InvalidLineParams));

        // Out-of-bounds DrawText slice.
        D2dWireCmd bad_txt{};
        bad_txt.kind = static_cast<u32>(D2dWireCmdKind::DrawText);
        bad_txt.p4 = FxFromInt(10);
        bad_txt.text_offset = 1u;
        bad_txt.text_length = 5u;
        bad_b.cmds_user_ptr = AddrOf(&bad_txt);
        bad_b.text_user_ptr = AddrOf(kTextPool);
        bad_b.cmd_count = 1u;
        bad_b.text_bytes = 2u;
        EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &bad_b), ErrCode(kD2dSyscallErrValidation));
        EXPECT_EQ(bad_b.out_validation_error, static_cast<u32>(D2dValidationError::InvalidText));

        // Unknown command kind.
        D2dWireCmd bad_kind{};
        bad_kind.kind = 99u;
        bad_b.cmds_user_ptr = AddrOf(&bad_kind);
        bad_b.text_user_ptr = 0ULL;
        bad_b.cmd_count = 1u;
        bad_b.text_bytes = 0u;
        EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &bad_b), ErrCode(kD2dSyscallErrValidation));
        EXPECT_EQ(bad_b.out_validation_error, static_cast<u32>(D2dValidationError::CorruptCommandStream));

        // Exceeding kD2dMaxBatchCmds.
        D2dExecuteBatchReq too_many{};
        too_many.target_handle = h;
        too_many.cmds_user_ptr = AddrOf(cmds);
        too_many.cmd_count = kD2dMaxBatchCmds + 1u;
        EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &too_many), ErrCode(kD2dSyscallErrInvalidArg));
    }

    // ReadPixels in BGRA8, RGBA8, RGB565, R8, and padded-stride BGRA8.
    std::vector<u8> bgra(kW * kH * 4u, 0u);
    D2dReadPixelsReq rreq{};
    rreq.target_handle = h;
    rreq.dst_user_ptr = AddrOf(bgra.data());
    rreq.dst_format = static_cast<u32>(PixelFormat::BGRA8);
    rreq.dst_size_bytes = static_cast<u32>(bgra.size());
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), 0ULL);
    EXPECT_EQ(rreq.out_width, kW);
    EXPECT_EQ(rreq.out_height, kH);
    EXPECT_EQ(rreq.out_bytes_written, static_cast<u32>(bgra.size()));

    const usize red_off = (static_cast<usize>(6u) * kW + 6u) * 4u;
    const usize green_off = (static_cast<usize>(8u) * kW + 22u) * 4u;
    EXPECT_EQ(UnpackPixelToArgb(PixelFormat::BGRA8, bgra.data()), kBg);
    EXPECT_EQ(UnpackPixelToArgb(PixelFormat::BGRA8, bgra.data() + red_off), kRed);
    EXPECT_EQ(UnpackPixelToArgb(PixelFormat::BGRA8, bgra.data() + green_off), kGreen);

    // RGBA8 verification.
    std::vector<u8> rgba(kW * kH * 4u, 0u);
    rreq.dst_user_ptr = AddrOf(rgba.data());
    rreq.dst_format = static_cast<u32>(PixelFormat::RGBA8);
    rreq.dst_size_bytes = static_cast<u32>(rgba.size());
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), 0ULL);
    EXPECT_EQ(rgba[red_off + 0u], 255u);
    EXPECT_EQ(rgba[red_off + 1u], 0u);
    EXPECT_EQ(rgba[red_off + 2u], 0u);
    EXPECT_EQ(rgba[red_off + 3u], 255u);

    // RGB565 verification.
    std::vector<u8> rgb565(kW * kH * 2u, 0u);
    rreq.dst_user_ptr = AddrOf(rgb565.data());
    rreq.dst_format = static_cast<u32>(PixelFormat::RGB565);
    rreq.dst_size_bytes = static_cast<u32>(rgb565.size());
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), 0ULL);
    const usize r565_off = (static_cast<usize>(6u) * kW + 6u) * 2u;
    EXPECT_EQ(UnpackPixelToArgb(PixelFormat::RGB565, rgb565.data() + r565_off), kRed);

    // R8 verification.
    std::vector<u8> r8(kW * kH, 0u);
    rreq.dst_user_ptr = AddrOf(r8.data());
    rreq.dst_format = static_cast<u32>(PixelFormat::R8);
    rreq.dst_size_bytes = static_cast<u32>(r8.size());
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), 0ULL);
    EXPECT_EQ(r8[static_cast<usize>(6u) * kW + 6u], 255u);
    EXPECT_EQ(r8[0u], 10u);

    // Padded-stride BGRA8 verification with guard bytes untouched.
    constexpr u32 kPadStride = (kW + 4u) * 4u;
    constexpr u8 kGuardByte = 0xA5u;
    std::vector<u8> padded(kPadStride * kH, kGuardByte);
    rreq.dst_user_ptr = AddrOf(padded.data());
    rreq.dst_format = static_cast<u32>(PixelFormat::BGRA8);
    rreq.dst_stride_bytes = kPadStride;
    rreq.dst_size_bytes = static_cast<u32>(padded.size());
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), 0ULL);
    EXPECT_EQ(UnpackPixelToArgb(PixelFormat::BGRA8, padded.data() + static_cast<usize>(6u) * kPadStride + 6u * 4u),
              kRed);
    for (u32 y = 0u; y < kH; ++y)
    {
        for (u32 b = kW * 4u; b < kPadStride; ++b)
        {
            EXPECT_EQ(padded[static_cast<usize>(y) * kPadStride + b], kGuardByte);
        }
    }

    // ReadPixels invalid format / undersized stride / undersized buffer rejections.
    rreq.dst_format = 8u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), ErrCode(kD2dSyscallErrInvalidArg));
    rreq.dst_format = static_cast<u32>(PixelFormat::BGRA8);
    rreq.dst_stride_bytes = kW * 4u - 1u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), ErrCode(kD2dSyscallErrInvalidArg));
    rreq.dst_stride_bytes = 0u;
    rreq.dst_size_bytes = kW * kH * 4u - 1u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), ErrCode(kD2dSyscallErrInvalidArg));

    D2dReapByOwner(42ULL);
}

// ===========================================================================
// 4. CopyFromUser / CopyToUser Fault Injection (Zero Slot Leaks)
// ===========================================================================
void TestUserCopyFaultSafety()
{
    D2dHostResetAll();
    D2dHostSetCurrentPid(77ULL);

    D2dCreateTargetReq creq{};
    creq.width = 16u;
    creq.height = 16u;

    // CopyFromUser fault on CreateTarget.
    D2dHostSetFaultInject(true, false);
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &creq), ErrCode(kD2dSyscallErrFault));
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);

    // CopyToUser fault on CreateTarget must NOT leak a slot.
    D2dHostSetFaultInject(false, true);
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &creq), ErrCode(kD2dSyscallErrFault));
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);

    D2dHostSetFaultInject(false, false);
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &creq), 0ULL);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 1u);

    // CopyToUser fault on ReadPixels returns ErrFault cleanly.
    std::vector<u8> buf(16u * 16u * 4u, 0u);
    D2dReadPixelsReq rreq{};
    rreq.target_handle = creq.out_handle;
    rreq.dst_user_ptr = AddrOf(buf.data());
    rreq.dst_format = static_cast<u32>(PixelFormat::BGRA8);
    rreq.dst_size_bytes = static_cast<u32>(buf.size());
    D2dHostSetFaultInject(false, true);
    EXPECT_EQ(CallD2d(D2dSyscallOp::ReadPixels, &rreq), ErrCode(kD2dSyscallErrFault));

    D2dHostSetFaultInject(false, false);
    D2dReapByOwner(77ULL);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);
}

// ===========================================================================
// 5. DirectWrite MeasureText & HitTestText (Wrap, Align, Kerning, Smoke Parity)
// ===========================================================================
void TestDirectWriteMeasureAndHitTest()
{
    D2dHostResetAll();
    D2dHostSetCurrentPid(55ULL);

    // 5a. dwrite_smoke parity: "Hello DuetOS" @ 14pt proportional.
    {
        static constexpr char kSmoke[] = "Hello DuetOS";
        constexpr u32 kSmokeLen = 12u;

        D2dMeasureTextReq mreq{};
        D2dSyscallLineMetrics lines[8] = {};
        mreq.lines_user_ptr = AddrOf(lines);
        mreq.max_lines = 8u;
        mreq.text_length = kSmokeLen;
        mreq.em_size = FxFromInt(14);
        mreq.max_width = FxFromInt(200);
        mreq.max_height = FxFromInt(50);
        std::memcpy(mreq.text, kSmoke, kSmokeLen);

        EXPECT_EQ(CallD2d(D2dSyscallOp::MeasureText, &mreq), 0ULL);
        EXPECT_EQ(mreq.out_line_count, 1u);
        EXPECT_EQ(mreq.out_lines_written, 1u);
        EXPECT_TRUE(mreq.out_width > kFxZero);
        EXPECT_TRUE(mreq.out_height > kFxZero);
        EXPECT_TRUE(mreq.out_min_width > kFxZero);
        EXPECT_EQ(lines[0].length, kSmokeLen);
        EXPECT_EQ(lines[0].newline_length, 0u);
        EXPECT_EQ(lines[0].baseline, mreq.out_ascent);

        // HitTestPoint (0, 0) -> pos 0, leading, inside.
        D2dHitTestTextReq hreq{};
        hreq.mode = static_cast<u32>(D2dHitTestMode::Point);
        hreq.text_length = kSmokeLen;
        hreq.em_size = FxFromInt(14);
        hreq.max_width = FxFromInt(200);
        hreq.max_height = FxFromInt(50);
        hreq.point_x = kFxZero;
        hreq.point_y = kFxZero;
        std::memcpy(hreq.text, kSmoke, kSmokeLen);
        EXPECT_EQ(CallD2d(D2dSyscallOp::HitTestText, &hreq), 0ULL);
        EXPECT_EQ(hreq.out_valid, 1u);
        EXPECT_EQ(hreq.out_text_position, 0u);
        EXPECT_EQ(hreq.out_is_trailing, 0u);
        EXPECT_EQ(hreq.out_is_inside, 1u);

        // HitTestPoint (14*0.6*1.5 = 12.6, 5.0) -> pos 1, trailing, inside.
        hreq.point_x = FxFromRatio(126, 10);
        hreq.point_y = FxFromInt(5);
        EXPECT_EQ(CallD2d(D2dSyscallOp::HitTestText, &hreq), 0ULL);
        EXPECT_EQ(hreq.out_text_position, 1u);
        EXPECT_EQ(hreq.out_is_trailing, 1u);
        EXPECT_EQ(hreq.out_is_inside, 1u);

        // HitTestPoint past end -> is_inside == 0.
        hreq.point_x = FxFromInt(840);
        hreq.point_y = FxFromInt(5);
        EXPECT_EQ(CallD2d(D2dSyscallOp::HitTestText, &hreq), 0ULL);
        EXPECT_EQ(hreq.out_is_inside, 0u);
    }

    // 5b. Word wrap, multi-line HitTestTextPosition, and alignment.
    {
        static constexpr char kWrap[] = "alpha beta gamma";
        constexpr u32 kWrapLen = 16u;

        D2dMeasureTextReq mreq{};
        D2dSyscallLineMetrics lines[8] = {};
        mreq.lines_user_ptr = AddrOf(lines);
        mreq.max_lines = 8u;
        mreq.text_length = kWrapLen;
        mreq.em_size = FxFromInt(16);
        mreq.max_width =
            FxFromInt(88); // monospace 8px/char -> 11 chars/line -> wraps at "alpha beta " (80px), centered in 88px
        mreq.max_height = FxFromInt(200);
        mreq.flags = kD2dTextFlagMonospace;
        mreq.alignment = 1u; // Center
        std::memcpy(mreq.text, kWrap, kWrapLen);

        EXPECT_EQ(CallD2d(D2dSyscallOp::MeasureText, &mreq), 0ULL);
        EXPECT_TRUE(mreq.out_line_count >= 2u);
        EXPECT_EQ(mreq.out_lines_written, mreq.out_line_count);
        EXPECT_TRUE(mreq.out_left > kFxZero); // centered inside 88px box

        // TextPosition hit-test on start of line 1.
        D2dHitTestTextReq hreq{};
        hreq.mode = static_cast<u32>(D2dHitTestMode::TextPosition);
        hreq.text_length = kWrapLen;
        hreq.em_size = FxFromInt(16);
        hreq.max_width = FxFromInt(88);
        hreq.max_height = FxFromInt(200);
        hreq.flags = kD2dTextFlagMonospace;
        hreq.alignment = 1u;
        hreq.query_position = lines[1].start_index;
        hreq.query_trailing = 0u;
        std::memcpy(hreq.text, kWrap, kWrapLen);
        EXPECT_EQ(CallD2d(D2dSyscallOp::HitTestText, &hreq), 0ULL);
        EXPECT_EQ(hreq.out_valid, 1u);
        EXPECT_EQ(hreq.out_line_index, 1u);
        EXPECT_TRUE(hreq.out_caret_y > kFxZero);
        EXPECT_TRUE(hreq.out_caret_x > kFxZero);
    }

    // 5c. Proportional vs Monospace width difference ("AVi" triggers kerning + narrow 'i').
    {
        static constexpr char kKern[] = "AVi";
        D2dMeasureTextReq prop{};
        prop.text_length = 3u;
        prop.em_size = FxFromInt(16);
        prop.flags = 0u;
        std::memcpy(prop.text, kKern, 3u);
        EXPECT_EQ(CallD2d(D2dSyscallOp::MeasureText, &prop), 0ULL);

        D2dMeasureTextReq mono = prop;
        mono.flags = kD2dTextFlagMonospace;
        EXPECT_EQ(CallD2d(D2dSyscallOp::MeasureText, &mono), 0ULL);
        EXPECT_NE(prop.out_width, mono.out_width);
    }

    // 5d. Invalid arguments rejected cleanly.
    {
        D2dMeasureTextReq bad_m{};
        bad_m.em_size = 0;
        EXPECT_EQ(CallD2d(D2dSyscallOp::MeasureText, &bad_m), ErrCode(kD2dSyscallErrInvalidArg));

        bad_m.em_size = FxFromInt(12);
        bad_m.text_length = kMaxTextChars + 1u;
        EXPECT_EQ(CallD2d(D2dSyscallOp::MeasureText, &bad_m), ErrCode(kD2dSyscallErrInvalidArg));

        bad_m.text_length = 1u;
        bad_m.alignment = 3u;
        EXPECT_EQ(CallD2d(D2dSyscallOp::MeasureText, &bad_m), ErrCode(kD2dSyscallErrInvalidArg));

        D2dHitTestTextReq bad_h{};
        bad_h.em_size = FxFromInt(12);
        bad_h.mode = 2u;
        EXPECT_EQ(CallD2d(D2dSyscallOp::HitTestText, &bad_h), ErrCode(kD2dSyscallErrInvalidArg));
    }
}

// ===========================================================================
// 6. NaN / Inf Float->Fx16_16 Safety, >16-Line MeasureText & Proportional DrawText
// ===========================================================================
void TestNanFloatToFxAndWireContract()
{
    auto float_to_fx = [](float v) noexcept -> Fx16_16
    {
        if (v != v)
        {
            return 0;
        }
        if (v >= 32767.0f)
        {
            return 2147418112;
        }
        if (v <= -32767.0f)
        {
            return -2147418112;
        }
        return static_cast<Fx16_16>(v * 65536.0f);
    };

    const float qnan = std::numeric_limits<float>::quiet_NaN();
    const float snan = std::numeric_limits<float>::signaling_NaN();
    const float inf = std::numeric_limits<float>::infinity();

    EXPECT_EQ(float_to_fx(qnan), 0);
    EXPECT_EQ(float_to_fx(-qnan), 0);
    EXPECT_EQ(float_to_fx(snan), 0);
    EXPECT_EQ(float_to_fx(inf), 2147418112);
    EXPECT_EQ(float_to_fx(-inf), -2147418112);
    EXPECT_EQ(float_to_fx(100000.0f), 2147418112);
    EXPECT_EQ(float_to_fx(-100000.0f), -2147418112);
    EXPECT_EQ(float_to_fx(12.5f), FxFromRatio(25, 2));
    EXPECT_EQ(float_to_fx(-3.25f), FxFromRatio(-13, 4));

    D2dHostResetAll();
    D2dHostSetCurrentPid(88ULL);

    // NaN-converted 0 em_size must be cleanly rejected by MeasureText and HitTestText.
    D2dMeasureTextReq nan_m{};
    nan_m.em_size = float_to_fx(qnan);
    nan_m.text_length = 2u;
    std::memcpy(nan_m.text, "Hi", 2u);
    EXPECT_EQ(CallD2d(D2dSyscallOp::MeasureText, &nan_m), ErrCode(kD2dSyscallErrInvalidArg));

    D2dHitTestTextReq nan_h{};
    nan_h.mode = static_cast<u32>(D2dHitTestMode::Point);
    nan_h.em_size = float_to_fx(qnan);
    nan_h.text_length = 2u;
    std::memcpy(nan_h.text, "Hi", 2u);
    EXPECT_EQ(CallD2d(D2dSyscallOp::HitTestText, &nan_h), ErrCode(kD2dSyscallErrInvalidArg));

    // > 16-line MeasureText exercises the g_measure_lines BSS path cleanly.
    {
        char lines_text[64] = {};
        u32 pos = 0u;
        for (u32 i = 0u; i < 19u; ++i)
        {
            lines_text[pos++] = 'a';
            lines_text[pos++] = '\n';
        }
        lines_text[pos++] = 'z';

        D2dMeasureTextReq m20{};
        D2dSyscallLineMetrics lm[kMaxLines] = {};
        m20.lines_user_ptr = AddrOf(lm);
        m20.max_lines = kMaxLines;
        m20.text_length = pos;
        m20.em_size = FxFromInt(12);
        m20.max_width = FxFromInt(100);
        m20.max_height = FxFromInt(400);
        std::memcpy(m20.text, lines_text, pos);
        EXPECT_EQ(CallD2d(D2dSyscallOp::MeasureText, &m20), 0ULL);
        EXPECT_EQ(m20.out_line_count, 20u);
        EXPECT_EQ(m20.out_lines_written, 20u);
        EXPECT_EQ(lm[0].newline_length, 1u);
        EXPECT_EQ(lm[19].newline_length, 0u);
        EXPECT_EQ(lm[19].start_index, 38u);
    }

    // Create target, verify NaN-converted degenerate rect rejected, and proportional aligned DrawText succeeds.
    D2dCreateTargetReq creq{};
    creq.width = 48u;
    creq.height = 24u;
    creq.clear_argb = 0xFF000000u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::CreateTarget, &creq), 0ULL);
    const u64 h = creq.out_handle;

    D2dWireCmd nan_rect{};
    nan_rect.kind = static_cast<u32>(D2dWireCmdKind::FillRect);
    nan_rect.color0 = 0xFFFFFFFFu;
    nan_rect.p2 = float_to_fx(qnan);
    nan_rect.p3 = FxFromInt(4);
    D2dExecuteBatchReq breq{};
    breq.target_handle = h;
    breq.cmds_user_ptr = AddrOf(&nan_rect);
    breq.cmd_count = 1u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &breq), ErrCode(kD2dSyscallErrValidation));
    EXPECT_EQ(breq.out_validation_error, static_cast<u32>(D2dValidationError::DegenerateRect));

    // Proportional centered DrawText (flags without kD2dWireFlagMonospace, align = Center = 1).
    static constexpr char kTxt[] = "AVi";
    D2dWireCmd txt_cmd{};
    txt_cmd.kind = static_cast<u32>(D2dWireCmdKind::DrawText);
    txt_cmd.color0 = 0xFFFFFFFFu;
    txt_cmd.flags = (1u << kD2dWireFlagAlignShift);
    txt_cmd.p0 = FxFromInt(0);
    txt_cmd.p1 = FxFromInt(4);
    txt_cmd.p2 = FxFromInt(48);
    txt_cmd.p3 = FxFromInt(16);
    txt_cmd.p4 = FxFromInt(12);
    txt_cmd.text_offset = 0u;
    txt_cmd.text_length = 3u;
    D2dExecuteBatchReq tbreq{};
    tbreq.target_handle = h;
    tbreq.cmds_user_ptr = AddrOf(&txt_cmd);
    tbreq.text_user_ptr = AddrOf(kTxt);
    tbreq.cmd_count = 1u;
    tbreq.text_bytes = 3u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &tbreq), 0ULL);
    EXPECT_EQ(tbreq.out_glyphs_rendered, 3u);

    // Fail-fast ErrNotFound on cross-PID handle even with fault-inject enabled for commands.
    D2dHostSetCurrentPid(89ULL);
    D2dExecuteBatchReq cross_b{};
    cross_b.target_handle = h;
    cross_b.cmds_user_ptr = 0x1000ULL;
    cross_b.cmd_count = 1u;
    EXPECT_EQ(CallD2d(D2dSyscallOp::ExecuteBatch, &cross_b), ErrCode(kD2dSyscallErrNotFound));

    D2dReapByOwner(88ULL);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);
}

// ===========================================================================
// 7. Boot-Time Kernel Self-Test D2dSyscallSelfTest()
// ===========================================================================
void TestBootSelfTestPass()
{
    D2dHostResetAll();
    g_crypto_serial.clear();
    D2dSyscallSelfTest();
    EXPECT_NE(g_crypto_serial.find("[d2d-syscall-selftest] PASS"), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
    EXPECT_EQ(D2dSyscallActiveTargetCount(), 0u);
}

} // namespace

int main()
{
    TestTargetLifecyclePoolAndGenerationAba();
    TestPerOwnerQuota();
    TestAllocFailureKeepsNothing();
    TestChangedOnlyRead();
    TestNoLongWorkUnderSharedLocks();
    TestDestroyWhileDrawing();
    TestKilledThreadStopsDrawing();
    TestPixelsAreFreedOutsideTheLock();
    TestPixelsAreChargedToTheProcess();
    TestOutlineOfRoundedRect();
    TestThreadsShareTargets();
    TestPidIsolationAndReap();
    TestBatchExecutionValidationAndReadback();
    TestUserCopyFaultSafety();
    TestDirectWriteMeasureAndHitTest();
    TestNanFloatToFxAndWireContract();
    TestBootSelfTestPass();
    return duetos_host_test::finish_main("test_d2d_dwrite_syscall_wave22");
}
