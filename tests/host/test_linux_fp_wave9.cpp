// tests/host/test_linux_fp_wave9.cpp
//
// Hosted ASan+UBSan (Clang) and native MSVC (/W4 /WX) unit tests for Wave 9
// Slice 4:
//   1. Freestanding x87 (#MF) FSW/FCW and SSE (#XM) MXCSR NTSTATUS decoders
//      (`kernel/arch/x86_64/fp_fault_decode.h`).
//   2. Fault-safe wait4/waitid claim / commit / abort + WNOWAIT + concurrent
//      waiter mutual exclusion state machine.
//   3. Same-OFD copy_file_range overlapping forward/backward chunk copy math
//      and explicit/implicit shared-OFD offset updates.
//   4. Per-MQD POSIX mq_notify registration, EBUSY, one-shot fire, and
//      mq_close / process-exit cleanup.

#include "host_test_helper.h"

#include "arch/x86_64/fp_fault_decode.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

namespace
{

using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// Compile-time constexpr verification of the freestanding FP decoders.
static_assert(duetos::arch::DecodeX87FswToNtStatus(0x0041u, 0x0000u) == duetos::arch::kNtStatusFloatStackCheck);
static_assert(duetos::arch::DecodeX87FswToNtStatus(0x0001u, 0x0000u) == duetos::arch::kNtStatusFloatInvalidOperation);
static_assert(duetos::arch::DecodeX87FswToNtStatus(0x0002u, 0x0000u) == duetos::arch::kNtStatusFloatDenormalOperand);
static_assert(duetos::arch::DecodeX87FswToNtStatus(0x0004u, 0x0000u) == duetos::arch::kNtStatusFloatDivideByZero);
static_assert(duetos::arch::DecodeX87FswToNtStatus(0x0008u, 0x0000u) == duetos::arch::kNtStatusFloatOverflow);
static_assert(duetos::arch::DecodeX87FswToNtStatus(0x0010u, 0x0000u) == duetos::arch::kNtStatusFloatUnderflow);
static_assert(duetos::arch::DecodeX87FswToNtStatus(0x0020u, 0x0000u) == duetos::arch::kNtStatusFloatInexactResult);
static_assert(duetos::arch::DecodeX87FswToNtStatus(0x0000u, 0x003Fu) == duetos::arch::kNtStatusFloatInvalidOperation);

static_assert(duetos::arch::DecodeMxcsrToNtStatus(0x0001u) == duetos::arch::kNtStatusFloatInvalidOperation);
static_assert(duetos::arch::DecodeMxcsrToNtStatus(0x0002u) == duetos::arch::kNtStatusFloatDenormalOperand);
static_assert(duetos::arch::DecodeMxcsrToNtStatus(0x0004u) == duetos::arch::kNtStatusFloatDivideByZero);
static_assert(duetos::arch::DecodeMxcsrToNtStatus(0x0008u) == duetos::arch::kNtStatusFloatOverflow);
static_assert(duetos::arch::DecodeMxcsrToNtStatus(0x0010u) == duetos::arch::kNtStatusFloatUnderflow);
static_assert(duetos::arch::DecodeMxcsrToNtStatus(0x0020u) == duetos::arch::kNtStatusFloatInexactResult);
static_assert(duetos::arch::DecodeMxcsrToNtStatus(0x000Cu) == duetos::arch::kNtStatusFloatMultipleTraps);
static_assert(duetos::arch::DecodeMxcsrToNtStatus(0x1F80u) == duetos::arch::kNtStatusFloatMultipleTraps);

// =========================================================================
// 1. x87 #MF (FSW/FCW) & SSE #XM (MXCSR) Decode Matrix
// =========================================================================

void TestX87DecodeExhaustive()
{
    using namespace duetos::arch;

    // Single unmasked exceptions with default control bits (all 6 unmasked).
    EXPECT_EQ(DecodeX87FswToNtStatus(kX87ExceptionInvalid, 0x0000u), kNtStatusFloatInvalidOperation);
    EXPECT_EQ(DecodeX87FswToNtStatus(static_cast<u16>(kX87ExceptionInvalid | kX87StatusStackFault), 0x0000u),
              kNtStatusFloatStackCheck);
    EXPECT_EQ(DecodeX87FswToNtStatus(kX87ExceptionDenormal, 0x0000u), kNtStatusFloatDenormalOperand);
    EXPECT_EQ(DecodeX87FswToNtStatus(kX87ExceptionZeroDivide, 0x0000u), kNtStatusFloatDivideByZero);
    EXPECT_EQ(DecodeX87FswToNtStatus(kX87ExceptionOverflow, 0x0000u), kNtStatusFloatOverflow);
    EXPECT_EQ(DecodeX87FswToNtStatus(kX87ExceptionUnderflow, 0x0000u), kNtStatusFloatUnderflow);
    EXPECT_EQ(DecodeX87FswToNtStatus(kX87ExceptionPrecision, 0x0000u), kNtStatusFloatInexactResult);

    // SF set without IE, or with IE masked in FCW, must NOT yield STACK_CHECK.
    EXPECT_EQ(DecodeX87FswToNtStatus(kX87StatusStackFault, 0x0000u), kNtStatusFloatInvalidOperation);
    EXPECT_EQ(
        DecodeX87FswToNtStatus(static_cast<u16>(kX87ExceptionInvalid | kX87StatusStackFault | kX87ExceptionZeroDivide),
                               kX87ExceptionInvalid),
        kNtStatusFloatDivideByZero);

    // Masked-bit suppression: every pending bit masked falls back to INVALID_OPERATION.
    EXPECT_EQ(DecodeX87FswToNtStatus(0x003Fu, 0x003Fu), kNtStatusFloatInvalidOperation);
    EXPECT_EQ(DecodeX87FswToNtStatus(0x007Fu, 0x003Fu), kNtStatusFloatInvalidOperation);
    EXPECT_EQ(DecodeX87FswToNtStatus(0x0000u, 0x0000u), kNtStatusFloatInvalidOperation);

    // Unrelated FSW/FCW bits (C0..C3, TOP, ES, B, precision/rounding mode) must not perturb decode.
    EXPECT_EQ(DecodeX87FswToNtStatus(static_cast<u16>(0xFF80u | kX87ExceptionOverflow),
                                     static_cast<u16>(0xFFC0u | kX87ExceptionInvalid)),
              kNtStatusFloatOverflow);

    // Exhaustive check across all 64 pending patterns x SF in {0, 1}.
    for (u16 sf = 0; sf < 2u; ++sf)
    {
        for (u16 pending = 0; pending < 64u; ++pending)
        {
            const u16 fsw = static_cast<u16>(pending | (sf != 0u ? kX87StatusStackFault : 0u));
            u32 expected = kNtStatusFloatInvalidOperation;
            if ((pending & kX87ExceptionInvalid) != 0u)
                expected = (sf != 0u) ? kNtStatusFloatStackCheck : kNtStatusFloatInvalidOperation;
            else if ((pending & kX87ExceptionDenormal) != 0u)
                expected = kNtStatusFloatDenormalOperand;
            else if ((pending & kX87ExceptionZeroDivide) != 0u)
                expected = kNtStatusFloatDivideByZero;
            else if ((pending & kX87ExceptionOverflow) != 0u)
                expected = kNtStatusFloatOverflow;
            else if ((pending & kX87ExceptionUnderflow) != 0u)
                expected = kNtStatusFloatUnderflow;
            else if ((pending & kX87ExceptionPrecision) != 0u)
                expected = kNtStatusFloatInexactResult;

            EXPECT_EQ(DecodeX87FswToNtStatus(fsw, 0x0000u), expected);

            // Also verify masking out bits that aren't in `pending` while setting
            // all flags in FSW produces the exact same result.
            const u16 fcw_mask_complement = static_cast<u16>((~pending) & kX87ExceptionMask);
            const u16 all_flags_fsw = static_cast<u16>(kX87ExceptionMask | (sf != 0u ? kX87StatusStackFault : 0u));
            EXPECT_EQ(DecodeX87FswToNtStatus(all_flags_fsw, fcw_mask_complement), expected);
        }
    }
}

void TestMxcsrDecodeExhaustive()
{
    using namespace duetos::arch;

    // Single unmasked exceptions (all 6).
    const u32 single_flags[6] = {
        kMxcsrExceptionInvalid,  kMxcsrExceptionDenormal,  kMxcsrExceptionZeroDivide,
        kMxcsrExceptionOverflow, kMxcsrExceptionUnderflow, kMxcsrExceptionPrecision,
    };
    const u32 single_status[6] = {
        kNtStatusFloatInvalidOperation, kNtStatusFloatDenormalOperand, kNtStatusFloatDivideByZero,
        kNtStatusFloatOverflow,         kNtStatusFloatUnderflow,       kNtStatusFloatInexactResult,
    };

    for (u32 i = 0; i < 6u; ++i)
    {
        // Only bit i unmasked, all other 5 flags set AND masked -> exact status[i].
        const u32 other_masks = (kMxcsrExceptionMask & ~single_flags[i]) << kMxcsrMaskShift;
        const u32 mxcsr = kMxcsrExceptionMask | other_masks;
        EXPECT_EQ(DecodeMxcsrToNtStatus(mxcsr), single_status[i]);

        // Unrelated control bits (DAZ=bit 6, RC=bits 13..14, FTZ=bit 15) ignored.
        EXPECT_EQ(DecodeMxcsrToNtStatus(mxcsr | 0xE040u), single_status[i]);
    }

    // Zero pending / all masked -> STATUS_FLOAT_MULTIPLE_TRAPS.
    EXPECT_EQ(DecodeMxcsrToNtStatus(0x0000u), kNtStatusFloatMultipleTraps);
    EXPECT_EQ(DecodeMxcsrToNtStatus(0x1F80u), kNtStatusFloatMultipleTraps);
    EXPECT_EQ(DecodeMxcsrToNtStatus(0x1FBFu), kNtStatusFloatMultipleTraps);

    // Exhaustive check across all 64 unmasked pending patterns.
    for (u32 pending = 0; pending < 64u; ++pending)
    {
        u32 popcount = 0;
        u32 single_idx = 0;
        for (u32 b = 0; b < 6u; ++b)
        {
            if ((pending & (1u << b)) != 0u)
            {
                ++popcount;
                single_idx = b;
            }
        }
        const u32 expected = (popcount == 1u) ? single_status[single_idx] : kNtStatusFloatMultipleTraps;

        // Direct unmasked pattern (all masks = 0).
        EXPECT_EQ(DecodeMxcsrToNtStatus(pending), expected);

        // All 6 flags set in low bits, masked complement in bits 7..12.
        const u32 masked_complement = ((~pending) & kMxcsrExceptionMask) << kMxcsrMaskShift;
        EXPECT_EQ(DecodeMxcsrToNtStatus(kMxcsrExceptionMask | masked_complement), expected);
    }
}

// =========================================================================
// 2. Linux Fault-Safe wait4/waitid Claim / Commit / Abort + WNOWAIT Model
// =========================================================================

enum class ChildState : u8
{
    Free = 0,
    Live,
    Exited,
    Reaping,
};

enum class WaitResult : u8
{
    NoMatchingChild,
    Pending,
    Exited,
};

struct ChildExit
{
    u64 pid = 0;
    u32 exit_code = 0;
    u8 exit_signal = 0;
    bool was_signaled = false;
};

struct ChildRelation
{
    ChildState state = ChildState::Free;
    u64 claim_token = 0;
    ChildExit exit{};
};

struct WaitTableModel
{
    static constexpr u64 kCap = 64;
    std::mutex lock;
    ChildRelation rows[kCap]{};
    u64 count = 0;
    u64 event_seq = 0;
    u64 next_token = 0;

    bool RegisterLive(u64 pid)
    {
        std::lock_guard<std::mutex> guard(lock);
        for (u64 i = 0; i < kCap; ++i)
        {
            if (rows[i].state == ChildState::Free)
            {
                rows[i].state = ChildState::Live;
                rows[i].claim_token = 0;
                rows[i].exit = ChildExit{pid, 0, 0, false};
                ++count;
                ++event_seq;
                return true;
            }
        }
        return false;
    }

    bool PublishExit(u64 pid, u32 code, bool signaled = false, u8 sig = 0)
    {
        std::lock_guard<std::mutex> guard(lock);
        for (u64 i = 0; i < kCap; ++i)
        {
            if (rows[i].state == ChildState::Live && rows[i].exit.pid == pid)
            {
                rows[i].exit.exit_code = code;
                rows[i].exit.was_signaled = signaled;
                rows[i].exit.exit_signal = sig;
                rows[i].state = ChildState::Exited;
                ++event_seq;
                return true;
            }
        }
        return false;
    }

    WaitResult Claim(i64 target_pid, ChildExit* exit_out, u64* token_out, u64* seq_out)
    {
        *exit_out = ChildExit{};
        *token_out = 0;
        bool matching = false;
        std::lock_guard<std::mutex> guard(lock);
        for (u64 i = 0; i < kCap; ++i)
        {
            if (rows[i].state == ChildState::Free ||
                (target_pid > 0 && static_cast<i64>(rows[i].exit.pid) != target_pid))
                continue;
            matching = true;
            if (rows[i].state != ChildState::Exited)
                continue;
            u64 token = ++next_token;
            if (token == 0)
                token = ++next_token;
            rows[i].state = ChildState::Reaping;
            rows[i].claim_token = token;
            *exit_out = rows[i].exit;
            *token_out = token;
            *seq_out = event_seq;
            return WaitResult::Exited;
        }
        *seq_out = event_seq;
        return matching ? WaitResult::Pending : WaitResult::NoMatchingChild;
    }

    bool Commit(u64 token)
    {
        if (token == 0)
            return false;
        std::lock_guard<std::mutex> guard(lock);
        for (u64 i = 0; i < kCap; ++i)
        {
            if (rows[i].state == ChildState::Reaping && rows[i].claim_token == token)
            {
                rows[i] = ChildRelation{};
                --count;
                ++event_seq;
                return true;
            }
        }
        return false;
    }

    bool Abort(u64 token)
    {
        if (token == 0)
            return false;
        std::lock_guard<std::mutex> guard(lock);
        for (u64 i = 0; i < kCap; ++i)
        {
            if (rows[i].state == ChildState::Reaping && rows[i].claim_token == token)
            {
                rows[i].state = ChildState::Exited;
                rows[i].claim_token = 0;
                ++event_seq;
                return true;
            }
        }
        return false;
    }
};

void TestWaitClaimFaultRollbackAndWnowait()
{
    WaitTableModel t;
    EXPECT_TRUE(t.RegisterLive(101));
    EXPECT_TRUE(t.PublishExit(101, 42));

    // 1. Fault-safe wait4: claim -> EFAULT -> abort -> child preserved -> retry succeeds.
    ChildExit ex{};
    u64 tok1 = 0;
    u64 seq1 = 0;
    EXPECT_EQ(t.Claim(101, &ex, &tok1, &seq1), WaitResult::Exited);
    EXPECT_EQ(ex.pid, 101u);
    EXPECT_EQ(ex.exit_code, 42u);
    EXPECT_TRUE(tok1 != 0);

    // While tok1 is in-flight (Reaping), sibling waiter sees Pending — NOT ECHILD and NOT Exited.
    ChildExit ex_sib{};
    u64 tok_sib = 0;
    u64 seq_sib = 0;
    EXPECT_EQ(t.Claim(101, &ex_sib, &tok_sib, &seq_sib), WaitResult::Pending);
    EXPECT_EQ(t.Claim(-1, &ex_sib, &tok_sib, &seq_sib), WaitResult::Pending);

    // Simulate EFAULT during CopyToUser -> Abort restores Exited and bumps event_seq.
    EXPECT_TRUE(t.Abort(tok1));
    EXPECT_FALSE(t.Abort(tok1));  // double-abort rejected
    EXPECT_FALSE(t.Commit(tok1)); // stale token rejected

    // 2. WNOWAIT non-consuming peek: claim -> copy succeeds -> abort -> child stays Exited.
    u64 tok2 = 0;
    u64 seq2 = 0;
    EXPECT_EQ(t.Claim(101, &ex, &tok2, &seq2), WaitResult::Exited);
    EXPECT_TRUE(seq2 > seq1);
    EXPECT_TRUE(tok2 != tok1);
    EXPECT_EQ(ex.exit_code, 42u);
    EXPECT_TRUE(t.Abort(tok2));

    // Second WNOWAIT peek still sees child 101.
    u64 tok3 = 0;
    u64 seq3 = 0;
    EXPECT_EQ(t.Claim(-1, &ex, &tok3, &seq3), WaitResult::Exited);
    EXPECT_EQ(ex.pid, 101u);
    EXPECT_TRUE(t.Abort(tok3));

    // 3. Final normal wait4 commits and consumes row -> subsequent wait returns NoMatchingChild.
    u64 tok4 = 0;
    u64 seq4 = 0;
    EXPECT_EQ(t.Claim(101, &ex, &tok4, &seq4), WaitResult::Exited);
    EXPECT_TRUE(t.Commit(tok4));
    EXPECT_EQ(t.count, 0u);
    EXPECT_EQ(t.Claim(101, &ex, &tok_sib, &seq_sib), WaitResult::NoMatchingChild);
    EXPECT_EQ(t.Claim(-1, &ex, &tok_sib, &seq_sib), WaitResult::NoMatchingChild);
}

void TestWaitConcurrentNoDoubleReap()
{
    WaitTableModel t;
    constexpr u64 kChildren = 48;
    for (u64 pid = 1000; pid < 1000 + kChildren; ++pid)
    {
        EXPECT_TRUE(t.RegisterLive(pid));
        EXPECT_TRUE(t.PublishExit(pid, static_cast<u32>(pid & 0xFFu)));
    }

    std::atomic<u32> reaped_counts[kChildren]{};
    std::atomic<u64> total_reaped{0};
    std::atomic<u64> total_aborts{0};

    constexpr int kThreads = 6;
    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int tid = 0; tid < kThreads; ++tid)
    {
        workers.emplace_back(
            [&, tid]()
            {
                u64 iter = 0;
                while (true)
                {
                    ChildExit ex{};
                    u64 tok = 0;
                    u64 seq = 0;
                    const WaitResult r = t.Claim(-1, &ex, &tok, &seq);
                    if (r == WaitResult::NoMatchingChild)
                        break;
                    if (r == WaitResult::Pending)
                    {
                        std::this_thread::yield();
                        continue;
                    }
                    // Exercise both EFAULT/WNOWAIT abort and commit concurrently.
                    if (((iter++ + static_cast<u64>(tid)) % 3u) == 0u)
                    {
                        EXPECT_TRUE(t.Abort(tok));
                        total_aborts.fetch_add(1, std::memory_order_relaxed);
                    }
                    else
                    {
                        EXPECT_TRUE(t.Commit(tok));
                        EXPECT_TRUE(ex.pid >= 1000u && ex.pid < 1000u + kChildren);
                        reaped_counts[ex.pid - 1000u].fetch_add(1, std::memory_order_relaxed);
                        total_reaped.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            });
    }
    for (auto& w : workers)
        w.join();

    EXPECT_EQ(total_reaped.load(), kChildren);
    EXPECT_TRUE(total_aborts.load() > 0u);
    EXPECT_EQ(t.count, 0u);
    for (u64 i = 0; i < kChildren; ++i)
        EXPECT_EQ(reaped_counts[i].load(), 1u);
}

// =========================================================================
// 3. Same-OFD copy_file_range Overlapping Chunk Copy & Offset Semantics
// =========================================================================

struct SameOfdCopyResult
{
    u64 copied = 0;
    u64 final_src_off = 0;
    u64 final_dst_off = 0;
    u64 ofd_offset = 0;
    bool used_backward = false;
};

SameOfdCopyResult RunSameOfdChunkCopy(std::vector<u8>& file, u64 initial_ofd_off, bool explicit_in, u64 in_arg,
                                      bool explicit_out, u64 out_arg, u64 len, u64 chunk_cap)
{
    SameOfdCopyResult res{};
    res.ofd_offset = initial_ofd_off;
    const u64 src_base = explicit_in ? in_arg : initial_ofd_off;
    const u64 dst_base = explicit_out ? out_arg : initial_ofd_off;
    const u64 src_size = file.size();
    if (src_base > src_size)
    {
        res.final_src_off = src_base;
        res.final_dst_off = dst_base;
        return res;
    }

    const u64 avail = src_size - src_base;
    const u64 to_copy = (len < avail) ? len : avail;
    const bool copy_backward = (dst_base > src_base) && ((dst_base - src_base) < to_copy);
    res.used_backward = copy_backward;

    if (dst_base + to_copy > file.size())
        file.resize(static_cast<size_t>(dst_base + to_copy), 0u);

    std::vector<u8> stage(static_cast<size_t>(chunk_cap), 0u);
    u64 total = 0;
    if (copy_backward)
    {
        u64 remaining = to_copy;
        while (remaining > 0)
        {
            const u64 want = (remaining < chunk_cap) ? remaining : chunk_cap;
            const u64 chunk_src = src_base + (remaining - want);
            const u64 chunk_dst = dst_base + (remaining - want);
            std::memcpy(stage.data(), file.data() + chunk_src, static_cast<size_t>(want));
            std::memcpy(file.data() + chunk_dst, stage.data(), static_cast<size_t>(want));
            total += want;
            remaining -= want;
        }
    }
    else
    {
        while (total < to_copy)
        {
            const u64 want = ((to_copy - total) < chunk_cap) ? (to_copy - total) : chunk_cap;
            const u64 cur_src = src_base + total;
            const u64 cur_dst = dst_base + total;
            std::memcpy(stage.data(), file.data() + cur_src, static_cast<size_t>(want));
            std::memcpy(file.data() + cur_dst, stage.data(), static_cast<size_t>(want));
            total += want;
        }
    }

    res.copied = total;
    res.final_src_off = src_base + total;
    res.final_dst_off = dst_base + total;
    // Matches extra_syscalls.cpp same_ofd offset-update rule:
    if (!explicit_in)
        res.ofd_offset = res.final_src_off;
    if (!explicit_out && explicit_in)
        res.ofd_offset = res.final_dst_off;
    return res;
}

void TestSameOfdCopyFileRange()
{
    auto make_pattern = [](size_t n)
    {
        std::vector<u8> v(n);
        for (size_t i = 0; i < n; ++i)
            v[i] = static_cast<u8>((i * 37u + 13u) & 0xFFu);
        return v;
    };

    // 1. Overlapping forward shift (dst > src && dst < src + len): must copy backward across chunks.
    {
        auto actual = make_pattern(128);
        auto expected = actual;
        std::memmove(expected.data() + 17, expected.data() + 10, 95);

        const auto res = RunSameOfdChunkCopy(actual, /*ofd=*/5, /*exp_in=*/true, 10, /*exp_out=*/true, 17, 95,
                                             /*chunk_cap=*/16);
        EXPECT_TRUE(res.used_backward);
        EXPECT_EQ(res.copied, 95u);
        EXPECT_EQ(res.final_src_off, 105u);
        EXPECT_EQ(res.final_dst_off, 112u);
        EXPECT_EQ(res.ofd_offset, 5u); // both explicit -> shared OFD untouched
        EXPECT_TRUE(actual == expected);
    }

    // 2. Overlapping backward shift (dst < src && src < dst + len): forward chunking is safe.
    {
        auto actual = make_pattern(128);
        auto expected = actual;
        std::memmove(expected.data() + 6, expected.data() + 20, 90);

        const auto res = RunSameOfdChunkCopy(actual, /*ofd=*/20, /*exp_in=*/false, 0, /*exp_out=*/true, 6, 90,
                                             /*chunk_cap=*/16);
        EXPECT_FALSE(res.used_backward);
        EXPECT_EQ(res.copied, 90u);
        EXPECT_EQ(res.final_src_off, 110u);
        EXPECT_EQ(res.final_dst_off, 96u);
        EXPECT_EQ(res.ofd_offset, 110u); // implicit in advances shared OFD
        EXPECT_TRUE(actual == expected);
    }

    // 3. Explicit in + implicit out on same OFD with overlapping extension past EOF.
    {
        auto actual = make_pattern(64);
        auto expected = actual;
        expected.resize(84, 0u);
        std::memmove(expected.data() + 34, expected.data() + 14, 50);

        const auto res = RunSameOfdChunkCopy(actual, /*ofd=*/34, /*exp_in=*/true, 14, /*exp_out=*/false, 0, 50,
                                             /*chunk_cap=*/12);
        EXPECT_TRUE(res.used_backward);
        EXPECT_EQ(res.copied, 50u);
        EXPECT_EQ(res.final_src_off, 64u);
        EXPECT_EQ(res.final_dst_off, 84u);
        EXPECT_EQ(res.ofd_offset, 84u); // implicit out advances shared OFD
        EXPECT_TRUE(actual == expected);
    }

    // 4. Both implicit on same OFD (src == dst == ofd_pos): advances shared OFD once, bytes intact.
    {
        auto actual = make_pattern(64);
        const auto expected = actual;
        const auto res = RunSameOfdChunkCopy(actual, /*ofd=*/12, /*exp_in=*/false, 0, /*exp_out=*/false, 0, 30,
                                             /*chunk_cap=*/8);
        EXPECT_FALSE(res.used_backward);
        EXPECT_EQ(res.copied, 30u);
        EXPECT_EQ(res.ofd_offset, 42u);
        EXPECT_TRUE(actual == expected);
    }

    // 5. src_off past EOF copies 0 bytes without corrupting file or OFD.
    {
        auto actual = make_pattern(32);
        const auto expected = actual;
        const auto res = RunSameOfdChunkCopy(actual, /*ofd=*/7, /*exp_in=*/true, 40, /*exp_out=*/true, 0, 16,
                                             /*chunk_cap=*/16);
        EXPECT_EQ(res.copied, 0u);
        EXPECT_EQ(res.ofd_offset, 7u);
        EXPECT_TRUE(actual == expected);
    }
}

// =========================================================================
// 4. POSIX MQ Per-MQD mq_notify Tracking & Cleanup Model
// =========================================================================

struct MqNotifyReg
{
    bool registered = false;
    u32 sigev_notify = 0;
    i32 sigev_signo = 0;
    u32 owner_mqd = 0;
    u64 owner_pid = 0;
};

struct MqNotifyQueueModel
{
    u32 count = 0;
    u32 blocked_readers = 0;
    MqNotifyReg notify{};

    i64 Notify(u64 pid, u32 mqd, bool has_sevp, i32 sigev_notify, i32 sigev_signo)
    {
        if (!has_sevp)
        {
            if (notify.registered && notify.owner_pid == pid)
                notify = MqNotifyReg{};
            return 0;
        }
        if (sigev_notify != 0 && sigev_notify != 1 && sigev_notify != 2)
            return -22; // -EINVAL
        if (sigev_notify == 0 && (sigev_signo <= 0 || sigev_signo > 64))
            return -22; // -EINVAL
        if (notify.registered)
            return -16; // -EBUSY
        notify.registered = true;
        notify.sigev_notify = static_cast<u32>(sigev_notify);
        notify.sigev_signo = sigev_signo;
        notify.owner_mqd = mqd;
        notify.owner_pid = pid;
        return 0;
    }

    void ClearForFd(u64 pid, u32 mqd)
    {
        if (notify.registered && notify.owner_pid == pid && notify.owner_mqd == mqd)
            notify = MqNotifyReg{};
    }

    void ClearForProcess(u64 pid)
    {
        if (notify.registered && notify.owner_pid == pid)
            notify = MqNotifyReg{};
    }

    // Returns fired signal number (or 0 if no notification fired).
    i32 SendOne()
    {
        const bool was_empty = (count == 0);
        ++count;
        if (was_empty && notify.registered && blocked_readers == 0)
        {
            const MqNotifyReg fired = notify;
            notify = MqNotifyReg{};
            if (fired.sigev_notify == 0)
                return fired.sigev_signo;
        }
        return 0;
    }
};

void TestPosixMqNotifyCleanup()
{
    MqNotifyQueueModel q;

    // Invalid notify mode / signo rejected with -EINVAL.
    EXPECT_EQ(q.Notify(10, 3, true, 99, 10), -22);
    EXPECT_EQ(q.Notify(10, 3, true, 0, 0), -22);
    EXPECT_EQ(q.Notify(10, 3, true, 0, 65), -22);

    // Register on (pid=10, mqd=3).
    EXPECT_EQ(q.Notify(10, 3, true, 0, 12 /*SIGUSR2*/), 0);
    EXPECT_TRUE(q.notify.registered);
    EXPECT_EQ(q.notify.owner_pid, 10u);
    EXPECT_EQ(q.notify.owner_mqd, 3u);

    // Second registration (same or different process) fails with -EBUSY.
    EXPECT_EQ(q.Notify(10, 4, true, 0, 10), -16);
    EXPECT_EQ(q.Notify(20, 3, true, 0, 10), -16);

    // Non-owner NULL deregister leaves pid 10's registration intact.
    EXPECT_EQ(q.Notify(20, 3, false, 0, 0), 0);
    EXPECT_TRUE(q.notify.registered);

    // Closing an unrelated mqd (4) in pid 10 or same mqd number (3) in pid 20
    // must NOT clear (pid=10, mqd=3).
    q.ClearForFd(10, 4);
    EXPECT_TRUE(q.notify.registered);
    q.ClearForFd(20, 3);
    EXPECT_TRUE(q.notify.registered);

    // Closing the exact registered mqd (pid=10, mqd=3) clears the registration!
    q.ClearForFd(10, 3);
    EXPECT_FALSE(q.notify.registered);

    // Another process can now register cleanly without stale -EBUSY.
    EXPECT_EQ(q.Notify(20, 5, true, 0, 10 /*SIGUSR1*/), 0);
    EXPECT_TRUE(q.notify.registered);

    // Send while a receiver is blocked does NOT consume the registration.
    q.blocked_readers = 1;
    EXPECT_EQ(q.SendOne(), 0);
    EXPECT_TRUE(q.notify.registered);
    q.blocked_readers = 0;

    // Drain queue, then send empty -> non-empty with no blocked reader: fires one-shot!
    q.count = 0;
    EXPECT_EQ(q.SendOne(), 10);
    EXPECT_FALSE(q.notify.registered);

    // Process-exit sweep clears remaining registrations owned by exiting PID.
    EXPECT_EQ(q.Notify(30, 6, true, 1 /*SIGEV_NONE*/, 0), 0);
    q.ClearForProcess(20);
    EXPECT_TRUE(q.notify.registered);
    q.ClearForProcess(30);
    EXPECT_FALSE(q.notify.registered);
}

} // namespace

int main()
{
    TestX87DecodeExhaustive();
    TestMxcsrDecodeExhaustive();
    TestWaitClaimFaultRollbackAndWnowait();
    TestWaitConcurrentNoDoubleReap();
    TestSameOfdCopyFileRange();
    TestPosixMqNotifyCleanup();
    return duetos_host_test::finish_main("test_linux_fp_wave9");
}
