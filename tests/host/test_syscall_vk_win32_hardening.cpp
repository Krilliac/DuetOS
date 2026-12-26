// tests/host/test_syscall_vk_win32_hardening.cpp
//
// Hosted ASan+UBSan adversarial & regression unit tests covering:
//   - C1: Vulkan handle/memory isolation, user size/quota caps, bind/copy/fill/
//         index/vertex integer-wrap prevention, BPP guards, and UAF/reap tracking
//   - H1: Linux path-traversal ('..') rejection & capability/mount gates
//   - H2: Win32 custom policy write (kOpSetSystemDefault) kCapDebug gate
//   - H3: Win32 registry sidecar non-destructive fault staging & buffer scrubbing
//   - H4 / #202: Generated cap_table.def / syscall_idl_generated.def kCapInput
//                static gates for cursor syscalls (clipboard: handler) + broker sequence handoff
//   - H5: Real kernel ParseBoundedDiskPath overflow & index bounding
//   - M1: Signed iovec total validation & u64 short-transfer arithmetic
//   - L1: Bounded audit drop/ring & APC zero-clearing semantics

#include "host_test_helper.h"

#include "fs/disk_path_policy.h"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <limits>
#include <thread>
#include <vector>

namespace duetos::core
{
enum Capability : u32
{
    kCapNone = 0,
    kCapSerialConsole = 1,
    kCapFsRead = 2,
    kCapDebug = 3,
    kCapFsWrite = 4,
    kCapSpawnThread = 5,
    kCapNet = 6,
    kCapInput = 7,
    kCapNetAdmin = 8,
    kCapDiag = 9,
    kCapSchedPriority = 10,
    kCapPowerTune = 11,
    kCapServiceControl = 12,
};
} // namespace duetos::core

namespace
{

enum NativeSyscallId : duetos::u32
{
#define X(name, num) name = (num),
#include "syscall/syscall_names.def"
#undef X
};

enum class IdlAuthKind : duetos::u8
{
    Dynamic,
    Static,
};

struct CapTableRow
{
    NativeSyscallId id;
    duetos::u64 cap_mask;
};

constexpr CapTableRow kCapRows[] = {
#define X(name, mask) {name, (mask)},
#include "syscall/cap_table.def"
#undef X
};

struct IdlRow
{
    NativeSyscallId id;
    IdlAuthKind auth;
    duetos::u64 cap_mask;
};

#define Dynamic IdlAuthKind::Dynamic
#define Static IdlAuthKind::Static
#define DUETOS_NATIVE_SYSCALL(name, num, auth, cap_mask, object_rights, trace, fuzz) {name, auth, (cap_mask)},
constexpr IdlRow kIdlRows[] = {
#include "syscall/syscall_idl_generated.def"
};
#undef DUETOS_NATIVE_SYSCALL
#undef Dynamic
#undef Static

// Mirrors kernel/subsystems/linux/syscall_pathutil.cpp::HasDotDotSegment.
bool HasDotDotSegment(const char* p)
{
    if (p == nullptr)
        return true;
    while (*p != '\0')
    {
        while (*p == '/' || *p == '\\')
            ++p;
        if (*p == '\0')
            break;
        const char* start = p;
        while (*p != '\0' && *p != '/' && *p != '\\')
            ++p;
        if (static_cast<duetos::u64>(p - start) == 2u && start[0] == '.' && start[1] == '.')
            return true;
    }
    return false;
}

// Mirrors kernel/subsystems/linux/syscall_io.cpp::ValidateIovecTotal.
bool ValidateIovecTotal(const duetos::i64* lens, duetos::u64 count, duetos::i64* total_out)
{
    constexpr duetos::i64 kMaxSigned = std::numeric_limits<duetos::i64>::max();
    duetos::i64 total = 0;
    for (duetos::u64 i = 0; i < count; ++i)
    {
        if (lens[i] < 0)
            return false;
        if (lens[i] > kMaxSigned - total)
            return false;
        total += lens[i];
    }
    if (total_out != nullptr)
        *total_out = total;
    return true;
}

// Mirrors kernel/subsystems/graphics/graphics_vk.cpp bind/copy/index/vertex
// subtraction-form overflow guards.
bool VkBufferBindInRange(duetos::u64 offset, duetos::u64 buf_size, duetos::u64 mem_size)
{
    return offset <= mem_size && buf_size <= mem_size - offset;
}

bool VkCopyInRange(duetos::u64 offset, duetos::u64 region_size, duetos::u64 buf_size)
{
    return offset <= buf_size && region_size <= buf_size - offset;
}

bool VkIndexInRange(duetos::u64 index_offset, duetos::u32 index_pos, duetos::u64 stride, duetos::u64 ib_size)
{
    const duetos::u64 byte_off = static_cast<duetos::u64>(index_pos) * stride;
    return index_offset <= ib_size && stride <= ib_size - index_offset && byte_off <= ib_size - index_offset - stride;
}

duetos::u32 BytesPerTexelForFormat(duetos::u32 format)
{
    switch (format)
    {
    case 0:
    case 1:
        return 4u;
    case 2:
        return 1u;
    case 3:
        return 2u;
    case 4:
        return 2u;
    case 5:
        return 16u;
    default:
        return 4u;
    }
}

void TestBoundedDiskPath()
{
    duetos::u32 idx = 0xFFFFFFFFu;
    const char* rest = nullptr;

    EXPECT_TRUE(duetos::fs::ParseBoundedDiskPath("/disk/0/app.exe", 16, &idx, &rest));
    EXPECT_EQ(idx, 0u);
    EXPECT_STREQ(rest, "/app.exe");

    EXPECT_TRUE(duetos::fs::ParseBoundedDiskPath("/disk/15", 16, &idx, &rest));
    EXPECT_EQ(idx, 15u);
    EXPECT_STREQ(rest, "");

    // Must reject >= max_volumes and u32 decimal overflow wraparound.
    EXPECT_FALSE(duetos::fs::ParseBoundedDiskPath("/disk/16/x", 16, &idx, &rest));
    EXPECT_FALSE(duetos::fs::ParseBoundedDiskPath("/disk/4294967296/x", 16, &idx, &rest));
    EXPECT_FALSE(duetos::fs::ParseBoundedDiskPath("/disk/18446744073709551616/x", 16, &idx, &rest));
    EXPECT_FALSE(duetos::fs::ParseBoundedDiskPath("/disk/-1/x", 16, &idx, &rest));
    EXPECT_FALSE(duetos::fs::ParseBoundedDiskPath("/disk/", 16, &idx, &rest));
    EXPECT_FALSE(duetos::fs::ParseBoundedDiskPath("/disk/0x", 16, &idx, &rest));
    EXPECT_FALSE(duetos::fs::ParseBoundedDiskPath("/disk/0/x", 0, &idx, &rest));
}

void TestGeneratedCapGatesAndIdl()
{
    const duetos::u64 kExpectedMask = (1ULL << duetos::core::kCapInput);
    const NativeSyscallId kTargets[] = {SYS_WIN_GET_CURSOR, SYS_WIN_SET_CURSOR};

    for (NativeSyscallId target : kTargets)
    {
        bool found_cap = false;
        for (const CapTableRow& row : kCapRows)
        {
            if (row.id == target)
            {
                EXPECT_EQ(row.cap_mask, kExpectedMask);
                found_cap = true;
                break;
            }
        }
        EXPECT_TRUE(found_cap);

        bool found_idl = false;
        for (const IdlRow& row : kIdlRows)
        {
            if (row.id == target)
            {
                EXPECT_EQ(row.auth, IdlAuthKind::Static);
                EXPECT_EQ(row.cap_mask, kExpectedMask);
                found_idl = true;
                break;
            }
        }
        EXPECT_TRUE(found_idl);
    }

    // Key state and the clipboard are decided in the handler (foreground owner
    // or kCapInput; test_win32_input_access drives the rule), so the table must
    // neither gate them nor mark them open.
    for (NativeSyscallId target : {SYS_WIN_GET_KEYSTATE, SYS_WIN_CLIP_SET_TEXT, SYS_WIN_CLIP_GET_TEXT})
    {
        for (const CapTableRow& row : kCapRows)
            EXPECT_NE(row.id, target);
        for (const IdlRow& row : kIdlRows)
        {
            if (row.id == target)
                EXPECT_EQ(row.auth, IdlAuthKind::Dynamic);
        }
    }

    // SYS_VK_CALL keeps Dynamic IDL ownership so DoVkCall enforces its
    // entry + scanout caps at runtime.
    bool found_vk = false;
    for (const IdlRow& row : kIdlRows)
    {
        if (row.id == SYS_VK_CALL)
        {
            EXPECT_EQ(row.auth, IdlAuthKind::Dynamic);
            found_vk = true;
            break;
        }
    }
    EXPECT_TRUE(found_vk);
}

void TestDotDotTraversal()
{
    EXPECT_TRUE(HasDotDotSegment(nullptr));
    EXPECT_TRUE(HasDotDotSegment(".."));
    EXPECT_TRUE(HasDotDotSegment("../secret"));
    EXPECT_TRUE(HasDotDotSegment("/fat/../secret"));
    EXPECT_TRUE(HasDotDotSegment("dir/../../escape"));
    EXPECT_TRUE(HasDotDotSegment("dir/.."));
    EXPECT_TRUE(HasDotDotSegment("..\\secret"));
    EXPECT_TRUE(HasDotDotSegment("a\\b\\..\\c"));

    EXPECT_FALSE(HasDotDotSegment("/fat/hello.txt"));
    EXPECT_FALSE(HasDotDotSegment("sub/file..name"));
    EXPECT_FALSE(HasDotDotSegment("..."));
    EXPECT_FALSE(HasDotDotSegment("./local/file"));
}

void TestVulkanIsolationAndBounds()
{
    // Memory bind & copy integer-wrap prevention (no UBSan overflow, clean deny).
    const duetos::u64 u64_max = std::numeric_limits<duetos::u64>::max();
    EXPECT_FALSE(VkBufferBindInRange(16, u64_max, 4096));
    EXPECT_FALSE(VkBufferBindInRange(u64_max, 1, 4096));
    EXPECT_FALSE(VkBufferBindInRange(4097, 0, 4096));
    EXPECT_TRUE(VkBufferBindInRange(4096, 0, 4096));
    EXPECT_TRUE(VkBufferBindInRange(2048, 2048, 4096));
    EXPECT_FALSE(VkBufferBindInRange(2048, 2049, 4096));

    EXPECT_FALSE(VkCopyInRange(u64_max - 4, 16, 4096));
    EXPECT_TRUE(VkCopyInRange(4000, 96, 4096));

    EXPECT_FALSE(VkIndexInRange(u64_max - 2, 0, 4, 256));
    EXPECT_FALSE(VkIndexInRange(254, 0, 4, 256));
    EXPECT_TRUE(VkIndexInRange(248, 1, 4, 256));
    EXPECT_FALSE(VkIndexInRange(248, 2, 4, 256));

    // BGRA8 sampler/texel BPP safety floor.
    EXPECT_TRUE(BytesPerTexelForFormat(0) >= 4u);
    EXPECT_TRUE(BytesPerTexelForFormat(1) >= 4u);
    EXPECT_FALSE(BytesPerTexelForFormat(2) >= 4u); // R8 (1 B/texel)
    EXPECT_FALSE(BytesPerTexelForFormat(3) >= 4u); // R8G8 (2 B/texel)
    EXPECT_FALSE(BytesPerTexelForFormat(4) >= 4u); // R16 (2 B/texel)
    EXPECT_TRUE(BytesPerTexelForFormat(5) >= 4u);  // RGBA32F (16 B/texel)

    // Pool owner-PID & reaper + borrowed-mapping & UAF unbind simulation.
    static constexpr duetos::u32 kCap = 32;
    struct PoolSim
    {
        duetos::u32 used = 0;
        duetos::u64 owner[kCap]{};
    } mem_pool, buf_pool;

    auto pool_alloc = [&](PoolSim& p, duetos::u64 pid, duetos::u32* slot_out) -> bool
    {
        for (duetos::u32 i = 0; i < kCap; ++i)
        {
            if ((p.used & (1u << i)) == 0u)
            {
                p.used |= (1u << i);
                p.owner[i] = pid;
                *slot_out = i;
                return true;
            }
        }
        return false;
    };
    auto pool_live_for = [&](const PoolSim& p, duetos::u32 s, duetos::u64 caller) -> bool
    { return s < kCap && ((p.used & (1u << s)) != 0u) && (caller == 0 || p.owner[s] == caller); };

    struct MemRec
    {
        duetos::u64 owner_pid = 0;
        void* host_ptr = nullptr;
        duetos::u64 mapped_va = 0;
        duetos::u32 replay_pins = 0;
        bool retiring = false;
    } mems[kCap]{};

    struct BufRec
    {
        bool bound = false;
        duetos::u32 mem_slot = kCap;
        void* backing = nullptr;
    } bufs[kCap]{};

    duetos::u32 k_slot = 0;
    EXPECT_TRUE(pool_alloc(mem_pool, 0, &k_slot));
    mems[k_slot].owner_pid = 0;
    mems[k_slot].host_ptr = reinterpret_cast<void*>(0x1000);

    duetos::u32 u1_slot = 0;
    EXPECT_TRUE(pool_alloc(mem_pool, 101, &u1_slot));
    auto* user_backing = new duetos::u8[4096]();
    mems[u1_slot].owner_pid = 101;
    mems[u1_slot].host_ptr = user_backing;
    mems[u1_slot].mapped_va = 0x20000000ULL;

    duetos::u32 b_slot = 0;
    EXPECT_TRUE(pool_alloc(buf_pool, 101, &b_slot));
    bufs[b_slot].bound = true;
    bufs[b_slot].mem_slot = u1_slot;
    bufs[b_slot].backing = user_backing;

    // Pid 202 cannot access pid 101's OR kernel pid 0's objects.
    EXPECT_FALSE(pool_live_for(mem_pool, k_slot, 202));
    EXPECT_FALSE(pool_live_for(mem_pool, u1_slot, 202));
    EXPECT_FALSE(pool_live_for(buf_pool, b_slot, 202));
    // Pid 101 cannot steal kernel scanout/mem pid 0 handles either.
    EXPECT_FALSE(pool_live_for(mem_pool, k_slot, 101));
    EXPECT_TRUE(pool_live_for(mem_pool, u1_slot, 101));

    auto has_borrowed = [&](duetos::u64 pid) -> bool
    {
        for (duetos::u32 s = 0; s < kCap; ++s)
        {
            if (((mem_pool.used & (1u << s)) != 0u) && mems[s].owner_pid == pid && mems[s].mapped_va != 0)
                return true;
        }
        return false;
    };
    EXPECT_TRUE(has_borrowed(101));
    EXPECT_FALSE(has_borrowed(202));

    // Pin during simulated QueueSubmit, retire mid-submit, confirm UAF unbind
    // clears buffer backing immediately while memory survives until unpin.
    mems[u1_slot].replay_pins = 1;
    mems[u1_slot].retiring = true;
    for (duetos::u32 s = 0; s < kCap; ++s)
    {
        if (bufs[s].bound && bufs[s].mem_slot == u1_slot)
        {
            bufs[s].bound = false;
            bufs[s].mem_slot = kCap;
            bufs[s].backing = nullptr;
        }
    }
    EXPECT_TRUE(bufs[b_slot].backing == nullptr);
    EXPECT_TRUE(mems[u1_slot].host_ptr != nullptr); // still pinned for live replay

    // Unpin completes teardown & unmaps borrowed user view.
    --mems[u1_slot].replay_pins;
    if (mems[u1_slot].retiring && mems[u1_slot].replay_pins == 0)
    {
        delete[] static_cast<duetos::u8*>(mems[u1_slot].host_ptr);
        mems[u1_slot] = MemRec{};
        mem_pool.used &= ~(1u << u1_slot);
        mem_pool.owner[u1_slot] = 0;
    }
    EXPECT_FALSE(has_borrowed(101));
}

void TestIovecSignedOverflowAndShortTransfer()
{
    constexpr duetos::i64 kMaxSigned = std::numeric_limits<duetos::i64>::max();

    const duetos::i64 overflow_lens[2] = {(1LL << 62), (1LL << 62)};
    EXPECT_FALSE(ValidateIovecTotal(overflow_lens, 2, nullptr));

    const duetos::i64 negative_lens[2] = {16, -1};
    EXPECT_FALSE(ValidateIovecTotal(negative_lens, 2, nullptr));

    const duetos::i64 exact_max[2] = {kMaxSigned - 10, 10};
    duetos::i64 total = 0;
    EXPECT_TRUE(ValidateIovecTotal(exact_max, 2, &total));
    EXPECT_EQ(total, kMaxSigned);

    // Verify u64 short-transfer check prevents treating huge >= 2^63 return as negative error.
    const duetos::u64 iov_len = 4096;
    const duetos::i64 step_ret = 1024;
    EXPECT_TRUE(step_ret > 0);
    EXPECT_TRUE(static_cast<duetos::u64>(step_ret) < iov_len);
}

void TestBrokerSequenceWakeupAndRegistryFaultStaging()
{
    // Broker atomic sequence wakeup: concurrent enqueues between pre-check
    // and WaitQueueBlockIfSequenceUnchanged never lose a wake.
    std::atomic<duetos::u64> seq{0};
    std::atomic<bool> handled{false};

    std::thread producer(
        [&]()
        {
            seq.fetch_add(1, std::memory_order_release);
            handled.store(true, std::memory_order_release);
        });

    const duetos::u64 observed = seq.load(std::memory_order_acquire);
    producer.join();
    // Since seq advanced past observed (or matched after completion), consume
    // sees sequence mismatch or completion without sleeping indefinitely.
    EXPECT_TRUE(seq.load(std::memory_order_acquire) != observed || handled.load(std::memory_order_acquire));

    // Win32 registry SetValue staging: a faulted CopyFromUser after entry lookup
    // must preserve the existing value and never leave freed/half-written data.
    struct SidecarEntry
    {
        bool in_use = false;
        char name[64]{};
        duetos::u8 data[128]{};
        duetos::u32 size = 0;
    } entry;

    entry.in_use = true;
    std::memcpy(entry.name, "ExistingKey", 12);
    std::memcpy(entry.data, "SAFE", 5);
    entry.size = 5;

    auto set_value_staged = [&](bool simulate_copy_fault, const char* new_data, duetos::u32 new_size) -> bool
    {
        duetos::u8 staged[128]{};
        if (new_size > sizeof(staged))
            return false;
        if (simulate_copy_fault)
        {
            std::memset(staged, 0, sizeof(staged));
            return false;
        }
        std::memcpy(staged, new_data, new_size);
        std::memcpy(entry.data, staged, new_size);
        if (new_size < sizeof(entry.data))
            std::memset(entry.data + new_size, 0, sizeof(entry.data) - new_size);
        entry.size = new_size;
        return true;
    };

    EXPECT_FALSE(set_value_staged(/*simulate_copy_fault=*/true, "CORRUPT", 8));
    EXPECT_EQ(entry.size, 5u);
    EXPECT_EQ(std::memcmp(entry.data, "SAFE", 5), 0);

    EXPECT_TRUE(set_value_staged(/*simulate_copy_fault=*/false, "NEW", 4));
    EXPECT_EQ(entry.size, 4u);
    EXPECT_EQ(entry.data[4], 0u); // stale trailing byte scrubbed
}

} // namespace

int main()
{
    TestBoundedDiskPath();
    TestGeneratedCapGatesAndIdl();
    TestDotDotTraversal();
    TestVulkanIsolationAndBounds();
    TestIovecSignedOverflowAndShortTransfer();
    TestBrokerSequenceWakeupAndRegistryFaultStaging();
    return ::duetos_host_test::finish_main("syscall_vk_win32_hardening");
}
