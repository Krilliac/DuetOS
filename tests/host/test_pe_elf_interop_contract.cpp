/*
 * Hosted unit & contract tests for Tier 7 native Linux ELF64 <-> Windows PE64
 * kernel-pipe interop.
 *
 * Covers:
 *   - userland/apps/interop_elf_pe/interop_protocol.h (framing, 8-bit binary
 *     transparency, FNV-1a checksum + byte-count verification, corruption /
 *     truncation / cross-direction rejection)
 *   - kernel/ipc/pipe_pool.{h,cpp} (multi-threaded Linux user-staged PipeWrite
 *     <-> Win32 kernel-staged PipeReadKernel and Win32 PipeWriteKernel <->
 *     Linux PipeRead across the 4096-byte ring boundary, parent refcount drop
 *     for EOF propagation, early consumer death -> EPIPE, zero leaked pipes)
 *   - Structural & subsystem-isolation contracts across spawn.{h,cpp},
 *     linux/syscall_{io,file}.cpp, ring3_smoke.cpp, interop_elf_pe fixtures,
 *     and tools/test/profile-boot-smoke.sh.
 */

#include "host_test_helper.h"
#include "ipc/pipe_pool.h"

#include "../../userland/apps/interop_elf_pe/interop_protocol.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace duetos;
using namespace duetos::ipc;

namespace
{

std::string ReadRepoFile(const char* rel_path)
{
    const std::string full = std::string(DUETOS_SOURCE_DIR) + "/" + rel_path;
    std::ifstream in(full, std::ios::binary);
    EXPECT_TRUE(in.good());
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::vector<u8> BuildWireStream(unsigned int dir)
{
    const unsigned int total = duetos_interop_total_len(dir);
    const unsigned long long hash = duetos_interop_compute_body_hash(dir);
    std::vector<u8> out(total);
    for (unsigned int i = 0; i < total; ++i)
    {
        out[i] = duetos_interop_wire_byte(dir, hash, i);
    }
    return out;
}

bool VerifyWireStream(unsigned int dir, const std::vector<u8>& bytes, unsigned int chunk_size)
{
    DuetosInteropVerifier verifier{};
    duetos_interop_verifier_init(&verifier, dir);
    size_t offset = 0;
    while (offset < bytes.size())
    {
        const size_t remaining = bytes.size() - offset;
        const unsigned int take =
            (remaining < static_cast<size_t>(chunk_size)) ? static_cast<unsigned int>(remaining) : chunk_size;
        duetos_interop_verifier_feed(&verifier, bytes.data() + offset, take);
        offset += take;
    }
    return duetos_interop_verifier_finish(&verifier) == 1;
}

void TestProtocolFramingAndCorruptionDetection()
{
    EXPECT_EQ(std::strlen(DUETOS_INTEROP_L2W_HEADER), static_cast<size_t>(DUETOS_INTEROP_L2W_HEADER_LEN));
    EXPECT_EQ(std::strlen(DUETOS_INTEROP_W2L_HEADER), static_cast<size_t>(DUETOS_INTEROP_W2L_HEADER_LEN));
    EXPECT_TRUE(DUETOS_INTEROP_PAYLOAD_BYTES > kPipeBufBytes);

    const std::vector<u8> l2w = BuildWireStream(DUETOS_INTEROP_DIR_L2W);
    const std::vector<u8> w2l = BuildWireStream(DUETOS_INTEROP_DIR_W2L);
    EXPECT_EQ(l2w.size(), static_cast<size_t>(DUETOS_INTEROP_L2W_HEADER_LEN + DUETOS_INTEROP_PAYLOAD_BYTES +
                                              DUETOS_INTEROP_TRAILER_BYTES));
    EXPECT_EQ(w2l.size(), static_cast<size_t>(DUETOS_INTEROP_W2L_HEADER_LEN + DUETOS_INTEROP_PAYLOAD_BYTES +
                                              DUETOS_INTEROP_TRAILER_BYTES));
    EXPECT_NE(duetos_interop_compute_body_hash(DUETOS_INTEROP_DIR_L2W),
              duetos_interop_compute_body_hash(DUETOS_INTEROP_DIR_W2L));

    // Prove 8-bit binary transparency: NUL, LF, CR, and 0xFF all appear in both payloads.
    for (unsigned int dir : {DUETOS_INTEROP_DIR_L2W, DUETOS_INTEROP_DIR_W2L})
    {
        bool seen_nul = false;
        bool seen_lf = false;
        bool seen_cr = false;
        bool seen_ff = false;
        for (unsigned int i = 0; i < DUETOS_INTEROP_PAYLOAD_BYTES; ++i)
        {
            const u8 b = duetos_interop_payload_byte(dir, i);
            seen_nul = seen_nul || (b == 0x00u);
            seen_lf = seen_lf || (b == 0x0Au);
            seen_cr = seen_cr || (b == 0x0Du);
            seen_ff = seen_ff || (b == 0xFFu);
        }
        EXPECT_TRUE(seen_nul);
        EXPECT_TRUE(seen_lf);
        EXPECT_TRUE(seen_cr);
        EXPECT_TRUE(seen_ff);
    }

    // Valid streams pass regardless of chunking granularity.
    for (unsigned int chunk : {1u, 13u, 193u, 256u, 4096u})
    {
        EXPECT_TRUE(VerifyWireStream(DUETOS_INTEROP_DIR_L2W, l2w, chunk));
        EXPECT_TRUE(VerifyWireStream(DUETOS_INTEROP_DIR_W2L, w2l, chunk));
    }

    // Cross-direction rejection.
    EXPECT_FALSE(VerifyWireStream(DUETOS_INTEROP_DIR_W2L, l2w, 256u));
    EXPECT_FALSE(VerifyWireStream(DUETOS_INTEROP_DIR_L2W, w2l, 256u));

    // Single-bit flip in header, payload, trailer hash, and trailer length.
    const size_t body_len = duetos_interop_body_len(DUETOS_INTEROP_DIR_L2W);
    for (size_t pos : {size_t{0}, size_t{DUETOS_INTEROP_L2W_HEADER_LEN + 777}, body_len + 2, body_len + 9})
    {
        std::vector<u8> corrupted = l2w;
        corrupted[pos] ^= 0x01u;
        EXPECT_FALSE(VerifyWireStream(DUETOS_INTEROP_DIR_L2W, corrupted, 128u));
    }

    // Truncation and extra trailing byte are both rejected.
    std::vector<u8> truncated = l2w;
    truncated.pop_back();
    EXPECT_FALSE(VerifyWireStream(DUETOS_INTEROP_DIR_L2W, truncated, 256u));

    std::vector<u8> extended = w2l;
    extended.push_back(0x42u);
    EXPECT_FALSE(VerifyWireStream(DUETOS_INTEROP_DIR_W2L, extended, 256u));
}

void RunDirectionOverRealKernelPipe(bool linux_to_win32)
{
    const unsigned int dir = linux_to_win32 ? DUETOS_INTEROP_DIR_L2W : DUETOS_INTEROP_DIR_W2L;
    const i32 idx = PipeAlloc();
    EXPECT_TRUE(idx >= 0);
    const u32 slot = static_cast<u32>(idx);

    // Mirror SpawnAttachPipeStdio ownership: retain child ends, then drop parent ends.
    EXPECT_TRUE(PipeRetainRead(slot));
    EXPECT_TRUE(PipeRetainWrite(slot));
    PipeReleaseRead(slot);
    PipeReleaseWrite(slot);

    std::atomic<bool> producer_ok{false};
    std::atomic<bool> consumer_ok{false};
    std::atomic<u64> bytes_sent{0};
    std::atomic<u64> bytes_received{0};

    std::thread producer(
        [&]()
        {
            const unsigned long long body_hash = duetos_interop_compute_body_hash(dir);
            const unsigned int total = duetos_interop_total_len(dir);
            const unsigned int l2w_chunks[4] = {193u, 256u, 127u, 240u};
            const unsigned int w2l_chunks[4] = {211u, 256u, 149u, 232u};
            const unsigned int* schedule = linux_to_win32 ? l2w_chunks : w2l_chunks;

            u8 buf[256];
            unsigned int offset = 0;
            unsigned int idx_step = 0;
            bool ok = true;
            while (offset < total)
            {
                const unsigned int want = schedule[idx_step & 3u];
                ++idx_step;
                const unsigned int n = duetos_interop_fill_chunk(dir, body_hash, offset, buf, want);
                if (n == 0u)
                {
                    ok = false;
                    break;
                }
                unsigned int pushed = 0;
                while (pushed < n)
                {
                    const i64 rc = linux_to_win32
                                       ? PipeWrite(slot, static_cast<u64>(reinterpret_cast<uptr>(buf + pushed)),
                                                   static_cast<u64>(n - pushed))
                                       : PipeWriteKernel(slot, buf + pushed, static_cast<u64>(n - pushed));
                    if (rc <= 0)
                    {
                        ok = false;
                        break;
                    }
                    pushed += static_cast<unsigned int>(rc);
                    bytes_sent.fetch_add(static_cast<u64>(rc), std::memory_order_relaxed);
                }
                if (!ok)
                {
                    break;
                }
                offset += n;
            }
            PipeReleaseWrite(slot);
            producer_ok.store(ok && offset == total, std::memory_order_release);
        });

    std::thread consumer(
        [&]()
        {
            DuetosInteropVerifier verifier{};
            duetos_interop_verifier_init(&verifier, dir);
            u8 buf[256];
            bool ok = true;
            bool saw_eof = false;
            for (;;)
            {
                const i64 rc = linux_to_win32
                                   ? PipeReadKernel(slot, buf, sizeof(buf))
                                   : PipeRead(slot, static_cast<u64>(reinterpret_cast<uptr>(buf)), sizeof(buf));
                if (rc < 0)
                {
                    ok = false;
                    break;
                }
                if (rc == 0)
                {
                    saw_eof = true;
                    break;
                }
                duetos_interop_verifier_feed(&verifier, buf, static_cast<unsigned int>(rc));
                bytes_received.fetch_add(static_cast<u64>(rc), std::memory_order_relaxed);
            }
            PipeReleaseRead(slot);
            consumer_ok.store(ok && saw_eof && duetos_interop_verifier_finish(&verifier) == 1,
                              std::memory_order_release);
        });

    producer.join();
    consumer.join();

    EXPECT_TRUE(producer_ok.load(std::memory_order_acquire));
    EXPECT_TRUE(consumer_ok.load(std::memory_order_acquire));
    EXPECT_EQ(bytes_sent.load(std::memory_order_relaxed), static_cast<u64>(duetos_interop_total_len(dir)));
    EXPECT_EQ(bytes_received.load(std::memory_order_relaxed), static_cast<u64>(duetos_interop_total_len(dir)));
}

void TestLinuxToWin32KernelPipeTransfer()
{
    PipePoolHostReset();
    RunDirectionOverRealKernelPipe(/*linux_to_win32=*/true);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void TestWin32ToLinuxKernelPipeTransfer()
{
    PipePoolHostReset();
    RunDirectionOverRealKernelPipe(/*linux_to_win32=*/false);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void TestBidirectionalConcurrentTransfers()
{
    PipePoolHostReset();
    std::thread l2w([]() { RunDirectionOverRealKernelPipe(/*linux_to_win32=*/true); });
    std::thread w2l([]() { RunDirectionOverRealKernelPipe(/*linux_to_win32=*/false); });
    l2w.join();
    w2l.join();
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void TestParentWriteRefDropIsLoadBearingForEof()
{
    PipePoolHostReset();
    const i32 idx = PipeAlloc();
    EXPECT_TRUE(idx >= 0);
    const u32 slot = static_cast<u32>(idx);

    // Child retains read + write, but parent intentionally holds onto its write ref briefly.
    EXPECT_TRUE(PipeRetainRead(slot));
    EXPECT_TRUE(PipeRetainWrite(slot));
    PipeReleaseRead(slot);

    const u8 payload[4] = {'E', 'O', 'F', '!'};
    EXPECT_EQ(PipeWriteKernel(slot, payload, sizeof(payload)), 4);
    // Child producer closes its write end; parent still holds 1 write ref.
    PipeReleaseWrite(slot);

    u8 out[8] = {};
    EXPECT_EQ(PipeReadKernel(slot, out, sizeof(out)), 4);
    EXPECT_EQ(std::memcmp(out, payload, sizeof(payload)), 0);
    // Because parent has not released its write end yet, pipe is NOT EOF-ready.
    EXPECT_FALSE(PipeReadReady(slot));

    std::atomic<bool> reader_unblocked{false};
    std::atomic<i64> eof_rc{-99};
    std::thread reader(
        [&]()
        {
            u8 b = 0;
            const i64 rc = PipeRead(slot, static_cast<u64>(reinterpret_cast<uptr>(&b)), 1);
            eof_rc.store(rc, std::memory_order_release);
            reader_unblocked.store(true, std::memory_order_release);
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    EXPECT_FALSE(reader_unblocked.load(std::memory_order_acquire));

    // Dropping the parent's write ref immediately propagates EOF and wakes the reader.
    PipeReleaseWrite(slot);
    reader.join();

    EXPECT_TRUE(reader_unblocked.load(std::memory_order_acquire));
    EXPECT_EQ(eof_rc.load(std::memory_order_acquire), 0);
    PipeReleaseRead(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void TestEarlyConsumerExitProducesBrokenPipe()
{
    PipePoolHostReset();
    const i32 idx = PipeAlloc();
    EXPECT_TRUE(idx >= 0);
    const u32 slot = static_cast<u32>(idx);

    EXPECT_TRUE(PipeRetainRead(slot));
    EXPECT_TRUE(PipeRetainWrite(slot));
    PipeReleaseRead(slot);
    PipeReleaseWrite(slot);

    // Fill 64 bytes, consumer reads them and exits early without waiting for EOF.
    std::vector<u8> chunk(256, 0x5Au);
    EXPECT_EQ(PipeWriteKernel(slot, chunk.data(), 64), 64);
    u8 sink[64] = {};
    EXPECT_EQ(PipeRead(slot, static_cast<u64>(reinterpret_cast<uptr>(sink)), sizeof(sink)), 64);
    PipeReleaseRead(slot);

    // Both Linux user-staged PipeWrite and Win32 PipeWriteKernel must observe EPIPE.
    EXPECT_EQ(PipeWrite(slot, static_cast<u64>(reinterpret_cast<uptr>(chunk.data())), chunk.size()),
              kPipeErrBrokenPipe);
    EXPECT_EQ(PipeWriteKernel(slot, chunk.data(), chunk.size()), kPipeErrBrokenPipe);

    PipeReleaseWrite(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void RunThreeStageAlternatingPipeline(bool start_with_linux)
{
    const unsigned int dir = start_with_linux ? DUETOS_INTEROP_DIR_L2W : DUETOS_INTEROP_DIR_W2L;
    const i32 idx0 = PipeAlloc();
    const i32 idx1 = PipeAlloc();
    EXPECT_TRUE(idx0 >= 0);
    EXPECT_TRUE(idx1 >= 0);
    const u32 p0 = static_cast<u32>(idx0);
    const u32 p1 = static_cast<u32>(idx1);

    // Mirror shell rolling `SpawnAttachPipeStdio` ownership: retain child ends,
    // then immediately release all parent ends before stages stream > 4 KiB.
    EXPECT_TRUE(PipeRetainRead(p0));
    EXPECT_TRUE(PipeRetainWrite(p0));
    PipeReleaseRead(p0);
    PipeReleaseWrite(p0);

    EXPECT_TRUE(PipeRetainRead(p1));
    EXPECT_TRUE(PipeRetainWrite(p1));
    PipeReleaseRead(p1);
    PipeReleaseWrite(p1);

    std::atomic<bool> stage0_ok{false};
    std::atomic<bool> stage1_ok{false};
    std::atomic<bool> stage2_ok{false};
    std::atomic<u64> relayed_bytes{0};

    // Stage 0: producer (Linux ELF if start_with_linux, else Win32 PE)
    std::thread stage0(
        [&]()
        {
            const unsigned long long body_hash = duetos_interop_compute_body_hash(dir);
            const unsigned int total = duetos_interop_total_len(dir);
            const unsigned int chunks[4] = {199u, 256u, 137u, 241u};
            u8 buf[256];
            unsigned int offset = 0;
            unsigned int step = 0;
            bool ok = true;
            while (offset < total)
            {
                const unsigned int n = duetos_interop_fill_chunk(dir, body_hash, offset, buf, chunks[step++ & 3u]);
                if (n == 0u)
                {
                    ok = false;
                    break;
                }
                unsigned int pushed = 0;
                while (pushed < n)
                {
                    const i64 rc = start_with_linux
                                       ? PipeWrite(p0, static_cast<u64>(reinterpret_cast<uptr>(buf + pushed)),
                                                   static_cast<u64>(n - pushed))
                                       : PipeWriteKernel(p0, buf + pushed, static_cast<u64>(n - pushed));
                    if (rc <= 0)
                    {
                        ok = false;
                        break;
                    }
                    pushed += static_cast<unsigned int>(rc);
                }
                if (!ok)
                    break;
                offset += n;
            }
            PipeReleaseWrite(p0);
            stage0_ok.store(ok && offset == total, std::memory_order_release);
        });

    // Stage 1: opposite-ABI middle filter/relay (PE if start_with_linux, else Linux ELF)
    std::thread stage1(
        [&]()
        {
            const bool mid_is_win32 = start_with_linux;
            u8 buf[181];
            bool ok = true;
            for (;;)
            {
                const i64 got = mid_is_win32 ? PipeReadKernel(p0, buf, sizeof(buf))
                                             : PipeRead(p0, static_cast<u64>(reinterpret_cast<uptr>(buf)), sizeof(buf));
                if (got < 0)
                {
                    ok = false;
                    break;
                }
                if (got == 0)
                    break;
                u64 written = 0;
                const u64 need = static_cast<u64>(got);
                while (written < need)
                {
                    const i64 wrc =
                        mid_is_win32
                            ? PipeWriteKernel(p1, buf + written, need - written)
                            : PipeWrite(p1, static_cast<u64>(reinterpret_cast<uptr>(buf + written)), need - written);
                    if (wrc <= 0)
                    {
                        ok = false;
                        break;
                    }
                    written += static_cast<u64>(wrc);
                }
                if (!ok)
                    break;
                relayed_bytes.fetch_add(need, std::memory_order_relaxed);
            }
            PipeReleaseRead(p0);
            PipeReleaseWrite(p1);
            stage1_ok.store(ok, std::memory_order_release);
        });

    // Stage 2: final sink (same ABI as Stage 0: ELF->PE->ELF or PE->ELF->PE)
    std::thread stage2(
        [&]()
        {
            DuetosInteropVerifier verifier{};
            duetos_interop_verifier_init(&verifier, dir);
            u8 buf[229];
            bool ok = true;
            bool saw_eof = false;
            for (;;)
            {
                const i64 got = start_with_linux
                                    ? PipeRead(p1, static_cast<u64>(reinterpret_cast<uptr>(buf)), sizeof(buf))
                                    : PipeReadKernel(p1, buf, sizeof(buf));
                if (got < 0)
                {
                    ok = false;
                    break;
                }
                if (got == 0)
                {
                    saw_eof = true;
                    break;
                }
                duetos_interop_verifier_feed(&verifier, buf, static_cast<unsigned int>(got));
            }
            PipeReleaseRead(p1);
            stage2_ok.store(ok && saw_eof && duetos_interop_verifier_finish(&verifier) == 1, std::memory_order_release);
        });

    stage0.join();
    stage1.join();
    stage2.join();

    EXPECT_TRUE(stage0_ok.load(std::memory_order_acquire));
    EXPECT_TRUE(stage1_ok.load(std::memory_order_acquire));
    EXPECT_TRUE(stage2_ok.load(std::memory_order_acquire));
    EXPECT_EQ(relayed_bytes.load(std::memory_order_relaxed), static_cast<u64>(duetos_interop_total_len(dir)));
}

void TestMultiStageAlternatingAbiPipelines()
{
    PipePoolHostReset();
    RunThreeStageAlternatingPipeline(/*start_with_linux=*/true); // ELF -> PE -> ELF
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);

    RunThreeStageAlternatingPipeline(/*start_with_linux=*/false); // PE -> ELF -> PE
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void TestMultiStageEarlyExitCascadesBrokenPipe()
{
    PipePoolHostReset();
    const i32 idx0 = PipeAlloc();
    const i32 idx1 = PipeAlloc();
    EXPECT_TRUE(idx0 >= 0 && idx1 >= 0);
    const u32 p0 = static_cast<u32>(idx0);
    const u32 p1 = static_cast<u32>(idx1);

    EXPECT_TRUE(PipeRetainRead(p0) && PipeRetainWrite(p0));
    PipeReleaseRead(p0);
    PipeReleaseWrite(p0);

    EXPECT_TRUE(PipeRetainRead(p1) && PipeRetainWrite(p1));
    PipeReleaseRead(p1);
    PipeReleaseWrite(p1);

    // Final stage exits immediately, closing p1's read end.
    PipeReleaseRead(p1);

    // Middle stage observes EPIPE when forwarding to p1, then tears down its ends.
    u8 sample[32] = {0xAAu};
    EXPECT_EQ(PipeWrite(p0, static_cast<u64>(reinterpret_cast<uptr>(sample)), sizeof(sample)), 32);
    u8 mid_buf[32] = {};
    EXPECT_EQ(PipeReadKernel(p0, mid_buf, sizeof(mid_buf)), 32);
    EXPECT_EQ(PipeWriteKernel(p1, mid_buf, sizeof(mid_buf)), kPipeErrBrokenPipe);
    PipeReleaseRead(p0);
    PipeReleaseWrite(p1);

    // Upstream stage 0 now observes EPIPE on p0 as well, with zero leaked pipes.
    EXPECT_EQ(PipeWrite(p0, static_cast<u64>(reinterpret_cast<uptr>(sample)), sizeof(sample)), kPipeErrBrokenPipe);
    PipeReleaseWrite(p0);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void TestSubsystemIsolationAndSourceContracts()
{
    const std::string spawn_h = ReadRepoFile("kernel/proc/spawn.h");
    const std::string spawn_cpp = ReadRepoFile("kernel/proc/spawn.cpp");
    const std::string win32_spawn_h = ReadRepoFile("kernel/subsystems/win32/spawn_syscall.h");
    const std::string win32_spawn_cpp = ReadRepoFile("kernel/subsystems/win32/spawn_syscall.cpp");
    const std::string shell_internal_h = ReadRepoFile("kernel/shell/shell_internal.h");
    const std::string shell_dispatch_cpp = ReadRepoFile("kernel/shell/shell_dispatch.cpp");
    const std::string shell_exec_cpp = ReadRepoFile("kernel/shell/shell_exec.cpp");
    const std::string ramfs_cpp = ReadRepoFile("kernel/fs/ramfs.cpp");
    const std::string libc_syscall_h = ReadRepoFile("userland/libc/include/duet/syscall.h");
    const std::string libc_syscall_c = ReadRepoFile("userland/libc/src/syscall.c");
    const std::string user_shell_c = ReadRepoFile("userland/shell/shell.c");
    const std::string linux_io = ReadRepoFile("kernel/subsystems/linux/syscall_io.cpp");
    const std::string linux_file = ReadRepoFile("kernel/subsystems/linux/syscall_file.cpp");
    const std::string ring3_smoke = ReadRepoFile("kernel/proc/ring3_smoke.cpp");
    const std::string boot_smoke = ReadRepoFile("tools/test/profile-boot-smoke.sh");
    const std::string elf_prod = ReadRepoFile("userland/apps/interop_elf_pe/elf_producer.c");
    const std::string elf_cons = ReadRepoFile("userland/apps/interop_elf_pe/elf_consumer.c");
    const std::string pe_prod = ReadRepoFile("userland/apps/interop_elf_pe/pe_producer.c");
    const std::string pe_cons = ReadRepoFile("userland/apps/interop_elf_pe/pe_consumer.c");

    // Kernel spawn helper uses kernel IPC pipes and keeps strict subsystem isolation.
    EXPECT_TRUE(spawn_h.find("SpawnAttachPipeStdio") != std::string::npos);
    EXPECT_TRUE(spawn_cpp.find("PipeRetainWrite") != std::string::npos);
    EXPECT_TRUE(spawn_cpp.find("PipeRetainRead") != std::string::npos);
    EXPECT_TRUE(spawn_cpp.find("FsBackingKind::Pipe") != std::string::npos);
    EXPECT_TRUE(spawn_cpp.find("KFileKind::PipeRead") != std::string::npos);
    EXPECT_TRUE(spawn_cpp.find("KFileKind::PipeWrite") != std::string::npos);
    EXPECT_TRUE(spawn_cpp.find("#include \"subsystems/linux/") == std::string::npos);

    // SysProcessSpawnEx wires cross-ABI pipe stdio via SpawnAttachPipeStdio with zero Linux coupling.
    EXPECT_TRUE(win32_spawn_h.find("kProcessSpawnFlagOutProcess") != std::string::npos);
    EXPECT_TRUE(win32_spawn_h.find("kProcessSpawnFlagLeastPriv") != std::string::npos);
    EXPECT_TRUE(win32_spawn_cpp.find("SpawnAttachPipeStdio") != std::string::npos);
    EXPECT_TRUE(win32_spawn_cpp.find("ReadLinuxElfFile") != std::string::npos);
    EXPECT_TRUE(win32_spawn_cpp.find("SpawnElfLinux") != std::string::npos);
    EXPECT_TRUE(win32_spawn_cpp.find("ProcessInstallWin32ProcessHandle") != std::string::npos);
    EXPECT_TRUE(win32_spawn_cpp.find("#include \"subsystems/linux/") == std::string::npos);

    // Kernel shell pipelines stream across real KPipe slots with bounded script stack frames.
    EXPECT_TRUE(shell_internal_h.find("kInputMax = 256") != std::string::npos);
    EXPECT_TRUE(shell_internal_h.find("kScriptLineMax = 64") != std::string::npos);
    EXPECT_TRUE(shell_dispatch_cpp.find("ExecuteMultiAbiPipeline") != std::string::npos);
    EXPECT_TRUE(shell_dispatch_cpp.find("ShellSpawnExternalStage") != std::string::npos);
    EXPECT_TRUE(shell_dispatch_cpp.find("::duetos::ipc::PipeAlloc") != std::string::npos);
    EXPECT_TRUE(shell_dispatch_cpp.find("::duetos::ipc::PipeReleaseRead") != std::string::npos);
    EXPECT_TRUE(shell_dispatch_cpp.find("::duetos::ipc::PipeReleaseWrite") != std::string::npos);
    EXPECT_TRUE(shell_dispatch_cpp.find("#include \"subsystems/linux/") == std::string::npos);
    EXPECT_TRUE(shell_dispatch_cpp.find("#include \"subsystems/win32/") == std::string::npos);
    EXPECT_TRUE(shell_exec_cpp.find("SpawnAttachPipeStdio") != std::string::npos);
    EXPECT_TRUE(shell_exec_cpp.find("#include \"subsystems/linux/") == std::string::npos);

    // Ramfs /bin exposes the PE<->ELF interop fixtures for live interactive shell pipelines.
    EXPECT_TRUE(ramfs_cpp.find("\"interop_elf_producer\"") != std::string::npos);
    EXPECT_TRUE(ramfs_cpp.find("\"interop_pe_consumer.exe\"") != std::string::npos);
    EXPECT_TRUE(ramfs_cpp.find("\"interop_pe_producer.exe\"") != std::string::npos);
    EXPECT_TRUE(ramfs_cpp.find("\"interop_elf_consumer\"") != std::string::npos);

    // Userland libc & shell wire inherited stdio + multi-stage `|` pipelines with handle cleanup.
    EXPECT_TRUE(libc_syscall_h.find("duet_pipe_create") != std::string::npos);
    EXPECT_TRUE(libc_syscall_h.find("duet_spawn_ex") != std::string::npos);
    EXPECT_TRUE(libc_syscall_h.find("duet_process_wait") != std::string::npos);
    EXPECT_TRUE(libc_syscall_c.find("DUET_SYS_GET_INHERITED_STD") != std::string::npos);
    EXPECT_TRUE(libc_syscall_c.find("DUET_SYS_WIN32_CREATE_PIPE") != std::string::npos);
    EXPECT_TRUE(libc_syscall_c.find("DUET_SYS_PROCESS_SPAWN_EX") != std::string::npos);
    EXPECT_TRUE(user_shell_c.find("split_pipeline_stages") != std::string::npos);
    EXPECT_TRUE(user_shell_c.find("duet_pipe_create") != std::string::npos);
    EXPECT_TRUE(user_shell_c.find("duet_spawn_ex") != std::string::npos);
    EXPECT_TRUE(user_shell_c.find("reap_and_close_children") != std::string::npos);
    EXPECT_TRUE(user_shell_c.find("commands: help, pid, echo <args>, exit") != std::string::npos);
    EXPECT_TRUE(user_shell_c.find("unknown command: ") != std::string::npos);

    // Linux stdio fd 0/1/2 routing checks state==1 after LinuxFdAcquire and never touches Win32.
    EXPECT_TRUE(linux_io.find("core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired)") != std::string::npos);
    EXPECT_TRUE(linux_io.find("#include \"subsystems/win32/") == std::string::npos);
    EXPECT_TRUE(linux_file.find("LinuxFdUnbindAcquired") != std::string::npos);
    EXPECT_TRUE(linux_file.find("LinuxFdDetachedRelease") != std::string::npos);
    EXPECT_TRUE(linux_file.find("#include \"subsystems/win32/") == std::string::npos);

    // Kernel smoke wires both directions with least-privilege peer caps and no Linux subsystem includes.
    EXPECT_TRUE(ring3_smoke.find("SpawnAttachPipeStdio") != std::string::npos);
    EXPECT_TRUE(ring3_smoke.find("ReleaseParentEnds") != std::string::npos);
    EXPECT_TRUE(ring3_smoke.find("[pe-elf-interop] RESULT PASS") != std::string::npos);
    EXPECT_TRUE(ring3_smoke.find("#include \"subsystems/linux/") == std::string::npos);

    // Fixtures keep strict ABI isolation and emit the expected directional sentinels.
    EXPECT_TRUE(elf_prod.find("GetStdHandle") == std::string::npos);
    EXPECT_TRUE(elf_cons.find("GetStdHandle") == std::string::npos);
    EXPECT_TRUE(elf_cons.find("[pe-elf-interop] win32-to-linux: PASS") != std::string::npos);
    EXPECT_TRUE(pe_prod.find("syscall") == std::string::npos);
    EXPECT_TRUE(pe_cons.find("syscall") == std::string::npos);
    EXPECT_TRUE(pe_cons.find("[pe-elf-interop] linux-to-win32: PASS") != std::string::npos);

    // CI boot smoke gates all three interop sentinels.
    EXPECT_TRUE(boot_smoke.find("[pe-elf-interop] linux-to-win32: PASS") != std::string::npos);
    EXPECT_TRUE(boot_smoke.find("[pe-elf-interop] win32-to-linux: PASS") != std::string::npos);
    EXPECT_TRUE(boot_smoke.find("[pe-elf-interop] RESULT PASS") != std::string::npos);
}

} // namespace

int main()
{
    TestProtocolFramingAndCorruptionDetection();
    TestLinuxToWin32KernelPipeTransfer();
    TestWin32ToLinuxKernelPipeTransfer();
    TestBidirectionalConcurrentTransfers();
    TestMultiStageAlternatingAbiPipelines();
    TestMultiStageEarlyExitCascadesBrokenPipe();
    TestParentWriteRefDropIsLoadBearingForEof();
    TestEarlyConsumerExitProducesBrokenPipe();
    TestSubsystemIsolationAndSourceContracts();
    PipePoolHostReset();
    return duetos_host_test::finish_main("pe_elf_interop_contract");
}
