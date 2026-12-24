// fuzz_net_flow must start every input from the same state: a crash that
// needs what earlier inputs left behind does not reproduce from its artifact,
// and libFuzzer keeps inputs for coverage they do not reach alone.
//
// Each seed runs first in a process of its own. Then every seed runs after
// every other one in this process, and has to transmit the same bytes and,
// where the compiler counts edges (Clang), take the same edges as it did
// alone.
//
// argv[1]: folder with the seeds of gen_net_flow_seeds.py.

#include "host_test_helper.h"
#include "util/types.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);
extern void (*g_fuzz_on_tx)(const duetos::u8* frame, duetos::u64 len);

namespace
{

uint8_t* g_edges = nullptr;
uint8_t* g_edges_end = nullptr;
const uintptr_t* g_pcs = nullptr; // [address, flags] per edge
uint64_t g_tx_hash = 0;
uint64_t g_tx_frames = 0;

struct Seed
{
    std::string name;
    std::vector<uint8_t> data;
};

struct Trace
{
    uint64_t tx_hash = 0;
    uint64_t tx_frames = 0;
    std::vector<uint8_t> edges; // 1 = taken
};

void OnTx(const duetos::u8* frame, duetos::u64 len)
{
    for (duetos::u64 i = 0; i < len; ++i)
        g_tx_hash = (g_tx_hash ^ frame[i]) * 0x100000001B3ull;
    g_tx_hash = (g_tx_hash ^ len) * 0x100000001B3ull;
    ++g_tx_frames;
}

Trace Run(const Seed& seed)
{
    std::fill(g_edges, g_edges_end, uint8_t{0});
    g_tx_hash = 0xCBF29CE484222325ull;
    g_tx_frames = 0;
    (void)LLVMFuzzerTestOneInput(seed.data.data(), seed.data.size());
    Trace t{g_tx_hash, g_tx_frames, std::vector<uint8_t>(g_edges, g_edges_end)};
    for (uint8_t& e : t.edges)
        e = e != 0 ? 1 : 0;
    return t;
}

bool WriteAll(int fd, const void* p, size_t n)
{
    for (const char* c = static_cast<const char*>(p); n != 0;)
    {
        const ssize_t k = write(fd, c, n);
        if (k <= 0)
            return false;
        c += k;
        n -= static_cast<size_t>(k);
    }
    return true;
}

bool ReadAll(int fd, void* p, size_t n)
{
    for (char* c = static_cast<char*>(p); n != 0;)
    {
        const ssize_t k = read(fd, c, n);
        if (k <= 0)
            return false;
        c += k;
        n -= static_cast<size_t>(k);
    }
    return true;
}

// The seed as the first input a process ever sees.
bool RunAlone(const Seed& seed, Trace& out)
{
    int fd[2];
    if (pipe(fd) != 0)
        return false;
    const pid_t pid = fork();
    if (pid == 0)
    {
        close(fd[0]);
        const Trace t = Run(seed);
        const uint64_t head[2] = {t.tx_hash, t.tx_frames};
        const bool ok = WriteAll(fd[1], head, sizeof head) && WriteAll(fd[1], t.edges.data(), t.edges.size());
        _exit(ok ? 0 : 1);
    }
    close(fd[1]);
    uint64_t head[2] = {};
    out.edges.resize(static_cast<size_t>(g_edges_end - g_edges));
    const bool ok = pid > 0 && ReadAll(fd[0], head, sizeof head) && ReadAll(fd[0], out.edges.data(), out.edges.size());
    close(fd[0]);
    int status = -1;
    const bool reaped = pid > 0 && waitpid(pid, &status, 0) == pid;
    out.tx_hash = head[0];
    out.tx_frames = head[1];
    return ok && reaped && status == 0;
}

} // namespace

extern "C" void __sanitizer_cov_8bit_counters_init(uint8_t* start, uint8_t* stop)
{
    // One section for the whole program; every object file reports it again.
    g_edges = start;
    g_edges_end = stop;
}
extern "C" void __sanitizer_cov_pcs_init(const uintptr_t* start, const uintptr_t*)
{
    g_pcs = start;
}
extern "C" __attribute__((weak)) void __sanitizer_symbolize_pc(void* pc, const char* fmt, char* out, size_t out_size);

namespace
{

void PrintEdge(size_t i)
{
    char where[512] = "?";
    if (g_pcs != nullptr && __sanitizer_symbolize_pc != nullptr)
        __sanitizer_symbolize_pc(reinterpret_cast<void*>(g_pcs[2 * i]), "%s:%l %f", where, sizeof where);
    std::printf("    edge %zu: %s\n", i, where);
}

} // namespace

int main(int argc, char** argv)
{
    ASSERT_TRUE(argc == 2);
    std::vector<Seed> seeds;
    for (const auto& entry : std::filesystem::directory_iterator(argv[1]))
    {
        std::ifstream in(entry.path(), std::ios::binary);
        const std::vector<char> raw{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
        seeds.push_back(Seed{entry.path().filename().string(), std::vector<uint8_t>(raw.begin(), raw.end())});
    }
    std::sort(seeds.begin(), seeds.end(), [](const Seed& a, const Seed& b) { return a.name < b.name; });
    ASSERT_TRUE(seeds.size() >= 20);
#ifdef DUETOS_ORDER_COUNTS_EDGES
    ASSERT_TRUE(g_edges_end - g_edges > 1000);
#endif

    g_fuzz_on_tx = &OnTx;
    LLVMFuzzerInitialize(nullptr, nullptr);

    std::vector<Trace> alone(seeds.size());
    uint64_t frames = 0;
    for (size_t i = 0; i < seeds.size(); ++i)
    {
        ASSERT_TRUE(RunAlone(seeds[i], alone[i]));
        frames += alone[i].tx_frames;
    }
    ASSERT_TRUE(frames > 50);

    size_t pairs = 0;
    size_t differ_tx = 0;
    size_t differ_edges = 0;
    std::vector<uint8_t> shown(static_cast<size_t>(g_edges_end - g_edges));
    size_t shown_count = 0;
    const auto check = [&](size_t before, size_t now)
    {
        const Trace t = Run(seeds[now]);
        ++pairs;
        if (t.tx_hash != alone[now].tx_hash || t.tx_frames != alone[now].tx_frames)
        {
            if (differ_tx++ < 5)
                std::printf("  %s sends other bytes after %s\n", seeds[now].name.c_str(), seeds[before].name.c_str());
        }
        if (t.edges == alone[now].edges)
            return;
        ++differ_edges;
        for (size_t e = 0; e < t.edges.size() && shown_count < 40; ++e)
        {
            if (t.edges[e] == alone[now].edges[e] || shown[e] != 0)
                continue;
            shown[e] = 1;
            ++shown_count;
            std::printf("  %s after %s, %s here:\n", seeds[now].name.c_str(), seeds[before].name.c_str(),
                        t.edges[e] != 0 ? "only" : "not");
            PrintEdge(e);
        }
    };
    for (size_t a = 0; a < seeds.size(); ++a)
    {
        for (size_t b = 0; b < seeds.size(); ++b)
        {
            check(b == 0 ? a : b - 1, a);
            check(a, b);
        }
    }
    std::printf("fuzz_net_flow order: %zu seeds, %zu runs, %zu edges counted, %llu frames sent alone; "
                "%zu runs sent other bytes, %zu took other edges\n",
                seeds.size(), pairs, static_cast<size_t>(g_edges_end - g_edges),
                static_cast<unsigned long long>(frames), differ_tx, differ_edges);
    EXPECT_EQ(differ_tx, size_t{0});
    EXPECT_EQ(differ_edges, size_t{0});
    return ::duetos_host_test::finish_main("fuzz_net_flow_order");
}
