#pragma once

// Volatile write-cache crash model for hosted filesystem tests (w2f2).
//
// A disk with a volatile write cache may persist ANY subset of the writes
// issued since the last completed flush, in any order, with each sector
// landing as one of the versions written to it (sectors are atomic). A
// test's block shim routes writes into a Cache while `on`; reads overlay the
// newest cached version; a flush commits every newest version and clears.
// At a simulated power cut the test picks, per dirty sector, one of
// {durable, v1, ..., vk} (a Choice), applies it to the durable image and
// remounts. Enumerate() produces the Choices worth trying:
//   - every combination when their product is <= kExhaustiveCap;
//   - otherwise every write-order prefix, every single-sector-dropped state
//     (all newest but one sector durable), every single-sector-survives state
//     (all durable but one sector newest), and kRandomStates fixed-seed
//     random states.
// Header-only, test code only; not thread-safe (one model per test thread).

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <map>
#include <random>
#include <string>
#include <vector>

namespace vcm
{

inline constexpr std::uint64_t kExhaustiveCap = 4096;
inline constexpr std::uint32_t kRandomStates = 256;

// Crash points whose state space exceeded kExhaustiveCap and were therefore
// SAMPLED (prefixes + every single-drop + every single-survive + random)
// rather than enumerated. Matrix drivers reset it and print it.
inline std::uint64_t g_sampled_points = 0;

struct Version
{
    std::uint64_t seq;
    std::vector<std::uint8_t> bytes;
};

struct Cache
{
    bool on = false;
    std::uint32_t sector_bytes = 512;
    std::uint64_t seq = 0;
    std::map<std::uint64_t, std::vector<Version>> dirty; // lba -> versions in write order

    void Clear() { dirty.clear(); }

    void Write(std::uint64_t lba, const std::uint8_t* src)
    {
        dirty[lba].push_back(Version{seq++, std::vector<std::uint8_t>(src, src + sector_bytes)});
    }

    // Newest cached version of `lba`, or nullptr when it is not dirty.
    const std::uint8_t* Newest(std::uint64_t lba) const
    {
        const auto it = dirty.find(lba);
        return it == dirty.end() ? nullptr : it->second.back().bytes.data();
    }
};

// One crash outcome: for the i-th dirty sector (map order), 0 = durable
// contents kept, j >= 1 = version j landed.
using Choice = std::vector<std::uint32_t>;

inline std::string Describe(const Cache& c, const Choice& ch)
{
    std::string out;
    std::size_t i = 0;
    for (const auto& [lba, versions] : c.dirty)
    {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%s%llu:%u/%zu", out.empty() ? "" : " ", static_cast<unsigned long long>(lba),
                      ch[i], versions.size());
        out += buf;
        ++i;
    }
    return out;
}

// Write the chosen versions through `apply(lba, bytes)`.
template <typename ApplyFn> void Apply(const Cache& c, const Choice& ch, ApplyFn apply)
{
    std::size_t i = 0;
    for (const auto& [lba, versions] : c.dirty)
    {
        if (ch[i] != 0)
            apply(lba, versions[ch[i] - 1].bytes.data());
        ++i;
    }
}

// Call `visit(choice)` for every outcome worth testing (see the file
// comment). Returns how many were visited.
template <typename VisitFn> std::uint64_t Enumerate(const Cache& c, std::uint32_t seed, VisitFn visit)
{
    std::vector<std::uint32_t> k;
    for (const auto& kv : c.dirty)
        k.push_back(static_cast<std::uint32_t>(kv.second.size()));
    const std::size_t n = k.size();
    std::uint64_t product = 1;
    bool big = false;
    for (std::uint32_t x : k)
    {
        product *= static_cast<std::uint64_t>(x) + 1u;
        if (product > kExhaustiveCap)
        {
            big = true;
            break;
        }
    }
    std::uint64_t visited = 0;
    Choice ch(n, 0);
    if (big)
        ++g_sampled_points;
    if (!big)
    {
        for (std::uint64_t idx = 0; idx < product; ++idx)
        {
            std::uint64_t rest = idx;
            for (std::size_t i = 0; i < n; ++i)
            {
                ch[i] = static_cast<std::uint32_t>(rest % (static_cast<std::uint64_t>(k[i]) + 1u));
                rest /= static_cast<std::uint64_t>(k[i]) + 1u;
            }
            visit(ch);
            ++visited;
        }
        return visited;
    }
    // Write-order prefixes: everything issued before cutoff landed, nothing after.
    std::vector<std::uint64_t> seqs;
    for (const auto& kv : c.dirty)
        for (const Version& ver : kv.second)
            seqs.push_back(ver.seq);
    std::sort(seqs.begin(), seqs.end());
    for (std::size_t m = 0; m <= seqs.size(); ++m)
    {
        const std::uint64_t cutoff = (m == seqs.size()) ? ~std::uint64_t{0} : seqs[m];
        std::size_t i = 0;
        for (const auto& kv : c.dirty)
        {
            std::uint32_t landed = 0;
            for (const Version& ver : kv.second)
                landed += ver.seq < cutoff ? 1u : 0u;
            ch[i++] = landed;
        }
        visit(ch);
        ++visited;
    }
    for (std::size_t drop = 0; drop < n; ++drop)
    {
        for (std::size_t i = 0; i < n; ++i)
            ch[i] = (i == drop) ? 0u : k[i];
        visit(ch);
        ++visited;
    }
    for (std::size_t keep = 0; keep < n; ++keep)
    {
        for (std::size_t i = 0; i < n; ++i)
            ch[i] = (i == keep) ? k[i] : 0u;
        visit(ch);
        ++visited;
    }
    std::mt19937 rng(seed);
    for (std::uint32_t r = 0; r < kRandomStates; ++r)
    {
        for (std::size_t i = 0; i < n; ++i)
            ch[i] = static_cast<std::uint32_t>(rng() % (static_cast<std::uint64_t>(k[i]) + 1u));
        visit(ch);
        ++visited;
    }
    return visited;
}

} // namespace vcm
