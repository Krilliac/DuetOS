// DuetOS fuzz harness helpers for the filesystem drivers.
//
// One input carries a disk image and a short operation script: the image is
// the largest whole-sector prefix, the script the remaining 0..511 bytes, so
// a plain image (an old seed, a real volume) is still a valid input. The
// image is copied into an exact-size writable buffer that host_shim's block
// layer serves, so the write paths see their own earlier writes.
//
// Thread affinity: none; the block shim is a process-wide single disk.
#pragma once

#include "drivers/storage/block.h"
#include "fuzz_input.h"

#include <cstring>
#include <memory>

namespace fuzzdisk
{

class Disk
{
  public:
    Disk(const duetos::u8* data, duetos::usize size)
        : m_len(size - size % duetos::fuzz::kFuzzSectorSize), m_img(new duetos::u8[m_len]),
          m_ops{data + m_len, size - m_len}
    {
        std::memcpy(m_img.get(), data, m_len);
        duetos::fuzz::g_fuzz_block_img = m_img.get();
        duetos::fuzz::g_fuzz_block_rw = m_img.get();
        duetos::fuzz::g_fuzz_block_len = m_len;
    }
    ~Disk()
    {
        duetos::fuzz::g_fuzz_block_img = nullptr;
        duetos::fuzz::g_fuzz_block_rw = nullptr;
        duetos::fuzz::g_fuzz_block_len = 0;
    }
    Disk(const Disk&) = delete;
    Disk& operator=(const Disk&) = delete;

    fuzzin::Cursor& Ops() { return m_ops; }

  private:
    duetos::usize m_len;
    std::unique_ptr<duetos::u8[]> m_img;
    fuzzin::Cursor m_ops;
};

// Damage one byte of the mounted disk, as another host writing to the medium
// (or a failing one) would.
inline void Poke(duetos::u64 at, duetos::u8 value)
{
    if (at < duetos::fuzz::g_fuzz_block_len && duetos::fuzz::g_fuzz_block_rw != nullptr)
        duetos::fuzz::g_fuzz_block_rw[at] = value;
}

// Path table for the script: names the image itself carries plus a few fixed
// ones, joined one directory deep. `out` must hold kPathCap bytes.
inline constexpr duetos::u32 kPathCap = 300;

template <typename Entry> void PickPath(fuzzin::Cursor& ops, const Entry* entries, duetos::u32 count, char* out)
{
    static constexpr const char* kFixed[4] = {"NEW.TXT", "a long file name.data", "SUB", "HELLO.TXT"};
    duetos::usize n = 0;
    const duetos::u8 sel = ops.U8();
    const auto append = [&](const char* s)
    {
        while (*s != '\0' && n + 1 < kPathCap)
            out[n++] = *s++;
    };
    const auto pick = [&](duetos::u8 v) -> const char*
    {
        const duetos::u32 i = v & 7u;
        return (i >= 4 && count != 0) ? entries[i % count].name : kFixed[i & 3u];
    };
    append(pick(sel));
    if ((sel & 0x80u) != 0)
    {
        append("/");
        append(pick(static_cast<duetos::u8>(sel >> 3)));
    }
    out[n] = '\0';
}

} // namespace fuzzdisk
