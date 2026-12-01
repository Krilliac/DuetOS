// DuetOS — NTFS volume parser fuzz harness.
//
// NtfsProbe reads the boot sector + walks the MFT off a block
// device; the byte-level parsing (boot sector, MFT record header,
// $FILE_NAME attribute walk, USA fixups) lives in the memory-safe
// `duetos_ntfs` Rust crate, fuzzed here alongside the C++
// wrapper's scratch I/O and Unicode filter. Same read-only-disk
// shim and attacker-controlled threat model as fuzz_gpt /
// fuzz_fat32 / fuzz_exfat.

#include "fs/ntfs.h"

#include <cstddef>
#include <cstdint>

namespace duetos::fuzz
{
const duetos::u8* g_fuzz_block_img = nullptr;
duetos::u64 g_fuzz_block_len = 0;
} // namespace duetos::fuzz

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 512 || size > (1u << 20))
        return 0;

    duetos::fuzz::g_fuzz_block_img = reinterpret_cast<const duetos::u8*>(data);
    duetos::fuzz::g_fuzz_block_len = static_cast<duetos::u64>(size);

    auto probed = duetos::fs::ntfs::NtfsProbe(0);
    if (probed)
    {
        const auto* v = duetos::fs::ntfs::NtfsVolumeByIndex(probed.value());
        if (v != nullptr)
        {
            duetos::fs::ntfs::DirEntry entries[8] = {};
            duetos::u32 count = 0;
            (void)duetos::fs::ntfs::NtfsEnumerateRoot(*v, entries, 8, &count);

            duetos::fs::ntfs::DirEntry found{};
            (void)duetos::fs::ntfs::NtfsFindInRoot(*v, "hello.txt", &found);
            if (count > 0 && entries[0].name[0] != '\0')
            {
                (void)duetos::fs::ntfs::NtfsFindInRoot(*v, entries[0].name, &found);
                duetos::u8 rec[duetos::fs::ntfs::kMaxMftRecordSize] = {};
                if (duetos::fs::ntfs::NtfsReadMftRecord(*v, entries[0].mft_reference, rec))
                {
                    duetos::fs::ntfs::DataLocation loc{};
                    if (duetos::fs::ntfs::NtfsResolveData(*v, rec, &loc))
                    {
                        duetos::u8 buf[6144] = {};
                        duetos::u64 nread = 0;
                        (void)duetos::fs::ntfs::NtfsReadFile(*v, rec, loc, 0, buf, sizeof(buf), &nread);
                    }
                }
            }
        }
    }
    duetos::fs::ntfs::NtfsResetRegistry();

    duetos::fuzz::g_fuzz_block_img = nullptr;
    duetos::fuzz::g_fuzz_block_len = 0;
    return 0;
}
