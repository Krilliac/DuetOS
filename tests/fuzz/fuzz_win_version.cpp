// DuetOS -- version resource parser of version.dll.
//
// userland/libs/common/duet_version_info.h finds the version resource of any
// file a program names and looks values up in it, inside that program. Both
// halves run here on buffers of exact size, so ASan sees the first byte past
// the end. The second byte of the input chooses the buffer the program passes.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include "../../userland/libs/common/duet_version_info.h"

namespace
{

struct Memory
{
    const std::uint8_t* data;
    std::size_t size;
};

int ReadMemory(void* ctx, duet_ver_u32 at, void* dst, duet_ver_u32 n)
{
    const auto* m = static_cast<const Memory*>(ctx);
    if (at > m->size || n > m->size - at)
        std::abort(); // the parser promises never to ask for this
    std::memcpy(dst, m->data + at, n);
    return 1;
}

void Query(std::uint8_t* block, std::size_t cap, const char* path)
{
    void* p = nullptr;
    duet_ver_u32 len = 0;
    if (duet_ver_query(block, path, 0, 1, &p, &len) == 0)
        return;
    const auto* bytes = static_cast<const std::uint8_t*>(p);
    if (bytes < block || bytes > block + cap || len > static_cast<std::size_t>(block + cap - bytes))
        std::abort();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size < 2 || size > (1u << 20))
        return 0;
    Memory memory{data + 2, size - 2};
    const DuetVerFile file{ReadMemory, &memory, static_cast<duet_ver_u32>(size - 2)};
    duet_ver_u32 at = 0;
    duet_ver_u32 len = 0;
    if (duet_ver_find(&file, &at, &len) != DUET_VER_OK)
        return 0;
    if (at > size - 2 || len > size - 2 - at)
        std::abort();

    // Either the size the program was told, or less, and never a byte more. The
    // buffer is full of the parser's own mark, as memory used before can be.
    const duet_ver_u32 full = duet_ver_buffer_size(len);
    const duet_ver_u32 cap = (data[0] & 1u) != 0u ? full : (data[1] * 8u) % full;
    auto* block = static_cast<std::uint8_t*>(std::malloc(cap));
    if (block == nullptr)
        return 0; // cap 0
    for (duet_ver_u32 i = 0; i < cap; ++i)
        block[i] = static_cast<std::uint8_t>("FE2X"[i & 3u]);
    if (duet_ver_load(&file, block, cap) == DUET_VER_OK)
    {
        Query(block, cap, "\\");
        Query(block, cap, "\\StringFileInfo\\040904B0\\ProductName");
        Query(block, cap, "\\StringFileInfo\\040904B0\\CompanyName");
        Query(block, cap, "\\VarFileInfo\\Translation");
        Query(block, cap, "\\StringFileInfo");
    }
    std::free(block);
    return 0;
}
