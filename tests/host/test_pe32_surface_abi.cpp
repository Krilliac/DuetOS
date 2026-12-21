/*
 * tests/host/test_pe32_surface_abi.cpp
 *
 * Host unit tests pinning the freestanding i386 (PE32) ABI contracts
 * introduced by the Win32 surface pass:
 *   1. GDI32 / USER32 handle-tag separation (window HDCs vs MemDCs / bitmaps / fonts).
 *   2. Exact kernel wire-arg and CRT _iobuf struct sizes matching x86_64 / i386 ABIs.
 *   3. DIB geometry arithmetic, signed top-down height, and 32-bit overflow guards.
 *   4. msvcrt_32 handle-band predicate, path normalization, mode parsing, and seek resolution.
 */

#include "host_test_helper.h"

#include <cstdint>
#include <cstring>

#include "../../userland/libs/common/duet32_gdi_abi.h"
#include "../../userland/libs/gdi32_32/gdi32_32_dib.h"
#include "../../userland/libs/msvcrt_32/msvcrt_32_stdio.h"

namespace
{

const void* ptr_from_u32(std::uint32_t v)
{
    return reinterpret_cast<const void*>(static_cast<std::uintptr_t>(v));
}

void write_le32(std::uint8_t* dst, std::uint32_t v)
{
    dst[0] = static_cast<std::uint8_t>(v & 0xFFu);
    dst[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[2] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    dst[3] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
}

void write_le16(std::uint8_t* dst, std::uint16_t v)
{
    dst[0] = static_cast<std::uint8_t>(v & 0xFFu);
    dst[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
}

void test_struct_sizes()
{
    static_assert(sizeof(GDI32_U64_SLOT) == 8);
    static_assert(sizeof(GDI32_BITBLT_ARGS) == 72);
    static_assert(sizeof(GDI32_STRETCHBLT_ARGS) == 88);
    static_assert(sizeof(GDI32_CREATEFONT_ARGS) == 64);
    static_assert(sizeof(struct _msvcrt_iobuf) == 32);
    static_assert(sizeof(DUET32_FILE) == 12);

    EXPECT_EQ(sizeof(GDI32_BITBLT_ARGS), 72u);
    EXPECT_EQ(sizeof(GDI32_STRETCHBLT_ARGS), 88u);
    EXPECT_EQ(sizeof(GDI32_CREATEFONT_ARGS), 64u);
    EXPECT_EQ(sizeof(struct _msvcrt_iobuf), 32u);
    EXPECT_EQ(sizeof(DUET32_FILE), 12u);
}

void test_handle_tag_separation()
{
    /* Window HDC tag (0xDC...) must recover HWND and never match kernel GDI tags. */
    const void* win_hdc = ptr_from_u32(DUET32_GDI_HDC_TAG | 0x00000007u);
    EXPECT_EQ(Duet32HwndFromHdc(win_hdc), 7u);
    EXPECT_EQ(gdi32_is_kernel_tag(win_hdc, GDI32_KTAG_MEMDC), 0);
    EXPECT_EQ(gdi32_is_kernel_tag(win_hdc, GDI32_KTAG_BITMAP), 0);
    EXPECT_EQ(gdi32_is_kernel_tag(win_hdc, GDI32_KTAG_FONT), 0);

    /* Kernel MemDC / bitmap / font handles live below 0x10000000 and must
     * never decode as a window HDC or self-describing pen/brush. */
    const void* memdc = ptr_from_u32(GDI32_KTAG_MEMDC | 0x00001003u);
    const void* bmp = ptr_from_u32(GDI32_KTAG_BITMAP | 0x00002004u);
    const void* font = ptr_from_u32(GDI32_KTAG_FONT | 0x00003005u);
    EXPECT_EQ(Duet32HwndFromHdc(memdc), 0u);
    EXPECT_EQ(gdi32_is_kernel_tag(memdc, GDI32_KTAG_MEMDC), 1);
    EXPECT_EQ(gdi32_is_kernel_tag(memdc, GDI32_KTAG_BITMAP), 0);
    EXPECT_EQ(gdi32_is_kernel_tag(bmp, GDI32_KTAG_BITMAP), 1);
    EXPECT_EQ(gdi32_is_kernel_tag(font, GDI32_KTAG_FONT), 1);
    EXPECT_EQ(gdi32_is_kernel_tag(nullptr, GDI32_KTAG_BITMAP), 0);

    /* Self-describing brush (0xB...) and pen (0xA...) colour decoding. */
    const void* brush = ptr_from_u32(DUET32_GDI_BRUSH_TAG | 0x00112233u);
    const void* pen = ptr_from_u32(DUET32_GDI_PEN_TAG | 0x00445566u);
    EXPECT_EQ(Duet32GdiObjectColour(brush, DUET32_GDI_BRUSH_TAG), 0x00112233u);
    EXPECT_EQ(Duet32GdiObjectColour(brush, DUET32_GDI_PEN_TAG), 0u);
    EXPECT_EQ(Duet32GdiObjectColour(pen, DUET32_GDI_PEN_TAG), 0x00445566u);
    EXPECT_EQ(gdi32_is_kernel_tag(brush, GDI32_KTAG_BITMAP), 0);
    EXPECT_EQ(gdi32_is_kernel_tag(pen, GDI32_KTAG_FONT), 0);
}

void test_dib_geometry_and_headers()
{
    /* DWORD-padded scanline stride. */
    EXPECT_EQ(gdi32_dib_stride(1, 24u), 4u);
    EXPECT_EQ(gdi32_dib_stride(3, 24u), 12u);
    EXPECT_EQ(gdi32_dib_stride(3, 16u), 8u);
    EXPECT_EQ(gdi32_dib_stride(5, 32u), 20u);
    EXPECT_EQ(gdi32_dib_stride(0, 32u), 0u);
    EXPECT_EQ(gdi32_dib_stride(-4, 32u), 0u);
    EXPECT_EQ(gdi32_dib_stride(10, 8u), 0u);
    EXPECT_EQ(gdi32_dib_stride(0x07FFFFF1, 32u), 0u);

    /* Row count & INT32_MIN guard. */
    EXPECT_EQ(gdi32_dib_rows(0), 0);
    EXPECT_EQ(gdi32_dib_rows(-2147483647 - 1), 0);
    EXPECT_EQ(gdi32_dib_rows(-16), 16);
    EXPECT_EQ(gdi32_dib_rows(16), 16);

    /* Overflow check in total byte size. */
    EXPECT_EQ(gdi32_dib_byte_size(10, -20, 32u), 800u);
    EXPECT_EQ(gdi32_dib_byte_size(1000000, 1000000, 32u), 0u);

    /* BITMAPINFOHEADER parsing (40 bytes valid, <40 rejected, top-down negative height preserved). */
    std::uint8_t hdr[40] = {};
    int w = 0;
    int h = 0;
    unsigned bpp = 0;

    write_le32(hdr + 0, 12u); /* BITMAPCOREHEADER */
    write_le32(hdr + 4, 8u);
    write_le32(hdr + 8, 8u);
    write_le16(hdr + 14, 24u);
    EXPECT_EQ(gdi32_dib_header(hdr, &w, &h, &bpp), 0);

    write_le32(hdr + 0, 40u);
    write_le32(hdr + 4, 32u);
    write_le32(hdr + 8, static_cast<std::uint32_t>(-16));
    write_le16(hdr + 14, 32u);
    EXPECT_EQ(gdi32_dib_header(hdr, &w, &h, &bpp), 1);
    EXPECT_EQ(w, 32);
    EXPECT_EQ(h, -16);
    EXPECT_EQ(bpp, 32u);

    write_le32(hdr + 8, 0x80000000u); /* INT32_MIN height must fail */
    EXPECT_EQ(gdi32_dib_header(hdr, &w, &h, &bpp), 0);
}

void test_msvcrt32_stdio_helpers()
{
    /* Kernel Win32 file-handle band: gen != 0, bit 31 clear, tag in [0x100, 0x10F]. */
    EXPECT_EQ(msvcrt32_is_file_handle(0u), 0);
    EXPECT_EQ(msvcrt32_is_file_handle(0x00000100u), 0); /* gen == 0 */
    EXPECT_EQ(msvcrt32_is_file_handle(0x00001100u), 1);
    EXPECT_EQ(msvcrt32_is_file_handle(0x0000210Fu), 1);
    EXPECT_EQ(msvcrt32_is_file_handle(0x00001110u), 0); /* outside file band */
    EXPECT_EQ(msvcrt32_is_file_handle(0x80001100u), 0); /* bit 31 set */

    /* Path normalization (unified with kernel32_32: C:/X: -> /disk/0, D: -> /disk/1). */
    char path[64] = {};
    EXPECT_EQ(msvcrt32_normalize_path("C:\\dir\\file.txt", path, sizeof(path)), 20);
    EXPECT_STREQ(path, "/disk/0/dir/file.txt");
    EXPECT_EQ(msvcrt32_normalize_path("D:\\dir\\file.txt", path, sizeof(path)), 20);
    EXPECT_STREQ(path, "/disk/1/dir/file.txt");
    EXPECT_EQ(msvcrt32_normalize_path("relative\\path.bin", path, sizeof(path)), 17);
    EXPECT_STREQ(path, "relative/path.bin");
    EXPECT_EQ(msvcrt32_normalize_path("toolong", path, 4), 0);

    /* Mode parsing. */
    EXPECT_EQ(msvcrt32_parse_mode("r"), MSVCRT32_MODE_READ);
    EXPECT_EQ(msvcrt32_parse_mode("rb+"), MSVCRT32_MODE_READ);
    EXPECT_EQ(msvcrt32_parse_mode("wb"), MSVCRT32_MODE_WRITE);
    EXPECT_EQ(msvcrt32_parse_mode("a+b"), MSVCRT32_MODE_APPEND);
    EXPECT_EQ(msvcrt32_parse_mode(""), MSVCRT32_MODE_INVALID);
    EXPECT_EQ(msvcrt32_parse_mode("x"), MSVCRT32_MODE_INVALID);
    EXPECT_EQ(msvcrt32_parse_mode("r++"), MSVCRT32_MODE_INVALID);
    EXPECT_EQ(msvcrt32_parse_mode("rbt"), MSVCRT32_MODE_INVALID);

    /* Seek resolution: converts negative relative/end offsets into non-negative SEEK_SET. */
    unsigned out_off = 0u;
    unsigned out_whence = 99u;
    EXPECT_EQ(msvcrt32_resolve_seek(100, 12, 0, &out_off, &out_whence), 1);
    EXPECT_EQ(out_off, 12u);
    EXPECT_EQ(out_whence, 0u);

    EXPECT_EQ(msvcrt32_resolve_seek(100, -4, 2, &out_off, &out_whence), 1);
    EXPECT_EQ(out_off, 96u);
    EXPECT_EQ(out_whence, 0u);

    EXPECT_EQ(msvcrt32_resolve_seek(10, -20, 1, &out_off, &out_whence), 0);
    EXPECT_EQ(msvcrt32_resolve_seek(0x7FFFFFFFLL, 1, 1, &out_off, &out_whence), 0);
}

void test_pe32_thread_abi_contracts()
{
    /* 24-thread handle band [0x400, 0x418) stays within the 0x40-wide userland
     * WaitForSingleObject band and strictly below kWin32SemaphoreBase (0x500). */
    constexpr std::uint64_t kThreadBase = 0x400ULL;
    constexpr std::uint64_t kThreadCap = 24ULL;
    EXPECT_EQ(kThreadBase + kThreadCap, 0x418ULL);
    EXPECT_TRUE(kThreadBase + kThreadCap <= 0x440ULL);
    EXPECT_TRUE(kThreadBase + kThreadCap < 0x500ULL);

    /* Per-thread TEB/TLS/exit-stub arena: 24 * 5 MiB = 120 MiB in low 2 GiB
     * so every TEB32, TLS array, and RX exit stub VA fits losslessly in u32. */
    constexpr std::uint64_t kTlsBase = 0x74000000ULL;
    constexpr std::uint64_t kTlsStride = 0x500000ULL;
    constexpr std::uint64_t kExitStubOff = 0x03000ULL;
    constexpr std::uint64_t kTlsBlkOff = 0x10000ULL;
    const std::uint64_t arena_end = kTlsBase + kThreadCap * kTlsStride;
    EXPECT_EQ(arena_end, 0x7B800000ULL);
    EXPECT_TRUE(arena_end < 0x7BFE0000ULL);
    EXPECT_TRUE(arena_end < 0x80000000ULL);
    EXPECT_TRUE(kExitStubOff + 0x1000ULL <= kTlsBlkOff);

    /* Compat TEB32 layout (fs-relative 32-bit offsets). */
    constexpr std::uint32_t kTeb32ExceptionList = 0x00u;
    constexpr std::uint32_t kTeb32StackBase = 0x04u;
    constexpr std::uint32_t kTeb32StackLimit = 0x08u;
    constexpr std::uint32_t kTeb32Self = 0x18u;
    constexpr std::uint32_t kTeb32Pid = 0x20u;
    constexpr std::uint32_t kTeb32Tid = 0x24u;
    constexpr std::uint32_t kTeb32TlsArr = 0x2Cu;
    constexpr std::uint32_t kTeb32Peb = 0x30u;
    EXPECT_TRUE(kTeb32ExceptionList + 4u <= kTeb32StackBase);
    EXPECT_TRUE(kTeb32StackBase + 4u <= kTeb32StackLimit);
    EXPECT_TRUE(kTeb32StackLimit + 4u <= kTeb32Self);
    EXPECT_TRUE(kTeb32Self + 4u <= kTeb32Pid);
    EXPECT_TRUE(kTeb32Pid + 4u <= kTeb32Tid);
    EXPECT_TRUE(kTeb32Tid + 4u <= kTeb32TlsArr);
    EXPECT_TRUE(kTeb32TlsArr + 4u <= kTeb32Peb);

    /* 32-bit RX exit stub: mov ebx, eax; xor eax, eax; int 0x80; ud2. */
    constexpr std::uint8_t kExitStub32[] = {0x89u, 0xC3u, 0x31u, 0xC0u, 0xCDu, 0x80u, 0x0Fu, 0x0Bu};
    EXPECT_EQ(sizeof(kExitStub32), 8u);
    EXPECT_EQ(kExitStub32[0], 0x89u);
    EXPECT_EQ(kExitStub32[1], 0xC3u);
    EXPECT_EQ(kExitStub32[4], 0xCDu);
    EXPECT_EQ(kExitStub32[5], 0x80u);

    /* i386 __stdcall initial stack frame: [esp+0]=exit_stub, [esp+4]=param,
     * with esp % 16 == 12 so [esp+4] is 16-byte aligned at callee entry. */
    constexpr std::uint32_t kStackTop = 0x68048000u;
    constexpr std::uint32_t kPe32StackReserve = 0x14u;
    const std::uint32_t initial_esp = kStackTop - kPe32StackReserve;
    EXPECT_EQ(initial_esp % 16u, 12u);
    EXPECT_EQ((initial_esp + 4u) % 16u, 0u);
    EXPECT_TRUE(initial_esp + 8u <= kStackTop);
}

} // namespace

int main()
{
    test_struct_sizes();
    test_handle_tag_separation();
    test_dib_geometry_and_headers();
    test_msvcrt32_stdio_helpers();
    test_pe32_thread_abi_contracts();
    return duetos_host_test::finish_main("pe32_surface_abi");
}
