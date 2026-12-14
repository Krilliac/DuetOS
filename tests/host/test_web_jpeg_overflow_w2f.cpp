// w2f (D-S11): signed-overflow hardening in the web baseline-JPEG decoder
// (kernel/web/jpeg.cpp).
//
// Before the fix a hostile SOF0 stream could drive signed i32 overflow (UB) in
// three places: the running DC predictor (`dcPred += diff`, category-15
// differences accumulate without bound), dequantisation (`dcPred * q[0]`,
// `val * q[zz]` with 16-bit quantisers), and the fixed-point IDCT's
// accumulators. The fix saturates the predictor and every dequantised
// coefficient to the 16-bit JCOEF range and evaluates the IDCT in i64.
//
// Each case hand-assembles a grayscale SOF0 file with minimal Huffman tables,
// decodes it, and checks the exact pixels the saturated arithmetic must give.
// The ctest entry runs with UBSAN_OPTIONS=halt_on_error=1, so in the sanitizer
// lane any remaining signed overflow aborts the test instead of only printing.

#include "host_test_helper.h"
#include "web/jpeg.h"

#include <cstdint>
#include <vector>

namespace
{

using duetos::u32;
using duetos::u8;

// MSB-first entropy bit writer with JPEG 0xFF byte stuffing (T.81 F.1.2.3).
struct BitWriter
{
    std::vector<u8>& out;
    u32 acc = 0;
    u32 nbits = 0;

    void Put(u32 value, u32 count)
    {
        for (u32 i = count; i > 0; --i)
        {
            acc = (acc << 1) | ((value >> (i - 1)) & 1u);
            if (++nbits == 8)
                Emit();
        }
    }
    void Emit()
    {
        const u8 b = static_cast<u8>(acc & 0xFFu);
        out.push_back(b);
        if (b == 0xFFu)
            out.push_back(0x00u);
        acc = 0;
        nbits = 0;
    }
    // Pad the final partial byte with 1-bits (T.81 F.1.2.3).
    void Flush()
    {
        while (nbits != 0)
            Put(1u, 1u);
    }
};

void Put16(std::vector<u8>& v, u32 x)
{
    v.push_back(static_cast<u8>(x >> 8));
    v.push_back(static_cast<u8>(x & 0xFFu));
}

enum class AcMode
{
    EobOnly,       // every block: DC only, AC = EOB
    AllMaxPositive // every block: 63 AC coefficients of category 15, value +32767
};

// Build a W x H grayscale baseline JPEG whose every block carries a DC
// difference of category 15 (+32767 when `dc_positive`, else -32767).
// `quant16` selects a 16-bit DQT filled with 65535; otherwise an 8-bit DQT
// filled with `quant8`.
std::vector<u8> BuildJpeg(u32 w, u32 h, bool dc_positive, bool quant16, u8 quant8, AcMode ac)
{
    std::vector<u8> f;
    f.push_back(0xFF);
    f.push_back(0xD8); // SOI

    // DQT, table 0.
    f.push_back(0xFF);
    f.push_back(0xDB);
    if (quant16)
    {
        Put16(f, 2u + 1u + 128u);
        f.push_back(0x10); // Pq=1, Tq=0
        for (u32 k = 0; k < 64; ++k)
            Put16(f, 0xFFFFu);
    }
    else
    {
        Put16(f, 2u + 1u + 64u);
        f.push_back(0x00); // Pq=0, Tq=0
        for (u32 k = 0; k < 64; ++k)
            f.push_back(quant8);
    }

    // SOF0: 8-bit, 1 component, H=V=1, Tq=0.
    f.push_back(0xFF);
    f.push_back(0xC0);
    Put16(f, 11u);
    f.push_back(8);
    Put16(f, h);
    Put16(f, w);
    f.push_back(1);
    f.push_back(1);
    f.push_back(0x11);
    f.push_back(0);

    // DHT DC0: one code '0' -> category 15.
    f.push_back(0xFF);
    f.push_back(0xC4);
    Put16(f, 2u + 1u + 16u + 1u);
    f.push_back(0x00);
    for (u32 i = 0; i < 16; ++i)
        f.push_back(i == 0 ? 1 : 0);
    f.push_back(15);

    // DHT AC0.
    f.push_back(0xFF);
    f.push_back(0xC4);
    if (ac == AcMode::EobOnly)
    {
        // one code '0' -> EOB
        Put16(f, 2u + 1u + 16u + 1u);
        f.push_back(0x10);
        for (u32 i = 0; i < 16; ++i)
            f.push_back(i == 0 ? 1 : 0);
        f.push_back(0x00);
    }
    else
    {
        // '0' -> (run 0, size 15), '10' -> EOB
        Put16(f, 2u + 1u + 16u + 2u);
        f.push_back(0x10);
        for (u32 i = 0; i < 16; ++i)
            f.push_back((i == 0 || i == 1) ? 1 : 0);
        f.push_back(0x0F);
        f.push_back(0x00);
    }

    // SOS: 1 component, Td=Ta=0, Ss=0, Se=63, Ah=Al=0.
    f.push_back(0xFF);
    f.push_back(0xDA);
    Put16(f, 8u);
    f.push_back(1);
    f.push_back(1);
    f.push_back(0x00);
    f.push_back(0);
    f.push_back(63);
    f.push_back(0);

    const u32 blocks = ((w + 7u) / 8u) * ((h + 7u) / 8u);
    BitWriter bw{f};
    // Category 15: all-ones bits = +32767, all-zero bits = -32767 (T.81 F.12).
    const u32 dc_bits = dc_positive ? 0x7FFFu : 0x0000u;
    for (u32 b = 0; b < blocks; ++b)
    {
        bw.Put(0u, 1u); // DC code '0' (category 15)
        bw.Put(dc_bits, 15u);
        if (ac == AcMode::EobOnly)
        {
            bw.Put(0u, 1u); // EOB
        }
        else
        {
            for (u32 k = 1; k < 64; ++k)
            {
                bw.Put(0u, 1u);       // (run 0, size 15)
                bw.Put(0x7FFFu, 15u); // +32767
            }
        }
    }
    bw.Flush();

    f.push_back(0xFF);
    f.push_back(0xD9); // EOI
    return f;
}

struct Decoded
{
    bool ok = false;
    u32 w = 0;
    u32 h = 0;
    std::vector<u8> rgba;
};

Decoded Decode(const std::vector<u8>& file)
{
    Decoded d;
    duetos::web::JpegHeaderInfo info{};
    if (!duetos::web::JpegProbeHeader(file.data(), static_cast<u32>(file.size()), &info) || !info.supported)
        return d;
    const duetos::u64 need = duetos::web::JpegEstimateArenaBytes(info.width, info.height, info.components);
    if (need == 0)
        return d;
    std::vector<u8> arena_buf(static_cast<std::size_t>(need));
    duetos::web::PngArena arena(arena_buf.data(), static_cast<u32>(arena_buf.size()));
    duetos::web::JpegImage img{};
    d.ok = duetos::web::JpegDecode(file.data(), static_cast<u32>(file.size()), arena, &img);
    if (d.ok && img.pixels != nullptr)
    {
        d.w = img.width;
        d.h = img.height;
        d.rgba.assign(img.pixels, img.pixels + static_cast<std::size_t>(img.width) * img.height * 4u);
    }
    return d;
}

// Every RGB channel equals `want` (alpha 255).
bool AllPixels(const Decoded& d, u8 want)
{
    if (d.rgba.empty())
        return false;
    for (std::size_t i = 0; i < d.rgba.size(); i += 4)
    {
        if (d.rgba[i] != want || d.rgba[i + 1] != want || d.rgba[i + 2] != want || d.rgba[i + 3] != 255u)
            return false;
    }
    return true;
}

// DC category 15 with a 16-bit quantiser of 65535. Block 2's predictor is
// 65534 and `dcPred * q[0]` overflowed i32 before the fix (the wrapped value
// went negative, so the block painted black). Saturated, every block's DC is
// +32767 and every pixel clamps to white.
void TestDcDequantSaturatesPositive()
{
    const Decoded d = Decode(BuildJpeg(32, 32, /*dc_positive=*/true, /*quant16=*/true, 0, AcMode::EobOnly));
    EXPECT_TRUE(d.ok);
    EXPECT_EQ(d.w, 32u);
    EXPECT_EQ(d.h, 32u);
    EXPECT_TRUE(AllPixels(d, 255u));
}

// Mirror image: -32767 per block; the wrapped product turned positive (white)
// before the fix. Saturated, every pixel clamps to black.
void TestDcDequantSaturatesNegative()
{
    const Decoded d = Decode(BuildJpeg(32, 32, /*dc_positive=*/false, /*quant16=*/true, 0, AcMode::EobOnly));
    EXPECT_TRUE(d.ok);
    EXPECT_TRUE(AllPixels(d, 0u));
}

// Predictor accumulation alone (q = 1): 2048 x 2056 = 65792 blocks of +32767.
// Before the fix `dcPred` passed 2^29 at block 16385 (the DC-only IDCT's
// `s[0] << 2` then wrapped negative and painted black) and the i32 `+=`
// itself overflowed at block 65537. Saturated, the whole image is white.
void TestDcPredictorSaturatesOverManyBlocks()
{
    const Decoded d = Decode(BuildJpeg(2048, 2056, /*dc_positive=*/true, /*quant16=*/false, 1, AcMode::EobOnly));
    EXPECT_TRUE(d.ok);
    EXPECT_EQ(d.w, 2048u);
    EXPECT_EQ(d.h, 2056u);
    EXPECT_TRUE(AllPixels(d, 255u));
}

// Every AC coefficient +32767 with q = 65535: each product is ~2^31 and the
// IDCT summed them in i32. With saturation + the i64 IDCT this decodes; under
// the sanitizer lane any leftover overflow aborts here. The pixel values of
// such a block are a deterministic function of the saturated input, so two
// decodes must agree byte for byte.
void TestAcSaturationAndIdctRange()
{
    const std::vector<u8> file = BuildJpeg(16, 16, /*dc_positive=*/true, /*quant16=*/true, 0, AcMode::AllMaxPositive);
    const Decoded a = Decode(file);
    const Decoded b = Decode(file);
    EXPECT_TRUE(a.ok);
    EXPECT_TRUE(b.ok);
    EXPECT_EQ(a.w, 16u);
    EXPECT_TRUE(a.rgba == b.rgba);
    // Same stream with an 8-bit quantiser of 255: the products fit i32 but the
    // old i32 IDCT still overflowed on these magnitudes. Saturated to 32767,
    // the coefficients are identical to the 16-bit case, so the pixels match.
    const Decoded c = Decode(BuildJpeg(16, 16, /*dc_positive=*/true, /*quant16=*/false, 255, AcMode::AllMaxPositive));
    EXPECT_TRUE(c.ok);
    EXPECT_TRUE(c.rgba == a.rgba);
}

} // namespace

int main()
{
    TestDcDequantSaturatesPositive();
    TestDcDequantSaturatesNegative();
    TestDcPredictorSaturatesOverManyBlocks();
    TestAcSaturationAndIdctRange();
    return duetos_host_test::finish_main("web_jpeg_overflow_w2f");
}
