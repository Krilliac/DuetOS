// Synthetic malformed/boundary tests for the PE32+ unwind image view.
//
// This exercises the same C-compatible header used by both ntdll and
// kernel32 before either mirror forms a .pdata/.xdata/handler pointer.

#include "host_test_helper.h"
static unsigned long long g_entry_visits = 0;
#define DUET_PE_ENTRY_VISIT() (++g_entry_visits)
#include "../../userland/libs/common/pe_unwind_bounds.h"

#include <vector>

namespace
{

void put16(unsigned char* p, unsigned int value)
{
    p[0] = static_cast<unsigned char>(value);
    p[1] = static_cast<unsigned char>(value >> 8);
}

void put32(unsigned char* p, unsigned int value)
{
    p[0] = static_cast<unsigned char>(value);
    p[1] = static_cast<unsigned char>(value >> 8);
    p[2] = static_cast<unsigned char>(value >> 16);
    p[3] = static_cast<unsigned char>(value >> 24);
}

struct Fixture
{
    unsigned char image[0x3000]{};

    Fixture()
    {
        image[0] = 'M';
        image[1] = 'Z';
        put32(image + 0x3C, 0x80);

        unsigned char* nt = image + 0x80;
        nt[0] = 'P';
        nt[1] = 'E';
        put16(nt + 6, 2);
        put16(nt + 20, 0xF0);

        unsigned char* optional = nt + 24;
        put16(optional, 0x20B);
        put32(optional + 0x38, 0x3000);
        put32(optional + 0x3C, 0x200);
        put32(optional + 0x6C, 4);
        put32(optional + 0x88, 0x2000);
        put32(optional + 0x8C, 12);

        unsigned char* text = optional + 0xF0;
        put32(text + 8, 0x400);
        put32(text + 12, 0x1000);
        put32(text + 36, DUET_PE_SCN_MEM_EXECUTE);

        unsigned char* metadata = text + 40;
        put32(metadata + 8, 0x500);
        put32(metadata + 12, 0x2000);

        put32(image + 0x2000, 0x1000);
        put32(image + 0x2004, 0x1100);
        put32(image + 0x2008, 0x2100);

        image[0x2100] = 9; // version 1 | UNW_FLAG_EHANDLER
        image[0x2101] = 5;
        image[0x2102] = 0;
        image[0x2103] = 0;
        put32(image + 0x2104, 0x1050);
        put32(image + 0x2108, 0);
    }
};

void make_chained(Fixture& f)
{
    put32(f.image + 0x80 + 24 + 0x8C, 24);

    // Primary: establishes RBP at prologue offset 5.
    f.image[0x2100] = 1;
    f.image[0x2101] = 5;
    f.image[0x2102] = 1;
    f.image[0x2103] = 0x25;          // frame register RBP, scaled offset 2
    put16(f.image + 0x2104, 0x0305); // SET_FPREG, CodeOffset 5

    // Secondary: no SET_FPREG; saves RBX at CodeOffset 8 and chains
    // to the already-executed primary prologue.
    put32(f.image + 0x200C, 0x1200);
    put32(f.image + 0x2010, 0x1300);
    put32(f.image + 0x2014, 0x2200);
    f.image[0x2200] = 0x21; // version 1 | CHAININFO
    f.image[0x2201] = 10;
    f.image[0x2202] = 2;
    f.image[0x2203] = 0x25;
    put16(f.image + 0x2204, 0x3408); // SAVE_NONVOL RBX, CodeOffset 8
    put16(f.image + 0x2206, 2);      // frame-base + 16
    put32(f.image + 0x2208, 0x1000);
    put32(f.image + 0x220C, 0x1100);
    put32(f.image + 0x2210, 0x2100);
}

} // namespace

// A bad entry elsewhere in the table must not disable a good one.
static void test_lookup_survives_an_unrelated_bad_entry()
{
    Fixture f;
    put32(f.image + 0x80 + 24 + 0x8C, 24);
    put32(f.image + 0x200C, 0x1200);
    put32(f.image + 0x2010, 0x9000); // end past SizeOfImage
    put32(f.image + 0x2014, 0x2100);
    DUET_PE_VIEW view{};
    EXPECT_TRUE(duet_pe_parse(f.image, &view));
    if (!view.base)
        return;
    EXPECT_TRUE(duet_pe_lookup_function(&view, 0x1010) == f.image + 0x2000);
    EXPECT_TRUE(duet_pe_lookup_function(&view, 0x1210) == nullptr);
}

// One parse plus one lookup is logarithmic in the table size.
static void test_lookup_cost_is_logarithmic()
{
    constexpr unsigned int kEntries = 65536;
    constexpr unsigned int kText = 0x1000;
    constexpr unsigned int kTextSize = kEntries * 4u;
    constexpr unsigned int kData = kText + kTextSize;
    constexpr unsigned int kDataSize = 0x1000u + kEntries * 12u;
    constexpr unsigned int kImage = kData + kDataSize;
    Fixture proto;
    std::vector<unsigned char> image(kImage, 0);
    for (unsigned int i = 0; i < 0x200u; ++i)
        image[i] = proto.image[i];
    unsigned char* optional = image.data() + 0x80 + 24;
    put32(optional + 0x38, kImage);
    put32(optional + 0x88, kData + 0x1000u);
    put32(optional + 0x8C, kEntries * 12u);
    unsigned char* text = optional + 0xF0;
    put32(text + 8, kTextSize);
    put32(text + 40 + 8, kDataSize);
    put32(text + 40 + 12, kData);
    image[kData] = 1; // one empty UNWIND_INFO shared by every entry
    for (unsigned int i = 0; i < kEntries; ++i)
    {
        unsigned char* rf = image.data() + kData + 0x1000u + i * 12u;
        put32(rf, kText + i * 4u);
        put32(rf + 4, kText + i * 4u + 4u);
        put32(rf + 8, kData);
    }
    g_entry_visits = 0;
    DUET_PE_VIEW view{};
    EXPECT_TRUE(duet_pe_parse(image.data(), &view));
    const void* found = duet_pe_lookup_function(&view, kText + 40000u * 4u + 1u);
    EXPECT_TRUE(found == image.data() + kData + 0x1000u + 40000u * 12u);
    EXPECT_TRUE(g_entry_visits <= 64);
}

int main()
{
    test_lookup_survives_an_unrelated_bad_entry();
    test_lookup_cost_is_logarithmic();
    {
        // A FAR unwind operand begins in the slot after its opcode.  For an
        // opcode in an even slot this address is only two-byte aligned, so
        // exercise the bytewise decoder used by both production mirrors.
        alignas(4) unsigned short codes[3]{};
        codes[0] = 0x8901; // SAVE_XMM128_FAR XMM8, CodeOffset 1
        unsigned char* operand = reinterpret_cast<unsigned char*>(&codes[1]);
        put32(operand, 0x12345678u);
        EXPECT_EQ(reinterpret_cast<unsigned long long>(operand) & 3ULL, 2ULL);
        EXPECT_EQ(duet_pe_u32(operand), 0x12345678u);
        unsigned int width = 0;
        EXPECT_TRUE(duet_pe_unwind_op_width(codes[0], 0, &width));
        EXPECT_EQ(width, 3u);
    }
    {
        Fixture f;
        DUET_PE_VIEW view{};
        EXPECT_TRUE(duet_pe_parse(f.image, &view));
        EXPECT_EQ(view.size, 0x3000u);
        const void* function = f.image + 0x2000;
        EXPECT_TRUE(duet_pe_runtime_function_pointer(&view, function));
        DUET_PE_UNWIND_LAYOUT layout{};
        EXPECT_TRUE(duet_pe_unwind_layout(&view, function, &layout));
        EXPECT_EQ(layout.flags, 1u);
        EXPECT_TRUE(duet_pe_rva_executable(&view, 0x1050));
        EXPECT_FALSE(duet_pe_rva_executable(&view, 0x3000)); // exact image end is out-of-bounds
        EXPECT_FALSE(duet_pe_rva_executable(&view, 0x2050)); // zero characteristics fail closed
        put32(f.image + 0x188 + 40 + 36, 0x40000000);
        EXPECT_FALSE(duet_pe_rva_executable(&view, 0x2050)); // readable but non-executable fails closed
        EXPECT_FALSE(duet_pe_runtime_function_pointer(&view, f.image + 0x2001));
    }
    {
        Fixture f;
        put32(f.image + 0x3C, 0xFF0);
        DUET_PE_VIEW view{};
        EXPECT_FALSE(duet_pe_parse(f.image, &view)); // NT headers leave first mapped page
    }
    {
        Fixture f;
        put16(f.image + 0x80 + 6, 100);
        DUET_PE_VIEW view{};
        EXPECT_FALSE(duet_pe_parse(f.image, &view)); // section table leaves first mapped page
    }
    {
        Fixture f;
        put32(f.image + 0x80 + 24 + 0x8C, 13);
        DUET_PE_VIEW view{};
        EXPECT_FALSE(duet_pe_parse(f.image, &view)); // partial RUNTIME_FUNCTION
    }
    {
        Fixture f;
        put32(f.image + 0x80 + 24 + 0x88, 0x1800);
        DUET_PE_VIEW view{};
        EXPECT_FALSE(duet_pe_parse(f.image, &view)); // pdata points into an unmapped image gap
    }
    {
        Fixture f;
        put32(f.image + 0x2004, 0x3001);
        DUET_PE_VIEW view{};
        EXPECT_TRUE(duet_pe_parse(f.image, &view));
        EXPECT_TRUE(duet_pe_lookup_function(&view, 0x1010) == nullptr); // function end past SizeOfImage
    }
    {
        Fixture f;
        put32(f.image + 0x80 + 24 + 0x8C, 24);
        put32(f.image + 0x200C, 0x1080);
        put32(f.image + 0x2010, 0x1200);
        put32(f.image + 0x2014, 0x2100);
        DUET_PE_VIEW view{};
        EXPECT_TRUE(duet_pe_parse(f.image, &view));
        // overlapping runtime-function ranges: a valid entry or none, never a read outside the table
        const void* hit = duet_pe_lookup_function(&view, 0x1090);
        EXPECT_TRUE(hit == nullptr || duet_pe_runtime_function_pointer(&view, hit));
    }
    {
        Fixture f;
        put32(f.image + 0x188 + 40 + 8, 0x20);
        put32(f.image + 0x188 + 40 + 12, 0x2FF0);
        DUET_PE_VIEW view{};
        EXPECT_FALSE(duet_pe_parse(f.image, &view)); // section range crosses SizeOfImage
    }
    {
        Fixture f;
        put32(f.image + 0x2008, 0x2FFE);
        DUET_PE_VIEW view{};
        EXPECT_TRUE(duet_pe_parse(f.image, &view));
        EXPECT_TRUE(duet_pe_lookup_function(&view, 0x1010) == nullptr); // UNWIND_INFO header straddles image end
    }
    {
        Fixture f;
        put32(f.image + 0x2008, 0x1800);
        DUET_PE_VIEW view{};
        EXPECT_TRUE(duet_pe_parse(f.image, &view));
        EXPECT_TRUE(duet_pe_lookup_function(&view, 0x1010) == nullptr); // UNWIND_INFO points into an unmapped image gap
    }
    {
        Fixture f;
        DUET_PE_VIEW view{};
        EXPECT_TRUE(duet_pe_parse(f.image, &view));
        f.image[0x2100] = 0x29; // version 1 | CHAININFO | EHANDLER is forbidden
        DUET_PE_UNWIND_LAYOUT layout{};
        EXPECT_FALSE(duet_pe_unwind_layout(&view, f.image + 0x2000, &layout));
    }
    {
        Fixture f;
        DUET_PE_VIEW view{};
        EXPECT_TRUE(duet_pe_parse(f.image, &view));
        put32(f.image + 0x2008, 0x2FF8);
        f.image[0x2FF8] = 9;
        f.image[0x2FFA] = 0;
        DUET_PE_UNWIND_LAYOUT layout{};
        EXPECT_FALSE(duet_pe_unwind_layout(&view, f.image + 0x2000, &layout)); // handler tail exceeds image
    }
    {
        Fixture f;
        put32(f.image + 0x2008, 0x24FC);
        f.image[0x24FC] = 9;
        DUET_PE_VIEW view{};
        EXPECT_TRUE(duet_pe_parse(f.image, &view));
        DUET_PE_UNWIND_LAYOUT layout{};
        EXPECT_FALSE(duet_pe_unwind_layout(&view, f.image + 0x2000, &layout)); // tail crosses into mapped gap
    }
    {
        Fixture f;
        make_chained(f);
        DUET_PE_VIEW view{};
        EXPECT_TRUE(duet_pe_parse(f.image, &view));
        const void* secondary = f.image + 0x200C;
        EXPECT_TRUE(duet_pe_validate_unwind_chain(&view, secondary));

        DUET_PE_UNWIND_LAYOUT secondary_layout{};
        EXPECT_TRUE(duet_pe_unwind_layout(&view, secondary, &secondary_layout));
        EXPECT_EQ(((secondary_layout.codes[0] >> 8) & 0x0F), 4); // secondary SAVE_NONVOL
        unsigned int width = 0;
        EXPECT_TRUE(duet_pe_unwind_op_width(secondary_layout.codes[0], secondary_layout.frreg, &width));
        EXPECT_EQ(width, 2u);

        const auto base = reinterpret_cast<unsigned long long>(f.image);
        const unsigned int partial = duet_pe_prolog_offset(&secondary_layout, secondary, base, base + 0x1206);
        EXPECT_EQ(partial, 6u);
        EXPECT_TRUE((secondary_layout.codes[0] & 0xFFu) > partial); // SAVE not executed yet
        EXPECT_TRUE(duet_pe_chain_frame_established(&view, secondary, base, base + 0x1206));

        const unsigned int after_save = duet_pe_prolog_offset(&secondary_layout, secondary, base, base + 0x1209);
        EXPECT_TRUE((secondary_layout.codes[0] & 0xFFu) <= after_save);

        f.image[0x2103] = 0x15; // primary froff differs from secondary
        EXPECT_FALSE(duet_pe_validate_unwind_chain(&view, secondary));
    }

    // duet_pe_mapped_span_from / duet_pe_scope_records_capacity.
    //
    // These back the SCOPE_TABLE clamp in __C_specific_handler. A SCOPE_TABLE's
    // record count is read straight out of attacker-controlled .xdata, so the
    // handler needs the real available extent to clamp against rather than a
    // yes/no on a length it cannot trust.
    //
    // Fixture layout: headers [0, 0x200), .text [0x1000, 0x1400),
    // metadata [0x2000, 0x2500), SizeOfImage 0x3000.
    {
        Fixture f;
        DUET_PE_VIEW view{};
        EXPECT_TRUE(duet_pe_parse(f.image, &view));

        // Start of a section => that section's full span.
        EXPECT_EQ(duet_pe_mapped_span_from(&view, 0x2000), 0x500u);
        EXPECT_EQ(duet_pe_mapped_span_from(&view, 0x1000), 0x400u);
        // Partway in => remainder of that section.
        EXPECT_EQ(duet_pe_mapped_span_from(&view, 0x2100), 0x400u);
        // Headers are mapped too.
        EXPECT_EQ(duet_pe_mapped_span_from(&view, 0u), 0x200u);
        // Exactly at a section end => mapped, but zero bytes available.
        EXPECT_EQ(duet_pe_mapped_span_from(&view, 0x2500), 0u);
        EXPECT_EQ(duet_pe_mapped_span_from(&view, 0x1400), 0u);
        // Gaps between sections are not mapped.
        EXPECT_EQ(duet_pe_mapped_span_from(&view, 0x800), 0u);
        EXPECT_EQ(duet_pe_mapped_span_from(&view, 0x1800), 0u);
        // Past SizeOfImage, and the null view.
        EXPECT_EQ(duet_pe_mapped_span_from(&view, 0x3001), 0u);
        EXPECT_EQ(duet_pe_mapped_span_from(nullptr, 0x2000), 0u);

        // Capacity = (available - 4 count bytes) / 16 bytes per record.
        EXPECT_EQ(duet_pe_scope_records_capacity(&view, 0x2000), (0x500u - 4u) / 16u);
        EXPECT_EQ(duet_pe_scope_records_capacity(&view, 0x2100), (0x400u - 4u) / 16u);
        // Not enough room for even the count word => no records.
        EXPECT_EQ(duet_pe_scope_records_capacity(&view, 0x24FE), 0u);
        EXPECT_EQ(duet_pe_scope_records_capacity(&view, 0x2500), 0u);
        EXPECT_EQ(duet_pe_scope_records_capacity(&view, 0x800), 0u);

        // The point of the clamp: a hostile Count is cut down to what exists,
        // and every surviving record is provably inside the image.
        const unsigned int cap = duet_pe_scope_records_capacity(&view, 0x2000);
        EXPECT_TRUE(cap < 0xFFFFFFFFu);
        EXPECT_TRUE(duet_pe_span_mapped(&view, 0x2000, 4u + cap * 16u));
        // One record more would not be.
        EXPECT_FALSE(duet_pe_span_mapped(&view, 0x2000, 4u + (cap + 1u) * 16u));
    }

    return duetos_host_test::finish_main("pe_unwind_bounds");
}
