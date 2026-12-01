// Hosted unit tests for userland/libs/vcruntime140/fh4_decode.h
// (compressed MSVC x64 __CxxFrameHandler4 metadata decoder).

#include "host_test_helper.h"

#include "../../userland/libs/vcruntime140/fh4_decode.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

namespace
{

using namespace duetos_host_test;

void AppendU32Le(std::vector<fh4_u8>& out, fh4_u32 v)
{
    out.push_back(static_cast<fh4_u8>(v & 0xFFu));
    out.push_back(static_cast<fh4_u8>((v >> 8u) & 0xFFu));
    out.push_back(static_cast<fh4_u8>((v >> 16u) & 0xFFu));
    out.push_back(static_cast<fh4_u8>((v >> 24u) & 0xFFu));
}

void AppendVarUint(std::vector<fh4_u8>& out, fh4_u32 v)
{
    if (v < 128u)
    {
        out.push_back(static_cast<fh4_u8>(v << 1u));
    }
    else if (v < (1u << 14u))
    {
        out.push_back(static_cast<fh4_u8>((v << 2u) | 0x01u));
        out.push_back(static_cast<fh4_u8>(v >> 6u));
    }
    else if (v < (1u << 21u))
    {
        out.push_back(static_cast<fh4_u8>((v << 3u) | 0x03u));
        out.push_back(static_cast<fh4_u8>(v >> 5u));
        out.push_back(static_cast<fh4_u8>(v >> 13u));
    }
    else if (v < (1u << 28u))
    {
        out.push_back(static_cast<fh4_u8>((v << 4u) | 0x07u));
        out.push_back(static_cast<fh4_u8>(v >> 4u));
        out.push_back(static_cast<fh4_u8>(v >> 12u));
        out.push_back(static_cast<fh4_u8>(v >> 20u));
    }
    else
    {
        out.push_back(0x0Fu);
        AppendU32Le(out, v);
    }
}

void TestVarUintEncodingBounds()
{
    static constexpr fh4_u32 kCases[] = {
        0u, 1u, 127u, 128u, 16383u, 16384u, 2097151u, 2097152u, 268435455u, 268435456u, 0x80000001u, 0xFFFFFFFFu,
    };

    for (fh4_u32 expected : kCases)
    {
        std::vector<fh4_u8> enc;
        AppendVarUint(enc, expected);

        Fh4Cursor c = fh4_cursor_make(enc.data(), static_cast<fh4_u32>(enc.size()));
        fh4_u32 got = 0u;
        EXPECT_EQ(fh4_read_compressed(&c, &got), 1);
        EXPECT_EQ(got, expected);
        EXPECT_EQ(c.off, static_cast<fh4_u32>(enc.size()));

        // Every truncated prefix must fail closed without advancing out-of-bounds.
        for (fh4_u32 trunc = 0u; trunc < static_cast<fh4_u32>(enc.size()); ++trunc)
        {
            Fh4Cursor tc = fh4_cursor_make(enc.data(), trunc);
            fh4_u32 dummy = 123u;
            EXPECT_EQ(fh4_read_compressed(&tc, &dummy), 0);
        }
    }
}

void TestFuncInfoAndSeparatedIpMap()
{
    std::vector<fh4_u8> buf;
    buf.push_back(static_cast<fh4_u8>(FH4_FUNC_IS_CATCH | FH4_FUNC_IS_SEPARATED | FH4_FUNC_BBT | FH4_FUNC_UNWIND_MAP |
                                      FH4_FUNC_TRY_BLOCK_MAP | FH4_FUNC_EHS));
    AppendVarUint(buf, 0x42u); // bbtFlags
    AppendU32Le(buf, 0x1200u); // dispUnwindMap
    AppendU32Le(buf, 0x1300u); // dispTryBlockMap
    AppendU32Le(buf, 0x1400u); // dispIPtoStateMap (SepIPtoStateMap RVA)
    AppendVarUint(buf, 0x20u); // dispFrame

    Fh4FuncInfo fi{};
    fh4_u32 consumed = 0u;
    EXPECT_EQ(fh4_parse_func_info(buf.data(), static_cast<fh4_u32>(buf.size()), &fi, &consumed), 1);
    EXPECT_EQ(consumed, static_cast<fh4_u32>(buf.size()));
    EXPECT_EQ(fi.bbt_flags, 0x42u);
    EXPECT_EQ(fi.disp_unwind_map, 0x1200);
    EXPECT_EQ(fi.disp_try_block_map, 0x1300);
    EXPECT_EQ(fi.disp_ip_to_state_map, 0x1400);
    EXPECT_EQ(fi.disp_frame, 0x20u);

    // Truncation at every prefix must fail cleanly.
    for (fh4_u32 t = 0u; t < static_cast<fh4_u32>(buf.size()); ++t)
        EXPECT_EQ(fh4_parse_func_info(buf.data(), t, &fi, nullptr), 0);

    // Reserved version bit must be rejected.
    std::vector<fh4_u8> bad_ver = buf;
    bad_ver[0] |= FH4_FUNC_RESERVED;
    Fh4FuncInfo bad_fi{};
    EXPECT_EQ(fh4_parse_func_info(bad_ver.data(), static_cast<fh4_u32>(bad_ver.size()), &bad_fi, nullptr), 0);

    // Separated IP-to-state map lookup.
    std::vector<fh4_u8> sep;
    AppendVarUint(sep, 2u);
    AppendU32Le(sep, 0x1000u);
    AppendU32Le(sep, 0x5500u);
    AppendU32Le(sep, 0x2000u);
    AppendU32Le(sep, 0x6600u);

    fh4_i32 resolved = 0;
    EXPECT_EQ(fh4_resolve_ip2state_rva(&fi, sep.data(), static_cast<fh4_u32>(sep.size()), 0x2000, &resolved), 1);
    EXPECT_EQ(resolved, 0x6600);
    EXPECT_EQ(fh4_resolve_ip2state_rva(&fi, sep.data(), static_cast<fh4_u32>(sep.size()), 0x9999, &resolved), 1);
    EXPECT_EQ(resolved, 0);

    // Implausibly large separated entry count must fail bounds check.
    const fh4_u8 dos_sep[] = {0xFF, 0xFF, 0x01};
    EXPECT_EQ(fh4_resolve_ip2state_rva(&fi, dos_sep, sizeof(dos_sep), 0x1000, &resolved), 0);
}

void TestRealMsvcD2Fh4Vectors()
{
    // Exact byte vectors emitted by MSVC 19.44 `cl /O2 /EHsc /d2FH4` for:
    //   struct G { ~G(); }; struct O { ~O(); };
    //   void f() { G g; try { O o; ext(); } catch (int) {} }
    static const fh4_u8 kFuncInfoBytes[] = {
        0x38,                   // UnwindMap | TryBlockMap | EHs
        0x00, 0x20, 0x00, 0x00, // dispUnwindMap = 0x2000
        0x20, 0x20, 0x00, 0x00, // dispTryBlockMap = 0x2020
        0x40, 0x20, 0x00, 0x00, // dispIPtoStateMap = 0x2040
    };
    Fh4FuncInfo fi{};
    EXPECT_EQ(fh4_parse_func_info(kFuncInfoBytes, sizeof(kFuncInfoBytes), &fi, nullptr), 1);
    EXPECT_EQ(fi.disp_unwind_map, 0x2000);
    EXPECT_EQ(fi.disp_try_block_map, 0x2020);
    EXPECT_EQ(fi.disp_ip_to_state_map, 0x2040);

    // $ip2state$: NumEntries=1, delta_ip=4 (0x08), state+1=3 (0x06 -> state=2).
    static const fh4_u8 kIpMapBytes[] = {0x02, 0x08, 0x06};
    fh4_i32 st = -99;
    EXPECT_EQ(fh4_state_from_ip(kIpMapBytes, sizeof(kIpMapBytes), 0x1000u, 0x1003u, &st), 1);
    EXPECT_EQ(st, -1);
    EXPECT_EQ(fh4_state_from_ip(kIpMapBytes, sizeof(kIpMapBytes), 0x1000u, 0x1004u, &st), 1);
    EXPECT_EQ(st, 2);
    EXPECT_EQ(fh4_state_from_ip(kIpMapBytes, sizeof(kIpMapBytes), 0x1000u, 0x1009u, &st), 1);
    EXPECT_EQ(st, 2);

    // $tryMap$: NumEntries=1, tryLow=1 (0x02), tryHigh=2 (0x04), catchHigh=3 (0x06), RVA=0x2060.
    static const fh4_u8 kTryMapBytes[] = {0x02, 0x02, 0x04, 0x06, 0x60, 0x20, 0x00, 0x00};
    Fh4TryBlockCursor tb_cur{};
    fh4_u32 tb_count = 0u;
    Fh4TryBlockEntry tb{};
    EXPECT_EQ(fh4_try_block_init(&tb_cur, kTryMapBytes, sizeof(kTryMapBytes), &tb_count), 1);
    EXPECT_EQ(tb_count, 1u);
    EXPECT_EQ(fh4_try_block_next(&tb_cur, &tb), 1);
    EXPECT_EQ(tb.try_low, 1u);
    EXPECT_EQ(tb.try_high, 2u);
    EXPECT_EQ(tb.catch_high, 3u);
    EXPECT_EQ(tb.disp_handler_array, 0x2060);

    // $handlerMap$: NumEntries=1, header=0x12 (dispType | contAddr=ONE),
    // dispType=0x3000, dispOfHandler=0x1050, func-relative cont=21 (0x2A).
    static const fh4_u8 kHandlerMapBytes[] = {
        0x02, 0x12, 0x00, 0x30, 0x00, 0x00, 0x50, 0x10, 0x00, 0x00, 0x2A,
    };
    Fh4HandlerCursor h_cur{};
    fh4_u32 h_count = 0u;
    Fh4HandlerType h{};
    EXPECT_EQ(fh4_handler_init(&h_cur, kHandlerMapBytes, sizeof(kHandlerMapBytes), 0x1000u, &h_count), 1);
    EXPECT_EQ(h_count, 1u);
    EXPECT_EQ(fh4_handler_next(&h_cur, &h), 1);
    EXPECT_EQ(h.header, 0x12u);
    EXPECT_EQ(h.disp_type, 0x3000);
    EXPECT_EQ(h.disp_of_handler, 0x1050);
    EXPECT_EQ(h.cont_count, 1u);
    EXPECT_EQ(h.cont_rvas[0], 0x1000u + 21u);

    // $stateUnwindMap$: 4 entries (0=G@56, 1=NoUW, 2=O@48, 3=NoUW->0).
    static const fh4_u8 kUnwindMapBytes[] = {
        0x08,                               // 4 entries
        0x0A, 0x10, 0x11, 0x00, 0x00, 0x70, // state 0: nextOff=1 (-> -1), DtorWithObj, action=0x1110, obj=56
        0x30,                               // state 1: nextOff=6 (-> state 0), NoUW
        0x0A, 0x20, 0x11, 0x00, 0x00, 0x60, // state 2: nextOff=1 (-> state 1), DtorWithObj, action=0x1120, obj=48
        0x68,                               // state 3: nextOff=13 (-> state 0), NoUW
    };

    // Unwind from state 2 down to tryLow=1 must invoke ONLY state 2 (O::~O at 0x1120, obj=48).
    Fh4Cursor entries{};
    fh4_u32 num_entries = 0u;
    fh4_i32 cur_off = -1;
    fh4_i32 target_off = -1;
    int found = 0;
    EXPECT_EQ(fh4_unwind_locate_bounds(kUnwindMapBytes, sizeof(kUnwindMapBytes), 2, 1, &entries, &num_entries, &cur_off,
                                       &target_off, &found),
              1);
    EXPECT_EQ(found, 1);
    EXPECT_EQ(num_entries, 4u);

    std::vector<std::pair<fh4_i32, fh4_u32>> executed;
    fh4_i32 off = cur_off;
    for (fh4_u32 step = 0u; step < num_entries && off >= 0 && off > target_off; ++step)
    {
        Fh4Cursor p = entries;
        p.off = static_cast<fh4_u32>(off);
        Fh4UnwindEntry e{};
        EXPECT_EQ(fh4_read_unwind_entry(&p, &e), 1);
        if (e.type != FH4_UW_NO_UW)
            executed.emplace_back(e.action, e.object);
        off = (static_cast<fh4_u32>(off) < e.next_offset)
                  ? -1
                  : static_cast<fh4_i32>(static_cast<fh4_u32>(off) - e.next_offset);
    }
    EXPECT_EQ(executed.size(), 1u);
    EXPECT_EQ(executed[0].first, 0x1120);
    EXPECT_EQ(executed[0].second, 48u);

    // Unwind from state 2 down to -1 must invoke state 2 (0x1120) then state 0 (0x1110).
    executed.clear();
    EXPECT_EQ(fh4_unwind_locate_bounds(kUnwindMapBytes, sizeof(kUnwindMapBytes), 2, -1, &entries, &num_entries,
                                       &cur_off, &target_off, &found),
              1);
    EXPECT_EQ(found, 1);
    EXPECT_EQ(target_off, -1);
    off = cur_off;
    for (fh4_u32 step = 0u; step < num_entries && off >= 0 && off > target_off; ++step)
    {
        Fh4Cursor p = entries;
        p.off = static_cast<fh4_u32>(off);
        Fh4UnwindEntry e{};
        EXPECT_EQ(fh4_read_unwind_entry(&p, &e), 1);
        if (e.type != FH4_UW_NO_UW)
            executed.emplace_back(e.action, e.object);
        off = (static_cast<fh4_u32>(off) < e.next_offset)
                  ? -1
                  : static_cast<fh4_i32>(static_cast<fh4_u32>(off) - e.next_offset);
    }
    EXPECT_EQ(executed.size(), 2u);
    EXPECT_EQ(executed[0].first, 0x1120);
    EXPECT_EQ(executed[1].first, 0x1110);
    EXPECT_EQ(executed[1].second, 56u);
}

void TestExtendedUnwindAndMalformedRejection()
{
    // Test DtorWithPtrToObj + RVA + two contIsRVA continuation addresses.
    std::vector<fh4_u8> uw;
    AppendVarUint(uw, 2u);
    AppendVarUint(uw, (1u << 2u) | FH4_UW_DTOR_WITH_PTR_TO_OBJ);
    AppendU32Le(uw, 0x1400u);
    AppendVarUint(uw, 0x40u);
    const fh4_u32 second_off = static_cast<fh4_u32>(uw.size()) - 1u; // header is 1 byte (count=2 -> 0x04)
    AppendVarUint(uw, (second_off << 2u) | FH4_UW_RVA);
    AppendU32Le(uw, 0x1500u);

    Fh4Cursor entries{};
    fh4_u32 num_entries = 0u;
    fh4_i32 cur_off = -1;
    fh4_i32 target_off = -1;
    int found = 0;
    EXPECT_EQ(fh4_unwind_locate_bounds(uw.data(), static_cast<fh4_u32>(uw.size()), 1, -1, &entries, &num_entries,
                                       &cur_off, &target_off, &found),
              1);
    EXPECT_EQ(found, 1);

    Fh4Cursor p = entries;
    p.off = static_cast<fh4_u32>(cur_off);
    Fh4UnwindEntry e1{};
    EXPECT_EQ(fh4_read_unwind_entry(&p, &e1), 1);
    EXPECT_EQ(e1.type, FH4_UW_RVA);
    EXPECT_EQ(e1.action, 0x1500);
    EXPECT_EQ(e1.next_offset, second_off);

    p = entries;
    p.off = static_cast<fh4_u32>(cur_off) - e1.next_offset;
    Fh4UnwindEntry e0{};
    EXPECT_EQ(fh4_read_unwind_entry(&p, &e0), 1);
    EXPECT_EQ(e0.type, FH4_UW_DTOR_WITH_PTR_TO_OBJ);
    EXPECT_EQ(e0.action, 0x1400);
    EXPECT_EQ(e0.object, 0x40u);

    // TWO continuation RVAs with contIsRVA=1 + adjectives + dispCatchObj.
    std::vector<fh4_u8> hm;
    AppendVarUint(hm, 1u);
    hm.push_back(static_cast<fh4_u8>(FH4_HT_ADJECTIVES | FH4_HT_DISP_CATCH_OBJ | FH4_HT_CONT_IS_RVA |
                                     (FH4_HT_CONT_TWO << FH4_HT_CONT_ADDR_SHIFT)));
    AppendVarUint(hm, 0x08u); // HT_IS_REFERENCE
    AppendVarUint(hm, 0x60u); // dispCatchObj
    AppendU32Le(hm, 0x1800u); // dispOfHandler
    AppendU32Le(hm, 0x1820u); // cont 0 RVA
    AppendU32Le(hm, 0x1840u); // cont 1 RVA

    Fh4HandlerCursor hc{};
    fh4_u32 hcount = 0u;
    Fh4HandlerType h{};
    EXPECT_EQ(fh4_handler_init(&hc, hm.data(), static_cast<fh4_u32>(hm.size()), 0x1000u, &hcount), 1);
    EXPECT_EQ(hcount, 1u);
    EXPECT_EQ(fh4_handler_next(&hc, &h), 1);
    EXPECT_EQ(h.adjectives, 0x08u);
    EXPECT_EQ(h.disp_type, 0); // catch(...)
    EXPECT_EQ(h.disp_catch_obj, 0x60u);
    EXPECT_EQ(h.cont_count, 2u);
    EXPECT_EQ(h.cont_rvas[0], 0x1820u);
    EXPECT_EQ(h.cont_rvas[1], 0x1840u);

    // Reserved contAddr=3 (0b11) must fail closed.
    std::vector<fh4_u8> bad_hm = hm;
    bad_hm[1] = static_cast<fh4_u8>(FH4_HT_CONT_RESERVED << FH4_HT_CONT_ADDR_SHIFT);
    EXPECT_EQ(fh4_handler_init(&hc, bad_hm.data(), static_cast<fh4_u32>(bad_hm.size()), 0x1000u, &hcount), 1);
    EXPECT_EQ(fh4_handler_next(&hc, &h), 0);

    // Invalid tryLow > tryHigh must be rejected.
    std::vector<fh4_u8> bad_tb;
    AppendVarUint(bad_tb, 1u);
    AppendVarUint(bad_tb, 3u);
    AppendVarUint(bad_tb, 1u);
    AppendVarUint(bad_tb, 4u);
    AppendU32Le(bad_tb, 0x2000u);
    Fh4TryBlockCursor tbc{};
    fh4_u32 tb_cnt = 0u;
    Fh4TryBlockEntry tbe{};
    EXPECT_EQ(fh4_try_block_init(&tbc, bad_tb.data(), static_cast<fh4_u32>(bad_tb.size()), &tb_cnt), 1);
    EXPECT_EQ(fh4_try_block_next(&tbc, &tbe), 0);

    // IP map overflow and negative-state rejection.
    std::vector<fh4_u8> bad_ip;
    AppendVarUint(bad_ip, 2u);
    AppendVarUint(bad_ip, 0xFFFFFF00u);
    AppendVarUint(bad_ip, 1u);
    AppendVarUint(bad_ip, 0x200u); // prev_ip wraps u32!
    AppendVarUint(bad_ip, 1u);
    fh4_i32 st = 0;
    EXPECT_EQ(fh4_state_from_ip(bad_ip.data(), static_cast<fh4_u32>(bad_ip.size()), 0x10u, 0xFFFFFF50u, &st), 0);
    EXPECT_EQ(st, -1);
}

} // namespace

int main()
{
    TestVarUintEncodingBounds();
    TestFuncInfoAndSeparatedIpMap();
    TestRealMsvcD2Fh4Vectors();
    TestExtendedUnwindAndMalformedRejection();
    return finish_main("vcruntime_fh4");
}
