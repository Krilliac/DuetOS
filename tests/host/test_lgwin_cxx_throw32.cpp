/*
 * tests/host/test_lgwin_cxx_throw32.cpp
 *
 * LG-win32-userland-libs (triage-E B34): the PE32 _CxxThrowException used to
 * exit the process on the spot. It now raises the MSVC C++ exception record
 * (0xE06D7363, params {0x19930520, object, ThrowInfo}, NONCONTINUABLE) through
 * the fs:[0] SEH chain, and only an exception nothing handles terminates the
 * process with that code. Exercised through the shared header on the
 * duet_seh32 host environment; the shipping vcruntime140_32.c is checked to
 * route _CxxThrowException through it.
 */

#include "host_test_helper.h"

#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "../../userland/libs/common/duet_cxx_throw32.h"

namespace
{

using namespace duetos_host_test;

struct Seen
{
    int calls = 0;
    duet32_u32 code = 0;
    duet32_u32 flags = 0;
    duet32_u32 nparams = 0;
    duet32_u32 params[3] = {};
    int order = 0;
};

Seen g_outer;
Seen g_inner;
int g_order = 0;
int g_terminate_calls = 0;
duet32_u32 g_terminate_code = 0;

int record(Seen& s, DUET32_EXCEPTION_RECORD* rec)
{
    ++s.calls;
    s.order = ++g_order;
    s.code = rec->ExceptionCode;
    s.flags = rec->ExceptionFlags;
    s.nparams = rec->NumberParameters;
    for (int i = 0; i < 3; ++i)
        s.params[i] = rec->ExceptionInformation[i];
    return DUET32_DISPOSITION_CONTINUE_SEARCH;
}

int outer_handler(DUET32_EXCEPTION_RECORD* rec, void*, DUET32_CONTEXT*, void*)
{
    return record(g_outer, rec);
}

int inner_handler(DUET32_EXCEPTION_RECORD* rec, void*, DUET32_CONTEXT*, void*)
{
    return record(g_inner, rec);
}

void on_terminate(duet32_u32 code)
{
    ++g_terminate_calls;
    g_terminate_code = code;
}

void reset()
{
    duet_seh32_host_reset();
    duet_seh32_host_env()->on_terminate = &on_terminate;
    g_outer = Seen{};
    g_inner = Seen{};
    g_order = 0;
    g_terminate_calls = 0;
    g_terminate_code = 0;
}

void test_throw_reaches_the_seh_chain_inner_first_then_terminates()
{
    reset();
    DUET32_SEH_REGISTRATION outer{};
    outer.Next = duet_seh32_get_chain_head();
    outer.Handler = reinterpret_cast<DUET32_SEH_HANDLER>(&outer_handler);
    DUET32_SEH_REGISTRATION inner{};
    inner.Next = &outer;
    inner.Handler = reinterpret_cast<DUET32_SEH_HANDLER>(&inner_handler);
    duet_seh32_set_chain_head(&inner);

    int object = 0;
    int throw_info = 0;
    duet_cxx_throw32(&object, &throw_info);

    EXPECT_EQ(g_inner.calls, 1);
    EXPECT_EQ(g_outer.calls, 1);
    EXPECT_EQ(g_inner.order, 1);
    EXPECT_EQ(g_outer.order, 2);
    EXPECT_EQ(g_inner.code, 0xE06D7363u);
    EXPECT_EQ(g_inner.flags & DUET32_EXCEPTION_NONCONTINUABLE, DUET32_EXCEPTION_NONCONTINUABLE);
    EXPECT_EQ(g_inner.nparams, 3u);
    EXPECT_EQ(g_inner.params[0], 0x19930520u);
    EXPECT_EQ(g_inner.params[1], static_cast<duet32_u32>(reinterpret_cast<std::uintptr_t>(&object)));
    EXPECT_EQ(g_inner.params[2], static_cast<duet32_u32>(reinterpret_cast<std::uintptr_t>(&throw_info)));
    /* Nothing took it: terminate with the exception code, exactly once. */
    EXPECT_EQ(g_terminate_calls, 1);
    EXPECT_EQ(g_terminate_code, 0xE06D7363u);
}

void test_throw_with_an_empty_chain_still_terminates_with_the_code()
{
    reset();
    duet_cxx_throw32(nullptr, nullptr);
    EXPECT_EQ(g_terminate_calls, 1);
    EXPECT_EQ(g_terminate_code, 0xE06D7363u);
}

void test_shipping_source_routes_through_the_helper()
{
    std::ifstream in(LGWIN_VCRT32_SRC, std::ios::binary);
    EXPECT_TRUE(in.good());
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string src = ss.str();
    const std::size_t at = src.find("void __stdcall _CxxThrowException(");
    EXPECT_TRUE(at != std::string::npos);
    if (at == std::string::npos)
        return;
    const std::size_t end = src.find("\n}\n", at);
    EXPECT_TRUE(end != std::string::npos);
    const std::string body = src.substr(at, end - at);
    EXPECT_TRUE(body.find("duet_cxx_throw32(") != std::string::npos);
    EXPECT_TRUE(body.find("SYS_EXIT") == std::string::npos);
}

} // namespace

int main()
{
    test_throw_reaches_the_seh_chain_inner_first_then_terminates();
    test_throw_with_an_empty_chain_still_terminates_with_the_code();
    test_shipping_source_routes_through_the_helper();
    return finish_main("lgwin_cxx_throw32");
}
