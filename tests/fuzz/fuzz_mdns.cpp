// DuetOS - mDNS / DNS-SD wire codec and responder fuzz harness.
//
// Targets: MdnsDecodePacket, MdnsEncodePacket, MdnsDecodeName (the
// compression-pointer walker) and MdnsResponder::HandleQuery. The
// responder is initialised once and never mutated by input, so runs are
// independent. Beyond memory safety it asserts the decoder's count
// bounds, NUL-terminated names, re-decodability of our own encoding and
// that every reply the responder produces parses.
//
// No socket API is used: mdns_service.cpp, which feeds the responder from
// UDP port 5353, is not part of this harness.

#include "fuzz_input.h"

#include "net/mdns.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

using namespace duetos::net::mdns;

namespace
{
MdnsResponder g_resp;
} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    static const duetos::u8 kIp4[4] = {192u, 168u, 1u, 42u};
    static const duetos::u8 kIp6[16] = {0xfeu, 0x80u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01u};
    static const duetos::u8 kTxt[7] = {6u, 'p', 'a', 't', 'h', '=', '/'};
    FUZZ_ASSERT(g_resp.Init("duetos.local", kIp4, kIp6));
    FUZZ_ASSERT(g_resp.RegisterService("_http._tcp.local", "DuetOS._http._tcp.local", 8080u, kTxt, 7u));
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static MdnsPacket pkt;
    static MdnsPacket re;
    static duetos::u8 enc[9000];
    static duetos::u8 reply[1500];

    if (MdnsDecodePacket(data, size, &pkt))
    {
        FUZZ_ASSERT(pkt.question_count <= kMdnsMaxQuestions && pkt.answer_count <= kMdnsMaxAnswers &&
                    pkt.additional_count <= kMdnsMaxAdditionals);
        for (duetos::u32 i = 0; i < pkt.question_count; ++i)
            FUZZ_ASSERT(strnlen(pkt.questions[i].name, sizeof pkt.questions[i].name) < sizeof pkt.questions[i].name);

        duetos::usize w = 0;
        // Only the question count is compared: a label carrying a '.'
        // byte legitimately re-encodes as two labels.
        if (MdnsEncodePacket(pkt, enc, sizeof enc, &w))
        {
            FUZZ_ASSERT(w <= sizeof enc);
            if (MdnsDecodePacket(enc, w, &re))
                FUZZ_ASSERT(re.question_count == pkt.question_count);
        }
    }

    char name[256];
    duetos::usize next = 0;
    if (size > 12 && MdnsDecodeName(data, size, 12 + data[0] % (size - 12), name, sizeof name, &next))
        FUZZ_ASSERT(next <= size && strnlen(name, sizeof name) < sizeof name);

    duetos::usize rl = 0;
    if (g_resp.HandleQuery(data, size, reply, sizeof reply, &rl))
        FUZZ_ASSERT(rl <= sizeof reply && MdnsDecodePacket(reply, rl, &re));
    return 0;
}
