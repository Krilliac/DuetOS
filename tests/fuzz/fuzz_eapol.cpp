#include "net/wireless/eapol.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > (1u << 16))
        return 0;

    static constexpr duetos::u8 kTestKck[16] = {
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
    };

    const auto* raw = reinterpret_cast<const duetos::u8*>(data);
    const duetos::u32 raw_len = static_cast<duetos::u32>(size);

    duetos::net::wireless::EapolKeyFrame parsed{};
    const auto parse_res = duetos::net::wireless::EapolKeyParse(raw, raw_len, &parsed);
    (void)duetos::net::wireless::EapolMicVerify(raw, raw_len, kTestKck, sizeof(kTestKck),
                                                duetos::net::wireless::kKdvHmacSha1);

    if (parse_res.has_value() && parsed.key_data_len <= duetos::net::wireless::kEapolKeyDataMaxBytes)
    {
        duetos::u8 rebuilt[duetos::net::wireless::kEapolHdrBytes + duetos::net::wireless::kEapolKeyFixedBytes +
                           duetos::net::wireless::kEapolKeyDataMaxBytes] = {};
        duetos::u32 rebuilt_len = 0;
        const auto build_res = duetos::net::wireless::EapolKeyBuild(parsed, rebuilt, sizeof(rebuilt), &rebuilt_len);
        if (!build_res.has_value())
            std::abort();
        const auto patch_res = duetos::net::wireless::EapolMicPatch(rebuilt, rebuilt_len, kTestKck, sizeof(kTestKck),
                                                                    duetos::net::wireless::kKdvHmacSha1);
        if (!patch_res.has_value())
            std::abort();
        const auto verify_res = duetos::net::wireless::EapolMicVerify(rebuilt, rebuilt_len, kTestKck, sizeof(kTestKck),
                                                                      duetos::net::wireless::kKdvHmacSha1);
        if (!verify_res.has_value())
            std::abort();
    }
    return 0;
}
