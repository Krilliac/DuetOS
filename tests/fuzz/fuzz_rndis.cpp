// DuetOS — USB RNDIS class-driver parser fuzz harness.
//
// RndisProbe (kernel/drivers/usb/rndis.cpp) brings a Microsoft-RNDIS
// USB-Ethernet device online through two attacker-controlled parse
// surfaces, both fuzzed here:
//   1. GET_DESCRIPTOR(Config) -> RndisParseConfig — the
//      configuration / interface / endpoint walker that locates the
//      comm interface + bulk pair.
//   2. The RNDIS control channel: SEND/GET_ENCAPSULATED_RESPONSE ->
//      RndisInitialize (INITIALIZE_CMPLT), RndisSetU32Oid (SET_CMPLT)
//      and RndisQueryMac (QUERY_CMPLT). RndisQueryMac is the classic
//      length/offset spot — it reads the MAC at
//      `8 + InformationBufferOffset` after an InformationBufferLength
//      / Offset containment check.
//
// host_shim/usbnet_stubs.cpp serves the libFuzzer input as the stream
// of control-IN replies the bring-up sequence consumes in order, so
// the real walkers + reply parsers run on fuzzed bytes (the fuzz_aml
// model). ASan/UBSan guard the offset arithmetic.
//
// The bulk-IN deframer is a second parser of device bytes. It runs in the
// rndis-rx task, which the stubbed SchedCreate never starts, so the harness
// calls the walker of rndis_rx.h itself, on an exact-size copy of the input
// (the kernel receives into a frame, which would hide a short over-read).

#include "fuzz_input.h"

#include "drivers/usb/rndis.h"
#include "drivers/usb/rndis_rx.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>

extern "C" void UsbnetFuzzFeed(const uint8_t* data, uint32_t size);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > 4096)
        return 0;

    UsbnetFuzzFeed(data, static_cast<uint32_t>(size));
    (void)duetos::drivers::usb::RndisProbe();

    const auto got = static_cast<duetos::u32>(size);
    const std::unique_ptr<duetos::u8[]> xfer(new duetos::u8[size]);
    if (size != 0)
        std::memcpy(xfer.get(), data, size);
    duetos::u32 delivered = 0;
    const auto walk = duetos::drivers::usb::RndisWalkRxRecords(xfer.get(), got,
                                                               [&](const duetos::u8* frame, duetos::u32 len)
                                                               {
                                                                   FUZZ_ASSERT(len >= 14 && len <= got);
                                                                   fuzzin::Touch(frame, len);
                                                                   ++delivered;
                                                               });
    FUZZ_ASSERT(walk.delivered == delivered);
    return 0;
}
