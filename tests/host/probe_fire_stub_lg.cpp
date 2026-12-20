// probe_fire_stub_lg.cpp
//
// rsa.cpp (and aes_gcm.cpp / hkdf.cpp) fire ProbeId::kBootSelftestFail when a
// boot KAT fails. Host tests that link rsa.cpp without crypto_host_shims.h
// need a definition of the probe entry point; the failure itself is observed
// through the serial FAIL line in tests that care.

#include "debug/probes.h"

namespace duetos::debug
{
void ProbeFire(ProbeId, duetos::u64, duetos::u64) {}
} // namespace duetos::debug
