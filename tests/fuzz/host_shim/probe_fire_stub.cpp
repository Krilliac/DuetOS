// probe_fire_stub.cpp
//
// rsa.cpp, aes_gcm.cpp and hkdf.cpp fire ProbeId::kBootSelftestFail when a
// boot KAT fails. Harnesses that link those TUs but never run the self-test
// (fuzz_x509, fuzz_fw_pkg, fuzz_quic) link this no-op to satisfy the symbol.
// Do not add it to a harness that already defines ProbeFire (duplicate symbol).

#include "debug/probes.h"

namespace duetos::debug
{
void ProbeFire(ProbeId, duetos::u64, duetos::u64) {}
} // namespace duetos::debug
