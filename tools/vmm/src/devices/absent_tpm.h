// The TPM register window (0xFED40000, five 4 KiB localities) of a PC
// without a TPM. The kernel probes it when ACPI has no TPM2 table: it reads
// DID/VID and takes all ones as "nobody there". Without this device that
// read is an unhandled MMIO exit and ends the run.
#pragma once

#include <cstdint>

#include "mmio_emulator.h"

namespace duetos::vmm
{

class AbsentTpm final : public MmioDevice
{
  public:
    static constexpr uint64_t kBase = 0xFED40000ull;
    static constexpr uint64_t kSize = 0x5000;

    static bool Handles(uint64_t gpa) { return gpa >= kBase && gpa < kBase + kSize; }

    uint32_t Read32(uint64_t) override { return 0xFFFFFFFFu; }
    void Write32(uint64_t, uint32_t) override {}
};

} // namespace duetos::vmm
