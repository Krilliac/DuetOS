// Link stub for host tests that compile kernel/drivers/storage/block.cpp
// without kernel/mm/page.cpp (they define their own PhysToVirt). Host
// pointers are never in the kernel direct map, so translation always fails.
#include "mm/page.h"

namespace duetos::mm
{
bool TryVirtToPhys(uptr, PhysAddr*)
{
    return false;
}
} // namespace duetos::mm
