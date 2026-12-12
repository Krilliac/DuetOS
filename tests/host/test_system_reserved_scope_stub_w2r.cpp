// Link stub for host tests that compile kernel/fs/updater.cpp or
// kernel/fs/installer.cpp against a stubbed FAT32 layer (no fat32.cpp, so no
// reserved-path gate): fs::SystemFileWriteScope has nothing to mark there.
// Added to those targets by the deferred `w2r_link_fat32_reserved` hook in
// tests/host/CMakeLists.txt. The real scope is kernel/fs/system_reserved.cpp,
// exercised by test_system_reserved_w2r.

#include "fs/system_reserved.h"

namespace duetos::fs
{

SystemFileWriteScope::SystemFileWriteScope(const fat32::Volume* volume) : m_volume(volume) {}

SystemFileWriteScope::~SystemFileWriteScope()
{
    (void)m_volume;
    (void)m_slot;
    (void)m_ownsLock;
}

} // namespace duetos::fs
