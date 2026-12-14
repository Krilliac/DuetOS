#include "fs/system_reserved.h"

#include "fs/fat32.h"
#include "fs/fat32_internal.h"

/*
 * System-reserved path predicate (volume-qualified half) and the
 * kernel-internal SystemFileWriteScope. The pure shape test lives inline in
 * the header so the FAT32 mutators and the canary detector share it without
 * a link dependency; the enforcement itself is in fat32_write.cpp
 * (internal_write::Fat32ReservedPathRefused / Fat32ReservedSlotRefused).
 *
 * Context: kernel, task context.
 */

namespace duetos::fs
{

bool IsSystemReservedPath(u32 volume_index, const char* path)
{
    const fat32::Volume* v = fat32::Fat32Volume(volume_index);
    if (v == nullptr || fat32::Fat32VolumeIsReadOnly(v))
        return false;
    if (!fat32::Fat32VolumeIsDuetOsOwned(v) && !fat32::internal::Fat32IsSelectedHandle(v->block_handle))
        return false;
    return PathIsSystemReservedShape(path);
}

SystemFileWriteScope::SystemFileWriteScope(const fat32::Volume* volume) : m_volume(volume)
{
    if (m_volume == nullptr)
        return;
    // Lock first, then mark: a mutator in another task reads the mark only
    // under this same lock, so it can never observe it.
    m_slot = fat32::internal::Fat32ScopeLockVolume(m_volume, &m_ownsLock);
    fat32::internal::Fat32SystemWriteEnter(m_slot);
}

SystemFileWriteScope::~SystemFileWriteScope()
{
    if (m_volume == nullptr)
        return;
    // Unmark before unlocking (mirror of the constructor).
    fat32::internal::Fat32SystemWriteLeave(m_slot);
    if (m_ownsLock)
        fat32::internal::Fat32ScopeUnlockVolume(m_slot);
}

} // namespace duetos::fs
