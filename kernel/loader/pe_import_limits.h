#pragma once

#include "util/types.h"

/*
 * How much import data one PE image may have. Shared by the binder
 * (pe_loader.cpp) and the image guard's walk (security/guard_pe_imports.h):
 * if the two differed, a program would be judged by other imports than the
 * ones it gets.
 *
 * Pure constants, freestanding, any context.
 */

namespace duetos::loader
{

inline constexpr u32 kPeMaxImportDescriptors = 128;

/// From one DLL. Large Qt programs import more than 2048 from Qt6Widgets.dll.
inline constexpr u32 kPeMaxImportsPerDll = 16384;

/// From all DLLs. Descriptors can share one name table, so the two limits
/// above alone would let a small file ask for two million lookups. The binder
/// counts the import table and the delay-import table apart; the guard's walk
/// counts both together, so a program between the two gets a prompt.
inline constexpr u32 kPeMaxImportsTotal = 64 * 1024;

} // namespace duetos::loader
