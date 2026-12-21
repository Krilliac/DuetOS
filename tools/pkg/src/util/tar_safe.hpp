#pragma once

#include "error.hpp"

#include <filesystem>

namespace duet::util
{

/// Safely extract a .tar.gz archive into `dest` using `gzip -dc -- <abs_path>`
/// and an in-process POSIX ustar/GNU-L/PAX-x reader.
///
/// Rejects:
///   - absolute paths, `..`, backslashes, and control characters
///   - symlinks, hardlinks, char/block devices, FIFOs, GNU-K, PAX-g, and unknown entry types
///   - unsupported critical PAX extended-header keys (only safe descriptive keys + `path` allowed)
///   - invalid header checksums, malformed/trailing-garbage octal fields, premature EOF,
///     dangling extended headers, non-zero trailing bytes, and excessive entry count / size
/// Uses step-by-step `openat(..., O_DIRECTORY | O_NOFOLLOW)` + `O_EXCL | O_NOFOLLOW` to close
/// intermediate-directory symlink TOCTOU. Strips setuid/setgid/sticky bits and masks file modes
/// to 0755 or 0644.
///
/// Error contract: on failure, files extracted prior to the error may remain in `dest`.
/// Callers must extract into a dedicated staging directory and remove it on error.
[[nodiscard]] Expected<void> ExtractTarGzSafe(const std::filesystem::path& archive, const std::filesystem::path& dest);

} // namespace duet::util
