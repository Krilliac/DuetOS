#include "util/tar_safe.hpp"

#include "util/validation.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace duet::util
{
namespace
{

constexpr std::size_t kBlockSize = 512;
constexpr std::size_t kMaxEntries = 10000;
constexpr std::uint64_t kMaxMetaBytes = 64u * 1024u;
constexpr std::uint64_t kMaxFileBytes = 256u * 1024u * 1024u;
constexpr std::uint64_t kMaxTotalBytes = 1024u * 1024u * 1024u;

struct UniqueFd
{
    int fd = -1;
    explicit UniqueFd(int f = -1) noexcept : fd(f) {}
    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;
    UniqueFd(UniqueFd&& other) noexcept : fd(other.fd) { other.fd = -1; }
    UniqueFd& operator=(UniqueFd&& other) noexcept
    {
        if (this != &other)
        {
            Reset();
            fd = other.fd;
            other.fd = -1;
        }
        return *this;
    }
    ~UniqueFd() { Reset(); }
    void Reset() noexcept
    {
        if (fd >= 0)
        {
            ::close(fd);
            fd = -1;
        }
    }
};

struct PipeChild
{
    int read_fd = -1;
    pid_t pid = -1;

    ~PipeChild() { (void)CloseAndWait(); }

    int CloseAndWait() noexcept
    {
        if (read_fd >= 0)
        {
            ::close(read_fd);
            read_fd = -1;
        }
        int status = -1;
        if (pid > 0)
        {
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR)
            {
            }
            pid = -1;
        }
        return status;
    }
};

[[nodiscard]] bool IsZeroBytes(const std::uint8_t* data, std::size_t len) noexcept
{
    for (std::size_t i = 0; i < len; ++i)
    {
        if (data[i] != 0)
            return false;
    }
    return true;
}

[[nodiscard]] bool IsZeroBlock(const std::array<std::uint8_t, kBlockSize>& buf) noexcept
{
    return IsZeroBytes(buf.data(), buf.size());
}

[[nodiscard]] bool ReadExact(int fd, std::uint8_t* dst, std::size_t len, std::size_t& got_total) noexcept
{
    got_total = 0;
    while (got_total < len)
    {
        const ssize_t n = ::read(fd, dst + got_total, len - got_total);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (n == 0)
            return false;
        got_total += static_cast<std::size_t>(n);
    }
    return true;
}

[[nodiscard]] std::string_view TrimTarField(const std::uint8_t* field, std::size_t len) noexcept
{
    std::size_t n = 0;
    while (n < len && field[n] != 0)
        ++n;
    return std::string_view{reinterpret_cast<const char*>(field), n};
}

[[nodiscard]] bool ParseTarUint64(const std::uint8_t* field, std::size_t len, std::uint64_t& out) noexcept
{
    out = 0;
    if (len == 0)
        return false;
    if ((field[0] & 0x80u) != 0)
    {
        // GNU base-256 unsigned encoding (positive only).
        if ((field[0] & 0x40u) != 0)
            return false;
        std::uint64_t val = static_cast<std::uint64_t>(field[0] & 0x3fu);
        for (std::size_t i = 1; i < len; ++i)
        {
            if (val > (UINT64_MAX >> 8))
                return false;
            val = (val << 8) | static_cast<std::uint64_t>(field[i]);
        }
        out = val;
        return true;
    }

    std::size_t i = 0;
    while (i < len && field[i] == ' ')
        ++i;
    bool saw_digit = false;
    std::uint64_t val = 0;
    for (; i < len; ++i)
    {
        const std::uint8_t c = field[i];
        if (c == ' ' || c == '\0')
            break;
        if (c < '0' || c > '7')
            return false;
        if (val > (UINT64_MAX >> 3))
            return false;
        val = (val << 3) | static_cast<std::uint64_t>(c - '0');
        saw_digit = true;
    }
    if (!saw_digit)
        return false;
    // Reject any trailing non-delimiter bytes after the octal value.
    for (; i < len; ++i)
    {
        if (field[i] != ' ' && field[i] != '\0')
            return false;
    }
    out = val;
    return true;
}

[[nodiscard]] bool VerifyChecksum(const std::array<std::uint8_t, kBlockSize>& hdr) noexcept
{
    std::uint64_t expected = 0;
    if (!ParseTarUint64(hdr.data() + 148, 8, expected))
        return false;
    std::uint64_t unsigned_sum = 0;
    for (std::size_t i = 0; i < kBlockSize; ++i)
    {
        unsigned_sum += (i >= 148 && i < 156) ? static_cast<std::uint64_t>(' ') : static_cast<std::uint64_t>(hdr[i]);
    }
    return unsigned_sum == expected;
}

[[nodiscard]] bool IsAllowedPaxKey(std::string_view key) noexcept
{
    return key == "path" || key == "mtime" || key == "atime" || key == "ctime" || key == "uid" || key == "gid" ||
           key == "uname" || key == "gname" || key == "charset" || key == "comment";
}

[[nodiscard]] Expected<void> ParsePaxPath(const std::string& data, std::string& path_out, bool& has_path_out)
{
    // Intentionally preserve existing path_out/has_path_out across consecutive `x`
    // headers; only update when this header explicitly carries `path=`.
    std::size_t pos = 0;
    while (pos < data.size())
    {
        const std::size_t sp = data.find(' ', pos);
        if (sp == std::string::npos || sp == pos)
            return std::unexpected(MakeError(ErrorCode::InstallFailed, "malformed PAX extended header"));
        std::size_t rec_len = 0;
        for (std::size_t i = pos; i < sp; ++i)
        {
            const char c = data[i];
            if (c < '0' || c > '9')
                return std::unexpected(MakeError(ErrorCode::InstallFailed, "invalid PAX length field"));
            const std::size_t digit = static_cast<std::size_t>(c - '0');
            if (digit > data.size() || rec_len > (data.size() - digit) / 10u)
                return std::unexpected(MakeError(ErrorCode::InstallFailed, "PAX record length overflow"));
            rec_len = rec_len * 10u + digit;
        }
        if (rec_len <= (sp - pos) + 1u || rec_len > data.size() - pos)
            return std::unexpected(MakeError(ErrorCode::InstallFailed, "truncated PAX extended header"));
        const std::string_view record{data.data() + sp + 1, rec_len - (sp - pos) - 1u};
        if (record.empty() || record.back() != '\n')
            return std::unexpected(MakeError(ErrorCode::InstallFailed, "PAX record missing newline"));
        const std::string_view kv = record.substr(0, record.size() - 1u);
        const std::size_t eq = kv.find('=');
        if (eq == std::string_view::npos)
            return std::unexpected(MakeError(ErrorCode::InstallFailed, "PAX record missing '='"));
        const std::string_view key = kv.substr(0, eq);
        const std::string_view val = kv.substr(eq + 1);
        if (!IsAllowedPaxKey(key))
        {
            return std::unexpected(
                MakeError(ErrorCode::InstallFailed, "unsupported PAX extended header key: " + std::string{key}));
        }
        if (key == "path")
        {
            if (val.empty())
                return std::unexpected(MakeError(ErrorCode::InstallFailed, "PAX path record is empty"));
            path_out.assign(val);
            has_path_out = true;
        }
        pos += rec_len;
    }
    return {};
}

[[nodiscard]] Expected<UniqueFd> OpenOrCreateDirNoSymlink(int root_fd, const std::string& rel_dir)
{
    int dup_fd = ::dup(root_fd);
    if (dup_fd < 0)
        return std::unexpected(MakeError(ErrorCode::FilesystemError, "dup failed for tar root fd"));
    UniqueFd cur{dup_fd};
    if (rel_dir.empty())
        return cur;

    std::size_t pos = 0;
    while (pos < rel_dir.size())
    {
        const std::size_t slash = rel_dir.find('/', pos);
        const std::size_t end = (slash == std::string::npos) ? rel_dir.size() : slash;
        const std::string part = rel_dir.substr(pos, end - pos);
        if (!part.empty())
        {
            if (!IsSafeSingleComponent(part))
                return std::unexpected(MakeError(ErrorCode::InstallFailed, "unsafe tar dir component: " + part));
            int next_fd = ::openat(cur.fd, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            if (next_fd < 0 && errno == ENOENT)
            {
                if (::mkdirat(cur.fd, part.c_str(), 0755) != 0 && errno != EEXIST)
                {
                    return std::unexpected(
                        MakeError(ErrorCode::FilesystemError, "mkdirat failed for tar directory: " + rel_dir));
                }
                next_fd = ::openat(cur.fd, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            }
            if (next_fd < 0)
            {
                return std::unexpected(
                    MakeError(ErrorCode::InstallFailed, "tar member collides with symlink or non-dir: " + rel_dir));
            }
            cur.Reset();
            cur = UniqueFd{next_fd};
        }
        if (slash == std::string::npos)
            break;
        pos = slash + 1;
    }
    return cur;
}

[[nodiscard]] Expected<void> SkipPadding(int fd, std::uint64_t size)
{
    const std::size_t rem = static_cast<std::size_t>(size % kBlockSize);
    if (rem == 0)
        return {};
    std::array<std::uint8_t, kBlockSize> pad{};
    std::size_t got = 0;
    if (!ReadExact(fd, pad.data(), kBlockSize - rem, got))
        return std::unexpected(MakeError(ErrorCode::InstallFailed, "truncated tar entry padding"));
    return {};
}

[[nodiscard]] Expected<std::string> ReadMetaData(int fd, std::uint64_t size)
{
    if (size > kMaxMetaBytes)
        return std::unexpected(MakeError(ErrorCode::InstallFailed, "tar metadata block exceeds size limit"));
    std::string data(static_cast<std::size_t>(size), '\0');
    if (size > 0)
    {
        std::size_t got = 0;
        if (!ReadExact(fd, reinterpret_cast<std::uint8_t*>(data.data()), data.size(), got))
            return std::unexpected(MakeError(ErrorCode::InstallFailed, "truncated tar metadata block"));
    }
    if (auto p = SkipPadding(fd, size); !p)
        return std::unexpected(p.error());
    return data;
}

} // namespace

Expected<void> ExtractTarGzSafe(const std::filesystem::path& archive, const std::filesystem::path& dest)
{
    std::error_code ec;
    const auto abs_archive = std::filesystem::absolute(archive, ec);
    if (ec)
        return std::unexpected(MakeError(ErrorCode::FilesystemError, "cannot resolve archive path", ec.message()));
    struct stat arc_st
    {
    };
    if (::stat(abs_archive.c_str(), &arc_st) != 0 || !S_ISREG(arc_st.st_mode))
    {
        return std::unexpected(
            MakeError(ErrorCode::FilesystemError, "archive is not a regular file: " + abs_archive.string()));
    }

    std::filesystem::create_directories(dest, ec);
    if (ec)
        return std::unexpected(MakeError(ErrorCode::FilesystemError, "mkdir -p " + dest.string(), ec.message()));
    const auto abs_dest = std::filesystem::weakly_canonical(dest, ec);
    if (ec)
        return std::unexpected(MakeError(ErrorCode::FilesystemError, "cannot canonicalize dest", ec.message()));

    UniqueFd dest_fd{::open(abs_dest.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW)};
    if (dest_fd.fd < 0)
        return std::unexpected(MakeError(ErrorCode::FilesystemError, "cannot open extraction root: " + dest.string()));

    int pipe_fds[2] = {-1, -1};
    if (::pipe(pipe_fds) != 0)
        return std::unexpected(MakeError(ErrorCode::InstallFailed, "pipe failed for gzip"));

    const pid_t pid = ::fork();
    if (pid < 0)
    {
        ::close(pipe_fds[0]);
        ::close(pipe_fds[1]);
        return std::unexpected(MakeError(ErrorCode::InstallFailed, "fork failed for gzip"));
    }
    if (pid == 0)
    {
        ::dup2(pipe_fds[1], STDOUT_FILENO);
        ::close(pipe_fds[0]);
        ::close(pipe_fds[1]);
        const int devnull = ::open("/dev/null", O_WRONLY);
        if (devnull >= 0)
        {
            ::dup2(devnull, STDERR_FILENO);
            ::close(devnull);
        }
        const std::string arc_str = abs_archive.string();
        std::array<char*, 5> argv = {
            const_cast<char*>("gzip"),
            const_cast<char*>("-dc"),
            const_cast<char*>("--"),
            const_cast<char*>(arc_str.c_str()),
            nullptr,
        };
        ::execvp("gzip", argv.data());
        std::_Exit(127);
    }
    ::close(pipe_fds[1]);

    PipeChild child{pipe_fds[0], pid};
    std::array<std::uint8_t, kBlockSize> hdr{};
    std::array<std::uint8_t, 16384> io_buf{};
    std::string gnu_long_name;
    bool has_gnu_long_name = false;
    std::string pax_path;
    bool has_pax_path = false;
    std::size_t entries = 0;
    std::uint64_t total_bytes = 0;
    bool saw_eof = false;

    while (true)
    {
        std::size_t got = 0;
        if (!ReadExact(child.read_fd, hdr.data(), kBlockSize, got))
        {
            return std::unexpected(MakeError(ErrorCode::InstallFailed, "truncated tar.gz stream (missing EOF block)"));
        }
        if (IsZeroBlock(hdr))
        {
            if (has_gnu_long_name || has_pax_path)
            {
                return std::unexpected(MakeError(ErrorCode::InstallFailed, "dangling tar extended header at EOF"));
            }
            saw_eof = true;
            break;
        }
        if (!VerifyChecksum(hdr))
            return std::unexpected(MakeError(ErrorCode::InstallFailed, "tar header checksum mismatch"));

        const char typeflag = static_cast<char>(hdr[156]);
        std::uint64_t size = 0;
        std::uint64_t mode = 0;
        if (!ParseTarUint64(hdr.data() + 124, 12, size) || !ParseTarUint64(hdr.data() + 100, 8, mode))
            return std::unexpected(MakeError(ErrorCode::InstallFailed, "invalid tar numeric header field"));

        if (typeflag == 'L')
        {
            auto meta = ReadMetaData(child.read_fd, size);
            if (!meta)
                return std::unexpected(meta.error());
            while (!meta->empty() && meta->back() == '\0')
                meta->pop_back();
            gnu_long_name = std::move(*meta);
            has_gnu_long_name = true;
            continue;
        }
        if (typeflag == 'x')
        {
            auto meta = ReadMetaData(child.read_fd, size);
            if (!meta)
                return std::unexpected(meta.error());
            auto parsed = ParsePaxPath(*meta, pax_path, has_pax_path);
            if (!parsed)
                return std::unexpected(parsed.error());
            continue;
        }
        if (typeflag != '0' && typeflag != '\0' && typeflag != '5')
        {
            return std::unexpected(MakeError(ErrorCode::InstallFailed, "tar archive contains forbidden entry type '" +
                                                                           std::string{typeflag} + "'"));
        }

        if (++entries > kMaxEntries)
            return std::unexpected(MakeError(ErrorCode::InstallFailed, "tar archive exceeds entry count limit"));

        std::string raw_path;
        if (has_pax_path)
        {
            raw_path = std::move(pax_path);
            has_pax_path = false;
        }
        else if (has_gnu_long_name)
        {
            raw_path = std::move(gnu_long_name);
            has_gnu_long_name = false;
        }
        else
        {
            const std::string_view prefix = TrimTarField(hdr.data() + 345, 155);
            const std::string_view name = TrimTarField(hdr.data(), 100);
            if (!prefix.empty())
            {
                raw_path.assign(prefix);
                raw_path.push_back('/');
                raw_path.append(name);
            }
            else
            {
                raw_path.assign(name);
            }
        }
        has_gnu_long_name = false;
        has_pax_path = false;

        std::string rel_path;
        bool is_root_dot = false;
        if (!IsValidTarMemberPath(raw_path, rel_path, is_root_dot))
        {
            return std::unexpected(
                MakeError(ErrorCode::InstallFailed, "tar archive contains unsafe path: " + raw_path));
        }

        if (is_root_dot)
        {
            if (typeflag != '5' || size != 0)
                return std::unexpected(MakeError(ErrorCode::InstallFailed, "invalid root '.' tar member"));
            continue;
        }

        if (typeflag == '5')
        {
            if (size != 0)
                return std::unexpected(MakeError(ErrorCode::InstallFailed, "tar directory entry has non-zero size"));
            auto d = OpenOrCreateDirNoSymlink(dest_fd.fd, rel_path);
            if (!d)
                return std::unexpected(d.error());
            continue;
        }

        if (size > kMaxFileBytes || size > kMaxTotalBytes - total_bytes)
            return std::unexpected(MakeError(ErrorCode::InstallFailed, "tar archive exceeds extraction size limit"));
        total_bytes += size;

        const std::size_t slash = rel_path.find_last_of('/');
        const std::string parent_rel = (slash == std::string::npos) ? std::string{} : rel_path.substr(0, slash);
        const std::string leaf = (slash == std::string::npos) ? rel_path : rel_path.substr(slash + 1);
        if (!IsSafeSingleComponent(leaf))
            return std::unexpected(MakeError(ErrorCode::InstallFailed, "unsafe tar leaf filename: " + rel_path));

        auto parent_fd_or = OpenOrCreateDirNoSymlink(dest_fd.fd, parent_rel);
        if (!parent_fd_or)
            return std::unexpected(parent_fd_or.error());

        const mode_t safe_mode = ((mode & 0111u) != 0) ? 0755 : 0644;
        const int raw_out_fd =
            ::openat(parent_fd_or->fd, leaf.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, safe_mode);
        if (raw_out_fd < 0)
        {
            return std::unexpected(
                MakeError(ErrorCode::InstallFailed, "cannot safely create extracted file: " + rel_path));
        }
        UniqueFd out_fd{raw_out_fd};

        std::uint64_t remaining = size;
        while (remaining > 0)
        {
            const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, io_buf.size()));
            std::size_t n = 0;
            if (!ReadExact(child.read_fd, io_buf.data(), want, n))
                return std::unexpected(MakeError(ErrorCode::InstallFailed, "truncated tar file payload"));
            std::size_t written = 0;
            while (written < want)
            {
                const ssize_t w = ::write(out_fd.fd, io_buf.data() + written, want - written);
                if (w < 0)
                {
                    if (errno == EINTR)
                        continue;
                    return std::unexpected(
                        MakeError(ErrorCode::FilesystemError, "write failed extracting: " + rel_path));
                }
                written += static_cast<std::size_t>(w);
            }
            remaining -= want;
        }
        (void)::fchmod(out_fd.fd, safe_mode);
        const int close_fd = out_fd.fd;
        out_fd.fd = -1;
        if (::close(close_fd) != 0)
            return std::unexpected(MakeError(ErrorCode::FilesystemError, "close failed extracting: " + rel_path));
        if (auto p = SkipPadding(child.read_fd, size); !p)
            return std::unexpected(p.error());
    }

    // Drain trailing EOF blocks and reject any non-zero bytes after EOF marker.
    std::array<std::uint8_t, 4096> drain{};
    while (true)
    {
        const ssize_t n = ::read(child.read_fd, drain.data(), drain.size());
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return std::unexpected(MakeError(ErrorCode::InstallFailed, "read error draining tar.gz tail"));
        if (n == 0)
            break;
        if (!IsZeroBytes(drain.data(), static_cast<std::size_t>(n)))
            return std::unexpected(MakeError(ErrorCode::InstallFailed, "non-zero trailing bytes after tar EOF marker"));
    }

    const int status = child.CloseAndWait();
    if (!saw_eof || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
    {
        return std::unexpected(MakeError(ErrorCode::InstallFailed, "gzip decompression failed for " + archive.string(),
                                         "exit=" + std::to_string(WIFEXITED(status) ? WEXITSTATUS(status) : -1)));
    }
    return {};
}

} // namespace duet::util
