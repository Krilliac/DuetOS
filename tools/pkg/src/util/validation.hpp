#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace duet::util
{

[[nodiscard]] inline bool HasControlChar(std::string_view s) noexcept
{
    for (char ch : s)
    {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 0x20u || c == 0x7fu)
            return true;
    }
    return false;
}

[[nodiscard]] inline bool IsValidPackageName(std::string_view name) noexcept
{
    if (name.empty() || name.size() > 128)
        return false;
    for (char c : name)
    {
        const bool ok =
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

[[nodiscard]] inline bool IsValidPackageVersion(std::string_view version) noexcept
{
    if (version.empty() || version.size() > 128)
        return false;
    if (version.front() == '.' || version.front() == '-')
        return false;
    if (version.find("..") != std::string_view::npos)
        return false;
    for (char c : version)
    {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
                        c == '_' || c == '+' || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

[[nodiscard]] inline bool IsValidToolName(std::string_view tool) noexcept
{
    if (tool.empty() || tool.size() > 128)
        return false;
    if (tool == "." || tool == ".." || tool.front() == '-')
        return false;
    for (char c : tool)
    {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
                        c == '_' || c == '+' || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

[[nodiscard]] inline bool IsValidArchName(std::string_view arch) noexcept
{
    if (arch.empty())
        return true;
    return IsValidPackageName(arch);
}

[[nodiscard]] inline bool IsValidRelativePathStrict(std::string_view rel, bool allow_empty) noexcept
{
    if (rel.empty())
        return allow_empty;
    if (HasControlChar(rel))
        return false;
    if (rel.front() == '/' || rel.front() == '\\' || rel.find('\\') != std::string_view::npos)
        return false;
    std::size_t pos = 0;
    bool saw_component = false;
    while (pos <= rel.size())
    {
        const std::size_t slash = rel.find('/', pos);
        const std::size_t end = (slash == std::string_view::npos) ? rel.size() : slash;
        const std::string_view part = rel.substr(pos, end - pos);
        if (part.empty() || part == "." || part == "..")
            return false;
        saw_component = true;
        if (slash == std::string_view::npos)
            break;
        pos = slash + 1;
    }
    return saw_component;
}

[[nodiscard]] inline bool IsValidRelativeInstallPath(std::string_view rel) noexcept
{
    return IsValidRelativePathStrict(rel, false);
}

[[nodiscard]] inline bool IsValidRelativeUrlPath(std::string_view rel) noexcept
{
    if (rel.empty())
        return true;
    if (rel.find("://") != std::string_view::npos)
        return false;
    return IsValidRelativePathStrict(rel, true);
}

[[nodiscard]] inline bool IsValidTarMemberPath(std::string_view raw, std::string& normalized_out, bool& is_root_dot_out)
{
    normalized_out.clear();
    is_root_dot_out = false;
    if (raw.empty() || HasControlChar(raw))
        return false;
    if (raw.front() == '/' || raw.front() == '\\' || raw.find('\\') != std::string_view::npos)
        return false;

    std::string_view trimmed = raw;
    while (trimmed.size() >= 2 && trimmed[0] == '.' && trimmed[1] == '/')
        trimmed.remove_prefix(2);
    while (!trimmed.empty() && trimmed.back() == '/')
        trimmed.remove_suffix(1);
    if (trimmed.empty() || trimmed == ".")
    {
        is_root_dot_out = true;
        return true;
    }

    std::size_t pos = 0;
    while (pos < trimmed.size())
    {
        const std::size_t slash = trimmed.find('/', pos);
        const std::size_t end = (slash == std::string_view::npos) ? trimmed.size() : slash;
        const std::string_view part = trimmed.substr(pos, end - pos);
        if (part == "..")
            return false;
        if (!part.empty() && part != ".")
        {
            if (!normalized_out.empty())
                normalized_out.push_back('/');
            normalized_out.append(part);
        }
        if (slash == std::string_view::npos)
            break;
        pos = slash + 1;
    }
    if (normalized_out.empty())
    {
        is_root_dot_out = true;
        return true;
    }
    return true;
}

[[nodiscard]] inline std::filesystem::path StripTrailingEmpty(std::filesystem::path p)
{
    p = p.lexically_normal();
    while (p != p.root_path() && p.filename().empty())
    {
        p = p.parent_path();
    }
    return p;
}

[[nodiscard]] inline bool IsSafeSingleComponent(std::string_view leaf) noexcept
{
    if (leaf.empty() || leaf == "." || leaf == "..")
        return false;
    if (HasControlChar(leaf))
        return false;
    return leaf.find('/') == std::string_view::npos && leaf.find('\\') == std::string_view::npos;
}

[[nodiscard]] inline bool IsDirectChildPathNoFollow(const std::filesystem::path& child,
                                                    const std::filesystem::path& root) noexcept
{
    const auto parent = child.parent_path();
    if (parent.empty())
        return false;
    const std::string leaf = child.filename().string();
    if (!IsSafeSingleComponent(leaf))
        return false;
    std::error_code ec;
    const auto root_canon = StripTrailingEmpty(std::filesystem::weakly_canonical(root, ec));
    if (ec || root_canon.empty())
        return false;
    ec.clear();
    const auto parent_canon = StripTrailingEmpty(std::filesystem::weakly_canonical(parent, ec));
    if (ec || parent_canon.empty())
        return false;
    return parent_canon == root_canon;
}

[[nodiscard]] inline bool IsPathStrictlyUnder(const std::filesystem::path& child,
                                              const std::filesystem::path& root) noexcept
{
    std::error_code ec;
    const auto root_canon = StripTrailingEmpty(std::filesystem::weakly_canonical(root, ec));
    if (ec || root_canon.empty())
        return false;
    ec.clear();
    const auto child_canon = StripTrailingEmpty(std::filesystem::weakly_canonical(child, ec));
    if (ec || child_canon.empty())
        return false;
    if (child_canon == root_canon)
        return false;

    auto r_it = root_canon.begin();
    auto c_it = child_canon.begin();
    for (; r_it != root_canon.end(); ++r_it, ++c_it)
    {
        if (c_it == child_canon.end() || *c_it != *r_it)
            return false;
    }
    return c_it != child_canon.end();
}

[[nodiscard]] inline std::string QuoteTomlString(std::string_view raw)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(raw.size() + 2);
    out.push_back('"');
    for (char ch : raw)
    {
        const auto c = static_cast<unsigned char>(ch);
        switch (c)
        {
        case '\\':
            out.append("\\\\");
            break;
        case '"':
            out.append("\\\"");
            break;
        case '\b':
            out.append("\\b");
            break;
        case '\t':
            out.append("\\t");
            break;
        case '\n':
            out.append("\\n");
            break;
        case '\f':
            out.append("\\f");
            break;
        case '\r':
            out.append("\\r");
            break;
        default:
            if (c < 0x20u || c == 0x7fu)
            {
                out.append("\\u00");
                out.push_back(kHex[(c >> 4) & 0x0fu]);
                out.push_back(kHex[c & 0x0fu]);
            }
            else
            {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    out.push_back('"');
    return out;
}

} // namespace duet::util
