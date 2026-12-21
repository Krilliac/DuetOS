// tests/host/test_grub_video_mode.cpp
//
// Which video mode does the kernel get? GRUB's `multiboot2` command copies
// the kernel's Multiboot2 framebuffer request (kernel/arch/x86_64/boot.S,
// 1024x768x32) into `gfxpayload`, replacing whatever grub.cfg set before it,
// and `boot` then sets that mode. So the only assignment that counts is the
// one that runs between `multiboot2` and `boot`.
//
// This test runs both grub.cfg files DuetOS ships through a small model of
// that statement order (every `if` is taken, statements run top to bottom)
// and compares what they end up with:
//   - boot/grub/grub.cfg (the ISO), read from the source tree;
//   - the installed-disk grub.cfg, produced here by the real generator
//     (kernel/fs/boot_slot.cpp GrubCfgGenerateWithRoot).
// Both must hand the kernel the same mode list for every menu entry, the
// menu (gfxmode) must use that list too, and its last entry must be the
// boot.S fallback.

#include "boot_slot_spinlock_shim.h"
#include "fs/boot_slot.h"
#include "host_test_helper.h"
#include "log/klog.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64)
{
    std::fprintf(stderr, "PanicWithValue(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace
{

// The decided default: WXGA first, then 720p, then the boot.S fallback.
const char kModeList[] = "1280x800x32,1280x720x32,1024x768x32";
// What `multiboot2` leaves in gfxpayload (any value that is not a mode list).
const char kKernelTagPayload[] = "<kernel framebuffer tag>";

std::string Trim(const std::string& s)
{
    const auto b = s.find_first_not_of(" \t\r");
    if (b == std::string::npos)
        return {};
    const auto e = s.find_last_not_of(" \t\r");
    return s.substr(b, e - b + 1);
}

bool StartsWith(const std::string& s, const char* prefix)
{
    return s.rfind(prefix, 0) == 0;
}

struct BootState
{
    std::string gfxmode;
    std::string gfxpayload;
    bool multiboot_ran = false;
};

struct GrubModel
{
    std::map<std::string, std::vector<std::string>> functions;
    std::vector<std::vector<std::string>> entries;
    BootState top;
    u32 top_gfxmode_assignments = 0;

    void Exec(const std::string& line, BootState& env, std::vector<BootState>* boots, bool top_level)
    {
        std::stringstream ss(line);
        std::string raw;
        while (std::getline(ss, raw, ';'))
        {
            const std::string st = Trim(raw);
            if (StartsWith(st, "set gfxmode="))
            {
                env.gfxmode = st.substr(12);
                if (top_level)
                    ++top_gfxmode_assignments;
            }
            else if (StartsWith(st, "set gfxpayload="))
            {
                env.gfxpayload = st.substr(15);
            }
            else if (StartsWith(st, "multiboot2 "))
            {
                env.gfxpayload = kKernelTagPayload;
                env.multiboot_ran = true;
            }
            else if (st == "boot")
            {
                if (boots != nullptr)
                    boots->push_back(env);
            }
            else if (functions.count(st) != 0)
            {
                for (const std::string& body_line : functions[st])
                    Exec(body_line, env, boots, false);
            }
        }
    }

    // GRUB runs the whole file first, then the chosen entry's body.
    std::vector<BootState> Run(const std::string& text)
    {
        std::stringstream ss(text);
        std::string raw;
        std::vector<std::string>* block = nullptr;
        while (std::getline(ss, raw))
        {
            const std::string line = Trim(raw);
            if (line.empty() || line[0] == '#')
                continue;
            if (block != nullptr)
            {
                if (line == "}")
                    block = nullptr;
                else
                    block->push_back(line);
                continue;
            }
            if (StartsWith(line, "function ") && line.back() == '{')
            {
                block = &functions[Trim(line.substr(9, line.size() - 10))];
                continue;
            }
            if (StartsWith(line, "menuentry ") && line.back() == '{')
            {
                entries.emplace_back();
                block = &entries.back();
                continue;
            }
            Exec(line, top, nullptr, true);
        }
        std::vector<BootState> boots;
        for (const auto& body : entries)
        {
            BootState env = top;
            const std::size_t before = boots.size();
            for (const std::string& line : body)
                Exec(line, env, &boots, false);
            EXPECT_EQ(boots.size(), before + 1u); // every entry reaches exactly one `boot`
        }
        return boots;
    }
};

std::string ReadFile(const char* path)
{
    std::ifstream in(path, std::ios::binary);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// "1024x768x32" from the framebuffer request tag in boot.S.
std::string BootAsmFallbackMode()
{
    const std::string src = ReadFile(FXM_BOOT_S);
    const auto tag = src.find("MULTIBOOT_HEADER_TAG_FRAMEBUFFER */");
    if (tag == std::string::npos)
        return {};
    std::string out;
    auto pos = tag;
    for (const char* field : {"/* width", "/* height", "/* depth"})
    {
        const auto mark = src.find(field, pos);
        const auto dot = src.rfind(".long", mark);
        if (mark == std::string::npos || dot == std::string::npos || dot < pos)
            return {};
        if (!out.empty())
            out += "x";
        out += Trim(src.substr(dot + 5, mark - dot - 5));
        pos = mark;
    }
    return out;
}

void CheckBoots(const char* what, const std::vector<BootState>& boots, std::size_t want_entries)
{
    EXPECT_EQ(boots.size(), want_entries);
    for (const BootState& b : boots)
    {
        if (b.gfxpayload != kModeList || b.gfxmode != kModeList || !b.multiboot_ran)
            std::fprintf(stderr, "  %s: at `boot` gfxpayload='%s' gfxmode='%s'\n", what, b.gfxpayload.c_str(),
                         b.gfxmode.c_str());
        EXPECT_TRUE(b.multiboot_ran);
        EXPECT_TRUE(b.gfxpayload == kModeList);
        EXPECT_TRUE(b.gfxmode == kModeList);
    }
}

std::string Generate(const duetos::fs::boot_slot::State& state, const duetos::fs::boot_slot::GrubRootConfig* root)
{
    namespace bs = duetos::fs::boot_slot;
    u8 buf[bs::kGrubCfgWithRootCapacity];
    const u64 cap = (root == nullptr) ? bs::kGrubCfgCapacity : bs::kGrubCfgWithRootCapacity;
    const u64 n = bs::GrubCfgGenerateWithRoot(state, root, buf, cap);
    EXPECT_TRUE(n > 0 && n < cap);
    return std::string(reinterpret_cast<const char*>(buf), static_cast<std::size_t>(n));
}

} // namespace

int main()
{
    namespace bs = duetos::fs::boot_slot;

    // The model itself: an assignment before `multiboot2` is lost, one after it wins.
    {
        GrubModel m;
        const auto boots = m.Run("set gfxpayload=keep\n"
                                 "function after_load {\n    set gfxpayload=640x480x32\n}\n"
                                 "menuentry \"lost\" {\n    multiboot2 /k\n    boot\n}\n"
                                 "menuentry \"kept\" {\n    multiboot2 /k\n    after_load\n    boot\n}\n");
        EXPECT_EQ(boots.size(), 2u);
        EXPECT_TRUE(boots[0].gfxpayload == kKernelTagPayload);
        EXPECT_TRUE(boots[1].gfxpayload == "640x480x32");
    }

    // The ISO grub.cfg.
    const std::string iso_text = ReadFile(FXM_GRUB_CFG);
    EXPECT_TRUE(iso_text.find("multiboot2 /boot/duetos-kernel.elf") != std::string::npos);
    GrubModel iso;
    const auto iso_boots = iso.Run(iso_text);
    std::size_t iso_entries = 0;
    for (std::size_t at = 0; (at = iso_text.find("\n    multiboot2 /boot/duetos-kernel.elf", at)) != std::string::npos;
         ++at)
        ++iso_entries;
    EXPECT_TRUE(iso_entries >= 20u);
    CheckBoots("boot/grub/grub.cfg", iso_boots, iso_entries);
    // One assignment, so no line can be there only to satisfy a text search.
    EXPECT_EQ(iso.top_gfxmode_assignments, 1u);

    // The installed-disk grub.cfg, from the real generator.
    bs::GrubRootConfig root{};
    root.esp_root_hint = "(hd1,gpt1)";
    root.system_root_hint = "(hd1,gpt2)";
    root.esp_fs_uuid = "CAFE-BABE";
    root.system_fs_uuid = "1122-3344";
    root.use_search_fallback = true;
    const bs::State def = bs::Default();
    const std::string variants[] = {
        Generate(def, nullptr),
        Generate(bs::BeginInstall(def, bs::Slot::kB), nullptr),
        Generate(bs::BeginInstall(def, bs::Slot::kB), &root),
    };
    for (const std::string& text : variants)
    {
        GrubModel disk;
        const auto disk_boots = disk.Run(text);
        CheckBoots("generated grub.cfg", disk_boots, 3u);
        EXPECT_EQ(disk.top_gfxmode_assignments, 1u);
        // Parity is behaviour: both files leave GRUB in the same video state.
        if (!iso_boots.empty() && !disk_boots.empty())
        {
            EXPECT_TRUE(disk_boots[0].gfxpayload == iso_boots[0].gfxpayload);
            EXPECT_TRUE(disk_boots[0].gfxmode == iso_boots[0].gfxmode);
        }
    }

    // The list ends on the mode boot.S asks for, the one every other
    // grub.cfg (tools/) still boots with.
    const std::string fallback = BootAsmFallbackMode();
    EXPECT_TRUE(fallback == "1024x768x32");
    const std::string list = kModeList;
    EXPECT_TRUE(list.size() > fallback.size() &&
                list.compare(list.size() - fallback.size(), fallback.size(), fallback) == 0);

    return duetos_host_test::finish_main("grub_video_mode");
}
