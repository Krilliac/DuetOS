// Deep Pass lane FIX-dp-kshell: kernel shell security and memory-safety tests.
//
// Production functions compiled verbatim via host_kernel_function() /
// fuvm_extract_span(), against recording fakes under ASan+UBSan:
//   - kernel/shell/shell_display.cpp    CmdAutonomic (db:s37:00, gm:s37:04),
//                                       CmdFbdump    (gm:s37:01)
//   - kernel/shell/shell_exec.cpp       ShellSpawnExternalStage (db:s37:01, gm:s37:06),
//                                       CmdReadelf   (gm:s37:02)
//   - kernel/shell/shell_filesystem.cpp CmdCat, CmdFatcat (db:s37:02)
//   - kernel/shell/shell_debug.cpp      CmdTracerDump, CmdTracerKind,
//                                       CmdTracer, CmdPerfDump, CmdPerf
//                                       (gm:s37:00, gm:s37:05)
//   - kernel/shell/shell_complete.cpp   CompletePath (gm:s37:03)
//   - kernel/shell/shell_fs_gate.h      ShellBase64Authorize,
//                                       ShellPathIsPrivatePipe (db:s37:02, gm:s38:01)

#include "host_test_helper.h"

#include "diag/event_trace.h"
#include "diag/perf_profile.h"
#include "drivers/video/framebuffer.h"
#include "env/autonomic.h"
#include "env/neural_policy.h"
#include "env/policy_shield.h"
#include "fs/fat32.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "loader/pe_loader.h"
#include "mm/address_space.h"
#include "mm/kheap.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "proc/user_launch.h"
#include "sched/sched.h"
#include "shell/shell_internal.h"
#include "util/symbols.h"

#if __has_include("shell/shell_fs_gate.h")
#define DP_KSHELL_HAS_FS_GATE 1
#include "shell/shell_fs_gate.h"
#else
#define DP_KSHELL_HAS_FS_GATE 0
#endif

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace
{

std::string g_out;
std::string g_serial;
duetos::i32 g_exit = 0;

bool g_admin = false;
bool g_has_fs_read = false;
duetos::core::shell::internal::ShellLineView g_line_view{};
duetos::u32 g_require_admin_calls = 0;
duetos::u32 g_require_cap_calls = 0;

// Autonomic state fakes
duetos::env::PolicyMode g_policy_mode = duetos::env::PolicyMode::Shadow;
duetos::env::ShieldConfig g_shield_cfg = duetos::env::kShieldDefaults;
duetos::env::AutonomicReport g_auto_report{};
duetos::u32 g_policy_mode_set_calls = 0;
duetos::u32 g_shield_master_set_calls = 0;
duetos::u32 g_weights_reset_calls = 0;

// Framebuffer fakes
bool g_fb_available = true;
duetos::drivers::video::FramebufferInfo g_fb_info{};
bool g_shell_interrupt = false;

// KMalloc tracking fakes
bool g_kmalloc_fail = false;
duetos::u32 g_kmalloc_calls = 0;
duetos::u32 g_kfree_calls = 0;
duetos::u64 g_kmalloc_bytes = 0;
duetos::u64 g_kfree_bytes = 0;
std::map<void*, duetos::u64> g_live_allocs;

// Event trace + perf fakes
std::vector<duetos::diag::EventRecord> g_trace_events;
duetos::u32 g_trace_snapshot_calls = 0;
duetos::u32 g_trace_reset_calls = 0;
std::vector<duetos::diag::PerfSample> g_perf_samples;
duetos::u32 g_perf_snapshot_calls = 0;

// Spawn recording fakes
struct SpawnRecord
{
    std::string kind;
    duetos::core::CapSet caps{0};
    duetos::core::CapSet ceiling{0};
    duetos::u64 mount = 0; // incarnation of the volume the program is on
};
std::vector<SpawnRecord> g_spawns;
// What the PEEXEC sites hand to the launch helper (proc/user_launch.h).
std::vector<std::string> g_launch_init_paths;
duetos::u64 g_launch_init_mount = 0;
duetos::u32 g_launch_prepare_calls = 0;
duetos::u32 g_launch_prepare_grants = 0;
duetos::core::Process g_fake_child{};
duetos::fs::fat32::Volume g_fake_fat_vol{};
bool g_fat_pe_present = false;
std::vector<duetos::u8> g_fat_pe_bytes;
duetos::fs::RamfsNode g_fake_ram_pe{};
std::vector<duetos::u8> g_ram_pe_bytes;

// File / VFS / FAT32 fakes for CmdReadelf, CmdCat, CmdFatcat
std::map<std::string, std::string> g_readfile_map;
std::map<std::string, std::string> g_tmpfs_map;
duetos::u32 g_vfs_resolve_calls = 0;
duetos::u32 g_vfs_cat_calls = 0;
duetos::u32 g_fatcat_find_calls = 0;
duetos::u32 g_fatcat_stream_calls = 0;
std::string g_fatcat_secret = "SEALKEY_SECRET_BYTES\n";

// TmpFsEnumerate dangling-stack-pointer test fixture
std::vector<std::string> g_tmpfs_enum_names;

// Force stack reuse after TmpFsEnumerate returns to expose dangling pointers
// deterministically even without ASan detect_stack_use_after_return.
__attribute__((noinline)) void ClobberStackFrame()
{
    volatile char poison[2048];
    for (duetos::u32 i = 0; i < sizeof(poison); ++i)
    {
        poison[i] = 'Z';
    }
}

} // namespace

// ---------------------------------------------------------------
// Console + serial + interrupt fakes
// ---------------------------------------------------------------
namespace duetos::drivers::video
{
void ConsoleWrite(const char* s)
{
    g_out += s;
}
void ConsoleWriteln(const char* s)
{
    g_out += s;
    g_out += '\n';
}
void ConsoleWriteChar(char c)
{
    g_out += c;
}
bool ConsoleCaptureFull()
{
    return false;
}
bool FramebufferAvailable()
{
    return g_fb_available;
}
FramebufferInfo FramebufferGet()
{
    return g_fb_info;
}
} // namespace duetos::drivers::video

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    g_serial += s;
}
} // namespace duetos::arch

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    ++g_kmalloc_calls;
    if (g_kmalloc_fail || bytes == 0)
        return nullptr;
    void* p = std::malloc(static_cast<std::size_t>(bytes));
    if (p != nullptr)
    {
        g_live_allocs[p] = bytes;
        g_kmalloc_bytes += bytes;
    }
    return p;
}
void KFree(void* ptr)
{
    if (ptr == nullptr)
        return;
    ++g_kfree_calls;
    auto it = g_live_allocs.find(ptr);
    if (it != g_live_allocs.end())
    {
        g_kfree_bytes += it->second;
        g_live_allocs.erase(it);
    }
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::env
{
ShieldConfig ShieldConfigGet()
{
    return g_shield_cfg;
}
void ShieldMasterSet(bool on)
{
    ++g_shield_master_set_calls;
    ShieldSetMaster(g_shield_cfg, on);
}
PolicyMode PolicyModeGet()
{
    return g_policy_mode;
}
void PolicyModeSet(PolicyMode m)
{
    ++g_policy_mode_set_calls;
    g_policy_mode = m;
}
const char* PolicyModeName(PolicyMode m)
{
    switch (m)
    {
    case PolicyMode::Off:
        return "off";
    case PolicyMode::Shadow:
        return "shadow";
    case PolicyMode::Live:
        return "live";
    }
    return "?";
}
void NeuralPolicyResetWeights()
{
    ++g_weights_reset_calls;
}
NetParams NeuralPolicyWeightsSnapshot()
{
    return NetParams{};
}
u32 NeuralPolicyProposalScan(PolicyProposal*, u32, bool)
{
    return 0;
}
const AutonomicReport& AutonomicStatus()
{
    return g_auto_report;
}
const char* AutoActionName(AutoAction)
{
    return "act";
}
const char* AutoRuleName(AutoRule)
{
    return "rule";
}
} // namespace duetos::env

namespace duetos::sched
{
PowerBias SchedPowerBias()
{
    return PowerBias::Balanced;
}
const char* SchedPowerBiasName(PowerBias)
{
    return "balanced";
}
u64 SchedBalancePeriodTicks()
{
    return 100;
}
} // namespace duetos::sched

namespace duetos::diag
{
u32 EventTraceLiveCount()
{
    return static_cast<u32>(g_trace_events.size());
}
u64 EventTraceTotalRecords()
{
    return g_trace_events.size();
}
u32 EventTraceSnapshot(EventRecord* out, u32 out_capacity)
{
    ++g_trace_snapshot_calls;
    const u32 n =
        static_cast<u32>(g_trace_events.size()) < out_capacity ? static_cast<u32>(g_trace_events.size()) : out_capacity;
    for (u32 i = 0; i < n; ++i)
        out[i] = g_trace_events[i];
    return n;
}
void EventTraceReset()
{
    ++g_trace_reset_calls;
    g_trace_events.clear();
}
const char* EventKindName(u32 kind)
{
    return kind == kEventIrq ? "irq" : "other";
}
u32 PerfLiveCount()
{
    return static_cast<u32>(g_perf_samples.size());
}
u64 PerfTotalSamples()
{
    return g_perf_samples.size();
}
u32 PerfSnapshot(PerfSample* out, u32 out_capacity)
{
    ++g_perf_snapshot_calls;
    const u32 n =
        static_cast<u32>(g_perf_samples.size()) < out_capacity ? static_cast<u32>(g_perf_samples.size()) : out_capacity;
    for (u32 i = 0; i < n; ++i)
        out[i] = g_perf_samples[i];
    return n;
}
} // namespace duetos::diag

namespace duetos::core
{
bool ShellInterruptRequested()
{
    return g_shell_interrupt;
}
void ProcessRetain(Process*) {}
void ProcessRelease(Process*) {}
bool SpawnAttachPipeStdio(Process*, const SpawnStdioPipeConfig&)
{
    return true;
}
bool ReadLinuxElfFile(const fs::RamfsNode*, const char*, u8**, u64*, u64)
{
    return false;
}
PeStatus PeStreamValidate(const u8*, u64, u64)
{
    return PeStatus::Ok;
}
const char* PeStatusName(PeStatus)
{
    return "Ok";
}
u64 SpawnElfLinux(const char*, const u8*, u64, CapSet caps, const fs::RamfsNode*, u64, u64, CapSet cap_ceiling,
                  const char*, const char* const*, u64, const char* const*, u64, SpawnPrepareCallback prepare,
                  void* prepare_context)
{
    g_spawns.push_back({"linux", caps, cap_ceiling});
    if (prepare != nullptr && !prepare(&g_fake_child, prepare_context))
        return 0;
    return 101;
}
u64 SpawnPeFromFat32(const char*, u32, const char*, u64 origin_incarnation, CapSet caps, const fs::RamfsNode*, u64, u64,
                     CapSet cap_ceiling, SpawnPrepareCallback prepare, void* prepare_context, const char*, u64*)
{
    g_spawns.push_back({"pe-fat32", caps, cap_ceiling, origin_incarnation});
    if (prepare != nullptr && !prepare(&g_fake_child, prepare_context))
        return 0;
    return 202;
}
u32 g_turn_prepares = 0;
u64 g_launch_prepare_turn = 0;
bool DesktopTurnPrepareChild(Process* child, void* turn)
{
    if (child == &g_fake_child && turn != nullptr && *static_cast<u64*>(turn) == 77)
        ++g_turn_prepares;
    return true;
}
bool UserLaunchPrepareChild(Process* child, void* context)
{
    ++g_launch_prepare_calls;
    if (child == &g_fake_child && context != nullptr)
    {
        g_launch_prepare_grants = static_cast<UserLaunchContext*>(context)->grants.count;
        g_launch_prepare_turn = static_cast<UserLaunchContext*>(context)->desktop_turn;
    }
    return true;
}
u64 SpawnPeFile(const char*, const u8*, u64, CapSet caps, const fs::RamfsNode*, u64, u64, CapSet cap_ceiling, u32,
                const char*, u64, SpawnPrepareCallback prepare, void* prepare_context, const char*, u64*)
{
    g_spawns.push_back({"pe-ramfs", caps, cap_ceiling});
    if (prepare != nullptr && !prepare(&g_fake_child, prepare_context))
        return 0;
    return 303;
}
bool ResolveAddress(u64, SymbolResolution*)
{
    return false;
}
} // namespace duetos::core

namespace duetos::fs
{
bool TmpFsReadAt(const char* name, u32 offset, char* out, u32 out_cap, u32* len_out, u64* generation)
{
    auto it = g_tmpfs_map.find(name);
    if (it == g_tmpfs_map.end())
        return false;
    *generation = 1;
    const u32 size = static_cast<u32>(it->second.size());
    const u32 left = offset < size ? size - offset : 0;
    const u32 n = left < out_cap ? left : out_cap;
    if (n != 0)
        std::memcpy(out, it->second.data() + offset, n);
    *len_out = n;
    return true;
}
bool TmpFsReadCopy(const char* name, char* out, u32 out_cap, u32* len_out)
{
    auto it = g_tmpfs_map.find(name);
    if (it == g_tmpfs_map.end())
        return false;
    const u32 n = static_cast<u32>(it->second.size()) < out_cap ? static_cast<u32>(it->second.size()) : out_cap;
    std::memcpy(out, it->second.data(), n);
    *len_out = n;
    return true;
}

// Mirrors kernel/fs/tmpfs.cpp TmpFsEnumerate: passes pointers into a local
// stack array `names[][]`, then clobbers the buffer before returning so any
// caller that saved raw `const char*` pointers reads corrupted/dangling stack
// bytes (gm:s37:03).
__attribute__((noinline)) void TmpFsEnumerate(TmpFsEnumCb cb, void* cookie)
{
    if (cb == nullptr)
        return;
    char names[kTmpFsSlotCount][kTmpFsNameMax];
    u32 count = 0;
    for (const auto& s : g_tmpfs_enum_names)
    {
        if (count >= kTmpFsSlotCount)
            break;
        u32 i = 0;
        for (; i + 1 < kTmpFsNameMax && i < s.size(); ++i)
            names[count][i] = s[i];
        names[count][i] = '\0';
        ++count;
    }
    for (u32 i = 0; i < count; ++i)
    {
        cb(names[i], static_cast<u32>(std::strlen(names[i])), cookie);
    }
    // Overwrite the stack array right as TmpFsEnumerate tears down its frame.
    volatile char* p = &names[0][0];
    for (u32 i = 0; i < sizeof(names); ++i)
    {
        p[i] = 'X';
    }
}

const RamfsNode* RamfsTrustedRoot()
{
    static const RamfsNode root{};
    return &root;
}
const RamfsNode* RamfsSandboxRoot()
{
    static const RamfsNode root{};
    return &root;
}
const RamfsNode* VfsLookup(const RamfsNode*, const char* path, u64)
{
    if (path != nullptr && std::strcmp(path, "/bin/test.exe") == 0)
        return &g_fake_ram_pe;
    return nullptr;
}
bool RamfsIsDir(const RamfsNode* n)
{
    return n == nullptr || n->type == RamfsNodeType::kDir;
}
u64 RamfsFileSize(const RamfsNode* n)
{
    return n != nullptr ? n->file_size : 0;
}
u64 RamfsCopyFileBytes(const RamfsNode* n, u64 off, void* dst, u64 cap)
{
    if (n == nullptr || n->file_bytes == nullptr || off >= n->file_size)
        return 0;
    const u64 avail = n->file_size - off;
    const u64 ncopy = avail < cap ? avail : cap;
    std::memcpy(dst, n->file_bytes + off, static_cast<std::size_t>(ncopy));
    return ncopy;
}
VfsNode VfsResolve(const RamfsNode*, const char* path, u64)
{
    ++g_vfs_resolve_calls;
    VfsNode node{};
    if (path != nullptr && std::strcmp(path, "/disk/0/SEALKEY.DAT") == 0)
    {
        node.backend = VfsBackend::Fat32;
        node.fat32_entry.attributes = 0x20;
        node.fat32_entry.size_bytes = 21;
    }
    return node;
}
bool VfsNodeIsValid(const VfsNode& n)
{
    return n.backend != VfsBackend::Invalid;
}
bool VfsNodeIsFile(const VfsNode& n)
{
    if (n.backend == VfsBackend::Fat32)
        return (n.fat32_entry.attributes & 0x10u) == 0;
    if (n.backend == VfsBackend::Ramfs)
        return n.ramfs != nullptr && n.ramfs->type == RamfsNodeType::kFile;
    return false;
}
} // namespace duetos::fs

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::fs::fat32
{
u32 Fat32VolumeCount()
{
    return 1;
}
const Volume* Fat32Volume(u32 idx)
{
    return idx == 0 ? &g_fake_fat_vol : nullptr;
}
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    if (!g_fat_pe_present || path == nullptr || out == nullptr)
        return false;
    if (std::strcmp(path, "APP.EXE") != 0)
        return false;
    *out = DirEntry{};
    std::strncpy(out->name, "APP.EXE", sizeof(out->name) - 1);
    out->attributes = 0x20;
    out->size_bytes = static_cast<u32>(g_fat_pe_bytes.size());
    out->mount_incarnation = 7;
    return true;
}
i64 Fat32ReadAt(const Volume*, const DirEntry*, u64 off, void* out, u64 len)
{
    if (off >= g_fat_pe_bytes.size())
        return 0;
    const u64 n = (g_fat_pe_bytes.size() - off) < len ? (g_fat_pe_bytes.size() - off) : len;
    std::memcpy(out, g_fat_pe_bytes.data() + off, static_cast<std::size_t>(n));
    return static_cast<i64>(n);
}
bool Fat32FindInRootCopy(const Volume*, const char* name, DirEntry* out)
{
    ++g_fatcat_find_calls;
    if (name == nullptr || out == nullptr || std::strcmp(name, "SEALKEY.DAT") != 0)
        return false;
    *out = DirEntry{};
    std::strncpy(out->name, "SEALKEY.DAT", sizeof(out->name) - 1);
    out->attributes = 0x20;
    out->size_bytes = static_cast<u32>(g_fatcat_secret.size());
    return true;
}
bool Fat32ReadFileStream(const Volume*, const DirEntry*, ReadChunkCb cb, void* ctx)
{
    ++g_fatcat_stream_calls;
    return cb(reinterpret_cast<const u8*>(g_fatcat_secret.data()), g_fatcat_secret.size(), ctx);
}
} // namespace duetos::fs::fat32

// ---------------------------------------------------------------
// Shell internal fakes + verbatim extracted production functions
// ---------------------------------------------------------------
namespace duetos::core::shell::internal
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

constinit duetos::sync::SpinLock g_input_lock{};
constinit char g_input[kInputMax] = {};
constinit u32 g_len = 0;

void ShellSetExit(i32 code)
{
    g_exit = code;
}
void WriteU64Dec(u64 v)
{
    g_out += std::to_string(v);
}
void WriteU64Hex(u64 v, u32)
{
    char b[32];
    std::snprintf(b, sizeof(b), "%llx", static_cast<unsigned long long>(v));
    g_out += b;
}
void Prompt()
{
    g_out += "$ ";
}
void ShellEchoInputMasked()
{
    g_out += g_input;
}
ShellLineView ShellCurrentLineView()
{
    return g_line_view;
}
bool RequireAdmin(const char* cmd)
{
    ++g_require_admin_calls;
    if (g_admin)
        return true;
    ShellSetExit(1);
    ConsoleWrite("DENIED: ");
    ConsoleWrite(cmd);
    ConsoleWriteln(" REQUIRES ADMIN");
    return false;
}
bool RequireCap(::duetos::core::Cap cap, const char* cmd)
{
    ++g_require_cap_calls;
    if (g_admin)
        return true;
    if (cap == duetos::core::kCapFsRead && g_has_fs_read)
        return true;
    ShellSetExit(1);
    ConsoleWrite("DENIED: ");
    ConsoleWrite(cmd);
    ConsoleWriteln(" REQUIRES CAP");
    return false;
}

#include "dp_ks_tmp_leaf.inc"
#include "dp_ks_fat_leaf.inc"
#include "dp_ks_disk_alias.inc"
#include "dp_ks_parse_u64.inc"

u32 ReadFileToBuf(const char* path, char* buf, u32 cap)
{
    auto it = g_readfile_map.find(path);
    if (it == g_readfile_map.end())
        return static_cast<u32>(-1);
    const u32 n = static_cast<u32>(it->second.size()) < cap ? static_cast<u32>(it->second.size()) : cap;
    std::memcpy(buf, it->second.data(), n);
    return n;
}

// shell_fsio.cpp's loader, over the same fake files (test_shell_whole_file
// runs the real one).
std::map<const ShellFileBody*, std::string> g_bodies;

bool ShellFileBody::Load(const char* cmd, const char* path, u32, ShellLookup)
{
    const auto it = g_readfile_map.find(path);
    if (it == g_readfile_map.end())
    {
        ConsoleWrite(cmd);
        ConsoleWrite(": NO SUCH FILE: ");
        ConsoleWriteln(path);
        return false;
    }
    // Exactly the file's bytes, so ASan sees a read past them.
    std::string& body = g_bodies[this];
    body = it->second;
    m_data = reinterpret_cast<u8*>(body.data());
    m_size = static_cast<u32>(body.size());
    return true;
}
ShellFileBody::~ShellFileBody()
{
    g_bodies.erase(this);
}

bool VfsCatNode(const duetos::fs::VfsNode&)
{
    ++g_vfs_cat_calls;
    ConsoleWriteln("SECRET_DISK_BYTES");
    return true;
}

// --- shell_display.cpp ---
#include "dp_ks_cmd_autonomic.inc"
static constexpr char kB64Table[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
#include "dp_ks_b64_triple.inc"
#include "dp_ks_emit_b64.inc"
#include "dp_ks_build_ppm.inc"
#include "dp_ks_cmd_fbdump.inc"

// --- shell_exec.cpp ---
#include "dp_ks_le_u16.inc"
#include "dp_ks_le_u32.inc"
#include "dp_ks_le_u64.inc"
#include "dp_ks_elf_type_name.inc"
#include "dp_ks_elf_machine_name.inc"
#include "dp_ks_elf_ptype_name.inc"
#include "dp_ks_cmd_readelf.inc"
#include "dp_ks_peer_launch_caps.inc"
u64 ShellDesktopTurn()
{
    return 77;
}
// What the grants hold is test_app_path_grants.cpp's subject. Here: one grant
// for every FAT32 program, so that a site which drops them shows.
void ShellUserLaunchInit(duetos::core::UserLaunchContext* launch, const char* fat_path, u64 mount_incarnation)
{
    *launch = {};
    launch->grants.count = 1;
    g_launch_init_paths.push_back(fat_path);
    g_launch_init_mount = mount_incarnation;
}
// As in shell_exec.cpp.
struct ShellPipePrepareContext
{
    const duetos::core::SpawnStdioPipeConfig* stdio = nullptr;
    duetos::core::ScopedProcessRef retained_proc;
    duetos::core::UserLaunchContext launch{};
};
bool ShellPreparePipeChild(duetos::core::Process* child, void* raw_context)
{
    auto* ctx = static_cast<ShellPipePrepareContext*>(raw_context);
    if (child == nullptr || ctx == nullptr || ctx->stdio == nullptr)
        return false;
    if (!duetos::core::SpawnAttachPipeStdio(child, *ctx->stdio))
        return false;
    if (!duetos::core::UserLaunchPrepareChild(child, &ctx->launch))
        return false;
    duetos::core::ProcessRetain(child);
    ctx->retained_proc.Reset(child);
    return true;
}
bool LoadShellElfBytes(const char*, u8** out_buf, u64* out_len)
{
    *out_buf = static_cast<u8*>(duetos::mm::KMalloc(64));
    *out_len = 64;
    return *out_buf != nullptr;
}
#include "dp_ks_strip_fat_prefix.inc"
#include "dp_ks_format_pe_cmdline.inc"
#include "dp_ks_spawn_external_stage.inc"
#include "dp_ks_cmd_peexec.inc"

// --- shell_filesystem.cpp ---
#include "dp_ks_cmd_cat.inc"
// shell_interrupt.cpp: test_shell_local_interrupt.
bool ShellStopRequested()
{
    if (!g_shell_interrupt)
        return false;
    ConsoleWriteln("^C");
    ShellSetExit(130);
    return true;
}
#include "dp_ks_stream_fat32.inc"
#include "dp_ks_cmd_fatcat.inc"

// --- shell_debug.cpp ---
#include "dp_ks_cmd_tracer_dump.inc"
#include "dp_ks_parse_tracer_kind.inc"
#include "dp_ks_cmd_tracer_kind.inc"
#include "dp_ks_cmd_tracer.inc"
void PerfDumpWriteSymbol(u64)
{
    ConsoleWrite("sym+0x0");
}
#include "dp_ks_cmd_perf_dump.inc"
#include "dp_ks_cmd_perf.inc"

// --- shell_complete.cpp ---
#include "dp_ks_extend_line.inc"
#include "dp_ks_name_prefix_match.inc"
#include "dp_ks_complete_path.inc"

} // namespace duetos::core::shell::internal

namespace
{
namespace sh = duetos::core::shell::internal;
using duetos::u32;
using duetos::u64;
using duetos::u8;

template <typename Fn> void RunCmd(Fn fn, std::vector<const char*> args)
{
    g_out.clear();
    g_serial.clear();
    g_exit = 0;
    std::vector<char*> argv;
    for (const char* a : args)
        argv.push_back(const_cast<char*>(a));
    fn(static_cast<u32>(argv.size()), argv.data());
}

void ResetAll()
{
    g_out.clear();
    g_serial.clear();
    g_exit = 0;
    g_admin = false;
    g_has_fs_read = false;
    g_line_view = {};
    g_require_admin_calls = 0;
    g_require_cap_calls = 0;
    g_policy_mode = duetos::env::PolicyMode::Shadow;
    g_shield_cfg = duetos::env::kShieldDefaults;
    g_policy_mode_set_calls = 0;
    g_shield_master_set_calls = 0;
    g_weights_reset_calls = 0;
    g_fb_available = true;
    g_fb_info = {};
    g_shell_interrupt = false;
    g_kmalloc_fail = false;
    g_kmalloc_calls = 0;
    g_kfree_calls = 0;
    g_kmalloc_bytes = 0;
    g_kfree_bytes = 0;
    g_trace_events.clear();
    g_trace_snapshot_calls = 0;
    g_trace_reset_calls = 0;
    g_perf_samples.clear();
    g_perf_snapshot_calls = 0;
    g_spawns.clear();
    g_launch_init_paths.clear();
    g_launch_init_mount = 0;
    g_launch_prepare_calls = 0;
    g_launch_prepare_grants = 0;
    g_readfile_map.clear();
    g_tmpfs_map.clear();
    g_vfs_resolve_calls = 0;
    g_vfs_cat_calls = 0;
    g_fatcat_find_calls = 0;
    g_fatcat_stream_calls = 0;
    g_tmpfs_enum_names.clear();
}

// db:s37:00 + gm:s37:04: CmdAutonomic mutating subcommands require admin.
void TestAutonomicAdminGate()
{
    ResetAll();
    g_admin = false;

    RunCmd(sh::CmdAutonomic, {"autonomic", "mode", "live"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_policy_mode_set_calls, 0u);
    EXPECT_TRUE(g_policy_mode == duetos::env::PolicyMode::Shadow);

    RunCmd(sh::CmdAutonomic, {"autonomic", "shields", "off"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_shield_master_set_calls, 0u);
    EXPECT_TRUE(g_shield_cfg.shields_enabled);
    EXPECT_TRUE(g_shield_cfg.rule_floor_veto);

    RunCmd(sh::CmdAutonomic, {"autonomic", "weights", "reset"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_weights_reset_calls, 0u);

    // Read-only queries stay available to non-admin lines.
    RunCmd(sh::CmdAutonomic, {"autonomic"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_TRUE(g_out.find("AUTONOMIC:") != std::string::npos);

    RunCmd(sh::CmdAutonomic, {"autonomic", "mode"});
    EXPECT_EQ(g_exit, 0);
    RunCmd(sh::CmdAutonomic, {"autonomic", "shields"});
    EXPECT_EQ(g_exit, 0);
    RunCmd(sh::CmdAutonomic, {"autonomic", "weights"});
    EXPECT_EQ(g_exit, 0);
    RunCmd(sh::CmdAutonomic, {"autonomic", "proposals"});
    EXPECT_EQ(g_exit, 0);

    // Admin mutations still succeed.
    g_admin = true;
    RunCmd(sh::CmdAutonomic, {"autonomic", "mode", "live"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_EQ(g_policy_mode_set_calls, 1u);
    EXPECT_TRUE(g_policy_mode == duetos::env::PolicyMode::Live);

    RunCmd(sh::CmdAutonomic, {"autonomic", "shields", "off"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_EQ(g_shield_master_set_calls, 1u);
    EXPECT_FALSE(g_shield_cfg.shields_enabled);

    RunCmd(sh::CmdAutonomic, {"autonomic", "weights", "reset"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_EQ(g_weights_reset_calls, 1u);
}

// db:s37:01 + gm:s37:06: Piped peexec must use CapSetUserLaunch (no kCapFsWrite).
void TestPipedPeexecCaps()
{
    ResetAll();
    g_fat_pe_present = true;
    g_fat_pe_bytes.assign(256, 0x90);
    g_ram_pe_bytes.assign(256, 0x90);
    g_fake_ram_pe.type = duetos::fs::RamfsNodeType::kFile;
    g_fake_ram_pe.file_bytes = g_ram_pe_bytes.data();
    g_fake_ram_pe.file_size = g_ram_pe_bytes.size();

    duetos::core::SpawnStdioPipeConfig stdio{};
    u64 pid = 0;
    duetos::core::Process* proc = nullptr;

    // FAT32 PE pipeline stage
    char arg0[] = "peexec";
    char arg1_fat[] = "/fat/APP.EXE";
    char* argv_fat[] = {arg0, arg1_fat};
    EXPECT_TRUE(sh::ShellSpawnExternalStage(sh::ShellExternalKind::PeExec, 2, argv_fat, stdio, &pid, &proc));
    EXPECT_EQ(pid, 202ull);
    EXPECT_EQ(g_spawns.size(), 1u);
    if (!g_spawns.empty())
    {
        EXPECT_FALSE(duetos::core::CapSetHas(g_spawns[0].caps, duetos::core::kCapFsWrite));
        EXPECT_FALSE(duetos::core::CapSetHas(g_spawns[0].ceiling, duetos::core::kCapFsWrite));
        EXPECT_EQ(g_spawns[0].caps.bits, duetos::core::CapSetUserLaunch().bits);
        EXPECT_EQ(g_spawns[0].ceiling.bits, duetos::core::CapSetUserLaunch().bits);
        EXPECT_EQ(g_spawns[0].mount, 7u); // the volume whose header was checked
    }
    // The stage's grants are worked out for this program and reach the child.
    EXPECT_EQ(g_launch_init_paths.size(), 1u);
    EXPECT_EQ(g_launch_init_mount, 7u); // for the volume the program was found on
    EXPECT_EQ(g_launch_prepare_calls, 1u);
    EXPECT_EQ(g_launch_prepare_grants, 1u);

    // PEEXEC on its own
    g_spawns.clear();
    g_launch_init_mount = 0;
    sh::CmdPeexec(2, argv_fat);
    EXPECT_EQ(g_launch_init_mount, 7u);
    EXPECT_EQ(g_spawns.size(), 1u);
    if (!g_spawns.empty())
        EXPECT_EQ(g_spawns[0].mount, 7u);
    EXPECT_EQ(g_launch_init_paths.size(), 2u);
    if (g_launch_init_paths.size() == 2u)
        EXPECT_EQ(g_launch_init_paths[0], g_launch_init_paths[1]);
    EXPECT_EQ(g_launch_prepare_calls, 2u);
    EXPECT_EQ(g_launch_prepare_grants, 1u);

    // Ramfs PE pipeline stage
    g_fat_pe_present = false;
    char arg1_ram[] = "/bin/test.exe";
    char* argv_ram[] = {arg0, arg1_ram};
    EXPECT_TRUE(sh::ShellSpawnExternalStage(sh::ShellExternalKind::PeExec, 2, argv_ram, stdio, &pid, &proc));
    EXPECT_EQ(pid, 303ull);
    EXPECT_EQ(g_spawns.size(), 2u);
    if (g_spawns.size() >= 2u)
    {
        EXPECT_FALSE(duetos::core::CapSetHas(g_spawns[1].caps, duetos::core::kCapFsWrite));
        EXPECT_FALSE(duetos::core::CapSetHas(g_spawns[1].ceiling, duetos::core::kCapFsWrite));
        EXPECT_EQ(g_spawns[1].caps.bits, duetos::core::CapSetUserLaunch().bits);
        EXPECT_EQ(g_spawns[1].ceiling.bits, duetos::core::CapSetUserLaunch().bits);
    }
    // A program in the RAM filesystem has no folder on disk: no grants. It does
    // belong to the desktop's turn, also when PEEXEC starts it on its own.
    EXPECT_EQ(g_launch_init_paths.size(), 2u);
    EXPECT_EQ(g_launch_prepare_calls, 3u);
    EXPECT_EQ(g_launch_prepare_grants, 0u);
    EXPECT_EQ(duetos::core::g_launch_prepare_turn, 77u);
    duetos::core::g_turn_prepares = 0;
    sh::CmdPeexec(2, argv_ram);
    EXPECT_EQ(duetos::core::g_turn_prepares, 1u);
}

// db:s37:02: cat and fatcat must enforce kCapFsRead for non-admin users without FsRead.
void TestCatAndFatcatFsReadGate()
{
    ResetAll();
    g_admin = false;
    g_has_fs_read = false;
    g_line_view.seed_window_open = false;
    g_line_view.line_is_local = true;
    g_tmpfs_map["__pipe00__"] = "piped-ok\n";
    g_tmpfs_map["secret"] = "tmp-secret\n";

    // Guest without FsRead: mounted file and user /tmp file must be denied.
    RunCmd(sh::CmdCat, {"cat", "/disk/0/SEALKEY.DAT"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_vfs_resolve_calls, 0u);
    EXPECT_EQ(g_vfs_cat_calls, 0u);
    EXPECT_TRUE(g_out.find("SECRET_DISK_BYTES") == std::string::npos);

    RunCmd(sh::CmdCat, {"cat", "/tmp/secret"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_TRUE(g_out.find("tmp-secret") == std::string::npos);

    RunCmd(sh::CmdFatcat, {"fatcat", "SEALKEY.DAT"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_fatcat_find_calls, 0u);
    EXPECT_EQ(g_fatcat_stream_calls, 0u);
    EXPECT_TRUE(g_out.find("SEALKEY_SECRET") == std::string::npos);

    // Private builtin pipe file stays readable for `echo hi | cat`.
    RunCmd(sh::CmdCat, {"cat", "/tmp/__pipe00__"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_TRUE(g_out.find("piped-ok") != std::string::npos);

    // Multi-arg pipe spoofing (`cat /disk/0/SEALKEY.DAT /tmp/__pipe00__`) is still denied.
    RunCmd(sh::CmdCat, {"cat", "/disk/0/SEALKEY.DAT", "/tmp/__pipe00__"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_vfs_resolve_calls, 0u);

    // Elevated kCapFsRead succeeds.
    g_has_fs_read = true;
    RunCmd(sh::CmdCat, {"cat", "/disk/0/SEALKEY.DAT"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_EQ(g_vfs_cat_calls, 1u);

    RunCmd(sh::CmdFatcat, {"fatcat", "SEALKEY.DAT"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_EQ(g_fatcat_stream_calls, 1u);

    // Ctrl+C before the first piece: nothing printed, no read error.
    g_shell_interrupt = true;
    RunCmd(sh::CmdFatcat, {"fatcat", "SEALKEY.DAT"});
    EXPECT_EQ(g_exit, 130);
    EXPECT_TRUE(g_out.find("^C\n") != std::string::npos);
    EXPECT_TRUE(g_out.find("READ ERROR") == std::string::npos && g_out.find("SECRET") == std::string::npos);
    g_shell_interrupt = false;

    // Boot seed window on Local line allows ShellSelfTest; non-Local line does not.
    g_has_fs_read = false;
    g_line_view.seed_window_open = true;
    g_line_view.line_is_local = false;
    RunCmd(sh::CmdCat, {"cat", "/tmp/secret"});
    EXPECT_EQ(g_exit, 1);

    g_line_view.line_is_local = true;
    RunCmd(sh::CmdCat, {"cat", "/tmp/secret"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_TRUE(g_out.find("tmp-secret") != std::string::npos);
}

// gm:s37:00 + gm:s37:05: CmdTracer / CmdPerf admin gate + KMalloc heap snapshot.
void TestTracerAndPerfAdminAndHeap()
{
    ResetAll();
    duetos::diag::EventRecord ev{};
    ev.tick = 42;
    ev.kind = duetos::diag::kEventIrq;
    ev.arg0 = 0xDEAD;
    ev.arg1 = 0xBEEF;
    g_trace_events.push_back(ev);

    duetos::diag::PerfSample ps{};
    ps.tick = 99;
    ps.rip = 0xFFFFFFFF80100000ULL;
    ps.cpu_id = 0;
    ps.pid = 7;
    g_perf_samples.push_back(ps);

    // Non-admin must be denied for all tracer and perf verbs.
    g_admin = false;
    RunCmd(sh::CmdTracer, {"tracer", "dump"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_trace_snapshot_calls, 0u);

    RunCmd(sh::CmdTracer, {"tracer", "kind", "irq"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_trace_snapshot_calls, 0u);

    RunCmd(sh::CmdTracer, {"tracer", "reset"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_trace_reset_calls, 0u);
    EXPECT_EQ(g_trace_events.size(), 1u);

    RunCmd(sh::CmdPerf, {"perf", "dump"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_perf_snapshot_calls, 0u);

    // Admin: tracer dump & kind must allocate snapshot buffer on kheap via KMalloc/KFree (never 128 KiB on stack).
    g_admin = true;
    RunCmd(sh::CmdTracer, {"tracer", "dump"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_EQ(g_trace_snapshot_calls, 1u);
    EXPECT_TRUE(g_kmalloc_calls >= 1u);
    EXPECT_EQ(g_kmalloc_bytes, g_kfree_bytes);
    EXPECT_TRUE(g_live_allocs.empty());

    const u32 allocs_before_kind = g_kmalloc_calls;
    RunCmd(sh::CmdTracer, {"tracer", "kind", "irq"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_EQ(g_trace_snapshot_calls, 2u);
    EXPECT_TRUE(g_kmalloc_calls > allocs_before_kind);
    EXPECT_EQ(g_kmalloc_bytes, g_kfree_bytes);
    EXPECT_TRUE(g_live_allocs.empty());

    // OOM on KMalloc fails cleanly with exit=1 and no snapshot call.
    g_kmalloc_fail = true;
    RunCmd(sh::CmdTracer, {"tracer", "dump"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_trace_snapshot_calls, 2u);
    RunCmd(sh::CmdTracer, {"tracer", "kind", "irq"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_trace_snapshot_calls, 2u);
    g_kmalloc_fail = false;

    // Admin perf dump succeeds.
    RunCmd(sh::CmdPerf, {"perf", "dump"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_EQ(g_perf_snapshot_calls, 1u);
    EXPECT_TRUE(g_live_allocs.empty());
}

// gm:s38:01: base64 destination-write requires admin + valid dst path; read requires FsRead.
void TestBase64AuthGate()
{
    ResetAll();
#if DP_KSHELL_HAS_FS_GATE
    g_admin = false;
    g_has_fs_read = false;
    g_line_view.seed_window_open = false;

    auto check = [](std::vector<const char*> args) -> bool
    {
        g_out.clear();
        g_exit = 0;
        std::vector<char*> argv;
        for (const char* a : args)
            argv.push_back(const_cast<char*>(a));
        return sh::ShellBase64Authorize(static_cast<u32>(argv.size()), argv.data());
    };

    // Non-admin write forms (encode + decode) must be denied.
    EXPECT_FALSE(check({"base64", "/etc/motd", "/pwn.b64"}));
    EXPECT_EQ(g_exit, 1);
    EXPECT_FALSE(check({"base64", "-d", "/tmp/in", "/pwn.bin"}));
    EXPECT_EQ(g_exit, 1);

    // Even with kCapFsRead, non-admin write must still require admin.
    g_has_fs_read = true;
    EXPECT_FALSE(check({"base64", "/etc/motd", "/pwn.b64"}));
    EXPECT_EQ(g_exit, 1);
    EXPECT_FALSE(check({"base64", "-d", "/tmp/in", "/pwn.bin"}));
    EXPECT_EQ(g_exit, 1);

    // Read-only base64 needs kCapFsRead (except private pipe).
    g_has_fs_read = false;
    EXPECT_FALSE(check({"base64", "/disk/0/SEALKEY.DAT"}));
    EXPECT_EQ(g_exit, 1);
    EXPECT_TRUE(check({"base64", "/tmp/__pipe00__"}));
    g_has_fs_read = true;
    EXPECT_TRUE(check({"base64", "/disk/0/SEALKEY.DAT"}));

    // Admin write rejects traversal / bad paths, accepts valid paths.
    g_admin = true;
    EXPECT_FALSE(check({"base64", "/etc/motd", "/../evil.txt"}));
    EXPECT_EQ(g_exit, 2);
    EXPECT_FALSE(check({"base64", "-d", "/tmp/in", "a\\b"}));
    EXPECT_EQ(g_exit, 2);
    EXPECT_FALSE(check({"base64", "/etc/motd", "/"}));
    EXPECT_EQ(g_exit, 2);
    EXPECT_TRUE(check({"base64", "/etc/motd", "/out/file.b64"}));
    EXPECT_TRUE(check({"base64", "-d", "/tmp/in", "/out/file.bin"}));
#else
    // Pre-fix tree has no shell_fs_gate.h / ShellBase64Authorize gate.
    EXPECT_TRUE(false);
#endif
}

// gm:s37:03: CompletePath must own tmpfs candidate names, not keep stack pointers.
void TestCompletePathNoDanglingPtr()
{
    ResetAll();
    g_tmpfs_enum_names = {"alpha_file", "other_file"};

    const char init_line[] = "cat /tmp/al";
    std::strcpy(sh::g_input, init_line);
    sh::g_len = static_cast<u32>(std::strlen(init_line));

    sh::CompletePath(init_line, sh::g_len, 4);
    ClobberStackFrame();
    EXPECT_TRUE(std::strcmp(sh::g_input, "cat /tmp/alpha_file ") == 0);

    // Multi-match case: both names printed without stack corruption.
    g_tmpfs_enum_names = {"beta_one", "beta_two"};
    g_out.clear();
    const char init_multi[] = "cat /tmp/beta";
    std::strcpy(sh::g_input, init_multi);
    sh::g_len = static_cast<u32>(std::strlen(init_multi));
    sh::CompletePath(init_multi, sh::g_len, 4);
    EXPECT_TRUE(g_out.find("beta_one") != std::string::npos);
    EXPECT_TRUE(g_out.find("beta_two") != std::string::npos);
    EXPECT_TRUE(g_out.find("XXXX") == std::string::npos);
}

// gm:s37:02: CmdReadelf integer wrap in off + 56 > n must not OOB-read.
void TestReadelfIntegerWrapOob()
{
    ResetAll();
    auto put_u16 = [](std::string& s, std::size_t off, duetos::u16 v)
    {
        s[off + 0] = static_cast<char>(v & 0xFFu);
        s[off + 1] = static_cast<char>((v >> 8) & 0xFFu);
    };
    auto put_u32 = [](std::string& s, std::size_t off, u32 v)
    {
        for (int i = 0; i < 4; ++i)
            s[off + static_cast<std::size_t>(i)] = static_cast<char>((v >> (i * 8)) & 0xFFu);
    };
    auto put_u64 = [](std::string& s, std::size_t off, u64 v)
    {
        for (int i = 0; i < 8; ++i)
            s[off + static_cast<std::size_t>(i)] = static_cast<char>((v >> (i * 8)) & 0xFFu);
    };

    // Case 1: e_phoff = 0xFFFFFFFFFFFFFFE0 -> off + 56 wraps to 0x18 <= 64.
    std::string bad1(64, '\0');
    bad1[0] = 0x7F;
    bad1[1] = 'E';
    bad1[2] = 'L';
    bad1[3] = 'F';
    bad1[4] = 2; // ELF64
    bad1[5] = 1; // LSB
    bad1[6] = 1;
    put_u16(bad1, 16, 2);
    put_u16(bad1, 18, 0x3E);
    put_u64(bad1, 32, 0xFFFFFFFFFFFFFFE0ULL); // e_phoff wraps +56
    put_u16(bad1, 54, 56);                    // e_phentsize
    put_u16(bad1, 56, 1);                     // e_phnum
    g_readfile_map["/tmp/bad1.elf"] = bad1;

    RunCmd(sh::CmdReadelf, {"readelf", "/tmp/bad1.elf"});
    EXPECT_TRUE(g_out.find("<TRUNCATED>") != std::string::npos);

    // Case 2: e_phoff + 1 * e_phentsize wraps modulo 2^64 into [0, 8].
    std::string bad2 = bad1;
    put_u64(bad2, 32, 0xFFFFFFFFFFFF0001ULL);
    put_u16(bad2, 54, 0xFFFF);
    put_u16(bad2, 56, 2);
    g_readfile_map["/tmp/bad2.elf"] = bad2;

    RunCmd(sh::CmdReadelf, {"readelf", "/tmp/bad2.elf"});
    EXPECT_TRUE(g_out.find("<TRUNCATED>") != std::string::npos);

    // Case 3: Valid 120-byte ELF64 still decodes PT_LOAD cleanly.
    std::string good(120, '\0');
    good[0] = 0x7F;
    good[1] = 'E';
    good[2] = 'L';
    good[3] = 'F';
    good[4] = 2;
    good[5] = 1;
    good[6] = 1;
    put_u16(good, 16, 2);
    put_u16(good, 18, 0x3E);
    put_u64(good, 32, 64);
    put_u16(good, 54, 56);
    put_u16(good, 56, 1);
    put_u32(good, 64, 1); // PT_LOAD
    put_u32(good, 68, 5); // R-X
    g_readfile_map["/tmp/good.elf"] = good;

    RunCmd(sh::CmdReadelf, {"readelf", "/tmp/good.elf"});
    EXPECT_TRUE(g_out.find("LOAD") != std::string::npos);
    EXPECT_TRUE(g_out.find("<TRUNCATED>") == std::string::npos);
}

// gm:s37:01: CmdFbdump must handle >1024 px wide framebuffers without stack
// overflow and refuse non-32bpp or invalid pitch.
void TestFbdumpWideRowBufAndBpp()
{
    ResetAll();

    // Non-32bpp must be refused cleanly.
    std::vector<u8> fb24(16 * 4 * 3, 0xAA);
    g_fb_info = {};
    g_fb_info.virt = fb24.data();
    g_fb_info.width = 16;
    g_fb_info.height = 4;
    g_fb_info.pitch = 16 * 3;
    g_fb_info.bpp = 24;
    RunCmd(sh::CmdFbdump, {"fbdump"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_TRUE(g_serial.find("[fbdump-begin]") == std::string::npos);

    // Invalid pitch (< width * 4) must be refused cleanly.
    std::vector<u32> fb_badpitch(16 * 2, 0x00112233u);
    g_fb_info.virt = fb_badpitch.data();
    g_fb_info.width = 16;
    g_fb_info.height = 2;
    g_fb_info.pitch = 16 * 2;
    g_fb_info.bpp = 32;
    RunCmd(sh::CmdFbdump, {"fbdump"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_TRUE(g_serial.find("[fbdump-begin]") == std::string::npos);

    // Wide 1920x2 32-bpp framebuffer (>1024 px): must not overflow stack row_buf!
    constexpr u32 kWideW = 1920;
    constexpr u32 kWideH = 2;
    std::vector<u32> fb_wide(kWideW * kWideH, 0x00123456u);
    g_fb_info.virt = fb_wide.data();
    g_fb_info.width = kWideW;
    g_fb_info.height = kWideH;
    g_fb_info.pitch = kWideW * 4;
    g_fb_info.bpp = 32;
    RunCmd(sh::CmdFbdump, {"fbdump"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_TRUE(g_serial.find("[fbdump-begin]\n") != std::string::npos);
    EXPECT_TRUE(g_serial.find("[fbdump-end]\n") != std::string::npos);

    // Wide scaled 2560x2 -> out_w = 1280 > 1024: must also succeed cleanly.
    constexpr u32 kUltraW = 2560;
    std::vector<u32> fb_ultra(kUltraW * 2, 0x00ABCDEFu);
    g_fb_info.virt = fb_ultra.data();
    g_fb_info.width = kUltraW;
    g_fb_info.height = 2;
    g_fb_info.pitch = kUltraW * 4;
    g_fb_info.bpp = 32;
    RunCmd(sh::CmdFbdump, {"fbdump", "scaled"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_TRUE(g_serial.find("[fbdump-end]\n") != std::string::npos);
}

} // namespace

int main(int argc, char** argv)
{
    const char* only = (argc >= 2) ? argv[1] : nullptr;
    auto want = [&](const char* name) -> bool { return only == nullptr || std::strcmp(only, name) == 0; };

    if (want("autonomic"))
        TestAutonomicAdminGate();
    if (want("peexec"))
        TestPipedPeexecCaps();
    if (want("fsread"))
        TestCatAndFatcatFsReadGate();
    if (want("tracer_perf"))
        TestTracerAndPerfAdminAndHeap();
    if (want("base64"))
        TestBase64AuthGate();
    if (want("complete"))
        TestCompletePathNoDanglingPtr();
    if (want("readelf"))
        TestReadelfIntegerWrapOob();
    if (want("fbdump"))
        TestFbdumpWideRowBufAndBpp();

    return duetos_host_test::finish_main("shell_dp_kshell");
}
